#!/usr/bin/env python3
"""Bounded nft verdict metadata. Independent of routing and enforcement tables.

Raw nft trace output (which may include header-adjacent bytes) is parsed in memory
and never persisted, printed or attached to exceptions. Only an allowlist survives.
"""
import argparse
import collections
import datetime as dt
import fcntl
import heapq
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import time

TABLE = 'egress_event_observer'
OWNER = 'owner_egress_event_observer_v1'
TRACE = re.compile(r'^trace id ([0-9a-f]+) (ip6?|inet|bridge) ([\w.-]+) ([\w.-]+) (.*)$')


def packet(text):
    # Do not retain nft's @th dump, textual rule, headers, URL or payload.
    result = {}
    for name, token in [('source', 'saddr'), ('destination', 'daddr')]:
        m = re.search(r'\bip6? ' + token + r' ([0-9a-fA-F:.]+)', text)
        if m:
            try: result[name] = str(ipaddress.ip_address(m[1]))
            except ValueError: pass
    for name, token in [('source_port', 'sport'), ('destination_port', 'dport')]:
        m = re.search(r'\b(tcp|udp) ' + token + r' (\d+)\b', text)
        if m and 0 <= int(m[2]) <= 65535:
            result[name], result['protocol'] = int(m[2]), m[1]
    if 'protocol' not in result:
        m = re.search(r'\b(?:protocol|nexthdr) (tcp|udp|icmp|ipv6-icmp)\b', text)
        if m: result['protocol'] = m[1]
    for token in ('iif', 'oif'):
        m = re.search(r'\b' + token + r' "([\w.:-]{1,16})"', text)
        if m: result[token] = m[1]
    return result


class TraceParser:
    def __init__(self, scope):
        self.scope, self.pending = scope, collections.OrderedDict()

    def feed(self, line):
        match = TRACE.match(line)
        if not match: return None
        ident, family, table, chain, text = match.groups()
        now = time.monotonic()
        while self.pending and (len(self.pending) > 4096 or now - next(iter(self.pending.values()))[0] > 15):
            self.pending.popitem(last=False)
        if text.startswith('packet:'):
            value = packet(text)
            prior = self.pending.get(ident)
            self.pending[ident] = (now, value if prior is None else prior[1], value,
                                   prior[3] if prior else dict(table=table, chain=chain))
            self.pending.move_to_end(ident)
            return None
        verdict = re.search(r'(?:\(verdict (drop|reject)\)|^policy (drop)\b)', text)
        if not verdict: return None
        prior = self.pending.pop(ident, None)
        original, observed = (prior[1], prior[2]) if prior else (None, None)
        return dict(kind='blocked', scope=self.scope, family=family, table=table,
                    chain=chain, verdict=verdict[1] or verdict[2], first_observed=original,
                    first_hook=prior[3] if prior else None,
                    observed=observed, sampled=True,
                    diagnostic=bool(original and original.get('destination') == '203.0.113.254'
                                    and original.get('destination_port') == 18443))


def proxy_failure(row, unit='transparent-proxy-xray.service'):
    text = row.get('MESSAGE', '')
    if not isinstance(text, str): return None
    patterns = [('refused', r'connection refused'), ('timeout', r'timeout|timed out'),
                ('dns_failure', r'failed to (?:lookup|resolve)|dns.*failed'),
                ('connect_failure', r'failed to (?:dial|connect)|network is unreachable|no route to host'),
                ('rejected', r'\brejected\b'), ('error', r'\[Error\]')]
    category = next((name for name, pattern in patterns if re.search(pattern, text, re.I)), None)
    if category is None: return None
    # This is a proxy error, NOT evidence that our firewall rejected a packet.
    return dict(kind='proxy_error', scope='proxy', category=category,
                unit=unit, destination=None)


class Store:
    def __init__(self, root, scope, max_bytes=32*1024*1024, file_bytes=4*1024*1024):
        self.root, self.scope = Path(root), scope
        if not re.fullmatch(r'[a-z][a-z0-9_-]{0,31}', scope): raise ValueError('invalid-scope')
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.root.is_symlink(): raise ValueError('unsafe-log-directory')
        self.root.chmod(0o700)
        self.max_bytes, self.file_bytes = max_bytes, file_bytes
        self.current = None
        self.prune()

    def prune(self):
        files = sorted(self.root.glob(self.scope + '-*.jsonl'))
        total = sum(p.lstat().st_size for p in files)
        for path in files:
            if path.is_symlink(): raise ValueError('unsafe-log-file')
            created = int(path.stem.rsplit('-', 1)[1]) / 1e9
            if time.time() - created > 14*86400 or total > self.max_bytes:
                total -= path.stat().st_size
                path.unlink()
                if path == self.current: self.current = None

    def append(self, value):
        data = (json.dumps(dict(value, timestamp=time.time()), ensure_ascii=True) + '\n').encode()
        if (self.current is None or not self.current.exists()
                or time.time() - int(self.current.stem.rsplit('-', 1)[1])/1e9 >= 86400
                or self.current.stat().st_size + len(data) > self.file_bytes):
            self.current = self.root / f'{self.scope}-{time.time_ns():020d}.jsonl'
        fd = os.open(self.current, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'ab') as stream: stream.write(data)
        self.prune()

    def status(self, value):
        path = self.root / (self.scope + '-status.json')
        tmp = path.with_suffix('.new')
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream: json.dump(dict(value, timestamp=time.time()), stream)
        os.replace(tmp, path)


def rules(bridges=False, generation=None):
    chains = [('output', 'output', '', -321), ('late_output', 'output', '', -11),
              ('late_post', 'postrouting', '', -11)]
    if bridges: chains += [('docker', 'prerouting', 'iifname "br-*" ', -321), ('docker0', 'prerouting', 'iifname "docker0" ', -321)]
    text = f'table inet {TABLE} {{\n chain {OWNER} {{ }}\n'
    if generation is not None:
        if not re.fullmatch('[0-9a-f]{32}', generation):
            raise ValueError('invalid capture generation')
        text += f' chain generation_{generation} {{ }}\n'
    for name, hook, prefix, priority in chains:
        for proto in ('tcp', 'udp', 'other'):
            text += f' counter {name}_{proto}_eligible {{ }}\n counter {name}_{proto}_sampled {{ }}\n'
        text += f' counter {name}_diagnostic_seen {{ }}\n counter {name}_diagnostic_sampled {{ }}\n'
        text += f' chain {name} {{ type filter hook {hook} priority {priority}; policy accept;\n'
        probe = 'ip daddr 203.0.113.254 meta l4proto { tcp, udp } th dport 18443 '
        text += f'  {probe}counter name {name}_diagnostic_seen\n'
        text += f'  {probe}limit rate 2/second burst 4 packets counter name {name}_diagnostic_sampled meta nftrace set 1\n'
        for proto, selector, rate in [('tcp', 'tcp flags & (syn | ack) == syn', 10),
                                      ('udp', 'meta l4proto udp', 10),
                                      ('other', 'meta l4proto != { tcp, udp }', 2)]:
            text += (f'  {prefix}{selector} counter name {name}_{proto}_eligible '
                     f'limit rate {rate}/second burst 20 packets counter name {name}_{proto}_sampled meta nftrace set 1\n')
        text += ' }\n'
    return text + '}\n'


def command(args, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True, timeout=5)


def owned(generation=None):
    result = command(['nft', '-j', 'list', 'table', 'inet', TABLE])
    if result.returncode == 1 and 'No such file' in result.stderr: return False
    if result.returncode: raise RuntimeError('observer-table-unreadable')
    names = {r.get('chain', {}).get('name') for r in json.loads(result.stdout)['nftables']}
    if OWNER not in names or generation is not None and 'generation_' + generation not in names:
        raise RuntimeError('foreign-observer-table')
    return True


def remove_generation(generation):
    if not re.fullmatch('[0-9a-f]{32}', generation):
        raise ValueError('invalid capture generation')
    if owned(generation):
        # The marker check and removal are one nft transaction.
        text = f'flush chain inet {TABLE} generation_{generation}\ndelete table inet {TABLE}\n'
        if command(['nft', '-f', '-'], text).returncode or owned(generation):
            raise RuntimeError('observer-table-cleanup-failed')


def counters():
    result = {}
    for table in (TABLE, 'ai_egress_lock', 'shared_gateway_guard'):
        r = command(['nft', '-j', 'list', 'table', 'inet', table])
        if r.returncode: continue
        for row in json.loads(r.stdout)['nftables']:
            if 'counter' in row:
                c = row['counter']
                result[table + ':' + c['name']] = {k: c[k] for k in ('packets', 'bytes')}
    return result


def cleanup(store, scope, namespace, installed, lock, generation=None):
    try:
        if installed and owned(generation):
            try:
                store.append(dict(kind='counters', scope=scope, namespace=namespace, counters=counters()))
            finally:
                # Disk-full or failed retention must never prevent rule cleanup.
                if generation is None:
                    command(['nft', 'delete', 'table', 'inet', TABLE])
                else:
                    remove_generation(generation)
    finally:
        try: store.status(dict(active=False, scope=scope, namespace=namespace))
        finally: os.close(lock)


def worker(directory, scope, bridges=False):
    if os.geteuid() != 0: raise ValueError('requires-root')
    store = Store(directory, scope)
    lock = os.open(Path(directory)/(scope+'.lock'), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    stopping = False
    def stop(*_):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    monitor = None
    installed = False
    parser = TraceParser(scope)
    namespace = os.readlink('/proc/self/ns/net')
    generation = os.environ.get("TPROXY_CAPTURE_GENERATION")
    try:
        text = (f'delete table inet {TABLE}\n' if owned(generation) else '') + rules(bridges, generation)
        if command(['nft', '-c', '-f', '-'], text).returncode: raise RuntimeError('observer-check-failed')
        # nft JSON trace is not supported by all deployed versions; parse numeric
        # text into an allowlist. Never send raw stdout/stderr to the service journal.
        monitor = subprocess.Popen(['nft', '-n', 'monitor', 'trace'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        os.set_blocking(monitor.stdout.fileno(), False)
        selector = selectors.DefaultSelector()
        selector.register(monitor.stdout, selectors.EVENT_READ)
        time.sleep(.1)
        if monitor.poll() is not None: raise RuntimeError('trace-monitor-unavailable')
        if command(['nft', '-f', '-'], text).returncode: raise RuntimeError('observer-install-failed')
        installed = True
        buffer, last, blocked = b'', 0, 0
        store.append(dict(kind='observer_started', scope=scope, namespace=namespace))
        while not stopping:
            if monitor.poll() is not None: raise RuntimeError('trace-monitor-exited')
            for key, _ in selector.select(1):
                chunk = os.read(key.fd, 65536)
                if not chunk: raise RuntimeError('trace-stream-closed')
                buffer += chunk
                while b'\n' in buffer:
                    line, buffer = buffer.split(b'\n', 1)
                    row = parser.feed(line.decode('utf8', 'replace'))
                    if row:
                        store.append(dict(row, namespace=namespace))
                        blocked += 1
                if len(buffer) > 65536: raise RuntimeError('trace-line-too-long')
            if time.monotonic()-last >= 30:
                values = counters()
                store.append(dict(kind='counters', scope=scope, namespace=namespace, counters=values))
                store.status(dict(active=True, scope=scope, namespace=namespace, sampled=True,
                                  blocked_samples=blocked, counters=values))
                last = time.monotonic()
    finally:
        if monitor:
            monitor.terminate()
            try: monitor.wait(timeout=3)
            except subprocess.TimeoutExpired: monitor.kill(); monitor.wait()
        cleanup(store, scope, namespace, installed, lock, generation)


def report(directory, hours=24, include_diagnostics=False):
    root, since = Path(directory), time.time()-hours*3600
    groups, errors = collections.Counter(), collections.Counter()
    recent, sequence = [], 0
    excluded, snapshots = 0, {}
    for path in sorted(root.glob('*.jsonl')):
        if path.is_symlink(): continue
        try: stream = path.open()
        except FileNotFoundError: continue  # Concurrent retention rotation.
        with stream:
            for line in stream:
                try: row = json.loads(line)
                except ValueError: continue  # A concurrent final append can be incomplete.
                if row.get('timestamp', 0) < since: continue
                if row.get('kind') == 'blocked':
                    if row.get('diagnostic') and not include_diagnostics: excluded += 1; continue
                    target = row.get('first_observed') or row.get('original') or row.get('observed') or {}
                    key = (row['scope'], target.get('protocol', '?'), target.get('destination', '?'),
                           target.get('destination_port'), row['table'], row['chain'])
                    groups[key] += 1
                    sequence += 1
                    heapq.heappush(recent, (row['timestamp'], sequence, row))
                    if len(recent) > 100: heapq.heappop(recent)
                elif row.get('kind') == 'proxy_error': errors[row['category']] += 1
                elif row.get('kind') == 'counters': snapshots[row['scope']] = row
    status = {}
    for path in root.glob('*-status.json'):
        if path.is_symlink(): continue
        try:
            value = json.loads(path.read_text())
            value['fresh'] = time.time()-value['timestamp'] < 90
            status[path.name.removesuffix('-status.json')] = value
        except (OSError, ValueError): pass
    return dict(hours=hours, sampled=True, retention_days=14, max_bytes_per_scope=32*1024*1024,
                blocked_samples=sum(groups.values()), diagnostic_samples_excluded=excluded,
                proxy_error_samples=dict(errors), status=status,
                recent=[r[2] for r in sorted(recent, reverse=True)],
                targets=[dict(scope=k[0], protocol=k[1], destination=k[2], port=k[3], table=k[4], chain=k[5], samples=n)
                         for k,n in groups.most_common(100)], latest_counters=snapshots)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=['worker', 'report'])
    p.add_argument('--directory', required=True)
    p.add_argument('--scope', default='host')
    p.add_argument('--bridges', action='store_true')
    p.add_argument('--hours', type=int, default=24)
    p.add_argument('--include-diagnostics', action='store_true')
    a = p.parse_args()
    if not 1 <= a.hours <= 24*14: p.error('hours must be 1..336')
    if a.action == 'worker': worker(a.directory, a.scope, a.bridges)
    else: print(json.dumps(report(a.directory, a.hours, a.include_diagnostics), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    try: main()
    except Exception as error:
        print('egress metadata observer failed: ' + type(error).__name__, flush=True)
        raise SystemExit(1)
