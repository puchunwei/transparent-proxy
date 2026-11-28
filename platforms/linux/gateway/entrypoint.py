#!/usr/bin/env python3
"""Run one fixed shared namespace gateway, preserving its independent lock on exit."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from runtime import (CAPTURE_TABLE, GUARD_TABLE, atomic, check_prepared,
                     digest, validate)


def command(*args, data=None, check=True, timeout=10):
    result = subprocess.run(list(map(str, args)), input=data, text=True, capture_output=True,
                            timeout=timeout, env=dict(os.environ, LC_ALL='C'))
    if check and result.returncode: raise ValueError('Gateway command failed: '+Path(args[0]).name)
    return result


def check_namespace(forbidden, expected=None):
    if not isinstance(forbidden, str) or not re.fullmatch(r'net:\[[0-9]+\]', forbidden):
        raise ValueError('A pinned forbidden host namespace is required')
    actual = os.readlink('/proc/self/ns/net')
    if actual == forbidden or (expected is not None and actual != expected):
        raise ValueError('Gateway namespace identity mismatch')
    return actual


def process_identity(pid):
    base = Path('/proc')/str(pid)
    values = dict(line.split(':', 1) for line in (base/'status').read_text().splitlines() if ':' in line)
    # comm can contain spaces/parentheses; fields after the final ')' start at field 3.
    start = (base/'stat').read_text().rsplit(')', 1)[1].split()[19]
    return {'pid': pid, 'uids': [int(x) for x in values['Uid'].split()], 'start': start}


def process_usable(pid):
    try:
        values=dict(line.split(':',1) for line in (Path('/proc')/str(pid)/'status').read_text().splitlines() if ':' in line)
        return values['State'].split()[0] not in {'T','t','Z','X','x'}
    except (OSError,ValueError,KeyError,IndexError):return False


def _listeners_owned(pid, uid, ports):
    try:
        identity = process_identity(pid)
        if identity['uids'] != [uid]*4: return False
        base = Path('/proc')/str(pid)
        inodes = set()
        for fd in (base/'fd').iterdir():
            try: target = os.readlink(fd)
            except FileNotFoundError: continue
            if target.startswith('socket:['): inodes.add(target[8:-1])
        for protocol in ('tcp', 'udp'):
            found = set()
            for line in (base/'net'/protocol).read_text().splitlines()[1:]:
                fields = line.split()
                address, port = fields[1].split(':')
                if (address == '0100007F' and fields[9] in inodes and int(fields[7]) == uid
                        and (protocol == 'udp' or fields[3] == '0A')):
                    found.add(int(port, 16))
            if not set(ports) <= found: return False
        return True
    except (OSError, ValueError, KeyError, IndexError): return False


def listeners_owned(pid, uid, ports):
    if os.geteuid() == 0 and uid != 0:
        # PTRACE_MODE_READ requires matching credentials/permitted caps. Inspect
        # through the same UID/capability boundary as Xray, without SYS_PTRACE.
        try:
            result=command('setpriv','--reuid',uid,'--regid',uid,'--clear-groups',
                '--bounding-set=-all,+net_admin,+net_bind_service',
                '--inh-caps=+net_admin,+net_bind_service','--ambient-caps=+net_admin,+net_bind_service',
                '--no-new-privs',sys.executable,str(Path(__file__).resolve()),
                'inspect-listeners',pid,uid,*ports,check=False)
            return result.returncode == 0 and result.stdout.strip() == 'true'
        except (OSError,ValueError,subprocess.SubprocessError):return False
    return _listeners_owned(pid,uid,ports)


def kernel_digest(family, table):
    value = command('nft', '-s', 'list', 'table', family, table).stdout
    return hashlib.sha256(value.encode()).hexdigest()


class Gateway:
    def __init__(self, prepared, state_dir, xray, assets, forbidden, expected=None):
        if os.geteuid() != 0: raise ValueError('Gateway supervisor requires root')
        self.namespace = check_namespace(forbidden, expected)
        self.forbidden = forbidden
        self.prepared = Path(prepared)
        self.manifest = check_prepared(self.prepared)
        self.o = validate(json.loads((self.prepared/'options.json').read_text()))
        self.guard_text = (self.prepared/'guard.nft').read_text()
        self.state = Path(state_dir)
        self.xray, self.assets = str(xray), str(assets)
        self.core = None
        self.stopping = False
        self.receipt = None
        self.owner = 'owner_' + digest(self.o)[:24]

    def apply_table(self, family, table, text):
        # Existing tables must carry our pinned options owner; replacement is atomic.
        current = command('nft', '-j', 'list', 'table', family, table, check=False)
        prefix = ''
        if current.returncode == 0:
            rows = json.loads(current.stdout)['nftables']
            if not any(row.get('chain', {}).get('name') == self.owner for row in rows):
                raise ValueError('Foreign gateway table')
            prefix = f'delete table {family} {table}\n'
        elif current.returncode != 1 or 'No such file or directory' not in current.stderr:
            raise ValueError('Cannot establish gateway table absence')
        owned = text.replace(f'table {family} {table} {{', f'table {family} {table} {{\n chain {self.owner} {{ }}', 1)
        command('nft', '-c', '-f', '-', data=prefix+owned)
        command('nft', '-f', '-', data=prefix+owned)

    def policy_ok(self):
        o = self.o
        rules = json.loads(command('ip', '-j', 'rule', 'show').stdout)
        selected = [r for r in rules if r.get('priority') == o['rule_priority']]
        if len(selected) != 1: return False
        r = selected[0]
        if (str(r.get('table')) != str(o['route_table']) or
                int(str(r.get('fwmark', '0')), 0) != o['capture_mark'] or
                int(str(r.get('fwmask', '0xffffffff')), 0) != 0xffffffff or
                r.get('src') != 'all' or any(k in r for k in ('dst', 'iif', 'oif', 'not'))): return False
        routes = json.loads(command('ip', '-j', 'route', 'show', 'table', o['route_table']).stdout)
        return (len(routes) == 1 and routes[0].get('type') == 'local' and routes[0].get('dev') == 'lo'
                and routes[0].get('dst') in ('default', '0.0.0.0/0'))

    def default_route_ok(self):
        routes=json.loads(command('ip','-j','-4','route','show','default').stdout)
        return (len(routes)==1 and routes[0].get('gateway')==self.o['gateway_address']
                and routes[0].get('dev')==self.o['interface']
                and routes[0].get('type','unicast')=='unicast')

    def install_default_route(self):
        links=json.loads(command('ip','-j','addr','show','dev',self.o['interface']).stdout)
        addresses=[a for row in links for a in row.get('addr_info',[]) if a.get('local')==self.o['address']]
        if not any(ipaddress.IPv4Address(self.o['gateway_address']) in
                   ipaddress.IPv4Network(f"{a['local']}/{a['prefixlen']}",strict=False) for a in addresses):
            raise ValueError('SOCKS gateway is not on the configured connected network')
        routes=json.loads(command('ip','-j','-4','route','show','default').stdout)
        if not routes:
            command('ip','route','add','default','via',self.o['gateway_address'],'dev',self.o['interface'])
        if not self.default_route_ok():raise ValueError('Foreign gateway default route')

    def install_policy(self):
        o = self.o
        rules = [r for r in json.loads(command('ip', '-j', 'rule', 'show').stdout) if r.get('priority') == o['rule_priority']]
        routes = command('ip', '-j', 'route', 'show', 'table', o['route_table'], check=False)
        if rules or (routes.returncode == 0 and json.loads(routes.stdout)):
            if not self.policy_ok(): raise ValueError('Foreign gateway policy route')
            return
        if routes.returncode not in (0, 2): raise ValueError('Cannot inspect policy route')
        command('ip', 'route', 'add', 'local', '0.0.0.0/0', 'dev', 'lo', 'table', o['route_table'])
        command('ip', 'rule', 'add', 'priority', o['rule_priority'], 'fwmark', hex(o['capture_mark'])+'/0xffffffff', 'lookup', o['route_table'])

    def publish(self, ready, stage):
        content = {'ready': ready, 'stage': stage, 'netns': self.namespace, 'updated_at': time.time(),
                   **{key:self.manifest[key] for key in ('schema_version','dns_mode','source_sha256',
                      'host_policy_sha256','adapter_sha256','dns_policy_sha256') if key in self.manifest},
                   'core_pid': self.core.pid if self.core else None, 'core_uid': self.o['core_uid']}
        atomic(self.state/'status.json', json.dumps(content)+'\n')
        return content

    def start(self):
        check_namespace(self.forbidden, self.namespace)
        if check_prepared(self.prepared) != self.manifest:
            raise ValueError('Prepared adapter contract changed; explicit reconciliation required')
        self.state.mkdir(parents=True, exist_ok=True, mode=0o711)
        if self.state.is_symlink() or self.state.stat().st_uid != 0: raise ValueError('Untrusted state directory')
        self.state.chmod(0o711)
        self.publish(False, 'installing-lock')
        self.apply_table('inet', GUARD_TABLE, self.guard_text)
        # The lock is installed before any routing, listener or process changes.
        links = json.loads(command('ip', '-j', 'addr', 'show', 'dev', self.o['interface']).stdout)
        if not any(a.get('local') == self.o['address'] for row in links for a in row.get('addr_info', [])):
            raise ValueError('Gateway address mismatch')
        command('ip', 'link', 'set', 'lo', 'up')
        self.install_default_route()
        self.install_policy()
        core_dir = self.state/'core'
        core_dir.mkdir(mode=0o711, exist_ok=True)
        if core_dir.is_symlink() or core_dir.stat().st_uid != 0:
            raise ValueError('Untrusted core directory')
        core_dir.chmod(0o711)
        core_config = core_dir/'runtime.json'
        atomic(core_config, (self.prepared/'runtime.json').read_text(), 0o400)
        os.chown(core_config, self.o['core_uid'], self.o['core_uid'])
        environment = dict(os.environ, XRAY_LOCATION_ASSET=self.assets, TZ=os.environ.get('TZ', 'UTC'))
        for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
            environment.pop(name, None)
        argv = ['setpriv', '--reuid', str(self.o['core_uid']), '--regid', str(self.o['core_uid']), '--clear-groups',
                '--bounding-set=-all,+net_admin,+net_bind_service', '--inh-caps=+net_admin,+net_bind_service',
                '--ambient-caps=+net_admin,+net_bind_service', '--no-new-privs',
                self.xray, 'run', '-config', str(core_config)]
        self.core = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=environment)
        for _ in range(100):
            if self.core.poll() is not None: raise ValueError('Gateway core exited during startup')
            if listeners_owned(self.core.pid, self.o['core_uid'], [self.o['listen_port'], self.o['dns_port']]): break
            time.sleep(.05)
        else: raise ValueError('Gateway listener ownership check failed')
        self.apply_table('ip', CAPTURE_TABLE, (self.prepared/'capture.nft').read_text())
        self.receipt = {'core': process_identity(self.core.pid), 'netns': self.namespace,
                        'manifest_sha256': hashlib.sha256((self.prepared/'manifest.json').read_bytes()).hexdigest(),
                        'guard_sha256': kernel_digest('inet', GUARD_TABLE),
                        'capture_sha256': kernel_digest('ip', CAPTURE_TABLE)}
        atomic(self.state/'receipt.json', json.dumps(self.receipt)+'\n')
        if not self.healthy(): raise ValueError('Gateway startup validation failed')
        self.publish(True, 'running')

    def healthy(self):
        try:
            receipt = self.receipt or json.loads((self.state/'receipt.json').read_text())
            check_namespace(self.forbidden, receipt['netns'])
            check_prepared(self.prepared)
            if hashlib.sha256((self.prepared/'manifest.json').read_bytes()).hexdigest() != receipt['manifest_sha256']: return False
            if not process_usable(receipt['core']['pid']): return False
            if process_identity(receipt['core']['pid']) != receipt['core']: return False
            if not listeners_owned(receipt['core']['pid'], self.o['core_uid'], [self.o['listen_port'], self.o['dns_port']]): return False
            if kernel_digest('inet', GUARD_TABLE) != receipt['guard_sha256']: return False
            if kernel_digest('ip', CAPTURE_TABLE) != receipt['capture_sha256']: return False
            return self.policy_ok() and self.default_route_ok()
        except (ValueError, OSError, KeyError, subprocess.SubprocessError): return False

    def stop(self, stage='stopped'):
        if self.core and self.core.poll() is None:
            self.core.terminate()
            try: self.core.wait(3)
            except subprocess.TimeoutExpired: self.core.kill(); self.core.wait()
        # Capture/routes may remain. The independent guard is never removed.
        self.publish(False, stage)

    def run(self):
        def stopping(signum, frame): self.stopping = True
        for sig in (signal.SIGINT, signal.SIGTERM): signal.signal(sig, stopping)
        try:
            self.start()
            while not self.stopping:
                time.sleep(.5)
                if self.healthy():
                    self.publish(True, 'running')
                    continue
                # PID 1 remains alive: Docker cannot replace the shared netns while
                # consumers still refer to it. Only owned resources are recovered.
                self.publish(False, 'recovering')
                try:
                    self.apply_table('inet', GUARD_TABLE, self.guard_text)
                    self.stop('recovering')
                    self.start()
                except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                    self.stop('recovery-blocked')
                    # Preserve namespace and closed state; owner reconciliation may
                    # fix a missing resource, but foreign rules are never replaced.
                    time.sleep(.5)
        finally: self.stop()


def main():
    if len(sys.argv)>1 and sys.argv[1]=='inspect-listeners':
        try:
            values=[int(v) for v in sys.argv[2:]]
            pid,uid,*ports=values
            if pid<1 or uid<1 or not ports or any(not 1<=p<=65535 for p in ports):return 1
            print('true' if _listeners_owned(pid,uid,ports) else 'false')
            return 0
        except (ValueError,OSError):return 1
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['run', 'check'])
    parser.add_argument('--prepared', required=True); parser.add_argument('--state-dir', required=True)
    parser.add_argument('--xray', default='/usr/local/bin/xray'); parser.add_argument('--assets', default='/usr/local/share/xray')
    parser.add_argument('--forbidden-netns', required=True); parser.add_argument('--expected-netns')
    args = parser.parse_args()
    try:
        gateway = Gateway(args.prepared, args.state_dir, args.xray, args.assets, args.forbidden_netns, args.expected_netns)
        if args.command == 'run': gateway.run()
        else:
            ready = gateway.healthy()
            print(json.dumps({'ready': ready, 'netns': gateway.namespace, 'status_path': str(gateway.state/'status.json')}))
            return 0 if ready else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print(json.dumps({'ready': False, 'error': 'Gateway validation or execution failed'}), flush=True)
        return 1
    return 0


if __name__ == '__main__': raise SystemExit(main())
