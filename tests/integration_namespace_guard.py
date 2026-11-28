#!/usr/bin/python3
"""sudo unshare --net python3 tests/integration_namespace_guard.py --xray PATH.
Two isolated namespaces, synthetic SOCKS redirect, independent gateway packet counters.
Never connects a veth or route to the host network; refuses the host namespace.
"""
import argparse
import importlib.util
import json
import os
import pathlib
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PUBLIC = ['11.0.0.2', '30.0.0.2', '33.0.0.2', '198.18.0.2']
V6 = '2001:db8::2'

def cmd(*args, **kw):
    return subprocess.run(list(map(str, args)), check=True, text=True, capture_output=True, **kw)

def refuse_host():
    assert os.geteuid() == 0, 'Root required in isolated namespace'
    assert os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'), 'REFUSED host namespace'


def probe(host, port, udp=False, mark=None):
    s = socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET,
                      socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.settimeout(.6)
    if mark is not None:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
    try:
        if udp:
            s.sendto(b'probe', (host, port))
            return s.recvfrom(64)[0].decode()
        s.connect((host, port))
        s.send(b'probe')
        return s.recv(64).decode()
    except OSError:
        return 'BLOCKED'
    finally:
        s.close()

class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while self.request.recv(64):
            self.request.sendall(self.server.message)

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(self.server.message, self.client_address)

class TCP6(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


def server(address, port, message, udp=False):
    kind = socketserver.ThreadingUDPServer if udp else (TCP6 if ':' in address else socketserver.ThreadingTCPServer)
    srv = kind((address, port), UDP if udp else TCP)
    srv.daemon_threads = True
    srv.message = message
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def worker_child():
    refuse_host()
    print(os.readlink('/proc/self/ns/net'), flush=True)
    configuration = json.loads(sys.stdin.readline())
    # This pre-guard connection must NOT remain a public bypass via established state.
    direct = socket.create_connection((PUBLIC[0], 18080), 2)
    direct.settimeout(.6)
    direct.sendall(b'probe')
    assert direct.recv(64) == b'DIRECT'
    for udp in (False, True):
        baseline = probe(PUBLIC[0], 18080, udp)
        assert baseline == 'DIRECT', (udp, baseline)
    server('0.0.0.0', 18082, b'INBOUND')
    from tproxy.namespace_guard import NamespaceWorker, load
    worker = NamespaceWorker(load(configuration['config']), configuration['config'])
    original_command = worker.runtime.cmd
    def diagnostic_command(name, *args, **kw):
        if name == 'nft' and args == ('-c', '-f', '-'):
            result = original_command(name, *args, **dict(kw, check=False))
            assert result.returncode == 0, result.stderr
            return result
        return original_command(name, *args, **kw)
    worker.runtime.cmd = diagnostic_command
    with worker.runtime.lock():
        worker.start()
        print(json.dumps({'started': worker.status()}), flush=True)
        try:
            while line := sys.stdin.readline():
                action = json.loads(line)['action']
                if action == 'active':
                    result = {f'{host}:{proto}': probe(host, 18080, proto == 'udp')
                              for host in PUBLIC for proto in ('tcp', 'udp')}
                    try:
                        direct.sendall(b'probe'); established = direct.recv(64).decode()
                    except OSError:
                        established = 'BLOCKED'
                    result['established'] = established
                    result['diagnostics'] = {'capture': worker.runtime.nft(), 'guard': worker.guard(), 'sockets': cmd('ss', '-antup').stdout}
                elif action == 'expire':
                    cmd('nft', 'flush', 'set', 'ip', worker.runtime.c['nft_table'], 'active4')
                    cmd('nft', 'add', 'element', 'ip', worker.runtime.c['nft_table'], 'active4', '{ 0.0.0.0/0 timeout 1s }')
                    time.sleep(1.2)
                    result = {'capture_active': worker.runtime.status()['capture_active']}
                elif action == 'renew':
                    worker.runtime.renew(); result = {'renewed': True}
                elif action == 'backend-stop':
                    worker.backend.terminate(); worker.backend.wait(4); result = {'stopped': True}
                elif action == 'capture-remove':
                    worker.runtime.cleanup(); result = {'removed': True}
                elif action == 'blocked':
                    result = {f'{host}:{proto}': probe(host, 18080, proto == 'udp')
                              for host in PUBLIC for proto in ('tcp', 'udp')}
                    result['public_dns_udp'] = probe(PUBLIC[0], 53, True)
                    result['public_dns_tcp'] = probe(PUBLIC[0], 53)
                    result['ipv6'] = probe(V6, 18080)
                    result['private_tcp'] = probe('172.29.200.1', 18080)
                    result['private_udp'] = probe('172.29.200.1', 18080, True)
                    if not worker.runtime.status()['policy_present']:
                        result['marked_public'] = probe(PUBLIC[0], 18080, mark=0x7401)
                elif action == 'stop':
                    worker.stop(); result = {'stopped': True, 'status': worker.status()}
                elif action == 'exit':
                    break
                else:
                    raise AssertionError(action)
                print(json.dumps(result), flush=True)
        finally:
            direct.close()
            worker.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--xray')
    parser.add_argument('--worker', action='store_true')
    args = parser.parse_args()
    refuse_host()
    if args.worker:
        worker_child(); return
    assert importlib.util.find_spec('tproxy.namespace_guard') is not None, 'Missing fail-closed namespace worker implementation'
    assert args.xray and pathlib.Path(args.xray).is_file(), '--xray required'
    cmd('ip', 'link', 'set', 'lo', 'up')
    processes = []
    servers = []
    with tempfile.TemporaryDirectory(prefix='namespace-guard-test-', dir='/run') as folder:
        directory = pathlib.Path(folder)
        binary = directory/'xray'
        shutil.copyfile(args.xray, binary); binary.chmod(0o700)
        assets = directory/'assets'; assets.mkdir()
        worker = subprocess.Popen(['unshare', '--net', sys.executable, str(pathlib.Path(__file__).resolve()), '--worker'],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        processes.append(worker)
        try:
            netns = worker.stdout.readline().strip()
            assert netns.startswith('net:['), netns
            cmd('ip', 'link', 'add', 'ng-host', 'type', 'veth', 'peer', 'name', 'ng-peer')
            cmd('ip', 'link', 'set', 'ng-peer', 'netns', worker.pid)
            cmd('ip', 'addr', 'add', '172.29.200.1/24', 'dev', 'ng-host')
            cmd('ip', 'link', 'set', 'ng-host', 'up')
            for host in PUBLIC:
                cmd('ip', 'addr', 'add', host+'/32', 'dev', 'lo')
            cmd('ip', '-6', 'addr', 'add', V6+'/128', 'dev', 'lo')
            def ns(*argv):
                return cmd('nsenter', '--net=/proc/'+str(worker.pid)+'/ns/net', *argv)
            ns('ip', 'link', 'set', 'lo', 'up')
            ns('ip', 'addr', 'add', '172.29.200.2/24', 'dev', 'ng-peer')
            ns('ip', 'link', 'set', 'ng-peer', 'up')
            ns('ip', 'route', 'add', 'default', 'via', '172.29.200.1')
            cmd('ip', '-6', 'addr', 'add', 'fd42::1/64', 'dev', 'ng-host', 'nodad')
            ns('ip', '-6', 'addr', 'add', 'fd42::2/64', 'dev', 'ng-peer', 'nodad')
            ns('ip', '-6', 'route', 'add', 'default', 'via', 'fd42::1')
            for address, port, msg in [('0.0.0.0', 18080, b'DIRECT'), ('127.0.0.1', 18081, b'PROXY'), ('0.0.0.0', 53, b'DNS_DIRECT')]:
                servers += [server(address, port, msg), server(address, port, msg, True)]
            servers.append(server(V6, 18080, b'V6_DIRECT'))
            gateway_config = directory/'gateway.json'
            gateway_config.write_text(json.dumps({'log': {'loglevel': 'none'},
                'inbounds': [{'listen': '172.29.200.1', 'port': 10808, 'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': True}}],
                'outbounds': [{'protocol': 'freedom', 'settings': {'redirect': '127.0.0.1:18081'}}]}))
            gateway = subprocess.Popen([str(binary), 'run', '-config', str(gateway_config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(gateway)
            for _ in range(50):
                try:
                    with socket.create_connection(('172.29.200.1', 10808), .1): break
                except OSError: time.sleep(.1)
            config = directory/'worker.json'
            config.write_text(json.dumps({'expected_netns': netns, 'gateway': '172.29.200.1', 'allow_root_owner_uid': os.stat('/').st_uid,
                  'state_dir': str(directory/'state'), 'xray_binary': str(binary), 'asset_dir': str(assets), 'lease_seconds': 30}))
            config.chmod(0o600)
            worker.stdin.write(json.dumps({'config': str(config)})+'\n'); worker.stdin.flush()
            def receive():
                line = worker.stdout.readline()
                if not line:
                    print(cmd('ip', '-s', 'link', 'show').stdout, file=sys.stderr)
                    print(cmd('ip', 'route', 'show', 'table', 'all').stdout, file=sys.stderr)
                    raise AssertionError('Worker failed: '+worker.stderr.read())
                return json.loads(line)
            start = receive(); assert start['started']['ready'], start
            # An independent observer: only direct public traffic from the worker is counted.
            cmd('nft', '-f', '-', input='''table inet observer {
 counter leaked4 { }
 counter leaked6 { }
 chain input { type filter hook input priority 0; policy accept;
 iifname "ng-host" ct direction original ip daddr != 172.29.200.0/24 counter name leaked4
 iifname "ng-host" ct direction original ip6 daddr 2001:db8::2 counter name leaked6
 }
}''')
            def counters():
                entries = json.loads(cmd('nft', '-j', 'list', 'table', 'inet', 'observer').stdout)['nftables']
                return {x['counter']['name']: x['counter']['packets'] for x in entries if 'counter' in x}
            def action(value):
                worker.stdin.write(json.dumps({'action': value})+'\n'); worker.stdin.flush()
                return receive()
            active = action('active')
            assert active.pop('established') == 'BLOCKED', active
            diagnostics = active.pop('diagnostics')
            assert all(value == 'PROXY' for value in active.values()), (active, diagnostics)
            assert counters() == {'leaked4': 0, 'leaked6': 0}, counters()
            def preserved_inbound():
                s = socket.socket(); s.settimeout(2); s.bind((PUBLIC[0], 0))
                try:
                    s.connect(('172.29.200.2', 18082)); s.sendall(b'probe'); assert s.recv(64) == b'INBOUND'
                finally: s.close()
            preserved_inbound()
            def assert_blocked(label):
                before = counters()
                got = action('blocked')
                assert got.pop('private_tcp') == 'DIRECT', got
                assert got.pop('private_udp') == 'DIRECT', got
                assert all(value == 'BLOCKED' for value in got.values()), (label, got)
                assert counters() == before, (label, before, counters())
                preserved_inbound()
                print(json.dumps({'scenario': label, 'public_blocked': True, 'observer_no_direct_packets': True,
                                  'private_and_inbound_preserved': True}), flush=True)
            assert not action('expire')['capture_active']
            assert_blocked('lease-expired')
            action('renew'); action('backend-stop'); assert_blocked('backend-stopped')
            action('capture-remove'); assert_blocked('capture-removed')
            action('stop'); assert_blocked('worker-stopped')
            status = json.loads((directory/'state'/'worker-status.json').read_text())
            assert not status['ready'] and not status['capture_active'], status
            action_line = json.dumps({'action': 'exit'})+'\n'
            worker.stdin.write(action_line); worker.stdin.flush(); worker.wait(5)
            assert worker.returncode == 0, worker.stderr.read()
            print(json.dumps({'active_tcp_udp_socks': True, 'existing_direct_connection_blocked': True,
                              'global_ipv6_blocked': True, 'public_dns_blocked': True,
                              'host_network_changed': False, 'status': status}), flush=True)
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                    try: process.wait(5)
                    except subprocess.TimeoutExpired: process.kill(); process.wait()
            for srv in servers:
                srv.shutdown(); srv.server_close()

if __name__ == '__main__':
    main()
