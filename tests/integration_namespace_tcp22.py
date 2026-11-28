#!/usr/bin/python3
"""Isolated bridge + platform OUTPUT rewrite witness, no external network or credentials.

sudo unshare --net --mount python3 tests/integration_namespace_tcp22.py --xray PATH --artifacts PATH
The parent namespace is isolated, then creates a real bridge and a second client netns.
"""
import argparse
import json
import os
import pathlib
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integration_namespace_guard import cmd, probe, refuse_host, server

TARGET = '100.80.17.85'
REWRITE = '11.123.45.67'
PAYLOAD = b'namespace-tcp22-data-' * 1024


class SSH(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'SSH-2.0-Synthetic\r\n')
        received = b''
        while len(received) < len(PAYLOAD):
            data = self.request.recv(65536)
            if not data: break
            received += data
        if received == PAYLOAD:
            self.request.sendall(b'DATA-AND-FIN-OK')


def exchange(mark=None):
    sock = socket.socket(); sock.settimeout(4)
    if mark is not None:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
    try:
        sock.connect((TARGET, 22))
        banner = sock.recv(256)
        if banner != b'SSH-2.0-Synthetic\r\n':
            return 'WRONG-BANNER'
        sock.sendall(PAYLOAD)
        result = sock.recv(256)
        sock.shutdown(socket.SHUT_WR)
        eof = sock.recv(256)
        return 'SSH-DATA-FIN' if result == b'DATA-AND-FIN-OK' and eof == b'' else 'INCOMPLETE'
    except OSError:
        return 'BLOCKED'
    finally:
        sock.close()


def child():
    refuse_host()
    print(os.readlink('/proc/self/ns/net'), flush=True)
    setup = json.loads(sys.stdin.readline())
    from tproxy.namespace_guard import NamespaceWorker, load
    # Simulate the observed platform rewrite after guard OUTPUT and before guard POSTROUTING.
    cmd('nft', '-f', '-', input=f'''table ip platform_rewrite {{
 counter rewritten {{ }}
 chain output {{ type route hook output priority 0; policy accept;
  ct direction original ip daddr {TARGET} tcp dport 22 meta mark != 0x7401 counter name rewritten ip daddr set {REWRITE} tcp dport set 64274
 }}
}}''')
    server('100.90.0.2', 22, b'LOCAL')
    def start(path):
        worker = NamespaceWorker(load(path), path)
        worker.start()
        return worker
    worker = start(setup['baseline'])
    assert exchange() == 'BLOCKED', 'old private bypass must reproduce platform rewrite failure'
    rewritten = lambda: next(x['counter']['packets'] for x in json.loads(cmd('nft', '-j', 'list', 'table', 'ip', 'platform_rewrite').stdout)['nftables'] if 'counter' in x)
    assert rewritten() > 0, 'baseline must actually reach platform rewrite'

    worker.stop()
    worker = start(setup['optin'])
    try:
        before = rewritten()
        got = exchange()
        assert got == 'SSH-DATA-FIN', (got, cmd('nft', 'list', 'ruleset').stdout, cmd('ss', '-antp').stdout)
        assert rewritten() == before, 'all original TCP packets must retain local capture mark'
        def preserved():
            assert probe('100.90.0.1', 22) == 'CONNECTED'
            assert probe('100.90.0.2', 22) == 'LOCAL'
            assert probe('172.29.200.1', 18080) == 'PRIVATE'
            assert probe(TARGET, 18080, udp=True) == 'UDP-PRIVATE'
            for udp in (False, True):
                assert probe(TARGET, 53, udp=udp) == 'DNS-PRIVATE'
            assert probe(TARGET, 23) == 'TCP-PRIVATE'
            sock = socket.create_connection(('172.16.255.254', 10808), .8)
            sock.sendall(b'\x05\x01\x00'); assert sock.recv(2) == b'\x05\x00'; sock.close()
        preserved()

        print(json.dumps({'active': True, 'baseline_rewritten_blocked': True, 'ssh_banner_data_fin': True, 'preserved': True}), flush=True)
        for action in ('expired', 'backend-dead', 'capture-absent', 'routes-changed'):
            if action == 'expired':
                cmd('nft', 'flush', 'set', 'ip', 'namespace_proxy', 'active4')
                cmd('nft', 'add', 'element', 'ip', 'namespace_proxy', 'active4', '{ 0.0.0.0/0 timeout 1s }')
                time.sleep(1.2)
                assert not worker.runtime.status()['capture_active']
            elif action == 'backend-dead':
                worker.runtime.renew(); worker.backend.terminate(); worker.backend.wait(4)
            elif action == 'capture-absent':
                worker.runtime.cleanup()
            else:
                # A formerly connected CGNAT route must not remain an exemption.
                cmd('ip', 'route', 'del', '100.90.0.0/24', 'dev', 'ng-peer')
                worker.refresh_connected()
                assert probe('100.90.0.1', 22) == 'BLOCKED'
            assert exchange() == 'BLOCKED', action
            assert probe(REWRITE, 64274) == 'BLOCKED', action
            assert probe('30.0.0.2', 18080) == 'BLOCKED', action
            if action in ('capture-absent', 'routes-changed'):
                assert exchange(mark=0x7401) == 'BLOCKED', 'forged mark must not leave eth0'
                assert probe('172.29.200.1', 18080, mark=0x7401) == 'BLOCKED'
            if action != 'routes-changed':
                preserved()
            print(json.dumps({'scenario': action, 'closed': True}), flush=True)
    finally:
        worker.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--xray')
    parser.add_argument('--artifacts')
    parser.add_argument('--worker', action='store_true')
    args = parser.parse_args()
    refuse_host()
    assert os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'), 'REFUSED shared mount namespace'
    if args.worker:
        child(); return
    assert args.xray and args.artifacts
    destination = pathlib.Path(args.artifacts).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    cmd('mount', '--make-rprivate', '/')
    # The integration's /run files and all network state disappear with its namespaces.
    cmd('mount', '-t', 'tmpfs', '-o', 'size=64m,mode=0755', 'tmpfs', '/run')
    processes = []; servers = []
    with tempfile.TemporaryDirectory(prefix='tcp22-', dir='/run') as folder:
        directory = pathlib.Path(folder)
        binary = directory/'xray'; shutil.copyfile(args.xray, binary); binary.chmod(0o700)
        assets = directory/'assets'; assets.mkdir()
        worker = subprocess.Popen(['unshare', '--net', sys.executable, str(pathlib.Path(__file__).resolve()), '--worker'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        processes.append(worker)
        try:
            namespace = worker.stdout.readline().strip(); assert namespace.startswith('net:['), namespace
            ns = lambda *a, **kw: cmd('nsenter', '-t', worker.pid, '-n', '--', *a, **kw)
            cmd('ip', 'link', 'set', 'lo', 'up')
            cmd('ip', 'link', 'add', 'br-test', 'type', 'bridge')
            cmd('ip', 'link', 'add', 'ng-host', 'type', 'veth', 'peer', 'name', 'ng-peer')
            cmd('ip', 'link', 'set', 'ng-host', 'master', 'br-test')
            cmd('ip', 'link', 'set', 'ng-peer', 'netns', worker.pid)
            for dev in ('br-test', 'ng-host'): cmd('ip', 'link', 'set', dev, 'up')
            cmd('ip', 'addr', 'add', '172.29.200.1/24', 'dev', 'br-test')
            cmd('ip', 'addr', 'add', '100.90.0.1/24', 'dev', 'br-test')
            for address in (TARGET, REWRITE, '30.0.0.2', '172.16.255.254'):
                cmd('ip', 'addr', 'add', address+'/32', 'dev', 'lo')
            ns('ip', 'link', 'set', 'lo', 'up')
            ns('ip', 'addr', 'add', '172.29.200.2/24', 'dev', 'ng-peer')
            ns('ip', 'addr', 'add', '100.90.0.2/24', 'dev', 'ng-peer')
            ns('ip', 'link', 'set', 'ng-peer', 'up')
            ns('ip', 'route', 'add', 'default', 'via', '172.29.200.1')
            for address, port, msg, udp in [('100.90.0.1',22,b'CONNECTED',False), ('172.29.200.1',18080,b'PRIVATE',False), (TARGET,18080,b'UDP-PRIVATE',True), (TARGET,53,b'DNS-PRIVATE',False), (TARGET,53,b'DNS-PRIVATE',True), (TARGET,23,b'TCP-PRIVATE',False)]:
                servers.append(server(address, port, msg, udp))
            ssh = socketserver.ThreadingTCPServer(('127.0.0.1', 18081), SSH); ssh.daemon_threads = True
            threading.Thread(target=ssh.serve_forever, daemon=True).start(); servers.append(ssh)
            gateway_config = directory/'gateway.json'
            gateway_config.write_text(json.dumps({'log': {'loglevel':'none'}, 'inbounds':[{'listen':'172.16.255.254','port':10808,'protocol':'socks','settings':{'auth':'noauth','udp':True}}], 'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:18081'}}]}))
            gateway = subprocess.Popen([str(binary), 'run', '-config', str(gateway_config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); processes.append(gateway)
            for _ in range(50):
                try:
                    socket.create_connection(('172.16.255.254',10808), .1).close(); break
                except OSError: time.sleep(.1)
            base = dict(expected_netns=namespace, gateway='172.16.255.254', allow_root_owner_uid=os.stat('/').st_uid, state_dir=str(directory/'state'), xray_binary=str(binary), asset_dir=str(assets), lease_seconds=30)
            for name, extra in [('baseline',{}), ('optin',{'capture_tcp22_networks':['100.64.0.0/10']})]:
                path = directory/(name+'.json'); path.write_text(json.dumps(dict(base, **extra))); path.chmod(0o600)
            cmd('nft', '-f', '-', input=f'''table inet observer {{
 counter leaked {{ }}
 chain input {{ type filter hook input priority 0; policy accept;
  iifname "br-test" ip daddr {{ {REWRITE}, 30.0.0.2 }} counter name leaked drop
 }}
}}''')
            worker.stdin.write(json.dumps(dict({k: str(directory/(k+'.json')) for k in ('baseline','optin')}))+'\n'); worker.stdin.flush()
            output, errors = worker.communicate(timeout=70)
            (destination/'tcp22-fixture-output.jsonl').write_text(output)
            assert worker.returncode == 0, (output, errors)
            counters = json.loads(cmd('nft','-j','list','table','inet','observer').stdout)['nftables']
            assert next(x['counter']['packets'] for x in counters if 'counter' in x) == 0, counters
            result = dict(isolated_namespace_ssh=True, baseline_rewritten_blocked=True, ssh_banner_data_fin=True, connected_local_socks_exempt=True, udp_dns_rfc1918_preserved=True, expired_backend_capture_closed=True, forged_mark_closed=True, route_refresh_closed=True, raw_public_rewrite_denied=True, host_network_changed=False)
            (destination/'tcp22-result.json').write_text(json.dumps(result, indent=2)+'\n')
            print(json.dumps(result))
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                    try: process.wait(5)
                    except subprocess.TimeoutExpired: process.kill(); process.wait()
            for srv in servers: srv.shutdown(); srv.server_close()


if __name__ == '__main__':
    main()
