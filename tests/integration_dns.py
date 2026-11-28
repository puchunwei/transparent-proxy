#!/usr/bin/env python3
"""Real Xray DNS/routing checks using synthetic services in fresh net+mount namespaces.

sudo env TPROXY_TEST_XRAY=/path/to/xray TPROXY_TEST_ASSETS=/path/to/assets \
  TPROXY_TEST_ARTIFACTS=/path/on/data-disk unshare --net --mount \
  python3 tests/integration_dns.py

--strategy UseIPv4 is a negative control: the first corporate assertion must fail.
No production configuration, credentials, host DNS or host network is changed.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time


class DNS(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, internal):
        self.internal = internal
        self.queries = []
        super().__init__((address, 53), DNSHandler)


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        end = 12
        labels = []
        while data[end]:
            size = data[end]
            labels.append(data[end + 1:end + size + 1].decode('ascii'))
            end += size + 1
        end += 1
        name = '.'.join(labels).lower()
        query_type = struct.unpack('!H', data[end:end + 2])[0]
        self.server.queries.append((name, query_type))
        if self.server.internal and name.startswith('timeout.'):
            return
        nxdomain = self.server.internal and name.startswith('nxdomain.')
        answer = query_type == 1 and not nxdomain
        header = data[:2] + struct.pack('!HHHHH', 0x8183 if nxdomain else 0x8180,
                                       1, int(answer), 0, 0)
        response = header + data[12:end + 4]
        if answer:
            ip = '11.1.1.1' if self.server.internal else '33.1.1.1'
            response += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 0, 4) + socket.inet_aton(ip)
        sock.sendto(response, self.client_address)


class TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Marker(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(32)
        self.request.sendall(self.server.marker)


def receive(sock, length):
    result = b''
    while len(result) < length:
        part = sock.recv(length - len(result))
        if not part:
            raise ConnectionError('closed before SOCKS reply')
        result += part
    return result


def connect(name):
    with socket.create_connection(('127.0.0.1', 19080), 2) as sock:
        sock.settimeout(25)
        sock.sendall(b'\x05\x01\x00')
        assert receive(sock, 2) == b'\x05\x00'
        try:
            address = b'\x01' + ipaddress.IPv4Address(name).packed
        except ipaddress.AddressValueError:
            encoded = name.encode('ascii')
            address = b'\x03' + bytes([len(encoded)]) + encoded
        sock.sendall(b'\x05\x01\x00' + address + struct.pack('!H', 18080))
        reply = receive(sock, 4)
        if reply[1] != 0:
            return b''
        if reply[3] == 1:
            receive(sock, 6)
        elif reply[3] == 4:
            receive(sock, 18)
        else:
            receive(sock, receive(sock, 1)[0] + 2)
        sock.sendall(b'probe')
        try:
            return sock.recv(32)
        except ConnectionResetError:
            return b''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--strategy', choices=['AsIs', 'UseIPv4'], default='AsIs')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('Root required inside isolated namespaces')
    for namespace in ['net', 'mnt']:
        if os.readlink('/proc/self/ns/' + namespace) == os.readlink('/proc/1/ns/' + namespace):
            raise SystemExit('REFUSED: requires isolated ' + namespace + ' namespace')
    root = Path(os.environ['TPROXY_TEST_ARTIFACTS'])
    root.mkdir(parents=True, exist_ok=True)
    company = ['domain:corp.example.test']
    policy = {'routing': {'domainStrategy': 'AsIs', 'rules': [
        {'type': 'field', 'domain': ['full:gw.test.invalid'], 'outboundTag': 'direct'},
        {'type': 'field', 'domain': company, 'outboundTag': 'direct'},
        {'type': 'field', 'ip': ['10.0.0.0/8', '100.64.0.0/10', '172.16.0.0/12', '192.168.0.0/16'],
         'outboundTag': 'direct'},
    ]}}
    run = lambda *cmd: subprocess.run(cmd, check=True, capture_output=True, text=True)
    run('ip', 'link', 'set', 'lo', 'up')
    # Every destination is confined to this namespace's loopback, no external route.
    for address in ['11.1.1.1', '30.1.1.1', '33.1.1.1', '10.1.1.1', '100.64.1.1',
                    '172.16.1.1', '192.168.1.1']:
        run('ip', 'addr', 'add', address + '/32', 'dev', 'lo')
    servers = [DNS('127.0.0.2', True), DNS('127.0.0.3', False)]
    for address, marker in [('11.1.1.1', b'INTERNAL'), ('33.1.1.1', b'PUBLIC'),
                            ('127.0.0.4', b'PROXY'), ('10.1.1.1', b'PRIVATE'),
                            ('100.64.1.1', b'PRIVATE'), ('172.16.1.1', b'PRIVATE'),
                            ('192.168.1.1', b'PRIVATE')]:
        server = TCP((address, 18080), Marker)
        server.marker = marker
        servers.append(server)
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    internal, public = servers[:2]
    with tempfile.TemporaryDirectory(dir=root, prefix='dns-') as temporary:
        directory = Path(temporary)
        resolv = directory / 'resolv.conf'
        resolv.write_text('nameserver 127.0.0.2\noptions timeout:1 attempts:1\n')
        # unshare --mount makes propagation private; enforce it before the bind mount.
        run('mount', '--make-rprivate', '/')
        run('mount', '--bind', str(resolv), '/etc/resolv.conf')
        config = {
            'log': {'loglevel': 'warning'},
            'dns': {'servers': [{'address': '127.0.0.3', 'domains': ['regexp:^.+$']}],
                    'queryStrategy': 'UseIPv4', 'disableFallback': True, 'disableCache': True},
            'inbounds': [{'listen': '127.0.0.1', 'port': 19080, 'protocol': 'socks',
                          'settings': {'auth': 'noauth'}}],
            'outbounds': [{'tag': 'AICoding', 'protocol': 'freedom',
                           'settings': {'redirect': '127.0.0.4:18080'}},
                          {'tag': 'direct', 'protocol': 'freedom',
                           'settings': {'domainStrategy': args.strategy}}],
            'routing': policy['routing'],
        }
        path = directory / 'synthetic.json'
        path.write_text(json.dumps(config))
        env = dict(os.environ, XRAY_LOCATION_ASSET=os.environ['TPROXY_TEST_ASSETS'])
        with (root / ('xray-' + args.strategy + '.log')).open('w') as log:
            process = subprocess.Popen([os.environ['TPROXY_TEST_XRAY'], 'run', '-config', str(path)],
                                       env=env, stdout=log, stderr=log)
            results = []
            try:
                for _ in range(50):
                    if process.poll() is not None:
                        raise RuntimeError('Xray exited; inspect synthetic test log')
                    try:
                        socket.create_connection(('127.0.0.1', 19080), .1).close()
                        break
                    except OSError:
                        time.sleep(.1)
                def probe(name, expected, resolver):
                    before_internal = len(internal.queries)
                    before_public = len(public.queries)
                    result = connect(name)
                    # Allow asynchronously emitted UDP queries to reach the local counter.
                    time.sleep(.03)
                    counts = (len(internal.queries) - before_internal,
                              len(public.queries) - before_public)
                    assert result == expected, (name, result, expected, counts)
                    if resolver == 'internal':
                        assert counts[0] > 0 and counts[1] == 0, (name, counts)
                    elif resolver == 'public':
                        assert counts[0] == 0 and counts[1] > 0, (name, counts)
                    else:
                        assert counts == (0, 0), (name, counts)
                    results.append({'name': name, 'marker': result.decode(),
                                    'internal_queries': counts[0], 'public_queries': counts[1]})
                for domain in company:
                    name = domain.removeprefix('domain:')
                    probe(name, b'INTERNAL', 'internal')
                    probe('probe.' + name, b'INTERNAL', 'internal')
                probe('gw.test.invalid', b'INTERNAL', 'internal')
                for name in ['nxdomain.corp.example.test', 'timeout.corp.example.test']:
                    probe(name, b'', 'internal')
                for name in ['unrelated.example', 'evilcorp.example.test',
                             'corp.example.test.attacker.example', 'child.gw.test.invalid']:
                    probe(name, b'PROXY', 'public')
                for name in ['11.1.1.1', '30.1.1.1', '33.1.1.1']:
                    probe(name, b'PROXY', None)
                for name in ['10.1.1.1', '100.64.1.1', '172.16.1.1', '192.168.1.1']:
                    probe(name, b'PRIVATE', None)
                result = {'strategy': args.strategy, 'checks': results,
                          'host_network_changed': False, 'host_dns_changed': False}
                (root / 'dns-results.json').write_text(json.dumps(result, indent=2) + '\n')
                print(json.dumps(result))
            finally:
                process.terminate()
                try:
                    process.wait(3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                (root / ('queries-' + args.strategy + '.json')).write_text(json.dumps({
                    'internal': internal.queries, 'public': public.queries}, indent=2) + '\n')
    for server in servers:
        server.shutdown()
        server.server_close()


if __name__ == '__main__':
    main()
