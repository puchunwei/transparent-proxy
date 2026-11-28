#!/usr/bin/env python3
"""Synthetic DNS relay proof in fresh net+mount namespaces, never host networking.

sudo env TPROXY_TEST_XRAY=/path/xray TPROXY_TEST_ASSETS=/path/assets \
  TPROXY_TEST_ARTIFACTS=/data/evidence unshare --net --mount --fork \
  python3 host/integration_policy_dns.py
"""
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

import controller


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=True, timeout=15)


def exact(sock, size):
    data = b''
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError('truncated DNS transport')
        data += part
    return data


def question(data):
    index = 12; labels = []
    while data[index]:
        size = data[index]; index += 1
        labels.append(data[index:index + size].decode('ascii')); index += size
    end = index + 5
    return '.'.join(labels).lower(), struct.unpack('!H', data[index + 1:index + 3])[0], end


def response(data, server):
    name, qtype, end = question(data)
    server.queries.append((name, qtype))
    if name.startswith('silent.'):
        return None
    nxdomain = name.startswith('missing.')
    count = 0 if nxdomain else 1
    answer = data[:2] + struct.pack('!HHHHH', 0x8183 if nxdomain else 0x8180, 1, count, 0, 0) + data[12:end]
    if count:
        if qtype == 1:
            address = '10.2.3.4' if server.internal else '88.1.2.3'
            if name.startswith('poison.'):
                address = '100.64.2.1'
            payload = socket.inet_aton(address)
        elif qtype == 28:
            payload = socket.inet_pton(socket.AF_INET6, '2001:db8::1')
        elif qtype == 16:
            payload = b'\x08INTERNAL'
        elif qtype == 33:
            payload = struct.pack('!HHH', 0, 0, 443) + b'\x03srv\x07example\x00'
        elif qtype in (64, 65):
            payload = struct.pack('!H', 1) + b'\x00'
        else:
            payload = b'\x03srv\x07example\x00'
        answer += b'\xc0\x0c' + struct.pack('!HHIH', qtype, 1, 0, len(payload)) + payload
    return answer


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        answer = response(data, self.server)
        if answer is not None:
            sock.sendto(answer, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            while True:
                data = exact(self.request, struct.unpack('!H', exact(self.request, 2))[0])
                answer = response(data, self.server)
                if answer is not None:
                    self.request.sendall(struct.pack('!H', len(answer)) + answer)
        except (OSError, ConnectionError):
            pass


class UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def query(name, qtype=1, tcp=False, via_socks=False, timeout=3):
    payload = struct.pack('!HHHHHH', 0x3141, 0x100, 1, 0, 0, 0)
    payload += b''.join(bytes([len(part)]) + part.encode() for part in name.split('.'))
    payload += b'\x00' + struct.pack('!HH', qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            if tcp:
                sock.connect(('127.0.0.1', 19081 if via_socks else 1053))
                if via_socks:
                    sock.sendall(b'\x05\x01\x00'); assert exact(sock, 2) == b'\x05\x00'
                    sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton('172.16.234.1') + struct.pack('!H', 1053))
                    header = exact(sock, 4); assert header[1] == 0
                    exact(sock, 6 if header[3] == 1 else 18)
                sock.sendall(struct.pack('!H', len(payload)) + payload)
                result = exact(sock, struct.unpack('!H', exact(sock, 2))[0])
            else:
                sock.sendto(payload, ('127.0.0.1', 1053)); result = sock.recv(4096)
        except socket.timeout:
            return None
    assert result[:2] == payload[:2]
    return result


def main():
    assert os.geteuid() == 0
    for namespace in ('net', 'mnt'):
        assert os.readlink('/proc/self/ns/' + namespace) != os.readlink('/proc/1/ns/' + namespace), 'REFUSED host namespace'
    root = Path(os.environ['TPROXY_TEST_ARTIFACTS']); root.mkdir(parents=True, exist_ok=True)
    binary = os.environ['TPROXY_TEST_XRAY']
    env = dict(os.environ, XRAY_LOCATION_ASSET=os.environ['TPROXY_TEST_ASSETS'])
    run('ip', 'link', 'set', 'lo', 'up')
    for address in ('10.76.45.53', '172.16.234.1', '1.1.1.1'):
        run('ip', 'addr', 'add', address + '/32', 'dev', 'lo')
    assert not json.loads(run('ip', '-j', 'route', 'show', 'default').stdout)
    run('nft', '-f', '-', data='''table inet witness {
 counter internal_marked { }
 counter public_direct { }
 counter proxy_tunnel { }
 chain out { type filter hook output priority -10; policy accept;
  ip daddr 10.76.45.53 meta l4proto { tcp, udp } th dport 53 meta mark 0x6103 counter name internal_marked
  ip daddr 1.1.1.1 meta l4proto { tcp, udp } th dport 53 meta mark 0x6103 counter name public_direct
  ip daddr 127.0.0.9 meta l4proto { tcp, udp } th dport 19080 meta mark 0x6102 counter name proxy_tunnel
 }
}''')
    servers = []
    for address, internal in (('10.76.45.53', True), ('1.1.1.1', False)):
        queries = []
        for cls, handler in ((UDPServer, UDPHandler), (TCPServer, TCPHandler)):
            server = cls((address, 53), handler); server.internal = internal; server.queries = queries
            threading.Thread(target=server.serve_forever, daemon=True).start(); servers.append(server)
    internal, public = servers[0].queries, servers[2].queries
    source = {'inbounds': [{'tag': 'synthetic-socks', 'listen': '127.0.0.1', 'port': 19081,
                           'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': True}}],
              'outbounds': [{'tag': 'proxy', 'protocol': 'socks', 'settings': {
                  'servers': [{'address': '127.0.0.9', 'port': 19080}]}},
                  {'tag': 'direct', 'protocol': 'freedom', 'settings': {'domainStrategy': 'AsIs'}}],
              'routing': {'domainStrategy': 'IPIfNonMatch', 'rules': [
                  {'type': 'field', 'domain': ['domain:company.test', 'full:cdn.test'], 'outboundTag': 'direct'}]}}
    settings = {'preserve_source_inbounds': True, 'policy_dns': {
        'port': 1053, 'listen_addresses': ['127.0.0.1', '172.16.234.1'],
        'internal_servers': ['10.76.45.53'], 'public_server': '1.1.1.1',
        'bootstrap_domains': ['domain:cluster.local']}}
    config = controller.render_config(source, settings)
    proxy = {'log': {'loglevel': 'warning'}, 'inbounds': [{
        'listen': '127.0.0.9', 'port': 19080, 'protocol': 'socks',
        'settings': {'auth': 'noauth', 'udp': True, 'ip': '127.0.0.9'}}],
        'outbounds': [{'protocol': 'freedom'}]}
    results = []; processes = []; logs = []
    try:
        with tempfile.TemporaryDirectory(dir=root, prefix='synthetic-') as directory:
            for name, value in (('proxy', proxy), ('host', config)):
                path = Path(directory) / (name + '.json'); path.write_text(json.dumps(value))
                subprocess.run([binary, 'run', '-test', '-config', str(path)], env=env, check=True, capture_output=True, timeout=15)
                log = (root / (name + '.log')).open('w'); logs.append(log)
                process = subprocess.Popen([binary, 'run', '-config', str(path)], env=env, stdout=log, stderr=log)
                processes.append(process)
            for _ in range(60):
                assert all(process.poll() is None for process in processes), 'synthetic core exited'
                try:
                    socket.create_connection(('127.0.0.1', 1053), .1).close(); break
                except OSError:
                    time.sleep(.1)
            else:
                raise AssertionError('synthetic DNS did not listen')

            def probe(name, qtype, tcp, target, expected, via_socks=False):
                before = len(internal), len(public)
                result = query(name, qtype, tcp, via_socks)
                counts = len(internal) - before[0], len(public) - before[1]
                if target == 'none':
                    assert counts == (0, 0), (name, qtype, counts)
                else:
                    assert (counts[0] > 0 and counts[1] == 0) if target == 'internal' else (counts[0] == 0 and counts[1] > 0), (name, qtype, counts)
                if expected is None:
                    assert result is None or struct.unpack('!H', result[6:8])[0] == 0, (name, 'unexpected answer')
                else:
                    assert result is not None, (name, qtype, 'no reply')
                    flags, _, count, _, _ = struct.unpack('!HHHHH', result[2:12])
                    if expected == 'nxdomain':
                        assert flags & 15 == 3 and count == 0, (name, flags, count)
                    elif expected == 'empty-noerror':
                        assert flags & 15 == 0 and count == 0, (name, flags, count)
                        assert question(result)[1] == qtype, (name, 'question type changed')
                    elif qtype == 1:
                        assert count == 1 and socket.inet_ntoa(result[-4:]) == expected, (name, count, result.hex())
                    else:
                        assert count == 1 and flags & 15 == 0, (name, qtype, flags, count)
                results.append(dict(name=name, qtype=qtype, transport='tcp' if tcp else 'udp',
                                    via_socks=via_socks, resolver=target, passed=True))

            for tcp in (False, True):
                suffix = 'tcp' if tcp else 'udp'
                probe(suffix + '.company.test', 1, tcp, 'internal', '10.2.3.4')
                probe(suffix + '.public.test', 1, tcp, 'public', '88.1.2.3')
                # This deployment is IPv4-only. UseIPv4 answers AAAA locally
                # with empty NOERROR; it does not send AAAA queries overseas.
                probe('aaaa.' + suffix + '.company.test', 28, tcp, 'none', 'empty-noerror')
                probe('aaaa.' + suffix + '.public.test', 28, tcp, 'none', 'empty-noerror')
                probe(suffix + '.evilcompany.test', 1, tcp, 'public', '88.1.2.3')
                probe(suffix + '.company.test.attacker.test', 1, tcp, 'public', '88.1.2.3')
                probe('missing.' + suffix + '.company.test', 1, tcp, 'internal', 'nxdomain')
                probe('poison.' + suffix + '.public.test', 1, tcp, 'public', None)
                for qtype in (16, 33, 64, 65):
                    # Even non-IP queries originally directed to the public side
                    # are confined to the fixed internal fallback, preserving
                    # internal DNS record semantics rather than dropping them.
                    probe(str(qtype) + '.' + suffix + '.company.test', qtype, tcp, 'internal', 'answer')
                    probe(str(qtype) + '.' + suffix + '.public.test', qtype, tcp, 'internal', 'answer')
            probe('socks.company.test', 1, True, 'internal', '10.2.3.4', via_socks=True)
            probe('socks.public.test', 1, True, 'public', '88.1.2.3', via_socks=True)
            probe('silent.company.test', 1, False, 'internal', None)
            # A broken proxy cannot silently send public A queries to internal DNS.
            processes[0].terminate(); processes[0].wait(3)
            before = len(internal), len(public)
            assert query('down.public.test', 1) is None
            assert len(internal) == before[0] and len(public) == before[1]
            results.append(dict(name='proxy-down-no-direct-fallback', passed=True))
            rows = json.loads(run('nft', '-j', 'list', 'table', 'inet', 'witness').stdout)['nftables']
            counters = {row['counter']['name']: row['counter']['packets'] for row in rows if 'counter' in row}
            assert counters['internal_marked'] > 0 and counters['proxy_tunnel'] > 0
            assert counters['public_direct'] == 0, counters
            report = dict(passed=True, host_network_changed=False, host_dns_changed=False,
                          checks=results, counters=counters, non_ip_policy='fixed-internal-resolver',
                          aaaa_policy='UseIPv4: empty-NOERROR-without-upstream-query')
            (root / 'policy-dns-results.json').write_text(json.dumps(report, indent=2) + '\n')
            print(json.dumps(report))
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try: process.wait(3)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
        for log in logs: log.close()
        for server in servers: server.shutdown(); server.server_close()


if __name__ == '__main__':
    main()
