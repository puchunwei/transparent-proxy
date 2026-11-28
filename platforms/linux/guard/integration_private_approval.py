#!/usr/bin/python3
"""Real nft packet witnesses, exclusively in an unshared network namespace.

Rewrites a permitted private destination after OUTPUT and before POSTROUTING.
Raw SYN/ACK/data packets are deliberately untracked: approval must work without
conntrack. A final witness drops every packet, including approved packets.
No route/link is connected to the host, no backend or credential is used.
"""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import host_lock


def command(*args, data=None, check=True):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=check)


def counts():
    rows = json.loads(command('nft', '-j', 'list', 'table', 'inet', 'witness').stdout)['nftables']
    return {r['counter']['name']: r['counter']['packets'] for r in rows if 'counter' in r}


def packet(destination, mark, flags, udp=False, source='172.29.201.1'):
    def checksum(data):
        if len(data) % 2:
            data += b'\0'
        value = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
        while value >> 16:
            value = (value & 0xffff) + (value >> 16)
        return (~value) & 0xffff
    payload = b'synthetic-data' if flags == 0x18 or udp else b''
    transport = (struct.pack('!HHHH', 19222, 443, 8 + len(payload), 0) if udp else
                 struct.pack('!HHIIBBHHH', 19222, 443, 123, 456, 0x50, flags, 4096, 0, 0))
    if not udp:
        pseudo = (socket.inet_aton(source) + socket.inet_aton(destination) +
                  struct.pack('!BBH', 0, 6, len(transport) + len(payload)))
        transport = transport[:16] + struct.pack('!H', checksum(pseudo + transport + payload)) + transport[18:]
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport) + len(payload),
                         0, 0, 64, 17 if udp else 6, 0,
                         socket.inet_aton(source), socket.inet_aton(destination))
    header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        try:
            sock.sendto(header + transport + payload, (destination, 0))
        except PermissionError:
            pass  # nft DROP can return EPERM for a raw socket.


def main():
    assert os.geteuid() == 0
    namespace = os.readlink('/proc/self/ns/net')
    assert namespace != os.readlink('/proc/1/ns/net'), 'REFUSED production network'
    command('ip', 'link', 'set', 'lo', 'up')
    command('ip', 'link', 'add', 'witness-out', 'type', 'dummy')
    command('ip', 'link', 'set', 'witness-out', 'up')
    command('ip', 'addr', 'add', '172.29.201.1/24', 'dev', 'witness-out')
    command('ip', 'route', 'add', 'default', 'dev', 'witness-out')
    policy = {'proxy_ips': ['198.18.0.2'], 'proxy_port': 18443}
    host_lock.apply(policy)
    host_lock.apply(policy)
    approval = 0x6106
    witness = '''table inet witness {
 counter arrived { }
 counter already_rewritten { }
 counter rewritten { }
 counter untracked { }
 counter passed { }
 chain before { type filter hook output priority -300; policy accept;
  counter name arrived
  ip daddr 11.0.0.0/8 counter name already_rewritten
  notrack
 }
 chain rewrite { type filter hook output priority 0; policy accept;
  ip daddr 100.64.1.2 counter name rewritten ip daddr set 11.0.0.2
 }
 chain after { type filter hook postrouting priority 10; policy accept;
  ip daddr 11.0.0.2 ct state untracked counter name untracked
  counter name passed
  drop
 }
}'''
    command('nft', '-f', '-', data=witness)
    results = []
    for flags, phase in ((2, 'syn'), (16, 'ack'), (24, 'data'), (17, 'fin'), (0, 'udp')):
        for name, destination, mark, allowed in (
                ('private-rewrite', '100.64.1.2', 0, True),
                ('private-unmodified', '172.29.201.2', 0, True),
                ('public', '198.18.0.2', 0, False),
                ('relay-not-private', '11.0.0.2', 0, False),
                ('forged-approval-public', '198.18.0.2', approval, False),
                ('forged-approval-private', '100.64.1.2', approval, False)):
            before = counts()
            packet(destination, mark, flags, udp=phase == 'udp')
            after = counts()
            passed = after['passed'] > before['passed']
            assert passed == allowed, (phase, name, before, after)
            if name == 'private-rewrite':
                assert after['rewritten'] > before['rewritten'], (phase, 'missing rewrite')
                assert after['untracked'] > before['untracked'], (phase, 'conntrack dependency')
            results.append({'case': phase + ':' + name, 'allowed': passed})
    print(json.dumps({'guard': 'host',
                      'host_network_changed': False, 'apply_twice': True,
                      'cases': results, 'passed': True}, indent=2))


if __name__ == '__main__':
    main()
