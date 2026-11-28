#!/usr/bin/python3
"""Synthetic hook witnesses under unshare --net; refuses the production netns.

No host link, global route, real upstream, credential or service is touched.
Verifies the platform rewrite preserves the original TCP tuple AND that the
approved tuple actually passes both guard hooks, alongside denial cases.
"""
import json
import os
import socket
import subprocess

import host_lock


def run(*args, **kwargs):
    r = subprocess.run(args, text=True, capture_output=True, **kwargs)
    if r.returncode:
        raise RuntimeError(r.stderr)
    return r.stdout


def counts(table):
    rows = json.loads(run('nft', '-j', 'list', 'table', 'inet', table))['nftables']
    return {r['counter']['name']: r['counter']['packets'] for r in rows if 'counter' in r}


def probe(address, port, mark, udp=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
    s.setblocking(False)
    try:
        if udp:
            s.sendto(b'synthetic', (address, port))
        else:
            s.connect_ex((address, port))
    except OSError:
        pass
    finally:
        s.close()


def main():
    assert os.geteuid() == 0, 'Requires isolated root'
    namespace = os.readlink('/proc/self/ns/net')
    assert namespace != os.readlink('/proc/1/ns/net'), 'REFUSED production network'
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'link', 'add', 'guard-out', 'type', 'veth', 'peer', 'name', 'guard-peer')
    for device in ('guard-out', 'guard-peer'):
        run('ip', 'link', 'set', device, 'up')
    run('ip', 'addr', 'add', '172.29.201.1/24', 'dev', 'guard-out')
    run('ip', 'route', 'add', 'default', 'dev', 'guard-out')
    for address in ('198.18.0.2', '198.18.0.3', '1.1.1.2', '1.1.1.3'):
        run('ip', 'neigh', 'add', address, 'lladdr', '02:00:00:00:61:01',
            'nud', 'permanent', 'dev', 'guard-out')
    settings = dict(proxy_ips=['198.18.0.2'], proxy_port=18443,
                    additional_proxy_endpoints=[{'address': '1.1.1.2', 'port': 443}],
                    management_tcp=[{'address':'198.18.0.9','port':443}])
    host_lock.apply(settings)
    host_lock.apply(settings)
    run('nft', '-f', '-', input='''table inet witness {
 counter output_exact { }
 counter post_before { }
 counter post_packet_exact { }
 counter post_original_exact { }
 counter post_after { }
 chain output { type filter hook output priority -15; policy accept;
  ip daddr 198.18.0.2 tcp dport 18443 counter name output_exact
 }
 chain post_before { type filter hook postrouting priority -15; policy accept;
  meta nfproto ipv4 meta l4proto { tcp, udp } counter name post_before
  ip daddr 198.18.0.2 tcp dport 18443 counter name post_packet_exact
  meta l4proto tcp ct original ip daddr 198.18.0.2 ct original proto-dst 18443 counter name post_original_exact
 }
 chain post_after { type filter hook postrouting priority 0; policy accept;
  meta nfproto ipv4 meta l4proto { tcp, udp } counter name post_after
  # Never deliver even the permitted synthetic packet outside the witness.
  drop
 }
}''')
    results = []
    cases = [('approved-tuple', '198.18.0.2', 18443, 0x6102, False, True),
             ('additional-approved', '1.1.1.2', 443, 0x6102, False, True),
             ('additional-wrong-ip', '1.1.1.3', 443, 0x6102, False, False),
             ('additional-cross-port', '1.1.1.2', 18443, 0x6102, False, False),
             ('primary-cross-port', '198.18.0.2', 443, 0x6102, False, False),
             ('additional-udp-denied', '1.1.1.2', 443, 0x6102, True, False),
             ('additional-forged-approval', '1.1.1.2', 443, 0x6104, False, False),
             ('residential-direct-denied', '9.9.9.9', 23147, 0x6102, False, False),
             ('wrong-ip', '198.18.0.3', 18443, 0x6102, False, False),
             ('wrong-port', '198.18.0.2', 18444, 0x6102, False, False),
             ('wrong-mark', '198.18.0.2', 18443, 0x6202, False, False),
             ('forged-approved-mark', '198.18.0.2', 18443, 0x6104, False, False),
             ('management-approved', '198.18.0.9', 443, 0, False, True),
             ('management-wrong-port', '198.18.0.9', 80, 0, False, False),
             ('management-wrong-ip', '198.18.0.10', 443, 0, False, False),
             ('forged-management-mark', '198.18.0.10', 443, 0x6105, False, False),
             ('unmarked', '198.18.0.2', 18443, 0, False, False),
             ('wrong-transport', '198.18.0.2', 18443, 0x6102, True, False),
             ('capture-mark-without-route', '198.18.0.2', 18443, 0x6101, False, False),
             ('rewritten-public-not-private-11', '11.0.0.2', 18443, 0x6102, False, False),
             ('rewritten-public-not-private-30', '30.0.0.2', 18443, 0x6102, False, False),
             ('rewritten-public-not-private-33', '33.0.0.2', 18443, 0x6102, False, False)]
    for name, address, port, mark, udp, allowed in cases:
        before = counts('witness')
        denied = counts(host_lock.TABLE)['denied_host']
        probe(address, port, mark, udp)
        after = counts('witness')
        passed = after['post_after'] > before['post_after']
        assert passed == allowed, (name, before, after)
        if not allowed:
            assert counts(host_lock.TABLE)['denied_host'] > denied, name
        if name == 'approved-tuple':
            assert after['post_before'] > before['post_before']
            assert after['post_original_exact'] > before['post_original_exact']
            assert after['post_packet_exact'] == before['post_packet_exact'], 'Expected actual platform rewrite'
        results.append(dict(case=name, allowed_by_guard=passed))
    print(json.dumps(dict(namespace=namespace, host_network_changed=False,
                          platform_rewrite_observed=True, original_tuple_preserved=True,
                          apply_twice=True, cases=results, passed=True), indent=2))


if __name__ == '__main__':
    main()
