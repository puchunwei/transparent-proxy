#!/usr/bin/env python3
"""Real packet tests in a fresh unshare --net only; no host links or Docker.

Run: sudo unshare --net python3 guard/integration_explicit_network_lock.py
Child netns use PIDs, never /run/netns mounts. Every address/service is synthetic.
"""
import json
import os
import subprocess
import sys

import host_lock
from test_explicit_network_lock import policy


def run(*args, data=None, check=True):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=check,
                          timeout=15)


def refuse_host():
    if os.geteuid() != 0 or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
        raise RuntimeError('REFUSED host network namespace')
    links = json.loads(run('ip', '-j', 'link').stdout)
    if [v['ifname'] for v in links] != ['lo']:
        raise RuntimeError('REFUSED namespace with preexisting links')


SERVER = r'''
import socket, threading, signal

def serve(port, udp):
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
 s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',port))
 if udp:
  while True:
   data,addr=s.recvfrom(65535);s.sendto(data,addr)
 else:
  s.listen()
  def echo(c):
   with c:
    while True:
     b=c.recv(65536)
     if not b:break
     c.sendall(b)
  while True:
   c,_=s.accept();threading.Thread(target=echo,args=(c,),daemon=True).start()
for p in [53,10808,10809,18080]:
 for udp in [False,True]:threading.Thread(target=serve,args=(p,udp),daemon=True).start()
print('ready',flush=True)
signal.pause()
'''
CLIENT = r'''
import errno,json,select,socket,sys,time
address,port,udp,mark,source,source_port=sys.argv[1:];udp=int(udp)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((source,int(source_port)))
if int(mark,0):s.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,int(mark,0))
s.setblocking(False);s.connect_ex((address,int(port)))
# Read only this synthetic socket's kernel tuple. The platform can replace
# connect()'s destination. The parent restores that tuple at receiver ingress.
remote=(address,int(port))
for line in open('/proc/self/net/'+('udp' if udp else 'tcp')):
 fields=line.split()
 if len(fields)>2 and fields[1].endswith(':%04X'%int(source_port)):
  ip,p=fields[2].split(':');remote=(socket.inet_ntoa(bytes.fromhex(ip)[::-1]),int(p,16));break
print(json.dumps(remote),flush=True);sys.stdin.readline()
s.setblocking(True);s.settimeout(2)
payload=b'isolated-large-reply'*24000 if not udp else b'isolated-udp'*100
try:
 if not udp:
  if not select.select([],[s],[],2)[1]:raise TimeoutError('connect timeout')
  error=s.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR)
  if error:raise OSError(error,'connect failed')
 s.sendall(payload);data=b''
 while len(data)<len(payload):
  chunk=s.recv(65535)
  if not chunk:raise OSError('short reply')
  data+=chunk
 # The platform wraps outbound UDP in a 36-byte relay envelope; our
 # synthetic echo server echoes it verbatim. Require the complete payload.
 assert data==payload or (udp and len(data)==len(payload)+36 and data[:4]==b'\x01\x00\x00\x00' and data[36:]==payload)
 print('allowed')
except OSError as e:print('denied');print(str(e),file=sys.stderr)
finally:s.close()
'''


def raw_udp(f, ns, source, destination):
    # Raw transport bypasses the platform's per-socket relay wrapper. IPv4 UDP
    # allows a zero checksum; IP_HDRINCL lets the kernel fill the IP checksum.
    f.command(ns, 'python3', '-c', '''import socket,struct,sys
source,destination=sys.argv[1:]
payload=b'isolated-raw-witness'
header=struct.pack('!BBHHHBBH4s4s',0x45,0,28+len(payload),0,0,64,17,0,
                   socket.inet_aton(source),socket.inet_aton(destination))
with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW) as s:
 s.sendto(header+struct.pack('!HHHH',41000,18080,8+len(payload),0)+payload,(destination,0))
''', source, destination)


def mss_witness(f, native, peer, c):
    """Observe real SYN/SYN-ACK options after the production FORWARD rules."""
    run('ip', 'link', 'set', 'uplink', 'mtu', '1450')
    run('ip', 'link', 'set', 'br-native', 'mtu', '1450')
    for protected_only in (False, True):
        host_lock.apply(c, protected_only=protected_only)
        for interface in ('br-native', 'docker0'):
            if interface == 'docker0':
                run('ip', 'link', 'set', 'br-native', 'down')
                run('ip', 'link', 'set', 'br-native', 'name', 'docker0')
                run('ip', 'link', 'set', 'docker0', 'up')
            run('nft', 'delete', 'table', 'inet', 'mss_witness', check=False)
            run('nft', '-f', '-', data=f'''table inet mss_witness {{
 counter outgoing {{ }}
 counter incoming {{ }}
 chain normalize {{ type filter hook prerouting priority -350; policy accept;
  iifname "{interface}" ip saddr 172.29.202.2 tcp sport 42000 ip daddr set 198.18.0.2 tcp dport set 42001
  iifname "uplink" ip saddr 198.18.0.2 tcp sport 42000 ip daddr set 172.29.202.2 tcp dport set 42001
 }}
 chain after {{ type filter hook forward priority 5; policy accept;
  iifname "{interface}" tcp sport 42000 tcp option maxseg size 1410 counter name outgoing drop
  oifname "{interface}" tcp sport 42000 tcp option maxseg size 1410 counter name incoming drop
  tcp sport 42000 drop
 }}
}}''')
            for ns, source, destination, flags, counter in (
                    (native, '172.29.202.2', '198.18.0.2', 2, 'outgoing'),
                    (peer, '198.18.0.2', '172.29.202.2', 18, 'incoming')):
                f.command(ns, 'python3', '-c', '''import socket,struct,sys
source,destination,flags=sys.argv[1:]
def checksum(data):
 if len(data)%2:data+=bytes([0])
 value=sum(struct.unpack('!%dH'%(len(data)//2),data))
 while value>>16:value=(value&65535)+(value>>16)
 return (~value)&65535
transport=struct.pack('!HHIIBBHHH',42000,42001,123,456,0x60,int(flags),4096,0,0)+struct.pack('!BBH',2,4,1460)
pseudo=socket.inet_aton(source)+socket.inet_aton(destination)+struct.pack('!BBH',0,6,len(transport))
transport=transport[:16]+struct.pack('!H',checksum(pseudo+transport))+transport[18:]
header=struct.pack('!BBHHHBBH4s4s',0x45,0,44,0,0,64,6,0,socket.inet_aton(source),socket.inet_aton(destination))
with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW) as s:s.sendto(header+transport,(destination,0))
''', source, destination, str(flags))
                rows = json.loads(run('nft', '-j', 'list', 'table', 'inet', 'mss_witness').stdout)['nftables']
                values = {r['counter']['name']: r['counter']['packets'] for r in rows if 'counter' in r}
                assert values[counter] > 0, ('MSS must be 1410 after FORWARD', interface, counter, protected_only, values)
                f.results.append(dict(case=f'mss-{interface}-{counter}-off={protected_only}', allowed=True))
            if interface == 'docker0':
                run('ip', 'link', 'set', 'docker0', 'down')
                run('ip', 'link', 'set', 'docker0', 'name', 'br-native')
                run('ip', 'link', 'set', 'br-native', 'up')
    run('nft', 'delete', 'table', 'inet', 'mss_witness')
    run('ip', 'link', 'set', 'uplink', 'mtu', '1500')
    run('ip', 'link', 'set', 'br-native', 'mtu', '1500')
    host_lock.apply(c)


def counts():
    rows = json.loads(run('nft', '-j', 'list', 'table', 'inet', host_lock.TABLE).stdout)['nftables']
    return {r['counter']['name']: r['counter']['packets'] for r in rows if 'counter' in r}


class Fixture:
    def __init__(self):
        self.children = []
        self.results = []
        self.probe_port = 39000

    def ns(self):
        p = subprocess.Popen(['unshare', '--net', 'sleep', '300'])
        self.children.append(p)
        # Wait for unshare to finish before moving links into the new namespace.
        import time
        for _ in range(100):
            if os.readlink(f'/proc/{p.pid}/ns/net') != os.readlink('/proc/self/ns/net'):
                self.command(p, 'ip', 'link', 'set', 'lo', 'up')
                return p
            time.sleep(.01)
        raise RuntimeError('Child network namespace did not start')

    def command(self, ns, *args, **kwargs):
        return run('nsenter', '-t', str(ns.pid), '-n', *args, **kwargs)

    def link(self, name, ns, address, bridge=None):
        peer = name + '-p'
        run('ip', 'link', 'add', name, 'type', 'veth', 'peer', 'name', peer)
        run('ip', 'link', 'set', peer, 'netns', str(ns.pid))
        if bridge:
            run('ip', 'link', 'set', name, 'master', bridge)
        run('ip', 'link', 'set', name, 'up')
        self.command(ns, 'ip', 'link', 'set', peer, 'up')
        self.command(ns, 'ip', 'addr', 'add', address, 'dev', peer)
        return peer

    def server(self, ns=None):
        args = ['python3', '-u', '-c', SERVER]
        if ns:
            args = ['nsenter', '-t', str(ns.pid), '-n', *args]
        p = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
        self.children.append(p)
        assert p.stdout.readline().strip() == 'ready'
        return p

    def probe(self, label, ns, address, port, allowed, udp=False, mark=0):
        # The platform rewrites public connect() before namespace routing. Use
        # private socket aliases and rewrite to the real synthetic public tuple
        # inside this isolated sender namespace, before the host sees ingress.
        wire_address = address
        address = '127.30.10.1'
        runner = (lambda *a, **kw: self.command(ns, *a, **kw)) if ns else run
        runner('sysctl', '-qw', 'net.ipv4.conf.all.route_localnet=1')
        runner('sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=0')
        for row in json.loads(runner('ip', '-j', 'link').stdout):
            runner('sysctl', '-qw', 'net.ipv4.conf.' + row['ifname'] + '.rp_filter=0')
        runner('nft', 'delete', 'table', 'ip', 'socket_alias', check=False)
        runner('nft', '-f', '-', data=f'''table ip socket_alias {{
 chain out {{ type route hook output priority -20; policy accept;
  ip daddr {address} ip daddr set {wire_address}
 }}
 chain reply {{ type filter hook prerouting priority -320; policy accept;
  ip saddr {wire_address} ip saddr set {address}
 }}
}}''')
        routes = json.loads(runner('ip', '-j', 'addr').stdout)
        source = next(a['local'] for row in routes for a in row['addr_info']
                      if a['family'] == 'inet' and a['scope'] == 'global')
        self.probe_port += 1
        protocol = 'udp' if udp else 'tcp'
        # Platform per-socket translation is outside this test. Restore only
        # this probe's synthetic tuple before policy and socket delivery.
        run('nft', 'delete', 'table', 'ip', 'fixture_transport', check=False)
        sender_rule = (f'iifname {{ "br-ai-proxy", "br-native" }} ip saddr {source} '
                       f'{protocol} sport {self.probe_port} ip daddr set {wire_address} '
                       f'{protocol} dport set {port}') if ns else ''
        run('nft', '-f', '-', data=f'''table ip fixture_transport {{
 chain ingress {{ type filter hook prerouting priority -350; policy accept;
  {sender_rule}
  iifname "uplink" {protocol} sport {port} ip daddr set {source} {protocol} dport set {self.probe_port}
 }}
}}''')
        if not ns:
            self.command(self.peer, 'nft', 'delete', 'table', 'ip', 'host_socket_tuple', check=False)
            self.command(self.peer, 'nft', '-f', '-', data=f'''table ip host_socket_tuple {{
 chain ingress {{ type filter hook prerouting priority -350; policy accept;
  ip saddr {source} {protocol} sport {self.probe_port} ip daddr set {wire_address} {protocol} dport set {port}
 }}
}}''')
        if ns:
            runner('nft', 'flush', 'chain', 'ip', 'socket_alias', 'reply')
            runner('nft', 'add', 'rule', 'ip', 'socket_alias', 'reply', 'meta', 'l4proto', protocol, 'drop')
        args = ['python3', '-u', '-c', CLIENT, address, str(port), str(int(udp)), hex(mark), source,
                str(self.probe_port)]
        if ns:
            args = ['nsenter', '-t', str(ns.pid), '-n', *args]
        before = counts()
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             stdin=subprocess.PIPE, text=True)
        self.children.append(p)
        remote_ip, remote_port = json.loads(p.stdout.readline())
        if ns:
            runner('nft', 'flush', 'chain', 'ip', 'socket_alias', 'reply')
            runner('nft', 'add', 'rule', 'ip', 'socket_alias', 'reply',
                   protocol, 'sport', str(port), 'ip', 'daddr', 'set', source,
                   protocol, 'dport', 'set', str(self.probe_port),
                   'ip', 'saddr', 'set', remote_ip, protocol, 'sport', 'set', str(remote_port))
        stdout, stderr = p.communicate('ready\n', timeout=8)
        r = subprocess.CompletedProcess(args, p.returncode, stdout, stderr)
        result = r.stdout.strip()
        if result != ('allowed' if allowed else 'denied'):
            print(run('nft', 'list', 'ruleset').stdout, file=sys.stderr)
            print(self.command(ns, 'nft', 'list', 'ruleset').stdout if ns else '', file=sys.stderr)
            print(self.command(ns, 'cat', '/proc/net/tcp').stdout if ns else '', file=sys.stderr)
        assert result == ('allowed' if allowed else 'denied'), (label, result, r.stderr)
        if 'forged-mark' in label:
            counter = 'denied_forward' if ns else 'denied_host'
            assert counts()[counter] > before[counter], (label, 'must hit mark rejection')
        self.results.append(dict(case=label, allowed=allowed))

    def close(self):
        for p in reversed(self.children):
            p.terminate()
            p.wait(timeout=5)


def main():
    refuse_host()
    f = Fixture()
    try:
        run('ip', 'link', 'set', 'lo', 'up')
        run('sysctl', '-qw', 'net.ipv4.ip_forward=1')
        protected, native, peer = f.ns(), f.ns(), f.ns()
        f.peer = peer
        for name, address in [('br-ai-proxy', '172.29.201.1/24'),
                              ('br-native', '172.29.202.1/24')]:
            run('ip', 'link', 'add', name, 'type', 'bridge')
            run('ip', 'addr', 'add', address, 'dev', name)
            run('ip', 'link', 'set', name, 'up')
        pdev = f.link('protected', protected, '172.29.201.2/24', 'br-ai-proxy')
        f.link('native', native, '172.29.202.2/24', 'br-native')
        f.link('uplink', peer, '198.18.0.2/24')
        run('ip', 'addr', 'add', '198.18.0.1/24', 'dev', 'uplink')
        for ns, gateway in [(protected, '172.29.201.1'), (native, '172.29.202.1'),
                            (peer, '198.18.0.1')]:
            f.command(ns, 'ip', 'route', 'add', 'default', 'via', gateway)
        for address in ['203.0.113.2', '203.0.113.3', '11.0.0.2', '198.18.0.53']:
            f.command(peer, 'ip', 'addr', 'add', address+'/32', 'dev', 'lo')
            run('ip', 'route', 'add', address+'/32', 'via', '198.18.0.2')
        f.server(peer)
        host_server = f.server()
        c = policy()
        c['socks_address'] = '172.16.255.254'
        run('ip', 'addr', 'add', '172.16.255.254/32', 'dev', 'lo')
        c['protected_bridges'][0]['host_udp_ports'] = [10808]
        host_lock.apply(c)
        host_lock.apply(c)
        mss_witness(f, native, peer, c)
        # Simulate the platform rewriting every packet after FORWARD approval.
        # Undo it before reply conntrack; this is deliberately not a NAT chain.
        run('nft', '-f', '-', data='''table inet fixture_rewrite {
 counter rewritten { }
 chain forward { type filter hook forward priority 0; policy accept;
  ip daddr 203.0.113.2 counter name rewritten ip daddr set 11.0.0.2
 }
 chain reply { type filter hook prerouting priority -310; policy accept;
  iifname "uplink" ip saddr 11.0.0.2 ip saddr set 203.0.113.2
 }
}''')
        for udp in [False, True]:
            suffix = 'udp' if udp else 'tcp-large'
            f.probe('native-public-'+suffix, native, '203.0.113.3', 18080, True, udp)
            f.probe('native-rewrite-'+suffix, native, '203.0.113.2', 18080, True, udp)
            f.probe('protected-public-'+suffix, protected, '203.0.113.3', 18080, False, udp)
            f.probe('protected-forged-mark-'+suffix, protected, '203.0.113.3', 18080,
                    False, udp, 0x6110)
            f.probe('host-forged-mark-'+suffix, None, '203.0.113.3', 18080,
                    False, udp, 0x6110)
            f.probe('protected-dns-'+suffix, protected, '198.18.0.53', 53, True, udp)
            f.probe('protected-wrong-dns-address-'+suffix, protected, '203.0.113.3', 53, False, udp)
            f.probe('protected-wrong-dns-port-'+suffix, protected, '198.18.0.53', 18080,
                    False, udp)
            f.probe('protected-host-port-'+suffix, protected, '172.29.201.1',
                    10808 if udp else 10809, True, udp)
            f.probe('protected-private-socks-'+suffix, protected, '172.16.255.254', 10808, True, udp)
            f.probe('native-private-socks-denied-'+suffix, native, '172.16.255.254', 10808, False, udp)
            f.probe('protected-wrong-host-port-'+suffix, protected, '172.29.201.1',
                    18080, False, udp)
            f.probe('protected-other-host-ip-'+suffix, protected, '172.29.202.1',
                    10808 if udp else 10809, False, udp)
        # Same bridge/subnet forwarding is permitted; unrelated ingress cannot
        # borrow native classification merely by spoofing a native source CIDR.
        run('nft', '-f', '-', data='''table inet local_witness {
 counter same_bridge { }
 chain after { type filter hook forward priority 5; policy accept;
  iifname "br-ai-proxy" oifname "br-ai-proxy" ip daddr 172.29.201.3 counter name same_bridge drop
 }
}''')
        f.command(protected, 'ip', 'route', 'add', '172.29.201.3/32', 'via', '172.29.201.1')
        raw_udp(f, protected, '172.29.201.2', '172.29.201.3')
        rows = json.loads(run('nft', '-j', 'list', 'table', 'inet', 'local_witness').stdout)['nftables']
        assert next(r['counter']['packets'] for r in rows if 'counter' in r) > 0
        f.results.append(dict(case='same-bridge-subnet-forward', allowed=True))
        before = counts()['denied_forward']
        run('ip', 'route', 'add', '203.0.113.99/32', 'via', '198.18.0.2')
        run('sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=0')
        run('sysctl', '-qw', 'net.ipv4.conf.uplink.rp_filter=0')
        run('nft', 'add', 'chain', 'inet', 'local_witness', 'raw_trace', '{ type filter hook prerouting priority -400; policy accept; }')
        run('nft', 'add', 'rule', 'inet', 'local_witness', 'raw_trace',
            'iifname', 'uplink', 'ip', 'saddr', '172.29.202.99', 'meta', 'l4proto', 'udp',
            'counter', 'ip', 'daddr', 'set', '203.0.113.99')
        raw_udp(f, peer, '172.29.202.99', '203.0.113.99')
        assert counts()['denied_forward'] > before, 'Source subnet alone must not approve native forwarding'
        f.results.append(dict(case='native-source-on-unclassified-ingress', allowed=False))
        # Native source CIDR sent through protected ingress is still protected.
        f.command(protected, 'ip', 'addr', 'del', '172.29.201.2/24', 'dev', pdev)
        f.command(protected, 'ip', 'addr', 'add', '172.29.202.99/24', 'dev', pdev)
        f.command(protected, 'ip', 'route', 'add', '172.29.201.1/32', 'dev', pdev)
        f.command(protected, 'ip', 'route', 'add', 'default', 'via', '172.29.201.1')
        f.probe('protected-spoofed-source', protected, '172.29.201.1', 10809, False)
        # Proxy death never turns failed explicit use into direct public access.
        host_server.terminate(); host_server.wait(timeout=5)
        f.command(protected, 'ip', 'addr', 'add', '172.29.201.2/24', 'dev', pdev)
        f.command(protected, 'ip', 'addr', 'del', '172.29.202.99/24', 'dev', pdev)
        f.probe('proxy-dead', protected, '172.29.201.1', 10809, False)
        f.probe('proxy-dead-direct-still-denied', protected, '203.0.113.3', 18080, False)
        # OFF releases host public access but retains protected network denial.
        host_lock.apply(c, protected_only=True)
        f.probe('off-protected-still-denied', protected, '203.0.113.3', 18080, False)
        f.probe('off-native-public', native, '203.0.113.3', 18080, True)
        f.probe('off-host-public', None, '203.0.113.3', 18080, True)
        rows = json.loads(run('nft', '-j', 'list', 'table', 'inet', 'fixture_rewrite').stdout)['nftables']
        rewritten = next(r['counter']['packets'] for r in rows if 'counter' in r)
        assert rewritten > 10, 'Must rewrite data and replies, not just SYN'
        print(json.dumps(dict(passed=True, host_network_changed=False,
                              isolated_namespace=os.readlink('/proc/self/ns/net'),
                              apply_twice=True, rewritten_packets=rewritten, cases=f.results), indent=2))
    finally:
        f.close()


if __name__ == '__main__':
    main()
