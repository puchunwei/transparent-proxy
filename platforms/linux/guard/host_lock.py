#!/usr/bin/python3
"""Independent public-egress lock. Capture cleanup never removes this table."""
import argparse
import ipaddress
import json
import os
import re
from pathlib import Path
import stat
import subprocess

TABLE = 'ai_egress_lock'
MARKER = 'owner_ai_egress_lock'
HOST_PRIVATE = ['0.0.0.0/8','10.0.0.0/8',
                '100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','224.0.0.0/4','240.0.0.0/4']
FORWARD_PRIVATE = [x for x in HOST_PRIVATE if x not in ['11.0.0.0/8','30.0.0.0/8','33.0.0.0/8']]


def run(args, data=None, check=True):
    r = subprocess.run(args, input=data, text=True, capture_output=True, timeout=12)
    if check and r.returncode:
        raise RuntimeError('Command failed: '+Path(args[0]).name+'; diagnostic withheld')
    return r


def secure(path, mapped_root_uid=0):
    p = Path(path)
    for q in [p]+list(p.parents):
        st = q.lstat()
        mapped_root = q == Path('/') and st.st_uid == mapped_root_uid
        if q.is_symlink() or (st.st_uid != 0 and not mapped_root) or st.st_mode & 0o022:
            raise RuntimeError('Root-controlled configuration required')
    return p


def explicit_rules(c, dns):
    """Classify ingress before native wildcards; never trust namespace marks."""
    bridges = c.get('protected_bridges')
    patterns = c.get('native_bridge_patterns', ['docker0', 'br-*'])
    ingress = c.get('docker_http_ingress')
    http_only = (ingress is not None and 'proxy_network' in c and c['proxy_network'] is None
                 and 'socks_address' in c and c['socks_address'] is None)
    if not isinstance(bridges, list) or not (bridges or http_only):
        raise ValueError('Explicit mode requires protected bridges')
    if (not isinstance(patterns, list) or
            any(p not in ('docker0', 'br-*') for p in patterns)):
        raise ValueError('Invalid native Docker interface pattern')
    seen = set()
    private = tuple(ipaddress.IPv4Network(v) for v in
                    ('10.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16',
                     '172.16.0.0/12', '192.168.0.0/16'))
    input_rules = []
    forward_rules = ['meta mark 0x6110 counter name denied_forward drop']
    if ingress is not None:
        if not isinstance(ingress, dict) or set(ingress) != {'interface', 'subnet', 'address', 'port'}:
            raise ValueError('Invalid Docker HTTP ingress')
        interface = ingress['interface']
        address = ipaddress.IPv4Address(ingress['address'])
        subnet = ipaddress.IPv4Network(ingress['subnet'])
        port = ingress['port']
        if (not isinstance(interface, str) or not re.fullmatch(r'br-[A-Za-z0-9_.-]{1,12}', interface) or
                not any(subnet.subnet_of(n) for n in private) or address not in subnet or
                address in (subnet.network_address, subnet.broadcast_address) or
                type(port) is not int or not 1 <= port <= 65535):
            raise ValueError('Invalid Docker HTTP ingress')
        prefix = f'ip daddr {address} tcp dport {port}'
        input_rules += [f'{prefix} iifname != "{interface}" drop', f'{prefix} ip saddr != {subnet} drop']
    socks_address = c.get('socks_address')
    if socks_address:
        socks_address = ipaddress.IPv4Address(socks_address)
        if not any(socks_address in n for n in private):
            raise ValueError('Invalid private SOCKS endpoint')
    for row in bridges:
        interface = row['interface']
        subnet = ipaddress.IPv4Network(row['subnet'])
        gateway = ipaddress.IPv4Address(row['gateway'])
        if (not isinstance(interface, str) or
                not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}', interface) or
                interface in seen or gateway not in subnet or
                not any(subnet.subnet_of(n) for n in private)):
            raise ValueError('Invalid protected bridge')
        seen.add(interface)
        ingress = f'iifname "{interface}"'
        valid = f'{ingress} ip saddr {subnet}'
        # IPv6 on these IPv4-only bridges and inconsistent IPv4 sources fail
        # before conntrack, local destinations, or wildcard native allowances.
        checks = [f'{ingress} meta nfproto != ipv4 drop',
                  f'{ingress} ip saddr != {subnet} drop']
        input_rules.extend(checks)
        forward_rules.extend(checks)
        reply = f'{valid} ct direction reply ct state established,related accept'
        input_rules.append(reply)
        forward_rules.append(reply)
        for protocol in ('tcp', 'udp'):
            ports = row.get('host_' + protocol + '_ports', [])
            if (not isinstance(ports, list) or
                    any(type(p) is not int or not 1 <= p <= 65535 for p in ports)):
                raise ValueError('Invalid protected host port')
            if ports:
                values = ', '.join(str(p) for p in sorted(set(ports)))
                input_rules.append(f'{valid} ip daddr {gateway} {protocol} dport {{ {values} }} accept')
        if socks_address:
            input_rules.append(f'{valid} ip daddr {socks_address} meta l4proto {{ tcp, udp }} th dport {c.get("socks_port", 10808)} accept')
        if dns:
            exact_dns = f'{valid} ip daddr {{ {", ".join(dns)} }} meta l4proto {{ tcp, udp }} th dport 53'
            input_rules.append(exact_dns + ' accept')
            forward_rules.append(exact_dns + ' meta mark set 0x6110 accept')
        input_rules.append(f'{ingress} drop')
        forward_rules.append(f'{valid} oifname "{interface}" ip daddr {subnet} accept')
        forward_rules.append(f'{ingress} counter name denied_forward drop')
    # The native path can have a smaller effective PMTU than Docker's default
    # 1500-byte bridge. Clamp both SYN directions before native accept so the
    # endpoint never advertises segments that the routed path cannot carry.
    for pattern in sorted(set(patterns)):
        for direction in ('iifname', 'oifname'):
            forward_rules.append(f'{direction} "{pattern}" meta nfproto ipv4 tcp flags syn tcp option maxseg size set rt mtu')
        forward_rules.append(f'iifname "{pattern}" meta nfproto ipv4 meta mark set 0x6110 accept')
    return '\n  '.join(input_rules), '\n  '.join(forward_rules)


def render(c, protected_only=False):
    mode = c.get('docker_mode', 'legacy')
    if mode not in ('legacy', 'transparent', 'explicit'):
        raise ValueError('Invalid Docker mode')
    if protected_only and mode != 'explicit':
        raise ValueError('Protected-only lock requires explicit Docker mode')
    addresses = sorted({str(ipaddress.IPv4Address(v)) for v in c['proxy_ips']})
    if not addresses:
        raise ValueError('No verified upstream addresses')
    port = c['proxy_port']
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid upstream port')
    additional = c.get('additional_proxy_endpoints', [])
    if not isinstance(additional, list): raise ValueError('Invalid additional upstreams')
    pairs = []
    for row in additional:
        if not isinstance(row, dict) or set(row) != {'address', 'port'}:
            raise ValueError('Invalid additional upstream')
        if not isinstance(row['address'], str): raise ValueError('Invalid additional address')
        address = ipaddress.IPv4Address(row['address'])
        number = row['port']
        if not address.is_global or type(number) is not int or not 1 <= number <= 65535:
            raise ValueError('Unsafe additional upstream')
        pair = (str(address), number)
        if pair in pairs or pair in [(a, port) for a in addresses]:
            raise ValueError('Duplicate additional upstream')
        pairs.append(pair)
    additional_set = additional_rule = ''
    if pairs:
        elements = ', '.join(f'{address} . {number}' for address, number in sorted(pairs))
        additional_set = f'set additional_upstream_tcp4 {{ type ipv4_addr . inet_service; elements = {{ {elements} }}; }}\n '
        additional_rule = 'meta mark 0x6102 ip daddr . tcp dport @additional_upstream_tcp4 meta mark set 0x6104 accept\n  '
    dns = sorted({str(ipaddress.IPv4Address(v)) for v in c.get('dns_ips',[])})
    gateways = sorted({str(ipaddress.IPv4Address(v)) for v in c.get('gateway_ips',[])})
    source = ', '.join(str(ipaddress.IPv4Network(v)) for v in c.get('docker_subnets',[]))
    # A fixed private listener serves all explicitly registered bridges. Never
    # rely on source subnet alone: interface and destination are both required.
    socks_port=c.get('socks_port',10808)
    if type(socks_port) is not int or not 1 <= socks_port <= 65535:raise ValueError('Invalid SOCKS port')
    gate_rules=f'iifname "lo" meta l4proto {{ tcp, udp }} th dport {socks_port} accept\n'
    if c.get('socks_address'):
        from bridge import endpoint, INTERFACE, PRIVATE
        address=endpoint(c['socks_address'])
        for row in c.get('docker_bridges',[]):
            interface=row['interface']; subnet=ipaddress.IPv4Network(row['subnet'])
            gateway=ipaddress.IPv4Address(row['gateway']) if row.get('gateway') else None
            if (not isinstance(interface,str) or not INTERFACE.fullmatch(interface) or gateway is not None and gateway not in subnet or
                    not any(subnet.subnet_of(n) for n in PRIVATE)):raise ValueError('Invalid bridge')
            destinations=address+(f', {gateway}' if gateway is not None else '')
            gate_rules+=f'  iifname "{interface}" ip saddr {subnet} ip daddr {{ {destinations} }} meta l4proto {{ tcp, udp }} th dport {socks_port} accept\n'
    elif gateways and source and mode != 'explicit':
        # The legacy subnet allowance must not return when an explicit-mode
        # private endpoint is disabled; protected bridge rules remain separate.
        gate_rules+=f'  ip daddr {{ {", ".join(gateways)} }} meta l4proto {{ tcp, udp }} th dport {socks_port} ip saddr {{ {source} }} accept\n'
    gate_rules+=f'  meta l4proto {{ tcp, udp }} th dport {socks_port} drop\n'
    dns_rule = ('ip daddr { '+', '.join(dns)+' } meta l4proto { tcp, udp } th dport 53 accept') if dns else ''
    explicit_input, explicit_forward = explicit_rules(c, dns) if mode == 'explicit' else ('', '')
    if explicit_input:
        gate_rules = explicit_input + '\n  ' + gate_rules
    output_reject = 'meta mark 0x6110 counter name denied_host drop\n  ' if mode == 'explicit' else ''
    post_approval = 'meta mark 0x6110 accept\n  ' if mode == 'explicit' else ''
    forward_prefix = explicit_forward + '\n  ' if explicit_forward else ''
    management = []
    for endpoint in c.get('management_tcp', []):
        address = str(ipaddress.IPv4Address(endpoint['address']))
        endpoint_port = endpoint['port']
        if type(endpoint_port) is not int or not 1 <= endpoint_port <= 65535:
            raise ValueError('Invalid management port')
        management.append(address+' . '+str(endpoint_port))
    management_set = ('set management_tcp4 { type ipv4_addr . inet_service; elements = { '+', '.join(sorted(set(management)))+' }; }') if management else ''
    management_rule = 'ip daddr . tcp dport @management_tcp4 meta mark set 0x6105 accept' if management else ''
    # Private OUTPUT needs the same per-packet approval as the exact upstream
    # and management paths: a platform may rewrite even ACK/data destinations.
    # Reject a pre-set approval at OUTPUT; issue it only for the existing policy.
    # FORWARD does not trust approval marks supplied by another namespace.
    host_hooks = f''' chain output {{ type filter hook output priority -10; policy accept;
  {output_reject}meta mark 0x6104 counter name denied_host drop
  meta mark 0x6105 counter name denied_host drop
  meta mark 0x6106 counter name denied_host drop
  {management_rule}
  ct direction reply accept
  ip daddr {{ {', '.join(HOST_PRIVATE)} }} meta mark set 0x6106 accept
  ip6 daddr {{ ::1, fc00::/7, fe80::/10, ff00::/8 }} accept
  meta mark 0x6101 accept
  meta mark 0x6102 ip daddr @upstream4 tcp dport {port} meta mark set 0x6104 accept
  {additional_rule}meta mark 0x6103 accept
  counter name denied_host drop
 }}
 chain postrouting {{ type filter hook postrouting priority -10; policy accept;
  {post_approval}ct direction reply accept
  ip daddr {{ {', '.join(HOST_PRIVATE)} }} accept
  ip6 daddr {{ ::1, fc00::/7, fe80::/10, ff00::/8 }} accept
  meta mark 0x6101 oifname "lo" accept
  meta mark 0x6104 accept
  meta mark 0x6105 accept
  meta mark 0x6106 accept
  meta mark 0x6103 accept
  counter name denied_host drop
 }}
'''
    if protected_only:
        host_hooks = ''' chain output { type filter hook output priority -10; policy accept;
  meta mark 0x6110 counter name denied_host drop
 }
 chain postrouting { type filter hook postrouting priority -10; policy accept; }
'''
    return f'''table inet {TABLE} {{
 comment "ai-egress-lock:v1"
 chain {MARKER} {{ }}
 set upstream4 {{ type ipv4_addr; elements = {{ {', '.join(addresses)} }}; }}
 {additional_set}{management_set}
 counter denied_host {{ }}
 counter denied_forward {{ }}
 chain input {{ type filter hook input priority -10; policy accept;
  {gate_rules}
 }}
{host_hooks} chain forward {{ type filter hook forward priority -10; policy accept;
  {forward_prefix}ct direction reply accept
  ip daddr {{ {', '.join(FORWARD_PRIVATE)} }} accept
  ip6 daddr {{ ::1, fc00::/7, fe80::/10, ff00::/8 }} accept
  {dns_rule}
  counter name denied_forward drop
 }}
}}'''


def existing():
    r = run(['/usr/sbin/nft','-j','list','table','inet',TABLE],check=False)
    if not r.returncode:
        data=json.loads(r.stdout)['nftables']
        if not any(v.get('chain',{}).get('name') == MARKER for v in data):
            raise RuntimeError('Foreign egress table; refusing overwrite')
        return data
    if r.returncode == 1 and 'No such file' in r.stderr:
        return None
    raise RuntimeError('Cannot establish egress-table absence')


def apply(c, protected_only=False):
    old = existing()
    text = ('delete table inet '+TABLE+'\n' if old else '')+render(c, protected_only=protected_only)
    run(['/usr/sbin/nft','-c','-f','-'],text)
    run(['/usr/sbin/nft','-f','-'],text)


def main():
    p=argparse.ArgumentParser();p.add_argument('--config',default='/etc/transparent-proxy/settings.json')
    p.add_argument('--protected-only', action='store_true')
    p.add_argument('action',choices=['render','apply','status','remove']);args=p.parse_args()
    if args.protected_only and args.action not in ('render', 'apply'):
        p.error('--protected-only requires render or apply')
    if os.geteuid()!=0:
        raise RuntimeError('Requires root')
    full=json.loads(Path(args.config).read_text())
    secure(args.config, full.get('allow_root_owner_uid',0))
    c=full['host_lock']
    if args.action=='render':print(render(c, protected_only=args.protected_only))
    elif args.action=='apply':
        apply(c, protected_only=args.protected_only)
        print(json.dumps({'public_egress_locked':not args.protected_only,
                          'protected_networks_locked':c.get('docker_mode') == 'explicit'}))
    elif args.action=='remove':
        if existing():run(['/usr/sbin/nft','delete','table','inet',TABLE])
        print(json.dumps({'public_egress_locked':False}))
    else:print(json.dumps({'public_egress_locked':existing() is not None}))


if __name__=='__main__':main()
