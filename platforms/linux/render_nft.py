"""Generate the sole host DNS nft table; does not install it."""
import json
import re
import sys
from pathlib import Path

if __package__:
    from . import policy_dns
else:
    import policy_dns

# The last native FakeDNS pool; kept as a drop-only guard after its retirement.
PLAIN_RETIRED_NATIVE = policy_dns.RETIRED_NATIVE


BUILTIN_EXCLUDED = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4")


def render_capture(device, owner="preview", resolved=()):
    """resolved: IPv4 addresses of exclusions.hosts, looked up just before activation."""
    import ipaddress
    from core.config import validate_v2

    device = validate_v2(device)
    capture = device["capture"]
    extra = list(device.get("exclusions", {}).get("networks", []))
    for address in resolved:
        extra.append(str(ipaddress.IPv4Address(address)) + "/32")
    excluded = ", ".join(dict.fromkeys(BUILTIN_EXCLUDED + tuple(extra)))
    if not isinstance(owner, str) or not re.fullmatch("[a-zA-Z0-9_]{1,64}", owner):
        raise ValueError("Invalid nft ownership marker")
    scope = f'meta skuid != {capture["canary_uid"]} return' if capture["scope"] == "canary" else ""
    mark, bypass = capture["mark"], capture["bypass_mark"]
    return f'''table ip tproxy_capture {{
    comment "transparent-proxy-owner:{owner}"
    chain owner_{owner} {{ }}
    set active4 {{ type ipv4_addr; flags interval,timeout; timeout {capture["lease_seconds"]}s; }}
    chain capture {{
        meta mark != 0 return
        ct direction reply return
        fib daddr type local return
        ip daddr {{ {excluded} }} return
        ct status dnat return
        ct state invalid,untracked return
        meta l4proto {{ tcp, udp }} th dport 53 return
        ct mark {mark} meta l4proto {{ tcp, udp }} meta mark set {mark} return
        ct state established,related return
        meta l4proto {{ tcp, udp }} ct state new ct mark set {mark} meta mark set {mark}
    }}
    chain output {{
        type route hook output priority mangle; policy accept;
        {scope}
        ip saddr @active4 jump capture
    }}
    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
        iifname != "lo" return
        ct direction reply return
        meta mark {bypass} return
        meta mark {mark} meta l4proto {{ tcp, udp }} tproxy to 127.0.0.1:{capture["tproxy_port"]} accept
    }}
}}
'''


# Conntrack zone for the core's own resolver lookups; zone 0 holds all other traffic.
DNS_CORE_ZONE = 2
# How long a core resolver socket is remembered for its replies (longer than UDP and DNS timeouts).
CORE_SOCKET_SECONDS = 180


def render_v2(device, owner="preview"):
    from core.config import validate_v2

    device = validate_v2(device)
    if not isinstance(owner, str) or not re.fullmatch("[a-zA-Z0-9_]{1,64}", owner):
        raise ValueError("Invalid nft ownership marker")
    capture, dns, gateway = device["capture"], device.get("dns"), device.get("gateway")
    if not dns and not gateway:
        return ""
    sets, premark, divert, guard, zone_out, zone_in = [], [], [], [], [], []
    exclusions = [
        f'meta skuid {capture["exclude_uid"]} meta skgid {capture["exclude_gid"]} return',
        f'meta skuid {capture["exclude_gid"]} return',
        'meta mark != 0 return',
        'ct direction reply return',
    ]
    if dns:
        sets += [
            'set authorized_resolvers { type ipv4_addr; elements = { ' + ', '.join(dns["lease_resolvers"]) + ' }; }',
            f'set healthy_resolver {{ type ipv4_addr; flags timeout; timeout {capture["lease_seconds"]}s; }}',
        ]
        match = 'ip daddr @authorized_resolvers ip daddr @healthy_resolver meta l4proto { tcp, udp } th dport 53'
        premark.append(f'{match} ct mark set {capture["dns_ct_mark"]} meta mark set {capture["tproxy_mark"]}')
        divert.append(f'ct mark {capture["dns_ct_mark"]} {match} dnat to 127.0.0.1:{dns["port"]}')
        if dns["fallback"] == "drop":
            # An expired lease must not send an authorized DNS packet directly.
            guard.append('ip daddr @authorized_resolvers meta l4proto { tcp, udp } th dport 53 drop')
        # The core's own resolver lookups are exempt from diversion and leave an undiverted
        # conntrack entry. NAT is decided only for an entry's first packet, so another socket
        # that later reuses the same source port would inherit it and bypass the core. Keep
        # the core's lookups, and only the replies to the core's own sockets, in a separate zone.
        resolver = 'ip daddr @authorized_resolvers meta l4proto { tcp, udp } th dport 53'
        record = f'update @core_resolver_sockets {{ ip saddr . th sport }} ct zone set {DNS_CORE_ZONE}'
        sets.append('set core_resolver_sockets { type ipv4_addr . inet_service; flags dynamic,timeout; '
                    f'timeout {CORE_SOCKET_SECONDS}s; }}')
        zone_out += [
            f'meta skuid {capture["exclude_uid"]} meta skgid {capture["exclude_gid"]} {resolver} {record}',
            f'meta skuid {capture["exclude_gid"]} {resolver} {record}',
        ]
        zone_in.append('ip saddr @authorized_resolvers meta l4proto { tcp, udp } th sport 53 '
                       f'ip daddr . th dport @core_resolver_sockets ct zone set {DNS_CORE_ZONE}')
    if gateway:
        endpoints = ', '.join(f'{e["address"]} . {e["port"]}' for e in gateway["destinations"])
        sets.append('set gateway_endpoints { type ipv4_addr . inet_service; elements = { ' + endpoints + ' }; }')
        match = 'ip daddr . tcp dport @gateway_endpoints'
        premark.append(f'{match} ct mark set {capture["dns_ct_mark"]} meta mark set {capture["tproxy_mark"]}')
        divert.append(f'ct mark {capture["dns_ct_mark"]} {match} dnat to 127.0.0.1:{capture["divert_port"]}')
    def lines(rows):
        return '\n        '.join(rows)
    zones = ''
    if zone_out:
        zones = f'''chain core_zone_out {{
        type filter hook output priority raw; policy accept;
        {lines(zone_out)}
    }}
    chain core_zone_in {{
        type filter hook prerouting priority raw; policy accept;
        {lines(zone_in)}
    }}
    '''
    return f'''table ip tproxy_divert {{
    comment "transparent-proxy-owner:{owner}"
    chain owner_{owner} {{ }}
    {lines(sets)}
    {zones}chain premark {{
        type route hook output priority -158; policy accept;
        {lines(exclusions + premark)}
    }}
    chain divert {{
        type nat hook output priority -108; policy accept;
        ct direction reply return
        {lines(divert)}
    }}
    chain guard {{
        type filter hook output priority -14; policy accept;
        {lines(exclusions + guard)}
    }}
}}
'''


def render(settings):
    if 'schema_version' in settings:
        from core.config import legacy_device
        if not legacy_device(settings):
            return render_v2(settings)
    managed = policy_dns.managed_options(settings)
    if not policy_dns.unified_mode(managed):
        raise ValueError('Cannot build the unified DNS table without a unified device')
    config = policy_dns.options(settings)
    if config['internal_servers'] != [policy_dns.lease_resolver()]:
        raise ValueError('Lease and candidate must agree on the platform resolver')
    nets = ', '.join(policy_dns.RETIRED_POOLS)
    if managed.get('plain') is True:
        # No virtual data path. Every former pool, including the last native
        # /24, stays an unroutable guard so stale client caches fail closed
        # instead of reaching an unrelated host.
        nets += ', ' + PLAIN_RETIRED_NATIVE
        extra_sets = ''
        premark = ''
        divert = ''
    elif 'native_domains' in managed:
        pool = managed['native_pool']
        nets += ', ' + pool
        ports = sorted({p for permitted in managed['native_domains'].values() for p in permitted})
        match = 'ct direction original ip daddr ' + pool + ' tcp dport { ' + ', '.join(map(str,ports)) + ' }'
        extra_sets = ''
        premark = match + ' meta mark set 0x6103'
        divert = match + ' counter dnat to 127.0.0.1:19681'
    else:
        maps = [managed['fixed_hosts']]
        if 'previous_hosts' in managed:
            maps.append(managed['previous_hosts'])
        https = ', '.join(ip for mapping in maps for ip in mapping.values())
        code = 'code.' + policy_dns.profile_suffix()
        ssh = ', '.join(mapping[code] for mapping in maps)
        extra_sets = f'''    set https_hosts {{ type ipv4_addr; elements = {{ {https} }}; }}
    set ssh_hosts {{ type ipv4_addr; elements = {{ {ssh} }}; }}
'''
        premark = '''ct direction original ip daddr @ssh_hosts tcp dport 22 meta mark set 0x6103
        ct direction original ip daddr @https_hosts tcp dport 443 meta mark set 0x6103'''
        divert = '''ct direction original ip daddr @ssh_hosts tcp dport 22 counter dnat to 127.0.0.1:19681
        ct direction original ip daddr @https_hosts tcp dport 443 counter dnat to 127.0.0.1:19681'''
    return f'''table ip atlas_unified_dns {{
    set healthy_resolver {{
        type ipv4_addr
        flags timeout
        gc-interval 1s
    }}
    set virtual_nets {{
        type ipv4_addr
        flags interval
        elements = {{ {nets} }}
    }}
{extra_sets}
    chain mark_dns {{
        meta skuid 505 meta skgid 28793 counter return
        meta skuid 28793 counter return
        counter ct mark set 0x619d meta mark set 0x6103
    }}
    chain premark {{
        type route hook output priority -158; policy accept;
        ct direction original meta mark 0 ip daddr @healthy_resolver meta l4proto {{ tcp, udp }} th dport 53 jump mark_dns
        {premark}
    }}
    chain no_sidecar_loop {{
        type filter hook output priority -109; policy accept;
        meta skuid 505 meta skgid 28793 ip daddr @virtual_nets counter drop
        meta skuid 28793 ip daddr @virtual_nets counter drop
    }}
    chain divert {{
        type nat hook output priority -108; policy accept;
        ct direction original ct mark 0x619d ip daddr @healthy_resolver meta l4proto {{ tcp, udp }} th dport 53 counter dnat to 127.0.0.1:29753
        {divert}
    }}
    chain guard {{
        type filter hook output priority -14; policy accept;
        ip daddr @virtual_nets counter drop
    }}
    chain forward_guard {{
        type filter hook forward priority -14; policy accept;
        ip daddr @virtual_nets counter drop
    }}
}}
'''


if __name__ == '__main__':
    print(render(json.loads(Path(sys.argv[1]).read_text())), end='')
