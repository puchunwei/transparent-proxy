"""Derive host DNS from the authoritative business policy.

This renderer does not read resolver files or change OS DNS. Its one reading of
live state is route_source(), used only when a device leaves dns.sources empty
to ask for the address a pod rebuild keeps changing; a device that pins its
senders renders as a pure function of its files.
Xray 26.3 DNS handles A/AAAA by name; other RR types are deliberately forwarded
to the fixed internal resolver to retain corporate TXT/SRV/HTTPS compatibility.
"""
import copy
import ipaddress
import os
import re
import socket

PREFIX = 'policy-dns'
QUERY_TAG = 'policy-dns-query'
OUT_TAG = 'policy-dns-out'
PRIVATE = tuple(ipaddress.ip_network(value) for value in (
    '127.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16',
    '172.16.0.0/12', '192.168.0.0/16'))
OPTIONS = {'port', 'listen_addresses', 'internal_servers', 'public_server', 'bootstrap_domains'}
MANAGED_OPTIONS = OPTIONS - {'port', 'listen_addresses'}
MANAGED_IN = PREFIX + '-managed'
MANAGED_OUT = MANAGED_IN + '-out'
CLOSED_OUT = PREFIX + '-closed'
SHORT_NAMES = ('kubernetes.default', 'kubernetes.default.svc')
FIXED_IN = PREFIX + '-fixed-data'
NATIVE_IN = PREFIX + '-native-data'
RETIRED_POOLS = ('198.18.42.0/26', '198.18.43.0/26', '198.18.44.0/26')
RETIRED_NATIVE = '198.18.45.0/24'
FAKE_BLOCK_OUT = PREFIX + '-fake-unmapped'
def profile_value(key):
    # Elevated renderers must not inherit the invoking user's profile.
    if (os.getuid() != os.geteuid() or os.getgid() != os.getegid()
            or os.geteuid() == 0 and any(k in os.environ for k in ('SUDO_UID', 'PKEXEC_UID', 'DOAS_USER'))):
        return None
    return os.environ.get(key)


def lease_resolver():
    value = profile_value('TPROXY_V1_RESOLVER')
    if value:
        address = ipaddress.IPv4Address(value)
        ranges = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
        if any(address in ipaddress.IPv4Network(net) for net in ranges):
            return str(address)
    return None


def profile_suffix():
    suffix = profile_value('TPROXY_V1_SUFFIX') or ''
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if ('.' not in suffix or len(suffix) > 245 or suffix.rsplit('.', 1)[-1].isdigit()
            or any(not re.fullmatch(label, part) for part in suffix.split('.'))):
        raise ValueError('An independent v1 fixed-domain profile is required')
    return suffix


def fixed_hosts():
    suffix = profile_suffix()
    return {name + '.' + suffix: '198.18.44.' + str(index)
            for index, name in enumerate(('code', 'cli-hub', 'aone', 'ata'), 11)}


def ipv4(value, private):
    if not isinstance(value, str):
        raise ValueError('Invalid DNS address')
    address = ipaddress.IPv4Address(value)
    if any(address in network for network in PRIVATE) != private:
        raise ValueError('Unsafe DNS address scope')
    if address.is_multicast or address.is_unspecified or address.is_reserved:
        raise ValueError('Unsafe DNS address')
    return str(address)


def options(settings):
    if 'policy_dns' not in settings:
        return None
    value = settings['policy_dns']
    if not isinstance(value, dict):
        raise ValueError('Invalid host DNS options')
    if set(value) == MANAGED_OPTIONS:
        managed = managed_options(settings)
        if managed is None or managed.get('legacy_compat') is not False:
            raise ValueError('Managed-only DNS requires legacy compatibility disabled')
    elif set(value) != OPTIONS:
        raise ValueError('Invalid host DNS options')
    value = copy.deepcopy(value)
    if 'port' in value and (type(value['port']) is not int or not 1 <= value['port'] <= 65535):
        raise ValueError('Invalid host DNS port')
    for name in ('listen_addresses', 'internal_servers'):
        if name not in value:
            continue
        addresses = value[name]
        if not isinstance(addresses, list) or not addresses:
            raise ValueError('Missing host DNS addresses')
        value[name] = [ipv4(address, private=True) for address in addresses]
        if len(set(value[name])) != len(value[name]):
            raise ValueError('Duplicate host DNS address')
    value['public_server'] = ipv4(value['public_server'], private=False)
    domains = value['bootstrap_domains']
    if not isinstance(domains, list) or any(not valid_exact_selector(domain) for domain in domains):
        raise ValueError('Invalid DNS bootstrap selectors')
    return value


def valid_exact_selector(value):
    return (isinstance(value, str) and
            re.fullmatch(r'(?:domain|full):[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?', value) is not None)


def reject_reserved(source):
    for name in ('inbounds', 'outbounds'):
        rows = source.get(name, [])
        if not isinstance(rows, list):
            raise ValueError('Invalid source listeners or outbounds')
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError('Invalid source listener or outbound')
            if str(row.get('tag', '')).startswith(PREFIX):
                raise ValueError('Reserved host DNS tag')
    for rule in source.get('routing', {}).get('rules', []):
        names = [rule.get('outboundTag', '')] + rule.get('inboundTag', [])
        if any(str(name).startswith(PREFIX) for name in names):
            raise ValueError('Reserved host DNS routing reference')


def domains(source, config):
    selectors = []
    routing = source.get('routing')
    if not isinstance(routing, dict) or not isinstance(routing.get('rules'), list):
        raise ValueError('Missing authoritative routing policy')
    for rule in routing['rules']:
        if not isinstance(rule, dict):
            raise ValueError('Invalid routing rule')
        if rule.get('outboundTag') != 'direct' or not rule.get('domain'):
            continue
        if set(rule) - {'type', 'domain', 'outboundTag'}:
            raise ValueError('Direct DNS selectors require unconditional domain rules')
        values = rule['domain']
        if not isinstance(values, list) or any(not valid_exact_selector(value) for value in values):
            # Exact and suffix selectors match the installed corporate policy;
            # never broaden an unsupported regex/geosite/conditional rule silently.
            raise ValueError('Unsupported direct DNS domain selectors')
        selectors.extend(values)
    selectors.extend(config['bootstrap_domains'])
    for outbound in source['outbounds']:
        settings = outbound.get('settings', {})
        peers = settings.get('vnext', []) + settings.get('servers', [])
        if settings.get('address'):
            peers = peers + [{'address': settings['address']}]
        for peer in peers:
            address = peer.get('address')
            if not address:
                continue
            try:
                ipaddress.ip_address(address)
            except ValueError:
                selector = 'full:' + address.lower().rstrip('.')
                if not valid_exact_selector(selector):
                    raise ValueError('Invalid upstream bootstrap domain')
                selectors.append(selector)
    if not selectors:
        raise ValueError('No authoritative internal DNS selectors')
    return list(dict.fromkeys(selectors))


def inbounds(settings):
    config = options(settings)
    if config is None:
        return []
    managed = managed_options(settings)
    rows = [{'tag': PREFIX + '-' + str(index), 'listen': address,
             'port': config['port'], 'protocol': 'dokodemo-door',
             'settings': {'address': config['internal_servers'][0], 'port': 53, 'network': 'tcp,udp'}}
            for index, address in enumerate(config.get('listen_addresses', []))
            if managed is None or managed.get('legacy_compat', True)]
    if managed is not None:
        native = 'native_domains' in managed
        unified = unified_mode(managed)
        rows.append({'tag': MANAGED_IN, 'listen': '127.0.0.1', 'port': managed['port'],
                     'protocol': 'dokodemo-door',
                     'settings': {'address': config['internal_servers'][0] if unified else '127.0.0.1',
                                  'port': 53 if unified else 19654, 'network': 'tcp,udp'}})
        if unified and not managed.get('plain'):
            rows.append({'tag': NATIVE_IN if native else FIXED_IN, 'listen': '127.0.0.1', 'port': 19681,
                         'protocol': 'dokodemo-door', 'settings': {'network': 'tcp', 'followRedirect': True},
                         'streamSettings': {'sockopt': {'tproxy': 'redirect'}}})
            if native:
                rows[-1]['sniffing'] = {'enabled': True, 'metadataOnly': True, 'routeOnly': False,
                                        'destOverride': ['fakedns']}
    return rows


def unified_mode(managed):
    """Single-Xray DNS forms: plain (no virtual addresses), native FakeDNS or fixed hosts."""
    return isinstance(managed, dict) and bool(
        managed.get('plain') is True or 'native_domains' in managed or 'fixed_hosts' in managed)


def managed_options(settings):
    if 'managed_dns' not in settings:
        return None
    value = settings['managed_dns']
    if not isinstance(value, dict):
        raise ValueError('Invalid managed DNS options')
    plain = 'plain' in value
    native = 'native_pool' in value or 'native_domains' in value
    required = {'port', 'source', 'local_domains'}
    if plain:
        # Plain unified DNS: every answer is a real address. No FakeDNS pool,
        # no 19681 data entry, no port grants and no virtual host mappings.
        if (not required | {'plain', 'legacy_compat'} <= set(value) <= required | {'plain', 'legacy_compat', 'fake_pool', 'search_suffixes'}
                or value['plain'] is not True or value['legacy_compat'] is not False):
            raise ValueError('Plain DNS cannot be combined with virtual mappings')
        if 'search_suffixes' in value:
            label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
            suffixes = value['search_suffixes']
            if ('fake_pool' not in value or not isinstance(suffixes, list) or not 1 <= len(suffixes) <= 8
                    or len(set(suffixes)) != len(suffixes) or any(
                    not isinstance(x, str) or '.' not in x or any(not re.fullmatch(label, y) for y in x.split('.'))
                    for x in suffixes)):
                raise ValueError('Invalid resolver search suffixes')
        if 'fake_pool' in value:
            pool = ipaddress.IPv4Network(value['fake_pool'])
            retired = [ipaddress.IPv4Network(n) for n in (*RETIRED_POOLS, RETIRED_NATIVE)]
            if (value['fake_pool'] != str(pool) or not 16 <= pool.prefixlen <= 24
                    or not pool.subnet_of(ipaddress.IPv4Network('198.18.0.0/15'))
                    or any(pool.overlaps(n) for n in retired)):
                raise ValueError('FakeDNS pool must be a distinct 198.18/15 subnet')
    elif native:
        if set(value) != required | {'native_pool', 'native_domains', 'legacy_compat'} or value['legacy_compat'] is not False:
            raise ValueError('Native FakeDNS cannot be combined with legacy mappings')
        pool = ipaddress.IPv4Network(value['native_pool'])
        if (value['native_pool'] != str(pool) or pool.prefixlen != 24
                or not pool.subnet_of(ipaddress.IPv4Network('198.18.0.0/15'))
                or any(pool.overlaps(ipaddress.IPv4Network(net)) for net in RETIRED_POOLS)):
            raise ValueError('Native FakeDNS requires a distinct benchmark /24')
        mapping = value['native_domains']
        if not isinstance(mapping, dict) or not 1 <= len(mapping) <= pool.num_addresses - 2:
            raise ValueError('Invalid native FakeDNS domain count')
        label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
        for name, ports in mapping.items():
            if (not isinstance(name, str) or len(name) > 253 or '.' not in name
                    or any(not re.fullmatch(label, x) for x in name.split('.')) or name.split('.')[-1].isdigit()
                    or not isinstance(ports, list) or not ports
                    or any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or len(set(ports)) != len(ports)):
                raise ValueError('Invalid native FakeDNS FQDN or allowed TCP ports')
    else:
        required.add('fake_domains')
        if not required <= set(value) <= required | {'legacy_compat', 'fixed_hosts', 'previous_hosts'}:
            raise ValueError('Invalid managed DNS options')
    if type(value.get('legacy_compat', True)) is not bool:
        raise ValueError('Invalid managed DNS compatibility flag')
    if value['port'] != 29753 or type(value['port']) is not int:
        raise ValueError('Invalid managed DNS port')
    if str(ipaddress.IPv4Address(value['source'])) != value['source']:
        raise ValueError('Invalid managed DNS source')
    for key in (('local_domains',) if native or plain else ('fake_domains', 'local_domains')):
        entries = value[key]
        if not isinstance(entries, list) or not entries or any(not valid_exact_selector(s) for s in entries):
            raise ValueError('Invalid managed DNS selectors')
    if not native and not plain and any(not s.startswith('full:') for s in value['fake_domains']):
        raise ValueError('FakeDNS requires exact domains')
    if 'fixed_hosts' in value:
        fixed = fixed_hosts()
        code = 'code.' + profile_suffix()
        if (value['fixed_hosts'] != fixed or value.get('legacy_compat') is not False
                or sorted(value['fake_domains']) != sorted('full:' + n for n in fixed if n != code)):
            raise ValueError('Fixed DNS requires exact mappings, original trial selectors and retired legacy ingress')
    if 'previous_hosts' in value:
        previous = value['previous_hosts']
        if ('fixed_hosts' not in value or not isinstance(previous, dict) or set(previous) != set(fixed)):
            raise ValueError('Invalid previous virtual hosts')
        for name, address in previous.items():
            pool = '198.18.42.0/26' if name == code else '198.18.43.0/26'
            if not isinstance(address, str) or ipaddress.IPv4Address(address) not in ipaddress.IPv4Network(pool):
                raise ValueError('Previous virtual host outside expected pool')
        if len(set(previous.values())) != len(previous):
            raise ValueError('Duplicate previous virtual address')
    return value


def native_domain_matches(name, selector):
    kind, sep, text = selector.partition(':')
    if not sep:
        return name == selector
    if kind == 'full':
        return name == text
    if kind == 'domain':
        return name == text or name.endswith('.' + text)
    raise ValueError('Cannot prove native FakeDNS domain policy for unsupported selector')


SEARCH_TLDS = ('com', 'net', 'org', 'io', 'ai', 'dev', 'app', 'xyz', 'cn', 'sh', 'co', 'me', 'so', 'us',
               'uk', 'jp', 'tech', 'cloud', 'site', 'online', 'info', 'biz', 'team', 'google', 'gg', 'tv', 'xin')


def search_expansion_selectors(suffixes):
    """Resolver search-list expansions of an FQDN (api.openai.com.cluster.local) must get the
    platform NXDOMAIN, not a pool address. Match only <fqdn ending in a TLD>.<suffix>, so real
    hosts directly under a suffix (mirrors.aliyun.com) still follow normal FakeDNS policy."""
    if not suffixes:
        return []
    tld = '|'.join(SEARCH_TLDS)
    sfx = '|'.join(re.escape(x) for x in suffixes)
    return ['regexp:^.+\\.(?:' + tld + ')\\.(?:' + sfx + ')$']


def node_selector(runtime, selector):
    """True when a full: selector names an outbound peer (it must resolve to a real address)."""
    name = selector.split(':', 1)[1]
    for outbound in runtime.get('outbounds', []):
        settings = outbound.get('settings', {})
        for peer in settings.get('vnext', []) + settings.get('servers', []) + ([settings] if settings.get('address') else []):
            if str(peer.get('address', '')).lower().rstrip('.') == name:
                return True
    return False


def apply_unified(runtime, selectors, config, managed, proxy_tag):
    internal = config['internal_servers']
    public = config['public_server']
    hosts = copy.deepcopy(runtime.get('dns', {}).get('hosts', {}))
    if not isinstance(hosts, dict):
        raise ValueError('Invalid source DNS hosts')
    exact = {name: 'kubernetes.default.svc.cluster.local' for name in SHORT_NAMES}
    native = managed.get('native_domains')
    plain = managed.get('plain') is True
    if native:
        for name in native:
            if any(native_domain_matches(name, key) for key in hosts) or name in SHORT_NAMES:
                raise ValueError('Source DNS hosts conflict with native FakeDNS')
            matching = next((r for r in runtime['routing']['rules']
                             if 'domain' in r and any(native_domain_matches(name, key) for key in r['domain'])), {})
            if set(matching) - {'type','domain','outboundTag'} or matching.get('outboundTag') != 'direct':
                raise ValueError('Native FakeDNS requires an approved unconditional direct domain: ' + name)
        direct = next(z for z in runtime['outbounds'] if z['tag']=='direct')
        if (set(direct.get('settings', {})) - {'domainStrategy','targetStrategy'} or
                any(v != 'AsIs' for v in direct.get('settings', {}).values()) or
                direct.get('streamSettings', {}).get('sockopt', {}).get('domainStrategy', 'AsIs') != 'AsIs'):
            raise ValueError('Native FakeDNS needs direct OS resolution with no redirect')
    else:
        if not plain: exact.update(managed['fixed_hosts'])
    for name, dest in exact.items():
        for key in (name, 'full:' + name):
            if key in hosts and hosts.pop(key) not in (dest, [dest]):
                raise ValueError('Source DNS hosts conflict with managed mapping')
        hosts[name if name in SHORT_NAMES else 'full:' + name] = dest
    domains = list(dict.fromkeys(selectors + managed['local_domains'] + ['regexp:^[^.]+$']))
    runtime['dns'] = {
        'tag': QUERY_TAG, 'queryStrategy': 'UseIPv4', 'disableCache': True, 'disableFallbackIfMatch': True,
        'hosts': hosts, 'servers': [
            {'address': address, 'domains': domains, 'skipFallback': True} for address in internal
        ] + [{'address': 'https://' + public + '/dns-query', 'expectedIPs': ['geoip:!private']}],
    }
    runtime['log'] = {'loglevel': 'info', 'access': 'none'}
    if native:
        runtime['fakedns'] = {'ipPool': managed['native_pool'],
                              'poolSize': ipaddress.IPv4Network(managed['native_pool']).num_addresses - 2}
        runtime['dns']['servers'].insert(0, {'address': 'fakedns', 'domains': ['full:' + n for n in native],
                                             'skipFallback': True})
    runtime['outbounds'] += [
        {'tag': MANAGED_OUT, 'protocol': 'dns', 'settings': {'address': internal[0], 'port': 53,
         'rules': [{'qType': '1,28', 'action': 'hijack'}, {'action': 'direct'}]},
         'streamSettings': {'sockopt': {'mark': 0x6103}}},
        {'tag': CLOSED_OUT, 'protocol': 'blackhole'},
    ]
    sources = ['127.0.0.1', managed['source']]
    rules = [
        {'type': 'field', 'inboundTag': [MANAGED_IN], 'source': sources, 'outboundTag': MANAGED_OUT},
        {'type': 'field', 'inboundTag': [MANAGED_IN], 'outboundTag': CLOSED_OUT},
        {'type': 'field', 'inboundTag': [QUERY_TAG], 'ip': internal, 'port': '53', 'outboundTag': 'direct'},
        {'type': 'field', 'inboundTag': [QUERY_TAG], 'ip': [public], 'port': 443, 'outboundTag': proxy_tag},
        {'type': 'field', 'inboundTag': [QUERY_TAG], 'outboundTag': CLOSED_OUT},
    ]
    if native:
        for port in sorted({p for permitted in native.values() for p in permitted}):
            rules.append({'type': 'field', 'inboundTag': [NATIVE_IN], 'source': sources, 'network': 'tcp',
                          'domain': ['full:' + n for n, ports in native.items() if port in ports],
                          'port': str(port), 'outboundTag': 'direct'})
        rules.append({'type': 'field', 'inboundTag': [NATIVE_IN], 'outboundTag': CLOSED_OUT})
        runtime['routing']['rules'] = rules + runtime['routing']['rules']
        return
    if plain:
        fake = managed.get('fake_pool')
        if fake:
            # Every routed name gets a pool address so the core always recovers the
            # domain, independent of protocol sniffing. Real answers remain only for
            # names the system itself must reach before/without the core: the proxy
            # node, the platform namespace (local_domains, bootstrap) and short names.
            nodes = [s for s in selectors if s.startswith('full:') and node_selector(runtime, s)]
            real = list(dict.fromkeys(config['bootstrap_domains'] + managed['local_domains'] + ['regexp:^[^.]+$'] + nodes
                                      + search_expansion_selectors(managed.get('search_suffixes', []))))
            # Whitelisted names keep a real answer only when the platform resolves them
            # privately (captured-traffic bypass ranges, e.g. GitLab 100.64/10); a public
            # answer is rejected so the name falls through to the pool and the core
            # routes it by name.
            whitelist = [s for s in dict.fromkeys(selectors) if s not in real]
            runtime['fakedns'] = {'ipPool': fake, 'poolSize': ipaddress.IPv4Network(fake).num_addresses - 2}
            runtime['dns']['servers'] = (
                # finalQuery: a platform NXDOMAIN (e.g. a resolver search-list expansion such
                # as api.openai.com.cluster.local) is final and must not fall through to the pool.
                [{'address': address, 'domains': real, 'skipFallback': True, 'finalQuery': True} for address in internal]
                + [{'address': address, 'domains': whitelist, 'expectedIPs': ['geoip:private'], 'skipFallback': True}
                   for address in internal]
                + [{'address': 'fakedns', 'domains': ['regexp:.*'], 'skipFallback': True}]
                + [{'address': 'https://' + public + '/dns-query', 'expectedIPs': ['geoip:!private']}])
            # A pool address the core cannot map (stale client cache after restart)
            # must never fall through to geoip:private -> direct.
            rules.append({'type': 'field', 'ip': [fake], 'outboundTag': FAKE_BLOCK_OUT})
            runtime['outbounds'].append({'tag': FAKE_BLOCK_OUT, 'protocol': 'blackhole'})
        runtime['routing']['rules'] = rules + runtime['routing']['rules']
        return
    fixed = fixed_hosts()
    code = 'code.' + profile_suffix()
    for name in fixed:
        tag = PREFIX + '-fixed-' + name.split('.')[0]
        ips = [managed['fixed_hosts'][name] + '/32']
        if 'previous_hosts' in managed:
            ips.append(managed['previous_hosts'][name] + '/32')
        rules.append({'type': 'field', 'inboundTag': [FIXED_IN], 'source': sources, 'ip': ips, 'network': 'tcp',
                      'port': '22,443' if name == code else '443', 'outboundTag': tag})
        # AsIs uses the OS resolver, not the synthetic hosts in Xray's DNS client.
        runtime['outbounds'].append({'tag': tag, 'protocol': 'freedom', 'settings': {'redirect': name + ':0'},
                                     'streamSettings': {'sockopt': {'mark': 0x6103, 'domainStrategy': 'AsIs'}}})
    rules.append({'type': 'field', 'inboundTag': [FIXED_IN], 'outboundTag': CLOSED_OUT})
    runtime['routing']['rules'] = rules + runtime['routing']['rules']


def apply_managed(runtime, selectors, config, managed, settings, proxy_tag):
    if unified_mode(managed):
        return apply_unified(runtime, selectors, config, managed, proxy_tag)
    legacy = [row['tag'] for row in inbounds(settings) if row['tag'] != MANAGED_IN]
    fake = managed['fake_domains']
    domains = list(dict.fromkeys(selectors + managed['local_domains'] + ['regexp:^[^.]+$']))
    runtime['dns'] = {
        'tag': QUERY_TAG, 'queryStrategy': 'UseIPv4', 'disableCache': True, 'disableFallbackIfMatch': True,
        'hosts': {name: 'kubernetes.default.svc.cluster.local' for name in SHORT_NAMES},
        'servers': [
            {'address': '127.0.0.1', 'port': 19755, 'domains': fake, 'skipFallback': True,
             'queryStrategy': 'UseIPv4'},
            {'address': '127.0.0.1', 'port': 19654, 'domains': domains, 'skipFallback': True},
            {'address': 'https://' + config['public_server'] + '/dns-query', 'expectedIPs': ['geoip:!private']},
        ],
    }
    runtime['log'] = {'loglevel': 'info', 'access': 'none'}

    def handler(tag, address, port, rules):
        return {'tag': tag, 'protocol': 'dns',
                'settings': {'address': address, 'port': port, 'rules': rules},
                'streamSettings': {'sockopt': {'mark': 0x6103}}}

    legacy_routes = []
    if legacy:
        runtime['outbounds'].append(handler(OUT_TAG, config['internal_servers'][0], 53, [
            {'qType': 28, 'action': 'hijack'},
            {'qType': 1, 'domain': ['full:' + name for name in SHORT_NAMES], 'action': 'direct'},
            {'qType': 1, 'domain': fake + ['full:code.' + profile_suffix()], 'action': 'direct'},
            {'qType': 1, 'action': 'hijack'}, {'action': 'direct'},
        ]))
        legacy_routes = [
            {'type': 'field', 'inboundTag': legacy, 'outboundTag': OUT_TAG},
            {'type': 'field', 'ip': config['listen_addresses'], 'port': str(config['port']),
             'outboundTag': 'direct'},
        ]
    runtime['outbounds'] += [
        handler(MANAGED_OUT, '127.0.0.1', 19654, [{'qType': '1,28', 'action': 'hijack'}, {'action': 'direct'}]),
        {'tag': CLOSED_OUT, 'protocol': 'blackhole'},
    ]
    runtime['routing']['rules'] = legacy_routes[:1] + [
        {'type': 'field', 'inboundTag': [MANAGED_IN], 'source': ['127.0.0.1', managed['source']],
         'outboundTag': MANAGED_OUT},
        {'type': 'field', 'inboundTag': [MANAGED_IN], 'outboundTag': CLOSED_OUT},
        {'type': 'field', 'inboundTag': [QUERY_TAG], 'ip': ['127.0.0.1'],
         'port': '19654,19755', 'outboundTag': 'direct'},
        {'type': 'field', 'inboundTag': [QUERY_TAG], 'ip': [config['public_server']],
         'port': 443, 'outboundTag': proxy_tag},
        {'type': 'field', 'inboundTag': [QUERY_TAG], 'outboundTag': CLOSED_OUT},
    ] + legacy_routes[1:] + runtime['routing']['rules']


V2_DNS_IN, V2_DNS_OUT, V2_QUERY, V2_DENY = 'tproxy-dns', 'tproxy-dns-out', 'tproxy-dns-query', 'tproxy-deny'


def route_source(address, port=53):
    """The local address the kernel would use to reach this resolver, or None.

    The system resolver's queries arrive at the core carrying the workstation's
    own address, so that address has to appear in the v2 resolver grant. A pod
    rebuild hands out a new one, which silently strands system DNS: loopback
    probes keep passing because 127.0.0.1 is granted unconditionally, while
    every query from a terminal is denied. Deriving it each time the config is
    rendered keeps the grant correct with no operator edit after a rebuild.

    Connecting a datagram socket only asks the kernel for a route; no packet is
    sent. On failure the caller keeps the configured list, so a transient
    lookup error degrades to the previous behaviour instead of blocking boot.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((address, port))
            local = probe.getsockname()[0]
    except OSError:
        return None
    try:
        parsed = ipaddress.IPv4Address(local)
    except ipaddress.AddressValueError:
        return None
    # A grant is only meaningful for a real interface address.
    return None if parsed.is_loopback or parsed.is_unspecified else str(parsed)


def resolver_grants(dns):
    """Addresses allowed to use the core's resolver: loopback plus the senders.

    An explicit dns.sources is honoured verbatim, so a site that pins its
    senders keeps a render that depends on nothing but its files. Leaving it
    empty asks for the live address instead, which is what survives a rebuild.
    """
    if dns['sources']:
        return ['127.0.0.1'] + list(dns['sources'])
    grants = ['127.0.0.1']
    for resolver in dns['internal_resolvers']:
        # Port 53 is where resolver traffic actually goes; the route, and so the
        # source address, is chosen by destination.
        local = route_source(resolver)
        if local and local not in grants:
            grants.append(local)
    return grants
V2_RESERVED = {V2_DNS_IN, V2_DNS_OUT, V2_QUERY, V2_DENY, 'tproxy-divert'}


def v2_selectors(runtime, dns):
    """Direct-routing domains, bootstrap names and outbound peers, as in the unified host DNS."""
    selectors = []
    for rule in runtime.get('routing', {}).get('rules', []):
        if not isinstance(rule, dict):
            raise ValueError('Invalid routing rule')
        if rule.get('outboundTag') != 'direct' or not rule.get('domain'):
            continue
        if set(rule) - {'type', 'domain', 'outboundTag'}:
            raise ValueError('Direct DNS selectors require unconditional domain rules')
        if not isinstance(rule['domain'], list) or any(not valid_exact_selector(v) for v in rule['domain']):
            raise ValueError('Unsupported direct DNS domain selectors')
        selectors.extend(rule['domain'])
    selectors.extend(dns['bootstrap_domains'])
    for outbound in runtime['outbounds']:
        settings = outbound.get('settings', {})
        peers = settings.get('vnext', []) + settings.get('servers', [])
        if settings.get('address'):
            peers = peers + [{'address': settings['address']}]
        for peer in peers:
            address = peer.get('address')
            if not address:
                continue
            try:
                ipaddress.ip_address(address)
            except ValueError:
                selector = 'full:' + address.lower().rstrip('.')
                if not valid_exact_selector(selector):
                    raise ValueError('Invalid upstream bootstrap domain')
                selectors.append(selector)
    return list(dict.fromkeys(selectors))


def apply_v2_resolver(runtime, device, proxy_tag):
    """Split or FakeDNS host resolver: the unified host DNS with operator-supplied values."""
    dns, capture = device['dns'], device['capture']
    internal, public = dns['internal_resolvers'], dns['public_resolver']
    selectors = v2_selectors(runtime, dns)
    nodes = [s for s in selectors if s.startswith('full:') and node_selector(runtime, s)]
    hosts = copy.deepcopy(runtime.get('dns', {}).get('hosts', {}))
    if not isinstance(hosts, dict):
        raise ValueError('Invalid source DNS hosts')
    for name in SHORT_NAMES:
        destination = 'kubernetes.default.svc.cluster.local'
        for key in (name, 'full:' + name):
            if key in hosts and hosts.pop(key) not in (destination, [destination]):
                raise ValueError('Source DNS hosts conflict with managed mapping')
        hosts[name] = destination
    public_doh = {'address': 'https://' + public + '/dns-query', 'expectedIPs': ['geoip:!private']}
    names = list(dict.fromkeys(selectors + dns['local_domains'] + ['regexp:^[^.]+$']))
    runtime['dns'] = {
        'tag': V2_QUERY, 'queryStrategy': 'UseIPv4', 'disableCache': True, 'disableFallbackIfMatch': True,
        'hosts': hosts,
        'servers': [{'address': address, 'domains': names, 'skipFallback': True} for address in internal] + [public_doh],
    }
    runtime['inbounds'].append({'tag': V2_DNS_IN, 'listen': '127.0.0.1', 'port': dns['port'],
                                'protocol': 'dokodemo-door',
                                'settings': {'address': internal[0], 'port': 53, 'network': 'tcp,udp'}})
    runtime['outbounds'].append({
        'tag': V2_DNS_OUT, 'protocol': 'dns',
        'settings': {'address': internal[0], 'port': 53,
                     'rules': [{'qType': '1,28', 'action': 'hijack'}, {'action': 'direct'}]},
        'streamSettings': {'sockopt': {'mark': int(capture['tproxy_mark'], 16)}}})
    rules = [
        {'type': 'field', 'inboundTag': [V2_DNS_IN], 'source': resolver_grants(dns), 'outboundTag': V2_DNS_OUT},
        {'type': 'field', 'inboundTag': [V2_DNS_IN], 'outboundTag': V2_DENY},
        {'type': 'field', 'inboundTag': [V2_QUERY], 'ip': internal, 'port': '53', 'outboundTag': 'direct'},
        {'type': 'field', 'inboundTag': [V2_QUERY], 'ip': [public], 'port': 443, 'outboundTag': proxy_tag},
        {'type': 'field', 'inboundTag': [V2_QUERY], 'outboundTag': V2_DENY},
    ]
    if dns['mode'] == 'fake':
        # Every routed name gets a pool address so the core always recovers the name.
        # Real answers remain for names reached before or without the core.
        real = list(dict.fromkeys(dns['bootstrap_domains'] + dns['local_domains'] + ['regexp:^[^.]+$'] + nodes
                                  + search_expansion_selectors(dns['search_suffixes'])))
        whitelist = [s for s in selectors if s not in real]
        pool = dns['fake_pool']
        runtime['fakedns'] = {'ipPool': pool, 'poolSize': ipaddress.IPv4Network(pool).num_addresses - 2}
        runtime['dns']['servers'] = (
            [{'address': address, 'domains': real, 'skipFallback': True, 'finalQuery': True} for address in internal]
            + ([{'address': address, 'domains': whitelist, 'expectedIPs': ['geoip:private'], 'skipFallback': True}
                for address in internal] if whitelist else [])
            + [{'address': 'fakedns', 'domains': ['regexp:.*'], 'skipFallback': True}, public_doh])
        # A pool address the core cannot map (stale client cache) must not leave directly.
        rules.append({'type': 'field', 'ip': [pool], 'outboundTag': V2_DENY})
    return rules


def apply_v2(runtime, device):
    """Bind each optional redirected listener to its operator-approved IPv4 endpoints."""
    if "dns" not in device and "gateway" not in device:
        return
    direct = [out for out in runtime["outbounds"] if out.get("tag") == "direct"]
    if len(direct) != 1 or direct[0].get("protocol") != "freedom":
        raise ValueError("V2 diversion requires an existing direct freedom outbound")
    for name in ("inbounds", "outbounds"):
        if any(row.get("tag") in V2_RESERVED for row in runtime.get(name, []) if isinstance(row, dict)):
            raise ValueError("Reserved outbound tag")
    for rule in runtime.get("routing", {}).get("rules", []):
        if isinstance(rule, dict) and V2_RESERVED & {rule.get("outboundTag"), *rule.get("inboundTag", [])}:
            raise ValueError("Reserved routing reference")
    resolver = "dns" in device and device["dns"]["mode"] != "relay"
    if resolver:
        first = runtime["outbounds"][0]
        if device["backend"] == "xray" and (first.get("protocol") in ("freedom", "blackhole", "dns") or not first.get("tag")):
            raise ValueError("DNS needs an explicit default proxy outbound")
        proxy_tag = first["tag"]
    runtime["outbounds"].append({"tag": "tproxy-deny", "protocol": "blackhole", "settings": {}})
    routes = []
    if resolver:
        routes.extend(apply_v2_resolver(runtime, device, proxy_tag))
    elif "dns" in device:
        dns = device["dns"]
        # followRedirect obtains the originally authorized destination for each packet.
        runtime["inbounds"].append({
            "tag": "tproxy-dns", "listen": "127.0.0.1", "port": dns["port"],
            "protocol": "dokodemo-door", "settings": {"network": "tcp,udp", "followRedirect": True},
            "streamSettings": {"sockopt": {"tproxy": "redirect"}},
        })
        routes.extend([
            {"type": "field", "inboundTag": ["tproxy-dns"], "ip": dns["internal_resolvers"],
             "port": "53", "outboundTag": "direct"},
            {"type": "field", "inboundTag": ["tproxy-dns"], "outboundTag": "tproxy-deny"},
        ])
    if "gateway" in device:
        runtime["inbounds"].append({
            "tag": "tproxy-divert", "listen": "127.0.0.1", "port": device["capture"]["divert_port"],
            "protocol": "dokodemo-door", "settings": {"network": "tcp", "followRedirect": True},
            "streamSettings": {"sockopt": {"tproxy": "redirect"}},
        })
        for endpoint in device["gateway"]["destinations"]:
            routes.append({"type": "field", "inboundTag": ["tproxy-divert"], "ip": [endpoint["address"]],
                           "port": str(endpoint["port"]), "outboundTag": "direct"})
        routes.append({"type": "field", "inboundTag": ["tproxy-divert"], "outboundTag": "tproxy-deny"})
    routing = runtime.setdefault("routing", {})
    routing["rules"] = routes + routing.get("rules", [])


def apply(runtime, source, settings):
    config = options(settings)
    if config is None:
        return
    reject_reserved(source)
    selectors = domains(source, config)
    outbounds = source['outbounds']
    if not outbounds or outbounds[0].get('protocol') in ('freedom', 'blackhole', 'dns') or not outbounds[0].get('tag'):
        raise ValueError('DNS needs an explicit default proxy outbound')
    direct = [row for row in outbounds if row.get('tag') == 'direct']
    if len(direct) != 1 or direct[0].get('protocol') != 'freedom':
        raise ValueError('DNS needs one existing direct freedom outbound')
    managed = managed_options(settings)
    if managed is not None:
        apply_managed(runtime, selectors, config, managed, settings, outbounds[0]['tag'])
        return
    runtime['dns'] = {
        'tag': QUERY_TAG, 'queryStrategy': 'UseIPv4', 'disableFallbackIfMatch': True,
        'servers': [{'address': address, 'domains': selectors, 'skipFallback': True}
                    for address in config['internal_servers']] + [
                        {'address': config['public_server'], 'expectedIPs': ['geoip:!private']}],
    }
    runtime['outbounds'].append({
        'tag': OUT_TAG, 'protocol': 'dns',
        'settings': {'nonIPQuery': 'skip', 'address': config['internal_servers'][0], 'port': 53},
        'streamSettings': {'sockopt': {'mark': 0x6103}},
    })
    routes = [
        {'type': 'field', 'inboundTag': [row['tag'] for row in inbounds(settings)], 'outboundTag': OUT_TAG},
        {'type': 'field', 'inboundTag': [QUERY_TAG], 'ip': config['internal_servers'],
         'port': '53', 'outboundTag': 'direct'},
        {'type': 'field', 'inboundTag': [QUERY_TAG], 'outboundTag': outbounds[0]['tag']},
        # The shared adapter sends DNS through SOCKS to this exact endpoint.
        # Permit that local hop independently of mutable business IP rules.
        {'type': 'field', 'ip': config['listen_addresses'], 'port': str(config['port']), 'outboundTag': 'direct'},
    ]
    runtime['routing']['rules'] = routes + runtime['routing']['rules']
