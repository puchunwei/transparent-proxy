import copy
import json
import unittest

import policy_dns as dns
import render_nft

from test_policy_dns import device


class PlainDnsTests(unittest.TestCase):
    """Unified DNS with real answers only: no FakeDNS, no virtual data path."""

    def setUp(self):
        self.d = device()
        self.d['managed_dns'] = {'legacy_compat': False, 'local_domains': ['domain:local'],
                                 'port': 29753, 'source': '192.0.2.10', 'plain': True}
        self.s = {'inbounds': [], 'outbounds': [{'tag': 'proxy', 'protocol': 'socks'},
                  {'tag': 'direct', 'protocol': 'freedom', 'settings': {'domainStrategy': 'AsIs'}}],
                  'routing': {'domainStrategy': 'AsIs',
                              'rules': [{'type': 'field', 'domain': ['domain:corp.example.test'],
                                         'outboundTag': 'direct'}]}}

    def render(self):
        result = copy.deepcopy(self.s)
        result['inbounds'] = dns.inbounds(self.d)
        dns.apply(result, self.s, self.d)
        return result

    def test_no_fakedns_and_no_virtual_entry(self):
        r = self.render()
        self.assertNotIn('fakedns', r)
        self.assertFalse(any(s.get('address') == 'fakedns' for s in r['dns']['servers'] if isinstance(s, dict)))
        self.assertFalse(any(i.get('port') == 19681 for i in r['inbounds']))
        tags = {i['tag'] for i in r['inbounds']}
        self.assertEqual(tags, {dns.MANAGED_IN})
        self.assertFalse(any(dns.NATIVE_IN in x.get('inboundTag', []) or dns.FIXED_IN in x.get('inboundTag', [])
                             for x in r['routing']['rules']))
        self.assertFalse(any(o['tag'].startswith(dns.PREFIX + '-fixed-') for o in r['outbounds']))
        self.assertNotIn('198.18.', json.dumps(r))

    def test_dns_is_platform_then_doh(self):
        r = self.render()
        servers = r['dns']['servers']
        self.assertEqual(len(servers), 2)
        self.assertEqual(servers[0]['address'], '10.76.45.53')
        self.assertIn('domain:corp.example.test', servers[0]['domains'])
        self.assertIn('domain:local', servers[0]['domains'])
        self.assertTrue(servers[0]['skipFallback'])
        self.assertTrue(servers[1]['address'].startswith('https://'))
        self.assertEqual(r['dns']['hosts'],
                         {n: 'kubernetes.default.svc.cluster.local' for n in dns.SHORT_NAMES})

    def test_business_routing_preserved_after_dns_rules(self):
        r = self.render()
        self.assertEqual(r['routing']['rules'][-1], self.s['routing']['rules'][-1])
        self.assertEqual(r['routing']['domainStrategy'], 'AsIs')

    def test_nft_only_dns_capture_and_drop_guard(self):
        text = render_nft.render(self.d)
        self.assertNotIn('19681', text)
        self.assertNotIn('dnat to 127.0.0.1:19681', text)
        self.assertIn('dnat to 127.0.0.1:29753', text)
        for pool in (*dns.RETIRED_POOLS, render_nft.PLAIN_RETIRED_NATIVE):
            self.assertIn(pool, text)
        self.assertEqual(text.count('ip daddr @virtual_nets counter drop'), 4)

    def test_plain_rejects_virtual_mappings(self):
        for key, value in [('native_pool', '198.18.45.0/24'), ('native_domains', {'code.corp.example.test': [22]}),
                           ('fixed_hosts', {}), ('fake_domains', ['full:a.b']), ('previous_hosts', {}),
                           ('plain', False), ('plain', 1), ('legacy_compat', True)]:
            with self.subTest(key=key, value=value):
                d = copy.deepcopy(self.d)
                d['managed_dns'][key] = value
                with self.assertRaises(ValueError):
                    dns.managed_options(d)

    def test_unified_mode(self):
        self.assertTrue(dns.unified_mode(self.d['managed_dns']))
        self.assertTrue(dns.unified_mode({'native_domains': {}}))
        self.assertTrue(dns.unified_mode({'fixed_hosts': {}}))
        self.assertFalse(dns.unified_mode({'fake_domains': []}))
        self.assertFalse(dns.unified_mode({'plain': 'yes'}))
        self.assertFalse(dns.unified_mode(None))


class FakePoolTests(unittest.TestCase):
    """Plain DNS + opt-in FakeDNS for every routed name."""

    def setUp(self):
        base = PlainDnsTests(); base.setUp()
        self.d, self.s = base.d, base.s
        self.d['managed_dns']['fake_pool'] = '198.19.0.0/16'
        self.s['outbounds'][0] = {'tag': 'proxy', 'protocol': 'vless',
                                  'settings': {'vnext': [{'address': 'edge.example.test', 'port': 443}]}}

    def render(self):
        result = copy.deepcopy(self.s)
        result['inbounds'] = [{'tag': 'transparent', 'listen': '127.0.0.1', 'port': 12346,
                               'sniffing': {'enabled': True, 'destOverride': ['http', 'tls', 'quic']}}]
        result['inbounds'] += dns.inbounds(self.d)
        dns.apply(result, self.s, self.d)
        return result

    def test_pool_and_server_order(self):
        r = self.render()
        self.assertEqual(r['fakedns'], {'ipPool': '198.19.0.0/16', 'poolSize': 65534})
        servers = r['dns']['servers']
        self.assertEqual([s['address'] for s in servers][:3], ['10.76.45.53', '10.76.45.53', 'fakedns'])
        self.assertEqual(servers[2]['domains'], ['regexp:.*'])
        real = servers[0]['domains']
        self.assertIn('full:edge.example.test', real)          # proxy node stays real
        self.assertIn('domain:local', real)                     # platform namespace
        self.assertIn('regexp:^[^.]+$', real)                   # short names
        self.assertNotIn('expectedIPs', servers[0])
        self.assertIs(servers[0]['finalQuery'], True)            # platform NXDOMAIN is final
        self.assertNotIn('finalQuery', servers[1])               # public whitelist answer falls to pool
        self.assertNotIn('domain:corp.example.test', real)
        self.assertIn('domain:corp.example.test', servers[1]['domains'])   # whitelist: real only if private
        self.assertEqual(servers[1]['expectedIPs'], ['geoip:private'])
        self.assertNotIn('full:edge.example.test', servers[1]['domains'])

    def test_unmapped_pool_never_falls_through_to_direct(self):
        r = self.render()
        rules = r['routing']['rules']
        block = next(i for i, x in enumerate(rules) if x.get('ip') == ['198.19.0.0/16'])
        self.assertEqual(rules[block]['outboundTag'], dns.FAKE_BLOCK_OUT)
        self.assertLess(block, next(i for i, x in enumerate(rules) if x.get('domain') == ['domain:corp.example.test']))
        self.assertTrue(any(o['tag'] == dns.FAKE_BLOCK_OUT and o['protocol'] == 'blackhole' for o in r['outbounds']))

    def test_no_legacy_virtual_path(self):
        r = self.render()
        self.assertFalse(any(i.get('port') == 19681 for i in r['inbounds']))
        text = render_nft.render(self.d)
        self.assertNotIn('198.19.', text)                       # nft must not drop the live pool
        self.assertNotIn('19681', text)

    def test_pool_validation(self):
        for bad in ('198.18.45.0/24', '198.18.42.0/24', '10.0.0.0/16', '198.19.0.0/8', '198.19.0.1/16', '198.19.0.0/28'):
            with self.subTest(bad=bad):
                d = copy.deepcopy(self.d); d['managed_dns']['fake_pool'] = bad
                with self.assertRaises(ValueError):
                    dns.managed_options(d)

    def test_absent_pool_keeps_plain(self):
        del self.d['managed_dns']['fake_pool']
        self.assertNotIn('fakedns', self.render())


class FakeSniffingTests(unittest.TestCase):
    def test_controller_prepends_fakedns_only_with_pool(self):
        import importlib.util, pathlib
        spec = importlib.util.spec_from_file_location('ctl', pathlib.Path(__file__).with_name('controller.py'))
        ctl = importlib.util.module_from_spec(spec); spec.loader.exec_module(ctl)
        base = FakePoolTests(); base.setUp()
        settings = dict(base.d, preserve_source_inbounds=True)
        source = dict(base.s, inbounds=[
            {'tag': 'socks', 'listen': '127.0.0.1', 'port': 10808, 'protocol': 'socks', 'settings': {},
             'sniffing': {'enabled': True, 'destOverride': ['http', 'tls', 'quic']}},
            {'tag': 'http', 'listen': '127.0.0.1', 'port': 10809, 'protocol': 'http', 'settings': {}}])
        rows = {r['tag']: r for r in ctl.render_inbounds(source, settings)}
        self.assertEqual(rows['transparent']['sniffing']['destOverride'][0], 'fakedns')
        self.assertEqual(rows['socks']['sniffing']['destOverride'][0], 'fakedns')
        self.assertNotIn('sniffing', rows['http'])                       # explicit HTTP keeps its hostname
        self.assertEqual(source['inbounds'][0]['sniffing']['destOverride'][0], 'http')  # source untouched
        del settings['managed_dns']['fake_pool']
        rows = {r['tag']: r for r in ctl.render_inbounds(source, settings)}
        self.assertNotIn('fakedns', rows['transparent']['sniffing']['destOverride'])


class SearchSuffixTests(unittest.TestCase):
    def test_expansions_get_platform_answer_real_hosts_do_not(self):
        import re
        [sel] = dns.search_expansion_selectors(['cluster.local', 'aliyun.com'])
        rx = sel.split(':', 1)[1]
        for name in ('api.openai.com.aliyun.com', 'edge.example.xyz.cluster.local', 'claude.ai.aliyun.com'):
            self.assertRegex(name, rx)
        for name in ('mirrors.aliyun.com', 'sls.console.aliyun.com', 'kubernetes.default.svc.cluster.local'):
            self.assertNotRegex(name, rx)
        self.assertEqual(dns.search_expansion_selectors([]), [])

    def test_validation_and_placement(self):
        base = FakePoolTests(); base.setUp()
        base.d['managed_dns']['search_suffixes'] = ['cluster.local', 'aliyun.com']
        r = base.render()
        self.assertTrue(any(x.startswith('regexp:^.+') for x in r['dns']['servers'][0]['domains']))
        for bad in ([], ['bad suffix'], ['x'], ['a.b'] * 2, 'cluster.local'):
            with self.subTest(bad=bad):
                d = copy.deepcopy(base.d); d['managed_dns']['search_suffixes'] = bad
                with self.assertRaises(ValueError):
                    dns.managed_options(d)
        d = copy.deepcopy(base.d); del d['managed_dns']['fake_pool']
        with self.assertRaises(ValueError):
            dns.managed_options(d)


if __name__ == '__main__':
    unittest.main()
