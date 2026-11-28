"""Host DNS derives only from the approved policy, never a gateway domain copy."""
import copy
import unittest

import controller


def source():
    return {'inbounds': [{'tag': 'http', 'listen': '127.0.0.1', 'port': 10809,
                          'protocol': 'http', 'settings': {}}],
            'outbounds': [
                {'tag': 'proxy', 'protocol': 'socks', 'settings': {
                    'servers': [{'address': 'node.example', 'port': 20443}]}},
                {'tag': 'direct', 'protocol': 'freedom', 'settings': {'domainStrategy': 'AsIs'}}],
            'routing': {'domainStrategy': 'IPIfNonMatch', 'rules': [
                {'type': 'field', 'domain': ['domain:company.test', 'full:cdn.test'], 'outboundTag': 'direct'},
                {'type': 'field', 'domain': ['domain:ai.example'], 'outboundTag': 'proxy'},
                {'type': 'field', 'ip': ['geoip:private'], 'outboundTag': 'direct'}]},
            'dns': {'servers': ['223.5.5.5']}}


def device():
    return {'preserve_source_inbounds': True, 'policy_dns': {
        'port': 1053, 'listen_addresses': ['127.0.0.1', '172.16.234.1'],
        'internal_servers': ['10.76.45.53'], 'public_server': '1.1.1.1',
        'bootstrap_domains': ['domain:cluster.local', 'domain:localhost']}}


class PolicyDNSTests(unittest.TestCase):
    def test_managed_dns_after_retiring_legacy_listener_uses_same_runtime(self):
        old = device()
        old['managed_dns'] = dict(port=29753, source='192.0.2.53',
                                  fake_domains=['full:code.corp.example.test'],
                                  local_domains=['domain:local'], legacy_compat=False)
        new = copy.deepcopy(old)
        del new['policy_dns']['port']
        del new['policy_dns']['listen_addresses']
        runtime = self.render(settings=new)
        self.assertEqual(runtime, self.render(settings=old))
        self.assertIn(('127.0.0.1', 29753),
                      {(row['listen'], row['port']) for row in runtime['inbounds']})
        self.assertNotIn(1053, {row['port'] for row in runtime['inbounds']})
        new['managed_dns']['legacy_compat'] = True
        with self.assertRaises(ValueError):
            self.render(settings=new)

    def render(self, config=None, settings=None):
        self.assertTrue(hasattr(controller, 'render_config'),
                        'need deterministic complete host runtime rendering')
        return controller.render_config(config or source(), settings or device())

    def test_direct_domains_and_upstream_bootstrap_use_internal_dns_without_public_fallback(self):
        config = source(); before = copy.deepcopy(config)
        result = self.render(config)
        self.assertEqual(config, before)
        dns = result['dns']
        self.assertTrue(dns['disableFallbackIfMatch'])
        self.assertEqual(dns['servers'][0]['address'], '10.76.45.53')
        self.assertEqual(set(dns['servers'][0]['domains']), {
            'domain:company.test', 'full:cdn.test', 'full:node.example',
            'domain:cluster.local', 'domain:localhost'})
        self.assertTrue(dns['servers'][0]['skipFallback'])
        self.assertNotIn('domain:ai.example', dns['servers'][0]['domains'])
        self.assertEqual(dns['servers'][-1]['address'], '1.1.1.1')
        self.assertEqual(dns['servers'][-1]['expectedIPs'], ['geoip:!private'])

    def test_only_dedicated_dns_ingress_routes_dns_protocol_with_explicit_internal_nonip_fallback(self):
        result = self.render()
        inbounds = [row for row in result['inbounds'] if row['tag'].startswith('policy-dns')]
        self.assertEqual({row['listen'] for row in inbounds}, {'127.0.0.1', '172.16.234.1'})
        self.assertEqual({row['port'] for row in inbounds}, {1053})
        out = next(row for row in result['outbounds'] if row['tag'] == 'policy-dns-out')
        self.assertEqual(out['settings'], {'nonIPQuery': 'skip', 'address': '10.76.45.53', 'port': 53})
        self.assertEqual(out['streamSettings']['sockopt']['mark'], 0x6103)
        rules = result['routing']['rules']
        ingress = next(row for row in rules if row.get('outboundTag') == 'policy-dns-out')
        self.assertEqual(set(ingress['inboundTag']), {row['tag'] for row in inbounds})
        self.assertNotIn('port', ingress)
        dns_query = [row for row in rules if row.get('inboundTag') == ['policy-dns-query']]
        self.assertEqual(dns_query[0]['outboundTag'], 'direct')
        self.assertEqual(dns_query[0]['ip'], ['10.76.45.53'])
        self.assertEqual(dns_query[-1]['outboundTag'], 'proxy')
        local = next(row for row in rules if row.get('port') == '1053')
        self.assertEqual(local['outboundTag'], 'direct')
        self.assertEqual(local['ip'], ['127.0.0.1', '172.16.234.1'])

    def test_domain_update_changes_host_dns_but_keeps_original_business_rules(self):
        original = source(); changed = copy.deepcopy(original)
        changed['routing']['rules'][0]['domain'].append('full:new.cdn.test')
        old, new = self.render(original), self.render(changed)
        self.assertNotEqual(old['dns'], new['dns'])
        self.assertEqual(new['routing']['rules'][-3:], changed['routing']['rules'])
        self.assertEqual(new['outbounds'][:2], old['outbounds'][:2])

    def test_reserved_tags_ambiguous_direct_rules_and_unsafe_options_rejected(self):
        for field in ('inbounds', 'outbounds'):
            config = source(); config[field][0]['tag'] = 'policy-dns-forged'
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.render(config)
        config = source(); config['routing']['rules'][0]['port'] = '443'
        with self.assertRaises(ValueError): self.render(config)
        for key, value in [('port', True), ('listen_addresses', ['0.0.0.0']),
                           ('internal_servers', ['8.8.8.8']), ('public_server', '192.168.1.1'),
                           ('bootstrap_domains', ['company.test']), ('extra', 'anything')]:
            settings = device(); settings['policy_dns'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.render(settings=settings)

    def test_disabled_mode_preserves_old_dns_and_no_generated_routing(self):
        config = source(); rendered = self.render(config, {'preserve_source_inbounds': True})
        self.assertEqual(rendered['dns'], config['dns'])
        self.assertEqual(rendered['routing'], config['routing'])
        self.assertEqual(len(rendered['outbounds']), len(config['outbounds']))


if __name__ == '__main__':
    unittest.main()
