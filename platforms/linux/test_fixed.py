import copy
import json
import unittest

import controller
from test_policy_dns import source, device

LABELS = ('code', 'cli-hub', 'aone', 'ata')
NAMES = [label + '.corp.example.test' for label in LABELS]
FIXED = dict(zip(NAMES, ['198.18.44.' + str(i) for i in range(11, 15)]))
OLD = dict(zip(NAMES, ['198.18.42.0', '198.18.43.2', '198.18.43.0', '198.18.43.1']))


def fixed_device():
    d = device()
    d['managed_dns'] = dict(port=29753, source='192.0.2.11', legacy_compat=False,
                            fake_domains=['full:' + n for n in NAMES[1:]], local_domains=['domain:local'],
                            fixed_hosts=dict(FIXED), previous_hosts=dict(OLD))
    return d


class Fixed(unittest.TestCase):
    def test_fixed_rules_and_preserved_inputs(self):
        d, s = fixed_device(), source()
        s['dns']['hosts'] = {'full:internal.company.test': '10.23.0.8'}
        frozen = copy.deepcopy((d, s))
        r = controller.render_config(s, d)
        self.assertEqual(frozen, (d, s))
        self.assertEqual(r['routing']['rules'][-3:], s['routing']['rules'])
        self.assertIn(s['inbounds'][0], r['inbounds'])
        self.assertEqual({i['port'] for i in r['inbounds']}, {10809, 12346, 29753, 19681})
        self.assertEqual(r['dns']['hosts'], dict(s['dns']['hosts'], **{
            'full:' + n: a for n, a in FIXED.items()}, **{
            n: 'kubernetes.default.svc.cluster.local' for n in controller.policy_dns.SHORT_NAMES}))
        self.assertEqual(r['dns']['servers'][0]['address'], '10.76.45.53')
        self.assertEqual(r['dns']['servers'][-1]['address'], 'https://1.1.1.1/dns-query')
        self.assertNotIn('fakedns', r)
        rules = r['routing']['rules']
        data = [x for x in rules if x.get('inboundTag') == ['policy-dns-fixed-data']]
        self.assertEqual(len(data), 5)
        self.assertEqual(data[-1]['outboundTag'], 'policy-dns-closed')
        for n, label in zip(NAMES, LABELS):
            tag = 'policy-dns-fixed-' + label
            route = next(x for x in data if x['outboundTag'] == tag)
            self.assertEqual(set(route['ip']), {a[n] + '/32' for a in (FIXED, OLD)})
            self.assertEqual(route['port'], '22,443' if label == 'code' else '443')
            self.assertEqual(route['network'], 'tcp')
            self.assertEqual(route['source'], ['127.0.0.1', '192.0.2.11'])
            outbound = next(x for x in r['outbounds'] if x['tag'] == tag)
            self.assertEqual(outbound['settings'], {'redirect': n + ':0'})
            self.assertEqual(outbound['streamSettings']['sockopt'], {'mark': 0x6103, 'domainStrategy': 'AsIs'})
        for retired in ('19680','19780','19654','19755'):
            self.assertNotIn(retired, json.dumps(r))

    def test_no_old_map_is_steady_state(self):
        d = fixed_device()
        del d['managed_dns']['previous_hosts']
        r = controller.render_config(source(), d)
        for a in OLD.values():
            self.assertNotIn(a + '/32', json.dumps(r))

    def test_refuses_invalid_modes(self):
        for key, value in [
                ('previous_hosts', None), ('previous_hosts', {}),
                ('previous_hosts', {**OLD, NAMES[1]: OLD[NAMES[2]]}),
                ('previous_hosts', {**OLD, NAMES[0]: '198.18.43.3'}),
                ('previous_hosts', {**OLD, NAMES[0]: '198.18.42.10/32'}),
                ('fixed_hosts', {**FIXED, NAMES[0]: FIXED[NAMES[1]]}),
                ('fixed_hosts', {**FIXED, 'other.test': '198.18.44.20'}),
                ('fake_domains', ['full:other.test']), ('legacy_compat', True)]:
            d = fixed_device()
            d['managed_dns'][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                controller.render_config(source(), d)
        d = fixed_device()
        del d['managed_dns']['fixed_hosts']
        with self.assertRaises(ValueError):
            controller.render_config(source(), d)

    def test_refuses_conflicting_source_hosts(self):
        for key in (NAMES[0], 'full:' + NAMES[0]):
            s = source()
            s['dns']['hosts'] = {key: '10.23.0.1'}
            with self.subTest(key=key), self.assertRaises(ValueError):
                controller.render_config(s, fixed_device())


if __name__ == '__main__':
    unittest.main()
