"""Synthetic adapter tests; no credentials, host network or production state."""
import copy
import hashlib
import json
import pathlib
import tempfile
import unittest
import runtime

SOURCE = {
    'inbounds': [{'tag': 'old-http', 'port': 10809, 'protocol': 'http'}],
    'outbounds': [
        {'tag': 'proxy', 'protocol': 'vless', 'settings': {'vnext': [
            {'address': 'node.example.test', 'port': 18443, 'users': [{'id': 'synthetic-private-sentinel', 'encryption': 'none'}]}]}},
        {'tag': 'direct', 'protocol': 'freedom', 'settings': {'domainStrategy': 'AsIs'}},
        {'tag': 'block', 'protocol': 'blackhole'}],
    'routing': {'domainStrategy': 'AsIs', 'rules': [
        {'type': 'field', 'domain': ['domain:corp.test', 'full:gw.example.test'], 'outboundTag': 'direct'},
        {'type': 'field', 'ip': ['10.0.0.0/8'], 'outboundTag': 'direct'}]}}
OPTIONS = {'gateway_address': '172.29.202.1', 'gateway_port': 10808,
           'internal_dns': ['10.0.0.53'], 'address': '172.29.202.2', 'interface': 'gw-peer'}
HOST_OPTIONS = {**{key:value for key,value in OPTIONS.items() if key!='internal_dns'},
                'dns_mode':'host','host_dns_address':'172.29.202.1','host_dns_port':1053}


class RuntimeTest(unittest.TestCase):
    def test_adapter_never_copies_node_credentials_or_business_outbounds(self):
        source = copy.deepcopy(SOURCE)
        result = runtime.render_runtime(source, OPTIONS)
        self.assertEqual(source, SOURCE)
        self.assertNotIn('synthetic-private-sentinel', json.dumps(result))
        self.assertNotIn('node.example.test', json.dumps(result))
        self.assertEqual([o['protocol'] for o in result['outbounds']], ['socks', 'dns'])
        self.assertEqual(result['outbounds'][0]['settings'], {'servers': [{'address': '172.29.202.1', 'port': 10808}]})
        self.assertEqual(result['outbounds'][0]['streamSettings']['sockopt']['mark'], 0x6202)
        self.assertFalse(any('ip' in rule for rule in result['routing']['rules']))
        self.assertEqual({i['listen'] for i in result['inbounds']}, {'127.0.0.1'})
        # Carry domain identity in SOCKS; only the host chooses business routing.
        self.assertTrue(result['inbounds'][0]['sniffing']['enabled'])
        self.assertFalse(result['inbounds'][0]['sniffing']['routeOnly'])

    def test_dns_selects_resolvers_but_every_transport_uses_host_socks(self):
        result = runtime.render_runtime(SOURCE, OPTIONS)
        self.assertEqual(result['dns']['servers'][0]['domains'], ['domain:corp.test', 'full:gw.example.test'])
        self.assertTrue(result['dns']['disableFallbackIfMatch'])
        self.assertEqual(result['dns']['queryStrategy'], 'UseIPv4')
        query_rules = [r for r in result['routing']['rules'] if r.get('inboundTag') == ['gateway-dns-query']]
        self.assertEqual(query_rules[0]['outboundTag'], 'gateway-socks')

    def test_rejects_unsafe_gateway_and_ambiguous_dns_policy(self):
        bad = copy.deepcopy(SOURCE);bad['routing']['rules'][0]['inboundTag'] = ['old-http']
        with self.assertRaises(ValueError): runtime.render_runtime(bad, OPTIONS)
        for delta in ({'core_uid': 0}, {'capture_mark': 0x6204}, {'gateway_address': '::1'},
                      {'gateway_address': '8.8.8.8'}, {'interface': 'eth0; accept'}, {'address': '::1'}):
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                runtime.render_runtime(SOURCE, dict(OPTIONS, **delta))

    def test_bundle_hashes_source_without_copying_source(self):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder)
            source = path/'source.json';source.write_text(json.dumps(SOURCE))
            result = runtime.prepare(source, OPTIONS, path/'prepared')
            self.assertEqual(result['source_sha256'], hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertIn('host_policy_sha256', result)
            self.assertIn('adapter_sha256', result)
            self.assertEqual((path/'prepared'/'runtime.json').stat().st_mode & 0o777, 0o600)
            self.assertNotIn('synthetic-private-sentinel', ''.join(p.read_text() for p in (path/'prepared').iterdir()))
            self.assertTrue(runtime.check_prepared(path/'prepared'))
            (path/'prepared'/'capture.nft').write_text('altered')
            with self.assertRaises(ValueError): runtime.check_prepared(path/'prepared')

    def test_host_dns_mode_is_a_transport_without_business_policy(self):
        result=runtime.render_runtime(SOURCE,HOST_OPTIONS)
        self.assertNotIn('dns',result)
        self.assertEqual([out['protocol'] for out in result['outbounds']],['socks'])
        dns=next(i for i in result['inbounds'] if i['tag']=='gateway-dns')
        self.assertEqual(dns['settings'],{'address':'172.29.202.1','port':1053,'network':'tcp,udp'})
        self.assertEqual(result['routing']['rules'],[
            {'type':'field','inboundTag':['gateway-dns'],'outboundTag':'gateway-socks'}])
        self.assertNotIn('corp.test',json.dumps(result))
        self.assertEqual(result,runtime.render_runtime(None,HOST_OPTIONS))

    def test_policy_changes_do_not_change_or_even_read_host_mode_artifacts(self):
        with tempfile.TemporaryDirectory() as folder:
            path=pathlib.Path(folder)
            source=path/'source.json';source.write_text(json.dumps(SOURCE))
            first=runtime.prepare(source,HOST_OPTIONS,path/'first')
            source.unlink()
            second=runtime.prepare(source,HOST_OPTIONS,path/'second')
            self.assertEqual(first,second)
            self.assertEqual(first['schema_version'],3)
            self.assertEqual(set(first),{'schema_version','dns_mode','adapter_sha256','files'})
            for entry in (path/'first').iterdir():
                self.assertEqual(entry.read_bytes(),(path/'second'/entry.name).read_bytes())
            self.assertEqual(runtime.check_prepared(path/'first'),first)

    def test_host_dns_contract_rejects_public_resolver_and_shadow_policy(self):
        for delta in ({'dns_mode':'other'},{'host_dns_address':'8.8.8.8'},
                      {'host_dns_address':'172.29.202.2'},{'host_dns_port':0},
                      {'host_dns_port':True},{'internal_dns':['10.0.0.53']},
                      {'public_dns':'1.1.1.1'},{'direct_tag':'direct'}):
            with self.subTest(delta=delta),self.assertRaises(ValueError):
                runtime.validate(dict(HOST_OPTIONS,**delta))

    def test_schema_cannot_disguise_business_coupling_as_stable_transport(self):
        with tempfile.TemporaryDirectory() as folder:
            path=pathlib.Path(folder);runtime.prepare(None,HOST_OPTIONS,path/'prepared')
            manifest=path/'prepared/manifest.json';original=json.loads(manifest.read_text())
            for delta in ({'schema_version':2},{'schema_version':99},
                          {'source_sha256':'a'*64},{'dns_mode':'split'}):
                manifest.write_text(json.dumps(dict(original,**delta)))
                with self.subTest(delta=delta),self.assertRaises(ValueError):
                    runtime.check_prepared(path/'prepared')


if __name__ == '__main__': unittest.main()
