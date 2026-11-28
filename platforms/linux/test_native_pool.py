import copy
import unittest

import policy_dns as dns
import render_nft

from test_policy_dns import device


class NativeTests(unittest.TestCase):
    def setUp(self):
        self.d = device()
        self.d['managed_dns'] = {'legacy_compat': False, 'local_domains': ['domain:local'],
            'port': 29753, 'source': '192.0.2.10', 'native_pool': '198.18.45.0/24',
            'native_domains': {'code.corp.example.test': [22, 443], 'one.corp.example.test': [443]}}
        self.s = {'inbounds': [], 'outbounds': [{'tag':'proxy','protocol':'socks'},
                  {'tag':'direct','protocol':'freedom','settings':{'domainStrategy':'AsIs'}}],
                  'routing': {'rules':[{'type':'field','domain':['domain:corp.example.test'],'outboundTag':'direct'}]}}

    def render(self):
        result = copy.deepcopy(self.s)
        result['inbounds'] = dns.inbounds(self.d)
        dns.apply(result, self.s, self.d)
        return result

    def test_new_domain_single_edit(self):
        previous = render_nft.render(self.d)
        self.d['managed_dns']['native_domains']['new.corp.example.test'] = [443]
        result = self.render()
        self.assertEqual(result['fakedns']['ipPool'], '198.18.45.0/24')
        self.assertIn('full:new.corp.example.test', result['dns']['servers'][0]['domains'])
        self.assertIn('full:new.corp.example.test', next(r['domain'] for r in result['routing']['rules']
                                                       if r.get('port') == '443' and 'domain' in r))
        self.assertEqual(previous, render_nft.render(self.d))

    def test_invalids(self):
        for key, value in [('native_pool','198.18.44.0/24'), ('native_pool','0.0.0.0/0'),
                           ('native_domains', {'x..local':[443]}), ('native_domains',{'foo.com':[]}),
                           ('native_domains', {'foo.com':[True]}), ('native_domains', {'foo.com':[0]}),
                           ('native_domains', {'foo.com':[443,443]}), ('native_domains', {'*.foo.com':[443]}),
                           ('fake_domains',[]), ('fixed_hosts',{}), ('previous_hosts',{})]:
            with self.subTest(key=key,value=value):
                d=copy.deepcopy(self.d)
                d['managed_dns'][key]=value
                with self.assertRaises(ValueError):
                    dns.managed_options(d)

    def test_no_virtual_mapping(self):
        r=self.render()
        i=next(z for z in r['inbounds'] if z['port']==19681)
        self.assertEqual(i['sniffing'],{'enabled':True,'metadataOnly':True,'destOverride':['fakedns'],'routeOnly':False})
        self.assertFalse(any('redirect' in z.get('settings',{}) for z in r['outbounds']))
        self.assertNotIn('full:code.corp.example.test',r['dns']['hosts'])
        self.assertEqual(render_nft.render(self.d).count('dnat to 127.0.0.1:19681'),1)

    def test_refuse_to_override_existing_dns_or_egress(self):
        for setting in ('hosts','external'):
            with self.subTest(setting=setting):
                if setting=='hosts':
                    self.s['dns']={'hosts':{'full:code.corp.example.test':'1.1.1.1'}}
                else:
                    self.s.pop('dns',None)
                    self.d['managed_dns']['native_domains']['unapproved.example']=[443]
                with self.assertRaises(ValueError):
                    self.render()
