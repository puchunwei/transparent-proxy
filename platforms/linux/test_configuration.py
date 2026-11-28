"""Configured controller generates a private SOCKS listener from synthetic inputs."""
import contextlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import controller

class ConfigurationTests(unittest.TestCase):
    def test_root_device_wins_and_legacy_cannot_inject_endpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            (root/'settings.json').write_text(json.dumps({'public_probe_mode':'rollback','socks_address':'10.0.0.99','force_proxy_domains':['test.example']}))
            with patch.object(controller,'BASE',root),patch.object(controller,'DEVICE',{'public_probe_mode':'observe','socks_address':'172.16.255.254'}):
                result=controller.read_settings()
            self.assertEqual(result['public_probe_mode'],'observe')
            self.assertEqual(result['socks_address'],'172.16.255.254')
            self.assertEqual(result['force_proxy_domains'],['test.example'])

    def test_private_endpoint_preserves_routes_and_never_wildcards(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); source=root/'source.json'
            source.write_text(json.dumps({'inbounds':[],'outbounds':[{'tag':'proxy','settings':{'servers':[{'address':'node.example','port':443}]}},{'tag':'direct','protocol':'freedom'}],'routing':{'rules':[{'type':'field','domain':['full:gw.example'],'outboundTag':'direct'}]}}))
            before=source.read_bytes()
            config={'socks_address':'169.254.174.41','socks_port':10808,'bypass_hosts':[]}
            with patch.object(controller,'BASE',root/'base'),patch.object(controller,'STATE',root/'state'),patch.object(controller,'SOURCE',source),patch.object(controller,'read_settings',return_value=config),patch.object(controller,'DEVICE',{'bypass_hosts':[],'xray_binary':'/synthetic/xray','asset_dir':'/synthetic/assets'}),patch.object(controller.socket,'getaddrinfo',return_value=[(0,0,0,'',('198.18.0.1',0))]),patch.object(controller.os,'chown'),patch.object(controller,'command'):
                controller.prepare()
            runtime=json.loads((root/'base'/'runtime.json').read_text())
            socks=[row for row in runtime['inbounds'] if row['protocol']=='socks']
            self.assertEqual(len(socks),1);self.assertEqual(socks[0]['listen'],'169.254.174.41')
            self.assertTrue(socks[0]['settings']['udp'])
            self.assertEqual(runtime['routing']['rules'][0]['domain'],['full:gw.example'])
            self.assertEqual(source.read_bytes(),before)

class PreservedInboundTests(unittest.TestCase):
    def source(self):
        return {'inbounds':[{'tag':'http','listen':'127.0.0.1','port':10809,'protocol':'http','settings':{'accounts':[{'user':'synthetic','pass':'synthetic'}]},'streamSettings':{'sockopt':{'tcpFastOpen':True}}}]+[{'tag':'socks-'+str(i),'listen':a,'port':10808,'protocol':'socks','settings':{'auth':'noauth','udp':True},'sniffing':{'enabled':True}} for i,a in enumerate(['127.0.0.1','10.1.0.1','172.18.0.1','192.168.1.1','169.254.1.1','100.64.1.1'])]}

    def test_opt_in_copies_all_seven_without_changing_source(self):
        import copy
        source=self.source(); before=copy.deepcopy(source)
        result=controller.render_inbounds(source,{'preserve_source_inbounds':True,'socks_address':'172.16.255.254'})
        self.assertEqual(len(result),9)
        self.assertEqual(result[2:],before['inbounds'])
        result[2]['settings']['accounts'][0]['pass']='changed'
        self.assertEqual(source,before)
        source['inbounds'][0]['tag']='docker-private-socks'
        with self.assertRaises(ValueError):controller.render_inbounds(source,{'preserve_source_inbounds':True,'socks_address':'172.16.255.254'})
        self.assertEqual(len(controller.render_inbounds(source,{})),1)

    def test_rejects_unsafe_or_malformed_source_listeners(self):
        bad=[{'listen':a} for a in [2130706433,'0.0.0.0','8.8.8.8','::1','localhost','240.0.0.1']]
        bad += [{'port':p} for p in [True,'10809',0,65536]]
        bad += [{'settings':None},{'streamSettings':{'sockopt':[]}}]
        bad += [{'tag':''},{'tag':'transparent'},{'protocol':'vless'},{'settings':[]},{'settings':{'accounts':'bad'}},{'streamSettings':[]},{'sniffing':[] }]
        for change in bad:
            with self.subTest(change=change):
                source=self.source();source['inbounds'][0].update(change)
                with self.assertRaises(ValueError):controller.render_inbounds(source,{'preserve_source_inbounds':True})
        source=self.source();source['inbounds'][1].update(listen='127.0.0.1',port=10809)
        with self.assertRaises(ValueError):controller.render_inbounds(source,{'preserve_source_inbounds':True})

if __name__=='__main__':unittest.main()
