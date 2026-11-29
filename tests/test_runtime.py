import copy
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from tproxy.config import Error,validate
from tproxy.runtime import Runtime,atomic

ARTIFACTS=pathlib.Path(os.environ.get('TPROXY_TEST_ARTIFACTS',str(pathlib.Path.cwd()/'.test-artifacts')))
ARTIFACTS.mkdir(parents=True,exist_ok=True)

class RuntimeTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=ARTIFACTS);self.addCleanup(self.temp.cleanup)
        root=pathlib.Path(self.temp.name);self.config_path=root/'config.json';self.config_path.write_text('{}')
        source=root/'source.json';source.write_text('{}')
        c=validate({'state_dir':str(root/'state'),'source_config':str(source)})
        # Commands are replaced below; synthetic paths keep the test independent of installed tools.
        tools={n:'/fixture/bin/'+n for n in ['nft','ip','ss','curl','systemctl','systemd-run']}
        self.rt=Runtime(c,self.config_path,secure=False,commands=tools);self.rt.directory()
        atomic(self.rt.meta,{'signatures':self.rt.signatures(),'bypass_networks':['127.0.0.0/8']})
        self.net={'nft':None,'rules':[],'routes':[]};self.fail=None
        self.rt.nft=lambda:copy.deepcopy(self.net['nft'])
        self.rt.owned_rules=lambda:copy.deepcopy(self.net['rules'])
        self.rt.table_routes=lambda:copy.deepcopy(self.net['routes'])
        self.calls=[]
        def command(name,*args,**kwargs):
            self.calls.append((name,args))
            if self.fail and self.fail(name,args):raise Error('Injected command failure')
            if name=='ip' and args[:2]==('route','add'):
                self.net['routes']=[{'type':'local','dst':'default','dev':'lo'}]
            elif name=='ip' and args[:2]==('rule','add'):
                self.net['rules']=[{'priority':c['rule_priority'],'table':c['route_table'],'fwmark':hex(c['capture_mark']),'src':'all'}]
            elif name=='nft' and args==('-f','-'):
                text=kwargs['data']
                if text.startswith('table '):
                    owner=json.loads(self.rt.owner.read_text())
                    self.net['nft']=[{'table':{'comment':'transparent-proxy-owner:'+owner['token']}},{'set':{'name':'active4','elem':[{}]}}]
            elif name=='nft' and args[:2]==('delete','table'):self.net['nft']=None
            elif name=='ip' and args[:2]==('rule','del'):self.net['rules']=[]
            elif name=='ip' and args[:2]==('route','del'):self.net['routes']=[]
            return type('Result',(),{'stdout':'','stderr':'','returncode':0})()
        self.rt.cmd=command

    def test_full_transaction_and_idempotent_cleanup(self):
        self.rt.apply();self.assertTrue(self.rt.status()['capture_active'])
        self.rt.cleanup();self.rt.cleanup()
        self.assertFalse(self.rt.owner.exists());self.assertFalse(self.rt.status()['capture_active'])

    def test_partial_install_failure_rolls_back_created_route(self):
        self.fail=lambda name,args:name=='ip' and args[:2]==('rule','add')
        with self.assertRaises(Error):self.rt.apply()
        self.assertEqual(self.net,{'nft':None,'rules':[],'routes':[]})
        self.assertFalse(self.rt.owner.exists())

    def test_foreign_nft_owner_is_not_deleted(self):
        self.rt.apply();self.net['nft'][0]['table']['comment']='foreign-owner'
        with self.assertRaisesRegex(Error,'owner mismatch'):self.rt.cleanup()
        self.assertIsNotNone(self.net['nft']);self.assertTrue(self.rt.owner.exists())

    def test_cleanup_error_retains_ownership_and_reports_failure(self):
        self.rt.apply();self.fail=lambda n,a:n=='nft' and a[:2]==('delete','table')
        with self.assertRaises(Error):self.rt.cleanup()
        self.assertTrue(self.rt.owner.exists())

    def test_cleanup_rejects_boot_or_namespace_mismatch(self):
        self.rt.apply();o=json.loads(self.rt.owner.read_text());o['netns']='foreign';atomic(self.rt.owner,o)
        with self.assertRaisesRegex(Error,'namespace'):self.rt.cleanup()
        self.assertTrue(self.rt.owner.exists())

    def test_old_boot_ownership_archived_only_when_all_resources_absent(self):
        self.rt.apply();o=json.loads(self.rt.owner.read_text());o['boot_id']='previous-boot';atomic(self.rt.owner,o)
        self.net={'nft':None,'rules':[],'routes':[]}
        self.rt.cleanup()
        self.assertFalse(self.rt.owner.exists());self.assertEqual(len(list(self.rt.state.glob('ownership-stale-*.json'))),1)

    def test_cleanup_rejects_foreign_policy_rule(self):
        self.rt.apply();self.net['rules'][0]['fwmark']='0x99'
        with self.assertRaisesRegex(Error,'rule ownership'):self.rt.cleanup()
        self.assertIsNotNone(self.net['nft'])

    def test_expired_lease_does_not_claim_capture(self):
        self.rt.apply();self.net['nft'][1]['set']['elem']=[]
        self.assertFalse(self.rt.status()['capture_active'])

    def test_rule_is_required_for_active_status(self):
        self.rt.apply();self.net['rules']=[]
        self.assertFalse(self.rt.status()['capture_active'])

    def test_occupied_resources_rejected_before_mutation(self):
        self.net['routes']=[{'dst':'203.0.113.0/24','dev':'eth0'}]
        with self.assertRaisesRegex(Error,'occupied'):self.rt.apply()
        self.assertEqual(self.calls,[])

    def test_configuration_changes_rejected_before_apply(self):
        self.config_path.write_text('{"changed":true}')
        with self.assertRaisesRegex(Error,'changed'):self.rt.apply()
        self.assertEqual(self.calls,[])

    def test_policy_protects_ingress_dns_and_existing_connections(self):
        text=self.rt.render('uid',12345)
        for fragment in ['ct direction reply return','ct status dnat return','ct state established,related return','iifname != "lo" return','udp dport 53 return','tcp dport 53 return','meta skuid != 12345 return']:
            self.assertIn(fragment,text)
        self.assertNotIn('hook input',text);self.assertNotIn('hook forward',text)

    def test_shared_policy_is_unmodified(self):
        policy=pathlib.Path(self.temp.name)/'policy.json'
        expected={'domainStrategy':'IPIfNonMatch','rules':[{'type':'field','domain':['domain:example.com'],'outboundTag':'proxy'}]}
        policy.write_text(json.dumps({'schema_version':1,'routing':expected,'bypass_networks':['11.0.0.0/8']}))
        self.rt.c['policy_file']=str(policy)
        self.assertEqual(self.rt.policy()['routing'],expected)

    def test_lock_prevents_concurrent_controller(self):
        with self.rt.lock():
            other=Runtime(self.rt.c,self.config_path,secure=False,commands=self.rt.bin)
            with self.assertRaisesRegex(Error,'Another controller'):
                with other.lock():pass

class ConfigTest(unittest.TestCase):
    def test_machine_specific_values_are_not_defaults(self):
        c=validate({});self.assertEqual(c['bypass_networks'],[]);self.assertEqual(c['local_checks'],[])
        self.assertNotIn('/home/', json.dumps(c))
        self.assertEqual(c['bypass_hosts'], [])
        self.assertEqual(c['force_proxy_domains'], [])

    def test_invalid_and_unknown_fields_rejected(self):
        for config in [{'listen_port':22},{'capture_mark':29698},{'bypass_networks':['0.0.0.0/0\nflush ruleset']},{'state_dir':'/tmp/../etc'},{'state_dir':'/'},{'local_checks':['https://user:password@example.com/']},{'local_checks':['https://example.com/?api_key=secret']},{'nft_table':'foo; flush ruleset'},{'lease_seconds':30,'interval_seconds':30},{'unexpected':True}]:
            with self.subTest(config=config),self.assertRaises(Error):validate(config)

if __name__=='__main__':unittest.main()
