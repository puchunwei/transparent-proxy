"""Synthetic watchdog checks: no privileges, credentials, or network changes."""
import contextlib
import hashlib
import io
import os
import json
from pathlib import Path
import types
import tempfile
import unittest
from unittest.mock import patch
import controller

class PrepareRoutingTest(unittest.TestCase):
    def test_shared_upstream_ip_is_captured_while_management_bypass_remains(self):
        artifacts=Path(os.environ.get('TPROXY_TEST_ARTIFACTS', str(Path(__file__).parent)))
        artifacts.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=artifacts) as temp:
            root=Path(temp); source=root/'source.json'
            source.write_text(json.dumps({'outbounds':[{'tag':'proxy','settings':{'vnext':[{'address':'node.example','port':20443}]}}]}))
            records={'node.example':'198.18.0.2','management.example.test':'203.0.113.10','work.example.test':'203.0.113.11'}
            def resolve(host,*args):
                return [(controller.socket.AF_INET,controller.socket.SOCK_STREAM,0,'',(records[host],0))]
            with patch.object(controller,'SOURCE',source),patch.object(controller,'BASE',root/'config'), \
                 patch.object(controller,'STATE',root/'state'),patch.object(controller.socket,'getaddrinfo',side_effect=resolve), \
                 patch.dict(controller.DEVICE,bypass_hosts=['management.example.test','work.example.test']), \
                 patch.object(controller.os,'chown'),patch.object(controller,'command'):
                controller.prepare()
            metadata=json.loads((root/'state'/'prepared.json').read_text())
            self.assertEqual(metadata['proxy_endpoint_ips'],['198.18.0.2'])
            self.assertNotIn('198.18.0.2',metadata['bypass_networks'])
            self.assertIn('203.0.113.10',metadata['bypass_networks'])
            self.assertIn('203.0.113.11',metadata['bypass_networks'])

class WatchdogTest(unittest.TestCase):
    def check_failure(self, public_failure):
        artifacts=Path(os.environ.get('TPROXY_TEST_ARTIFACTS', str(Path(__file__).parent)))
        artifacts.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=artifacts) as temp:
            root=Path(temp)
            source=root/'source.json';source.write_text('{"synthetic":true}')
            (root/'prepared.json').write_text(json.dumps({'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest()}))
            calls=[]
            def probe(url,*args):
                calls.append(url)
                return not public_failure if url.startswith('https:') else public_failure
            def unexpected_renew():
                raise AssertionError('A healthy local-only cycle masked the previous public failure')
            with patch.object(controller,'SOURCE',source),patch.object(controller,'STATE',root), \
                 patch.object(controller,'enable') as enable,patch.object(controller,'disable') as disable, \
                 patch.object(controller,'listener_ready',return_value=True),patch.object(controller,'http_ok',side_effect=probe), \
                 patch.object(controller,'renew',side_effect=unexpected_renew),patch.object(controller.time,'sleep'), \
                 patch.object(controller,'STOP',False),patch.object(controller,'read_settings',return_value={}):
                with self.assertRaisesRegex(RuntimeError,'Health probes failed twice'):
                    controller.supervise('all')
                enable.assert_called_once_with('all')
                disable.assert_called_once_with()
                public_calls=sum(url.startswith('https:') for url in calls)
                self.assertEqual(public_calls,2 if public_failure else 0)

    def test_two_public_failures_fail_open(self):
        self.check_failure(True)

    def test_two_local_failures_fail_open(self):
        self.check_failure(False)


    def test_observation_keeps_capture_on_public_only_failure(self):
        artifacts=Path(os.environ.get('TPROXY_TEST_ARTIFACTS', str(Path(__file__).parent)))
        artifacts.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=artifacts) as temp:
            root=Path(temp)
            source=root/'source.json';source.write_text('{"synthetic":true}')
            (root/'prepared.json').write_text(json.dumps({'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest()}))
            def probe(url,*args):return not url.startswith('https:')
            def renewed():controller.STOP=True
            with patch.object(controller,'SOURCE',source),patch.object(controller,'STATE',root), \
                 patch.object(controller,'enable'),patch.object(controller,'disable') as disable, \
                 patch.object(controller,'listener_ready',return_value=True),patch.object(controller,'http_ok',side_effect=probe), \
                 patch.object(controller,'renew',side_effect=renewed) as renew,patch.object(controller.time,'sleep'), \
                 patch.object(controller,'STOP',False),patch.object(controller,'read_settings',return_value={'public_probe_mode':'observe'}):
                controller.supervise('all')
                renew.assert_called_once_with()
                disable.assert_called_once_with()

class HealthReportingTest(unittest.TestCase):
    def setUp(self):
        artifacts=Path(os.environ.get('TPROXY_TEST_ARTIFACTS', str(Path(__file__).parent)))
        artifacts.mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=artifacts)
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.source=self.root/'source.json';self.source.write_text('{"synthetic":true}')
        (self.root/'prepared.json').write_text(json.dumps({'source_sha256':hashlib.sha256(self.source.read_bytes()).hexdigest()}))

    def read_status(self):
        def command(args,**kwargs):
            if 'active4' in args:
                return types.SimpleNamespace(returncode=0,stdout=json.dumps({'nftables':[{'set':{'elem':['lease']}}]}))
            return types.SimpleNamespace(returncode=0,stdout='{"nftables":[]}')
        output=io.StringIO()
        with patch.object(controller,'STATE',self.root),patch.object(controller,'command',side_effect=command),patch.object(controller,'listener_ready',return_value=True),contextlib.redirect_stdout(output):
            controller.status()
        return json.loads(output.getvalue())

    def test_observe_failure_stays_degraded_across_local_only_cycles(self):
        (self.root/'status.json').write_text('{"enabled":true}')
        snapshots=[]
        def renewed():
            snapshots.append(self.read_status())
            if len(snapshots)==2:controller.STOP=True
        with patch.object(controller,'SOURCE',self.source),patch.object(controller,'STATE',self.root),patch.object(controller,'enable'),patch.object(controller,'disable'),patch.object(controller,'listener_ready',return_value=True),patch.object(controller,'http_ok',side_effect=lambda url,*args:not url.startswith('https:')),patch.object(controller,'renew',side_effect=renewed),patch.object(controller.time,'sleep'),patch.object(controller,'STOP',False),patch.object(controller,'read_settings',return_value={'public_probe_mode':'observe'}):
            controller.supervise('all')
        self.assertEqual(len(snapshots),2)
        for snapshot in snapshots:
            self.assertEqual(snapshot['health_state'],'DEGRADED')
            self.assertFalse(snapshot['health']['checks']['public'])
            self.assertEqual(snapshot['health']['state'],'DEGRADED')
            self.assertFalse(snapshot['end_to_end_ready'])
            self.assertIsInstance(snapshot['health']['checked_at'],str)
            self.assertIsInstance(snapshot['health']['public_checked_at'],str)
            self.assertFalse(snapshot['health']['stale'])
        self.assertEqual(snapshots[0]['health']['public_checked_at'],snapshots[1]['health']['public_checked_at'])

    def test_listener_capture_and_old_public_success_never_claim_healthy(self):
        (self.root/'status.json').write_text('{"enabled":true}')
        snapshot=self.read_status()
        self.assertEqual(snapshot['health_state'],'UNKNOWN')
        self.assertFalse(snapshot['end_to_end_ready'])
        old='2000-01-01T00:00:00+00:00'
        (self.root/'health.json').write_text(json.dumps(dict(checks=dict(listener=True,local=True,gateway=True,public=True),checked_at=old,public_checked_at=old)))
        snapshot=self.read_status()
        self.assertTrue(snapshot['health']['stale'])
        self.assertTrue(snapshot['health']['public_stale'])
        self.assertEqual(snapshot['health_state'],'UNKNOWN')
        self.assertFalse(snapshot['end_to_end_ready'])

    def test_positive_readiness_requires_fresh_public_and_local_checks(self):
        (self.root/'status.json').write_text('{"enabled":true}')
        now=controller.datetime.datetime.now(controller.datetime.timezone.utc).isoformat()
        health=dict(checks=dict(listener=True,local=True,gateway=True,public=True),checked_at=now,public_checked_at=now)
        (self.root/'health.json').write_text(json.dumps(health))
        self.assertTrue(self.read_status()['end_to_end_ready'])
        incomplete = dict(health, checks={k: v for k, v in health['checks'].items() if k != 'local'})
        (self.root/'health.json').write_text(json.dumps(incomplete))
        self.assertFalse(self.read_status()['end_to_end_ready'])
        health['public_checked_at']='2000-01-01T00:00:00+00:00'
        (self.root/'health.json').write_text(json.dumps(health))
        snapshot=self.read_status()
        self.assertFalse(snapshot['health']['stale'])
        self.assertTrue(snapshot['health']['public_stale'])
        self.assertFalse(snapshot['end_to_end_ready'])

    def test_capture_cleanup_does_not_claim_original_network_restored(self):
        output=io.StringIO()
        def renewed():controller.STOP=True
        with patch.object(controller,'BASE',self.root),patch.object(controller,'SOURCE',self.source),patch.object(controller,'STATE',self.root),patch.object(controller,'enable'),patch.object(controller,'disable'),patch.object(controller,'listener_ready',return_value=True),patch.object(controller,'http_ok',return_value=True),patch.object(controller,'renew',side_effect=renewed),patch.object(controller.time,'sleep'),patch.object(controller,'STOP',False),contextlib.redirect_stdout(output):
            controller.supervise('all')
        self.assertNotIn('original network restored',output.getvalue())
        self.assertIn('independent egress locks',output.getvalue())

    def test_status_requires_only_the_configured_probe_names(self):
        (self.root/'status.json').write_text('{"enabled":true}')
        now = controller.datetime.datetime.now(controller.datetime.timezone.utc).isoformat()
        old_label = 'legacy'
        checks = dict(listener=True, public=True, gateway=True, local=True)
        checks[old_label] = True
        health = dict(checks=checks, checked_at=now, public_checked_at=now)
        url = 'http://127.0.0.1/'
        cases = ({old_label: url, 'gateway': url}, {'local': url, 'gateway': url}, {})
        for local_checks in cases:
            with self.subTest(local_checks=local_checks), patch.dict(controller.DEVICE, health_urls=local_checks):
                (self.root/'health.json').write_text(json.dumps(health))
                self.assertEqual(self.read_status()['health_state'], 'HEALTHY')
                # A live sample contains exactly the names that were probed.
                sample = {key: True for key in ('listener', 'public', *local_checks)}
                (self.root/'health.json').write_text(json.dumps(dict(health, checks=sample)))
                self.assertEqual(self.read_status()['health_state'], 'HEALTHY')

    def test_failed_configured_probe_is_degraded(self):
        (self.root/'status.json').write_text('{"enabled":true}')
        now = controller.datetime.datetime.now(controller.datetime.timezone.utc).isoformat()
        health = dict(checks=dict(listener=True, public=True, service=False),
                      checked_at=now, public_checked_at=now)
        (self.root/'health.json').write_text(json.dumps(health))
        with patch.dict(controller.DEVICE, health_urls={'service': 'http://127.0.0.1/'}):
            snapshot = self.read_status()
        self.assertEqual(snapshot['health_state'], 'DEGRADED')
        self.assertFalse(snapshot['end_to_end_ready'])

class CaptureOwnershipTest(unittest.TestCase):
    def setUp(self):
        artifacts=Path(os.environ.get('TPROXY_TEST_ARTIFACTS', str(Path(__file__).parent)))
        artifacts.mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=artifacts)
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.owner=dict(boot_id='synthetic-boot',netns=os.readlink('/proc/self/ns/net'),token='a'*32)
        self.ownership=self.root/'ownership.json';self.ownership.write_text(json.dumps(self.owner))
        self.calls=[]

    def disable_with_table(self,rows):
        def command(args,**kwargs):
            self.calls.append(args)
            if args[:3]==[controller.NFT,'-j','list']:
                return types.SimpleNamespace(returncode=0,stdout=json.dumps({'nftables':rows}))
            return types.SimpleNamespace(returncode=1,stdout='')
        with patch.object(controller,'STATE',self.root),patch.object(controller,'OWNERSHIP',self.ownership),patch.object(controller,'capture_owner',return_value=self.owner,create=True),patch.object(controller,'command',side_effect=command):
            controller.disable()

    def table(self,marker):
        return [{'table':dict(family='ip',name=controller.TABLE,comment='transparent-proxy-owner:'+self.owner['token'])},
                {'chain':dict(family='ip',table=controller.TABLE,name=marker)}]

    def test_foreign_marker_refuses_all_cleanup(self):
        with self.assertRaisesRegex(RuntimeError,'ownership'):
            self.disable_with_table(self.table('owner_'+'b'*32))
        self.assertFalse(any('delete' in args or 'del' in args for args in self.calls))
        self.assertTrue(self.ownership.exists())

    def test_unmarked_legacy_table_refuses_all_cleanup(self):
        with self.assertRaisesRegex(RuntimeError,'ownership'):
            self.disable_with_table([{'table':dict(family='ip',name=controller.TABLE)}])
        self.assertFalse(any('delete' in args or 'del' in args for args in self.calls))

    def test_render_and_identity_share_boot_namespace_ownership_contract(self):
        (self.root/'prepared.json').write_text('{"bypass_networks":["127.0.0.0/8"]}')
        with patch.object(controller,'STATE',self.root),patch.object(controller,'capture_owner',return_value=self.owner),patch.object(controller,'listening_ports',return_value=[22]):
            rules=controller.rules('canary')
        self.assertIn('comment "transparent-proxy-owner:'+self.owner['token']+'"',rules)
        self.assertIn('chain owner_'+self.owner['token']+' { }',rules)
        with patch.object(controller.pathlib.Path,'read_text',return_value='synthetic-boot\n'),patch.object(controller.os,'readlink',return_value='net:[42]'):
            owner=controller.capture_owner()
        self.assertEqual(owner['token'],hashlib.sha256(b'synthetic-boot\nnet:[42]').hexdigest()[:32])
        self.assertEqual(owner['boot_id'],'synthetic-boot')

    def test_stale_boot_refuses_all_cleanup(self):
        stale=dict(self.owner,boot_id='previous-boot')
        self.ownership.write_text(json.dumps(stale))
        with self.assertRaisesRegex(RuntimeError,'ownership'):
            self.disable_with_table(self.table('owner_'+self.owner['token']))
        self.assertFalse(any('delete' in args or 'del' in args for args in self.calls))

    def test_owned_table_allows_only_exact_cleanup(self):
        self.disable_with_table(self.table('owner_'+self.owner['token']))
        self.assertIn([controller.NFT,'delete','table','ip',controller.TABLE],self.calls)
        self.assertFalse(self.ownership.exists())
        self.assertFalse(json.loads((self.root/'status.json').read_text())['enabled'])

if __name__=='__main__':unittest.main()
