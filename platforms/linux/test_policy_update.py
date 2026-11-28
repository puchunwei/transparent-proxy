"""Bounded maintenance cannot authorize arbitrary policy drift or stale leases."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import controller


class PolicyUpdateTests(unittest.TestCase):
    def record(self):
        return dict(version=1, transaction='synthetic-policy-01', created_at=1000,
                    deadline=1180, source_hashes=['a' * 64, 'b' * 64])

    def test_only_exact_bounded_source_hashes_are_authorized(self):
        self.assertTrue(hasattr(controller, 'validate_policy_update'),
                        'controller needs bounded policy maintenance validation')
        record = self.record()
        self.assertEqual(controller.validate_policy_update(record, 'a' * 64, now=1001), record)
        for updates, source, now in [
            ({}, 'c' * 64, 1001), ({}, 'a' * 64, 1180), ({}, 'a' * 64, 999),
            ({'deadline': 1181}, 'a' * 64, 1001),
            ({'created_at': float('nan')}, 'a' * 64, 1001),
            ({'deadline': float('inf')}, 'a' * 64, 1001),
            ({'source_hashes': ['a' * 64, 'garbage']}, 'a' * 64, 1001),
            ({'transaction': '../elsewhere'}, 'a' * 64, 1001),
            ({'extra': True}, 'a' * 64, 1001),
        ]:
            with self.subTest(updates=updates, source=source, now=now):
                with self.assertRaises(ValueError):
                    controller.validate_policy_update(dict(record, **updates), source, now=now)

    def test_missing_record_does_not_allow_drift_and_owner_file_is_rejected(self):
        self.assertTrue(hasattr(controller, 'policy_update'),
                        'controller needs secure maintenance-file reader')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'maintenance.json'
            device = {'policy_update_file': str(path)}
            with patch.object(controller, 'DEVICE', device):
                self.assertIsNone(controller.policy_update('a' * 64, now=1001))
                path.write_text(json.dumps(self.record()))
                path.chmod(0o600)
                if os.geteuid() != 0:
                    with self.assertRaises(ValueError):
                        controller.policy_update('a' * 64, now=1001)

    def test_valid_maintenance_keeps_lease_with_listener_down(self):
        self.assertTrue(hasattr(controller, 'policy_update'),
                        'controller needs secure maintenance-file reader')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source.json'; source.write_text('{"new":true}')
            (root / 'prepared.json').write_text(json.dumps({'source_sha256': 'a' * 64}))
            def finish():
                controller.STOP = True
            with patch.object(controller, 'SOURCE', source), patch.object(controller, 'STATE', root), \
                 patch.object(controller, 'enable'), patch.object(controller, 'disable'), \
                 patch.object(controller, 'STOP', False), patch.object(controller, 'listener_ready', return_value=False), \
                 patch.object(controller, 'http_ok', side_effect=AssertionError('maintenance must not run readiness probes')), \
                 patch.object(controller, 'policy_update', return_value=self.record()), \
                 patch.object(controller, 'renew', side_effect=finish) as renew:
                controller.supervise('all')
            renew.assert_called_once_with()
            health = json.loads((root / 'health.json').read_text())
            self.assertEqual(health['state'], 'MAINTENANCE')
            self.assertEqual(health['transaction'], self.record()['transaction'])

    def test_expiry_does_not_preserve_core_failure(self):
        self.assertTrue(hasattr(controller, 'policy_update'),
                        'controller needs secure maintenance-file reader')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source.json'; source.write_text('{"new":true}')
            (root / 'prepared.json').write_text(json.dumps({'source_sha256': 'a' * 64}))
            with patch.object(controller, 'SOURCE', source), patch.object(controller, 'STATE', root), \
                 patch.object(controller, 'enable'), patch.object(controller, 'disable') as disable, \
                 patch.object(controller, 'STOP', False), \
                 patch.object(controller, 'policy_update', side_effect=ValueError('Expired update')):
                with self.assertRaises(ValueError):
                    controller.supervise('all')
            disable.assert_called_once_with()

    def test_maintenance_notify_requires_real_bound_readiness(self):
        for listener, prepared_matches, local, public, accepted in (
                (True,True,True,True,True),(False,True,True,True,False),
                (True,False,True,True,False),(True,True,False,True,False),
                (True,True,True,False,False)):
            with self.subTest(listener=listener,prepared=prepared_matches,local=local,public=public),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);source=root/'source.json';source.write_text('{}')
                digest=hashlib.sha256(source.read_bytes()).hexdigest()
                (root/'prepared.json').write_text(json.dumps({'source_sha256':digest if prepared_matches else 'a'*64}))
                def finish():controller.STOP=True
                def probe(url,*args):return public if url=='public' else local
                with patch.object(controller,'SOURCE',source),patch.object(controller,'STATE',root), \
                     patch.object(controller,'DEVICE',{'health_urls':{'local':'local'},'public_probe_url':'public'}), \
                     patch.object(controller,'enable'),patch.object(controller,'disable'), \
                     patch.object(controller,'STOP',False),patch.object(controller,'listener_ready',return_value=listener), \
                     patch.object(controller,'policy_update',return_value=self.record()), \
                     patch.object(controller,'http_ok',side_effect=probe),patch.object(controller,'renew',side_effect=finish), \
                     patch.dict(os.environ,{'NOTIFY_SOCKET':'/synthetic/notify'}),patch.object(controller,'notify_ready') as notify:
                    controller.supervise('all')
                self.assertEqual(notify.call_count,int(accepted))
                self.assertEqual(json.loads((root/'health.json').read_text())['state'],'MAINTENANCE')


if __name__ == '__main__':
    unittest.main()
