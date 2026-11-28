"""OFF preserves the explicit network boundary; synthetic process boundary only."""
import copy
import json
import subprocess
import unittest
from unittest.mock import patch
from test_recovery import SimulatedRecovery, r

class ProtectedRecoveryTests(unittest.TestCase):
    def test_requires_backend_and_explicit_configuration_before_commands(self):
        with self.assertRaises(r.RecoveryError):
            r.Recovery(preserve_protected_lock=True)
        task=r.Recovery(preserve_backend=True,preserve_protected_lock=True)
        with patch.object(r,'load_protected_settings',return_value={'host_lock':{'docker_mode':'legacy'}}), \
             patch.object(task,'command') as command:
            with self.assertRaises(r.RecoveryError):task.apply()
            command.assert_not_called()

    def test_protected_off_cleans_capture_but_retains_host_boundary(self):
        task=SimulatedRecovery()
        task.preserve_protected_lock=True
        task.units=tuple(u for u in task.units if u not in ('transparent-proxy-xray.service','ai-egress-lock.service'))
        before=copy.deepcopy(task.host_lock)
        with task.isolated():task.cleanup()
        self.assertIsNone(task.host_capture)
        self.assertEqual(before,task.host_lock)
        self.assertTrue(all(x['capture'] is None and x['guard'] is None for x in task.snapshots.values()))
        self.assertFalse(any('ai_egress_lock' in a for _,a in task.mutations))

    def test_missing_or_foreign_retained_boundary_fails(self):
        for value in (None,[{'table':{'family':'inet','name':'ai_egress_lock','comment':'foreign'}}]):
            task=SimulatedRecovery();task.preserve_protected_lock=True;task.host_lock=value
            with self.subTest(value=value),task.isolated(),self.assertRaises(r.RecoveryError):task.cleanup()

    def test_masked_manager_proves_inactive_before_cleanup(self):
        task=r.Recovery(preserve_backend=True,preserve_protected_lock=True)
        calls=[]
        def command(argv,**kwargs):
            calls.append(argv)
            if argv[-1]=='--property=LoadState':return subprocess.CompletedProcess(argv,0,'LoadState=masked\n','')
            return subprocess.CompletedProcess(argv,0,'LoadState=masked\nActiveState=inactive\nMainPID=0\nControlPID=0\nTasksCurrent=0\nControlGroup=\n','')
        # Only masked manager is allowed, other managed units must remain identifiable.
        task.units=('ai-egress-manager.service',)
        with patch.object(task,'preflight_legacy'),patch.object(task,'nft_table',return_value=None), \
             patch.object(task,'command',side_effect=command),patch.object(r.Path,'iterdir',return_value=[]):
            task.stop_units()
        self.assertTrue(any('ActiveState' in a[-1] for a in calls))
        self.assertFalse(any(a[1:3]==['disable','--now'] for a in calls))

    def test_install_boundary_precedes_any_service_stop(self):
        task=r.Recovery(preserve_backend=True,preserve_protected_lock=True)
        events=[]
        with patch.object(task,'prepare_protected_lock',side_effect=lambda:events.append('protect')), \
             patch.object(task,'stop_units',side_effect=lambda:events.append('stop')), \
             patch.object(task,'verify_stopped'),patch.object(task,'cleanup',side_effect=lambda:events.append('clean')):
            task.apply()
        self.assertEqual(events,['protect','stop','clean'])

if __name__=='__main__':unittest.main()
