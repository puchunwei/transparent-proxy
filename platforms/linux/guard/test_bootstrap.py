"""Synthetic durable desired-state and runtime boundaries; no live changes."""
import json
import threading
import unittest
from unittest.mock import patch
import activation
import bootstrap
import test_activation
from test_activation import BOOT_A, BOOT_B

IDENTITY = {"boot_id":BOOT_A,"pid1_starttime":"100","pid1_namespace":"pid:[100]","network_namespace":"net:[200]"}

class BootstrapTests(unittest.TestCase):
    write = test_activation.ActivationTests.write
    denied = test_activation.ActivationTests.denied
    def setUp(self):
        test_activation.ActivationTests.setUp(self)
        self.lifecycle = self.directory / "lifecycle.json"
        self.runtime = self.stack.enter_context(patch.object(activation,"runtime_identity",return_value=IDENTITY.copy()))

    def desired(self, enabled=True):
        bootstrap.set_enabled(self.lifecycle, self.path, enabled)

    def test_new_runtime_replaces_old_committed_activation(self):
        self.desired(); first=bootstrap.prepare(self.lifecycle,self.path)
        self.runtime.return_value={**IDENTITY,"network_namespace":"net:[201]"}
        second=bootstrap.prepare(self.lifecycle,self.path)
        self.assertNotEqual(first["transaction"],second["transaction"])
        self.assertEqual(activation.check(self.path),"committed")

    def test_pid1_restart_same_kernel_changes_epoch(self):
        self.desired(); first=bootstrap.prepare(self.lifecycle,self.path)
        self.runtime.return_value={**IDENTITY,"pid1_starttime":"200"}
        second=bootstrap.prepare(self.lifecycle,self.path)
        self.assertNotEqual(first["transaction"],second["transaction"])

    def test_disabled_never_arms_and_revokes_current(self):
        self.desired(); bootstrap.prepare(self.lifecycle,self.path)
        self.desired(False)
        self.denied(bootstrap.prepare,self.lifecycle,self.path)
        self.denied(activation.check,self.path)
        self.assertFalse(bootstrap.status(self.lifecycle,self.path)["enabled"])

    def test_missing_desired_fails_closed(self):
        self.denied(bootstrap.prepare,self.lifecycle,self.path)
        self.assertFalse(self.path.exists())

    def test_same_runtime_is_idempotent_and_preserves_live_transaction(self):
        self.desired(); activation.begin(self.path,"deploy-1",60)
        before=self.path.read_bytes()
        self.assertEqual(bootstrap.prepare(self.lifecycle,self.path)["phase"],"applying")
        self.assertEqual(before,self.path.read_bytes())

    def test_revoked_or_expired_same_runtime_is_not_rearmed(self):
        for phase in ("revoked","applying"):
            self.desired(); self.write(phase=phase,deadline=99)
            self.denied(bootstrap.prepare,self.lifecycle,self.path)

    def test_new_runtime_does_not_replay_old_applying_transaction(self):
        self.desired(); activation.begin(self.path,"old-deploy",60)
        self.runtime.return_value={**IDENTITY,"network_namespace":"net:[300]"}
        self.assertNotEqual(bootstrap.prepare(self.lifecycle,self.path)["transaction"],"old-deploy")

    def test_legacy_unbound_record_is_not_implicitly_adopted(self):
        self.desired(); self.write()
        data=json.loads(self.path.read_text());data.pop("runtime_identity")
        self.path.write_text(json.dumps(data))
        self.denied(activation.check,self.path)
        self.denied(bootstrap.prepare,self.lifecycle,self.path)

    def test_concurrent_prepare_only_publishes_one_transaction(self):
        self.desired(); values=[]; errors=[]
        def reconcile():
            try: values.append(bootstrap.prepare(self.lifecycle,self.path)["transaction"])
            except Exception as e: errors.append(e)
        threads=[threading.Thread(target=reconcile) for _ in range(6)]
        for thread in threads:thread.start()
        for thread in threads:thread.join()
        self.assertEqual(errors,[]);self.assertEqual(len(set(values)),1)

    def test_unsafe_desired_is_rejected(self):
        self.desired();self.lifecycle.chmod(0o666)
        self.denied(bootstrap.prepare,self.lifecycle,self.path)

if __name__=="__main__":unittest.main()
