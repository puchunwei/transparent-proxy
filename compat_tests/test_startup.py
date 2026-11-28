"""Startup authorization contracts using synthetic inputs and in-memory storage."""
import copy
import io
import json
import sys
import unittest
import uuid
from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import call, patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "platforms/linux/guard"), *sys.path]):
    import activation
    import bootstrap


class StartupContract(unittest.TestCase):
    def setUp(self):
        self.lifecycle = Path("/fixture/desired.json")
        self.state = Path("/fixture/current.json")
        self.records = {self.lifecycle: {"version": 1, "enabled": True}}
        self.identity = {
            "boot_id": "00000000-0000-4000-8000-000000000001",
            "pid1_starttime": "31",
            "pid1_namespace": "pid:[41]",
            "network_namespace": "net:[51]",
        }
        mocks = ExitStack()
        self.addCleanup(mocks.close)
        self.lock = mocks.enter_context(patch.object(activation, "write_lock", side_effect=lambda *a: nullcontext()))
        self.desired = mocks.enter_context(patch.object(bootstrap, "load_lifecycle", side_effect=self.read))
        self.current = mocks.enter_context(patch.object(activation, "load_state", side_effect=self.read))
        self.write = mocks.enter_context(patch.object(activation, "atomic_state", side_effect=self.save))
        mocks.enter_context(patch.object(activation, "runtime_identity", side_effect=lambda: self.identity.copy()))
        mocks.enter_context(patch.object(activation, "boot_id", return_value=self.identity["boot_id"]))
        mocks.enter_context(patch.object(activation.time, "monotonic", return_value=100.0))
        mocks.enter_context(patch.object(bootstrap.uuid, "uuid4", side_effect=[uuid.UUID(int=1), uuid.UUID(int=2)]))

    def read(self, path, owner):
        if path not in self.records:
            raise FileNotFoundError
        return copy.deepcopy(self.records[path])

    def save(self, path, value, owner):
        self.records[path] = copy.deepcopy(value)

    def lease(self, phase="committed", deadline=150.0):
        return {"transaction": "fixture-tx", "phase": phase, "boot_id": self.identity["boot_id"],
                "runtime_identity": self.identity.copy(), "deadline_monotonic": deadline}

    def invoke(self, main, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_default_prepare_and_check_resolve_system_configuration_paths(self):
        self.desired.return_value = {"version": 1, "enabled": True}
        self.desired.side_effect = None
        code, output, error = self.invoke(bootstrap.main, "prepare")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(output)["phase"], "committed")
        lifecycle, owner = self.desired.call_args.args
        state, state_owner = self.current.call_args.args
        self.assertEqual((owner, state_owner), (0, 0))
        self.assertEqual((lifecycle, state), (Path("/etc/transparent-proxy/lifecycle.json"),
                                              Path("/etc/transparent-proxy/activation.json")))
        self.assertEqual(self.lock.call_args_list, [call(lifecycle, 0), call(state, 0)])

        self.write.reset_mock()
        self.lock.reset_mock()
        self.assertEqual(self.invoke(activation.main), (0, "activation: committed\n", ""))
        self.current.assert_called_with(state, 0)
        self.assertEqual(activation.check(), "committed")
        self.current.assert_called_with(state, 0)
        self.lock.assert_not_called()
        self.write.assert_not_called()

    def test_cli_path_and_function_overrides(self):
        code, output, error = self.invoke(bootstrap.main, "prepare", "--lifecycle", str(self.lifecycle),
                                          "--state", str(self.state))
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(output), self.records[self.state])
        self.desired.assert_called_once_with(self.lifecycle, 0)
        self.write.assert_called_once_with(self.state, self.records[self.state], 0)
        self.assertEqual(self.invoke(activation.main, "check", "--state", str(self.state)),
                         (0, "activation: committed\n", ""))

        other_lifecycle, other_state = Path("/other/desired.json"), Path("/other/current.json")
        self.records[other_lifecycle] = {"version": 1, "enabled": True}
        record = bootstrap.prepare(other_lifecycle, other_state)
        self.assertEqual(self.records[other_state], record)
        self.assertNotEqual(record["transaction"], self.records[self.state]["transaction"])
        self.assertEqual(activation.check(other_state, record["transaction"]), "committed")
        self.current.assert_called_with(other_state, 0)

    def test_unreadable_override_cannot_use_another_valid_record(self):
        self.records[self.state] = self.lease()
        missing = Path("/fixture/missing.json")
        for main, args, reader in [
            (activation.main, ["check", "--state", str(missing)], self.current),
            (bootstrap.main, ["prepare", "--lifecycle", str(missing)], self.desired),
        ]:
            with self.subTest(args=args):
                code, output, error = self.invoke(main, *args)
                self.assertEqual((code, output), (1, ""))
                self.assertIn("denied", error)
                reader.assert_called_once_with(missing, 0)
        self.write.assert_not_called()

    def test_invalid_arguments_denied_before_read_or_write(self):
        for main, args in [(bootstrap.main, []), (bootstrap.main, ["prepare", "--enabled", "true"]),
                           (activation.main, ["check", "--seconds", "120"])]:
            with self.subTest(args=args):
                code, output, error = self.invoke(main, *args)
                self.assertEqual((code, output), (1, ""))
                self.assertIn("denied", error)
        self.desired.assert_not_called()
        self.current.assert_not_called()
        self.write.assert_not_called()

    def test_durable_off_precedes_revocation_and_blocks_new_runtime(self):
        self.records[self.state] = self.lease()
        self.assertEqual(bootstrap.set_enabled(self.lifecycle, self.state, False), {"enabled": False})
        self.assertEqual(self.write.call_args_list, [
            call(self.lifecycle, {"version": 1, "enabled": False}, 0),
            call(self.state, self.lease(phase="revoked"), 0),
        ])
        self.identity["pid1_starttime"] = "32"
        self.write.reset_mock()
        with self.assertRaisesRegex(activation.GuardError, "^disabled$"):
            bootstrap.prepare(self.lifecycle, self.state)
        with self.assertRaisesRegex(activation.GuardError, "^revoked$"):
            activation.check(self.state)
        self.write.assert_not_called()

    def test_same_runtime_reuses_active_transaction_and_rejects_stale_leases(self):
        for phase in ("applying", "committed"):
            with self.subTest(phase=phase):
                record = self.lease(phase=phase)
                self.records[self.state] = record
                self.assertEqual(bootstrap.prepare(self.lifecycle, self.state), record)
                self.assertEqual(activation.check(self.state, "fixture-tx"), phase)
        for record, reason in [(self.lease("applying", 100.0), "expired"), (self.lease("revoked"), "revoked")]:
            with self.subTest(reason=reason):
                self.records[self.state] = record
                with self.assertRaisesRegex(activation.GuardError, "^" + reason + "$"):
                    bootstrap.prepare(self.lifecycle, self.state)
        self.write.assert_not_called()

    def test_runtime_replacement_issues_new_authorization(self):
        self.records[self.state] = self.lease("applying")
        self.identity["network_namespace"] = "net:[52]"
        with self.assertRaisesRegex(activation.GuardError, "^runtime-identity$"):
            activation.check(self.state)
        new = bootstrap.prepare(self.lifecycle, self.state)
        self.assertEqual(new, {**self.lease(), "transaction": "boot-" + uuid.UUID(int=1).hex,
                               "deadline_monotonic": 100.0})
        self.write.assert_called_once_with(self.state, new, 0)
        self.assertEqual(activation.check(self.state, new["transaction"]), "committed")

    def test_missing_state_requires_durable_opt_in(self):
        self.records.clear()
        with self.assertRaises(FileNotFoundError):
            activation.check(self.state)
        with self.assertRaisesRegex(activation.GuardError, "^lifecycle-missing$"):
            bootstrap.prepare(self.lifecycle, self.state)
        self.write.assert_not_called()
        self.records[self.lifecycle] = {"version": 1, "enabled": True}
        new = bootstrap.prepare(self.lifecycle, self.state)
        self.assertEqual(self.records[self.state]["phase"], "committed")
        self.assertEqual(activation.check(self.state), "committed")
        self.write.assert_called_once_with(self.state, new, 0)
