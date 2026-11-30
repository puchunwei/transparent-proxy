"""Durable startup, egress gate policy, Docker explicit network and the startup ledger path."""
import json
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from core import lifecycle, state, worker
from core.config import minimal_device, validate_v2
from tproxy.config import Error


class Result:
    def __init__(self, code=0, stdout=""):
        self.returncode, self.stdout = code, stdout


class Recorder:
    def __init__(self, code=0, stdout=""):
        self.calls, self.code, self.stdout = [], code, stdout

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        return Result(self.code, self.stdout)


class Scratch(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.environ.get("TPROXY_TEST_ARTIFACTS"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def settings(self, mode=None):
        path = self.root / "settings.json"
        lock = {"proxy_ips": ["203.0.113.10"], "proxy_port": 20443}
        if mode:
            lock["docker_mode"] = mode
        path.write_text(json.dumps({"host_lock": lock}))
        return path


class GatePolicy(Scratch):
    def test_mode_follows_the_durable_intent_like_the_legacy_gate(self):
        explicit = {"host_lock": {"docker_mode": "explicit"}}
        native = {"host_lock": {"docker_mode": "transparent"}}
        self.assertEqual(lifecycle.gate_mode(explicit, True), "full")
        self.assertEqual(lifecycle.gate_mode(native, True), "full")
        self.assertEqual(lifecycle.gate_mode(explicit, False), "protected")
        self.assertIsNone(lifecycle.gate_mode(native, False))
        self.assertIsNone(lifecycle.gate_mode({"host_lock": {}}, False))
        self.assertIsNone(lifecycle.gate_mode(None, True))
        with self.assertRaises(ValueError):
            lifecycle.gate_mode({"host_lock": {"docker_mode": "other"}}, False)

    def test_apply_gate_runs_the_bundled_host_lock(self):
        script = str(lifecycle.GUARD / "host_lock.py")
        for mode, durable, wanted in (("explicit", True, ["apply"]), ("explicit", False, ["--protected-only", "apply"]),
                                      ("transparent", False, None)):
            path = self.settings(mode)
            run = Recorder()
            with self.subTest(mode=mode, durable=durable):
                lifecycle.apply_gate(durable, path=path, run=run)
                expected = [] if wanted is None else [[lifecycle.PYTHON, "-B", script, "--config", str(path), *wanted]]
                self.assertEqual(run.calls, expected)
        run = Recorder()
        lifecycle.apply_gate(False, path=self.settings("transparent"), run=run, remove=True)
        self.assertEqual(run.calls[0][-1], "remove")
        self.assertIsNone(lifecycle.apply_gate(True, path=self.root / "absent.json", run=Recorder()))
        with self.assertRaisesRegex(RuntimeError, "apply failed"):
            lifecycle.apply_gate(True, path=self.settings("explicit"), run=Recorder(1))

    def test_docker_network_only_in_explicit_mode(self):
        run = Recorder(stdout='{"ready": true, "created": false, "network": null}')
        self.assertEqual(lifecycle.ensure_network(path=self.settings("explicit"), run=run),
                         {"ready": True, "created": False, "network": None})
        self.assertEqual(run.calls[0][2:4], [str(lifecycle.GUARD / "docker_network.py"), "ensure"])
        run = Recorder()
        self.assertIsNone(lifecycle.ensure_network(path=self.settings("transparent"), run=run))
        self.assertIsNone(lifecycle.ensure_network(path=self.root / "absent.json", run=run))
        self.assertEqual(run.calls, [])
        with self.assertRaisesRegex(RuntimeError, "explicit network"):
            lifecycle.ensure_network(path=self.settings("explicit"), run=Recorder(1))


class FakeGuard:
    def __init__(self, enabled=None):
        self.events, self.value = [], enabled
        outer = self

        class Bootstrap:
            @staticmethod
            def load_lifecycle(path, owner=0):
                if outer.value is None:
                    raise FileNotFoundError(path)
                return {"version": 1, "enabled": outer.value}

            @staticmethod
            def set_enabled(lifecycle_path, activation_path, enabled, owner=0):
                outer.events.append(("set_enabled", enabled, Path(outer.durable).exists()))
                outer.value = enabled

        class Activation:
            @staticmethod
            def check(path, allow_root_owner_uid=0):
                outer.events.append(("check", str(path)))
        self.bootstrap, self.activation, self.durable = Bootstrap, Activation, None

    def __call__(self):
        return self.bootstrap, self.activation


class DurableIntent(Scratch):
    def paths(self):
        lifecycle_path = self.root / "lifecycle.json"
        lifecycle_path.write_text("{}")
        return dict(lifecycle=lifecycle_path, activation=self.root / "activation.json", durable=self.root / "durable.json")

    def test_enable_pins_the_device_before_publishing_the_intent(self):
        guard, paths = FakeGuard(False), self.paths()
        guard.durable = paths["durable"]
        with patch.object(lifecycle, "guard", guard):
            lifecycle.record_enable(b'{"device": 1}', **paths)
            self.assertEqual(guard.events, [("set_enabled", True, True)])
            self.assertEqual(lifecycle.pinned(paths["durable"]), lifecycle.digest(b'{"device": 1}'))
            self.assertEqual(paths["durable"].stat().st_mode & 0o777, 0o600)
            lifecycle.record_disable(**paths)
            self.assertEqual(guard.events[-1], ("set_enabled", False, True))
            self.assertFalse(paths["durable"].exists())

    def test_startup_needs_intent_the_pinned_device_and_an_authorized_runtime(self):
        guard, paths = FakeGuard(None), self.paths()
        guard.durable = paths["durable"]
        with patch.object(lifecycle, "guard", guard):
            self.assertFalse(lifecycle.startup_allowed(b"device", **paths))
            guard.value = False
            self.assertFalse(lifecycle.startup_allowed(b"device", **paths))
            guard.value = True
            with self.assertRaisesRegex(ValueError, "changed since durable capture"):
                lifecycle.startup_allowed(b"device", **paths)
            lifecycle.write_private(paths["durable"], {"version": 1, "device_sha256": lifecycle.digest(b"device")})
            with self.assertRaisesRegex(ValueError, "changed since durable capture"):
                lifecycle.startup_allowed(b"edited device", **paths)
            self.assertTrue(lifecycle.startup_allowed(b"device", **paths))
            self.assertEqual(guard.events[-1], ("check", str(paths["activation"])))
        self.assertFalse(lifecycle.enabled(self.root / "missing.json"))
        (self.root / "bad.json").write_text('{"version": 2, "device_sha256": "x"}')
        with self.assertRaises(ValueError):
            lifecycle.pinned(self.root / "bad.json")


class Ops:
    def __init__(self, capture="c" * 32, abandoned=True):
        self.events, self.capture_value, self.abandoned_value = [], capture, abandoned

    def preflight(self, device):
        self.events.append("preflight")

    def start(self):
        self.events.append("start")

    def capture(self):
        return self.capture_value

    def stop(self):
        self.events.append("stop")

    def abandoned(self):
        self.events.append("abandoned")
        return self.abandoned_value


class StartupLedger(Scratch):
    def test_container_reboot_same_kernel_requires_new_identity_and_abandoned_scope(self):
        boot = "873baab2-83de-4cbf-9213-5ce99c56c138"
        identity = dict(boot_id=boot, pid1_starttime="1", pid1_namespace="pid:[10]", network_namespace="net:[20]")
        def ledger(ops, start):
            return state.Trial(self.root, ops, boot, clock=lambda: 100.0,
                               runtime_identity=dict(identity, pid1_starttime=start))
        initial = ledger(Ops(), "1").startup(minimal_device())
        self.assertEqual(initial["runtime_identity"], identity)
        with self.assertRaisesRegex(Error, "already exists"):
            ledger(Ops(), "1").startup(minimal_device())
        with self.assertRaisesRegex(Error, "Resources remain"):
            ledger(Ops(abandoned=False), "2").startup(minimal_device())
        self.assertFalse(ledger(Ops(), "2").current(initial))
        ops = Ops()
        new = ledger(ops, "2").startup(minimal_device())
        self.assertEqual(ops.events, ["abandoned", "preflight", "start"])
        self.assertEqual(new["runtime_identity"]["pid1_starttime"], "2")
        # A legacy record has no way to distinguish a restart in the same kernel.
        del new["runtime_identity"]
        state.atomic(ledger(ops, "2").path, new)
        with self.assertRaisesRegex(Error, "already exists"):
            ledger(Ops(), "3").startup(minimal_device())

    def ledger(self, ops, boot="boot-a"):
        return state.Trial(self.root, ops, boot, clock=lambda: 100.0)

    def test_startup_commits_after_verifying_capture(self):
        ops = Ops()
        record = self.ledger(ops).startup(minimal_device())
        self.assertEqual((record["phase"], record["capture"]), ("committed", "c" * 32))
        self.assertEqual(ops.events, ["preflight", "start"])
        self.assertEqual(self.ledger(ops).read()["phase"], "committed")
        with self.assertRaisesRegex(Error, "already exists for this boot"):
            self.ledger(ops).startup(minimal_device())

    def test_failed_startup_withdraws_and_prior_boot_records_are_archived(self):
        ops = Ops(capture=None)
        with self.assertRaisesRegex(Error, "unavailable at startup"):
            self.ledger(ops).startup(minimal_device())
        self.assertEqual(ops.events, ["preflight", "start", "stop"])
        self.assertIsNone(self.ledger(ops).read())
        self.ledger(Ops()).startup(minimal_device())
        ops = Ops()
        self.ledger(ops, boot="boot-b").startup(minimal_device())
        self.assertEqual(ops.events, ["abandoned", "preflight", "start"])
        stuck = Ops(abandoned=False)
        with self.assertRaisesRegex(Error, "another boot"):
            self.ledger(stuck, boot="boot-c").startup(minimal_device())


class FilesystemRoot(unittest.TestCase):
    def test_only_the_filesystem_root_may_carry_a_mapped_owner(self):
        from tproxy import config
        mapped, root, other = (types.SimpleNamespace(st_uid=uid) for uid in (505, 0, 1000))
        # A host whose filesystem root a mapped user owns trusts that user for directories.
        with patch.object(config.os, "stat", return_value=types.SimpleNamespace(st_uid=505)):
            self.assertEqual(config.trusted_owners(), {0, 505})
            self.assertTrue(config.root_controlled(Path("/usr/local"), mapped))
            self.assertTrue(config.root_controlled(Path("/etc"), root))
            self.assertFalse(config.root_controlled(Path("/usr/local"), other))
        # An ordinary host trusts root only.
        with patch.object(config.os, "stat", return_value=types.SimpleNamespace(st_uid=0)):
            self.assertEqual(config.trusted_owners(), {0})
            self.assertFalse(config.root_controlled(Path("/usr/local"), mapped))
        with patch.object(lifecycle.os, "stat", return_value=types.SimpleNamespace(st_uid=505)):
            self.assertEqual(lifecycle.root_owner(), 505)
        with patch.object(lifecycle.os, "stat", return_value=types.SimpleNamespace(st_uid=1234)):
            self.assertEqual(lifecycle.root_owner(), 1234)


class EnableGuard(unittest.TestCase):
    def test_only_a_committed_trial_of_the_installed_device_can_be_pinned(self):
        device = validate_v2(minimal_device())
        installed = json.dumps(minimal_device()).encode()
        record = {"boot": "b", "phase": "committed", "device": device, "capture": "c" * 32}
        ops = types.SimpleNamespace(capture=lambda: "c" * 32)
        self.assertTrue(worker.enable_allowed(record, "b", installed, ops))
        for change in (dict(phase="trial"), dict(boot="other"), dict(capture="d" * 32),
                       dict(device=validate_v2(dict(minimal_device(), capture={"lease_seconds": 30})))):
            with self.subTest(change=change):
                self.assertFalse(worker.enable_allowed(dict(record, **change), "b", installed, ops))
        self.assertFalse(worker.enable_allowed(None, "b", installed, ops))
        self.assertFalse(worker.enable_allowed(record, "b", installed, None))


if __name__ == "__main__":
    unittest.main()
