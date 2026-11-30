import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import cli
from core import state, worker


class OperatorTransactions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ops = Mock()
        self.ops.capture.return_value = "c" * 32
        self.clock = Mock(return_value=100.0)
        self.trial = state.Trial(Path(self.temp.name), self.ops, "synthetic-boot", self.clock)
        self.device = {"schema_version": 2, "backend": "direct"}

    def test_arm_before_start_then_commit_invalidates_queued_expiry(self):
        record = self.trial.start(self.device, 600)
        self.assertEqual([c[0] for c in self.ops.method_calls], ["preflight", "arm", "start", "capture"])
        self.ops.arm.assert_called_once_with(record["id"], 600)
        self.assertEqual(record["deadline"], 700)
        self.trial.commit()
        self.trial.expire(record["id"])
        self.ops.stop.assert_not_called()
        self.trial.off()
        self.ops.stop.assert_called_once()
        self.assertIsNone(self.trial.read())

    def test_expired_trial_and_changed_capture_cannot_commit(self):
        record = self.trial.start(self.device, 60)
        self.ops.capture.return_value = "b" * 32
        with self.assertRaises(state.Error):
            self.trial.commit()
        self.ops.capture.return_value = record["capture"]
        self.clock.return_value = 160.0
        with self.assertRaises(state.Error):
            self.trial.commit()
        self.trial.expire(record["id"])
        self.ops.stop.assert_called_once()

    def test_failed_timer_never_starts_services(self):
        def arm(*args):
            self.assertEqual(self.trial.read()["phase"], "arming")
            raise OSError()
        self.ops.arm.side_effect = arm
        with self.assertRaises(OSError):
            self.trial.start(self.device, 600)
        self.ops.start.assert_not_called()
        self.ops.stop.assert_not_called()

    def test_uncertain_start_and_failed_cleanup_remain_recoverable(self):
        self.ops.start.side_effect = TimeoutError()
        self.ops.stop.side_effect = OSError()
        with self.assertRaises(OSError):
            self.trial.start(self.device, 600)
        self.assertIsNotNone(self.trial.read())
        self.ops.stop.side_effect = None
        self.trial.off()
        self.assertIsNone(self.trial.read())

    def test_no_authority_for_foreign_or_missing_transaction(self):
        self.trial.off()
        record = self.trial.start(self.device, 600)
        self.trial.expire("a" * 32)
        with self.assertRaises(state.Error):
            self.trial.start(self.device, 600)
        self.trial.boot = "another-boot"
        self.trial.expire(record["id"])
        self.ops.stop.assert_not_called()

    def test_off_after_reboot_verifies_resources_are_gone(self):
        self.trial.start(self.device, 600)
        self.trial.boot = "replacement-boot"
        self.ops.abandoned.return_value = False
        with self.assertRaises(state.Error):
            self.trial.off()
        self.ops.abandoned.return_value = True
        self.assertTrue(self.trial.off())
        self.ops.stop.assert_not_called()
        self.assertIsNone(self.trial.read())

    def test_malformed_authorization_does_not_run_commands(self):
        record = self.trial.start(self.device, 600)
        self.ops.reset_mock()
        for field, value in (("deadline", float("nan")), ("capture", 4), ("phase", "unknown")):
            with self.subTest(field=field):
                self.trial.path.write_text(json.dumps({**record, field: value}))
                with self.assertRaises(state.Error):
                    self.trial.off()
        self.ops.stop.assert_not_called()


class PublicCLI(unittest.TestCase):
    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = cli.main([str(x) for x in args])
        return result, out.getvalue(), err.getvalue()

    def test_missing_render_config_reports_its_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.json"
            code, out, err = self.invoke("render", "--config", path)
            self.assertEqual((code, out), (1, ""))
            self.assertIn("FileNotFoundError", err)
            self.assertIn(str(path), err)

    def test_unknown_device_field_reports_validation_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "device.json"
            path.write_text(json.dumps({"schema_version": 2, "backend": "direct", "extra": 1}))
            self.assertIn("ValueError: Unknown or missing device field", self.invoke("render", "--config", path)[2])

    def test_foreign_errors_do_not_echo_values(self):
        from tproxy.config import describe
        self.assertEqual(describe(KeyError("secret-key")), "KeyError")
        error = UnicodeDecodeError("utf8", b"x", 0, 1, "secret-key")
        self.assertEqual(describe(error), "UnicodeDecodeError")

    def test_operator_error_is_one_bounded_printable_line(self):
        from tproxy.config import Error, describe
        self.assertEqual(describe(Error("a\nb\x1bc")), "Error: a b c")
        self.assertLessEqual(len(describe(Error("a" * 500))), 300)

    def test_missing_argument_names_the_option(self):
        code, out, err = self.invoke("up", "--trial")
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("tproxy: invalid arguments:"))
        self.assertIn("--trial", err)

    def test_invalid_network_does_not_print_the_config_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "device.json"
            device = {"schema_version": 2, "backend": "direct", "exclusions": {"networks": ["secret-key"]}}
            path.write_text(json.dumps(device))
            code, out, err = self.invoke("render", "--config", path)
            self.assertEqual((code, out), (1, ""))
            self.assertNotIn("secret-key", err)

    def test_worker_command_diagnostics_only_name_known_actions(self):
        for args, label in ((["expire", "secret-key"], "expire"), (["secret-key"], "unknown")):
            result = subprocess.run([sys.executable, "-B", worker.__file__, *args], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn(f"tproxy worker {label}: rejected: Error: Invalid worker command", result.stderr)
            self.assertNotIn("secret-key", result.stderr)

    def test_worker_diagnostic_actions_match_the_dispatcher(self):
        import ast
        import inspect
        tree = ast.parse(inspect.getsource(worker.run_worker))
        dispatched = {node.comparators[0].value for node in ast.walk(tree)
                      if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name)
                      and node.left.id == "action" and isinstance(node.comparators[0], ast.Constant)}
        self.assertEqual(worker.COMMANDS, dispatched | {"expire"})

    def test_literal_reasons_of_value_and_runtime_subclasses_are_shown(self):
        from core import installation, lifecycle
        from tproxy.config import describe
        try:
            raise installation.InstallationError("System installation requires root")
        except installation.InstallationError as error:
            self.assertEqual(describe(error), "InstallationError: System installation requires root")
        # assertRaises drops the traceback describe() inspects, so catch directly.
        for action, expected in (("apply", "Egress gate apply failed"), ("remove", "Egress gate remove failed")):
            try:
                lifecycle.host_lock(action, run=lambda *a, **k: SimpleNamespace(returncode=1))
            except RuntimeError as error:
                self.assertEqual(describe(error), "RuntimeError: " + expected)
            else:
                self.fail("host_lock accepted a failed command")

    def test_formatted_subclass_messages_stay_hidden(self):
        import ipaddress
        from tproxy.config import describe
        secret = "secret-key"
        for parse in (lambda: json.loads("{" + secret), lambda: ipaddress.IPv4Address(secret),
                      lambda: ipaddress.ip_network(secret)):
            try:
                parse()
            except ValueError as error:
                self.assertIsNotNone(error.__traceback__)
                self.assertEqual(describe(error), type(error).__name__)
            else:
                self.fail("parser accepted a secret")
        try:
            raise RuntimeError("systemctl " + secret + " failed")
        except RuntimeError as error:
            self.assertEqual(describe(error), "RuntimeError")

    def test_init_render_diff_use_only_specified_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "device.json"
            self.assertEqual(self.invoke("init", "--backend", "direct", "--config", config)[0], 0)
            self.assertNotEqual(self.invoke("init", "--config", config)[0], 0)
            code, backend, err = self.invoke("render", "--config", config, "--format", "backend")
            self.assertEqual((code, err), (0, ""))
            self.assertTrue(json.loads(backend)["outbounds"])
            artifact = Path(tmp) / "reference"
            artifact.write_text(backend)
            result = self.invoke("render", "--config", config, "--format", "backend", "--diff", artifact)
            self.assertEqual((result[0], json.loads(result[1])["identical"]), (0, True))
            artifact.write_text("synthetic-sensitive-input")
            result = self.invoke("render", "--config", config, "--format", "backend", "--diff", artifact)
            self.assertEqual((result[0], json.loads(result[1])["identical"]), (1, False))
            self.assertNotIn("synthetic-sensitive-input", "".join(result[1:]))

    def test_invalid_source_diagnostics_do_not_echo_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "device.json"
            config.write_text('{"schema_version":2,"synthetic-sensitive-input":true}')
            code, out, err = self.invoke("render", "--config", config)
            self.assertNotEqual(code, 0)
            self.assertNotIn("synthetic-sensitive-input", out + err)

    def test_unknown_argument_is_rejected_without_echo(self):
        code, out, err = self.invoke("doctor", "--synthetic-sensitive-input")
        self.assertEqual(code, 2)
        self.assertNotIn("synthetic-sensitive-input", out + err)

    def test_reject_privileged_actions_for_staged_prefix(self):
        with tempfile.TemporaryDirectory() as tmp, patch("cli.operate") as op:
            for action in ("up", "off", "commit", "observe"):
                self.assertNotEqual(self.invoke(action, "--prefix", tmp)[0], 0)
            op.assert_not_called()


class WorkerContract(unittest.TestCase):
    def test_observation_reads_one_authorized_snapshot_and_generation(self):
        gate = Mock(identity={"boot_id": "boot"})
        record = {"boot": "boot", "phase": "committed", "capture": "private-token", "device": {}}
        rt = Mock()
        rt.status.return_value = {"capture_active": True, "policy_present": True, "table_present": True,
                                  "transaction": "private-token", "counters": ["private-diagnostic"]}
        output = io.StringIO()
        with patch.object(worker, "context", return_value=gate) as context, \
                patch.object(worker, "Trial") as trial, patch.object(worker, "Capture", return_value=rt), \
                patch.object(worker, "safe_file"), contextlib.redirect_stdout(output):
            trial.live.return_value.read.return_value = record
            self.assertEqual(cli.main(["observe"]), 0)
        context.assert_called_once_with(read_only=True)
        self.assertEqual(json.loads(output.getvalue()), {
            "generation": "private-token", "phase": "committed", "capture_active": True,
            "policy_present": True, "table_present": True})
        self.assertEqual(trial.live.return_value.read.call_count, 2)
        self.assertEqual([c[0] for c in rt.method_calls], ["status"])

    def test_revocation_during_observation_suppresses_the_sample(self):
        gate = Mock(identity={"boot_id": "boot"})
        record = {"boot": "boot", "phase": "committed", "capture": "private", "device": {}}
        with patch.object(worker, "context", return_value=gate), patch.object(worker, "Trial") as trial, \
                patch.object(worker, "safe_file"), patch.object(worker, "Capture"), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            trial.live.return_value.read.side_effect = [record, None]
            with self.assertRaises(state.Error):
                worker.run_worker("observe")
            self.assertEqual(output.getvalue(), "")

    def test_direct_artifacts_use_the_cli_renderers_and_reject_unsupported_activation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            device = {"schema_version": 2, "backend": "direct", "capture": {"tproxy_port": 21446}}
            path = base / "device.json"
            path.write_text(json.dumps(device))
            with patch.object(worker, "DEVICE", path), patch.object(worker, "STATE", base), \
                    patch("tproxy.runtime.tools", return_value={"synthetic": True}), \
                    patch.object(worker, "safe_file"):
                rt = worker.Capture(device)
                rt.prepare_direct()
                offline = cli.render(device)
                self.assertEqual(json.loads((base / "runtime.json").read_text()), offline["backend"])
                self.assertIn(rt.render(token="preview"), offline["nft"])
                self.assertIn("chain owner_fixture", rt.render(token="fixture"))
                gateway = {"gateway": {"destinations": [{"address": "10.44.0.1", "port": 443}]}}
                with self.assertRaises(state.Error):
                    worker.supported({**device, **gateway})
                xray = {**device, "backend": "xray", "source_config": "/etc/xray/config.json"}
                self.assertEqual(worker.supported(xray)["backend"], "xray")
                dns = {**device, "dns": {"internal_resolvers": ["10.44.0.2"], "lease_resolvers": ["10.44.0.2"]}}
                self.assertEqual(worker.supported(dns)["dns"]["mode"], "relay")
                text = worker.Capture(dns).render(token="fixture")
                self.assertEqual(text.count('comment "transparent-proxy-owner:fixture"'), 2)
                self.assertIn("table ip tproxy_divert", text)

    def test_systemd_timer_and_unit_ownership_are_checked_with_fake_runner(self):
        rt = Mock()
        system = worker.System(rt)
        record = "b" * 32
        system.arm(record, 600)
        calls = rt.cmd.call_args_list
        self.assertEqual(calls[0].args[-2:], ("expire", record))
        self.assertIn("--on-active=600s", calls[0].args)
        self.assertEqual(calls[1].args, ("systemctl", "is-active", "--quiet", "tproxy-trial-" + record + ".timer"))
        rt.cmd.return_value = SimpleNamespace(stdout="LoadState=loaded\nActiveState=active\n"
                                             "FragmentPath=/synthetic/foreign-unit\n")
        with self.assertRaises(state.Error):
            system.stop()
        self.assertFalse(any("stop" in c.args for c in rt.cmd.call_args_list))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "cgroup.controllers").touch()
            grp = root / "system.slice" / worker.SERVICE
            grp.mkdir(parents=True)
            info = {"ActiveState": "inactive", "MainPID": "0", "ControlGroup": ""}
            (grp / "cgroup.events").write_text("populated 1\nfrozen 0\n")
            self.assertFalse(system.vacant(worker.SERVICE, info, root))
            (grp / "cgroup.events").write_text("populated 0\nfrozen 0\n")
            self.assertTrue(system.vacant(worker.SERVICE, info, root))
            self.assertFalse(system.vacant(worker.SERVICE, dict(info, MainPID="15"), root))

    def test_cli_trial_commit_and_off_share_the_worker_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            device = root / "device.json"
            device.write_text('{"schema_version":2,"backend":"direct"}')
            boot = "873baab2-83de-4cbf-9213-5ce99c56c138"
            identity = dict(boot_id=boot, pid1_starttime="1", pid1_namespace="pid:[11]", network_namespace="net:[12]")
            gate = SimpleNamespace(state=root, identity={"boot_id": boot},
                                   lock=lambda role: contextlib.nullcontext())
            ops = Mock()
            ops.capture.return_value = "b" * 32
            with patch.object(worker, "context", return_value=gate), patch.object(worker, "safe_file"), \
                    patch.object(worker, "DEVICE", device), patch.object(worker, "Capture"), \
                    patch.object(worker.lifecycle.guard()[1], "runtime_identity", return_value=identity), \
                    patch.object(worker.lifecycle, "enabled", return_value=False), \
                    patch.object(worker, "System", return_value=ops), \
                    patch.object(cli, "DEFAULT_DEVICE", device):
                def invoke(*args):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        self.assertEqual(cli.main(list(args)), 0)
                    return json.loads(out.getvalue()), err.getvalue()
                up, hint = invoke("up")
                self.assertIn("tproxy off", hint)
                self.assertEqual(up["seconds"], 600)
                self.assertEqual(invoke("commit")[0]["committed"], up["transaction"])
                worker.operate("expire", device, transaction=up["transaction"])
                self.assertEqual(invoke("off")[0], {"authorization_removed": True, "durable_disabled": False})
                ops.stop.assert_called_once()
