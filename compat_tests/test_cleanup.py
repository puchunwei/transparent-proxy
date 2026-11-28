"""Offline recovery contracts; all operating-system interactions are simulated."""
from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


with patch.object(sys, "path", [str(Path(__file__).parents[1] / "platforms/linux/guard"), *sys.path]):
    import recovery


ROOT = Path("/synthetic/recovery")
STATE = ROOT / "workers"
HOST_STATE = ROOT / "capture"
CONTROLLER = str(ROOT / "runner.py")
CONFIG = str(ROOT / "capture-options")
SETTINGS = str(ROOT / "guard-options")
BOOT = "fixture-boot"
NAMESPACE = "net:[73]"
DEFAULT_STATE = "/var/lib/transparent-proxy/guard"
DEFAULT_HOST_STATE = "/var/lib/transparent-proxy/host"
DEFAULT_CONTROLLER = "/usr/local/lib/transparent-proxy/platforms/linux/controller.py"
DEFAULT_SETTINGS = "/etc/transparent-proxy/settings.json"


class CleanupContracts(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stub(recovery.subprocess, "Popen", side_effect=AssertionError("unexpected process"))
        self.stub(recovery.os, "open", side_effect=AssertionError("unexpected file descriptor"))
        self.stub(recovery.os, "geteuid", return_value=0)
        self.stub(recovery.os, "readlink", side_effect={
            "/proc/self/ns/net": NAMESPACE, "/proc/1/ns/net": NAMESPACE,
        }.__getitem__)
        self.stub(Path, "exists", return_value=False)
        self.stub(Path, "read_text", side_effect=AssertionError("unexpected file read"))

    def stub(self, target, name, **kwargs):
        return self.stack.enter_context(patch.object(target, name, **kwargs))

    def cli(self, options):
        output = io.StringIO()
        with redirect_stdout(output):
            code = recovery.main(options)
        return code, json.loads(output.getvalue())

    def test_preview_has_no_executor_and_describes_state_role(self):
        constructor = self.stub(recovery, "Recovery", side_effect=AssertionError("preview executed"))
        code, plan = self.cli([])
        self.assertEqual(code, 0)
        self.assertIs(plan["candidate"], True)
        self.assertIs(plan["apply"], False)
        self.assertEqual(plan["state_dir"], DEFAULT_STATE)
        constructor.assert_not_called()

    def test_missing_apply_options_select_distinct_path_roles(self):
        task = recovery.Recovery()
        self.assertEqual((task.state, task.host_state, task.controller, task.settings),
                         (Path(DEFAULT_STATE), Path(DEFAULT_HOST_STATE), DEFAULT_CONTROLLER, DEFAULT_SETTINGS))
        constructor = self.stub(recovery, "Recovery")
        code, report = self.cli(["--apply"])
        self.assertEqual((code, report), (0, {"recovered": True, "connectivity_verified": False}))
        state, uid, controller, config, host_state = constructor.call_args.args
        self.assertEqual((state, host_state, controller, constructor.call_args.kwargs["settings"]),
                         (DEFAULT_STATE, DEFAULT_HOST_STATE, DEFAULT_CONTROLLER, DEFAULT_SETTINGS))
        self.assertEqual((uid, config), (0, None))
        constructor.return_value.apply.assert_called_once_with()

    def simulate(self, *, foreign=False, residual=False, explicit=True):
        host = Mock()
        identity = SimpleNamespace(pid=711, namespace="net:[74]")
        host.host_namespace = NAMESPACE
        host.containers.return_value = [SimpleNamespace(pid=identity.pid)]
        host.identity.return_value = identity
        host.namespace.return_value = nullcontext(29)
        self.stub(recovery, "System", return_value=host)
        self.stub(recovery.Recovery, "stop_units")
        self.stub(recovery.Recovery, "verify_stopped")
        self.stub(recovery.Recovery, "nft_table", return_value=None)
        owner = self.stub(recovery.Recovery, "owner", return_value=None)

        capture_present = True
        # Fixed vector for the two synthetic identities, independent of the verifier.
        token = "de4be724d1be445e109fd6f8a16c6f06"
        worker_state = STATE if explicit else Path(DEFAULT_STATE)
        host_state = HOST_STATE if explicit else Path(DEFAULT_HOST_STATE)
        reads = {
            host_state / "ownership.json": json.dumps({
                "boot_id": BOOT, "netns": NAMESPACE, "token": "0" * 32 if foreign else token,
            }),
            Path("/proc/sys/kernel/random/boot_id"): BOOT,
        }
        self.stub(Path, "read_text", new=lambda path: reads[path])

        def policy(fd, priority, table):
            if fd is None and capture_present:
                return [], [{"type": "local", "dst": "default", "dev": "lo"}]
            return [], []

        self.stub(recovery.Recovery, "policy", side_effect=policy)
        options = ["--apply"]
        if explicit:
            options.extend(["--controller", CONTROLLER, "--controller-config", CONFIG,
                            "--state-dir", str(STATE), "--host-state-dir", str(HOST_STATE)])

        def disable(argv):
            nonlocal capture_present
            if explicit:
                self.assertEqual(argv, ["/usr/bin/python3", CONTROLLER, "disable", "--config", CONFIG])
            else:
                self.assertEqual(argv, ["/usr/bin/python3", DEFAULT_CONTROLLER, "disable"])
                # Run only the checkout's parser. No installed executable or device file is used.
                script = Path(__file__).parents[1] / "platforms/linux/controller.py"
                errors = io.StringIO()
                with patch.object(sys, "argv", argv[1:]), redirect_stderr(errors), self.assertRaises(SystemExit) as stop:
                    runpy.run_path(str(script), run_name="__main__")
                self.assertEqual(stop.exception.code, 2)
                self.assertIn("--config", errors.getvalue())
                raise recovery.RecoveryError("command-failed")
            capture_present = residual

        command = self.stub(recovery.Recovery, "command", side_effect=disable)
        result = self.cli(options)
        owner.assert_called_once_with(worker_state / "namespaces" / "74" / "ownership.json")
        if foreign:
            command.assert_not_called()
        else:
            command.assert_called_once()
        return result

    def test_explicit_controller_and_configuration_recover_owned_capture(self):
        self.assertEqual(self.simulate(), (0, {"recovered": True, "connectivity_verified": False}))

    def test_omitted_controller_configuration_is_reported_as_incomplete(self):
        self.assertEqual(self.simulate(explicit=False), (1, {
            "recovered": False, "manual_review_required": True, "error": "recovery-incomplete",
            "failures": [{"scope": "host-capture", "error": "command-failed"}],
        }))

    def test_foreign_ownership_refuses_the_controller_command(self):
        self.assertEqual(self.simulate(foreign=True), (1, {
            "recovered": False, "manual_review_required": True, "error": "recovery-incomplete",
            "failures": [{"scope": "host-capture", "error": "legacy-owner-unverifiable"}],
        }))

    def test_successful_command_with_remaining_route_requires_review(self):
        self.assertEqual(self.simulate(residual=True), (1, {
            "recovered": False, "manual_review_required": True, "error": "recovery-incomplete",
            "failures": [{"scope": "host-capture", "error": "legacy-cleanup-incomplete"}],
        }))

    def test_settings_override_reaches_protected_executor_before_stop(self):
        load = self.stub(recovery, "load_protected_settings",
                         return_value={"host_lock": {"docker_mode": "explicit"}})
        events = Mock()
        self.stub(recovery.Recovery, "command", new=events.command)
        self.stub(recovery.Recovery, "stop_units", new=events.stop)
        self.stub(recovery.Recovery, "verify_stopped", new=events.verify)
        self.stub(recovery.Recovery, "cleanup", new=events.cleanup)
        code, report = self.cli(["--apply", "--preserve-backend", "--preserve-protected-lock",
                                 "--settings", SETTINGS, "--allow-root-owner-uid", "61234"])
        self.assertEqual((code, report), (0, {"recovered": True, "connectivity_verified": False}))
        load.assert_called_once_with(SETTINGS, 61234)
        self.assertEqual([event[0] for event in events.mock_calls],
                         ["command", "stop", "verify", "cleanup"])
        argv, = events.command.call_args.args
        self.assertEqual((argv[0], Path(argv[1]).name, argv[2:]),
                         ("/usr/bin/python3", "host_lock.py", ["apply", "--protected-only", "--config", SETTINGS]))


if __name__ == "__main__":
    unittest.main()
