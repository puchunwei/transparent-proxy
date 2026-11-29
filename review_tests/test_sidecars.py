import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from core import sidecars


class Sidecars(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.rt = Mock(state=Path(tmp.name), device={"dns": {"mode": "relay", "port": 53,
                                                            "lease_resolvers": ["192.0.2.1"]}})
        self.rt.owner = self.rt.state / "ownership.json"
        self.owner = {"token": "a" * 32, "pid": os.getpid(), "boot_id": "boot", "netns": "ns"}
        self.rt.owner.write_text(json.dumps(self.owner))
        self.rt.identity = {"boot_id": "boot", "netns": "ns"}
        self.rt.bin = {"curl": "curl"}
        self.rt.divert.return_value = [{"table": {"comment": "transparent-proxy-owner:" + self.owner["token"]}}]
        self.stop = threading.Event()
        self.log = Mock()

    def read(self, name):
        return json.loads((self.rt.state / (name + ".json")).read_bytes())

    def test_upgrade_requires_live_current_generation_for_each_configured_feature(self):
        self.rt.device.update(audit={}, logging={"enabled": True})
        self.rt.identity = {"boot_id": "boot", "netns": "ns"}
        token = self.owner["token"]
        names = ["dns-lease", "dns-health", "audit", "logging"]
        for name in names:
            (self.rt.state / (name + ".json")).write_text(json.dumps(
                dict(self.rt.identity, generation=token, at=99, ok=True, pid=124)))
        with patch.object(sidecars, "logger_identity", return_value=True) as identity:
            self.assertEqual(sidecars.health_failures(self.rt, token, since=98, now=100), [])
            identity.assert_called_once_with(124, self.owner["pid"])
            self.assertEqual(sidecars.health_failures(self.rt, token, since=100, now=100), names)
            self.assertEqual(sidecars.health_failures(self.rt, token, now=108), ["dns-lease", "logging"])
            self.assertEqual(sidecars.health_failures(self.rt, "f" * 32, now=100), names)
            self.assertEqual(sidecars.health_failures(self.rt, token, now=1), names)
            identity.return_value = False
            self.assertEqual(sidecars.health_failures(self.rt, token, now=100), ["logging"])
            (self.rt.state / "dns-health.json").unlink()
            (self.rt.state / "audit.json").write_text(json.dumps(dict(self.read("audit"), ok=1)))
            self.assertEqual(sidecars.health_failures(self.rt, token, now=100), ["dns-health", "audit", "logging"])
        self.rt.device = {}
        self.assertEqual(sidecars.health_failures(self.rt, token, now=100), [])
        pid, parent = 124, 512
        directory = self.rt.state / str(pid)
        directory.mkdir()
        (directory / "cmdline").write_bytes(b"\0".join(map(os.fsencode, sidecars.EventLog.argv)) + b"\0")
        (directory / "stat").write_text(f"{pid} (python) S {parent} {pid} {pid} 0")
        self.assertTrue(sidecars.logger_identity(pid, parent, self.rt.state))
        self.assertFalse(sidecars.logger_identity(pid, parent + 1, self.rt.state))
        (directory / "cmdline").write_bytes(b"other\0")
        self.assertFalse(sidecars.logger_identity(pid, parent, self.rt.state))

    def test_frozen_upgrade_sample_reads_installed_helper_contract(self):
        import ast
        from core import upgrade
        module = ast.parse(upgrade.OPERATIONS)
        module.body = [fn for fn in module.body if isinstance(fn, ast.FunctionDef) and fn.name == "sample"]
        from types import SimpleNamespace
        record = {"phase": "committed", "capture": self.owner["token"], "id": "trial", "device": {}}
        self.rt.device = {}
        self.rt.helper_failures.return_value = ["logging"]
        system = Mock()
        system.capture.return_value = record["capture"]
        system.units.return_value = []
        scope = {"verify_install": lambda: True, "ledger": lambda: Mock(read=lambda: record),
                 "worker": SimpleNamespace(Capture=lambda device: self.rt, System=lambda rt: system),
                 "UNITS": ("tproxy.service",), "time": time, "json": json}
        exec(compile(module, "<frozen-sample>", "exec"), scope)
        self.assertEqual(scope["sample"](True, 14)["failures"], ["logging"])
        self.rt.helper_failures.assert_called_once_with(record["capture"], 14)
        del self.rt.helper_failures
        self.assertTrue(scope["sample"](True, 14)["failures"])
        scope["UNITS"] += ("tproxy-logs.service",)
        self.assertEqual(scope["sample"](True, 14)["failures"], [])

    def test_lease_retries_immediately_after_failed_probe_and_rechecks_owner(self):
        lease = sidecars.DnsLease(self.rt, self.owner, self.stop, self.log)
        self.rt.listening.side_effect = [False, True]
        self.assertFalse(lease.step())
        self.rt.cmd.assert_not_called()
        self.assertFalse(self.read("dns-lease")["ok"])
        self.assertTrue(lease.step())
        command = self.rt.cmd.call_args.kwargs["data"]
        self.assertIn("flush chain ip tproxy_divert owner_" + self.owner["token"], command)
        self.assertIn("192.0.2.1 timeout 7s", command)
        self.assertLessEqual(lease.retry, 1)
        self.assertEqual(self.read("dns-lease")["generation"], self.owner["token"])
        self.assertTrue(self.read("dns-lease")["ok"])
        self.assertLess(time.time() - self.read("dns-lease")["at"], 2)

    def test_changed_owner_or_stop_during_probe_prevents_renewal(self):
        lease = sidecars.DnsLease(self.rt, self.owner, self.stop, self.log)
        def replace_owner(*args, **kwargs):
            self.rt.owner.write_text(json.dumps(dict(self.owner, token="b" * 32)))
            return True
        self.rt.listening.side_effect = replace_owner
        with self.assertRaisesRegex(RuntimeError, "ownership"):
            lease.step()
        self.rt.owner.write_text(json.dumps(self.owner))
        self.rt.listening.side_effect = lambda *a, **k: self.stop.set() or True
        self.assertFalse(lease.step())
        self.rt.cmd.assert_not_called()

    def test_health_and_audit_publish_real_current_verdicts(self):
        self.rt.device["audit"] = {"expected_exit_ip": "192.0.2.1", "trace_url": "https://example.org"}
        self.rt.dns_leased.return_value = False
        health = sidecars.DnsHealth(self.rt, self.owner, self.stop, self.log)
        self.assertFalse(health.step())
        self.assertIn("capture-fallback", self.read("dns-health")["warnings"])
        self.rt.dns_leased.return_value = True
        self.assertTrue(health.step())
        with patch.object(sidecars.audit, "sample", return_value={"ok": False, "observed": "192.0.2.2", "at": 4}):
            audit = sidecars.EgressAudit(self.rt, self.owner, self.stop, self.log)
            self.assertFalse(audit.step())
        row = self.read("audit")
        self.assertFalse(row["ok"])
        self.assertEqual(row["observed"], "192.0.2.2")
        self.assertEqual(row["generation"], self.owner["token"])

    def test_runner_cancels_and_joins_before_cleanup_and_retries_a_failure(self):
        calls = []
        helper = sidecars.DnsLease(self.rt, self.owner, self.stop, self.log)
        helper.retry = .005
        def step():
            calls.append(1)
            if len(calls) == 1:
                raise OSError("transient")
            self.stop.set()
            return True
        helper.step = step
        runner = sidecars.Runner([helper], self.stop)
        runner.start()
        self.assertTrue(self.stop.wait(2))
        runner.join(2)
        self.assertEqual(len(calls), 2)
        self.assertFalse(any(t.is_alive() for t in runner.threads))
        self.assertFalse(self.read("dns-lease")["ok"])

    def test_logger_reaps_process_group_before_restart_and_shutdown(self):
        logger = sidecars.EventLog(self.rt, self.owner, self.stop, self.log)
        witness = self.rt.state / "grandchild.pid"
        script = ("import subprocess, sys, time; from pathlib import Path; "
                  "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                  "Path(sys.argv[1]).write_text(str(p.pid)); time.sleep(60)")
        logger.argv = [sys.executable, "-c", script, str(witness)]
        self.assertFalse(logger.step())
        child = logger.child
        self.addCleanup(logger.close)
        self.assertEqual(os.getpgid(child.pid), child.pid)
        deadline = time.monotonic() + 2
        while not witness.exists() and time.monotonic() < deadline:
            time.sleep(.02)
        grandchild = int(witness.read_text())
        self.assertEqual(os.getpgid(grandchild), child.pid)
        child.send_signal(signal.SIGKILL)
        child.wait(timeout=2)
        with self.assertRaisesRegex(RuntimeError, "exited"):
            logger.step()
        self.assertIsNone(logger.child)
        with self.assertRaises(ProcessLookupError):
            os.kill(grandchild, 0)
        self.assertFalse(logger.step())
        second = logger.child
        self.assertNotEqual(second.pid, child.pid)
        self.stop.set()
        logger.close()
        self.assertIsNotNone(second.poll())
        self.assertFalse(logger.step())
        self.assertIsNone(logger.child)

    def test_unit_readiness_uses_current_logger_heartbeat(self):
        logger = sidecars.EventLog(self.rt, self.owner, self.stop, self.log)
        logger.started = time.time() - .2
        directory = self.rt.state / "events"
        directory.mkdir()
        host = {"active": True, "sampled": True, "scope": "host", "namespace": "ns", "timestamp": time.time()}
        proxy = dict(host, scope="proxy", unit="tproxy-core.service")
        (directory / "proxy-status.json").write_text(json.dumps(proxy))
        (directory / "host-status.json").write_text(json.dumps(dict(host, timestamp=logger.started - .1)))
        self.assertFalse(logger.healthy())
        (directory / "host-status.json").write_text(json.dumps(host))
        self.assertTrue(logger.healthy())

    def test_stop_post_removes_only_exact_generation_observer(self):
        from core.observe import events
        from core import worker
        token = self.owner["token"]
        self.assertIn("chain generation_" + token, events.rules(True, token))
        base = [{"chain": {"name": events.OWNER}}, {"chain": {"name": "generation_" + token}}]
        with patch.object(events, "command", return_value=Mock(returncode=0, stdout=json.dumps({"nftables": base}))):
            self.assertTrue(events.owned(token))
            with self.assertRaisesRegex(RuntimeError, "foreign"):
                events.owned("b" * 32)
        # A foreign observation table must not prevent withdrawal of owned traffic routing.
        rt = object.__new__(worker.Capture)
        rt.owner, rt.identity, rt.device = self.rt.owner, self.rt.identity, {"logging": {"enabled": True}}
        rt.divert = lambda: None
        with patch.object(events, "remove_generation", side_effect=RuntimeError("foreign")), \
                patch("tproxy.runtime.Runtime.cleanup") as routes:
            with self.assertRaisesRegex(RuntimeError, "foreign"):
                rt.cleanup()
            routes.assert_called_once()

    def test_selection_matches_optional_profile(self):
        self.rt.device = {}
        self.assertEqual(sidecars.configured(self.rt, self.stop), [])
        self.rt.device = {"audit": {}, "dns": {}, "logging": {"enabled": True}}
        self.assertEqual([s.name for s in sidecars.configured(self.rt, self.stop)],
                         ["dns-lease", "dns-health", "audit", "logging"])
