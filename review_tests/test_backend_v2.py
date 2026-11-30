"""xray backend, reduced-privilege core, exclusions, listeners, maintenance and audit with synthetic inputs."""
import copy
import hashlib
import io
import json
import os
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cli
from core import audit, policy, supervise, worker
from core.config import minimal_device, validate_v2
from platforms.linux import controller, render_nft
from tproxy.config import Error

SOURCE = {
    "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                  "settings": {"auth": "noauth", "udp": True}},
                 {"tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http", "settings": {}}],
    "outbounds": [{"tag": "proxy", "protocol": "vless",
                   "settings": {"vnext": [{"address": "node.example.test", "port": 443, "users": [{"id": "synthetic"}]}]}},
                  {"tag": "direct", "protocol": "freedom", "settings": {}}],
    "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "direct"}]},
}


def xray_device(**extra):
    return dict(minimal_device(), backend="xray", source_config="/etc/xray/config.json", **extra)


class Schema(unittest.TestCase):
    def test_container_permission_requires_a_hostname_and_a_boolean(self):
        for expect in ({"allow_container": True}, {"hostname": "workbench", "allow_container": 1},
                       {"hostname": "workbench", "allow_container": "true"}):
            with self.subTest(expect=expect), self.assertRaises(ValueError):
                validate_v2(dict(minimal_device(), expect=expect))

    def test_container_permission_only_applies_on_the_named_host(self):
        with patch.object(worker.os, "uname") as uname, patch.object(worker.Runtime, "__init__", return_value=None) as init:
            uname.return_value.nodename = "workbench"
            for expect, allowed in (({}, False), ({"hostname": "workbench"}, False),
                                    ({"hostname": "workbench", "allow_container": False}, False),
                                    ({"hostname": "other", "allow_container": True}, False),
                                    ({"hostname": "workbench", "allow_container": True}, True)):
                device = dict(minimal_device(), expect=expect) if expect else minimal_device()
                with self.subTest(expect=expect):
                    worker.Capture(validate_v2(device))
                    self.assertIs(init.call_args.args[0]["allow_container"], allowed)

    def test_new_sections_and_their_limits(self):
        device = validate_v2(xray_device(
            exclusions={"networks": ["203.0.113.0/24"], "hosts": ["mgmt.example.test"]},
            listeners={"preserve_source_inbounds": True, "socks": {"address": "10.20.0.1", "port": 10818}},
            audit={"expected_exit_ip": "88.1.2.3", "trace_url": "https://example.com/cdn-cgi/trace"},
            policy_update_file="/etc/transparent-proxy/policy-update.json"))
        self.assertEqual(validate_v2(device), device)
        bad = [dict(exclusions={"networks": ["203.0.113.1/24"]}), dict(exclusions={"hosts": ["bad host"]}),
               dict(exclusions={"networks": ["10.0.0.0/8"] * 2}), dict(exclusions={"other": []}),
               dict(listeners={"socks": {"address": "88.1.2.3", "port": 1080}}),
               dict(listeners={"socks": {"address": "10.20.0.1", "port": 12346}}),
               dict(audit={"expected_exit_ip": "10.0.0.1", "trace_url": "https://example.com/t"}),
               dict(audit={"expected_exit_ip": "88.1.2.3", "trace_url": "http://example.com/t"}),
               dict(policy_update_file="relative.json")]
        for change in bad:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_v2(xray_device(**change))
        for change in (dict(listeners={"preserve_source_inbounds": True}), dict(policy_update_file="/etc/x.json")):
            with self.subTest(direct=change), self.assertRaises(ValueError):
                validate_v2(dict(minimal_device(), **change))


class Rendering(unittest.TestCase):
    def test_exclusions_extend_the_builtin_set_only_when_configured(self):
        plain = render_nft.render_capture(minimal_device())
        self.assertIn("ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, "
                      "172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return", plain)
        device = dict(minimal_device(), exclusions={"networks": ["203.0.113.0/24"], "hosts": ["mgmt.example.test"]})
        text = render_nft.render_capture(device, resolved=["198.51.100.7", "198.51.100.7"])
        self.assertIn("240.0.0.0/4, 203.0.113.0/24, 198.51.100.7/32 } return", text)
        with self.assertRaises(ValueError):
            render_nft.render_capture(device, resolved=["not-an-address"])

    def test_v2_listeners_render_like_the_legacy_keys(self):
        legacy = {"socks_address": "10.20.0.1", "socks_port": 10818, "preserve_source_inbounds": True}
        v2 = xray_device(listeners={"preserve_source_inbounds": True, "socks": {"address": "10.20.0.1", "port": 10818}})
        legacy_rows = controller.render_inbounds(copy.deepcopy(SOURCE), legacy)
        v2_rows = controller.render_inbounds(copy.deepcopy(SOURCE), v2)
        self.assertEqual(legacy_rows[1:], v2_rows[1:])
        self.assertEqual([row["tag"] for row in v2_rows], ["transparent", "docker-private-socks", "socks", "http"])
        self.assertEqual([row["tag"] for row in controller.render_inbounds(copy.deepcopy(SOURCE), xray_device())],
                         ["transparent"])

    def test_xray_backend_marks_every_outbound(self):
        runtime = controller.render_config(copy.deepcopy(SOURCE), xray_device())
        marks = {row["tag"]: row["streamSettings"]["sockopt"]["mark"] for row in runtime["outbounds"]}
        self.assertEqual(marks, {"proxy": 0x6102, "direct": 0x6103})


class Maintenance(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.environ.get("TPROXY_TEST_ARTIFACTS"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.old, self.new = "a" * 64, "b" * 64

    def test_record_window_and_hashes(self):
        now = 1000.0
        value = policy.record(self.old, self.new, 120, now)
        self.assertEqual(value["source_hashes"], [self.old, self.new])
        self.assertEqual(policy.validate(value, self.new, now + 119), value)
        for when, digest in ((now + 120, self.new), (now - 1, self.new), (now + 1, "c" * 64)):
            with self.subTest(when=when, digest=digest), self.assertRaises(ValueError):
                policy.validate(value, digest, when)
        for seconds in (5, 181, True):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                policy.record(self.old, self.new, seconds, now)
        with self.assertRaises(ValueError):
            policy.validate(dict(value, deadline=now + 500), self.new, now)

    def test_read_requires_a_private_regular_file_of_the_owner(self):
        path = self.root / "update.json"
        self.assertIsNone(policy.read(path, self.new, owner=os.geteuid()))
        record = policy.record(self.old, self.new, 60)
        path.write_text(json.dumps(record))
        os.chmod(self.root, 0o755)
        for mode in (0o644, 0o640):
            path.chmod(mode)
            with self.subTest(mode=oct(mode)), self.assertRaises(ValueError):
                policy.read(path, self.new, owner=os.geteuid())
        path.chmod(0o600)
        link = self.root / "link.json"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            policy.read(link, self.new, owner=os.geteuid())
        with self.assertRaises(ValueError):
            policy.read(path, self.new, owner=os.geteuid() + 1)
        if any(p.lstat().st_mode & 0o022 for p in path.parents):
            self.skipTest("scratch directory has a group- or world-writable ancestor")
        self.assertEqual(policy.read(path, self.new, owner=os.geteuid())["source_hashes"], [self.old, self.new])
        self.root.chmod(0o775)
        with self.assertRaises(ValueError):
            policy.read(path, self.new, owner=os.geteuid())
        self.root.chmod(0o755)


class FakeRuntime:
    def __init__(self, drift, listening):
        self.c = {"listen_port": 12346, "lease_seconds": 45, "local_checks": [], "public_checks": [],
                  "failure_threshold": 2, "interval_seconds": 0}
        self.bin = {"curl": "curl"}
        self.drifts, self.listen, self.events = list(drift), list(listening), []

    def lock(self):
        from contextlib import nullcontext
        return nullcontext()

    def listening(self, port):
        return self.listen.pop(0) if self.listen else False

    def apply(self, scope):
        self.events.append("apply")

    def drift(self):
        value = self.drifts.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    def renew(self):
        self.events.append("renew")

    def cleanup(self):
        self.events.append("cleanup")


class Supervisor(unittest.TestCase):
    def run_supervisor(self, rt):
        with patch.object(supervise, "notify"), patch.object(supervise.time, "sleep"), redirect_stdout(io.StringIO()):
            with self.assertRaises(Error) as raised:
                supervise.supervise(rt)
        return str(raised.exception)

    def test_maintenance_keeps_renewing_while_the_core_restarts(self):
        # ready, healthy, then three cycles without a listener inside maintenance, then drift ends it.
        rt = FakeRuntime([None, "maintenance-1", "maintenance-1", "maintenance-1", Error("changed")],
                         [True, True, True, False, False, False])
        self.assertEqual(self.run_supervisor(rt), "changed")
        self.assertEqual(rt.events, ["apply", "renew", "renew", "renew", "renew", "cleanup"])

    def test_missing_listener_outside_maintenance_fails_open(self):
        rt = FakeRuntime([None, None, None], [True, True, False, False])
        self.assertEqual(self.run_supervisor(rt), "Local health threshold reached; fail open")
        self.assertEqual(rt.events, ["apply", "renew", "cleanup"])


class Worker(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.environ.get("TPROXY_TEST_ARTIFACTS"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "config.json"
        self.source.write_text(json.dumps(SOURCE))
        self.device_path = self.root / "device.json"
        self.device = xray_device(policy_update_file=str(self.root / "update.json"))
        self.device["source_config"] = str(self.source)
        self.device_path.write_text(json.dumps(self.device))
        for name, value in (("DEVICE", self.device_path), ("STATE", self.root / "state"), ("safe_file", lambda *a, **k: None)):
            patcher = patch.object(worker, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        tools = patch("tproxy.runtime.tools", return_value={"nft": "nft", "ip": "ip", "ss": "ss", "curl": "curl"})
        tools.start()
        self.addCleanup(tools.stop)
        (self.root / "state").mkdir()
        self.rt = worker.Capture(self.device)

    def test_prepare_renders_the_source_and_records_both_signatures(self):
        self.rt.prepare_backend()
        meta = json.loads(self.rt.meta.read_text())["signatures"]
        self.assertEqual(meta["source"], hashlib.sha256(self.source.read_bytes()).hexdigest())
        runtime = json.loads((self.rt.state / "runtime.json").read_text())
        self.assertEqual([row["tag"] for row in runtime["outbounds"]], ["proxy", "direct"])
        self.assertIsNone(self.rt.drift())

    def test_rules_participate_in_drift_maintenance_and_runtime(self):
        from core import rules
        path = self.root / "rules"
        self.device["rules_file"] = str(path)
        self.device_path.write_text(json.dumps(self.device))
        self.rt = worker.Capture(self.device)
        with patch("core.rules.safe_file"):
            self.rt.prepare_backend()
            old = self.rt.signatures()["source"]
            self.assertEqual(old, hashlib.sha256(self.source.read_bytes()).hexdigest())
            data = b'{"version":1,"direct":["domain:example.cn"]}'
            new = rules.effective_digest(self.source.read_bytes(), data)
            path.write_bytes(data)
            with self.assertRaisesRegex(Error, "changed"):
                self.rt.drift()
            path.unlink()
            with patch.object(cli, "DEFAULT_DEVICE", self.device_path), patch.object(os, "geteuid", return_value=0):
                record = cli.maintenance(self.device_path, new, 120)
            path.write_bytes(data)
            self.assertEqual(record["source_hashes"], [old, new])
            reader = policy.read
            with patch.object(policy, "read", side_effect=lambda p, h: reader(p, h, owner=os.getuid())):
                self.assertEqual(self.rt.drift(), record["transaction"])
            self.rt.prepare_backend()
            self.assertIn("domain:example.cn", (self.rt.state / "runtime.json").read_text())
            self.assertEqual(self.rt.source()["routing"]["rules"][0]["domain"], ["domain:example.cn"])

    def test_signatures_reject_unsafe_rules(self):
        path = self.root / "rules"
        self.rt.device["rules_file"] = str(path)
        path.write_text('{"version":1}')
        with patch("core.rules.safe_file", side_effect=Error("unsafe owner or mode")) as check:
            with self.assertRaisesRegex(ValueError, "^Unsafe routing rules file$"):
                self.rt.signatures()
            check.assert_called_once_with(path)

    def test_live_restart_uses_separate_lock_and_authorizes_both_sources(self):
        self.rt.secure = False
        self.rt.prepare_backend()
        old = self.rt.signatures()["source"]
        self.source.write_text(json.dumps(dict(SOURCE, log={"loglevel": "warning"})))
        new = self.rt.signatures()["source"]
        token = "a" * 32
        record = {"phase": "committed", "capture": token, "boot": self.rt.identity["boot_id"]}
        from unittest.mock import Mock
        ledger = Mock()
        ledger.read.return_value = record
        ledger.current.return_value = True
        with patch.object(self.rt, "status", return_value={"transaction": token, "capture_active": True}), self.rt.lock():
            for value in (None, policy.record(new, new, 60)):
                with patch("core.policy.read", return_value=value), self.assertRaises(Error):
                    worker.open_backend(self.rt, ledger, record)
                self.assertEqual(json.loads(self.rt.meta.read_text())["signatures"]["source"], old)
            with patch("core.policy.read", return_value=policy.record(old, new, 60)):
                with os.fdopen(worker.open_backend(self.rt, ledger, record)) as stream:
                    self.assertIn("outbounds", json.load(stream))
            self.assertEqual(json.loads(self.rt.meta.read_text())["signatures"]["source"], new)

    def test_backend_rechecks_capture_ledger_before_publishing(self):
        from unittest.mock import Mock
        self.rt.secure = False
        self.rt.prepare_backend()
        old = self.rt.meta.read_bytes()
        token = "a" * 32
        record = {"phase": "committed", "capture": token, "boot": self.rt.identity["boot_id"]}
        ledger = Mock()
        ledger.current.return_value = True
        ledger.read.side_effect = [record, dict(record, capture="b" * 32)]
        with patch.object(self.rt, "status", return_value={"transaction": token, "capture_active": True}), self.assertRaises(Error):
            worker.open_backend(self.rt, ledger, record)
        self.assertEqual(self.rt.meta.read_bytes(), old)

    def test_maintenance_publishes_a_private_bounded_record_and_syncs_its_directory(self):
        target = Path(self.device["policy_update_file"])
        synced = []
        fsync = os.fsync
        def sync(fd):
            synced.append(stat.S_IFMT(os.fstat(fd).st_mode))
            fsync(fd)
        with patch.object(cli, "DEFAULT_DEVICE", self.device_path), patch.object(os, "geteuid", return_value=0), \
                patch.object(os, "fsync", side_effect=sync):
            result = cli.maintenance(self.device_path, "b" * 64, 180)
        self.assertEqual(synced, [stat.S_IFREG, stat.S_IFDIR])
        self.assertLess(target.stat().st_size, 8192)
        record = policy.read(target, "b" * 64, owner=os.getuid())
        self.assertEqual(record["source_hashes"], [hashlib.sha256(self.source.read_bytes()).hexdigest(), "b" * 64])
        self.assertEqual(record["transaction"], result["transaction"])

    def test_source_change_needs_a_valid_maintenance_record(self):
        self.rt.prepare_backend()
        old = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.source.write_text(json.dumps(dict(SOURCE, log={"loglevel": "warning"})))
        new = hashlib.sha256(self.source.read_bytes()).hexdigest()
        with self.assertRaisesRegex(Error, "changed"):
            self.rt.drift()
        record = policy.record(old, new, 60)
        with patch("core.policy.read", return_value=record) as read:
            self.assertEqual(self.rt.drift(), record["transaction"])
        self.assertEqual(read.call_args.args, (str(self.root / "update.json"), new))
        self.device_path.write_text(json.dumps(dict(self.device, capture={"lease_seconds": 30})))
        with patch("core.policy.read", return_value=record), self.assertRaisesRegex(Error, "changed"):
            self.rt.drift()

    def test_window_covers_a_core_restart_before_and_after_source_registration(self):
        self.rt.prepare_backend()
        signature = self.rt.signatures()["source"]
        record = policy.record(signature, signature, 60)
        with patch("core.policy.read", return_value=record):
            self.assertEqual(self.rt.drift(), record["transaction"])
        with patch("core.policy.read", side_effect=ValueError("Expired or unbounded policy maintenance")):
            self.assertIsNone(self.rt.drift())

    def test_core_runs_as_the_exempted_identity_with_minimal_capabilities(self):
        argv, env = worker.core_command(self.rt, "/usr/local/bin/xray")
        caps = "-all,+net_admin,+net_raw,+net_bind_service"
        self.assertEqual(argv, ["/usr/bin/setpriv", "--reuid=505", "--regid=28793", "--clear-groups",
                                "--inh-caps=" + caps, "--ambient-caps=" + caps, "--bounding-set=" + caps,
                                "--no-new-privs", "/usr/local/bin/xray", "run", "-config", "stdin:"])
        self.assertEqual(env["XRAY_LOCATION_ASSET"], "/usr/local/share/xray")
        custom = worker.Capture(dict(self.device, capture={"exclude_uid": 991, "exclude_gid": 992}))
        self.assertEqual(worker.core_command(custom, "/x")[0][1:3], ["--reuid=991", "--regid=992"])

    def test_host_exclusions_resolve_to_ipv4_before_rendering(self):
        rt = worker.Capture(dict(self.device, exclusions={"hosts": ["mgmt.example.test"]}))
        rows = [(2, 1, 6, "", ("198.51.100.7", 0)), (2, 2, 17, "", ("198.51.100.7", 0))]
        with patch.object(worker.socket, "getaddrinfo", return_value=rows) as lookup:
            text = rt.render(token="fixture")
        self.assertEqual(lookup.call_args.args[:3], ("mgmt.example.test", None, worker.socket.AF_INET))
        self.assertIn("198.51.100.7/32 } return", text)
        with patch.object(worker.socket, "getaddrinfo", side_effect=OSError("no name")), self.assertRaises(OSError):
            rt.render(token="fixture")

    def test_audited_and_plain_profiles_manage_the_two_capture_units(self):
        audited = worker.Capture(dict(self.device, audit={"expected_exit_ip": "88.1.2.3",
                                                          "trace_url": "https://example.com/cdn-cgi/trace"}))
        for rt in (audited, self.rt):
            self.assertEqual(("tproxy.service", "tproxy-core.service"), worker.System(rt).units())


class Audit(unittest.TestCase):
    def test_exit_address_parsing_and_verdicts(self):
        body = "fl=1\nh=example.com\nip=88.1.2.3\nts=1\n"
        self.assertEqual(audit.exit_address(body), "88.1.2.3")
        for bad in ("fl=1\n", "ip=not-an-address\n"):
            with self.subTest(body=bad), self.assertRaises(ValueError):
                audit.exit_address(bad)
        policy_ = {"expected_exit_ip": "88.1.2.3", "trace_url": "https://example.com/cdn-cgi/trace"}
        ok = audit.sample(policy_, "curl", 5, lambda curl, url: body)
        self.assertEqual(ok, {"at": 5, "ok": True, "observed": "88.1.2.3", "expected": "88.1.2.3"})
        wrong = audit.sample(policy_, "curl", 6, lambda curl, url: "ip=1.1.1.1\n")
        self.assertFalse(wrong["ok"])
        failed = audit.sample(policy_, "curl", 7, lambda curl, url: (_ for _ in ()).throw(ValueError("curl exit 28")))
        self.assertEqual(failed, {"at": 7, "ok": False, "error": "ValueError"})
        self.assertEqual(audit.report(None, ok), "egress audit OK")
        self.assertIsNone(audit.report(ok, dict(ok, at=9)))
        self.assertTrue(audit.report(ok, wrong).startswith("<4>EGRESS_AUDIT_FAILED "))


class Cli(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            return cli.main(list(argv)), out.getvalue()

    def test_init_from_a_prepared_device(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TPROXY_TEST_ARTIFACTS")) as temp:
            root = Path(temp).resolve()
            prepared = root / "prepared.json"
            device = dict(minimal_device(), checks={"local": ["http://127.0.0.1:9000/"]})
            prepared.write_text(json.dumps(device))
            target = root / "device.json"
            code, _ = self.run_cli("init", "--config", str(target), "--from", str(prepared))
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(target.read_text()), device)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            bad = root / "bad.json"
            bad.write_text(json.dumps(dict(device, extra=1)))
            code, _ = self.run_cli("init", "--config", str(root / "other.json"), "--from", str(bad))
            self.assertEqual(code, 1)
            self.assertFalse((root / "other.json").exists())

    def test_maintenance_requires_root_and_the_installed_device(self):
        with patch.object(cli.os, "geteuid", return_value=1000):
            code, _ = self.run_cli("maintenance", "--allow", "b" * 64)
        self.assertEqual(code, 1)
        code, _ = self.run_cli("maintenance")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
