"""Routing policy tests use only offline, synthetic configurations."""
import copy
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import cli
from core import rules
from core.config import validate_v2


def policy(**fields):
    return rules.parse(json.dumps(dict(version=1, **fields)).encode())


def source():
    return {"outbounds": [{"protocol": "vmess", "tag": "proxy"},
                          {"protocol": "freedom", "tag": "direct"}],
            "routing": {"domainStrategy": "AsIs", "rules": []}}


class Format(unittest.TestCase):
    def test_normalize(self):
        entries = ["FULL:X.EXAMPLE.CN", "domain:example.cn", "keyword:example", "geosite:group-!cn",
                   "192.0.2.2", "10.23.0.0/16", "geoip:cn"]
        result = policy(proxy=entries)["proxy"]
        self.assertEqual(result, [e.lower() if i != 4 else "192.0.2.2/32" for i, e in enumerate(entries)])

    def test_invalid_documents(self):
        for data in (b"{}", b"[]", b'{"version":true}', b'{"version":1,"version":1}',
                     b'{"version":1,"other":0}', b" " * (2**20 + 1), b"\xff",
                     b'{"version":1,"direct":"example"}'):
            with self.subTest(data=data[:60]), self.assertRaises(ValueError):
                rules.parse(data)

    def test_invalid_entries(self):
        for entry in ("::1", "regexp:a", "ext:a", "example.cn", "10.23.0.1/16", "keyword:",
                      "full:?", "geoip:a b", "geosite:", None):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                policy(direct=[entry])

    def test_limits_and_duplicates(self):
        with self.assertRaises(ValueError):
            policy(direct=["keyword:a"] * 4097)
        for fields in ({"direct": ["domain:example.cn", "DOMAIN:EXAMPLE.CN"]},
                       {"direct": ["192.0.2.2"], "proxy": ["192.0.2.2/32"]}):
            with self.assertRaisesRegex(ValueError, "^Duplicate routing rule entry$"):
                policy(**fields)

    def test_specificity_groups_and_provenance(self):
        original = source()
        original["routing"]["rules"].append({"domain": ["example.test"], "outboundTag": "proxy"})
        before = copy.deepcopy(original)
        merged, origins = rules.merge(original, policy(
            direct=["domain:example.cn", "192.0.2.0/24"],
            proxy=["domain:v.example.cn", "full:x.example.cn", "192.0.2.4"]))
        rows = merged["routing"]["rules"]
        self.assertEqual([o["list"] for o in origins], ["proxy", "direct", "proxy", "direct"])
        self.assertEqual(rows[0]["domain"], ["full:x.example.cn", "domain:v.example.cn"])
        self.assertEqual(rows[2]["ip"], ["192.0.2.4/32"])
        for i, origin in enumerate(origins):
            key = "domain" if "domain" in rows[i] else "ip"
            self.assertEqual(rows[i], {"type": "field", key: origin["entries"], "outboundTag": origin["outbound"]})
            self.assertEqual(origin["index"], i)
        self.assertEqual(rows[-1], before["routing"]["rules"][0])
        self.assertEqual(original, before)

    def test_outbounds(self):
        original = source()
        self.assertEqual(rules.merge(original, policy()), (original, []))
        block = policy(block=["geoip:cn"])
        merged, _ = rules.merge(original, block)
        self.assertEqual(merged["outbounds"][-1]["tag"], "tproxy-rules-block")
        original["outbounds"].append({"tag": "deny", "protocol": "blackhole"})
        self.assertEqual(rules.merge(original, block)[1][0]["outbound"], "deny")
        for tag in ("unknown", "direct"):
            with self.assertRaises(ValueError):
                rules.merge(original, policy(proxy_outbound=tag, proxy=["domain:example.test"]))
        original["outbounds"].pop(1)
        with self.assertRaises(ValueError):
            rules.merge(original, policy(direct=["domain:example.test"]))

    def test_dns_and_digest(self):
        for mode in ("fake", "split"):
            with self.assertRaises(ValueError):
                rules.check_dns(policy(direct=["geosite:cn"]), {"dns": {"mode": mode}})
        rules.check_dns(policy(direct=["keyword:a"]), {"dns": {"mode": "relay"}})
        self.assertEqual(rules.effective_digest(b"x", None), hashlib.sha256(b"x").hexdigest())
        self.assertNotEqual(rules.effective_digest(b"x", b"a"), rules.effective_digest(b"x", b"b"))

    def test_device_field(self):
        for path in Path("examples").glob("device.v2.*.json"):
            self.assertNotIn("rules_file", validate_v2(json.loads(path.read_bytes())))
        with self.assertRaisesRegex(ValueError, "Routing rules apply"):
            validate_v2(dict(schema_version=2, backend="direct", rules_file="/rules"))
        device = dict(schema_version=2, backend="xray", source_config="/source", rules_file="/rules")
        with self.assertRaisesRegex(ValueError, "requires policy_update_file"):
            validate_v2(device)
        device["policy_update_file"] = "/window"
        self.assertEqual(validate_v2(device)["rules_file"], "/rules")
        for value in ("relative", "/../rules", "/", "/a\0"):
            with self.assertRaises(ValueError):
                validate_v2(dict(device, rules_file=value))

    def test_offline_render(self):
        from review_tests.test_dns_v2 import resolver_device
        with tempfile.TemporaryDirectory() as tmp:
            src, override = Path(tmp) / "source", Path(tmp) / "rules"
            src.write_text(json.dumps(source()))
            override.write_text('{"version":1,"direct":["domain:example.cn"]}')
            device = dict(schema_version=2, backend="xray", source_config=str(src))
            self.assertNotIn("domain:example.cn", str(cli.render(device)))
            self.assertIn("domain:example.cn", str(cli.render(device, rules_path=override)))
            runtime = cli.render(dict(device, dns=resolver_device()["dns"]), rules_path=override)["backend"]
            self.assertIn("domain:example.cn", str(runtime["dns"]))
            with self.assertRaises(ValueError):
                cli.render(dict(schema_version=2, backend="direct"), rules_path=override)


class Editing(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "rules"
        self.pending = Path(str(self.path) + ".pending")
        self.device = dict(backend="xray", rules_file=str(self.path))
        for target in ("core.rules.safe_file", "core.rules.check_parent"):
            mock = patch(target)
            mock.start()
            self.addCleanup(mock.stop)

    def edit(self, action, *entries, name=None):
        return rules.edit(self.device, action, name, entries)

    def test_edit_and_diff(self):
        self.path.write_bytes(b'{"version":1,"proxy":["domain:example.cn"]}')
        self.edit("add", "FULL:X.EXAMPLE.CN", "full:x.example.cn", name="direct")
        self.assertEqual(self.pending.stat().st_mode & 0o777, 0o600)
        self.edit("remove", "domain:example.cn")
        self.assertEqual(rules.view(self.path, "diff"), {
            "pending": True, "added": {"direct": ["full:x.example.cn"]},
            "removed": {"proxy": ["domain:example.cn"]}})
        self.edit("discard")
        self.assertEqual(rules.view(self.path, "diff"), {"pending": False})
        self.assertEqual(rules.view(self.path, "list")["proxy"], ["domain:example.cn"])

    def test_rejection_preserves_pending(self):
        self.edit("add", "domain:example.test", name="block")
        before = self.pending.read_bytes()
        with self.assertRaisesRegex(ValueError, "block"):
            self.edit("add", "domain:example.test", name="direct")
        self.device["dns"] = {"mode": "fake"}
        for action, name, entries in (("add", "direct", ["geosite:cn"]), ("add", "proxy", ["bad"]),
                                      ("remove", None, ["domain:example.test", "keyword:unknown"])):
            with self.assertRaises(ValueError):
                self.edit(action, *entries, name=name)
            self.assertEqual(self.pending.read_bytes(), before)

    def test_offline_and_live_cli(self):
        for cmd, expected in ((["list", "--pending"], {"version": 1}), (["diff"], {"pending": False})):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["rule", *cmd, "--rules", str(self.path)]), 0)
                self.assertEqual(json.loads(out.getvalue()), expected)
        with patch("os.geteuid", return_value=505), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["rule", "add", "direct", "domain:example.cn"]), 1)
        with self.assertRaisesRegex(ValueError, "Set rules_file"):
            rules.edit({}, "discard", None, ())


class Publishing(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "rules"
        self.pending = rules.sibling(self.path, ".pending")
        self.previous = rules.sibling(self.path, ".previous")
        self.window = self.path.parent / "window"
        self.active = b'{"version":1}'
        self.candidate = b'{"version":1,"proxy":["domain:example.cn"]}'
        self.path.write_bytes(self.active)
        self.pending.write_bytes(self.candidate)
        self.rt = Mock()
        self.rt.identity = {"boot_id": "test"}
        self.rt.device = validate_v2(dict(schema_version=2, backend="xray", source_config="/source",
                                          rules_file=str(self.path), policy_update_file=str(self.window)))
        self.raw = json.dumps(source()).encode()
        self.rt.source_bytes.return_value = self.raw
        self.ops = Mock()
        self.ops.capture.return_value = "generation"
        for target in ("core.rules.safe_file", "core.rules.check_parent"):
            mock = patch(target)
            mock.start()
            self.addCleanup(mock.stop)

    def apply(self, **kwargs):
        return rules.apply(self.rt, self.ops, **kwargs)

    def test_inactive(self):
        self.ops.capture.return_value = None
        self.assertEqual(self.apply(), {"applied": True, "restarted": False})
        self.assertEqual(self.path.read_bytes(), self.candidate)
        self.assertFalse(self.pending.exists())
        self.ops.restart.assert_not_called()
        self.assertFalse(self.window.exists())

    def test_trial_is_refused(self):
        from core.state import Trial
        for phase in ("trial", "arming"):
            with patch.object(Trial, "live") as live:
                live.return_value.read.return_value = {"phase": phase}
                with self.assertRaisesRegex(ValueError, "commit or off"):
                    rules.PublishSystem(self.rt).capture()
        self.assertEqual(self.path.read_bytes(), self.active)

    def test_dry_run(self):
        self.assertTrue(self.apply(dry_run=True)["validated"])
        self.assertEqual(self.path.read_bytes(), self.active)
        self.assertFalse(self.window.exists())
        self.ops.capture.assert_not_called()

    def test_success_order(self):
        events = []
        original = rules._write
        def write(path, data):
            self.assertTrue(self.window.is_file())
            events.append(path.name)
            original(path, data)
        self.ops.restart.side_effect = lambda **kw: events.append("restart")
        self.ops.verify.side_effect = lambda *a, **kw: events.append("verify")
        with patch.object(rules, "_write", side_effect=write):
            result = self.apply()
        self.assertEqual(events, ["rules.previous", "rules", "restart", "verify"])
        self.assertEqual(self.previous.read_bytes(), self.active)
        self.assertFalse(self.pending.exists())
        record = json.loads(self.window.read_bytes())
        self.assertEqual(result["transaction"], record["transaction"])
        self.assertEqual(record["source_hashes"], [rules.effective_digest(self.raw, data)
                                                  for data in (self.active, self.candidate)])

    def test_rollback(self):
        for previous in (self.active, None):
            if previous is None:
                self.path.unlink()
            self.ops.reset_mock()
            self.ops.verify.side_effect = [ValueError("unhealthy"), None]
            result = self.apply()
            self.assertTrue(result["rolled_back"])
            self.assertFalse(result["applied"])
            self.assertEqual(self.path.read_bytes() if self.path.exists() else None, previous)
            self.assertEqual(self.pending.read_bytes(), self.candidate)
            self.assertEqual(self.ops.restart.call_count, 2)

    def test_check_and_rollback_failure(self):
        self.ops.check.side_effect = ValueError("private check error")
        result = self.apply(check="check 'two words'")
        argv, timeout = self.ops.check.call_args.args
        self.assertEqual(argv, ["check", "two words"])
        self.assertTrue(0 < timeout <= 120)
        self.assertTrue(result["rolled_back"])
        self.assertNotIn("private", str(result))
        self.ops.verify.side_effect = ValueError()
        self.assertFalse(self.apply()["rolled_back"])

    def test_rejected_xray_is_private(self):
        from core import worker
        with patch.object(worker, "backend_binary", return_value="/xray"), \
                patch("subprocess.run", return_value=Mock(returncode=1, stderr=b"private")) as run:
            with self.assertRaisesRegex(ValueError, "^Xray rejected the candidate configuration$"):
                rules.apply(self.rt, rules.PublishSystem(self.rt))
        self.assertEqual(run.call_args.kwargs["timeout"], 30)
        self.assertIn("-test", run.call_args.args[0])
        self.assertEqual(self.path.read_bytes(), self.active)
        self.assertFalse(self.window.exists())
        self.assertFalse(self.previous.exists())

    def test_slow_check_reserves_rollback_time(self):
        def slow(argv, timeout):
            self.assertTrue(0 < timeout <= 80)
            records.append(self.window.read_bytes())
            raise TimeoutError()
        records = []
        self.ops.check.side_effect = slow
        self.assertTrue(self.apply(check="check")["rolled_back"])
        self.assertEqual(records, [self.window.read_bytes()])

    def test_changed_window_is_not_overwritten_on_failure(self):
        def change(*_, **kwargs):
            self.window.write_bytes(b"{}")
            raise ValueError()
        self.ops.verify.side_effect = change
        self.assertFalse(self.apply()["rolled_back"])
        self.assertEqual(self.window.read_bytes(), b"{}")
        self.assertEqual(self.ops.restart.call_count, 1)
        self.assertTrue(self.pending.exists())

    def test_live_verification_checks_pid_generation_and_local_probes(self):
        self.rt.device["checks"] = {"local": ["test"]}
        self.rt.bin = {"curl": "curl"}
        self.rt.status.return_value = {"transaction": "generation", "capture_active": True}
        self.rt.backend_owns_listeners.side_effect = [False, True]
        with patch("core.worker.System.info", return_value={"MainPID": "42", "ActiveState": "active"}), \
                patch("time.sleep"), patch("tproxy.health.probe", return_value={"ok": False}) as probe:
            with self.assertRaisesRegex(ValueError, "Local checks failed"):
                rules.PublishSystem(self.rt).verify("generation", True)
            probe.assert_called_once_with("curl", "test")
        self.rt.backend_owns_listeners.assert_called_with("42")

    def test_cli_holds_lock_for_apply(self):
        held = []
        @contextlib.contextmanager
        def lock(gate):
            held.append(True)
            try:
                yield
            finally:
                held.pop()
        def apply(*args, **kwargs):
            self.assertEqual(held, [True])
            return {"applied": False, "rolled_back": False}
        with patch("core.worker.context"), patch("core.worker.operator_lock", lock), \
                patch("os.geteuid", return_value=0), patch("cli.installed_device", return_value=self.rt.device), \
                patch("core.worker.Capture"), patch.object(rules, "apply", apply), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["rule", "apply"]), 1)
            self.assertIn("tproxy off", err.getvalue())


class Explanation(unittest.TestCase):
    def explain(self, target, source_rows=(), device=None, strategy="AsIs", **fields):
        original = source()
        original["routing"].update(rules=list(source_rows), domainStrategy=strategy)
        merged, origins = rules.merge(original, policy(**fields))
        from platforms.linux.controller import render_config
        runtime = render_config(merged, device or dict(schema_version=2, backend="xray", source_config="/source"))
        return rules.explain(target, runtime, origins, len(merged["routing"]["rules"]))

    def test_specificity_and_runtime_index(self):
        from review_tests.test_dns_v2 import resolver_device
        device = dict(resolver_device(), backend="xray", source_config="/source")
        value = self.explain("API.EXAMPLE.CN", device=device, proxy=["full:api.example.cn"],
                             direct=["domain:example.cn"])
        hit = value["matched"]
        self.assertEqual((hit["origin"], hit["list"], hit["entry"]), ("rules", "proxy", "full:api.example.cn"))
        self.assertGreater(hit["index"], 0)
        pool_ip = device["dns"]["fake_pool"].split("/")[0]
        self.assertEqual(self.explain(pool_ip, device=device)["matched"]["origin"], "runtime")

    def test_source_and_default_are_redacted(self):
        rows = [{"inboundTag": ["internal"], "outboundTag": "direct"},
                {"domain": ["geosite:region"], "outboundTag": "direct"},
                {"domain": ["keyword:private"], "port": "80", "outboundTag": "direct"},
                {"domain": ["keyword:site", "hidden.example.test"], "outboundTag": "direct"}]
        result = self.explain("site.example.test", rows)
        self.assertEqual(result["matched"], {"origin": "source", "index": 3, "source_index": 3})
        self.assertEqual(result["outbound"], "direct")
        self.assertEqual(result["uncertain"], [1])
        self.assertEqual(result["skipped_conditional"], [2])
        for secret in ("region", "private", "hidden"):
            self.assertNotIn(secret, str(result))
        result = self.explain("example.cn", rows, strategy="IPIfNonMatch")
        self.assertEqual((result["matched"]["origin"], result["outbound"]), ("default", "proxy"))
        self.assertIn("note", result)

    def test_ip_and_domain(self):
        for target, expected in (("10.23.0.1", "geoip:private"), ("192.0.2.4", "192.0.2.0/24"),
                                 ("api.example.cn", "domain:example.cn")):
            value = self.explain(target, direct=["geoip:private", "192.0.2.0/24", "domain:example.cn"])
            self.assertEqual(value["matched"]["entry"], expected)
        self.assertEqual(self.explain("notexample.cn", direct=["domain:example.cn"])["outbound"], "proxy")
        for bad in ("::1", "bad target", "192.0.2.999"):
            with self.assertRaises(ValueError):
                self.explain(bad)

    def test_offline_uncertainty(self):
        for selector, match, uncertain in ((r"regexp:^api\.", True, [0]), ("api", True, []),
                                           ("ext:unknown", False, [0]), ("regexp:[", False, [0])):
            value = self.explain("api.example.cn", [{"domain": [selector], "outboundTag": "direct"}])
            self.assertEqual(value["outbound"] == "direct", match)
            self.assertEqual(value["uncertain"], uncertain)
        self.assertEqual(self.explain("192.0.2.1", proxy=["geoip:cn"])["uncertain"], [0])

    def test_offline_cli_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            device = root / "device"
            device.write_text(json.dumps(dict(schema_version=2, backend="xray", source_config="/source")))
            (root / "source").write_text(json.dumps(source()))
            (root / "rules.pending").write_bytes(rules.dump(policy(block=["domain:example.cn"])))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = cli.main(["route", "explain", "example.cn", "--pending", "--config", str(device),
                                 "--source", str(root / "source"), "--rules", str(root / "rules")])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["matched"]["list"], "block")
