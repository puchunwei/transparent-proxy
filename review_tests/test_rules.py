"""Routing policy tests use only offline, synthetic configurations."""
import copy
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
