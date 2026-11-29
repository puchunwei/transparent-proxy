"""Legacy device migration report and the v2 fields it may populate."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cli
from core import worker
from core.config import minimal_device, validate_v2
from core.migrate import STATUSES, migrate_v1

# Shaped like a real legacy host device; every value is synthetic.
LEGACY = {
    "asset_dir": "/opt/xray/share", "base_dir": "/opt/tproxy/runtime", "state_dir": "/opt/tproxy/state",
    "owner_user": "operator", "xray_binary": "/opt/xray/bin/xray", "source_config": "/etc/xray/config.json",
    "bypass_hosts": ["Management.Example.Test"], "expected_exit_ip": "88.1.2.3",
    "expected_hostname": "workstation.example.test", "health_urls": {"gateway": "http://127.0.0.1:9000/health"},
    "managed_dns": {"fake_pool": "198.19.0.0/16", "legacy_compat": False, "local_domains": ["domain:example.test"],
                    "plain": True, "port": 29753, "search_suffixes": ["example.test"], "source": "192.0.2.53"},
    "native_public_udp_baseline": {"reason": "platform-native-baseline", "required": False, "status": "unavailable"},
    "policy_dns": {"bootstrap_domains": ["domain:localhost"], "internal_servers": ["10.23.0.53"],
                   "public_server": "1.1.1.1"},
    "policy_update_file": "/opt/tproxy/policy-update.json", "preserve_source_inbounds": True,
    "proxy_label": "synthetic upstream", "public_probe_mode": "observe",
    "public_probe_url": "https://example.com/trace", "socks_address": None, "socks_port": 10808,
}


def statuses(result):
    return {entry["key"]: entry for entry in result["report"]}


class MigrationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.environ.get("TPROXY_TEST_ARTIFACTS"))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def write_legacy(self, device=LEGACY):
        path = self.root / "legacy.json"
        path.write_text(json.dumps(device))
        return path

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def test_every_legacy_key_is_classified_exactly_once(self):
        result = migrate_v1(LEGACY)
        keys = [entry["key"] for entry in result["report"]]
        self.assertEqual(sorted(keys), sorted(LEGACY))
        self.assertEqual(len(keys), len(set(keys)))
        self.assertTrue({entry["status"] for entry in result["report"]} <= set(STATUSES))
        self.assertEqual(sum(result["summary"].values()), len(LEGACY))

    def test_draft_contains_only_fields_the_public_runtime_executes(self):
        draft = migrate_v1(LEGACY)["device"]
        self.assertEqual(validate_v2(draft), draft)
        self.assertEqual((draft["backend"], draft["source_config"]), ("xray", "/etc/xray/config.json"))
        self.assertEqual(draft["checks"], {"local": ["http://127.0.0.1:9000/health"],
                                           "public": ["https://example.com/trace"]})
        self.assertEqual(draft["expect"], {"hostname": "workstation.example.test"})
        self.assertNotIn("gateway", draft)
        self.assertEqual(draft["dns"], {
            "internal_resolvers": ["10.23.0.53"], "lease_resolvers": ["10.23.0.53"], "port": 29753,
            "mode": "fake", "fallback": "direct", "public_resolver": "1.1.1.1",
            "local_domains": ["domain:example.test"], "bootstrap_domains": ["domain:localhost"],
            "sources": ["192.0.2.53"], "lease_probes": [], "health_probes": [],
            "fake_pool": "198.19.0.0/16", "search_suffixes": ["example.test"]})
        self.assertEqual(draft["exclusions"], {"networks": [], "hosts": ["management.example.test"]})
        self.assertEqual(draft["listeners"], {"preserve_source_inbounds": True})
        self.assertEqual(draft["audit"], {"expected_exit_ip": "88.1.2.3", "trace_url": "https://example.com/trace"})
        self.assertEqual(draft["policy_update_file"], "/etc/transparent-proxy/policy-update.json")

    def test_every_legacy_key_now_has_a_v2_home(self):
        report = statuses(migrate_v1(LEGACY))
        self.assertFalse([k for k, e in report.items() if e["status"] in ("deferred", "unsupported", "unknown")])
        expected = {"bypass_hosts": ("mapped", "exclusions.hosts"), "expected_exit_ip": ("mapped", "audit.expected_exit_ip"),
                    "native_public_udp_baseline": ("equivalent", None), "policy_update_file": ("mapped", "policy_update_file"),
                    "preserve_source_inbounds": ("mapped", "listeners.preserve_source_inbounds"),
                    "socks_address": ("equivalent", None), "socks_port": ("equivalent", None)}
        for key, wanted in expected.items():
            with self.subTest(key=key):
                self.assertEqual((report[key]["status"], report[key]["target"]), wanted)
        for key in ("base_dir", "state_dir", "owner_user", "xray_binary", "asset_dir"):
            self.assertEqual(report[key]["status"], "layout")
        self.assertEqual(report["proxy_label"]["status"], "informational")

    def test_values_without_a_v2_equivalent_are_unsupported(self):
        variants = {"expected_exit_ip": dict(LEGACY, expected_exit_ip="203.0.113.20"),
                    "native_public_udp_baseline": dict(LEGACY, native_public_udp_baseline={"required": True}),
                    "bypass_hosts": dict(LEGACY, bypass_hosts=["bad host"]),
                    "socks_address": dict(LEGACY, socks_address="88.1.2.3"),
                    "preserve_source_inbounds": {k: v for k, v in dict(LEGACY, preserve_source_inbounds=True).items()
                                                 if k != "source_config"},
                    "policy_update_file": {k: v for k, v in LEGACY.items() if k != "source_config"}}
        for key, device in variants.items():
            with self.subTest(key=key):
                result = migrate_v1(device)
                self.assertEqual(statuses(result)[key]["status"], "unsupported")
                self.assertEqual(validate_v2(result["device"]), result["device"])
        socks = migrate_v1(dict(LEGACY, socks_address="10.20.0.1"))
        self.assertEqual(socks["device"]["listeners"]["socks"], {"address": "10.20.0.1", "port": 10808})

    def test_unified_plain_dns_maps_jointly_and_other_forms_are_unsupported(self):
        report = statuses(migrate_v1(LEGACY))
        for key in ("managed_dns", "policy_dns"):
            self.assertEqual((report[key]["status"], report[key]["target"]), ("mapped", "dns"))
        split = dict(LEGACY, managed_dns={k: v for k, v in LEGACY["managed_dns"].items()
                                          if k not in ("fake_pool", "search_suffixes")})
        self.assertEqual(migrate_v1(split)["device"]["dns"]["mode"], "split")
        variants = (dict(LEGACY, managed_dns=dict(LEGACY["managed_dns"], legacy_compat=True)),
                    dict(LEGACY, managed_dns=dict(LEGACY["managed_dns"], native_pool="198.18.45.0/24")),
                    dict(LEGACY, policy_dns=dict(LEGACY["policy_dns"], public_server="192.0.2.1")),
                    {k: v for k, v in LEGACY.items() if k != "policy_dns"})
        for device in variants:
            with self.subTest(device=sorted(device)):
                result = migrate_v1(device)
                self.assertEqual(statuses(result)["managed_dns"]["status"], "unsupported")
                self.assertNotIn("dns", result["device"])

    def test_public_probe_rollback_is_not_reported_as_equivalent(self):
        self.assertEqual(statuses(migrate_v1(LEGACY))["public_probe_mode"]["status"], "equivalent")
        report = statuses(migrate_v1(dict(LEGACY, public_probe_mode="rollback")))
        self.assertEqual((report["public_probe_mode"]["status"], report["public_probe_mode"]["area"]),
                         ("deferred", "health-policy"))

    def test_unknown_invalid_and_unsupported_inputs(self):
        result = migrate_v1(dict(LEGACY, future_option=True, health_urls={"remote": "http://192.0.2.9/health"}))
        report = statuses(result)
        self.assertEqual(report["future_option"]["status"], "unknown")
        self.assertEqual(report["health_urls"]["status"], "unsupported")
        self.assertEqual(result["device"]["checks"]["local"], [])
        for bad in ([], {"schema_version": 2}, {"schema_version": True}, {1: "x"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                migrate_v1(bad)
        minimal = migrate_v1({})
        self.assertEqual(minimal["device"], validate_v2(minimal_device()))

    def test_cli_prints_the_report_without_writing(self):
        source = self.write_legacy()
        before = sorted(self.root.iterdir())
        code, output = self.run_cli("migrate-config", "--from", str(source))
        self.assertEqual(code, 0)
        self.assertEqual(sorted(self.root.iterdir()), before)
        data = json.loads(output)
        self.assertEqual(set(data), {"device", "report", "summary"})
        self.assertEqual(data["device"], migrate_v1(LEGACY)["device"])

    def test_cli_write_is_private_and_never_overwrites(self):
        source, target = self.write_legacy(), self.root / "device.v2.json"
        code, output = self.run_cli("migrate-config", "--from", str(source), "--write", str(target))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["written"], str(target))
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        written = target.read_bytes()
        self.assertEqual(validate_v2(json.loads(written)), json.loads(written))
        code, _ = self.run_cli("migrate-config", "--from", str(source), "--write", str(target))
        self.assertEqual(code, 1)
        self.assertEqual(target.read_bytes(), written)

    def test_cli_refuses_symlinked_output_directory_before_opening(self):
        source = self.write_legacy()
        real = self.root / "real"
        real.mkdir()
        (self.root / "link").symlink_to(real)
        targets = (self.root / "link" / "device.v2.json", self.root / "real" / "alias.json")
        (real / "alias.json").symlink_to(real / "missing.json")
        for target in targets:
            with self.subTest(target=target.name), patch.object(cli.os, "open", side_effect=AssertionError):
                code, _ = self.run_cli("migrate-config", "--from", str(source), "--write", str(target))
                self.assertEqual(code, 1)
        self.assertEqual(sorted(path.name for path in real.iterdir()), ["alias.json"])
        code, _ = self.run_cli("migrate-config", "--write", str(self.root / "x.json"))
        self.assertEqual(code, 2)


class V2HealthAndIdentityTests(unittest.TestCase):
    def test_checks_and_expected_host_validation(self):
        device = dict(minimal_device(), checks={"local": ["http://localhost:9000/ready"]},
                      expect={"hostname": "workstation.example.test"})
        normalized = validate_v2(device)
        self.assertEqual(normalized["checks"], {"local": ["http://localhost:9000/ready"], "public": []})
        self.assertEqual(validate_v2(normalized), normalized)
        self.assertNotIn("checks", validate_v2(minimal_device()))
        bad_checks = [{"local": ["http://192.0.2.9/health"]}, {"local": ["http://u:p@127.0.0.1/"]},
                      {"public": ["https://example.com/?q=1"]}, {"public": ["https://example.com/#x"]},
                      {"public": ["ftp://example.com/"]}, {"local": ["http://127.0.0.1/"] * 2},
                      {"local": [f"http://127.0.0.1:{9000 + n}/" for n in range(9)]},
                      {"public": [f"https://example.com/{n}" for n in range(5)]},
                      {"local": "http://127.0.0.1/"}, {"other": []}]
        for checks in bad_checks:
            with self.subTest(checks=checks), self.assertRaises(ValueError):
                validate_v2(dict(minimal_device(), checks=checks))
        for expect in ({}, {"hostname": ""}, {"hostname": "-bad"}, {"hostname": "a b"}, {"hostname": 7},
                       {"hostname": "ok", "extra": 1}):
            with self.subTest(expect=expect), self.assertRaises(ValueError):
                validate_v2(dict(minimal_device(), expect=expect))

    def test_capture_runtime_receives_configured_checks(self):
        device = dict(minimal_device(), checks={"local": ["http://127.0.0.1:9000/ready"],
                                                "public": ["https://example.com/trace"]})
        rt = worker.Capture(device)
        self.assertEqual((rt.c["local_checks"], rt.c["public_checks"]),
                         (["http://127.0.0.1:9000/ready"], ["https://example.com/trace"]))
        rt = worker.Capture(minimal_device())
        self.assertEqual((rt.c["local_checks"], rt.c["public_checks"]), ([], []))

    def test_preflight_refuses_another_host_before_any_system_check(self):
        device = validate_v2(dict(minimal_device(), expect={"hostname": "workstation.example.test"}))
        system = worker.System(worker.Capture(device))
        other = os.uname_result(("Linux", "elsewhere.example.test", "6", "#1", "x86_64"))
        with patch.object(worker.os, "uname", return_value=other), \
                patch("core.installation.verify_install", side_effect=AssertionError):
            with self.assertRaisesRegex(worker.Error, "^Device configuration belongs to another host$"):
                system.preflight(device)


if __name__ == "__main__":
    unittest.main()
