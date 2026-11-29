import copy
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from core.config import direct_source, minimal_device, validate_v2
from platforms.linux import controller, render_nft

ROOT = Path(__file__).resolve().parents[1]


def dns_device():
    return dict(minimal_device(), dns={
        "internal_resolvers": ["10.23.0.53"], "lease_resolvers": ["10.23.0.53"],
        "port": 30453,
    })


class V2Tests(unittest.TestCase):
    def test_legacy_profile_is_independent_and_ignored_after_privilege_change(self):
        policy = render_nft.policy_dns
        profile = {"TPROXY_V1_RESOLVER": "10.9.0.53", "TPROXY_V1_SUFFIX": "corp.example.test"}
        with patch.dict(os.environ, profile, clear=True):
            self.assertEqual(policy.lease_resolver(), "10.9.0.53")
            self.assertIn("code.corp.example.test", policy.fixed_hosts())
            with patch.object(os, "geteuid", return_value=0), patch.object(os, "getuid", return_value=1001):
                self.assertIsNone(policy.lease_resolver())
                with self.assertRaises(ValueError):
                    policy.fixed_hosts()
            with patch.dict(os.environ, {"SUDO_UID": "1001"}), patch.object(os, "geteuid", return_value=0):
                self.assertIsNone(policy.lease_resolver())
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(policy.lease_resolver())
            with self.assertRaises(ValueError):
                policy.fixed_hosts()

    def test_schema_defaults_and_unknown_fields(self):
        minimal = minimal_device()
        self.assertEqual(minimal, {"schema_version": 2, "backend": "direct"})
        normalized = validate_v2(minimal)
        self.assertEqual(validate_v2(normalized), normalized)
        for bad in ({}, {"backend": "direct"}, dict(minimal, backend="xray"),
                    dict(minimal, capture={"unknown": 1}), dict(minimal, dns={}),
                    dict(minimal, extra=False), dict(minimal, schema_version=True),
                    dict(minimal, capture={"mark": "0x6102"}),
                    dict(minimal, capture={"tproxy_port": True}),
                    dict(minimal, capture={"scope": "sometimes"})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_v2(bad)

    def test_custom_capture_and_backend_agree(self):
        config = dict(minimal_device(), capture={
            "scope": "canary", "mark": "0x11", "bypass_mark": "0x12",
            "tproxy_mark": "0x13", "dns_ct_mark": "0x14", "tproxy_port": 24001,
            "canary_uid": 2345, "lease_seconds": 31,
        })
        source = {"outbounds": [{"tag": "proxy", "protocol": "blackhole"},
                               {"tag": "direct", "protocol": "freedom"}],
                  "routing": {"rules": [{"type": "field", "port": "22", "outboundTag": "proxy"}]}}
        original = copy.deepcopy(source)
        nft = render_nft.render_capture(config, "test_owner")
        for required in ("transparent-proxy-owner:test_owner", "chain owner_test_owner",
                         "timeout 31s", "meta skuid != 2345", "meta mark set 0x11",
                         "meta mark 0x12 return", "tproxy to 127.0.0.1:24001"):
            self.assertIn(required, nft)
        self.assertEqual(render_nft.render(config), "")
        runtime = controller.render_config(source, config)
        self.assertEqual(runtime["inbounds"][0]["port"], 24001)
        self.assertEqual([o["streamSettings"]["sockopt"]["mark"] for o in runtime["outbounds"]], [18, 19])
        self.assertEqual(source, original)
        self.assertEqual(runtime["routing"], original["routing"])

    def test_authorized_dns_and_empty_timed_lease(self):
        device = dns_device()
        device["capture"] = {"exclude_uid": 1860, "exclude_gid": 1861, "dns_ct_mark": "0x212"}
        nft = render_nft.render(device)
        self.assertIn("ip daddr @authorized_resolvers ip daddr @healthy_resolver", nft)
        self.assertIn("10.23.0.53", nft)
        self.assertIn("meta skuid 1860 meta skgid 1861", nft)
        self.assertIn("ct mark 0x212", nft)
        self.assertIn("127.0.0.1:30453", nft)
        self.assertNotIn("elements", nft.split("set healthy_resolver {")[1].split("}")[0])
        runtime = controller.render_config(direct_source(), device)
        dns = next(r for r in runtime["inbounds"] if r["tag"] == "tproxy-dns")
        self.assertEqual(dns["port"], 30453)
        routes = runtime["routing"]["rules"]
        self.assertEqual(routes[0]["ip"], ["10.23.0.53"])
        self.assertEqual(routes[0]["outboundTag"], "direct")
        self.assertEqual(routes[1]["outboundTag"], "tproxy-deny")
        for field, values in (("internal_resolvers", []), ("lease_resolvers", []),
                              ("internal_resolvers", ["10.23.0.52"]),
                              ("internal_resolvers", ["127.0.0.1"]),
                              ("internal_resolvers", ["8.8.8.8"]),
                              ("lease_resolvers", ["10.23.0.53", "10.23.0.54"])):
            changed = copy.deepcopy(device)
            changed["dns"][field] = values
            with self.subTest(field=field, values=values), self.assertRaises(ValueError):
                render_nft.render(changed)

    def test_examples_and_reserved_collisions(self):
        for name in ("minimal", "host-dns", "gateway"):
            with self.subTest(name=name):
                device = json.loads((ROOT / "examples" / f"device.v2.{name}.json").read_text())
                validate_v2(device)
                runtime = controller.render_config(direct_source(), device)
                self.assertTrue(runtime["inbounds"])
                render_nft.render(device)
        source = direct_source()
        source["outbounds"].append({"tag": "tproxy-deny", "protocol": "freedom"})
        with self.assertRaises(ValueError):
            controller.render_config(source, dns_device())

    def test_gateway_divert_requires_connection_authorization(self):
        config = dict(minimal_device(), capture={"divert_port": 20701, "dns_ct_mark": "0x212"},
                      gateway={"destinations": [{"address": "10.23.0.20", "port": 443}]})
        nft = render_nft.render(config)
        self.assertIn("ct mark 0x212 ip daddr . tcp dport @gateway_endpoints dnat to 127.0.0.1:20701", nft)
        runtime = controller.render_config(direct_source(), config)
        self.assertEqual(runtime["inbounds"][-1]["port"], 20701)
        self.assertEqual(runtime["routing"]["rules"][-1]["outboundTag"], "tproxy-deny")

    def test_invalid_discriminator_fails_at_renderer_boundary(self):
        for version in (True, False, 1.0, 3, "2"):
            device = dict(minimal_device(), schema_version=version)
            with self.subTest(version=version), self.assertRaises(ValueError):
                controller.render_config(direct_source(), device)
            with self.subTest(version=version), self.assertRaises(ValueError):
                render_nft.render(device)


def load_host_lock():
    import importlib.util
    spec = importlib.util.spec_from_file_location("v2_tested_host_lock", ROOT / "platforms/linux/guard/host_lock.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RoutingAndGateTests(unittest.TestCase):
    def test_policy_routing_identifiers_are_configurable(self):
        from core.config import CAPTURE_DEFAULTS
        defaults = validate_v2(minimal_device())["capture"]
        self.assertEqual((defaults["route_table"], defaults["rule_priority"]), (10601, 10601))
        self.assertEqual((CAPTURE_DEFAULTS["route_table"], CAPTURE_DEFAULTS["rule_priority"]), (10601, 10601))
        custom = validate_v2(dict(minimal_device(), capture={"route_table": 20601, "rule_priority": 20601}))
        self.assertEqual((custom["capture"]["route_table"], custom["capture"]["rule_priority"]), (20601, 20601))
        self.assertEqual(validate_v2(custom), custom)
        for capture in ({"route_table": 0}, {"route_table": 253}, {"route_table": 254}, {"route_table": 255},
                        {"route_table": 2 ** 32}, {"route_table": True}, {"route_table": "10601"},
                        {"rule_priority": 0}, {"rule_priority": 32766}, {"rule_priority": 32767},
                        {"rule_priority": False}):
            with self.subTest(capture=capture), self.assertRaises(ValueError):
                validate_v2(dict(minimal_device(), capture=capture))

    def test_capture_runtime_uses_configured_policy_routing(self):
        from core import worker
        rt = worker.Capture(dict(minimal_device(), capture={"route_table": 20601, "rule_priority": 20602}))
        self.assertEqual((rt.c["route_table"], rt.c["rule_priority"]), (20601, 20602))
        rt = worker.Capture(minimal_device())
        self.assertEqual((rt.c["route_table"], rt.c["rule_priority"]), (10601, 10601))

    def test_default_marks_are_the_marks_the_bundled_gate_accepts(self):
        from core.config import GATE_MARKS
        self.assertEqual({key: validate_v2(minimal_device())["capture"][key] for key in GATE_MARKS}, GATE_MARKS)
        rules = load_host_lock().render({"proxy_ips": ["203.0.113.10"], "proxy_port": 20443})
        for key, mark in GATE_MARKS.items():
            with self.subTest(key=key):
                self.assertIn(f"meta mark {mark}", rules)

    def test_preflight_refuses_marks_the_gate_would_drop(self):
        import tempfile
        from core import worker
        with tempfile.TemporaryDirectory(dir=os.environ.get("TPROXY_TEST_ARTIFACTS")) as temp:
            settings = Path(temp) / "settings.json"
            settings.write_text("{}")
            custom = validate_v2(dict(minimal_device(), capture={"mark": "0x7201"}))
            default = validate_v2(minimal_device())
            reached = RuntimeError("installation checks reached")
            with patch.object(worker, "GATE_SETTINGS", settings), \
                    patch("core.installation.verify_install", side_effect=reached):
                with self.assertRaisesRegex(worker.Error, "^Capture marks differ from the egress gate$"):
                    worker.System(worker.Capture(custom)).preflight(custom)
                with self.assertRaisesRegex(RuntimeError, "^installation checks reached$"):
                    worker.System(worker.Capture(default)).preflight(default)
            settings.unlink()
            with patch.object(worker, "GATE_SETTINGS", settings), \
                    patch("core.installation.verify_install", side_effect=reached):
                with self.assertRaisesRegex(RuntimeError, "^installation checks reached$"):
                    worker.System(worker.Capture(custom)).preflight(custom)
