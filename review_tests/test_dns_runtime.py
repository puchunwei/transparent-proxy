"""Host DNS lease, health and DNS-table ownership with synthetic inputs."""
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core import dns, worker
from core.config import minimal_device, validate_v2
from tproxy.config import Error


def response(identifier, rcode=0, addresses=(), compress=True):
    question = b"\x04host\x07example\x04test\x00" + struct.pack("!HH", 1, 1)
    answers = b""
    for address in addresses:
        name = b"\xc0\x0c" if compress else b"\x04host\x07example\x04test\x00"
        answers += name + struct.pack("!HHIH", 1, 1, 30, 4) + bytes(map(int, address.split(".")))
    answers += b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 30, 16) + b"\0" * 16  # an AAAA record is skipped
    header = struct.pack("!HHHHHH", identifier, 0x8180 | rcode, 1, len(addresses) + 1, 0, 0)
    return header + question + answers


def resolver(mode="fake", **changes):
    section = {"internal_resolvers": ["10.23.0.53"], "lease_resolvers": ["10.23.0.53"], "mode": mode,
               "public_resolver": "1.1.1.1", "local_domains": ["domain:svc.example.test"]}
    if mode == "fake":
        section["fake_pool"] = "198.19.0.0/16"
    section.update(changes)
    return validate_v2(dict(minimal_device(), dns=section))["dns"]


class FakeResolver:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, server, port, name, transport="udp", timeout=2.0):
        self.calls.append((server, port, name, transport))
        value = self.answers.get(name, {"rcode": 3, "addresses": []})
        if isinstance(value, Exception):
            raise value
        return value


class WireFormat(unittest.TestCase):
    def test_query_and_response_round_trip(self):
        query = dns.encode_query("host.example.test", 0x1234)
        self.assertEqual(struct.unpack("!HHHHHH", query[:12]), (0x1234, 0x0100, 1, 0, 0, 0))
        self.assertTrue(query.endswith(b"\x04test\x00" + struct.pack("!HH", 1, 1)))
        for compress in (True, False):
            parsed = dns.decode_response(response(0x1234, 0, ["10.1.2.3", "10.1.2.4"], compress), 0x1234)
            self.assertEqual(parsed, {"rcode": 0, "addresses": ["10.1.2.3", "10.1.2.4"]})
        self.assertEqual(dns.decode_response(response(7, 3), 7), {"rcode": 3, "addresses": []})

    def test_malformed_input_is_rejected(self):
        good = response(9, 0, ["10.1.2.3"])
        for bad in (good[:11], good[:-5], struct.pack("!H", 8) + good[2:], good[:2] + b"\x01\x00" + good[4:]):
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                dns.decode_response(bad, 9)
        for name in ("", "a..b", "x" * 64 + ".test"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                dns.encode_query(name, 1)


class LeaseAndHealth(unittest.TestCase):
    def test_fake_resolver_lease_checks(self):
        healthy = {"svc.example.test": {"rcode": 3, "addresses": []},
                   dns.FAKE_CHECK_NAME: {"rcode": 0, "addresses": ["198.19.0.7"]}}
        query = FakeResolver(healthy)
        self.assertEqual(dns.lease_failures(resolver(), None, query), [])
        self.assertEqual([call[1:] for call in query.calls],
                         [(29753, "svc.example.test", "udp"), (29753, dns.FAKE_CHECK_NAME, "tcp")])
        cases = {"internal-resolver": dict(healthy, **{"svc.example.test": {"rcode": 2, "addresses": []}}),
                 "fake-pool": dict(healthy, **{dns.FAKE_CHECK_NAME: {"rcode": 0, "addresses": ["203.0.113.80"]}})}
        for failure, answers in cases.items():
            with self.subTest(failure=failure):
                self.assertEqual(dns.lease_failures(resolver(), None, FakeResolver(answers)), [failure])
        broken = dict(healthy, **{"svc.example.test": OSError("timeout")})
        self.assertEqual(dns.lease_failures(resolver(), None, FakeResolver(broken)), ["internal-resolver"])

    def test_probes_and_split_mode(self):
        probes = [{"name": "git.example.test", "transport": "tcp", "expect": "100.64.0.0/10"},
                  {"name": "app.example.test", "expect": "fake"}]
        section = resolver(lease_probes=probes)
        answers = {"svc.example.test": {"rcode": 0, "addresses": ["10.1.1.1"]},
                   dns.FAKE_CHECK_NAME: {"rcode": 0, "addresses": ["198.19.0.7"]},
                   "git.example.test": {"rcode": 0, "addresses": ["100.64.3.4", "100.64.3.5"]},
                   "app.example.test": {"rcode": 0, "addresses": ["198.19.0.8"]}}
        self.assertEqual(dns.lease_failures(section, None, FakeResolver(answers)), [])
        answers["git.example.test"] = {"rcode": 0, "addresses": ["100.64.3.4", "8.8.8.8"]}
        self.assertEqual(dns.lease_failures(section, None, FakeResolver(answers)), ["probe:git.example.test"])
        split = resolver("split")
        query = FakeResolver({"svc.example.test": {"rcode": 0, "addresses": ["10.1.1.1"]}})
        self.assertEqual(dns.lease_failures(split, None, query), [])
        self.assertEqual(len(query.calls), 1)

    def test_relay_lease_needs_only_the_listener(self):
        relay = validate_v2(dict(minimal_device(), dns={"internal_resolvers": ["10.23.0.53"],
                                                        "lease_resolvers": ["10.23.0.53"]}))["dns"]
        self.assertEqual(dns.lease_failures(relay, lambda port: port == 29753, None), [])
        self.assertEqual(dns.lease_failures(relay, lambda port: False, None), ["listener"])
        self.assertEqual(dns.health_warnings(relay, False), ["capture-fallback"])

    def test_lease_commands_and_health_report(self):
        self.assertEqual(dns.lease_commands("tproxy_divert", ["10.23.0.53", "10.23.0.54"]),
                         "flush set ip tproxy_divert healthy_resolver\n"
                         "add element ip tproxy_divert healthy_resolver "
                         "{ 10.23.0.53 timeout 7s, 10.23.0.54 timeout 7s }\n")
        section = resolver(health_probes=[{"name": "web.example.test", "expect": "fake"}])
        answers = {"svc.example.test": {"rcode": 0, "addresses": []},
                   dns.FAKE_CHECK_NAME: {"rcode": 0, "addresses": ["198.19.0.7"]}}
        self.assertEqual(dns.health_warnings(section, True, FakeResolver(answers)), ["unhealthy:probe:web.example.test"])
        # Health probes never gate the lease.
        self.assertEqual(dns.lease_failures(section, None, FakeResolver(answers)), [])


class DivertOwnership(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.environ.get("TPROXY_TEST_ARTIFACTS"))
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        for target, value in ((worker, "STATE"),):
            patcher = patch.object(target, value, self.state)
            patcher.start()
            self.addCleanup(patcher.stop)
        tools = patch("tproxy.runtime.tools", return_value={"nft": "nft", "ip": "ip", "ss": "ss"})
        tools.start()
        self.addCleanup(tools.stop)
        self.device = dict(minimal_device(), dns={"internal_resolvers": ["10.23.0.53"],
                                                  "lease_resolvers": ["10.23.0.53"]})
        self.rt = worker.Capture(self.device)
        self.token = "a" * 32
        self.table = [{"table": {"family": "ip", "name": "tproxy_divert"}},
                      {"chain": {"family": "ip", "table": "tproxy_divert", "name": "owner_" + self.token}}]

    def write_owner(self, token=None, **identity):
        data = dict(self.rt.identity, token=token or self.token, **identity)
        (self.state / "ownership.json").write_text(json.dumps(data))

    def run_cleanup(self, tables):
        calls, state = [], {"divert": tables}

        def cmd(*argv, **kwargs):
            calls.append(argv)
            if argv[:4] == ("nft", "delete", "table", "ip"):
                state["divert"] = None
        with patch.object(self.rt, "divert", side_effect=lambda: state["divert"]), \
                patch.object(self.rt, "cmd", side_effect=cmd), \
                patch("tproxy.runtime.Runtime.cleanup") as base:
            self.rt.cleanup()
        return calls, base.called

    def test_owned_dns_table_is_removed_before_capture_cleanup(self):
        self.write_owner()
        calls, base = self.run_cleanup(self.table)
        self.assertEqual(calls, [("nft", "delete", "table", "ip", "tproxy_divert")])
        self.assertTrue(base)

    def test_foreign_or_unowned_dns_table_is_refused(self):
        self.write_owner(token="b" * 32)
        with self.assertRaisesRegex(Error, "owner mismatch"):
            self.run_cleanup(self.table)
        self.write_owner(boot_id="another-boot")
        with self.assertRaisesRegex(Error, "owner mismatch"):
            self.run_cleanup(self.table)
        (self.state / "ownership.json").unlink()
        with self.assertRaisesRegex(Error, "without ownership"):
            self.run_cleanup(self.table)

    def test_absent_dns_table_only_runs_capture_cleanup(self):
        calls, base = self.run_cleanup(None)
        self.assertEqual(calls, [])
        self.assertTrue(base)

    def test_live_activation_accepts_every_dns_mode_but_not_gateway(self):
        # FakeDNS is live now that the core runs as capture.exclude_uid, which the diversion exempts.
        for mode in ("relay", "split", "fake"):
            device = self.device if mode == "relay" else dict(minimal_device(), dns=dict(resolver(mode)))
            self.assertEqual(worker.supported(device)["dns"]["mode"], mode)
        with self.assertRaisesRegex(Error, "offline rendering only"):
            worker.supported(dict(minimal_device(), gateway={"destinations": [{"address": "10.44.0.1", "port": 443}]}))

    def test_trial_units_include_dns_only_when_configured(self):
        system = worker.System(self.rt)
        with patch.object(self.rt, "cmd") as cmd:
            system.start()
        self.assertEqual([call.args[:3] for call in cmd.call_args_list],
                         [("systemctl", "start", "tproxy.service"), ("systemctl", "start", "tproxy-dns.service")])
        plain = worker.System(worker.Capture(minimal_device()))
        with patch.object(plain.rt, "cmd") as cmd:
            plain.start()
        self.assertEqual([call.args[:3] for call in cmd.call_args_list], [("systemctl", "start", "tproxy.service")])


if __name__ == "__main__":
    unittest.main()
