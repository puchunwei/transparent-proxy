"""v2 host resolver modes and their equivalence with the unified legacy host DNS."""
import copy
import json
import unittest
from unittest.mock import call, patch

from core.config import minimal_device, validate_v2
from core.migrate import migrate_v1
from platforms.linux import controller, policy_dns, render_nft

# v1 tags and the v2 tags that play the same role.
TAGS = {"policy-dns-managed": "tproxy-dns", "policy-dns-managed-out": "tproxy-dns-out",
        "policy-dns-closed": "tproxy-deny", "policy-dns-fake-unmapped": "tproxy-deny",
        "policy-dns-query": "tproxy-dns-query"}
V2_TAGS = set(TAGS.values())


def retag(value):
    if isinstance(value, str):
        return TAGS.get(value, value)
    if isinstance(value, list):
        return [retag(item) for item in value]
    if isinstance(value, dict):
        return {key: retag(item) for key, item in value.items()}
    return value


def dns_view(runtime, source_rules):
    """The resolver-relevant parts of a rendered runtime, with v1 tags mapped to v2 tags."""
    runtime = retag(runtime)
    rules = runtime["routing"]["rules"]
    extra = len(rules) - len(source_rules)
    if extra < 0 or rules[extra:] != source_rules:
        raise AssertionError("authoritative routing rules changed or moved")
    outbounds = [row for row in runtime["outbounds"] if row.get("tag") in V2_TAGS]
    return {
        "dns": runtime.get("dns"), "fakedns": runtime.get("fakedns"),
        "sniffing": [row.get("sniffing") for row in runtime["inbounds"] if row.get("tag") == "transparent"],
        "inbounds": [row for row in runtime["inbounds"] if row.get("tag") in V2_TAGS],
        "dns_outbound": [row for row in outbounds if row["protocol"] == "dns"],
        "blackholes": sorted({row["tag"] for row in outbounds if row["protocol"] == "blackhole"}),
        "rules": rules[:extra],
    }


def compare_dns(v1_device, v2_device, source):
    """Return the names of differing sections; empty means the resolvers are equivalent."""
    legacy = dns_view(controller.render_config(copy.deepcopy(source), v1_device), source["routing"]["rules"])
    current = dns_view(controller.render_config(copy.deepcopy(source), v2_device), source["routing"]["rules"])
    return [name for name in legacy if legacy[name] != current[name]]


def source():
    return {
        "outbounds": [
            {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "node.example.test", "port": 443,
                                                                          "users": [{"id": "synthetic"}]}]}},
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "domain": ["domain:corp.example.test", "full:git.example.test"], "outboundTag": "direct"},
            {"type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "direct"},
            {"type": "field", "domain": ["domain:example.com"], "outboundTag": "proxy"},
        ]},
        "dns": {"hosts": {"full:pinned.example.test": "10.23.0.9"}},
    }


def legacy_device(fake=True):
    managed = {"port": 29753, "source": "10.23.0.5", "local_domains": ["domain:svc.example.test", "domain:corp.example.test"],
               "plain": True, "legacy_compat": False}
    if fake:
        managed.update(fake_pool="198.19.0.0/16", search_suffixes=["svc.example.test"])
    return {"source_config": "/etc/xray/config.json", "managed_dns": managed,
            "policy_dns": {"internal_servers": ["10.23.0.53"], "public_server": "1.1.1.1",
                           "bootstrap_domains": ["domain:boot.example.test"]}}


def resolver_device(**changes):
    dns = {"internal_resolvers": ["10.23.0.53"], "lease_resolvers": ["10.23.0.53"], "mode": "fake",
           "public_resolver": "1.1.1.1", "local_domains": ["domain:svc.example.test"], "fake_pool": "198.19.0.0/16"}
    dns.update(changes)
    return dict(minimal_device(), dns=dns)


class ResolverEquivalence(unittest.TestCase):
    def test_migrated_fake_and_split_render_the_unified_host_dns(self):
        for fake in (True, False):
            with self.subTest(fake=fake):
                legacy = legacy_device(fake)
                migrated = dict(migrate_v1(legacy)["device"], backend="xray", source_config="/etc/xray/config.json")
                self.assertEqual(migrated["dns"]["mode"], "fake" if fake else "split")
                self.assertEqual(compare_dns(legacy, migrated, source()), [])

    def test_comparison_detects_a_changed_resolver(self):
        legacy = legacy_device()
        migrated = dict(migrate_v1(legacy)["device"], backend="xray", source_config="/etc/xray/config.json")
        changed = copy.deepcopy(migrated)
        changed["dns"]["local_domains"].append("domain:extra.example.test")
        self.assertIn("dns", compare_dns(legacy, changed, source()))
        changed = copy.deepcopy(migrated)
        changed["dns"]["sources"] = []
        with patch.object(controller.policy_dns, 'route_source', return_value='192.0.2.77'):
            self.assertEqual(compare_dns(legacy, changed, source()), ["rules"])


class ResolverSources(unittest.TestCase):
    def assert_rendered_grants(self, device, senders):
        rules = controller.render_config(source(), device)['routing']['rules']
        self.assertEqual([rule for rule in rules if rule.get('inboundTag') == ['tproxy-dns']], [
            {'type': 'field', 'inboundTag': ['tproxy-dns'], 'source': ['127.0.0.1', *senders],
             'outboundTag': 'tproxy-dns-out'},
            {'type': 'field', 'inboundTag': ['tproxy-dns'], 'outboundTag': 'tproxy-deny'},
        ])

    def test_empty_sources_rediscovered_after_rebuild(self):
        device = resolver_device(sources=[])
        with patch.object(controller.policy_dns.socket, 'socket') as socket_factory:
            probe = socket_factory.return_value.__enter__.return_value
            for address in ('192.0.2.8', '198.51.100.9'):
                probe.getsockname.return_value = (address, 44000)
                self.assert_rendered_grants(device, [address])
            self.assertEqual(probe.connect.call_args_list, [call(('10.23.0.53', 53))] * 2)
            self.assertEqual(socket_factory.call_args_list,
                             [call(policy_dns.socket.AF_INET, policy_dns.socket.SOCK_DGRAM)] * 2)
            probe.send.assert_not_called()
            probe.sendto.assert_not_called()
        self.assertEqual(device['dns']['sources'], [])

    def test_pinned_senders_skip_route_lookup(self):
        senders = ['192.0.2.8', '192.0.2.9']
        with patch.object(controller.policy_dns, 'route_source') as lookup:
            self.assert_rendered_grants(resolver_device(sources=senders), senders)
            lookup.assert_not_called()

    def test_unreachable_or_unusable_route_only_grants_loopback(self):
        device = resolver_device(sources=[])
        with patch.object(controller.policy_dns.socket, 'socket') as socket_factory:
            probe = socket_factory.return_value.__enter__.return_value
            probe.connect.side_effect = OSError('no route')
            self.assert_rendered_grants(device, [])
            probe.connect.side_effect = None
            for address in ('0.0.0.0', '127.0.0.1', 'invalid'):
                with self.subTest(address=address):
                    probe.getsockname.return_value = (address, 44000)
                    self.assert_rendered_grants(device, [])

    def test_multiple_resolvers_grant_each_reachable_sender_once(self):
        servers = ['10.23.0.53', '10.23.0.54', '10.23.0.55', '10.23.0.56']
        device = resolver_device(sources=[], internal_resolvers=servers, lease_resolvers=servers)
        with patch.object(controller.policy_dns, 'route_source',
                          side_effect=['192.0.2.5', None, '192.0.2.5', '192.0.2.8']) as lookup:
            self.assert_rendered_grants(device, ['192.0.2.5', '192.0.2.8'])
            self.assertEqual(lookup.call_args_list, [call(server) for server in servers])


class ResolverSchema(unittest.TestCase):
    def test_modes_defaults_and_field_scope(self):
        relay = validate_v2(dict(minimal_device(), dns={"internal_resolvers": ["10.23.0.53"],
                                                        "lease_resolvers": ["10.23.0.53"]}))
        self.assertEqual((relay["dns"]["mode"], relay["dns"]["fallback"]), ("relay", "drop"))
        fake = validate_v2(resolver_device())["dns"]
        self.assertEqual((fake["bootstrap_domains"], fake["sources"], fake["search_suffixes"], fake["lease_probes"]),
                         ([], [], [], []))
        self.assertEqual(validate_v2(resolver_device()), validate_v2(validate_v2(resolver_device())))
        bad = [dict(mode="relay"), dict(mode="split"), dict(mode="other"), dict(fallback="maybe"),
               dict(public_resolver="10.0.0.1"), dict(public_resolver="192.0.2.1"), dict(local_domains=[]),
               dict(local_domains=["regexp:.*"]), dict(fake_pool="10.0.0.0/16"), dict(fake_pool="198.18.0.0/14"),
               dict(fake_pool="198.19.0.1/16"), dict(sources=["x"]), dict(sources=["10.0.0.1", "10.0.0.1"]),
               dict(search_suffixes=["single"]), dict(lease_probes=[{"name": "a.example.test"}]),
               dict(lease_probes=[{"name": "a.example.test", "expect": "10.0.0.0/33"}]),
               dict(lease_probes=[{"name": "a.example.test", "expect": "fake", "transport": "quic"}])]
        for change in bad:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_v2(resolver_device(**change))
        split = resolver_device(mode="split")
        del split["dns"]["fake_pool"]
        self.assertEqual(validate_v2(split)["dns"]["mode"], "split")
        for extra in (dict(fake_pool="198.19.0.0/16"), dict(lease_probes=[{"name": "a.example.test", "expect": "fake"}])):
            with self.subTest(split_extra=extra), self.assertRaises(ValueError):
                validate_v2(dict(split, dns=dict(split["dns"], **extra)))
        probes = validate_v2(resolver_device(lease_probes=[{"name": "a.example.test", "expect": "100.64.0.0/10"}]))
        self.assertEqual(probes["dns"]["lease_probes"], [{"name": "a.example.test", "transport": "udp",
                                                          "expect": "100.64.0.0/10"}])

    def test_fallback_controls_the_expired_lease_guard(self):
        drop = render_nft.render_v2(resolver_device())
        direct = render_nft.render_v2(resolver_device(fallback="direct"))
        guard = "ip daddr @authorized_resolvers meta l4proto { tcp, udp } th dport 53 drop"
        self.assertIn(guard, drop)
        self.assertNotIn(guard, direct)
        lines = lambda text: [line for line in text.splitlines() if line.strip() and guard not in line]
        self.assertEqual(lines(drop), lines(direct))

    def test_core_resolver_lookups_use_their_own_conntrack_zone(self):
        # The exempt core's undiverted lookup must not leave a zone-0 entry another socket can reuse.
        text = render_nft.render_v2(dict(resolver_device(), capture={"exclude_uid": 1860, "exclude_gid": 1861}))
        resolver = "ip daddr @authorized_resolvers meta l4proto { tcp, udp } th dport 53"
        self.assertIn("type filter hook output priority raw;", text)
        self.assertIn(f"meta skuid 1860 meta skgid 1861 {resolver} ct original zone set 2", text)
        self.assertIn(f"meta skuid 1861 {resolver} ct original zone set 2", text)
        # Replies keep the default zone: a zone set on the reply path once caught masqueraded
        # container replies that arrived on a port the core had used.
        self.assertNotIn("prerouting priority raw", text)
        self.assertEqual(text.count("zone set"), 2)
        gateway_only = dict(minimal_device(), gateway={"destinations": [{"address": "10.23.0.20", "port": 443}]})
        self.assertNotIn("ct zone set", render_nft.render_v2(gateway_only))

    def test_direct_backend_resolver_and_reserved_tags(self):
        runtime = controller.render_config(
            {"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
             "routing": {"domainStrategy": "AsIs", "rules": []}}, resolver_device())
        doh = [rule for rule in runtime["routing"]["rules"] if rule.get("port") == 443]
        self.assertEqual(doh[0]["outboundTag"], "direct")
        self.assertEqual(runtime["fakedns"], {"ipPool": "198.19.0.0/16", "poolSize": 65534})
        self.assertEqual(json.dumps(runtime).count("geoip:private"), 0)
        xray = dict(resolver_device(), backend="xray", source_config="/etc/xray/config.json")
        for tag in sorted(policy_dns.V2_RESERVED):
            # Source inbounds are replaced by the rendered listeners; outbounds and rules are kept.
            for change in ("outbound", "outboundTag", "inboundTag"):
                polluted = source()
                if change == "outbound":
                    polluted["outbounds"].append({"tag": tag, "protocol": "blackhole"})
                elif change == "outboundTag":
                    polluted["routing"]["rules"].append({"type": "field", "ip": ["10.9.0.0/16"], "outboundTag": tag})
                else:
                    polluted["routing"]["rules"].append({"type": "field", "inboundTag": [tag], "outboundTag": "direct"})
                with self.subTest(tag=tag, change=change), self.assertRaises(ValueError):
                    controller.render_config(polluted, xray)
        proxyless = source()
        proxyless["outbounds"] = proxyless["outbounds"][1:]
        with self.assertRaises(ValueError):
            controller.render_config(proxyless, dict(resolver_device(), backend="xray",
                                                     source_config="/etc/xray/config.json"))


if __name__ == "__main__":
    unittest.main()
