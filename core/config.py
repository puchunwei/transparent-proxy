"""Strict, side-effect-free public device schema."""

import ipaddress
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit


CAPTURE_DEFAULTS = {
    "scope": "all", "mark": "0x6101", "bypass_mark": "0x6102", "tproxy_mark": "0x6103",
    "dns_ct_mark": "0x619d", "tproxy_port": 12346, "canary_uid": 61001,
    "lease_seconds": 45, "divert_port": 19681, "exclude_uid": 505, "exclude_gid": 28793,
    "route_table": 10601, "rule_priority": 10601,
}
# The bundled egress gate (platforms/linux/guard/host_lock.py) accepts traffic by these
# marks. The defaults match it and the legacy deployment, so components can be replaced
# one at a time; a capture using other marks behind that gate would lose connectivity.
GATE_MARKS = {"mark": "0x6101", "bypass_mark": "0x6102", "tproxy_mark": "0x6103"}
# Kernel-reserved policy routing: tables 253-255 (default, main, local); rule
# priorities 0, 32766 and 32767 hold the built-in lookups.
RESERVED_ROUTE_TABLES = (253, 254, 255)
DNS_PORT = 29753
PRIVATE = tuple(ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
# Same limits as the runtime health supervisor; local failures withdraw capture,
# public failures are observed only.
CHECK_LIMITS = {"local": 8, "public": 4}
HOSTNAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
# DNS modes: relay forwards queries unchanged to the authorized resolver; split answers
# internal names from it and the rest through a public DoH resolver; fake additionally
# hands out pool addresses so the core can always recover the requested name.
DNS_MODES = ("relay", "split", "fake")
# What happens to an authorized DNS query while the core's DNS lease is expired:
# drop (fail closed) or direct to the original resolver (system DNS keeps working).
DNS_FALLBACKS = ("drop", "direct")
DNS_RELAY_FIELDS = {"internal_resolvers", "lease_resolvers", "port", "mode", "fallback"}
DNS_SPLIT_FIELDS = DNS_RELAY_FIELDS | {"public_resolver", "local_domains", "bootstrap_domains", "sources",
                                       "lease_probes", "health_probes"}
DNS_FAKE_FIELDS = DNS_SPLIT_FIELDS | {"fake_pool", "search_suffixes"}
SELECTOR = re.compile(r"(?:domain|full):[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
FAKE_RANGE = ipaddress.IPv4Network("198.18.0.0/15")
# Same scope as the legacy private SOCKS listener.
LISTENER_PRIVATE = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"))


def minimal_device():
    return {"schema_version": 2, "backend": "direct"}


def legacy_device(device):
    if not isinstance(device, dict):
        raise ValueError("Expected a device object")
    version = device.get("schema_version", 1)
    if type(version) is not int or version not in (1, 2):
        raise ValueError("Unsupported device schema version")
    return version == 1


def direct_source():
    return {"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
            "routing": {"domainStrategy": "AsIs", "rules": []}}


def fields(value, allowed, required=()):
    if not isinstance(value, dict) or set(value) - set(allowed) or set(required) - set(value):
        raise ValueError("Unknown or missing device field")


def number(value, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError("Numeric device option outside its allowed range")
    return value


def private_ip(value):
    if not isinstance(value, str):
        raise ValueError("Expected a private IPv4 address")
    address = ipaddress.IPv4Address(value)
    if not any(address in network for network in PRIVATE):
        raise ValueError("Expected a private IPv4 address")
    return str(address)


def check_urls(values, kind):
    if (not isinstance(values, list) or len(values) > CHECK_LIMITS[kind]
            or any(not isinstance(value, str) for value in values) or len(set(values)) != len(values)):
        raise ValueError("Invalid health check list")
    for url in values:
        try:
            parts = urlsplit(url)
            if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username
                    or parts.password or parts.query or parts.fragment
                    or any(character in url for character in "\r\n\x00")):
                raise ValueError(url)
            parts.port
        except ValueError:
            raise ValueError("Health URLs must be HTTP(S) without credentials, query or fragment") from None
        if kind == "local" and parts.hostname != "localhost":
            try:
                loopback = ipaddress.ip_address(parts.hostname).is_loopback
            except ValueError:
                loopback = False
            if not loopback:
                raise ValueError("Local health checks must address loopback")
    return list(values)


def selector_list(values, minimum, maximum=4096):
    if (not isinstance(values, list) or not minimum <= len(values) <= maximum
            or any(not isinstance(value, str) or not SELECTOR.match(value) for value in values)):
        raise ValueError("DNS domains must be domain: or full: selectors")
    return list(dict.fromkeys(values))


def domain_name(value):
    if (not isinstance(value, str) or len(value) > 253 or "." not in value or value.rsplit(".", 1)[-1].isdigit()
            or any(not LABEL.match(label) for label in value.split("."))):
        raise ValueError("Invalid DNS name")
    return value


def dns_probes(values, mode):
    if not isinstance(values, list) or len(values) > 8:
        raise ValueError("Configure at most eight DNS probes")
    probes = []
    for row in values:
        fields(row, {"name", "transport", "expect"}, {"name", "expect"})
        transport = row.get("transport", "udp")
        if transport not in ("udp", "tcp"):
            raise ValueError("DNS probe transport must be udp or tcp")
        expect = row["expect"]
        if expect == "fake":
            if mode != "fake":
                raise ValueError("Only fake mode can expect pool addresses")
        else:
            if not isinstance(expect, str):
                raise ValueError("DNS probe expectation must be fake or an IPv4 network")
            expect = str(ipaddress.IPv4Network(expect))
        probes.append({"name": domain_name(row["name"]), "transport": transport, "expect": expect})
    return probes


def dns_section(dns):
    mode = dns.get("mode", "relay") if isinstance(dns, dict) else None
    if mode not in DNS_MODES:
        raise ValueError("Unknown DNS mode")
    allowed = {"relay": DNS_RELAY_FIELDS, "split": DNS_SPLIT_FIELDS, "fake": DNS_FAKE_FIELDS}[mode]
    required = {"internal_resolvers", "lease_resolvers"} | (
        set() if mode == "relay" else {"public_resolver", "local_domains"}) | ({"fake_pool"} if mode == "fake" else set())
    fields(dns, allowed, required)
    addresses = resolver_list(dns["internal_resolvers"])
    lease = resolver_list(dns["lease_resolvers"])
    if set(addresses) != set(lease):
        raise ValueError("Resolver candidates must match the lease allowlist")
    fallback = dns.get("fallback", "drop")
    if fallback not in DNS_FALLBACKS:
        raise ValueError("DNS fallback must be drop or direct")
    result = {"internal_resolvers": addresses, "lease_resolvers": lease,
              "port": number(dns.get("port", DNS_PORT), 1, 65535), "mode": mode, "fallback": fallback}
    if mode == "relay":
        return result
    public = dns["public_resolver"]
    if not isinstance(public, str) or not ipaddress.IPv4Address(public).is_global:
        raise ValueError("The public resolver must be a global IPv4 address")
    sources = dns.get("sources", [])
    if not isinstance(sources, list) or len(sources) > 8:
        raise ValueError("Configure at most eight DNS sources")
    sources = [str(ipaddress.IPv4Address(value)) if isinstance(value, str) else None for value in sources]
    if None in sources or len(set(sources)) != len(sources):
        raise ValueError("Invalid DNS sources")
    result.update(public_resolver=str(ipaddress.IPv4Address(public)),
                  local_domains=selector_list(dns["local_domains"], 1),
                  bootstrap_domains=selector_list(dns.get("bootstrap_domains", []), 0),
                  sources=sources,
                  lease_probes=dns_probes(dns.get("lease_probes", []), mode),
                  health_probes=dns_probes(dns.get("health_probes", []), mode))
    if mode == "fake":
        pool = dns["fake_pool"]
        network = ipaddress.IPv4Network(pool) if isinstance(pool, str) else None
        if network is None or str(network) != pool or not 16 <= network.prefixlen <= 24 or not network.subnet_of(FAKE_RANGE):
            raise ValueError("The FakeDNS pool must be a /16 to /24 inside 198.18.0.0/15")
        suffixes = dns.get("search_suffixes", [])
        if (not isinstance(suffixes, list) or len(suffixes) > 8 or len(set(suffixes)) != len(suffixes)):
            raise ValueError("Invalid resolver search suffixes")
        result.update(fake_pool=pool, search_suffixes=[domain_name(value) for value in suffixes])
    return result


def resolver_list(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 16:
        raise ValueError("Configure one to sixteen resolvers")
    addresses = [private_ip(value) for value in values]
    if len(addresses) != len(set(addresses)):
        raise ValueError("Duplicate resolver")
    return addresses


def validate_v2(device):
    fields(device, {"schema_version", "backend", "source_config", "capture", "dns", "gateway", "checks", "expect",
                    "exclusions", "listeners", "audit", "policy_update_file", "rules_file", "logging"},
           {"schema_version", "backend"})
    if type(device["schema_version"]) is not int or device["schema_version"] != 2:
        raise ValueError("Unsupported device schema version")
    if device["backend"] not in ("direct", "xray"):
        raise ValueError("Unsupported backend")
    normalized = {"schema_version": 2, "backend": device["backend"]}
    if "logging" in device:
        logging = device["logging"]
        fields(logging, {"enabled"}, {"enabled"})
        if type(logging["enabled"]) is not bool:
            raise ValueError("Logging enabled must be a boolean")
        normalized["logging"] = {"enabled": logging["enabled"]}
    if device["backend"] == "xray":
        path = device.get("source_config")
        if (not isinstance(path, str) or not path.startswith("/") or "\x00" in path
                or ".." in PurePosixPath(path).parts or path == "/"):
            raise ValueError("The xray backend requires an absolute source_config")
        normalized["source_config"] = path
    elif "source_config" in device:
        raise ValueError("The direct backend generates its own source")

    overrides = device.get("capture", {})
    fields(overrides, CAPTURE_DEFAULTS)
    capture = {**CAPTURE_DEFAULTS, **overrides}
    if capture["scope"] not in ("all", "canary"):
        raise ValueError("Unknown capture scope")
    marks = ("mark", "bypass_mark", "tproxy_mark", "dns_ct_mark")
    for key in marks:
        mark = capture[key]
        if isinstance(mark, str) and re.fullmatch("0x[0-9a-fA-F]{1,8}", mark):
            mark = int(mark, 16)
        capture[key] = hex(number(mark, 1, 0xffffffff))
    if len({capture[key] for key in marks}) != len(marks):
        raise ValueError("Capture marks must be distinct")
    for key in ("tproxy_port", "divert_port"):
        number(capture[key], 1, 65535)
    for key in ("canary_uid", "exclude_uid", "exclude_gid"):
        number(capture[key], 1, 0xfffffffe)
    number(capture["lease_seconds"], 15, 3600)
    if number(capture["route_table"], 1, 0xffffffff) in RESERVED_ROUTE_TABLES:
        raise ValueError("Reserved policy routing table")
    number(capture["rule_priority"], 1, 32765)
    normalized["capture"] = capture
    ports = [capture["tproxy_port"], capture["divert_port"]]

    if "dns" in device:
        normalized["dns"] = dns_section(device["dns"])
        ports.append(normalized["dns"]["port"])
    if len(ports) != len(set(ports)):
        raise ValueError("Listener ports must be distinct")

    if "gateway" in device:
        gateway = device["gateway"]
        fields(gateway, {"destinations"}, {"destinations"})
        rows = gateway["destinations"]
        if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
            raise ValueError("Configure one to sixty-four gateway destinations")
        destinations = []
        for row in rows:
            fields(row, {"address", "port"}, {"address", "port"})
            entry = {"address": private_ip(row["address"]), "port": number(row["port"], 1, 65535)}
            if entry in destinations or entry["port"] == 53:
                raise ValueError("Duplicate gateway endpoint or reserved DNS port")
            destinations.append(entry)
        normalized["gateway"] = {"destinations": destinations}

    if "checks" in device:
        checks = device["checks"]
        fields(checks, CHECK_LIMITS)
        normalized["checks"] = {kind: check_urls(checks.get(kind, []), kind) for kind in CHECK_LIMITS}
    if "expect" in device:
        expect = device["expect"]
        fields(expect, {"hostname", "allow_container"}, {"hostname"})
        if not isinstance(expect["hostname"], str) or not HOSTNAME.match(expect["hostname"]):
            raise ValueError("Invalid expected hostname")
        normalized["expect"] = {"hostname": expect["hostname"]}
        if "allow_container" in expect:
            if type(expect["allow_container"]) is not bool:
                raise ValueError("Container acknowledgement must be a boolean")
            normalized["expect"]["allow_container"] = expect["allow_container"]
    if "exclusions" in device:
        normalized["exclusions"] = exclusions_section(device["exclusions"])
    if "listeners" in device:
        listeners = device["listeners"]
        fields(listeners, {"preserve_source_inbounds", "socks"})
        preserve = listeners.get("preserve_source_inbounds", False)
        if type(preserve) is not bool or preserve and device["backend"] != "xray":
            raise ValueError("Preserving source inbounds requires the xray backend")
        normalized["listeners"] = {"preserve_source_inbounds": preserve}
        if "socks" in listeners:
            socks = listeners["socks"]
            fields(socks, {"address", "port"}, {"address", "port"})
            address = ipaddress.IPv4Address(socks["address"]) if isinstance(socks["address"], str) else None
            if address is None or not any(address in network for network in LISTENER_PRIVATE):
                raise ValueError("The private SOCKS listener needs a private IPv4 address")
            normalized["listeners"]["socks"] = {"address": str(address), "port": number(socks["port"], 1, 65535)}
            ports.append(socks["port"])
            if len(ports) != len(set(ports)):
                raise ValueError("Listener ports must be distinct")
    if "audit" in device:
        audit = device["audit"]
        fields(audit, {"expected_exit_ip", "trace_url"}, {"expected_exit_ip", "trace_url"})
        exit_ip = ipaddress.IPv4Address(audit["expected_exit_ip"]) if isinstance(audit["expected_exit_ip"], str) else None
        if exit_ip is None or not exit_ip.is_global:
            raise ValueError("The expected exit address must be a global IPv4 address")
        url = check_urls([audit["trace_url"]], "public")[0]
        if urlsplit(url).scheme != "https":
            raise ValueError("The audit trace URL must use HTTPS")
        normalized["audit"] = {"expected_exit_ip": str(exit_ip), "trace_url": url}
    if "rules_file" in device:
        if device["backend"] != "xray":
            raise ValueError("Routing rules apply to the xray backend")
        if "policy_update_file" not in device:
            raise ValueError("rules_file requires policy_update_file")
        path = device["rules_file"]
        if (not isinstance(path, str) or not path.startswith("/") or "\x00" in path
                or ".." in PurePosixPath(path).parts or not PurePosixPath(path).name):
            raise ValueError("The rules file needs an absolute path")
        normalized["rules_file"] = path
    if "policy_update_file" in device:
        path = device["policy_update_file"]
        if device["backend"] != "xray":
            raise ValueError("Policy maintenance applies to the xray backend")
        if (not isinstance(path, str) or not path.startswith("/") or "\x00" in path
                or ".." in PurePosixPath(path).parts or path == "/"):
            raise ValueError("The policy maintenance file needs an absolute path")
        normalized["policy_update_file"] = path
    if "rules_file" in normalized:
        rules = normalized["rules_file"]
        paths = [rules, rules + ".pending", rules + ".previous", path, normalized["source_config"]]
        if len({PurePosixPath("/" + item.lstrip("/")) for item in paths}) != len(paths):
            raise ValueError("Routing policy paths must be distinct")
    return normalized


def exclusions_section(value):
    fields(value, {"networks", "hosts"})
    networks = value.get("networks", [])
    if not isinstance(networks, list) or len(networks) > 64:
        raise ValueError("Configure at most 64 excluded networks")
    canonical = []
    for network in networks:
        parsed = ipaddress.IPv4Network(network) if isinstance(network, str) else None
        if parsed is None or str(parsed) != network:
            raise ValueError("Excluded networks must be canonical IPv4 CIDRs")
        canonical.append(network)
    hosts = value.get("hosts", [])
    if not isinstance(hosts, list) or len(hosts) > 32:
        raise ValueError("Configure at most 32 excluded hosts")
    if len(set(canonical)) != len(canonical) or len(set(hosts)) != len(hosts):
        raise ValueError("Duplicate exclusion")
    return {"networks": canonical, "hosts": [domain_name(host) for host in hosts]}
