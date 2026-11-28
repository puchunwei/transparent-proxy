"""Strict, side-effect-free public device schema."""

import ipaddress
import re
from pathlib import PurePosixPath


CAPTURE_DEFAULTS = {
    "scope": "all", "mark": "0x6101", "bypass_mark": "0x6102", "tproxy_mark": "0x6103",
    "dns_ct_mark": "0x619d", "tproxy_port": 12346, "canary_uid": 61001,
    "lease_seconds": 45, "divert_port": 19681, "exclude_uid": 505, "exclude_gid": 28793,
}
DNS_PORT = 29753
PRIVATE = tuple(ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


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


def resolver_list(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 16:
        raise ValueError("Configure one to sixteen resolvers")
    addresses = [private_ip(value) for value in values]
    if len(addresses) != len(set(addresses)):
        raise ValueError("Duplicate resolver")
    return addresses


def validate_v2(device):
    fields(device, {"schema_version", "backend", "source_config", "capture", "dns", "gateway"},
           {"schema_version", "backend"})
    if type(device["schema_version"]) is not int or device["schema_version"] != 2:
        raise ValueError("Unsupported device schema version")
    if device["backend"] not in ("direct", "xray"):
        raise ValueError("Unsupported backend")
    normalized = {"schema_version": 2, "backend": device["backend"]}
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
    normalized["capture"] = capture
    ports = [capture["tproxy_port"], capture["divert_port"]]

    if "dns" in device:
        dns = device["dns"]
        fields(dns, {"internal_resolvers", "lease_resolvers", "port"},
               {"internal_resolvers", "lease_resolvers"})
        addresses = resolver_list(dns["internal_resolvers"])
        lease = resolver_list(dns["lease_resolvers"])
        if set(addresses) != set(lease):
            raise ValueError("Resolver candidates must match the lease allowlist")
        port = number(dns.get("port", DNS_PORT), 1, 65535)
        normalized["dns"] = {"internal_resolvers": addresses, "lease_resolvers": lease, "port": port}
        ports.append(port)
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
    return normalized
