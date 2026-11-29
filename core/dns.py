"""Host DNS lease and health checks for the v2 resolver, using only the standard library.

The divert table sends authorized DNS packets to the core only while its
healthy_resolver set holds the resolvers. The lease worker refreshes that set every
second with a short element timeout, after verifying table ownership and checking
that the core answers. When the checks fail the elements expire and the device's
dns.fallback decides what happens to system DNS.
"""
import ipaddress
import random
import socket
import struct
import time

LEASE_ELEMENT_SECONDS = 7
LEASE_INTERVAL_SECONDS = 1
# Any name outside local_domains gets a pool answer in fake mode, without upstream access.
FAKE_CHECK_NAME = "lease-check.example.com"


def encode_query(name, identifier):
    labels = name.rstrip(".").split(".")
    if not labels or any(not label or len(label) > 63 for label in labels):
        raise ValueError("Invalid DNS name")
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\0"
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + question + struct.pack("!HH", 1, 1)


def skip_name(message, offset):
    for _ in range(128):
        if offset >= len(message):
            raise ValueError("Truncated DNS name")
        length = message[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        if length & 0xC0:
            raise ValueError("Invalid DNS label")
        offset += 1 + length
        if length == 0:
            return offset
    raise ValueError("DNS name too long")


def decode_response(message, identifier):
    if len(message) < 12:
        raise ValueError("Short DNS response")
    got, flags, questions, answers = struct.unpack("!HHHH", message[:8])
    if got != identifier or not flags & 0x8000:
        raise ValueError("Unexpected DNS response")
    offset = 12
    for _ in range(questions):
        offset = skip_name(message, offset) + 4
    addresses = []
    for _ in range(answers):
        offset = skip_name(message, offset)
        if offset + 10 > len(message):
            raise ValueError("Truncated DNS answer")
        kind, klass, _, length = struct.unpack("!HHIH", message[offset:offset + 10])
        offset += 10
        if offset + length > len(message):
            raise ValueError("Truncated DNS answer")
        if kind == 1 and klass == 1 and length == 4:
            addresses.append(socket.inet_ntoa(message[offset:offset + 4]))
        offset += length
    return {"rcode": flags & 0x000F, "addresses": addresses}


def dns_query(server, port, name, transport="udp", timeout=2.0):
    deadline = time.monotonic() + timeout

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("DNS query deadline")
        return left

    identifier = random.randrange(1, 0x10000)
    query = encode_query(name, identifier)
    if transport == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
            stream.settimeout(remaining())
            stream.sendto(query, (server, port))
            while True:
                stream.settimeout(remaining())
                data, peer = stream.recvfrom(4096)
                if peer == (server, port):
                    return decode_response(data, identifier)
    if transport != "tcp":
        raise ValueError("Unknown DNS transport")
    with socket.create_connection((server, port), timeout=timeout) as stream:
        stream.settimeout(remaining())
        stream.sendall(struct.pack("!H", len(query)) + query)
        header = b""
        while len(header) < 2:
            stream.settimeout(remaining())
            chunk = stream.recv(2 - len(header))
            if not chunk:
                raise ValueError("Truncated DNS response")
            header += chunk
        length, = struct.unpack("!H", header)
        data = b""
        while len(data) < length:
            stream.settimeout(remaining())
            chunk = stream.recv(length - len(data))
            if not chunk:
                raise ValueError("Truncated DNS response")
            data += chunk
    return decode_response(data, identifier)


def bounded_queries(seconds):
    deadline = time.monotonic() + seconds

    def query(server, port, name, transport):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("DNS probe budget expired")
        return dns_query(server, port, name, transport, timeout=min(left, 2))
    return query


def probe_ok(result, expect, pool):
    if expect == "fake":
        return (result["rcode"] == 0 and len(result["addresses"]) == 1
                and ipaddress.IPv4Address(result["addresses"][0]) in pool)
    network = ipaddress.IPv4Network(expect)
    return (result["rcode"] == 0 and bool(result["addresses"])
            and all(ipaddress.IPv4Address(a) in network for a in result["addresses"]))


def resolver_checks(dns, probes, query=dns_query):
    """Return the names of failed checks for the split/fake core resolver; empty means healthy."""
    port = dns["port"]
    pool = ipaddress.IPv4Network(dns["fake_pool"]) if dns["mode"] == "fake" else None
    failures = []
    local = dns["local_domains"][0].split(":", 1)[1]
    try:
        # NOERROR or NXDOMAIN proves the core reached the internal resolver.
        if query("127.0.0.1", port, local, "udp")["rcode"] not in (0, 3):
            failures.append("internal-resolver")
    except (OSError, ValueError):
        failures.append("internal-resolver")
    if pool is not None:
        try:
            if not probe_ok(query("127.0.0.1", port, FAKE_CHECK_NAME, "tcp"), "fake", pool):
                failures.append("fake-pool")
        except (OSError, ValueError):
            failures.append("fake-pool")
    for probe in probes:
        try:
            if not probe_ok(query("127.0.0.1", port, probe["name"], probe["transport"]), probe["expect"], pool):
                failures.append("probe:" + probe["name"])
        except (OSError, ValueError):
            failures.append("probe:" + probe["name"])
    return failures


def lease_failures(dns, listening, query=dns_query):
    """Checks that gate the DNS diversion. Relay mode only needs the core's listener."""
    if dns["mode"] == "relay":
        return [] if listening(dns["port"]) else ["listener"]
    return resolver_checks(dns, dns["lease_probes"], query)


def lease_commands(table, resolvers):
    elements = ", ".join(f"{address} timeout {LEASE_ELEMENT_SECONDS}s" for address in resolvers)
    return f"flush set ip {table} healthy_resolver\nadd element ip {table} healthy_resolver {{ {elements} }}\n"


def health_warnings(dns, leased, query=dns_query):
    """Report-only checks; the lease worker alone gates the diversion."""
    warnings = [] if leased else ["capture-fallback"]
    if dns["mode"] != "relay":
        warnings += ["unhealthy:" + name for name in resolver_checks(dns, dns["health_probes"], query)]
    return warnings
