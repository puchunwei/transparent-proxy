"""Offline report for moving a legacy v1 host device to the public v2 schema.

The function is pure: it reads a parsed device, writes nothing and probes nothing.
Every legacy key receives exactly one classification. Keys the public runtime does
not execute yet are reported with the capability area that must land first instead
of being copied into dead configuration or dropped silently.
"""
from core.config import CHECK_LIMITS, HOSTNAME, check_urls, validate_v2

STATUSES = ("mapped", "equivalent", "layout", "informational", "deferred", "unsupported", "unknown")

# Fixed by the public installation; the note names any operator action.
LAYOUT = {
    "base_dir": "The public runtime keeps its working files under /var/lib/transparent-proxy.",
    "state_dir": "The public runtime keeps its state under /var/lib/transparent-proxy.",
    "owner_user": "The public runtime runs as root and owns its runtime files.",
    "xray_binary": "Install a trusted Xray executable in /usr/local/bin, /usr/bin or /usr/sbin.",
    "asset_dir": "Place Xray geo assets in /usr/local/share/xray.",
}
INFORMATIONAL = {
    "proxy_label": "Descriptive label without runtime behavior.",
}
# Every legacy key now has a v2 equivalent; the classification stays for future keys.
DEFERRED = {}
PINNED_NATIVE_UDP = {"required": False, "status": "unavailable", "reason": "platform-native-baseline"}
POLICY_UPDATE_PATH = "/etc/transparent-proxy/policy-update.json"
# The unified plain host DNS is the only legacy DNS form with a v2 equivalent.
MANAGED_PLAIN = {"port", "source", "local_domains", "plain", "legacy_compat", "fake_pool", "search_suffixes"}
POLICY_KEYS = {"internal_servers", "public_server", "bootstrap_domains"}
# Legacy listener settings are inert once the legacy compatibility listener is retired.
POLICY_INERT = {"port", "listen_addresses"}


def legacy_dns(device):
    """Return (v2 dns section or None, note) for managed_dns + policy_dns."""
    managed, policy = device.get("managed_dns"), device.get("policy_dns")
    if not isinstance(managed, dict) or not isinstance(policy, dict):
        return None, "Needs both managed_dns and policy_dns in the unified plain form."
    if (managed.get("plain") is not True or managed.get("legacy_compat") is not False
            or set(managed) - MANAGED_PLAIN or set(policy) - POLICY_KEYS - POLICY_INERT):
        return None, "Only the unified plain host DNS (optionally with a FakeDNS pool) has a v2 equivalent."
    dns = {"internal_resolvers": policy.get("internal_servers"), "lease_resolvers": policy.get("internal_servers"),
           "port": managed.get("port"), "mode": "fake" if "fake_pool" in managed else "split",
           # The legacy lease expiry sends system DNS straight to the platform resolver.
           "fallback": "direct", "public_resolver": policy.get("public_server"),
           "local_domains": managed.get("local_domains"), "bootstrap_domains": policy.get("bootstrap_domains", []),
           "sources": [managed.get("source")]}
    if "fake_pool" in managed:
        dns.update(fake_pool=managed["fake_pool"], search_suffixes=managed.get("search_suffixes", []))
    try:
        validate_v2({"schema_version": 2, "backend": "direct", "dns": dns})
    except (ValueError, TypeError, KeyError) as error:
        return None, f"The values cannot be expressed in v2 ({error})."
    return dns, ("Converted to dns mode " + dns["mode"] + " with fallback direct. The lease uses built-in checks; "
                 "add dns.lease_probes for site-specific expectations. Split and fake modes need Xray geo assets.")


def _entry(key, status, target=None, area=None, note=""):
    return {"key": key, "status": status, "target": target, "area": area, "note": note}


def _accepted(values, kind):
    try:
        return check_urls(values, kind)
    except ValueError:
        return None


def migrate_v1(device):
    """Return {"device": v2 draft, "report": [...], "summary": {...}} for a legacy device."""
    if not isinstance(device, dict) or any(not isinstance(key, str) for key in device):
        raise ValueError("Expected a legacy device object")
    if device.get("schema_version", 1) != 1 or type(device.get("schema_version", 1)) is not int:
        raise ValueError("Only schema version 1 devices can be migrated")

    draft = {"schema_version": 2, "backend": "direct"}
    # Fields that depend on the backend validate against the legacy source when there is one.
    draft_base = ({"schema_version": 2, "backend": "xray", "source_config": device["source_config"]}
                  if isinstance(device.get("source_config"), str) and device["source_config"].startswith("/") else
                  {"schema_version": 2, "backend": "direct"})
    checks = {}
    report = []
    dns, dns_note = legacy_dns(device) if {"managed_dns", "policy_dns"} & set(device) else (None, "")
    for key in sorted(device):
        value = device[key]
        if key == "schema_version":
            report.append(_entry(key, "mapped", "schema_version", note="Converted to schema version 2."))
        elif key == "source_config":
            if isinstance(value, str) and value.startswith("/"):
                draft.update(backend="xray", source_config=value)
                report.append(_entry(key, "mapped", "source_config",
                                     note="Selects the xray backend. Offline rendering works now; live activation of "
                                          "an external source is not available yet."))
            else:
                report.append(_entry(key, "unsupported", note="Requires an absolute source path."))
        elif key == "health_urls":
            urls = list(value.values()) if isinstance(value, dict) else None
            accepted = _accepted(urls, "local") if urls is not None else None
            if accepted is None:
                report.append(_entry(key, "unsupported",
                                     note=f"Local checks must be at most {CHECK_LIMITS['local']} distinct loopback "
                                          "HTTP(S) URLs without credentials, query or fragment."))
            else:
                checks["local"] = accepted
                report.append(_entry(key, "mapped", "checks.local",
                                     note="Probe names are not kept; any failed local probe withdraws capture."))
        elif key == "public_probe_url":
            accepted = _accepted([value], "public") if isinstance(value, str) else None
            if accepted is None:
                report.append(_entry(key, "unsupported",
                                     note="Public checks must be HTTP(S) URLs without credentials, query or fragment."))
            else:
                checks["public"] = accepted
                report.append(_entry(key, "mapped", "checks.public", note="Failures are observed only."))
        elif key == "public_probe_mode":
            if value == "observe":
                report.append(_entry(key, "equivalent",
                                     note="Public check failures are observed and never withdraw capture."))
            else:
                report.append(_entry(key, "deferred", area="health-policy",
                                     note="Withdrawing capture on public check failure is not supported."))
        elif key == "expected_hostname":
            if isinstance(value, str) and HOSTNAME.match(value):
                draft["expect"] = {"hostname": value}
                report.append(_entry(key, "mapped", "expect.hostname",
                                     note="Trial start is refused on a host with a different name."))
            else:
                report.append(_entry(key, "unsupported", note="Not a valid host name."))
        elif key in ("managed_dns", "policy_dns"):
            if dns is None:
                report.append(_entry(key, "unsupported", note=dns_note))
            else:
                report.append(_entry(key, "mapped", "dns", note=dns_note))
        elif key == "bypass_hosts":
            hosts = [h.lower().rstrip(".") for h in value] if isinstance(value, list) and all(isinstance(h, str) for h in value) else None
            try:
                validate_v2(dict(draft_base, exclusions={"hosts": hosts}))
            except (ValueError, TypeError):
                hosts = None
            if hosts is None:
                report.append(_entry(key, "unsupported", note="Host names must be valid DNS names, at most 32."))
            else:
                if hosts:
                    draft.setdefault("exclusions", {})["hosts"] = hosts
                report.append(_entry(key, "mapped", "exclusions.hosts",
                                     note="Resolved to IPv4 addresses just before activation and excluded from capture."))
        elif key in ("socks_address", "socks_port"):
            address = device.get("socks_address")
            if address is None:
                report.append(_entry(key, "equivalent", note="No private SOCKS listener is configured in either schema."))
            else:
                socks = {"address": address, "port": device.get("socks_port", 10808)}
                try:
                    validate_v2(dict(draft_base, listeners={"socks": socks}))
                except (ValueError, TypeError):
                    report.append(_entry(key, "unsupported", note="The SOCKS listener needs a private IPv4 address and port."))
                else:
                    draft.setdefault("listeners", {})["socks"] = socks
                    report.append(_entry(key, "mapped", "listeners.socks"))
        elif key == "preserve_source_inbounds":
            if value is False:
                report.append(_entry(key, "equivalent", note="Source inbounds are not preserved in either schema."))
            elif value is True and isinstance(device.get("source_config"), str):
                draft.setdefault("listeners", {})["preserve_source_inbounds"] = True
                report.append(_entry(key, "mapped", "listeners.preserve_source_inbounds",
                                     note="The source's HTTP and SOCKS inbounds run in the core next to the transparent listener."))
            else:
                report.append(_entry(key, "unsupported", note="Needs a boolean and an xray source."))
        elif key == "expected_exit_ip":
            trace = device.get("public_probe_url")
            audit = {"expected_exit_ip": value, "trace_url": trace}
            try:
                validate_v2(dict(draft_base, audit=audit))
            except (ValueError, TypeError):
                report.append(_entry(key, "unsupported",
                                     note="Needs a global IPv4 address and an HTTPS public_probe_url that returns ip=."))
            else:
                draft["audit"] = audit
                report.append(_entry(key, "mapped", "audit.expected_exit_ip",
                                     note="Audited through public_probe_url by the report-only tproxy-audit service."))
        elif key == "native_public_udp_baseline":
            if value == PINNED_NATIVE_UDP:
                report.append(_entry(key, "equivalent",
                                     note="The public audit does not probe native container namespaces, so there is no "
                                          "native UDP requirement to relax."))
            else:
                report.append(_entry(key, "unsupported", note="Only the pinned not-required baseline has a v2 equivalent."))
        elif key == "policy_update_file":
            if isinstance(device.get("source_config"), str) and isinstance(value, str):
                draft["policy_update_file"] = POLICY_UPDATE_PATH
                report.append(_entry(key, "mapped", "policy_update_file",
                                     note="Uses " + POLICY_UPDATE_PATH + "; the legacy path belongs to the legacy "
                                          "deployment. Write records with tproxy maintenance."))
            else:
                report.append(_entry(key, "unsupported", note="Policy maintenance needs an xray source."))
        elif key in LAYOUT:
            report.append(_entry(key, "layout", note=LAYOUT[key]))
        elif key in INFORMATIONAL:
            report.append(_entry(key, "informational", note=INFORMATIONAL[key]))
        elif key in DEFERRED:
            area, note = DEFERRED[key]
            report.append(_entry(key, "deferred", area=area, note=note))
        else:
            report.append(_entry(key, "unknown", note="Not recognized; review it before relying on the draft."))
    if dns is not None:
        draft["dns"] = dns
    if checks:
        draft["checks"] = checks
    draft = validate_v2(draft)
    summary = {status: sum(entry["status"] == status for entry in report) for status in STATUSES}
    return {"device": draft, "report": report, "summary": summary}
