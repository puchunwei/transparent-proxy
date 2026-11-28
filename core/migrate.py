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
DEFERRED = {
    "managed_dns": ("dns", "Host DNS capture and FakeDNS are not in the public runtime yet."),
    "policy_dns": ("dns", "Split DNS resolution is rendered offline only; live DNS capture is not available yet."),
    "expected_exit_ip": ("audit", "Egress address auditing is not in the public runtime yet."),
    "native_public_udp_baseline": ("audit", "Baseline auditing is not in the public runtime yet."),
    "policy_update_file": ("policy-maintenance", "Policy maintenance transactions are not in the public runtime yet."),
    "bypass_hosts": ("capture-exclusions", "Public capture rules do not resolve or exclude host names yet."),
    "socks_port": ("explicit-listeners", "Explicit SOCKS and HTTP listeners are not rendered for v2 yet."),
    "socks_address": ("explicit-listeners", "Explicit SOCKS and HTTP listeners are not rendered for v2 yet."),
    "preserve_source_inbounds": ("explicit-listeners", "Explicit SOCKS and HTTP listeners are not rendered for v2 yet."),
}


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
    checks = {}
    report = []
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
        elif key in LAYOUT:
            report.append(_entry(key, "layout", note=LAYOUT[key]))
        elif key in INFORMATIONAL:
            report.append(_entry(key, "informational", note=INFORMATIONAL[key]))
        elif key in DEFERRED:
            area, note = DEFERRED[key]
            report.append(_entry(key, "deferred", area=area, note=note))
        else:
            report.append(_entry(key, "unknown", note="Not recognized; review it before relying on the draft."))
    if checks:
        draft["checks"] = checks
    draft = validate_v2(draft)
    summary = {status: sum(entry["status"] == status for entry in report) for status in STATUSES}
    return {"device": draft, "report": report, "summary": summary}
