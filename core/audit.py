"""Report-only egress audit: does traffic captured on this host leave from the expected address?

The audit fetches a trace URL that returns the client address as an ip=ADDRESS line
(for example /cdn-cgi/trace on Cloudflare-fronted sites) through normal, captured
host networking and compares it with audit.expected_exit_ip. It never changes capture.
"""
import ipaddress
import json
import subprocess
import time

AUDIT_INTERVAL = 60


def exit_address(body):
    for line in body.splitlines():
        if line.startswith("ip="):
            address = ipaddress.ip_address(line[3:].strip())
            return str(address)
    raise ValueError("Trace response has no ip= line")


def fetch(curl, url, timeout=20):
    # -q ignores curlrc; --noproxy keeps the request on the captured host path.
    result = subprocess.run([curl, "-q", "--noproxy", "*", "-4", "-fsS", "--max-time", str(timeout), url],
                            capture_output=True, text=True, timeout=timeout + 5)
    if result.returncode:
        raise ValueError("curl exit " + str(result.returncode))
    return result.stdout


def sample(audit, curl, now=None, fetcher=fetch):
    now = int(time.time() if now is None else now)
    try:
        observed = exit_address(fetcher(curl, audit["trace_url"]))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {"at": now, "ok": False, "error": type(error).__name__}
    return {"at": now, "ok": observed == audit["expected_exit_ip"], "observed": observed,
            "expected": audit["expected_exit_ip"]}


def report(previous, current):
    """A journal line when the verdict changes; None otherwise."""
    if previous is not None and previous.get("ok") == current["ok"]:
        return None
    if current["ok"]:
        return "egress audit OK"
    return "<4>EGRESS_AUDIT_FAILED " + json.dumps({k: v for k, v in current.items() if k != "at"}, sort_keys=True)
