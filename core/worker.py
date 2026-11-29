"""Systemd-only workers and Linux operations for v2 trials (direct or xray backend)."""
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import socket
import sys
import time
from pathlib import Path

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import lifecycle
from core.config import GATE_MARKS, direct_source, validate_v2
from core.state import Trial
from tproxy.config import DEFAULTS, Error, safe_executable, safe_file
from tproxy.runtime import Runtime, atomic, number, owns

DEVICE = Path("/etc/transparent-proxy/device.json")
GATE_SETTINGS = Path("/etc/transparent-proxy/settings.json")
STATE = Path("/var/lib/transparent-proxy")
WORKER = "/usr/local/lib/transparent-proxy/core/worker.py"
SERVICE, BACKEND, DNS_SERVICE = "tproxy.service", "tproxy-core.service", "tproxy-dns.service"
AUDIT_SERVICE = "tproxy-audit.service"
LOG_SERVICE = "tproxy-logs.service"
BOOT_SERVICE, GATE_SERVICE, NETWORK_SERVICE = "tproxy-boot.service", "tproxy-gate.service", "tproxy-network.service"
ASSETS = "/usr/local/share/xray"
# The core keeps only what transparent and explicit listeners need.
CORE_CAPS = "net_admin,net_raw,net_bind_service"
DIVERT = "tproxy_divert"


def supported(device):
    device = validate_v2(device)
    if "gateway" in device:
        raise Error("Gateway destinations are available for offline rendering only")
    return device


def core_command(rt, executable):
    """Run the core as capture.exclude_uid/exclude_gid, which the DNS diversion exempts."""
    capture = rt.device["capture"]
    caps = "-all," + ",".join("+" + cap for cap in CORE_CAPS.split(","))
    argv = ["/usr/bin/setpriv", "--reuid=" + str(capture["exclude_uid"]), "--regid=" + str(capture["exclude_gid"]),
            "--clear-groups", "--inh-caps=" + caps, "--ambient-caps=" + caps, "--bounding-set=" + caps,
            "--no-new-privs", executable, "run", "-config", "stdin:"]
    return argv, {"PATH": "/usr/bin:/bin", "LANG": "C", "XRAY_LOCATION_ASSET": ASSETS}


class Capture(Runtime):
    def __init__(self, device):
        self.device = supported(device)
        capture = self.device["capture"]
        checks = self.device.get("checks", {})
        expect = self.device.get("expect", {})
        values = dict(DEFAULTS, state_dir=str(STATE), listen_port=capture["tproxy_port"],
                      allow_container=expect.get("allow_container", False) and expect["hostname"] == os.uname().nodename,
                      capture_mark=int(capture["mark"], 16), bypass_mark=int(capture["bypass_mark"], 16),
                      nft_table="tproxy_capture", route_table=capture["route_table"],
                      rule_priority=capture["rule_priority"],
                      lease_seconds=capture["lease_seconds"], interval_seconds=min(5, capture["lease_seconds"] // 3),
                      local_checks=list(checks.get("local", [])), public_checks=list(checks.get("public", [])))
        super().__init__(values, DEVICE)

    def source_bytes(self):
        # The source holds node credentials: root-owned, private and never a symlink.
        path = Path(self.device["source_config"])
        safe_file(path, private=True)
        return path.read_bytes()

    def source(self):
        return json.loads(self.source_bytes()) if self.device["backend"] == "xray" else direct_source()

    def signatures(self):
        safe_file(self.path, private=True)
        result = {"device": hashlib.sha256(self.path.read_bytes()).hexdigest()}
        if self.device["backend"] == "xray":
            result["source"] = hashlib.sha256(self.source_bytes()).hexdigest()
        return result

    def drift(self):
        """None while the approved configuration runs; a transaction name during maintenance."""
        from core import policy
        current, approved = self.signatures(), json.loads(self.meta.read_text())["signatures"]
        if current["device"] == approved["device"] and "policy_update_file" in self.device:
            try:
                record = policy.read(self.device["policy_update_file"], current["source"])
            except ValueError:
                if current != approved:
                    raise
                record = None
            if record is not None and approved["source"] in record["source_hashes"]:
                return record["transaction"]
        if current == approved:
            return None
        raise Error("Source or device configuration changed; capture will be removed")

    def resolved_exclusions(self):
        hosts = self.device.get("exclusions", {}).get("hosts", [])
        return sorted({row[4][0] for host in hosts for row in socket.getaddrinfo(host, None, socket.AF_INET)})

    def render(self, scope="all", uid=None, token="validation"):
        from platforms.linux.render_nft import render_capture, render_v2
        text = render_capture(self.device, owner=token, resolved=self.resolved_exclusions())
        if "dns" in self.device:
            text += render_v2(self.device, owner=token)
        return text

    def divert(self):
        r = self.cmd("nft", "-j", "list", "table", "ip", DIVERT, check=False)
        if r.returncode == 0:
            return json.loads(r.stdout)["nftables"]
        if r.returncode == 1 and "No such file or directory" in r.stderr:
            return None
        raise Error("Cannot inspect nft table; absence not established")

    def apply(self, scope="all", uid=None):
        if self.divert():
            raise Error("Capture resources already occupied; refusing overwrite")
        super().apply(scope, uid)

    def cleanup(self):
        # The DNS table shares the capture transaction's owner token and is removed first.
        divert = self.divert()
        if divert:
            if not self.owner.exists():
                if "dns" in self.device:
                    raise Error("Resources present without ownership; manual audit required")
            else:
                owner = json.loads(self.owner.read_text())
                if owns(divert, owner.get("token", "")) and all(owner.get(k) == v for k, v in self.identity.items()):
                    self.cmd("nft", "delete", "table", "ip", DIVERT)
                    if self.divert():
                        raise Error("Cleanup incomplete; ownership retained")
                elif "dns" in self.device:
                    raise Error("nft table owner mismatch; refusing deletion")
        super().cleanup()

    def status(self):
        result = super().status()
        if "dns" in self.device:
            divert = self.divert()
            owner = json.loads(self.owner.read_text()) if self.owner.exists() else {}
            leased = any(row.get("set", {}).get("name") == "healthy_resolver" and row["set"].get("elem")
                         for row in divert or [])
            result["dns_capture"] = bool(divert and owns(divert, owner.get("token", "")) and leased)
        return result

    def listening(self, port):
        output = {flag: self.cmd("ss", "-H", flag, "sport", "=", ":" + str(port)).stdout for flag in ("-lnt", "-lnu")}
        return all(f"127.0.0.1:{port} " in text for text in output.values())

    def prepare_backend(self, validate=None):
        from platforms.linux.controller import render_config
        safe_file(self.path, private=True)
        device_bytes = self.path.read_bytes()
        if supported(json.loads(device_bytes)) != self.device:
            raise Error("Configuration changed since trial authorization")
        signatures = {"device": hashlib.sha256(device_bytes).hexdigest()}
        if self.device["backend"] == "xray":
            raw = self.source_bytes()
            signatures["source"] = hashlib.sha256(raw).hexdigest()
            source = json.loads(raw)
        else:
            source = direct_source()
        if validate:
            validate(signatures)
        rendered = render_config(source, self.device)
        if self.signatures() != signatures:
            raise Error("Configuration changed while rendering")
        if validate:
            validate(signatures)
        atomic(self.state / "runtime.json", rendered)
        atomic(self.meta, {"signatures": signatures})

    prepare_direct = prepare_backend


class System:
    def __init__(self, rt):
        self.rt = rt

    def info(self, unit):
        keys = ("ActiveState", "FragmentPath", "DropInPaths", "NeedDaemonReload", "LoadState", "MainPID")
        result = self.rt.cmd("systemctl", "show", unit, "--property=" + ",".join(keys))
        data = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if (data.get("FragmentPath") != "/etc/systemd/system/" + unit or data.get("DropInPaths") != ""
                or data.get("NeedDaemonReload") != "no" or data.get("LoadState") != "loaded"):
            raise Error("Unit ownership or loaded version differs")
        return data

    def preflight(self, device):
        # A copied device file must not start capture on another machine. Cleanup paths skip this check.
        expected = device.get("expect", {}).get("hostname")
        if expected is not None and os.uname().nodename != expected:
            raise Error("Device configuration belongs to another host")
        # The gate drops proxied and direct traffic that does not carry its marks.
        if GATE_SETTINGS.exists() and any(device["capture"][k] != v for k, v in GATE_MARKS.items()):
            raise Error("Capture marks differ from the egress gate")
        from core.installation import verify_install
        verify_install()
        for unit in (SERVICE, BACKEND, DNS_SERVICE, AUDIT_SERVICE, LOG_SERVICE):
            if self.info(unit).get("ActiveState") != "inactive":
                raise Error("An existing service occupies the trial scope")
        if rt_device_source(device):
            self.rt.source()
        if not Path("/usr/bin/setpriv").is_file():
            raise Error("setpriv is required to run the core with reduced privileges")
        backend_binary()
        if not Path("/run/systemd/system").is_dir() or os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"):
            raise Error("System manager and host network namespace required")
        rt = self.rt
        if rt.nft() or rt.divert() or rt.owned_rules() or rt.table_routes() or rt.owner.exists():
            raise Error("Capture resources occupied")
        if json.loads(rt.cmd("ip", "-j", "-6", "route", "show", "default").stdout):
            raise Error("IPv6 default route outside capture scope")
        marks = [int(device["capture"][k], 16) for k in ("mark", "bypass_mark", "tproxy_mark")]
        for rule in rt.rules():
            if "fwmark" in rule:
                mask = number(rule.get("fwmask", "0xffffffff"))
                if any(mark & mask == number(rule["fwmark"]) & mask for mark in marks):
                    raise Error("An existing policy rule uses an overlapping mark")
        ports = ([rt.c["listen_port"]] + ([device["dns"]["port"]] if "dns" in device else [])
                 + ([device["listeners"]["socks"]["port"]] if "socks" in device.get("listeners", {}) else []))
        for port in ports:
            if rt.cmd("ss", "-H", "-lntu", "sport", "=", ":" + str(port)).stdout.strip():
                raise Error("Capture port occupied")

    def arm(self, transaction, seconds):
        unit = "tproxy-trial-" + transaction
        self.rt.cmd("systemd-run", "--unit=" + unit, "--on-active=" + str(seconds) + "s",
                    "--timer-property=AccuracySec=1s", "/usr/bin/python3", "-B", WORKER, "expire", transaction)
        self.rt.cmd("systemctl", "is-active", "--quiet", unit + ".timer")

    def units(self):
        return ((SERVICE, BACKEND) + ((DNS_SERVICE,) if "dns" in self.rt.device else ())
                + ((AUDIT_SERVICE,) if "audit" in self.rt.device else ())
                + ((LOG_SERVICE,) if self.rt.device.get("logging", {}).get("enabled") else ()))

    def start(self):
        self.rt.cmd("systemctl", "start", SERVICE, timeout=50)
        if "dns" in self.rt.device:
            self.rt.cmd("systemctl", "start", DNS_SERVICE, timeout=20)
        if "audit" in self.rt.device:
            self.rt.cmd("systemctl", "start", AUDIT_SERVICE, timeout=20)
        if self.rt.device.get("logging", {}).get("enabled"):
            self.rt.cmd("systemctl", "start", LOG_SERVICE, timeout=25)

    def capture(self):
        if self.info(SERVICE).get("ActiveState") != "active" or self.info(BACKEND).get("ActiveState") != "active":
            raise Error("Systemd services unavailable")
        status = self.rt.status()
        return status["transaction"] if status["capture_active"] else None

    def abandoned(self):
        states = {self.info(unit).get("ActiveState") for unit in (SERVICE, BACKEND, DNS_SERVICE, AUDIT_SERVICE, LOG_SERVICE)}
        if not states <= {"inactive", "failed"}:
            return False
        with self.rt.lock():
            if self.rt.nft() or self.rt.divert() or self.rt.owned_rules() or self.rt.table_routes():
                return False
            # Runtime archives a prior-boot owner only when all its resources are absent.
            self.rt.cleanup()
        return True

    def stop(self):
        units = (LOG_SERVICE, AUDIT_SERVICE, DNS_SERVICE, SERVICE, BACKEND)
        for unit in units:
            self.info(unit)
        self.rt.cmd("systemctl", "stop", *units, timeout=70)
        for unit in units:
            if self.info(unit).get("ActiveState") not in ("failed", "inactive"):
                raise Error("Services still active")
        with self.rt.lock():
            self.rt.cleanup()


def open_backend(rt, ledger, record):
    """Serialize rendered inputs independently from ownership of live capture rules."""
    from core import policy
    capture = record["capture"]
    transaction = None

    def validate(signatures):
        nonlocal transaction
        if (ledger.read() != record or not ledger.current(record)
                or record["phase"] not in ("trial", "committed")
                or record["phase"] == "trial" and time.monotonic() >= record["deadline"]):
            raise Error("Backend authorization changed")
        if capture is None:
            if record["phase"] != "trial" or rt.owner.exists():
                raise Error("Initial backend needs a new trial")
            return
        status = rt.status()
        if not status["capture_active"] or status["transaction"] != capture:
            raise Error("Backend authorization no longer owns capture")
        approved = json.loads(rt.meta.read_bytes())["signatures"]
        path = rt.device.get("policy_update_file")
        if not path or approved.get("device") != signatures["device"] or "source" not in signatures:
            raise Error("Live backend restart requires a source maintenance window")
        window = policy.read(path, signatures["source"])
        if (window is None or approved.get("source") not in window["source_hashes"]
                or transaction is not None and window != transaction):
            raise Error("Source transition not authorized")
        transaction = window

    # Only the initial launch may acquire the network lock. The live supervisor
    # keeps it until cleanup; a replacement core never owns the network rules.
    with rt.lock("backend"), (rt.lock() if capture is None else contextlib.nullcontext()):
        rt.prepare_backend(validate)
        return os.open(rt.state / "runtime.json", os.O_RDONLY | os.O_NOFOLLOW)


def backend_binary():
    executable = shutil.which("xray", path="/usr/local/bin:/usr/bin:/usr/sbin")
    if not executable:
        raise Error("Install Xray before activation")
    safe_executable(executable)
    return executable


def context(*, read_only=False):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise Error("Linux root required for activation")
    # Establish a trusted directory before reading any transaction snapshot.
    rt = Capture({"schema_version": 2, "backend": "direct"})
    if not read_only:
        rt.directory()
    return rt


@contextlib.contextmanager
def operator_lock(gate):
    # Queued expiry must survive a concurrent commit/off that ultimately fails.
    fd = os.open(gate.state / "operator.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def operate(action, path=DEVICE, seconds=None, transaction=None):
    if path != DEVICE:
        raise Error("Installed scope required")
    gate = context()
    with operator_lock(gate):
        ledger = Trial.live(gate.state, None, gate.identity["boot_id"])
        if action in ("up", "boot"):
            safe_file(path, private=True)
            device = supported(json.loads(path.read_bytes()))
            ledger.ops = System(Capture(device))
            if action == "boot":
                record = ledger.startup(device)
                return {"capture": "started", "transaction": record["id"], "scope": "current-boot"}
            record = ledger.start(device, seconds)
            return {"trial_active": True, "transaction": record["id"], "seconds": seconds}
        record = ledger.read()
        if record is not None:
            ledger.ops = System(Capture(record["device"]))
        if action == "off":
            # Off also ends durable capture: a later boot must not restart what the operator stopped.
            durable = disable_durable(gate) if lifecycle.enabled() else False
            return {"authorization_removed": ledger.off(), "durable_disabled": durable}
        if action == "enable":
            safe_file(path, private=True)
            installed = path.read_bytes()
            if not record or not ledger.current(record) or not enable_allowed(record, gate.identity["boot_id"], installed, ledger.ops):
                raise Error("Enable durable capture from a committed trial of the installed device")
            lifecycle.record_enable(installed)
            gate.cmd("systemctl", "enable", BOOT_SERVICE, GATE_SERVICE, NETWORK_SERVICE)
            return {"durable": True, "gate": lifecycle.apply_gate(True)}
        if action == "disable":
            return {"durable_disabled": disable_durable(gate)}
        if action == "commit":
            return {"committed": ledger.commit(), "scope": "current-boot"}
        if action == "expire":
            ledger.expire(transaction)
            return {}
        raise Error("Unknown worker action")


def enable_allowed(record, boot_id, installed, ops):
    """Durable capture pins only a device that a committed trial on this boot is running now."""
    return bool(record and record["boot"] == boot_id and record["phase"] == "committed"
                and record["device"] == supported(json.loads(installed)) and ops is not None
                and record["capture"] == ops.capture())


def disable_durable(rt):
    lifecycle.record_disable()
    rt.cmd("systemctl", "disable", BOOT_SERVICE)
    # Without durable capture keep only the protected-network lock of explicit Docker mode.
    lifecycle.apply_gate(False, remove=True)
    return True


def dns_lease(rt):
    from core import dns
    owner = json.loads(rt.owner.read_text())
    previous = None
    while True:
        try:
            # Refresh only a table that still belongs to this capture transaction.
            if not owns(rt.divert(), owner["token"]) or json.loads(rt.owner.read_text()) != owner:
                raise Error("DNS table ownership changed")
            failures = dns.lease_failures(rt.device["dns"], rt.listening)
            if failures:
                state = "unhealthy; DNS lease expires: " + ", ".join(failures)
            else:
                rt.cmd("nft", "-f", "-", data=dns.lease_commands(DIVERT, rt.device["dns"]["lease_resolvers"]))
                state = "enabled"
        except Error:
            print("DNS table ownership changed; lease stopped", flush=True)
            raise
        except (OSError, ValueError, KeyError) as error:
            state = "unhealthy; DNS lease expires: " + type(error).__name__
        if state != previous:
            print(state, flush=True)
            previous = state
        time.sleep(dns.LEASE_INTERVAL_SECONDS)


def rt_device_source(device):
    return device["backend"] == "xray"


def audit_loop(rt):
    from core import audit
    previous = None
    while True:
        current = audit.sample(rt.device["audit"], rt.bin["curl"])
        atomic(rt.state / "audit.json", current)
        line = audit.report(previous, current)
        if line:
            print(line, flush=True)
        previous = current
        time.sleep(audit.AUDIT_INTERVAL)


def dns_health(gate, ledger):
    from core import dns
    record = ledger.read() if ledger.path.exists() else None
    if not record or not ledger.current(record) or "dns" not in record["device"]:
        return
    rt = Capture(record["device"])
    warnings = dns.health_warnings(rt.device["dns"], rt.status().get("dns_capture", False))
    for warning in warnings:
        print("<4>DNS_DEGRADED " + warning, flush=True)
    if warnings:
        raise SystemExit(1)
    print("host DNS capture OK", flush=True)


def run_worker(action):
    # Early-boot workers that do not depend on a trial authorization.
    if action == "gate":
        print(json.dumps({"gate": lifecycle.apply_gate(lifecycle.enabled())}), flush=True)
        return
    if action == "network":
        print(json.dumps({"network": lifecycle.ensure_network()}), flush=True)
        return
    if action == "bootstrap":
        print(json.dumps(lifecycle.prepare(), sort_keys=True), flush=True)
        return
    if action == "boot":
        safe_file(DEVICE, private=True)
        if not lifecycle.startup_allowed(DEVICE.read_bytes()):
            print(json.dumps({"durable": False}), flush=True)
            return
        print(json.dumps(operate("boot")), flush=True)
        return
    gate = context(read_only=True) if action in ("observe", "dns-health") else context()
    ledger = Trial.live(gate.state, None, gate.identity["boot_id"])
    if action == "dns-health":
        return dns_health(gate, ledger)
    if action == "observe":
        safe_file(ledger.path, private=True)
    record = ledger.read()
    if not record or not ledger.current(record):
        raise Error("No current boot authorization")
    rt = Capture(record["device"])
    if action == "cleanup":
        with rt.lock():
            rt.cleanup()
        return
    if record["phase"] == "arming":
        raise Error("Rollback timer not armed")
    if record["phase"] == "trial" and time.monotonic() >= record["deadline"]:
        raise Error("Authorization expired")
    if action == "observe":
        if not record["capture"]:
            raise Error("Capture has not been verified")
        sample = rt.status()
        if (ledger.read() != record or record["phase"] == "trial" and time.monotonic() >= record["deadline"]):
            raise Error("Authorization changed during observation")
        print(json.dumps({"phase": record["phase"], "table_present": bool(sample["table_present"]),
                          "policy_present": bool(sample["policy_present"]),
                          "capture_active": bool(sample["capture_active"] and sample["transaction"] == record["capture"])}))
    elif action == "backend":
        argv, env = core_command(rt, backend_binary())
        # The runtime file stays root-only; the reduced-privilege core reads it from stdin.
        descriptor = open_backend(rt, ledger, record)
        os.dup2(descriptor, 0)
        os.close(descriptor)
        os.execve(argv[0], argv, env)
    elif action == "run":
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            pid = System(rt).info(BACKEND).get("MainPID", "0")
            if pid.isdigit() and int(pid) > 1:
                port = str(rt.c["listen_port"])
                sockets = rt.cmd("ss", "-H", "-lnutp", "sport", "=", ":" + port).stdout
                owned = {line.split()[0] for line in sockets.splitlines() if
                         "127.0.0.1:" + port in line.split() and re.search(r"\bpid=" + pid + r",", line)}
                if {"tcp", "udp"} <= owned:
                    break
            time.sleep(.1)
        else:
            raise Error("Backend listeners do not match service identity")
        from core.supervise import supervise
        supervise(rt)
    elif action == "audit" and "audit" in rt.device:
        audit_loop(rt)
    elif action == "dns" and "dns" in rt.device:
        if not record["capture"] and record["phase"] != "trial":
            raise Error("Capture has not been verified")
        dns_lease(rt)
    else:
        raise Error("Worker not supported for this profile")


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "expire" and re.fullmatch("[0-9a-f]{32}", sys.argv[2]):
            operate("expire", transaction=sys.argv[2])
        elif len(sys.argv) == 2:
            run_worker(sys.argv[1])
        else:
            raise Error("Invalid worker command")
    except (Error, OSError, RuntimeError, ValueError, KeyError, TypeError):
        print("tproxy worker rejected the operation", file=sys.stderr)
        raise SystemExit(1)
