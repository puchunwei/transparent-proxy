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

from core import lifecycle, rules
from core.config import GATE_MARKS, direct_source, validate_v2
from core.state import Trial
from tproxy.config import DEFAULTS, Error, describe, safe_executable, safe_file
from tproxy.runtime import Runtime, atomic, number, owns

DEVICE = Path("/etc/transparent-proxy/device.json")
GATE_SETTINGS = Path("/etc/transparent-proxy/settings.json")
STATE = Path("/var/lib/transparent-proxy")
WORKER = "/usr/local/lib/transparent-proxy/core/worker.py"
SERVICE, BACKEND = "tproxy.service", "tproxy-core.service"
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
        if self.device["backend"] != "xray":
            return direct_source()
        return rules.with_policy(json.loads(self.source_bytes()), rules.installed_rules(self.device), self.device)[0]

    def signatures(self):
        safe_file(self.path, private=True)
        result = {"device": hashlib.sha256(self.path.read_bytes()).hexdigest()}
        if self.device["backend"] == "xray":
            result["source"] = rules.installed_digest(self.device, self.source_bytes())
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

    def divert(self, timeout=8):
        r = self.cmd("nft", "-j", "list", "table", "ip", DIVERT, check=False, timeout=timeout)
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
        generation = None
        if self.device.get("logging", {}).get("enabled") and self.owner.exists():
            owner = json.loads(self.owner.read_bytes())
            if all(owner.get(k) == v for k, v in self.identity.items()):
                generation = owner["token"]
        elif self.device.get("logging", {}).get("enabled"):
            # ExecStopPost can retry observer cleanup after the capture resources were withdrawn.
            try:
                status = json.loads((self.state / "logging.json").read_bytes())
            except FileNotFoundError:
                status = {}
            if all(status.get(k) == v for k, v in self.identity.items()):
                generation = status.get("generation")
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
        if generation is not None:
            from core.observe.events import remove_generation
            remove_generation(generation)

    def dns_leased(self, owner):
        divert = self.divert(timeout=1)
        if not owner or not owns(divert, owner["token"]):
            return False
        for row in divert:
            table_set = row.get("set", {})
            if table_set.get("name") == "healthy_resolver":
                addresses = {item if isinstance(item, str) else item.get("elem", {}).get("val")
                             for item in table_set.get("elem", [])}
                return addresses == set(self.device["dns"]["lease_resolvers"])
        return False

    def status(self):
        result = super().status()
        if "dns" in self.device:
            owner = json.loads(self.owner.read_bytes()) if self.owner.exists() else {}
            result["dns_capture"] = self.dns_leased(owner)
        return result

    def helper_failures(self, generation, since=None):
        from core.sidecars import health_failures
        return health_failures(self, generation, since)

    def listening(self, port, timeout=8):
        output = {flag: self.cmd("ss", "-H", flag, "sport", "=", ":" + str(port), timeout=timeout).stdout
                  for flag in ("-lnt", "-lnu")}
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
            rule_bytes = rules.installed_rules(self.device)
            signatures["source"] = rules.effective_digest(raw, rule_bytes)
            source, _ = rules.with_policy(json.loads(raw), rule_bytes, self.device)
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

    def backend_owns_listeners(self, pid):
        if not pid.isdigit() or int(pid) <= 1:
            return False
        port = str(self.c["listen_port"])
        sockets = self.cmd("ss", "-H", "-lnutp", "sport", "=", ":" + port).stdout
        owned = {line.split()[0] for line in sockets.splitlines() if
                 "127.0.0.1:" + port in line.split() and re.search(r"\bpid=" + pid + r",", line)}
        return {"tcp", "udp"} <= owned


class System:
    def __init__(self, rt):
        self.rt = rt

    def info(self, unit):
        keys = ("ActiveState", "FragmentPath", "DropInPaths", "NeedDaemonReload", "LoadState", "MainPID",
                "ControlGroup")
        result = self.rt.cmd("systemctl", "show", unit, "--property=" + ",".join(keys))
        data = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if (data.get("FragmentPath") != "/etc/systemd/system/" + unit or data.get("DropInPaths") != ""
                or data.get("NeedDaemonReload") != "no" or data.get("LoadState") != "loaded"):
            raise Error("Unit ownership or loaded version differs")
        return data

    @staticmethod
    def vacant(unit, info, root=Path("/sys/fs/cgroup")):
        if info.get("ActiveState") not in ("inactive", "failed") or info.get("MainPID") != "0":
            return False
        group = "system.slice/" + unit
        if info.get("ControlGroup") not in ("", "/" + group):
            return False
        if (root / "cgroup.controllers").is_file():
            directory = root / group
            if not directory.exists():
                return True
            counters = dict(line.split() for line in (directory / "cgroup.events").read_text().splitlines())
            return counters.get("populated") == "0"
        # Legacy systemd hierarchy has no aggregate populated counter.
        legacy = root / "systemd"
        if not (legacy / "cgroup.procs").is_file():
            raise Error("Cannot verify service cgroup")
        directory = legacy / group
        return not directory.exists() or not any(p.read_text().strip() for p in directory.rglob("cgroup.procs"))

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
        for unit in self.units():
            info = self.info(unit)
            if info.get("ActiveState") != "inactive" or not self.vacant(unit, info):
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
        return (SERVICE, BACKEND)

    def start(self):
        self.rt.cmd("systemctl", "start", SERVICE, timeout=50)

    def capture(self):
        if self.info(SERVICE).get("ActiveState") != "active" or self.info(BACKEND).get("ActiveState") != "active":
            raise Error("Systemd services unavailable")
        status = self.rt.status()
        return status["transaction"] if status["capture_active"] else None

    def abandoned(self):
        if not all(self.vacant(unit, self.info(unit)) for unit in self.units()):
            return False
        with self.rt.lock():
            if self.rt.nft() or self.rt.divert() or self.rt.owned_rules() or self.rt.table_routes():
                return False
            # Runtime archives a prior-boot owner only when all its resources are absent.
            self.rt.cleanup()
        return True

    def stop(self):
        units = self.units()
        for unit in units:
            self.info(unit)
        self.rt.cmd("systemctl", "stop", *units, timeout=70)
        for unit in units:
            if not self.vacant(unit, self.info(unit)):
                raise Error("Capture services or descendants still active")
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


def rt_device_source(device):
    return device["backend"] == "xray"


# Entry-point actions; diagnostics name only these. Keep in step with run_worker().
COMMANDS = frozenset({"gate", "network", "bootstrap", "boot", "observe", "cleanup", "backend", "run", "expire"})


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
    gate = context(read_only=True) if action == "observe" else context()
    ledger = Trial.live(gate.state, None, gate.identity["boot_id"])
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
                          "generation": record["capture"],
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
            if rt.backend_owns_listeners(pid):
                break
            time.sleep(.1)
        else:
            raise Error("Backend listeners do not match service identity")
        from core.supervise import supervise
        from core.sidecars import configured
        supervise(rt, sidecars=configured)
    else:
        raise Error("Worker not supported for this profile")


if __name__ == "__main__":
    action = sys.argv[1] if sys.argv[1:2] and sys.argv[1] in COMMANDS else "unknown"
    try:
        if len(sys.argv) == 3 and action == "expire" and re.fullmatch("[0-9a-f]{32}", sys.argv[2]):
            operate("expire", transaction=sys.argv[2])
        elif len(sys.argv) == 2 and action not in ("unknown", "expire"):
            run_worker(action)
        else:
            raise Error("Invalid worker command")
    except (Error, OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        print(f"tproxy worker {action}: rejected: {describe(error)}", file=sys.stderr)
        raise SystemExit(1)
