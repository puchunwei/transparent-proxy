"""Replace the installed release in place and roll back automatically if it does not come up healthy.

Run `tproxy upgrade` as root (core/release.py fetches a published release; --from takes a local
checkout). The foreground step verifies the installed release, stages both releases under the state
directory and starts a transient systemd service that performs the upgrade, so a
lost terminal does not interrupt it:

1. With the operator lock held, check that capture is either stopped or a committed, healthy
   authorization of the installed device (and of the pinned device when durable).
2. Stop only the capture services, replace the files, reload systemd and start capture again
   through the durable startup path. The egress gate, the Docker network service and Docker
   keep running; the gate is reapplied, without restarting its unit, only if its rules changed.
3. Check the installed files, capture, the DNS lease, listeners, a fresh egress audit, stable
   services and an optional site command. Any failure restores the previous files and capture.

Progress and the result are kept in /var/lib/transparent-proxy/upgrades/ID/status.json and the
journal of tproxy-upgrade-ID.service; `tproxy upgrade --status` prints the latest result.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import installation as inst

STATE = Path("/var/lib/transparent-proxy")
KEEP = 5
FINAL = ("upgraded", "rolled_back", "rollback_failed", "refused")
# Reapplying the gate replaces its nft table in one transaction; its unit is never restarted.
GATE_FILES = {f"{inst.LIB}/platforms/linux/guard/host_lock.py", f"{inst.LIB}/core/lifecycle.py"}
NETWORK_FILES = {f"{inst.LIB}/platforms/linux/guard/docker_network.py"}
CAPTURE_UNITS = ("tproxy-logs.service", "tproxy-audit.service", "tproxy-dns.service", "tproxy.service",
                 "tproxy-core.service")
FOLDED_UNITS = ("tproxy-dns-health.timer", "tproxy-dns-health.service", "tproxy-observe.service",
                "tproxy-audit.service", "tproxy-dns.service", "tproxy-logs.service", "tproxy-bootstrap.service")
FIVE_UNITS = {"tproxy.service", "tproxy-boot.service", "tproxy-gate.service", "tproxy-network.service", "tproxy-core.service"}
UNIT_DIR = "etc/systemd/system"
LINK_DIRS = (UNIT_DIR, "run/systemd/system")
DEPENDENCIES = (".wants", ".requires", ".upholds")
PYTHON = "/usr/bin/python3"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
HEALTH_SECONDS = 120
PRECHECK_SECONDS = 20
SETTLE_SECONDS = 15
START_ATTEMPTS = 3


SERVICE = {"active": False}
# Modules the upgrade service imports: itself, the installer and their package markers.
MANAGER = ("core/__init__.py", "core/installation.py", "core/upgrade.py", "core/release.py")


class Refused(Exception):
    """The upgrade did not start; nothing was changed."""


class Unhealthy(Exception):
    def __init__(self, failures):
        super().__init__("Health checks failed: " + ", ".join(failures))
        self.failures = failures


def pin(records):
    """The release digest of a manifest's file records."""
    return hashlib.sha256(json.dumps(records, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def release_files(source):
    """The installed-name to checkout-path map that the checkout's own installer declares."""
    import importlib.util
    path = Path(source) / "core/installation.py"
    inst._regular(path, owned=False)
    spec = importlib.util.spec_from_file_location("tproxy_release_installation", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if module.LIB != inst.LIB or module.LINK != inst.LINK or module.LINK_TARGET != inst.LINK_TARGET:
        raise Refused("The checkout installs to a different layout")
    return dict(module.FILES)


def checkout_release(source=inst.SOURCE):
    """Installed names, contents and modes of the release in a checkout."""
    sources, modes = {}, {}
    files = inst.FILES if Path(source) == inst.SOURCE else release_files(source)
    for name, relative in files.items():
        sources[name], _ = inst._regular(Path(source) / relative, owned=False)
        modes[name] = 0o755 if relative == "cli.py" else 0o644
    for name, data in sources.items():
        if name.endswith(".py"):
            compile(data, name, "exec", dont_inherit=True)
    return sources, modes


def summary(old, new):
    return {"changed": sorted(n for n in new if n in old and old[n] != new[n]),
            "added": sorted(n for n in new if n not in old), "removed": sorted(n for n in old if n not in new)}


def write_tree(directory, sources, modes):
    for name, data in sources.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), modes[name])


def read_tree(directory, records):
    """Contents and modes of a staged release, verified against its manifest records."""
    sources, modes = {}, {}
    for name, record in records.items():
        if name == inst.LINK:
            continue
        data, mode = inst._regular(directory / name, owned=True)
        if inst._record(data, mode) != record:
            raise inst.InstallationError("Staged release was modified")
        sources[name], modes[name] = data, mode
    return sources, modes


def save(path, value):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name + "-")
    try:
        with os.fdopen(fd, "w") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(tmp).unlink(missing_ok=True)


class Journal:
    """status.json for the operator plus one journal line per step."""
    def __init__(self, directory, plan, out=print):
        self.path = directory / "status.json"
        self.out = out
        try:
            self.value = json.loads(self.path.read_bytes())
        except FileNotFoundError:
            self.value = {"id": plan["id"], "steps": [], "old_release": pin(plan["old"]),
                          "new_release": pin(plan["new"]), "source": plan.get("source"),
                          "site_check": "configured" if plan.get("check") else plan.get("site_check", "none")}
        self.value["state"] = "running"
        save(self.path, self.value)

    def step(self, name, **detail):
        row = dict(at=round(time.time(), 3), step=name, **detail)
        self.value["steps"].append(row)
        save(self.path, self.value)
        self.out(json.dumps(row, sort_keys=True), flush=True)

    def finish(self, state, **detail):
        self.value.update(state=state, finished=round(time.time(), 3), **detail)
        save(self.path, self.value)
        self.out(json.dumps({"result": state, **detail}, sort_keys=True), flush=True)
        return state


def reason(error):
    return (type(error).__name__ + ": " + str(error))[:300]


# Capture operations run as a child with the installed library on its path, so each step uses the
# release that is installed at that moment: the new one is started with its own code, and a rollback
# restarts the previous one with its known code. It uses only interfaces both releases provide and
# never takes the operator lock, which the upgrade holds throughout.
OPERATIONS = r"""
import json, subprocess, sys, time
sys.path.insert(0, sys.argv[1])
from core import lifecycle, worker
from core.installation import UNITS, verify_install
from core.state import Trial
CAPTURE = ("tproxy-logs.service", "tproxy-audit.service", "tproxy-dns.service", "tproxy.service", "tproxy-core.service")

def ledger(device=None):
    gate = worker.context()
    trial = Trial.live(gate.state, None, gate.identity["boot_id"])
    if device is not None:
        trial.ops = worker.System(worker.Capture(device))
    return trial

def installed():
    worker.safe_file(worker.DEVICE, private=True)
    data = worker.DEVICE.read_bytes()
    return data, worker.supported(json.loads(data))

def snapshot():
    trial = ledger()
    record = trial.read()
    units = [u for u in CAPTURE if u in UNITS]
    states = subprocess.run(["/usr/bin/systemctl", "is-active", *units], capture_output=True, text=True,
                            timeout=30).stdout.split()
    if len(states) != len(units):
        raise RuntimeError("Incomplete service state")
    busy = [u for u, state in zip(units, states) if state not in ("inactive", "failed")]
    if record is None or not trial.current(record):
        return {"capture": False, "busy": busy}
    data, device = installed()
    return {"capture": True, "phase": record["phase"], "device_matches": device == record["device"],
            "durable": lifecycle.enabled(), "pinned": lifecycle.pinned() == lifecycle.digest(data)}

def ready():
    # Durable startup must be possible before capture is stopped: authorize this runtime as
    # tproxy-bootstrap does at boot (idempotent; an intent enabled after boot has no record yet).
    data, _ = installed()
    lifecycle.prepare()
    if not lifecycle.startup_allowed(data):
        raise RuntimeError("durable startup is not allowed for the installed device")
    return {"ready": True}

def stop():
    trial = ledger()
    record = trial.read()
    if record is not None:
        trial.ops = worker.System(worker.Capture(record["device"]))
    return {"removed": trial.off()}

def start():
    # The durable startup path, as tproxy-boot runs it.
    ready()
    _, device = installed()
    return {"transaction": ledger(device).startup(device)["id"]}

def sample(capture, since):
    failures = []
    try:
        verify_install()
    except Exception:
        failures.append("installed-files")
    if not capture:
        return {"failures": failures, "record": None, "units": []}
    record, units = None, []
    try:
        record = ledger().read()
        rt = worker.Capture(record["device"])
        system = worker.System(rt)
        units = list(system.units())
        if record["phase"] != "committed" or not record["capture"] or system.capture() != record["capture"]:
            failures.append("capture")
        if "dns" in rt.device and not rt.status().get("dns_capture"):
            failures.append("dns-lease")
        failures += ["unit:" + u for u in units if system.info(u).get("ActiveState") != "active"]
        if "socks" in rt.device.get("listeners", {}):
            port = rt.device["listeners"]["socks"]["port"]
            if not rt.cmd("ss", "-H", "-lnt", "sport", "=", ":" + str(port)).stdout.strip():
                failures.append("socks-listener")
        if hasattr(rt, "helper_failures"):
            failures += rt.helper_failures(record["capture"], since)
        elif "tproxy-logs.service" not in UNITS:
            failures.append("missing-helper-health")
        elif "audit" in rt.device:
            audit = json.loads((rt.state / "audit.json").read_bytes())
            if not (audit["at"] >= (since if since is not None else time.time() - 180) and audit.get("ok") is True):
                failures.append("egress-audit")
    except Exception as error:
        failures.append("status:" + type(error).__name__)
    return {"failures": failures, "record": record and record["id"], "units": units}

action = sys.argv[2]
try:
    if action == "sample":
        result = sample(sys.argv[3] == "1", None if sys.argv[4] == "-" else float(sys.argv[4]))
    else:
        result = {"snapshot": snapshot, "ready": ready, "stop": stop, "start": start}[action]()
except Exception as error:
    # Worker messages do not carry configuration values.
    print(json.dumps({"error": type(error).__name__ + ": " + str(error)[:200]}))
    raise SystemExit(1)
print(json.dumps(result))
"""


class Host:
    """Operations on the live system; tests substitute their own."""
    def __init__(self, library=Path("/") / inst.LIB):
        self.library = library

    @contextlib.contextmanager
    def lock(self):
        # The lock every release's worker takes for tproxy up/off/commit (core.worker.operator_lock).
        # Taken here directly: the staged manager carries only its own modules, not the runtime.
        if os.path.islink(STATE) or not os.path.isdir(STATE):
            raise Refused("State directory missing or a symlink")
        fd = os.open(STATE / "operator.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def systemctl(self, *args, check=True, timeout=30):
        result = subprocess.run(["/usr/bin/systemctl", *args], capture_output=True, text=True, timeout=timeout,
                                env=ENV)
        if check and result.returncode:
            raise RuntimeError("systemctl " + args[0] + " failed")
        return result

    def unit_in_use(self, unit):
        state = self.systemctl("is-active", unit, check=False).stdout.strip()
        enabled = self.systemctl("is-enabled", unit, check=False).stdout.strip()
        return state not in ("inactive", "failed") or enabled not in ("static", "disabled")

    def operation(self, *args, timeout=180):
        result = subprocess.run([PYTHON, "-I", "-B", "-c", OPERATIONS, str(self.library), *args],
                                capture_output=True, text=True, timeout=timeout, env=ENV, cwd="/")
        try:
            value = json.loads(result.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            value = {"error": "no result (exit " + str(result.returncode) + ")"}
        if result.returncode or "error" in value:
            raise RuntimeError(args[0] + ": " + value.get("error", "failed"))
        return value

    def snapshot(self):
        """Whether capture runs, refusing states an upgrade cannot restore exactly."""
        value = self.operation("snapshot")
        if not value["capture"]:
            if value["busy"]:
                raise Refused("Capture services run without a current authorization")
            return {"capture": False}
        if value["phase"] != "committed":
            raise Refused("A trial is running; commit it or run tproxy off before upgrading")
        if not value["device_matches"]:
            raise Refused("The device file differs from the running capture")
        if not value["durable"]:
            # Capture held by a committed trial alone could not be started again after the replacement.
            raise Refused("Capture runs without durable startup; run tproxy enable or tproxy off first")
        if not value["pinned"]:
            raise Refused("The installed device differs from the one durable startup pins")
        self.operation("ready")
        return {"capture": True}

    def stop(self):
        self.operation("stop", timeout=120)

    def start(self):
        self.operation("start", timeout=180)

    def reload(self):
        self.systemctl("daemon-reload", timeout=60)

    def shield(self):
        # A stop request during a rollback must not interrupt it.
        if SERVICE["active"]:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)

    def run_installed(self, action):
        # The installed worker, as the gate and network units run it, without restarting those units.
        result = subprocess.run([PYTHON, "-B", str(self.library / "core/worker.py"), action], capture_output=True,
                                timeout=120, env=ENV, cwd="/")
        if result.returncode:
            raise RuntimeError("Installed " + action + " worker failed")

    def sample(self, capture, since):
        return self.operation("sample", "1" if capture else "0", "-" if since is None else repr(since), timeout=90)

    def restarts(self, unit):
        result = self.systemctl("show", unit, "--property=ActiveState,NRestarts", check=False)
        values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        return values.get("ActiveState"), values.get("NRestarts")

    def check(self, argv, timeout, release, directory, since):
        # Output can contain private values. The site writes its evidence separately for each phase.
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, cwd="/",
                                    env=dict(ENV, HOME="/root", TPROXY_RELEASE=release, TPROXY_ACCEPTANCE_SINCE=str(since),
                                             TPROXY_UPGRADE_DIR=str(directory)))
        except subprocess.TimeoutExpired:
            return "timeout"
        return result.returncode


def health(host, capture, since=None, timeout=None, settle=None, sleep=time.sleep, clock=time.monotonic):
    """Names of failed checks; empty when healthy. since: require an audit sample taken after this time."""
    timeout = HEALTH_SECONDS if timeout is None else timeout
    settle = SETTLE_SECONDS if settle is None else settle
    deadline = clock() + timeout
    while True:
        try:
            value = host.sample(capture, since)
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            value = {"failures": ["sample:" + type(error).__name__], "record": None, "units": []}
        if not value["failures"] or clock() >= deadline:
            break
        sleep(2)
    failures = list(value["failures"])
    if failures or not capture or not settle:
        return failures
    # Services must stay up without restarting, under the same authorization, for a while.
    before = {unit: host.restarts(unit) for unit in value["units"]}
    sleep(settle)
    again = host.sample(capture, since)
    failures = list(again["failures"])
    if again["record"] != value["record"]:
        failures.append("authorization-changed")
    return failures + ["restarted:" + unit for unit in value["units"] if host.restarts(unit) != before[unit]]


def helpers(plan):
    """Early-boot workers whose code changed and must run again after a replacement."""
    names = {name for name in set(plan["old"]) | set(plan["new"]) if plan["old"].get(name) != plan["new"].get(name)}
    return [action for action, files in (("gate", GATE_FILES), ("network", NETWORK_FILES)) if names & files]


class Stopped(Exception):
    """The upgrade service was asked to stop; the previous release is restored."""


def folded(plan):
    def inventory(records):
        return {p.name for p in map(Path, records) if str(p.parent) == UNIT_DIR and p.suffix in (".service", ".timer")}
    old, new = inventory(plan["old"]), inventory(plan["new"])
    if not (old - new).intersection(FOLDED_UNITS):
        return ()
    if old != FIVE_UNITS.union(FOLDED_UNITS) or new != FIVE_UNITS:
        raise Refused("Unexpected unit inventory for the five-unit migration")
    return FOLDED_UNITS


def check_removed(host, plan):
    migrating = folded(plan)
    for name in set(plan["old"]) - set(plan["new"]):
        unit = Path(name)
        if (str(unit.parent) == UNIT_DIR and unit.suffix in (".service", ".timer") and
                unit.name not in migrating and host.unit_in_use(unit.name)):
            raise Refused("A unit removed by the new release is active or enabled: " + unit.name)


def unit_links(prefix, unit):
    """Find the exact persistent and runtime dependency links to the owned unit."""
    links = {}
    for directory in LINK_DIRS:
        root = Path(prefix) / directory
        if not root.exists():
            continue
        for group in root.iterdir():
            if not group.name.endswith(DEPENDENCIES):
                continue
            path = group / unit
            if not os.path.lexists(path):
                continue
            if group.is_symlink() or not path.is_symlink():
                raise Refused("Foreign dependency for " + unit)
            target = os.readlink(path)
            owner = os.path.normpath(os.path.join("/", directory, group.name, target))
            if owner != "/" + UNIT_DIR + "/" + unit:
                raise Refused("Foreign dependency target for " + unit)
            links[str(path.relative_to(prefix))] = target
    return links


def unit_state(host, unit):
    keys = "Id,Names,LoadState,FragmentPath,NeedDaemonReload,DropInPaths,ActiveState,SubState,UnitFileState"
    result = host.systemctl("show", "--all", "--property=" + keys, unit, check=False)
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def snapshot_units(host, prefix, units):
    states = {}
    for unit in units:
        props = unit_state(host, unit)
        links = unit_links(prefix, unit)
        active = props.get("ActiveState")
        enabled = props.get("UnitFileState")
        if (props.get("LoadState") != "loaded" or props.get("Id") != unit or props.get("Names") != unit or
                props.get("FragmentPath") != "/" + UNIT_DIR + "/" + unit or props.get("DropInPaths") != "" or
                props.get("NeedDaemonReload") != "no" or active not in ("active", "inactive") or
                enabled not in ("static", "disabled", "enabled", "enabled-runtime") or
                (enabled.startswith("enabled") and not links)):
            raise Refused("Cannot restore exact unit state: " + unit)
        states[unit] = dict(active=active, enabled=enabled, sub=props["SubState"], links=links)
    return states


def retire_units(host, prefix, states):
    for unit, state in states.items():
        # Capture shutdown can already have stopped dependencies. Stop remaining jobs while
        # their definitions still exist. In particular, stopping bootstrap must not stop boot.
        if unit_links(prefix, unit) != state["links"]:
            raise Refused("Unit links changed: " + unit)
        host.systemctl("stop", "--job-mode=ignore-dependencies", unit, timeout=90)
        for relative in state["links"]:
            (Path(prefix) / relative).unlink()


def restore_links(prefix, states):
    for unit, state in states.items():
        current = unit_links(prefix, unit)
        for relative, target in state["links"].items():
            if current.get(relative) == target:
                continue
            path = Path(prefix) / relative
            if (str(Path(relative).parent.parent) not in LINK_DIRS or path.name != unit or
                    not path.parent.name.endswith(DEPENDENCIES) or path.parent.is_symlink()):
                raise Refused("Unsafe unit link: " + unit)
            path.parent.mkdir(mode=0o755, exist_ok=True)
            path.symlink_to(target)


def restore_activity(host, prefix, states):
    # Starting the old capture can activate its DNS timer, even when the timer was previously stopped.
    # Start owners first, then stop units that were originally inactive, and independently re-read all states.
    for desired in ("active", "inactive"):
        for unit in reversed(states):
            if states[unit]["active"] == desired and unit_state(host, unit).get("ActiveState") != desired:
                verb = "start" if desired == "active" else "stop"
                host.systemctl(verb, "--job-mode=ignore-dependencies", unit, timeout=90)
    if snapshot_units(host, prefix, states) != states:
        raise RuntimeError("Previous unit state was not restored")


def site_failures(host, plan, release, directory, since):
    if not plan.get("check"):
        return []
    try:
        code = host.check(plan["check"], plan.get("check_timeout", 600), pin(plan[release]), directory, since)
        return ["site-check:exit-" + str(code)] if code else []
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        return ["site-check:" + type(error).__name__]


def execute(directory, host, prefix="/", out=print, sleep=time.sleep):
    """Perform a staged upgrade; returns its final state."""
    plan = json.loads((directory / "plan.json").read_bytes())
    journal = Journal(directory, plan, out)
    try:
        new = read_tree(directory / "release", plan["new"])
        old = read_tree(directory / "backup", plan["old"])
    except (ValueError, OSError) as error:
        return journal.finish("refused", error=reason(error))
    workers = helpers(plan)
    try:
        with host.lock():
            try:
                if inst.installed_release(prefix)[0] != plan["old"]:
                    raise Refused("Installed release changed after staging")
                check_removed(host, plan)
                before = host.snapshot()
                failures = health(host, before["capture"], timeout=PRECHECK_SECONDS, settle=0, sleep=sleep)
                if failures:
                    raise Refused("The installed release is not healthy: " + ", ".join(failures))
                retired = snapshot_units(host, prefix, folded(plan))
                journal.step("checked", capture=before["capture"], retired=retired)
            except (Refused, ValueError, OSError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
                return journal.finish("refused", error=reason(error))
            try:
                if before["capture"]:
                    journal.step("stopping")
                    host.stop()
                if retired:
                    journal.step("retiring")
                    retire_units(host, prefix, retired)
                journal.step("replacing")
                inst.replace_release(prefix, *new, adopt=plan["old"])
                host.reload()
                for unit in retired:
                    state = unit_state(host, unit)
                    if (state.get("LoadState") != "not-found" or state.get("ActiveState") != "inactive" or
                            unit_links(prefix, unit)):
                        raise Unhealthy(["retired:" + unit])
                for action in workers:
                    journal.step("reapplying", worker=action)
                    host.run_installed(action)
                started = time.time()
                if before["capture"]:
                    journal.step("starting")
                    host.start()
                journal.step("verifying")
                failures = health(host, before["capture"], since=started, sleep=sleep)
                if not failures and plan.get("check"):
                    journal.step("site-check")
                    failures = site_failures(host, plan, "new", directory, started)
                if failures:
                    raise Unhealthy(failures)
                host.shield()
            except BaseException as error:
                return rollback(journal, host, prefix, plan, old, before["capture"], retired, error, sleep)
            return journal.finish("upgraded")
    except (Refused, Stopped, ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        # Raised before any change: the lock, the snapshot or a stop request.
        return journal.finish("refused", error=reason(error))


def recover(directory, host, prefix="/", out=print, sleep=time.sleep):
    """Restore the previous release after an upgrade service was interrupted (for example by a reboot)."""
    plan = json.loads((directory / "plan.json").read_bytes())
    journal = Journal(directory, plan, out)
    steps = journal.value.get("steps", [])
    checked = [row for row in steps if row["step"] == "checked"]
    if not checked or not any(row["step"] in ("stopping", "retiring", "replacing") for row in steps):
        # Nothing was changed before the interruption.
        return journal.finish("refused", error="Interrupted before any change")
    old = read_tree(directory / "backup", plan["old"])
    with host.lock():
        return rollback(journal, host, prefix, plan, old, checked[0]["capture"], checked[0].get("retired", {}),
                        RuntimeError("Upgrade service interrupted"), sleep)


def rollback(journal, host, prefix, plan, old, capture, retired, error, sleep):
    host.shield()
    journal.step("rolling-back", error=reason(error), failures=getattr(error, "failures", []))
    problems = []
    failures = []
    stopped = False
    try:
        host.stop()
        stopped = True
    except Exception as stop_error:
        problems.append("stop: " + reason(stop_error))
    try:
        inst.replace_release(prefix, *old, adopt=plan["new"])
        try:
            restore_links(prefix, retired)
        except (OSError, Refused) as link_error:
            failures.append("retired-links:" + reason(link_error))
        host.reload()
    except Exception as restore_error:
        return journal.finish("rollback_failed", error=reason(error), rollback=problems + ["restore: " + reason(restore_error)])
    if not stopped:
        # Unit definitions now match the loaded ones again, so the previous release can clean up.
        try:
            host.stop()
        except Exception as stop_error:
            problems.append("stop: " + reason(stop_error))
            failures.append("stop-previous")
    for action in helpers(plan):
        try:
            host.run_installed(action)
        except Exception as helper_error:
            problems.append(action + ": " + reason(helper_error))
            failures.append("worker:" + action)
    started = time.time()
    if capture:
        for attempt in range(1, START_ATTEMPTS + 1):
            try:
                started = time.time()
                journal.step("restarting-previous", attempt=attempt)
                host.start()
                break
            except Exception as start_error:
                problems.append("start: " + reason(start_error))
                with contextlib.suppress(Exception):
                    host.stop()
                if attempt < START_ATTEMPTS:
                    sleep(5)
        else:
            failures.append("start-previous")
    try:
        restore_activity(host, prefix, retired)
    except (OSError, RuntimeError, Refused, subprocess.SubprocessError) as restore_error:
        failures.append("retired-units:" + reason(restore_error))
    failures.extend(health(host, capture, since=started, sleep=sleep))
    if plan.get("check"):
        evidence = Path(tempfile.mkdtemp(dir=journal.path.parent, prefix=plan["id"] + "-rollback-"))
        journal.step("previous-site-check", evidence=evidence.name, since=started)
        failures.extend(site_failures(host, plan, "old", evidence, started))
    state = "rolled_back" if not failures else "rollback_failed"
    return journal.finish(state, error=reason(error), rollback=problems, failures=failures)


@contextlib.contextmanager
def upgrade_lock(state, blocking):
    fd = os.open(state / "upgrade.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except BlockingIOError as error:
            raise Refused("Another upgrade is running") from error
        yield
    finally:
        os.close(fd)


def latest(state=STATE):
    root = state / "upgrades"
    entries = sorted(path for path in root.iterdir() if path.is_dir()) if root.is_dir() else []
    return entries[-1] if entries else None


def status(directory):
    try:
        return json.loads((directory / "status.json").read_bytes())
    except FileNotFoundError:
        return {"id": directory.name, "state": "staged"}


def prune(root, keep=KEEP):
    entries = sorted(path for path in root.iterdir() if path.is_dir())
    for path in entries[:-keep]:
        if status(path)["state"] in FINAL:
            shutil.rmtree(path)


def prepare(host, prefix="/", source=inst.SOURCE, state=STATE, check=None, check_timeout=600, dry_run=False,
            smoke=None, origin=None):
    """Stage an upgrade from a checkout; returns (plan, directory or None)."""
    old_records, old_contents = inst.installed_release(prefix)
    sources, modes = checkout_release(source)
    new_records = inst.release_records(sources, modes)
    changes = summary(old_records, new_records)
    plan = {"old": old_records, "new": new_records, "changes": changes,
            "old_release": pin(old_records), "new_release": pin(new_records),
            "source": origin or {"type": "checkout", "path": str(source)}}
    if old_records == new_records:
        return dict(plan, unchanged=True), None
    check_removed(host, plan)
    if dry_run:
        return plan, None
    root = state / "upgrades"
    root.mkdir(mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)
    with upgrade_lock(state, blocking=False):
        if any(status(path)["state"] not in FINAL for path in root.iterdir() if path.is_dir()):
            raise Refused("An earlier upgrade has not finished; see tproxy upgrade --status")
        prune(root)
        plan["id"] = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:6]
        plan.update(check=check, check_timeout=check_timeout, created=round(time.time(), 3),
                    site_check="configured" if check else "none")
        directory = root / plan["id"]
        directory.mkdir(mode=0o700)
        old_modes = {name: record["mode"] for name, record in old_records.items() if name != inst.LINK}
        write_tree(directory / "release", sources, modes)
        write_tree(directory / "backup", old_contents, old_modes)
        # The service runs the manager that prepared the plan (an older target may not contain one).
        # It is copied from its own library, a checkout or the installed runtime alike.
        manager = {f"{inst.LIB}/{name}": inst._regular(inst.SOURCE / name, owned=False)[0] for name in MANAGER}
        write_tree(directory / "manager", manager, dict.fromkeys(manager, 0o644))
        (smoke or smoke_test)(directory / "release" / inst.LIB)
        save(directory / "plan.json", plan)
        return plan, directory


def smoke_test(library, device=Path("/etc/transparent-proxy/device.json")):
    """The staged release must pass its dependency check and render the installed device offline."""
    commands = [["doctor", "--dependencies-only"]]
    if device.exists():
        # The output can contain upstream credentials; it is discarded.
        commands.append(["render", "--config", str(device), "--format", "nft"])
    for command in commands:
        result = subprocess.run([PYTHON, "-B", str(library / "cli.py"), *command], capture_output=True,
                                timeout=60, env=ENV, cwd="/")
        if result.returncode:
            raise Refused("The new release failed: tproxy " + command[0])


def launch(directory):
    unit = "tproxy-upgrade-" + directory.name
    script = directory / "manager" / inst.LIB / "core/upgrade.py"
    subprocess.run(["/usr/bin/systemd-run", "--quiet", "--collect", "--unit=" + unit,
                    "--property=TimeoutStopSec=infinity", "--description=Transparent proxy in-place upgrade",
                    PYTHON, "-I", "-B", str(script), "run", directory.name],
                   check=True, capture_output=True, timeout=30, env=ENV)
    return unit


def running(unit):
    result = subprocess.run(["/usr/bin/systemctl", "is-active", unit], capture_output=True, text=True, timeout=10,
                            env=ENV)
    return result.stdout.strip() in ("active", "activating", "deactivating", "reloading")


def follow(directory, unit, timeout, out=print, alive=running, sleep=time.sleep):
    shown, deadline, gone = 0, time.monotonic() + timeout, 0
    while time.monotonic() < deadline:
        value = status(directory)
        for row in value.get("steps", [])[shown:]:
            out(json.dumps(row, sort_keys=True), flush=True)
        shown = len(value.get("steps", []))
        if value["state"] in FINAL:
            return value
        gone = 0 if alive(unit) else gone + 1
        if gone >= 3:
            return dict(value, state="interrupted")
        sleep(1)
    return status(directory)


def pending(state=STATE):
    """The latest upgrade that has not reached a final state, or None."""
    directory = latest(state)
    if directory is None or status(directory)["state"] in FINAL:
        return None
    return directory


SETTINGS = Path("/etc/transparent-proxy/upgrade.json")
DOWNLOADS = STATE / "downloads"


def settings(path=SETTINGS):
    """Host upgrade settings; {} when the file is absent."""
    from tproxy.config import Error, safe_file
    if not os.path.lexists(path):
        return {}
    try:
        safe_file(path, private=True)
        value = json.loads(Path(path).read_bytes())
    except (Error, ValueError, OSError) as error:
        raise Refused("Unsafe or invalid " + str(path) + ": " + reason(error)) from error
    if not isinstance(value, dict) or set(value) - {"repository", "check", "check_timeout"}:
        raise Refused("Unknown settings in " + str(path))
    check = value.get("check")
    if check is not None and (not isinstance(check, list) or not check or
                              not all(isinstance(arg, str) for arg in check) or not Path(check[0]).is_absolute()):
        raise Refused("upgrade.json check must be a list starting with an absolute command")
    timeout = value.get("check_timeout", 600)
    if type(timeout) is not int or not 10 <= timeout <= 3600:
        raise Refused("upgrade.json check_timeout must be 10 to 3600 seconds")
    if "repository" in value and not isinstance(value["repository"], str):
        raise Refused("upgrade.json repository must be OWNER/NAME")
    return value


def site_check(configured, check, skip, check_timeout):
    """The site check command and timeout for this run."""
    if check is not None:
        argv = shlex.split(check)
        if not argv or not Path(argv[0]).is_absolute():
            raise Refused("The site check needs an absolute command path")
        return argv, check_timeout or configured.get("check_timeout", 600)
    if skip:
        return None, None
    return configured.get("check"), check_timeout or configured.get("check_timeout", 600)


def command(source=None, version=None, check=None, skip_check=False, check_timeout=None,
            dry_run=False, show_status=False, recover_only=False, no_follow=False, out=print, download=None,
            settings_path=SETTINGS):
    """tproxy upgrade; returns the process exit code."""
    if os.geteuid() != 0:
        print("tproxy upgrade: run as root", file=sys.stderr)
        return 1
    if show_status:
        directory = latest()
        out(json.dumps(status(directory) if directory else {"state": "none"}, indent=2, sort_keys=True))
        return 0
    if recover_only:
        return recover_command()
    try:
        configured = settings(settings_path)
        argv, timeout = site_check(configured, check, skip_check, check_timeout)
        if pending():
            raise Refused("An earlier upgrade has not finished; see tproxy upgrade --status or --recover")
        if source is not None:
            source = Path(os.path.abspath(source))
            if not source.is_dir():
                raise Refused("The source needs a checkout directory")
            origin = {"type": "checkout", "path": str(source)}
        else:
            from core import release
            if "repository" not in configured:
                raise Refused("Set repository (OWNER/NAME) in " + str(settings_path) + " to install releases")
            source, origin = (download or release.download)(configured["repository"], version, DOWNLOADS)
        plan, directory = prepare(Host(), source=source, check=argv, check_timeout=timeout, dry_run=dry_run,
                                  origin=origin)
        if directory is not None and argv is None:
            plan["site_check"] = "skipped" if skip_check else "none"
            save(directory / "plan.json", plan)
    except (Refused, ValueError, OSError, SyntaxError, subprocess.SubprocessError) as error:
        print("tproxy upgrade: refused: " + reason(error), file=sys.stderr)
        return 1
    view = {key: plan[key] for key in ("changes", "old_release", "new_release", "source")}
    if directory is None:
        out(json.dumps(dict(view, unchanged=bool(plan.get("unchanged")), dry_run=dry_run), indent=2, sort_keys=True))
        return 0
    try:
        unit = launch(directory)
    except (OSError, subprocess.SubprocessError) as error:
        Journal(directory, plan, lambda *a, **k: None).finish(
            "refused", error="Upgrade service did not start: " + reason(error))
        print("tproxy upgrade: the upgrade service did not start", file=sys.stderr)
        return 1
    out(json.dumps(dict(view, id=plan["id"], unit=unit), indent=2, sort_keys=True), flush=True)
    if no_follow:
        return 0
    try:
        value = follow(directory, unit, 3600, out=out)
    except KeyboardInterrupt:
        print("The upgrade continues in " + unit + "; check it with tproxy upgrade --status", file=sys.stderr)
        return 130
    if value["state"] == "interrupted" and status(directory)["state"] == "staged":
        # The service exited before it took the lock: nothing was changed.
        value = Journal(directory, plan, lambda *a, **k: None).finish(
            "refused", error="Upgrade service exited before starting; see journalctl -u " + unit)
    release = value.get("new_release") if value["state"] == "upgraded" else value.get("old_release")
    out(json.dumps({"result": value["state"], "installed_release": release}, sort_keys=True))
    return 0 if value["state"] == "upgraded" else 1


def recover_command():
    directory = pending()
    if directory is None:
        print(json.dumps({"recovered": False, "reason": "no unfinished upgrade"}))
        return 0
    if running("tproxy-upgrade-" + directory.name):
        print("tproxy upgrade: the upgrade service is still running", file=sys.stderr)
        return 1
    with upgrade_lock(STATE, blocking=False):
        state = recover(directory, Host())
    return 0 if state == "rolled_back" else 1


def run(identifier):
    """The transient service body."""
    if os.geteuid() != 0 or not identifier.replace("-", "").isalnum():
        return 2
    directory = STATE / "upgrades" / identifier

    def stop(*_):
        # Raised once; the rollback that follows ignores further requests.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise Stopped("Stop requested")
    SERVICE["active"] = True
    signal.signal(signal.SIGTERM, stop)
    with upgrade_lock(STATE, blocking=True):
        state = execute(directory, Host())
    return 0 if state == "upgraded" else 1


if __name__ == "__main__":
    # Only the transient service enters here; operators use tproxy upgrade.
    if len(sys.argv) != 3 or sys.argv[1] != "run":
        sys.exit("Use tproxy upgrade")
    raise SystemExit(run(sys.argv[2]))
