"""Durable startup, egress gate policy and the Docker explicit network.

Durable intent reuses the guard's lifecycle record (bootstrap.py, activation.py). It
can only be enabled from a committed trial on the current boot, and it pins the device
that trial verified: at startup a changed device file refuses capture instead of
starting an untested configuration.

The gate mirrors the legacy order: with durable capture enabled the full egress lock
is applied before Docker starts; with it disabled only the protected-network lock of
explicit Docker mode remains; otherwise no lock is installed.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "platforms" / "linux" / "guard"
ETC = Path("/etc/transparent-proxy")
LIFECYCLE = ETC / "lifecycle.json"
ACTIVATION = ETC / "activation.json"
DURABLE = ETC / "durable.json"
SETTINGS = ETC / "settings.json"
PYTHON = "/usr/bin/python3"


def root_owner():
    """The guard accepts '/' owned by root or by the one mapped owner it knows; pass what this host has."""
    owner = os.stat("/").st_uid
    return owner if owner in (0, 505) else 0


def guard():
    if str(GUARD) not in sys.path:
        sys.path.insert(0, str(GUARD))
    import activation
    import bootstrap
    return bootstrap, activation


def digest(data):
    return hashlib.sha256(data).hexdigest()


def enabled(lifecycle=LIFECYCLE):
    if not os.path.lexists(lifecycle):
        return False
    bootstrap, _ = guard()
    try:
        return bootstrap.load_lifecycle(lifecycle, root_owner())["enabled"]
    except FileNotFoundError:
        return False


def pinned(durable=DURABLE):
    try:
        value = json.loads(Path(durable).read_bytes())
    except FileNotFoundError:
        return None
    if (not isinstance(value, dict) or set(value) != {"version", "device_sha256"} or value["version"] != 1
            or not isinstance(value["device_sha256"], str) or len(value["device_sha256"]) != 64):
        raise ValueError("Invalid durable record")
    return value["device_sha256"]


def write_private(path, value):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix="." + path.name + "-")
    try:
        with os.fdopen(fd, "w") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(value, stream)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def record_enable(device_bytes, lifecycle=LIFECYCLE, activation=ACTIVATION, durable=DURABLE):
    bootstrap, _ = guard()
    # Pin first: an interrupted enable never leaves an unpinned durable intent.
    write_private(durable, {"version": 1, "device_sha256": digest(device_bytes)})
    bootstrap.set_enabled(lifecycle, activation, True, root_owner())


def record_disable(lifecycle=LIFECYCLE, activation=ACTIVATION, durable=DURABLE):
    bootstrap, _ = guard()
    # Disabling is published before the pin is removed, so recovery never re-enables.
    bootstrap.set_enabled(lifecycle, activation, False, root_owner())
    Path(durable).unlink(missing_ok=True)


def startup_allowed(device_bytes, lifecycle=LIFECYCLE, activation=ACTIVATION, durable=DURABLE):
    """Raise unless durable intent is on, the device is the pinned one and this runtime is authorized."""
    _, active = guard()
    if not enabled(lifecycle):
        return False
    if pinned(durable) != digest(device_bytes):
        raise ValueError("The device changed since durable capture was enabled; run a trial and enable again")
    active.check(activation, allow_root_owner_uid=root_owner())
    return True


def prepare(lifecycle=LIFECYCLE, activation=ACTIVATION):
    """Authorize this boot, PID 1 and network namespace when durable intent is on."""
    bootstrap, _ = guard()
    return bootstrap.prepare(lifecycle, activation, root_owner())


def settings(path=SETTINGS):
    try:
        value = json.loads(Path(path).read_bytes())
    except FileNotFoundError:
        return None
    if not isinstance(value, dict) or not isinstance(value.get("host_lock"), dict):
        raise ValueError("Invalid gate settings")
    return value


def explicit(value):
    mode = value.get("host_lock", {}).get("docker_mode", "transparent")
    if mode not in ("legacy", "transparent", "explicit"):
        raise ValueError("Unknown Docker mode")
    return mode == "explicit"


def gate_mode(value, durable_enabled):
    """full, protected or None for the given settings and durable intent."""
    if value is None:
        return None
    if durable_enabled:
        return "full"
    return "protected" if explicit(value) else None


def host_lock(action, protected=False, path=SETTINGS, run=subprocess.run):
    argv = [PYTHON, "-B", str(GUARD / "host_lock.py"), "--config", str(path)]
    argv += (["--protected-only"] if protected else []) + [action]
    result = run(argv, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError("Egress gate " + action + " failed")
    return result


def apply_gate(durable_enabled, path=SETTINGS, run=subprocess.run, remove=False):
    """Bring the egress lock to the mode the durable intent requires; returns the mode."""
    mode = gate_mode(settings(path), durable_enabled)
    if mode == "full":
        host_lock("apply", path=path, run=run)
    elif mode == "protected":
        host_lock("apply", protected=True, path=path, run=run)
    elif remove and settings(path) is not None:
        host_lock("remove", path=path, run=run)
    return mode


def ensure_network(path=SETTINGS, run=subprocess.run):
    """Create or verify the owned Docker explicit proxy network; None outside explicit mode."""
    value = settings(path)
    if value is None or not explicit(value):
        return None
    result = run([PYTHON, "-B", str(GUARD / "docker_network.py"), "ensure", "--config", str(path)],
                 capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError("Docker explicit network unavailable")
    return json.loads(result.stdout or "{}")
