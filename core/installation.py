"""Install the public runtime into an existing Linux filesystem prefix."""
import argparse
import contextlib
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile


SOURCE = Path(__file__).absolute().parents[1]
LIB = "usr/local/lib/transparent-proxy"
LINK = "usr/local/bin/tproxy"
LINK_TARGET = "../lib/transparent-proxy/cli.py"
MANIFEST = "var/lib/transparent-proxy/install-manifest.json"
CONFIG = "etc/transparent-proxy/device.json"
GATE_SETTINGS = "etc/transparent-proxy/settings.json"
GATE_DEFAULT = {"host_lock": {"proxy_ips": [], "proxy_port": 0}}
PRODUCT = "transparent-proxy"
MODULES = (
    "core/rules.py",
    "cli.py", "core/__init__.py", "core/config.py", "core/audit.py", "core/dns.py", "core/lifecycle.py", "core/migrate.py", "core/policy.py", "core/state.py",
    "core/supervise.py", "core/sidecars.py", "core/worker.py", "core/installation.py", "platforms/__init__.py",
    "core/observe/events.py", "core/observe/service.py",
    "platforms/linux/__init__.py", "platforms/linux/controller.py",
    "platforms/linux/render_nft.py", "platforms/linux/policy_dns.py",
    "platforms/linux/guard/activation.py", "platforms/linux/guard/bootstrap.py",
    "platforms/linux/guard/bridge.py", "platforms/linux/guard/docker_network.py",
    "platforms/linux/guard/host_lock.py", "platforms/linux/guard/manager.py",
    "platforms/linux/guard/recovery.py",
    "tproxy/__init__.py", "tproxy/config.py", "tproxy/runtime.py",
    "tproxy/health.py", "tproxy/doctor.py", "tproxy/observe.py",
    "tproxy/namespace_guard.py", "tproxy/service.py", "core/upgrade.py", "core/release.py",
)
UNITS = ("tproxy.service", "tproxy-core.service", "tproxy-gate.service",
         "tproxy-network.service", "tproxy-boot.service")
LEGACY_UNITS = (
    "transparent-proxy.service", "transparent-proxy-xray.service", "transparent-proxy-dns.service",
    "transparent-proxy-dns-health.service", "transparent-proxy-dns-health.timer",
    "transparent-proxy-gate.service", "transparent-proxy-audit.service",
    "transparent-proxy-logs.service", "transparent-proxy-observe.service",
    "docker.service.d/90-transparent-proxy-gate.conf",
)
# Orders Docker after the egress gate; a site that needs a hard dependency adds its own Requires drop-in.
DROPINS = ("docker.service.d/50-tproxy-gate.conf",)
FILES = {**{f"{LIB}/{m}": m for m in MODULES},
         **{f"etc/systemd/system/{u}": f"systemd/{u}" for u in UNITS + DROPINS}}
# Names any release of this product may install; an in-place upgrade accepts a prior release
# whose file set differs from this one only within these names.
INSTALLABLE = re.compile(re.escape(LIB) + r"/(?:[a-z0-9_]+/)*[a-z0-9_]+\.py|etc/systemd/system/(?:"
                         r"tproxy[a-z0-9-]*\.(?:service|timer)|[a-z0-9-]+\.service\.d/[0-9]{2}-tproxy[a-z0-9-]*\.conf)")


class InstallationError(ValueError):
    pass


def _present(path):
    return os.path.lexists(path)


def _owners():
    return {0, os.geteuid(), os.stat("/").st_uid}


def _directory(path):
    info = path.lstat()
    # The owner of '/' (a container's mapped user on some hosts) is trusted like root for directories.
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in _owners() or
            info.st_mode & 0o022):
        raise InstallationError("Unsafe installation directory")


def _walk_failure(error):
    raise error


def _check_library(root, allowed):
    library = _path(root, LIB)
    if not _present(library):
        return
    _directory(library)
    for directory, directories, files in os.walk(library, followlinks=False, onerror=_walk_failure):
        for name in directories:
            _directory(Path(directory) / name)
        if any(str((Path(directory) / name).relative_to(root)) not in allowed for name in files):
            raise InstallationError("Runtime directory contains unmanaged files")


@contextlib.contextmanager
def _lock(prefix):
    prefix = Path(prefix)
    if not prefix.is_absolute() or ".." in prefix.parts or prefix.resolve(strict=True) != prefix:
        raise InstallationError("Prefix must be an existing absolute directory without symlinks")
    for ancestor in reversed(prefix.parents):
        info = ancestor.lstat()
        if (info.st_uid not in _owners() or
                (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
            raise InstallationError("Unsafe installation prefix ancestor")
    _directory(prefix)
    if prefix == Path("/") and os.geteuid() != 0:
        raise InstallationError("System installation requires root")
    fd = os.open(prefix, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield prefix
    finally:
        os.close(fd)


def _path(root, name):
    path = root / name
    for parent in reversed(path.parents):
        if parent.is_relative_to(root) and _present(parent):
            _directory(parent)
    return path


def _parents(root, path, created):
    for parent in reversed(path.parents):
        if parent.is_relative_to(root) and not _present(parent):
            parent.mkdir(mode=0o755)
            created.append(parent)


def _ancestors(names):
    return {parent.as_posix() for name in names for parent in Path(name).parents
            if parent != Path(".")}


def _record_directories(root, manifest, created):
    names = set(manifest.get("directories", ()))
    names.update(path.relative_to(root).as_posix() for path in created)
    manifest["directories"] = sorted(names, key=lambda name: (-name.count("/"), name))


def _regular(path, *, owned):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or (owned and (
                info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o022)):
            raise InstallationError("Unsafe installed file")
        data = f.read()
    return data, stat.S_IMODE(info.st_mode)


def _record(data, mode):
    return {"sha256": hashlib.sha256(data).hexdigest(), "mode": mode}


SYSTEM_ROOT = Path("/")


def _identity(root):
    info = root.stat()
    return {"uid": os.geteuid(), "device": info.st_dev, "inode": info.st_ino}


def _identity_state(stored, root):
    current = _identity(root)
    if stored == current:
        return "current"
    if root != SYSTEM_ROOT or not isinstance(stored, dict):
        return None
    hostname = os.uname().nodename
    remounted = (stored.keys() == current.keys() and type(stored["device"]) is int
                 and stored["device"] >= 0 and stored["uid"] == current["uid"]
                 and stored["inode"] == current["inode"])
    if not remounted and stored != {"uid": current["uid"], "hostname": hostname}:
        return None
    # Bind root recovery to a previously pinned configuration for this platform hostname.
    try:
        device, device_mode = _regular(_path(root, CONFIG), owned=True)
        durable, pin_mode = _regular(_path(root, "etc/transparent-proxy/durable.json"), owned=True)
        if (device_mode == pin_mode == 0o600 and json.loads(device)["expect"]["hostname"] == hostname
                and json.loads(durable) == {"version": 1, "device_sha256": hashlib.sha256(device).hexdigest()}):
            return "stale"
    except (OSError, KeyError, TypeError, ValueError):
        pass
    return None


def _release_names(files):
    return (files.get(LINK) == {"target": LINK_TARGET} and f"{LIB}/cli.py" in files and
            all(isinstance(name, str) and INSTALLABLE.fullmatch(name) for name in files if name != LINK))


def _load(root, release=False):
    path = _path(root, MANIFEST)
    if not _present(path):
        return None
    if path.is_symlink():
        raise InstallationError("Manifest is a symlink")
    raw, mode = _regular(path, owned=True)
    state = None
    try:
        m = json.loads(raw)
        state = _identity_state(m.get("identity"), root)
        valid = (mode == 0o600 and set(m) - {"directories"} == {"schema", "product", "identity", "files", "config"} and
                 m["schema"] == 1 and m["product"] == PRODUCT and state is not None and
                 isinstance(m["files"], dict) and (set(m["files"]) in (set(), set(FILES) | {LINK}) or
                                                   release and _release_names(m["files"])) and
                 isinstance(m["config"], dict) and not set(m["config"]) - {CONFIG, GATE_SETTINGS})
    except (TypeError, ValueError, KeyError):
        valid = False
    if not valid:
        raise InstallationError("Foreign or invalid installation manifest")
    directories = m.get("directories", [])
    allowed = _ancestors([MANIFEST, *m["files"], *m["config"]])
    if (not isinstance(directories, list) or
            any(not isinstance(name, str) or name not in allowed for name in directories) or
            len(set(directories)) != len(directories) or
            directories != sorted(directories, key=lambda name: -name.count("/"))):
        raise InstallationError("Invalid directory inventory")
    if state == "stale":
        if not m["files"] or not _release_names(m["files"]):
            raise InstallationError("Complete installed release required for identity recovery")
        # replace_release may tolerate a partial transaction only after ownership is established.
        _check_library(root, m["files"])
        _verify(root, m["files"])
        m["identity"] = _identity(root)
        m["identity_state"] = state
    return m


MANIFEST_KEYS = ("schema", "product", "identity", "files", "config", "directories")


def _save(root, m):
    # _load annotates the manifest it returns; never let a derived key reach the
    # file, or the next load would reject its own manifest as foreign.
    m = {k: v for k, v in m.items() if k in MANIFEST_KEYS}
    path = root / MANIFEST
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tproxy-manifest-")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            json.dump(m, f, sort_keys=True, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _verify(root, files):
    for name, expected in files.items():
        path = _path(root, name)
        if not _present(path):
            raise InstallationError("Owned file is missing")
        if name == LINK:
            if (not path.is_symlink() or path.lstat().st_uid != os.geteuid() or
                    os.readlink(path) != LINK_TARGET or expected != {"target": LINK_TARGET}):
                raise InstallationError("Foreign launcher")
        elif path.is_symlink() or _record(*_regular(path, owned=True)) != expected:
            raise InstallationError("Owned file was modified")


def verify_install(prefix="/"):
    # Any hash-verified release may run; install and uninstall still require this release's file set.
    with _lock(prefix) as root:
        manifest = _load(root, release=True)
        if not manifest or not manifest["files"]:
            raise InstallationError("Installed runtime required")
        _check_library(root, manifest["files"])
        _verify(root, manifest["files"])
        if manifest.pop("identity_state", None) == "stale":
            _save(root, manifest)
        return True


def _dependencies(root):
    if sys.version_info < (3, 10) or platform.system() != "Linux":
        raise InstallationError("Linux and Python 3.10 or newer are required")
    for directory in ("etc/systemd/system", "run/systemd/system", "usr/local/lib/systemd/system",
                      "usr/lib/systemd/system", "lib/systemd/system"):
        # On merged-usr distributions /lib is the package manager's alias for /usr/lib.
        if directory.startswith("lib/") and (root / "lib").is_symlink():
            if os.readlink(root / "lib") not in ("usr/lib", "/usr/lib"):
                raise InstallationError("Unrecognized system library directory")
            continue
        if any(_present(_path(root, f"{directory}/{unit}")) for unit in LEGACY_UNITS):
            raise InstallationError("Conflicting legacy service")


def _doctor(root):
    result = subprocess.run([sys.executable, "-B", str(root / LIB / "cli.py"),
                             "--prefix", str(root), "doctor", "--dependencies-only"], timeout=30, capture_output=True,
                            cwd=root, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    if result.returncode:
        raise InstallationError("Installed doctor failed")


def install(prefix="/", dry_run=False):
    with _lock(prefix) as root:
        _dependencies(root)
        prior = _load(root)
        _check_library(root, prior["files"] if prior else {})
        if prior:
            _verify(root, prior["files"])
        sources = {}
        records = {LINK: {"target": LINK_TARGET}}
        for name, source in FILES.items():
            data, _ = _regular(SOURCE / source, owned=False)
            sources[name] = data
            records[name] = _record(data, 0o755 if source == "cli.py" else 0o644)
        if prior and prior["files"]:
            if prior["files"] != records:
                raise InstallationError("Installed release differs; replace it with tproxy upgrade")
            return {"installed": True, "changed": False, "dry_run": dry_run}
        for name in records:
            if _present(_path(root, name)):
                raise InstallationError("Unmanaged destination already exists")
        manifest = {"schema": 1, "product": PRODUCT, "identity": _identity(root), "files": records,
                    "config": prior["config"] if prior else {},
                    "directories": prior.get("directories", []) if prior else []}
        if not dry_run:
            written, created = [], []
            try:
                for name, data in sources.items():
                    path = root / name
                    _parents(root, path, created)
                    with path.open("xb") as stream:
                        written.append(path)
                        stream.write(data)
                        os.fchmod(stream.fileno(), records[name]["mode"])
                _parents(root, root / LINK, created)
                (root / LINK).symlink_to(LINK_TARGET)
                written.append(root / LINK)
                _parents(root, root / MANIFEST, created)
                _doctor(root)
                _record_directories(root, manifest, created)
                _save(root, manifest)
            except BaseException:
                for path in reversed(written):
                    path.unlink()
                for directory in reversed(created):
                    directory.rmdir()
                raise
        return {"installed": not dry_run, "changed": True, "dry_run": dry_run, "files": sorted(records)}


def release_records(sources, modes):
    """Manifest records for a release given its installed names, contents and modes."""
    return {LINK: {"target": LINK_TARGET}, **{name: _record(data, modes[name]) for name, data in sources.items()}}


def installed_release(prefix="/"):
    """The verified file records and contents of the installed release."""
    with _lock(prefix) as root:
        m = _load(root, release=True)
        if not m or not m["files"]:
            raise InstallationError("Installed runtime required")
        _check_library(root, m["files"])
        _verify(root, m["files"])
        contents = {name: _regular(root / name, owned=True) for name in m["files"] if name != LINK}
        return m["files"], {name: data for name, (data, _) in contents.items()}


def _replace_file(root, name, data, mode, created):
    path = _path(root, name)
    _parents(root, path, created)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tproxy-upgrade-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def replace_release(prefix, sources, modes, adopt=None):
    """Converge the installed runtime to the given files in place and record them in the manifest.

    Each file is replaced atomically and the manifest is saved last. The operation is idempotent,
    so it also restores a backup after an interrupted replacement: adopt lists the records of the
    release being replaced, whose files may already be present. Any other content is refused.
    """
    records = release_records(sources, modes)
    if not _release_names(records):
        raise InstallationError("Unsupported release file set")
    with _lock(prefix) as root:
        _dependencies(root)
        m = _load(root, release=True)
        if not m or not m["files"]:
            raise InstallationError("Installed runtime required")
        known = {**(adopt or {}), **m["files"]}
        _check_library(root, set(known) | set(records))
        _verify(root, {LINK: m["files"][LINK]})
        for name in set(known) | set(records):
            if name == LINK:
                continue
            path = _path(root, name)
            if not _present(path):
                continue
            if path.is_symlink():
                raise InstallationError("Owned file was modified")
            present = _record(*_regular(path, owned=True))
            allowed = [r[name] for r in (m["files"], adopt or {}, records) if name in r]
            if name not in m["files"] and name not in (adopt or {}):
                raise InstallationError("Unmanaged destination already exists")
            if present not in allowed:
                raise InstallationError("Owned file was modified")
        created = []
        changed = sorted(name for name in records if name != LINK and
                         (not _present(root / name) or _record(*_regular(root / name, owned=True)) != records[name]))
        for name in changed:
            _replace_file(root, name, sources[name], modes[name], created)
        removed = sorted(name for name in known if name not in records and _present(root / name))
        for name in removed:
            (root / name).unlink()
        allowed = _ancestors([MANIFEST, *records, *m["config"]])
        stale = [name for name in m.get("directories", []) if name not in allowed]
        for name in stale:
            with contextlib.suppress(OSError):
                (root / name).rmdir()
        manifest = {**m, "identity": _identity(root), "files": records,
                    "directories": [name for name in m.get("directories", []) if name in allowed]}
        _record_directories(root, manifest, created)
        if manifest != m:
            _save(root, manifest)
        _check_library(root, records)
        _verify(root, records)
        return {"changed": changed, "removed": removed}


def _write_new_config(path, data, mode, written):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    written.append(path)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)


def register_config(prefix, relative_path, *, create=None, gate=False):
    if str(relative_path) != CONFIG:
        raise InstallationError("Unsupported configuration path")
    with _lock(prefix) as root:
        m = _load(root)
        if (not m and not (gate and create is not None)) or (m and not m["files"]):
            raise InstallationError("Installation manifest required")
        path = _path(root, CONFIG)
        if path.is_symlink():
            raise InstallationError("Configuration is a symlink")
        create_gate = False
        if gate:
            settings = _path(root, GATE_SETTINGS)
            create_gate = not _present(settings)
            if not create_gate:
                data, mode = _regular(settings, owned=True)
                if mode != 0o644 or json.dumps(json.loads(data), sort_keys=True) != json.dumps(GATE_DEFAULT, sort_keys=True):
                    raise InstallationError("Existing gate configuration differs")
        created = []
        written = []
        try:
            if create is not None:
                _parents(root, path, created)
                _write_new_config(path, create, 0o600, written)
            if create_gate:
                data = (json.dumps(GATE_DEFAULT) + "\n").encode("ascii")
                _write_new_config(settings, data, 0o644, written)
            if m:
                for name in [CONFIG] + ([GATE_SETTINGS] if create_gate else []):
                    record = _record(*_regular(root / name, owned=True))
                    if name in m["config"] and m["config"][name] != record:
                        raise InstallationError("Configuration registration differs")
                    m["config"][name] = record
                _record_directories(root, m, created)
                _save(root, m)
        except BaseException:
            for new_path in reversed(written):
                new_path.unlink()
            for directory in reversed(created):
                directory.rmdir()
            raise


def _require_units_stopped():
    for unit in UNITS:
        result = subprocess.run(["/usr/bin/systemctl", "show", unit, "--property=ActiveState", "--value"],
                                timeout=10, capture_output=True, text=True,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        if result.returncode or result.stdout.strip() not in ("inactive", "failed"):
            raise InstallationError("Unit not verifiably stopped; run tproxy off before uninstalling")


@contextlib.contextmanager
def _inactive(root):
    # The trial holds operator.lock across package verification and authorization publication.
    state = (root / MANIFEST).parent
    fd = None
    try:
        lock = state / "operator.lock"
        if _present(lock):
            fd = os.open(lock, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise InstallationError("Unsafe operator lock")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise InstallationError("Operator transaction in progress") from error
        if any(_present(state / n) for n in ("trial-authorization.json", "ownership.json")):
            raise InstallationError("Run tproxy off and verify ownership before uninstalling")
        lifecycle = root / "etc/transparent-proxy/lifecycle.json"
        if _present(lifecycle):
            try:
                durable = json.loads(_regular(lifecycle, owned=False)[0]).get("enabled") is not False
            except (ValueError, AttributeError):
                durable = True
            if durable:
                raise InstallationError("Durable capture is enabled; run tproxy disable before uninstalling")
        if root == Path("/"):
            _require_units_stopped()
        yield
    finally:
        if fd is not None:
            os.close(fd)


def uninstall(prefix="/", purge=False, dry_run=False):
    with _lock(prefix) as root, contextlib.ExitStack() as scope:
        m = _load(root)
        if not m:
            return {"changed": False, "dry_run": dry_run, "retained_directories": []}
        if m["files"]:
            scope.enter_context(_inactive(root))
        remove = {**m["files"], **(m["config"] if purge else {})}
        _verify(root, remove)
        retained = []
        directories = m.get("directories", [])
        for name in directories:
            path = _path(root, name)
            if _present(path):
                _directory(path)
        if not dry_run and (remove or not m["config"]):
            # Stage each removal on its own filesystem until the manifest update commits.
            staged = []
            try:
                for name in remove:
                    path = root / name
                    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tproxy-remove-")
                    os.close(fd)
                    try:
                        os.replace(path, tmp)
                    except BaseException:
                        Path(tmp).unlink()
                        raise
                    staged.append((path, tmp))
                if m["config"] and not purge:
                    keep = _ancestors([MANIFEST, *m["config"]])
                    _save(root, {**m, "files": {}, "directories": [n for n in directories if n in keep]})
                else:
                    (root / MANIFEST).unlink()
            except BaseException:
                for path, tmp in reversed(staged):
                    os.replace(tmp, path)
                raise
            for _, tmp in staged:
                Path(tmp).unlink()
            for name in directories:
                path = _path(root, name)
                try:
                    path.rmdir()
                except OSError as error:
                    if error.errno not in (errno.ENOTEMPTY, errno.EEXIST, errno.ENOENT):
                        raise
                    retained.append(name)
        return {"changed": bool(remove), "dry_run": dry_run, "files": sorted(remove),
                "retained_directories": retained}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--prefix", default="/")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        print(json.dumps(install(args.prefix, args.dry_run), sort_keys=True))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Installation failed: {error}\n")
