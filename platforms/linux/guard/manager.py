#!/usr/bin/env python3
"""Root-only Docker namespace supervisor. The independent host lock is a prerequisite.

This process never removes host or namespace fail-closed rules. Docker inspect is
used only in memory, and only Container's explicit metadata reaches status files.
Worker readiness proves only local listener/capture operation. No end-to-end egress
probe is implemented here; ready/e2e_ready remain false and egress is unverified.
Stopping capture leaves independent fail-closed guards in place, not restored egress.
"""
from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
import threading
import time


SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "TZ": "Asia/Singapore"}
NETNS = re.compile(r"net:\[([0-9]+)\]\Z")


class GuardError(Exception):
    """Contains a fixed stage identifier, never external command output."""


@dataclass(frozen=True)
class Identity:
    pid: int
    starttime: str
    namespace: str


@dataclass(frozen=True)
class Container:
    id: str
    name: str
    pid: int
    mode: str
    networks: tuple[tuple[str, bool], ...]
    network_ids: tuple[str, ...] = ()

    def metadata(self):
        return {"id": self.id, "name": self.name, "pid": self.pid,
                "mode": self.mode, "drivers": sorted({driver for driver, _ in self.networks})}


def trusted_path(path: Path, allow_root_owner_uid=0):
    """Strict root paths, with an explicit mapped-owner exception for '/' only.

    The local administrator is trusted. A mapped
    filesystem root may have the configured owner; no other directory or file
    inherits that exception, and writable components always fail.
    """
    if type(allow_root_owner_uid) is not int or not 0 <= allow_root_owner_uid < 2**32:
        raise GuardError("configuration")
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise GuardError("unsafe-path")
    for part in reversed([path, *path.parents]):
        info = os.lstat(part)
        root_exception = part == Path("/") and stat.S_ISDIR(info.st_mode) and info.st_uid == allow_root_owner_uid
        if (info.st_uid != 0 and not root_exception) or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise GuardError("unsafe-path")


def trusted_python(settings):
    """Pin the UID-mapped distro Python for the root-owner exception.

    The machine's distro binaries and stdlib are admin-owned. This narrowly
    approved interpreter exception does not relax our own source/state paths.
    The digest must come from the root-controlled settings file.
    """
    path = Path(settings["worker_python"])
    digest = settings.get("trusted_system_python_sha256")
    if str(path) == "/usr/bin/python3.11" and digest is not None:
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or
                not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or
                hashlib.sha256(path.read_bytes()).hexdigest() != digest):
            raise GuardError("system-python-integrity")
    else:
        trusted_path(path, settings.get("allow_root_owner_uid", 0))


def ensure_directory(path: Path, allow_root_owner_uid=0):
    if not path.exists():
        ensure_directory(path.parent, allow_root_owner_uid)
        path.mkdir(mode=0o700)
    trusted_path(path, allow_root_owner_uid)
    if not path.is_dir():
        raise GuardError("unsafe-path")


def atomic_json(path: Path, value):
    """Replace atomically; readers never see partial JSON or permissive files."""
    fd, temporary = tempfile.mkstemp(prefix=".manager-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def capture_tcp22_networks(value):
    # Validate before importing any configured worker library. The manager must
    # also remain runnable as a standalone guard/manager.py installation.
    if not isinstance(value, list) or len(value) > 128:
        raise GuardError('configuration')
    result = []
    for item in value:
        try:
            network = ipaddress.ip_network(item) if isinstance(item, str) else None
            if network is None or network.version != 4 or not network.subnet_of(ipaddress.ip_network('100.64.0.0/10')) or str(network) != item:
                raise ValueError()
        except (ValueError, TypeError):
            raise GuardError('configuration') from None
        if item not in result:
            result.append(item)
    return result


def load_settings(path):
    path = Path(path)
    # Read only a strict root-owned leaf; then validate ALL ancestors using the
    # root-only exception specified by that trusted config, never a file exception.
    if not path.is_absolute() or ".." in path.parts:
        raise GuardError("unsafe-path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode):
            raise GuardError("unsafe-path")
        raw = json.load(stream)
    defaults = dict(worker_python="/usr/bin/python3", library_dir="/usr/local/lib/transparent-proxy",
                    state_dir="/var/lib/transparent-proxy/guard", xray_binary="/usr/local/lib/transparent-proxy/bin/xray",
                    asset_dir="/usr/local/lib/transparent-proxy/assets", socks_port=10808, interval_seconds=2,
                    socks_address=None, host_lock=None, namespace_capture_tcp22_networks=[], shared_gateway=False, host_workloads=False)
    defaults["trusted_system_python_sha256"] = None
    defaults["allow_root_owner_uid"] = 0
    if not isinstance(raw, dict) or set(raw) - (set(defaults) | {"host_lock"}):
        raise GuardError("configuration")
    defaults.update({key: value for key, value in raw.items() if key in defaults})
    if type(defaults['shared_gateway']) is not bool:
        raise GuardError("configuration")
    if (type(defaults['host_workloads']) is not bool or
            defaults['host_workloads'] and (defaults['shared_gateway'] or
                not isinstance(defaults['host_lock'], dict) or
                defaults['host_lock'].get('docker_mode', 'transparent') != 'explicit')):
        raise GuardError("configuration")
    defaults['namespace_capture_tcp22_networks'] = capture_tcp22_networks(defaults['namespace_capture_tcp22_networks'])
    root_owner = defaults["allow_root_owner_uid"]
    trusted_path(path, root_owner)
    trusted_python(defaults)
    for key in ("library_dir", "xray_binary", "asset_dir"):
        trusted_path(Path(defaults[key]), root_owner)
    for relative in ("tproxy", "tproxy/__init__.py", "tproxy/namespace_guard.py"):
        trusted_path(Path(defaults["library_dir"]) / relative, root_owner)
    # Imports and assets must not introduce admin-writable descendants.
    for key in ("library_dir", "asset_dir"):
        for parent, directories, files in os.walk(defaults[key], followlinks=False):
            for name in directories + files:
                trusted_path(Path(parent) / name, root_owner)
    if type(defaults["socks_port"]) is not int or not 1 <= defaults["socks_port"] <= 65535:
        raise GuardError("configuration")
    if defaults["socks_address"] is not None:
        from bridge import endpoint
        defaults["socks_address"] = endpoint(defaults["socks_address"])
        if not isinstance(defaults["host_lock"],dict):raise GuardError("configuration")
    interval = defaults["interval_seconds"]
    if type(interval) not in (int, float) or not 0.1 <= interval <= 300:
        raise GuardError("configuration")
    ensure_directory(Path(defaults["state_dir"]), root_owner)
    return defaults


class System:
    @property
    def host_namespace(self):
        return os.readlink("/proc/1/ns/net")

    @staticmethod
    def command(argv):
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, text=True, timeout=20, check=True,
                                    env=SAFE_ENV)
            return result.stdout
        except (OSError, subprocess.SubprocessError):
            raise GuardError("command") from None

    def host_lock_ready(self):
        try:
            rows = json.loads(self.command(["/usr/sbin/nft", "-j", "list", "table", "inet", "ai_egress_lock"]))["nftables"]
            table = any(row.get("table", {}).get("name") == "ai_egress_lock" and
                        row["table"].get("family") == "inet" and
                        row["table"].get("comment") in (None, "ai-egress-lock:v1") for row in rows)
            marker = any(row.get("chain", {}).get("name") == "owner_ai_egress_lock" and
                         row["chain"].get("table") == "ai_egress_lock" and
                         row["chain"].get("family") == "inet" for row in rows)
            hooks = {row["chain"].get("hook") for row in rows if
                     row.get("chain", {}).get("table") == "ai_egress_lock" and
                     row["chain"].get("family") == "inet" and row["chain"].get("type") == "filter"}
            return table and marker and {"output", "forward", "postrouting"} <= hooks
        except (GuardError, ValueError, KeyError, TypeError):
            return False

    def containers(self):
        ids = self.command(["/usr/bin/docker", "ps", "--quiet", "--no-trunc"]).split()
        if not ids:
            return []
        # Full inspect remains local memory only. Never print its output or errors.
        rows = json.loads(self.command(["/usr/bin/docker", "inspect", *ids]))
        cache = {}
        containers = []
        for row in rows:
            state = row.get("State", {})
            if not state.get("Running") or type(state.get("Pid")) is not int or state["Pid"] <= 0:
                continue
            networks = []
            network_ids = []
            for name, network in row.get("NetworkSettings", {}).get("Networks", {}).items():
                network_id = network.get("NetworkID") or name
                if network_id not in cache:
                    info = json.loads(self.command(["/usr/bin/docker", "network", "inspect", network_id]))[0]
                    cache[network_id] = (str(info.get("Driver", "unknown")), bool(info.get("Internal", True)))
                networks.append(cache[network_id])
                network_ids.append(str(network_id))
            containers.append(Container(str(row["Id"]), str(row["Name"]).lstrip("/"), state["Pid"],
                                        str(row.get("HostConfig", {}).get("NetworkMode", "")), tuple(networks), tuple(network_ids)))
        return containers

    @staticmethod
    def identity(pid):
        try:
            # comm may contain spaces and closing parentheses; field 22 is starttime.
            before = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
            namespace = os.readlink(f"/proc/{pid}/ns/net")
            after = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
            if before != after or not NETNS.fullmatch(namespace):
                raise GuardError("identity")
            return Identity(pid, before, namespace)
        except (OSError, IndexError, ValueError):
            raise GuardError("identity") from None

    @contextlib.contextmanager
    def namespace(self, identity):
        if self.identity(identity.pid) != identity:
            raise GuardError("identity")
        fd = os.open(f"/proc/{identity.pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        try:
            if (f"net:[{os.fstat(fd).st_ino}]" != identity.namespace or
                    self.identity(identity.pid) != identity):
                raise GuardError("identity")
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def gateway(fd):
        try:
            result = subprocess.run(["/usr/bin/nsenter", f"--net=/proc/self/fd/{fd}", "--",
                                     "/usr/sbin/ip", "-j", "-4", "route", "show", "default"],
                                    pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, text=True, timeout=10, check=True, env=SAFE_ENV)
            routes = json.loads(result.stdout)
            gateways = {str(ipaddress.IPv4Address(route["gateway"])) for route in routes if route.get("gateway")}
            if not gateways:
                return None
            if len(gateways) != 1:
                raise GuardError("gateway")
            return gateways.pop()
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError):
            raise GuardError("gateway") from None

    @staticmethod
    def spawn(fd, config, settings):
        environment = dict(SAFE_ENV, PYTHONPATH=settings["library_dir"], PYTHONNOUSERSITE="1",
                           PYTHONDONTWRITEBYTECODE="1")
        return subprocess.Popen(["/usr/bin/nsenter", f"--net=/proc/self/fd/{fd}", "--",
                                 settings["worker_python"], "-m", "tproxy.namespace_guard", "--config", str(config)],
                                pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, env=environment, cwd=settings["library_dir"])


def terminate(child):
    if child.poll() is None:
        try:
            child.terminate()
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
        except ProcessLookupError:
            pass


class Manager:
    """Reconcile snapshots; only the main entry point accepts external settings."""
    def __init__(self, settings, system=None):
        self.settings = settings
        self.system = system or System()
        self.state = Path(settings["state_dir"])
        self.workers = {}
        self.networks = {}
        self.network_ids = {}
        self.rows = []
        self.bridge_snapshot = None

    def _check(self, identity):
        if self.system.identity(identity.pid) != identity:
            raise GuardError("identity")

    def _start(self, identity):
        with self.system.namespace(identity) as fd:
            gateway = self.system.gateway(fd)
            self._check(identity)
            if gateway is None:
                raise GuardError("no-default-gateway")
            gateway = str(ipaddress.IPv4Address(gateway))
            number = NETNS.fullmatch(identity.namespace).group(1)
            directory = self.state / "namespaces" / number
            # State was validated at startup. Validate every existing child before
            # touching it too, rather than chmod-following an existing symlink.
            for part in (directory.parent, directory):
                if not part.exists() and not part.is_symlink():
                    part.mkdir(mode=0o700)
                info = os.lstat(part)
                if (info.st_uid != os.geteuid() or info.st_mode & 0o077 or
                        not stat.S_ISDIR(info.st_mode)):
                    raise GuardError("unsafe-path")
            config = dict(expected_netns=identity.namespace, gateway=self.settings.get("socks_address") or gateway, state_dir=str(directory),
                          xray_binary=self.settings["xray_binary"], asset_dir=self.settings["asset_dir"],
                          socks_port=self.settings["socks_port"], listen_port=12446,
                          capture_tcp22_networks=self.settings.get("namespace_capture_tcp22_networks", []),
                          capture_mark=0x7401, bypass_mark=0x7402, lease_seconds=60, interval_seconds=5,
                          allow_root_owner_uid=self.settings.get("allow_root_owner_uid", 0))
            config_path = directory / "worker.json"
            atomic_json(config_path, config)
            (directory / "worker-status.json").unlink(missing_ok=True)
            self._check(identity)
            child = self.system.spawn(fd, config_path, self.settings)
            try:
                self._check(identity)
            except Exception:
                terminate(child)
                raise
            self.workers[identity.namespace] = child

    def _read_worker(self, namespace, child):
        result = dict(ready=False, local_ready=False, capture_active=False, pid=child.pid, error_stage="worker-starting")
        if child.poll() is not None:
            result["error_stage"] = "worker-exited"
            return result
        number = NETNS.fullmatch(namespace).group(1)
        try:
            path = self.state / "namespaces" / number / "worker-status.json"
            # The containing directory is root-only; O_NOFOLLOW also rejects a leaf symlink.
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "r", encoding="utf-8") as stream:
                info = os.fstat(stream.fileno())
                if info.st_uid != os.geteuid() or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
                    result["error_stage"] = "worker-status-permissions"
                    return result
                if time.time() - info.st_mtime > 15:
                    result["error_stage"] = "worker-status-stale"
                    return result
                value = json.loads(stream.read(16385))
            if value.get("namespace") != namespace or value.get("pid") != child.pid:
                return result
            capture = value.get("capture_active") is True
            result.update(local_ready=value.get("ready") is True and capture, capture_active=capture)
            # Worker exception text is never persisted. Only a bounded stage identifier.
            stage = value.get("error_stage")
            result["error_stage"] = stage if isinstance(stage, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", stage) else None
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        return result

    def _write(self, stage=None):
        for row in self.rows:
            row.update(ready=False, e2e_ready=False, egress_state="unverified",
                       readiness_scope="local-listener-and-capture-only")
            row.setdefault("local_ready", False)
        atomic_json(self.state / "manager-status.json",
                    dict(pid=os.getpid(), updated_at=int(time.time()), error_stage=stage,
                         namespaces=self.rows))

    def tick(self):
        groups = {}
        errors = []
        rejected_networks = set()
        if not self.system.host_lock_ready():
            for child in self.workers.values():
                terminate(child)
            self.workers.clear()
            self.networks.clear()
            self.network_ids.clear()
            for row in self.rows:
                row.update(ready=False, local_ready=False, capture_active=False, error_stage="host-lock")
            self._write("host-lock")
            return
        try:
            if self.settings.get("socks_address"):
                import bridge
                import host_lock
                registrations = bridge.discover(self.system,self.settings["socks_address"])
                rejected_networks = getattr(registrations,"rejected",set())
                if registrations != self.bridge_snapshot:
                    policy=dict(self.settings["host_lock"],socks_address=self.settings["socks_address"],
                                socks_port=self.settings["socks_port"],docker_bridges=registrations)
                    host_lock.apply(policy)
                    self.bridge_snapshot=registrations
            containers = self.system.containers()
            for container in containers:
                try:
                    identity = self.system.identity(container.pid)
                    groups.setdefault(identity.namespace, []).append((container, identity))
                except (GuardError, OSError, KeyError):
                    errors.append(dict(namespace=None, members=[container.metadata()], ready=False,
                                       capture_active=False, error_stage="identity"))
        except Exception:
            for child in self.workers.values():
                terminate(child)
            self.workers.clear()
            self.networks.clear()
            self.network_ids.clear()
            for row in self.rows:
                row.update(ready=False, local_ready=False, capture_active=False, error_stage="docker-inventory")
            self._write("docker-inventory")
            return
        for namespace in list(self.workers):
            if namespace not in groups:
                terminate(self.workers.pop(namespace))
                self.networks.pop(namespace, None)
        for namespace in list(self.network_ids):
            if namespace not in groups:self.network_ids.pop(namespace,None)
        self.rows = errors
        for namespace, members in sorted(groups.items()):
            row = dict(namespace=namespace, members=[container.metadata() for container, _ in members],
                       ready=False, capture_active=False, error_stage=None)
            networks = [network for container, _ in members for network in container.networks]
            if networks:
                self.networks[namespace] = networks
            elif namespace in self.workers:
                # Docker's container:owner sidecars can have no own Networks;
                # surviving members keep the already classified namespace alive.
                networks = self.networks.get(namespace, [])
            network_ids = {network_id for container,_ in members for network_id in container.network_ids}
            if network_ids:self.network_ids[namespace]=network_ids
            else:network_ids=self.network_ids.get(namespace,set())
            if namespace == self.system.host_namespace:
                row["error_stage"] = "host-managed"
            elif network_ids & rejected_networks:
                row["error_stage"] = "unsupported-network"
            elif any(driver != "bridge" for driver, _ in networks):
                row["error_stage"] = "unsupported-driver"
            elif not networks:
                row["error_stage"] = "unknown-network"
            elif all(internal for _, internal in networks):
                row["error_stage"] = "internal-only"
            if row["error_stage"]:
                if namespace in self.workers:
                    terminate(self.workers.pop(namespace))
            else:
                try:
                    if namespace in self.workers and self.workers[namespace].poll() is not None:
                        terminate(self.workers.pop(namespace))
                    if namespace not in self.workers:
                        self._start(members[0][1])
                    row.update(self._read_worker(namespace, self.workers[namespace]))
                except GuardError as error:
                    row["error_stage"] = str(error)
                except Exception:
                    row["error_stage"] = "worker-launch"
            self.rows.append(row)
        self._write()

    def stop(self):
        for child in self.workers.values():
            terminate(child)
        self.workers.clear()
        self.networks.clear()
        self.network_ids.clear()
        for row in self.rows:
            row.update(ready=False, local_ready=False, capture_active=False, error_stage="manager-stopped")
        self._write("manager-stopped")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        parser.exit(1, "manager: root-required\n")
    manager = None
    lock_fd = None
    try:
        settings = load_settings(args.config)
        trusted_path(Path(__file__), settings["allow_root_owner_uid"])
        lock_fd = os.open(Path(settings["state_dir"]) / "manager.lock",
                          os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        if os.fstat(lock_fd).st_uid != 0:
            raise GuardError("unsafe-path")
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        manager = Manager(settings)
        stopped = threading.Event()
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, lambda *_: stopped.set())
        while not stopped.is_set():
            manager.tick()
            stopped.wait(settings["interval_seconds"])
        return 0
    except Exception:
        # No exception text: subprocess errors or settings can carry credentials.
        print("manager: initialization-or-runtime-failed", file=__import__("sys").stderr)
        return 1
    finally:
        if manager is not None:
            manager.stop()
        if lock_fd is not None:
            os.close(lock_fd)


if __name__ == "__main__":
    raise SystemExit(main())
