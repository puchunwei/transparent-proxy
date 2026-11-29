"""Capture-scoped DNS, audit and observation workers."""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

from core import audit, dns
from core.observe.service import CORE_UNIT, current_host
from tproxy.config import Error
from tproxy.runtime import atomic, owns

DIVERT = "tproxy_divert"


class Sidecar:
    interval = 60
    retry = 2
    required = False

    def __init__(self, rt, owner, stopped, log=print):
        self.rt, self.owner, self.stopped, self.log = rt, owner, stopped, log
        self.ready = threading.Event()
        self.previous = None

    def result(self, ok, message=None, **details):
        atomic(self.rt.state / (self.name + ".json"),
               dict(details, at=time.time(), ok=ok, generation=self.owner["token"], **self.rt.identity))
        if message and self.previous != message:
            self.log(message, flush=True)
        self.previous = message
        if ok:
            self.ready.set()
        else:
            self.ready.clear()
        return ok

    def close(self):
        pass


class DnsLease(Sidecar):
    name = "dns-lease"
    interval = retry = dns.LEASE_INTERVAL_SECONDS
    required = True

    def step(self):
        # All queries share a deadline, including TCP reads and configured probes.
        device = self.rt.device["dns"]
        checks = dns.lease_failures(device, lambda port: self.rt.listening(port, timeout=.5),
                                    dns.bounded_queries(2))
        if self.stopped.is_set():
            return False
        if checks:
            return self.result(False, "unhealthy; DNS lease expires: " + ", ".join(checks), failures=checks)
        token = self.owner["token"]
        if (json.loads(self.rt.owner.read_bytes()) != self.owner
                or not owns(self.rt.divert(timeout=.75), token)):
            raise Error("DNS table ownership changed")
        # The empty owner marker must still exist when nft commits the set update.
        commands = f"flush chain ip {DIVERT} owner_{token}\n" + dns.lease_commands(DIVERT, device["lease_resolvers"])
        if self.stopped.is_set():
            return False
        self.rt.cmd("nft", "-f", "-", data=commands, timeout=.75)
        return self.result(True, "DNS lease enabled")


class DnsHealth(Sidecar):
    name = "dns-health"

    def step(self):
        leased = self.rt.dns_leased(self.owner)
        warnings = dns.health_warnings(self.rt.device["dns"], leased, dns.bounded_queries(15))
        return self.result(not warnings, "<4>DNS_DEGRADED " + ", ".join(warnings) if warnings
                           else "host DNS capture OK", warnings=warnings)


class EgressAudit(Sidecar):
    name = "audit"
    interval = retry = audit.AUDIT_INTERVAL

    def step(self):
        row = audit.sample(self.rt.device["audit"], self.rt.bin["curl"])
        ok = row.pop("ok")
        row.pop("at")
        return self.result(ok, "egress audit OK" if ok else "<4>EGRESS_AUDIT_FAILED " + json.dumps(row), **row)


class EventLog(Sidecar):
    name = "logging"
    interval = retry = 1
    required = True
    argv = ["/usr/bin/python3", "-B", str(Path(__file__).resolve().parent / "observe/service.py")]

    def __init__(self, *args):
        super().__init__(*args)
        self.child = None

    def healthy(self):
        directory = self.rt.state / "events"
        try:
            host, proxy = [json.loads((directory / (name + "-status.json")).read_bytes()) for name in ("host", "proxy")]
        except (FileNotFoundError, ValueError):
            return False
        now, namespace = time.time(), self.owner["netns"]
        stamp = proxy.get("timestamp")
        return (current_host(host, namespace, self.started, now) and proxy.get("scope") == "proxy"
                and proxy.get("active") is True and proxy.get("namespace") == namespace
                and proxy.get("unit") == CORE_UNIT and type(stamp) in (int, float)
                and self.started <= stamp <= now and now - stamp < 45)

    def step(self):
        if self.stopped.is_set():
            return False
        if self.child is None:
            self.started, self.deadline = time.time(), time.monotonic() + 18
            if sys.platform == "linux":
                # Adopt grandchildren if the logger dies before it can reap them.
                import ctypes
                if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0):
                    raise OSError(ctypes.get_errno(), "Cannot supervise logger descendants")
            # Only the capture supervisor may notify systemd of readiness.
            env = {k: v for k, v in os.environ.items() if k != "NOTIFY_SOCKET"}
            env["TPROXY_CAPTURE_GENERATION"] = self.owner["token"]
            self.child = subprocess.Popen(self.argv, start_new_session=True, env=env)
        if self.child.poll() is not None:
            self.close()
            raise Error("Logger exited")
        ok = self.healthy()
        if not ok and (self.ready.is_set() or time.monotonic() > self.deadline):
            self.close()
            raise Error("Logger heartbeat unavailable")
        return self.result(ok, "event logging ready" if ok else "event logging starting", pid=self.child.pid)

    def close(self):
        child = self.child
        if child is None:
            return
        # The leader normally reaps both workers and their nft monitor on TERM.
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                pass
        # A killed leader can leave workers behind. Terminate its process group
        # and verify it disappeared before allowing a replacement to publish.
        for sig, grace in ((signal.SIGTERM, 6), (signal.SIGKILL, 2)):
            try:
                os.killpg(child.pid, sig)
            except ProcessLookupError:
                break
            deadline = time.monotonic() + grace
            while time.monotonic() < deadline:
                if child.poll() is not None:
                    try:
                        while os.waitpid(-child.pid, os.WNOHANG)[0]:
                            pass
                    except ChildProcessError:
                        pass
                try:
                    os.killpg(child.pid, 0)
                except ProcessLookupError:
                    break
                except PermissionError:
                    # On Darwin this can be transient while launchd reaps an orphan.
                    if sys.platform != "darwin":
                        raise
                time.sleep(.05)
            else:
                continue
            break
        else:
            raise Error("Logger process group still present")
        child.wait(timeout=1)
        self.child = None


def configured(rt, stopped):
    types = []
    if "dns" in rt.device:
        types += [DnsLease, DnsHealth]
    if "audit" in rt.device:
        types.append(EgressAudit)
    if rt.device.get("logging", {}).get("enabled"):
        types.append(EventLog)
    if not types:
        return []
    owner = json.loads(rt.owner.read_bytes())
    if (owner.get("pid") != os.getpid() or any(owner.get(k) != v for k, v in rt.identity.items())
            or not re.fullmatch("[0-9a-f]{32}", owner["token"])):
        raise Error("Capture ownership changed before starting helpers")
    return [cls(rt, owner, stopped) for cls in types]


def logger_identity(pid, parent, proc=Path("/proc")):
    if type(pid) is not int or pid <= 1 or type(parent) is not int or parent <= 1:
        return False
    directory = proc / str(pid)
    fields = (directory / "stat").read_text().rsplit(") ", 1)[-1].split()
    argv = (directory / "cmdline").read_bytes().split(b"\0")
    return (len(fields) >= 4 and fields[0] != "Z" and fields[1:4] == [str(parent), str(pid), str(pid)]
            and argv == [os.fsencode(a) for a in EventLog.argv] + [b""])


def health_failures(rt, generation, since=None, now=None):
    """Check this capture's configured helpers for upgrade or rollback acceptance."""
    limits = {}
    if "dns" in rt.device:
        limits.update({"dns-lease": dns.LEASE_ELEMENT_SECONDS, "dns-health": 150})
    if "audit" in rt.device:
        limits["audit"] = 150
    if rt.device.get("logging", {}).get("enabled"):
        limits["logging"] = 7
    if not limits:
        return []
    if now is None:
        now = time.time()
    owner = json.loads(rt.owner.read_bytes())
    if owner.get("token") != generation or any(owner.get(k) != v for k, v in rt.identity.items()):
        return list(limits)
    failures = []
    for name, seconds in limits.items():
        try:
            row = json.loads((rt.state / (name + ".json")).read_bytes())
            stamp = row["at"]
            healthy = (type(stamp) in (int, float) and 0 <= now - stamp < seconds
                       and (since is None or stamp >= since) and row["ok"] is True
                       and row["generation"] == generation and all(row.get(k) == v for k, v in rt.identity.items()))
            if healthy and name == "logging":
                healthy = logger_identity(row.get("pid"), owner.get("pid"))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            healthy = False
        if not healthy:
            failures.append(name)
    return failures


class Runner:
    def __init__(self, helpers, stopped):
        self.helpers, self.stopped, self.threads = helpers, stopped, []
        self.close_failed = threading.Event()

    def run(self, helper):
        try:
            while not self.stopped.is_set():
                try:
                    ok = helper.step()
                except Exception as error:
                    helper.ready.clear()
                    try:
                        helper.result(False, f"sidecar_failed {helper.name} {type(error).__name__}",
                                      error=type(error).__name__)
                    except OSError as write_error:
                        helper.log(f"sidecar status unavailable: {type(write_error).__name__}", flush=True)
                    ok = False
                self.stopped.wait(helper.interval if ok else helper.retry)
        finally:
            try:
                helper.close()
            except Exception as error:
                helper.log(f"sidecar stop failed: {helper.name} {type(error).__name__}", flush=True)
                self.close_failed.set()
            helper.result(False, stopped=True)

    def start(self):
        for helper in self.helpers:
            thread = threading.Thread(target=self.run, args=(helper,), name=helper.name)
            thread.start()
            self.threads.append(thread)

    def ready(self):
        return all(helper.ready.is_set() for helper in self.helpers if helper.required)

    def join(self, timeout):
        deadline = time.monotonic() + timeout
        for thread in self.threads:
            thread.join(max(0, deadline - time.monotonic()))
        if any(t.is_alive() for t in self.threads) or self.close_failed.is_set():
            raise Error("Capture helpers did not stop cleanly")
