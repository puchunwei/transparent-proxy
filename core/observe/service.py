"""Collect bounded host verdict metadata and error categories from the core journal."""
import contextlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.config import validate_v2
from core.observe import events
from core.state import Trial
from tproxy.config import safe_file
from tproxy.health import notify

STATE = Path("/var/lib/transparent-proxy")
DIRECTORY = STATE / "events"
CORE_UNIT = "tproxy-core.service"


class JournalRecords:
    def __init__(self, store):
        self.store = store
        self.pending = b""
        self.discard = False

    def feed(self, data):
        # A long message is discarded through its newline, even across reads.
        for i, part in enumerate(data.split(b"\n")):
            if i:
                if self.pending and not self.discard:
                    self.record(self.pending)
                self.pending = b""
                self.discard = False
            if not self.discard:
                if len(self.pending) + len(part) <= 65536:
                    self.pending += part
                else:
                    self.pending = b""
                    self.discard = True

    def record(self, raw):
        try:
            row = json.loads(raw)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return
        if isinstance(row, dict) and row.get("_SYSTEMD_UNIT") == CORE_UNIT:
            event = events.proxy_failure(row, unit=CORE_UNIT)
            if event:
                self.store.append(event)


def current_host(value, namespace, started, now):
    stamp = value.get("timestamp")
    return (value.get("active") is True and value.get("sampled") is True
            and value.get("scope") == "host" and value.get("namespace") == namespace
            and type(stamp) in (float, int) and started <= stamp <= now and now - stamp < 90)


def require_logging():
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    ledger = Trial.live(STATE, None, boot)
    safe_file(ledger.path, private=True)
    record = ledger.read()
    if (not record or not ledger.current(record) or record["phase"] == "arming"
            or record["phase"] == "trial" and time.monotonic() >= record["deadline"]
            or not validate_v2(record["device"]).get("logging", {}).get("enabled")):
        raise RuntimeError("Logging requires current device authorization")


def stop_process(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.wait(timeout=8)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def run():
    require_logging()
    directory = DIRECTORY
    namespace = os.readlink("/proc/self/ns/net")
    started = time.time()
    host, proxy, gateway = (events.Store(directory, name) for name in ("host", "proxy", "gateway"))
    records = JournalRecords(proxy)
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    # Clear any stale positive status before creating this invocation's workers.
    host.status(dict(scope="host", active=False, namespace=namespace))
    proxy.status(dict(scope="proxy", active=False, namespace=namespace))
    try:
        with contextlib.ExitStack() as stack:
            host_process = subprocess.Popen(["/usr/bin/python3", "-B", str(Path(events.__file__).resolve()), "worker",
                                             "--directory", str(directory), "--scope", "host", "--bridges"])
            stack.callback(stop_process, host_process)
            journal = subprocess.Popen(["/usr/bin/journalctl", "--no-pager", "--follow", "-n", "0", "-o", "json",
                                        "-u", CORE_UNIT], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            stack.callback(journal.stdout.close)
            stack.callback(stop_process, journal)
            selector = stack.enter_context(selectors.DefaultSelector())
            selector.register(journal.stdout, selectors.EVENT_READ)
            notified = False
            heartbeat = 0
            while not stopping:
                if host_process.poll() is not None or journal.poll() is not None:
                    raise RuntimeError("Observation worker exited")
                for key, _ in selector.select(0.5):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        raise RuntimeError("Core journal closed")
                    records.feed(chunk)
                if time.monotonic() >= heartbeat:
                    value = json.loads((directory / "host-status.json").read_bytes())
                    healthy = current_host(value, namespace, started, time.time())
                    if notified and not healthy:
                        raise RuntimeError("Host observation heartbeat expired")
                    gateway.status(dict(scope="gateway", active=False, reason="scope-disabled"))
                    proxy.status(dict(scope="proxy", active=True, namespace=namespace, unit=CORE_UNIT))
                    if healthy and not notified:
                        notify()
                        notified = True
                    heartbeat = time.monotonic() + (15 if notified else 0.5)
    finally:
        for store in (host, proxy, gateway):
            store.status(dict(scope=store.scope, active=False, namespace=namespace))


if __name__ == "__main__":
    try:
        run()
    except Exception as error:
        print("Traffic logging failed: " + type(error).__name__, file=sys.stderr, flush=True)
        raise SystemExit(1)
