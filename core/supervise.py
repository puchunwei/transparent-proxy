"""Capture supervisor for v2 trials.

Same contract as the legacy runtime supervisor: the lease is renewed only while the
backend listens and every local check passes, repeated local failures withdraw
capture, public checks are observed only, and a changed configuration withdraws
capture. A valid policy maintenance record tolerates a changed backend source and a
restarting core until it expires; the egress gate keeps blocking native traffic.
"""
import concurrent.futures
import json
import signal
import threading
import time

from tproxy.config import Error
from tproxy.health import notify, probe
from core.sidecars import Runner


def supervise(rt, scope="all", sidecars=lambda rt, stopped: []):
    stopped = threading.Event()

    def stop(*_):
        stopped.set()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    external, external_at, failures, notified, window = None, 0, 0, False, None
    with rt.lock(), concurrent.futures.ThreadPoolExecutor(max_workers=9) as pool:
        installed = False
        runner = None
        try:
            deadline = time.monotonic() + 10
            while not rt.listening(rt.c["listen_port"]):
                if stopped.is_set():
                    return
                if time.monotonic() >= deadline:
                    raise Error("Backend listener not ready; network unchanged")
                time.sleep(.1)
            if stopped.is_set():
                return
            rt.apply(scope)
            installed = True
            print(json.dumps({"event": "capture_started", "scope": scope, "lease_seconds": rt.c["lease_seconds"]}),
                  flush=True)
            runner = Runner(sidecars(rt, stopped), stopped)
            runner.start()
            while not stopped.is_set():
                cycle = time.monotonic()
                maintenance = rt.drift()
                if maintenance != window:
                    print(json.dumps({"event": "maintenance", "transaction": maintenance}), flush=True)
                    window = maintenance
                listening = rt.listening(rt.c["listen_port"])
                local = list(pool.map(lambda url: probe(rt.bin["curl"], url), rt.c["local_checks"]))
                if maintenance or (listening and all(row["ok"] for row in local)):
                    failures = 0
                    rt.renew()
                    if not notified and listening and runner.ready():
                        notify()
                        notified = True
                else:
                    failures += 1
                    print(json.dumps({"event": "local_health_failed", "count": failures, "listening": listening,
                                      "checks": local}), flush=True)
                    if failures >= rt.c["failure_threshold"]:
                        raise Error("Local health threshold reached; fail open")
                if external is not None and external.done():
                    print(json.dumps({"event": "public_health", "action": "observe", "checks": external.result()}),
                          flush=True)
                    external = None
                if rt.c["public_checks"] and external is None and cycle - external_at >= 60:
                    external = pool.submit(lambda: [probe(rt.bin["curl"], url, True) for url in rt.c["public_checks"]])
                    external_at = cycle
                stopped.wait(max(0, rt.c["interval_seconds"] - (time.monotonic() - cycle)))
        finally:
            stopped.set()
            if runner is not None:
                runner.join(30)
            # Withdraw routing before waiting for any still-running public diagnostic.
            if installed:
                rt.cleanup()
                print(json.dumps({"event": "capture_removed"}), flush=True)
