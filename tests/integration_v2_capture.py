#!/usr/bin/env python3
"""Real-kernel check of the v2 capture path inside throwaway namespaces.

Launch from the host as an ordinary user; no sudo is involved:

    unshare --user --map-root-user --net --mount \
        python3 -I -B tests/integration_v2_capture.py \
        --host-netns "$(readlink /proc/self/ns/net)" \
        --host-mntns "$(readlink /proc/self/ns/mnt)" --xray /path/to/xray

The unprivileged user namespace has no authority over the host network. The script
refuses to continue unless its network and mount namespaces differ from the host's and
start empty. It mounts a private tmpfs on /tmp, connects a nested service namespace
over a veth pair and drives core.worker.Capture: the same nft rules, policy routing and
direct Xray backend that `tproxy up` installs. The file-ownership check (safe_file) is
replaced because a user namespace shows the host's root as an unmapped owner; unit
tests cover that check. Systemd binaries are pointed at /bin/false.

Checks for the default identifiers and for a custom set: TCP and UDP capture, UDP
replies from the original destination, private destinations left alone, lease expiry,
renewal and exact cleanup.

The captured service uses 11.0.0.0/24 because it lies outside the capture's exclusion
list. Some container hosts redirect traffic for other public ranges, including the
benchmark and documentation ranges, even from nested network namespaces.
"""
import argparse
import ctypes
import json
import os
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IP, NFT, SS = "/usr/sbin/ip", "/usr/sbin/nft", "/usr/sbin/ss"
SERVICE, PRIVATE = "11.0.0.2", "10.99.0.2"
CLIENT, CLIENT_PRIVATE = "11.0.0.1/24", "10.99.0.1/24"
TCP_PORT, UDP_PORT = 18080, 18081
PROFILES = {
    "default": {},
    "custom": {"mark": "0x7201", "bypass_mark": "0x7202", "tproxy_mark": "0x7203", "dns_ct_mark": "0x729d",
               "tproxy_port": 12356, "route_table": 20601, "rule_priority": 20602},
}


def fail(message):
    print(json.dumps({"result": "refused", "reason": message}), flush=True)
    raise SystemExit(3)


def run(*argv, check=True):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    if check and result.returncode:
        raise RuntimeError(f"{Path(argv[0]).name} {' '.join(argv[1:3])} failed: {result.stderr.strip()[:200]}")
    return result.stdout


def die_with_parent():
    ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG


def fresh_namespace(host_netns, host_mntns):
    if not host_netns or not host_mntns:
        fail("host namespace identities are required")
    if os.geteuid() != 0:
        fail("root inside the test namespaces is required")
    if os.readlink("/proc/self/ns/net") == host_netns:
        fail("refusing to run in the host network namespace")
    if os.readlink("/proc/self/ns/mnt") == host_mntns:
        fail("refusing to run in the host mount namespace")
    if [link["ifname"] for link in json.loads(run(IP, "-j", "link", "show"))] != ["lo"]:
        fail("network namespace is not fresh")
    if run(NFT, "list", "ruleset").strip():
        fail("nft ruleset is not empty")
    if {rule["priority"] for rule in json.loads(run(IP, "-j", "rule", "show"))} != {0, 32766, 32767}:
        fail("policy routing is not at its defaults")


def serve(parent_netns):
    """Nested namespace: answer with the peer address the service observes."""
    if os.readlink("/proc/self/ns/net") == parent_netns:
        fail("service must run in its own network namespace")
    deadline = time.monotonic() + 10
    while "vb" not in [link["ifname"] for link in json.loads(run(IP, "-j", "link", "show"))]:
        if time.monotonic() > deadline:
            fail("veth peer did not arrive")
        time.sleep(.05)
    for address in (SERVICE + "/24", PRIVATE + "/24"):
        run(IP, "addr", "add", address, "dev", "vb")
    run(IP, "link", "set", "vb", "up")
    run(IP, "link", "set", "lo", "up")

    class TCP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.recv(64)
            self.request.sendall(f"{self.client_address[0]}:{self.client_address[1]}".encode())

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request[1].sendto(f"{self.client_address[0]}:{self.client_address[1]}".encode(), self.client_address)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    servers = [socketserver.ThreadingTCPServer(("0.0.0.0", TCP_PORT), TCP),
               socketserver.ThreadingUDPServer(("0.0.0.0", UDP_PORT), UDP)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print("ready", flush=True)
    signal.sigwait({signal.SIGTERM})


def tcp_path(address):
    with socket.create_connection((address, TCP_PORT), timeout=3) as stream:
        local = stream.getsockname()[1]
        stream.sendall(b"hello")
        seen = stream.recv(64).decode()
    return "proxied" if int(seen.rsplit(":", 1)[1]) != local else "direct"


def udp_path(address):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
        datagram.settimeout(3)
        datagram.bind(("0.0.0.0", 0))
        local = datagram.getsockname()[1]
        datagram.sendto(b"hello", (address, UDP_PORT))
        data, peer = datagram.recvfrom(64)
    if peer != (address, UDP_PORT):
        raise AssertionError("UDP reply did not come from the original destination")
    return "proxied" if int(data.decode().rsplit(":", 1)[1]) != local else "direct"


def expect(label, address, wanted):
    observed = {"tcp": tcp_path(address), "udp": udp_path(address)}
    ok = observed == {"tcp": wanted, "udp": wanted}
    print(json.dumps({"check": label, "destination": "service" if address == SERVICE else "private",
                      "observed": observed, "ok": ok}), flush=True)
    if not ok:
        raise AssertionError(label)


def wait_listening(port, xray):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if xray.poll() is not None:
            raise AssertionError("Xray exited early")
        listening = {flag for flag in ("-lnt", "-lnu") if f"127.0.0.1:{port} " in run(SS, "-H", flag)}
        if listening == {"-lnt", "-lnu"}:
            return
        time.sleep(.1)
    raise AssertionError("Xray did not listen on TCP and UDP")


def clean_namespace(label):
    leftovers = {"nft": bool(run(NFT, "list", "ruleset").strip()),
                 "rules": sorted({rule["priority"] for rule in json.loads(run(IP, "-j", "rule", "show"))} - {0, 32766, 32767})}
    print(json.dumps({"check": label, "leftovers": leftovers, "ok": leftovers == {"nft": False, "rules": []}}), flush=True)
    if leftovers != {"nft": False, "rules": []}:
        raise AssertionError(label)


def profile(name, overrides, xray_binary):
    from core import worker
    from core.config import validate_v2
    work = Path("/tmp") / ("run-" + name)
    work.mkdir(mode=0o700)
    device = {"schema_version": 2, "backend": "direct"}
    if overrides:
        device["capture"] = dict(overrides, lease_seconds=15)
    else:
        device["capture"] = {"lease_seconds": 15}
    descriptor = os.open(work / "device.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(device, stream)
    worker.DEVICE, worker.STATE = work / "device.json", work / "state"
    worker.safe_file = lambda path, private=False: None
    capture = validate_v2(device)["capture"]
    rt = worker.Capture(device)
    rt.secure = False
    rt.bin.update({"systemctl": "/bin/false", "systemd-run": "/bin/false"})
    rt.directory()
    rt.prepare_direct()
    log = open(work / "xray.log", "w")
    xray = subprocess.Popen([xray_binary, "run", "-config", str(rt.state / "runtime.json")], stdout=log,
                            stderr=subprocess.STDOUT, env={"PATH": "/usr/bin:/bin"}, preexec_fn=die_with_parent)
    try:
        wait_listening(capture["tproxy_port"], xray)
        rt.apply("all")
        status = rt.status()
        routed = rt.owned_rules()
        identifiers = {"table": rt.c["route_table"], "priority": rt.c["rule_priority"],
                       "mark": hex(rt.c["capture_mark"]), "port": rt.c["listen_port"]}
        wanted = {"table": capture["route_table"], "priority": capture["rule_priority"],
                  "mark": capture["mark"], "port": capture["tproxy_port"]}
        ok = status["capture_active"] and len(routed) == 1 and rt.rule_matches(routed[0]) and identifiers == wanted
        print(json.dumps({"check": name + ": applied", "identifiers": identifiers, "ok": ok}), flush=True)
        if not ok:
            raise AssertionError(name + ": applied")
        expect(name + ": captured", SERVICE, "proxied")
        expect(name + ": private destination untouched", PRIVATE, "direct")
        time.sleep(capture["lease_seconds"] + 3)
        expect(name + ": lease expired", SERVICE, "direct")
        rt.renew()
        expect(name + ": lease renewed", SERVICE, "proxied")
        rt.cleanup()
        expect(name + ": after cleanup", SERVICE, "direct")
        clean_namespace(name + ": namespace clean")
    except BaseException:
        log.flush()
        tail = (work / "xray.log").read_text(errors="replace").splitlines()[-5:]
        print(json.dumps({"xray_log_tail": tail}), flush=True)
        if (work / "state" / "ownership.json").exists():
            try:
                rt.cleanup()
            except Exception:
                pass
        raise
    finally:
        xray.terminate()
        try:
            xray.wait(5)
        except subprocess.TimeoutExpired:
            xray.kill()
        log.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host-netns")
    parser.add_argument("--host-mntns")
    parser.add_argument("--xray")
    parser.add_argument("--serve-for")
    args = parser.parse_args()
    if args.serve_for:
        serve(args.serve_for)
        return
    fresh_namespace(args.host_netns, args.host_mntns)
    if not args.xray or not os.path.isabs(args.xray) or not os.access(args.xray, os.X_OK):
        fail("an absolute, executable Xray path is required")
    run("/usr/bin/mount", "--make-rprivate", "/")
    run("/usr/bin/mount", "-t", "tmpfs", "-o", "mode=0755,size=32m", "tproxy-v2-test", "/tmp")
    sys.path.insert(0, str(ROOT))
    uid_map = Path("/proc/self/uid_map").read_text().split()
    print(json.dumps({"namespace": "ready", "unprivileged": uid_map[:3] != ["0", "0", "4294967295"]}), flush=True)

    own_netns = os.readlink("/proc/self/ns/net")
    service = subprocess.Popen(["/usr/bin/unshare", "--net", sys.executable, "-I", "-B", __file__,
                                "--serve-for", own_netns], stdout=subprocess.PIPE, text=True,
                               preexec_fn=die_with_parent)
    try:
        run(IP, "link", "set", "lo", "up")
        run(IP, "link", "add", "va", "type", "veth", "peer", "name", "vb")
        run(IP, "link", "set", "vb", "netns", str(service.pid))
        for address in (CLIENT, CLIENT_PRIVATE):
            run(IP, "addr", "add", address, "dev", "va")
        run(IP, "link", "set", "va", "up")
        if service.stdout.readline().strip() != "ready":
            raise AssertionError("service namespace did not start")
        expect("baseline", SERVICE, "direct")
        for name, overrides in PROFILES.items():
            profile(name, overrides, args.xray)
        print(json.dumps({"result": "pass"}), flush=True)
    finally:
        service.terminate()
        try:
            service.wait(5)
        except subprocess.TimeoutExpired:
            service.kill()


if __name__ == "__main__":
    main()
