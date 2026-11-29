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
renewal and exact cleanup. With --assets it also checks split host DNS with both
fallbacks: the real lease checks, diversion of system DNS to the core (proved because a
non-local name no longer gets the internal resolver's fixed answer), local names still
answered, behavior while the lease is absent and cleanup of the DNS table.

The captured service uses 11.0.0.0/24 because it lies outside the capture's exclusion
list. Some container hosts redirect traffic for other public ranges, including the
benchmark and documentation ranges, even from nested network namespaces.
"""
import argparse
import contextlib
import ctypes
import json
import os
import signal
import socket
import socketserver
import struct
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
# The synthetic internal resolver answers every A query with this address.
RESOLVER_ANSWER = "10.99.0.77"
# A container network behind the test host, masqueraded like a Docker bridge.
BRIDGE, CONTAINER = "172.31.0.1/24", "172.31.0.2/24"
# Names the resolver maps to the captured service: the FakeDNS target and an excluded host.
SERVICE_NAMES = ("web.example.com", "excluded.example.test")
PROXY_PORT = 1080
LOCAL_NAME, OTHER_NAME = "host.svc.example.test", "other.example.com"
PROFILES = {
    "default": {},
    "custom": {"mark": "0x7201", "bypass_mark": "0x7202", "tproxy_mark": "0x7203", "dns_ct_mark": "0x729d",
               "tproxy_port": 12356, "route_table": 20601, "rule_priority": 20602},
}


def fail(message):
    print(json.dumps({"result": "refused", "reason": message}), flush=True)
    raise SystemExit(3)


def run(*argv, check=True, data=None):
    result = subprocess.run(argv, input=data, capture_output=True, text=True, timeout=10)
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


def serve(parent_netns, proxy_xray=None):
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

    def answer(query):
        # Echo the question and return one A record with RESOLVER_ANSWER.
        end = 12
        while query[end]:
            end += query[end] + 1
        question = query[12:end + 5]
        labels, index = [], 12
        while query[index]:
            labels.append(query[index + 1:index + 1 + query[index]].decode("ascii", "replace"))
            index += query[index] + 1
        address = SERVICE if ".".join(labels).lower() in SERVICE_NAMES else RESOLVER_ANSWER
        record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(address)
        return query[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0) + question + record

    class DNSUDP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request[1].sendto(answer(self.request[0]), self.client_address)

    class DNSTCP(socketserver.BaseRequestHandler):
        def handle(self):
            length, = struct.unpack("!H", self.request.recv(2))
            data = b""
            while len(data) < length:
                data += self.request.recv(length - len(data))
            reply = answer(data)
            self.request.sendall(struct.pack("!H", len(reply)) + reply)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    servers = [socketserver.ThreadingTCPServer(("0.0.0.0", TCP_PORT), TCP),
               socketserver.ThreadingUDPServer(("0.0.0.0", UDP_PORT), UDP),
               socketserver.ThreadingTCPServer((PRIVATE, 53), DNSTCP),
               socketserver.ThreadingUDPServer((PRIVATE, 53), DNSUDP)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    if proxy_xray:
        config = Path("/tmp/service-proxy.json")
        config.write_text(json.dumps({"log": {"loglevel": "warning"}, "inbounds": [
            {"listen": PRIVATE, "port": PROXY_PORT, "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [{"protocol": "freedom"}]}))
        subprocess.Popen([proxy_xray, "run", "-config", str(config)], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, preexec_fn=die_with_parent)
        deadline = time.monotonic() + 10
        while f"{PRIVATE}:{PROXY_PORT} " not in run(SS, "-H", "-lnt"):
            if time.monotonic() > deadline:
                fail("service proxy did not start")
            time.sleep(.1)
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


def resolve(name, timeout=2.0):
    from core.dns import dns_query
    try:
        return dns_query(PRIVATE, 53, name, "udp", timeout)
    except OSError:
        return None


def dns_profile(fallback, xray_binary, assets):
    from core import dns, worker
    label = "dns " + fallback
    work = Path("/tmp") / ("run-dns-" + fallback)
    work.mkdir(mode=0o700)
    device = {"schema_version": 2, "backend": "direct", "capture": {"lease_seconds": 15},
              "dns": {"internal_resolvers": [PRIVATE], "lease_resolvers": [PRIVATE], "mode": "split",
                      "fallback": fallback, "public_resolver": "1.1.1.1",
                      "local_domains": ["domain:svc.example.test"], "sources": [CLIENT_PRIVATE.split("/")[0]]}}
    descriptor = os.open(work / "device.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(device, stream)
    worker.DEVICE, worker.STATE = work / "device.json", work / "state"
    worker.safe_file = lambda path, private=False: None
    rt = worker.Capture(device)
    rt.secure = False
    rt.bin.update({"systemctl": "/bin/false", "systemd-run": "/bin/false"})
    rt.directory()
    rt.prepare_direct()
    port = rt.device["dns"]["port"]
    log = open(work / "xray.log", "w")
    xray = subprocess.Popen([xray_binary, "run", "-config", str(rt.state / "runtime.json")], stdout=log,
                            stderr=subprocess.STDOUT, env={"PATH": "/usr/bin:/bin", "XRAY_LOCATION_ASSET": assets},
                            preexec_fn=die_with_parent)

    def check(name, ok, detail):
        print(json.dumps({"check": label + ": " + name, "observed": detail, "ok": bool(ok)}), flush=True)
        if not ok:
            raise AssertionError(label + ": " + name)

    def answers(result):
        return None if result is None else (result["rcode"], result["addresses"])

    try:
        wait_listening(rt.c["listen_port"], xray)
        wait_listening(port, xray)
        before = resolve(OTHER_NAME)
        check("resolver reachable before capture", answers(before) == (0, [RESOLVER_ANSWER]), answers(before))
        rt.apply("all")
        status = rt.status()
        check("tables applied without lease", status["capture_active"] and not status["dns_capture"],
              {"capture": status["capture_active"], "dns": status["dns_capture"]})
        unleased = resolve(OTHER_NAME)
        if fallback == "drop":
            check("no lease: system DNS dropped", unleased is None, answers(unleased))
        else:
            check("no lease: system DNS direct", answers(unleased) == (0, [RESOLVER_ANSWER]), answers(unleased))
        failures = dns.lease_failures(rt.device["dns"], rt.listening)
        check("lease checks", failures == [], failures)
        rt.cmd("nft", "-f", "-", data=dns.lease_commands(worker.DIVERT, rt.device["dns"]["lease_resolvers"]))
        check("lease active", rt.status()["dns_capture"], rt.status()["dns_capture"])
        local = resolve(LOCAL_NAME, 5)
        check("local name answered through the core", answers(local) == (0, [RESOLVER_ANSWER]), answers(local))
        other = resolve(OTHER_NAME, 5)
        # The core sends non-local names to its unreachable DoH resolver, so the fixed answer disappears.
        check("other name diverted to the core", answers(other) != (0, [RESOLVER_ANSWER]), answers(other))
        time.sleep(dns.LEASE_ELEMENT_SECONDS + 2)
        expired = resolve(OTHER_NAME)
        wanted = None if fallback == "drop" else (0, [RESOLVER_ANSWER])
        check("lease expired", answers(expired) == wanted, answers(expired))
        rt.cleanup()
        check("dns table removed", rt.divert() is None, rt.divert() is None)
        after = resolve(OTHER_NAME)
        check("after cleanup", answers(after) == (0, [RESOLVER_ANSWER]), answers(after))
        clean_namespace(label + ": namespace clean")
    except BaseException:
        log.flush()
        print(json.dumps({"xray_log_tail": (work / "xray.log").read_text(errors="replace").splitlines()[-5:]}),
              flush=True)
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


CLONE_NEWUSER = 0x10000000
MAP_BASE, MAP_SIZE = 100000, 65536


def launch_mapped():
    """Real root only creates the mapped user namespace; the check then runs inside it."""
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/user") != os.readlink("/proc/1/ns/user"):
        fail("--launch-mapped needs real root in the initial user namespace")
    for path, column in (("/etc/passwd", 2), ("/etc/group", 2)):
        for line in Path(path).read_text().splitlines():
            fields = line.split(":")
            if len(fields) > column and fields[column].isdigit() and MAP_BASE <= int(fields[column]) < MAP_BASE + MAP_SIZE:
                fail("the mapped ID range is in use on this host")
    argv = [a for a in sys.argv[1:] if a != "--launch-mapped"] + ["--mapped"]
    # Two pipes: the child reports that it left the initial user namespace, then waits for its map.
    unshared_r, unshared_w = os.pipe()
    ready_r, ready_w = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(unshared_r)
        os.close(ready_w)
        if ctypes.CDLL(None, use_errno=True).unshare(CLONE_NEWUSER):
            os._exit(4)
        os.write(unshared_w, b"u")
        os.close(unshared_w)
        if os.read(ready_r, 1) != b"x":
            os._exit(5)
        os.setgid(0)
        os.setuid(0)
        os.execv("/usr/bin/unshare", ["unshare", "--net", "--mount", sys.executable, "-I", "-B", __file__, *argv])
    os.close(unshared_w)
    os.close(ready_r)
    mapped = False
    try:
        if os.read(unshared_r, 1) == b"u" and os.readlink(f"/proc/{child}/ns/user") != os.readlink("/proc/self/ns/user"):
            Path(f"/proc/{child}/uid_map").write_text(f"0 {MAP_BASE} {MAP_SIZE}\n")
            Path(f"/proc/{child}/gid_map").write_text(f"0 {MAP_BASE} {MAP_SIZE}\n")
            mapped = True
    finally:
        os.write(ready_w, b"x" if mapped else b"n")
        os.close(ready_w)
        os.close(unshared_r)
    _, status = os.waitpid(child, 0)
    raise SystemExit(os.waitstatus_to_exitcode(status))


def mapped_ids():
    rows = [line.split() for line in Path("/proc/self/uid_map").read_text().splitlines()]
    if rows != [["0", str(MAP_BASE), str(MAP_SIZE)]]:
        fail("reduced-privilege checks need the mapped user namespace")


def start_core(rt, xray_binary, assets, work):
    """Start the core exactly as tproxy-core does: reduced privileges, runtime from stdin."""
    from core import worker
    argv, env = worker.core_command(rt, xray_binary)
    if assets:
        env["XRAY_LOCATION_ASSET"] = assets
    log = open(work / "xray.log", "w")
    config = open(rt.state / "runtime.json", "rb")
    core = subprocess.Popen(argv, stdin=config, stdout=log, stderr=subprocess.STDOUT, env=env,
                            preexec_fn=die_with_parent)
    config.close()
    return core, log


def core_identity(core):
    status = dict(line.split(":", 1) for line in Path(f"/proc/{core.pid}/status").read_text().splitlines()
                  if ":" in line)
    return {"uid": status["Uid"].split()[1], "gid": status["Gid"].split()[1],
            "caps": hex(int(status["CapEff"].strip(), 16))}


def tcp_peer(address, port=TCP_PORT):
    with socket.create_connection((address, port), timeout=5) as stream:
        stream.sendall(b"hello")
        return stream.recv(64).decode().rsplit(":", 1)[0]


def socks_peer(port):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
        stream.sendall(b"\x05\x01\x00")
        if stream.recv(2) != b"\x05\x00":
            raise AssertionError("SOCKS handshake refused")
        stream.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(SERVICE) + struct.pack("!H", TCP_PORT))
        if stream.recv(10)[:2] != b"\x05\x00":
            raise AssertionError("SOCKS connect refused")
        stream.sendall(b"hello")
        return stream.recv(64).decode().rsplit(":", 1)[0]


def mapped_device(name, device, xray_binary, assets):
    from core import worker
    work = Path("/tmp") / ("run-" + name)
    work.mkdir(mode=0o700)
    descriptor = os.open(work / "device.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(device, stream)
    worker.DEVICE, worker.STATE = work / "device.json", work / "state"
    worker.safe_file = lambda path, private=False: None
    rt = worker.Capture(device)
    rt.secure = False
    rt.bin.update({"systemctl": "/bin/false", "systemd-run": "/bin/false"})
    rt.directory()
    rt.prepare_backend()
    core, log = start_core(rt, xray_binary, assets, work)
    return rt, core, log, work


def finish(rt, core, log, work):
    log.flush()
    if (work / "state" / "ownership.json").exists():
        try:
            rt.cleanup()
        except Exception:
            pass
    core.terminate()
    try:
        core.wait(5)
    except subprocess.TimeoutExpired:
        core.kill()
    log.close()


def report(label, name, ok, detail):
    print(json.dumps({"check": label + ": " + name, "observed": detail, "ok": bool(ok)}), flush=True)
    if not ok:
        raise AssertionError(label + ": " + name)


def fake_profile(xray_binary, assets):
    from core import dns, worker
    label = "fakedns core"
    device = {"schema_version": 2, "backend": "direct", "capture": {"lease_seconds": 15},
              "exclusions": {"hosts": ["excluded.example.test"]},
              "dns": {"internal_resolvers": [PRIVATE], "lease_resolvers": [PRIVATE], "mode": "fake",
                      "fallback": "direct", "public_resolver": "1.1.1.1", "local_domains": ["domain:svc.example.test"],
                      "sources": [CLIENT_PRIVATE.split("/")[0]], "fake_pool": "198.19.0.0/16"}}
    rt, core, log, work = mapped_device("fake", device, xray_binary, assets)
    try:
        wait_listening(rt.c["listen_port"], core)
        wait_listening(rt.device["dns"]["port"], core)
        identity = core_identity(core)
        report(label, "core runs as the exempted identity",
               identity["uid"] == "505" and identity["gid"] == "28793" and identity["caps"] == hex(0x3400),
               identity)
        rt.apply("all")
        failures = dns.lease_failures(rt.device["dns"], rt.listening)
        report(label, "lease checks", failures == [], failures)
        rt.cmd("nft", "-f", "-", data=dns.lease_commands(worker.DIVERT, rt.device["dns"]["lease_resolvers"]))
        answer = resolve("web.example.com", 5)
        pooled = answer is not None and answer["rcode"] == 0 and len(answer["addresses"]) == 1 and \
            answer["addresses"][0].startswith("198.19.")
        report(label, "system DNS returns a pool address", pooled, answer and answer["addresses"])
        observed = tcp_peer(answer["addresses"][0])
        # The core recovered the name and its own lookup reached the real resolver.
        report(label, "pool address reaches the named service", observed == CLIENT.split("/")[0], observed)
        report(label, "excluded host stays direct", tcp_path(SERVICE) == "direct", tcp_path(SERVICE))
        rt.cleanup()
        clean_namespace(label + ": namespace clean")
    finally:
        finish(rt, core, log, work)


def denied_host(table):
    rows = json.loads(run(NFT, "-j", "list", "counter", "inet", table, "denied_host"))["nftables"]
    return next(row["counter"]["packets"] for row in rows if "counter" in row)


def egress_lock_checks(label):
    """The bundled egress gate in front of a running capture: marked core traffic passes, the rest drops."""
    guard = str(ROOT / "platforms" / "linux" / "guard")
    if guard not in sys.path:
        sys.path.insert(0, guard)
    import host_lock
    host_lock.apply({"proxy_ips": [PRIVATE], "proxy_port": PROXY_PORT})
    try:
        before = denied_host(host_lock.TABLE)
        observed = tcp_peer(SERVICE)
        report(label, "egress lock admits the core's proxy traffic", observed == SERVICE, observed)
        observed = socks_peer(10808)
        report(label, "egress lock admits the explicit inbound's proxy traffic", observed == SERVICE, observed)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
            datagram.setsockopt(socket.SOL_SOCKET, 36, 0x7777)  # SO_MARK: skips capture, unknown to the lock
            try:
                datagram.sendto(b"x", ("1.1.1.3", 9))
            except PermissionError:
                pass  # netfilter drop of a locally generated packet surfaces as EPERM
        dropped = denied_host(host_lock.TABLE) - before
        report(label, "egress lock drops native traffic that bypasses capture", dropped >= 1, {"dropped": dropped})
        # Reapplying replaces the table in one transaction, as when the public gate takes over.
        host_lock.apply({"proxy_ips": [PRIVATE], "proxy_port": PROXY_PORT})
        report(label, "egress lock reapplied atomically", tables_named(host_lock.TABLE) == 1,
               {"tables": tables_named(host_lock.TABLE)})
    finally:
        run(NFT, "delete", "table", "inet", host_lock.TABLE, check=False)


def tables_named(name):
    return sum(1 for row in json.loads(run(NFT, "-j", "list", "tables"))["nftables"]
               if row.get("table", {}).get("name") == name)


def port_query(uid, gid, port):
    """Send one DNS-shaped datagram from a fixed source port as the given identity; return the answer kind."""
    code = (f"import os,socket;os.setgid({gid});os.setuid({uid});"
            "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
            "s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);"
            f"s.bind(('0.0.0.0',{port}));s.settimeout(3);"
            "q=b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'"
            "+b''.join(bytes([len(x)])+x for x in b'reuse.example.test'.split(b'.'))+b'\\x00\\x00\\x01\\x00\\x01';"
            f"s.sendto(q,('{PRIVATE}',53));a=s.recv(512);"
            "n=a[3]&15;import struct;an=struct.unpack('!H',a[6:8])[0];"
            "print('answer' if an else ('nxdomain' if n==3 else 'rcode%d'%n))")
    result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=10)
    return result.stdout.strip() or "timeout"


def dns_query_kind(port):
    """One DNS query from a fixed source port to the synthetic resolver; the kind of answer."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.settimeout(3)
        question = b"".join(bytes([len(x)]) + x for x in b"reuse.example.test".split(b".")) + b"\0\0\1\0\1"
        s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question, (PRIVATE, 53))
        answer = s.recv(512)
        return "answer" if struct.unpack("!H", answer[6:8])[0] else "rcode%d" % (answer[3] & 15)
    except socket.timeout:
        return "timeout"
    finally:
        s.close()


def container(parent_netns):
    """Nested namespace acting as a bridged container: query from the ports read on stdin."""
    if os.readlink("/proc/self/ns/net") == parent_netns:
        fail("container must run in its own network namespace")
    deadline = time.monotonic() + 10
    while "vd" not in [link["ifname"] for link in json.loads(run(IP, "-j", "link", "show"))]:
        if time.monotonic() > deadline:
            fail("container veth did not arrive")
        time.sleep(.05)
    run(IP, "addr", "add", CONTAINER, "dev", "vd")
    run(IP, "link", "set", "vd", "up")
    run(IP, "link", "set", "lo", "up")
    run(IP, "route", "add", "default", "via", BRIDGE.split("/")[0])
    print("ready", flush=True)
    for line in sys.stdin:
        print(dns_query_kind(int(line)), flush=True)


@contextlib.contextmanager
def bridged_container():
    """A container namespace behind source NAT to the host address (masquerade picks ports the same way);
    yields a function that queries from a given port in it."""
    own = os.readlink("/proc/self/ns/net")
    child = subprocess.Popen(["/usr/bin/unshare", "--net", sys.executable, "-I", "-B", __file__, "--container-for", own],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, preexec_fn=die_with_parent)
    try:
        run(IP, "link", "add", "vc", "type", "veth", "peer", "name", "vd")
        run(IP, "link", "set", "vd", "netns", str(child.pid))
        run(IP, "addr", "add", BRIDGE, "dev", "vc")
        run(IP, "link", "set", "vc", "up")
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
        run(NFT, "-f", "-", data="table ip test_bridge { chain post { type nat hook postrouting priority srcnat; "
                                 f'ip saddr {CONTAINER.replace(".2/", ".0/")} oifname "va" '
                                 f'snat to {CLIENT_PRIVATE.split("/")[0]}; }}; }}\n')
        if child.stdout.readline().strip() != "ready":
            raise AssertionError("container namespace did not start")

        def query(port):
            child.stdin.write(f"{port}\n")
            child.stdin.flush()
            return child.stdout.readline().strip()
        yield query
    finally:
        child.terminate()
        child.wait(5)
        run(NFT, "delete", "table", "ip", "test_bridge", check=False)
        run(IP, "link", "del", "vc", check=False)
        Path("/proc/sys/net/ipv4/ip_forward").write_text("0")


def reuse_profile(xray_binary, assets):
    """A port the exempt core used for a resolver lookup must not let the next socket bypass the core."""
    from core import dns, worker
    label = "conntrack reuse"
    device = {"schema_version": 2, "backend": "direct", "capture": {"lease_seconds": 15},
              "dns": {"internal_resolvers": [PRIVATE], "lease_resolvers": [PRIVATE], "mode": "split",
                      "fallback": "direct", "public_resolver": "1.1.1.1", "local_domains": ["domain:svc.example.test"],
                      "sources": [CLIENT_PRIVATE.split("/")[0]]}}
    rt, core, log, work = mapped_device("reuse", device, xray_binary, assets)
    try:
        wait_listening(rt.c["listen_port"], core)
        wait_listening(rt.device["dns"]["port"], core)
        rt.apply("all")
        rt.cmd("nft", "-f", "-", data=dns.lease_commands(worker.DIVERT, rt.device["dns"]["lease_resolvers"]))
        capture = rt.device["capture"]
        # The synthetic resolver answers every name; the core answers an unknown non-local name
        # through its unreachable DoH upstream, so "answer" means the query reached the resolver.
        fresh = port_query(1000, 1000, 47001)
        report(label, "ordinary user reaches the core", fresh != "answer", fresh)
        core_side = port_query(capture["exclude_uid"], capture["exclude_gid"], 47002)
        report(label, "core identity reaches the resolver directly", core_side == "answer", core_side)
        reused = port_query(1000, 1000, 47002)
        report(label, "ordinary user on the same port still reaches the core", reused != "answer", reused)
        # Container DNS is forwarded natively and masqueraded to the host address. Its reply on a
        # port the core has just used must still reach the container.
        with bridged_container() as query:
            core_side = port_query(capture["exclude_uid"], capture["exclude_gid"], 47003)
            report(label, "core identity reaches the resolver again", core_side == "answer", core_side)
            bridged = query(47003)
            report(label, "masqueraded container on the core's port gets its answer", bridged == "answer", bridged)
        rt.cleanup()
        clean_namespace(label + ": namespace clean")
    finally:
        finish(rt, core, log, work)


def xray_profile(xray_binary):
    label = "xray backend"
    work = Path("/tmp/xray-source")
    work.mkdir(mode=0o700)
    source = {"inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                            "settings": {"auth": "noauth", "udp": False}}],
              "outbounds": [{"tag": "proxy", "protocol": "socks",
                             "settings": {"servers": [{"address": PRIVATE, "port": PROXY_PORT}]}},
                            {"tag": "direct", "protocol": "freedom", "settings": {}}],
              "routing": {"domainStrategy": "AsIs", "rules": []}}
    (work / "source.json").write_text(json.dumps(source))
    device = {"schema_version": 2, "backend": "xray", "source_config": str(work / "source.json"),
              "capture": {"lease_seconds": 15}, "listeners": {"preserve_source_inbounds": True}}
    rt, core, log, run_dir = mapped_device("xray", device, xray_binary, None)
    try:
        wait_listening(rt.c["listen_port"], core)
        rt.apply("all")
        # The service sees its own address when the connection arrives through its proxy.
        observed = tcp_peer(SERVICE)
        report(label, "captured traffic leaves through the proxy outbound", observed == SERVICE, observed)
        observed = socks_peer(10808)
        report(label, "preserved SOCKS inbound uses the same proxy", observed == SERVICE, observed)
        report(label, "private destination untouched", tcp_path(PRIVATE) == "direct", tcp_path(PRIVATE))
        egress_lock_checks(label)
        rt.cleanup()
        report(label, "after cleanup", tcp_peer(SERVICE) == CLIENT.split("/")[0], "direct")
        clean_namespace(label + ": namespace clean")
    finally:
        finish(rt, core, log, run_dir)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host-netns")
    parser.add_argument("--host-mntns")
    parser.add_argument("--xray")
    parser.add_argument("--assets", help="Xray geo asset directory; enables the host DNS checks")
    parser.add_argument("--serve-for")
    parser.add_argument("--container-for", help=argparse.SUPPRESS)
    parser.add_argument("--proxy-xray", help=argparse.SUPPRESS)
    parser.add_argument("--launch-mapped", action="store_true",
                        help="Run with sudo: create a user namespace mapping IDs 0-65535 to host 100000-165535, "
                             "then rerun this check inside it with the reduced-privilege core checks")
    parser.add_argument("--mapped", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.serve_for:
        serve(args.serve_for, args.proxy_xray)
        return
    if args.container_for:
        container(args.container_for)
        return
    if args.launch_mapped:
        launch_mapped()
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
    service_argv = ["/usr/bin/unshare", "--net", sys.executable, "-I", "-B", __file__, "--serve-for", own_netns]
    if args.mapped:
        service_argv += ["--proxy-xray", args.xray]
    service = subprocess.Popen(service_argv, stdout=subprocess.PIPE, text=True, preexec_fn=die_with_parent)
    try:
        run(IP, "link", "set", "lo", "up")
        run(IP, "link", "add", "va", "type", "veth", "peer", "name", "vb")
        run(IP, "link", "set", "vb", "netns", str(service.pid))
        for address in (CLIENT, CLIENT_PRIVATE):
            run(IP, "addr", "add", address, "dev", "va")
        run(IP, "link", "set", "va", "up")
        # Like a real host: unknown destinations have a route, so capture sees them at the output hook.
        run(IP, "route", "add", "default", "dev", "va")
        if service.stdout.readline().strip() != "ready":
            raise AssertionError("service namespace did not start")
        expect("baseline", SERVICE, "direct")
        for name, overrides in PROFILES.items():
            profile(name, overrides, args.xray)
        if args.assets:
            if not os.path.isfile(os.path.join(args.assets, "geoip.dat")):
                fail("the asset directory has no geoip.dat")
            for fallback in ("drop", "direct"):
                dns_profile(fallback, args.xray, args.assets)
        if args.mapped:
            mapped_ids()
            resolv = Path("/tmp/resolv.conf")
            resolv.write_text(f"nameserver {PRIVATE}\noptions timeout:2 attempts:1\n")
            run("/usr/bin/mount", "--bind", str(resolv), "/etc/resolv.conf")
            if args.assets:
                fake_profile(args.xray, args.assets)
                reuse_profile(args.xray, args.assets)
            xray_profile(args.xray)
        print(json.dumps({"result": "pass"}), flush=True)
    finally:
        service.terminate()
        try:
            service.wait(5)
        except subprocess.TimeoutExpired:
            service.kill()


if __name__ == "__main__":
    main()
