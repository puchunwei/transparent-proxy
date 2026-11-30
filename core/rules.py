"""Separate routing policy for v2 Xray devices."""
import copy
import hashlib
import ipaddress
import itertools
import json
import os
import re
import shlex
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from core.config import LABEL, PRIVATE, SELECTOR
from tproxy.config import Error, root_controlled, safe_file

LISTS = ("direct", "proxy", "block")
LIMIT = 2**20


def _object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate routing policy key")
    return result


def entry(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError("Invalid routing rule entry")
    value = value.lower()
    if SELECTOR.fullmatch(value) or re.fullmatch(
            r"keyword:[a-z0-9.-]{1,253}|geosite:[a-z0-9!@_.-]{1,64}|geoip:[a-z0-9!_-]{1,64}", value):
        return value
    if re.fullmatch(r"[0-9.]+(?:/[0-9]{1,2})?", value):
        try:
            return str(ipaddress.IPv4Network(value, strict=True))
        except ValueError:
            pass
    raise ValueError("Invalid routing rule entry")


def parse(data):
    if len(data) > LIMIT:
        raise ValueError("Routing policy is too large")
    try:
        obj = json.loads(data, object_pairs_hook=_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("Invalid routing policy JSON") from None
    if (not isinstance(obj, dict) or set(obj) - {"version", "proxy_outbound", *LISTS}
            or type(obj.get("version")) is not int or obj["version"] != 1):
        raise ValueError("Invalid routing policy format")
    if "proxy_outbound" in obj and (not isinstance(obj["proxy_outbound"], str) or not obj["proxy_outbound"]):
        raise ValueError("Invalid proxy outbound tag")
    seen = set()
    for name in LISTS:
        if name not in obj:
            continue
        values = obj[name]
        if not isinstance(values, list) or len(values) + len(seen) > 4096:
            raise ValueError("Expected at most 4096 routing rule entries")
        obj[name] = [entry(v) for v in values]
        for item in obj[name]:
            if item in seen:
                raise ValueError("Duplicate routing rule entry")
            seen.add(item)
    return obj


def _order(item):
    kind, _, name = item.partition(":")
    if kind == "domain":
        return 1, -name.count("."), name
    if not name:
        net = ipaddress.IPv4Network(item)
        return 4, -net.prefixlen, int(net.network_address)
    return {"full": 0, "keyword": 2, "geosite": 3, "geoip": 5}[kind], name


def _outbound(name, outbounds, rules):
    if name == "direct":
        matches = [v for v in outbounds if v.get("tag") == "direct"]
        if len(matches) != 1 or matches[0].get("protocol") != "freedom":
            raise ValueError("Rules need one direct freedom outbound")
        return "direct"
    if name == "proxy":
        matches = ([v for v in outbounds if v.get("tag") == rules["proxy_outbound"]]
                   if "proxy_outbound" in rules else outbounds[:1])
        if (len(matches) != 1 or not matches[0].get("tag") or
                matches[0].get("protocol") in (None, "freedom", "blackhole", "dns")):
            raise ValueError("Rules need an explicit proxy outbound")
        return matches[0]["tag"]
    if any(v.get("tag") == "tproxy-rules-block" and v.get("protocol") != "blackhole" for v in outbounds):
        raise ValueError("Reserved block outbound tag is in use")
    for row in outbounds:
        if row.get("protocol") == "blackhole":
            if not row.get("tag"):
                raise ValueError("Rules need a tagged block outbound")
            return row["tag"]
    outbounds.append({"tag": "tproxy-rules-block", "protocol": "blackhole", "settings": {}})
    return "tproxy-rules-block"


def merge(source, rules):
    merged = copy.deepcopy(source)
    items = [(item, name) for name in LISTS for item in rules.get(name, [])]
    if not items:
        return merged, []
    outbounds = merged.get("outbounds")
    if not isinstance(outbounds, list) or not all(isinstance(v, dict) for v in outbounds):
        raise ValueError("Rules need source outbounds")
    tags = {name: _outbound(name, outbounds, rules) for name in LISTS if rules.get(name)}
    def group(pair):
        item, name = pair
        return name, "ip" if ":" not in item or item.startswith("geoip:") else "domain"
    rows, origins = [], []
    for (name, field), pairs in itertools.groupby(sorted(items, key=lambda p: _order(p[0])), group):
        entries = [item for item, _ in pairs]
        origins.append(dict(index=len(rows), outbound=tags[name], entries=entries, list=name))
        rows.append({"type": "field", field: entries, "outboundTag": tags[name]})
    merged.setdefault("routing", {}).setdefault("rules", [])[:0] = rows
    return merged, origins


def check_dns(rules, device):
    if device.get("dns", {}).get("mode") in ("fake", "split"):
        if any(v.startswith(("keyword:", "geosite:")) for v in rules.get("direct", [])):
            raise ValueError("With DNS split or fake mode, direct rules accept only full:, domain:, IPv4 and geoip: entries")


def with_policy(source, data, device):
    if data is None:
        return source, []
    rules = parse(data)
    check_dns(rules, device)
    return merge(source, rules)


def effective_digest(source_bytes, rules_bytes):
    source_hash = hashlib.sha256(source_bytes).hexdigest()
    if rules_bytes is None:
        return source_hash
    rules_hash = hashlib.sha256(rules_bytes).hexdigest()
    return hashlib.sha256(b"tproxy-effective-source-v1\0" + source_hash.encode() + b"\0" + rules_hash.encode()).hexdigest()


def read_file(path, installed=False):
    path = Path(path)
    try:
        if installed:
            safe_file(path)
        with path.open("rb") as stream:
            return stream.read(LIMIT + 1)
    except FileNotFoundError:
        return None
    except (Error, OSError):
        raise ValueError("Unsafe routing rules file") from None


def read_installed(path):
    data = read_file(path, installed=True)
    if data is not None:
        parse(data)
    return data


def installed_rules(device):
    return read_installed(device["rules_file"]) if "rules_file" in device else None


def installed_digest(device, source_bytes=None):
    if source_bytes is None:
        source_bytes = Path(device["source_config"]).read_bytes()
    return effective_digest(source_bytes, installed_rules(device))


def dump(rules):
    return (json.dumps(rules, sort_keys=True, indent=2) + "\n").encode()


def rules_path(device):
    if "rules_file" not in device:
        raise ValueError("Set rules_file in the device configuration to manage rules")
    return Path(device["rules_file"])


def sibling(path, suffix):
    return path.with_name(path.name + suffix)


def check_parent(path):
    for part in path.parents:
        info = part.lstat()
        if not stat.S_ISDIR(info.st_mode) or not root_controlled(part, info) or info.st_mode & 0o022:
            raise ValueError("Unsafe routing rules directory")


def _sync_parent(path):
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path, data):
    check_parent(path)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".rules-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        os.replace(temporary, path)
        _sync_parent(path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _remove(path):
    check_parent(path)
    path.unlink(missing_ok=True)
    _sync_parent(path)


def _parsed(data):
    return {"version": 1} if data is None else parse(data)


def difference(active, pending):
    def extra(first, second):
        result = {}
        for name in LISTS:
            others = set(second.get(name, []))
            items = [v for v in first.get(name, []) if v not in others]
            if items:
                result[name] = items
        return result
    return {"added": extra(pending, active), "removed": extra(active, pending)}


def view(path, action, pending=False, installed=False):
    staged = sibling(path, ".pending")
    if action == "list":
        return _parsed(read_file(staged if pending else path, installed))
    data = read_file(staged, installed)
    if data is None:
        return {"pending": False}
    return dict(pending=True, **difference(_parsed(read_file(path, installed)), parse(data)))


def edit(device, action, name, entries):
    path = rules_path(device)
    staged = sibling(path, ".pending")
    check_parent(path)
    if action == "discard":
        _remove(staged)
        return {"pending": False}
    data = read_installed(staged)
    policy = _parsed(read_installed(path) if data is None else data)
    for item in dict.fromkeys(entry(v) for v in entries):
        existing = next((key for key in LISTS if item in policy.get(key, [])), None)
        if action == "remove":
            if existing is None:
                raise ValueError("Routing rule entry does not exist")
            policy[existing].remove(item)
        elif existing is None:
            policy.setdefault(name, []).append(item)
        elif existing != name:
            if existing == "direct":
                raise ValueError("Routing rule entry already belongs to direct")
            if existing == "proxy":
                raise ValueError("Routing rule entry already belongs to proxy")
            raise ValueError("Routing rule entry already belongs to block")
    data = dump(policy)
    check_dns(parse(data), device)
    _write(staged, data)
    return {"pending": True}


class PublishSystem:
    """Live operations used inside the CLI's operator lock."""
    def __init__(self, rt):
        self.rt = rt

    def validate(self, runtime):
        from core.worker import backend_binary, core_command
        argv, env = core_command(self.rt, backend_binary())
        argv.insert(argv.index("-config"), "-test")
        try:
            result = subprocess.run(argv, input=json.dumps(runtime).encode(), env=env, timeout=30,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            raise ValueError("Xray rejected the candidate configuration") from None
        if result.returncode:
            raise ValueError("Xray rejected the candidate configuration")

    def capture(self):
        from core.state import Trial
        ledger = Trial.live(self.rt.state, None, self.rt.identity["boot_id"])
        record = ledger.read()
        if record and record["phase"] in ("trial", "arming"):
            raise ValueError("Use commit or off before publishing rules")
        status = self.rt.status()
        if record is None:
            if any(status[k] for k in ("capture_active", "transaction", "table_present", "policy_present")):
                raise ValueError("Capture ownership is uncertain")
            return None
        if (not ledger.current(record) or record["device"] != self.rt.device or not record["capture"]
                or not status["capture_active"] or status["transaction"] != record["capture"]
                or json.loads(self.rt.meta.read_bytes())["signatures"] != self.rt.signatures()):
            raise ValueError("Capture differs from its committed authorization")
        return record["capture"]

    def restart(self, timeout=60):
        from core.worker import BACKEND
        self.rt.cmd("systemctl", "restart", BACKEND, timeout=timeout)

    def verify(self, capture, local, timeout=30):
        from core.worker import BACKEND, System
        from tproxy.health import probe
        # Bound the entire synchronous check, including all status subprocesses and probes.
        def expired(*_):
            raise RuntimeError("Backend verification timed out")
        previous = signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, timeout)
        try:
            while True:
                info = System(self.rt).info(BACKEND)
                if info["ActiveState"] == "active" and self.rt.backend_owns_listeners(info.get("MainPID", "0")):
                    status = self.rt.status()
                    if status["capture_active"] and status["transaction"] == capture:
                        break
                time.sleep(.2)
            if local and not all(probe(self.rt.bin["curl"], url)["ok"]
                                 for url in self.rt.device.get("checks", {}).get("local", [])):
                raise ValueError("Local checks failed")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    @staticmethod
    def check(argv, timeout):
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=timeout)
        if result.returncode:
            raise ValueError("Site check failed")


def apply(rt, ops, *, seconds=120, dry_run=False, check=None, check_timeout=120):
    """Caller holds operator_lock from installed-device lookup through pending cleanup."""
    from core import policy
    from platforms.linux.controller import render_config
    path = rules_path(rt.device)
    staged, previous = sibling(path, ".pending"), sibling(path, ".previous")
    window = Path(rt.device["policy_update_file"])
    check_parent(path)
    check_parent(window)
    if not 10 <= seconds <= policy.MAX_WINDOW or check_timeout <= 0:
        raise ValueError("Invalid publication timeout")
    argv = shlex.split(check) if check is not None else None
    if argv == []:
        raise ValueError("Expected a check command")
    active, candidate = read_installed(path), read_installed(staged)
    if candidate is None:
        raise ValueError("No pending routing rules")
    raw = rt.source_bytes()
    merged, _ = with_policy(json.loads(raw), candidate, rt.device)
    ops.validate(render_config(merged, rt.device))
    changes = difference(_parsed(active), parse(candidate))
    if dry_run:
        return dict(validated=True, pending=True, **changes)
    capture = ops.capture()
    if (raw != rt.source_bytes() or active != read_installed(path) or candidate != read_installed(staged)):
        raise ValueError("Publication inputs changed during validation")
    if capture is None:
        _write(path, candidate)
        _remove(staged)
        return {"applied": True, "restarted": False}
    old, new = (effective_digest(raw, data) for data in (active, candidate))
    record = policy.publish(window, old, new, seconds)
    # Keep part of the caller's window available for a second core start.
    forward_deadline = time.monotonic() + seconds - min(60, seconds / 3)
    def budget(limit):
        left = min(limit, forward_deadline - time.monotonic())
        if left <= 0:
            raise ValueError("Publication verification budget expired")
        return left
    if active is None:
        _remove(previous)
    else:
        _write(previous, active)
    try:
        _write(path, candidate)
        ops.restart(timeout=budget(60))
        ops.verify(capture, True, timeout=budget(30))
        if argv:
            ops.check(argv, budget(check_timeout))
        budget(1)
    except (Exception, KeyboardInterrupt):
        rolled_back = False
        try:
            # Never overwrite an operator's intervening replacement or renew a window.
            if (json.loads(window.read_bytes()) != record or raw != rt.source_bytes()
                    or read_installed(path) not in (active, candidate)):
                raise ValueError("Rollback inputs changed")
            if active is None:
                _remove(path)
            else:
                _write(path, active)
            ops.restart()
            ops.verify(capture, False)
            rolled_back = True
        except (Exception, KeyboardInterrupt):
            pass
        return {"applied": False, "rolled_back": rolled_back, "reason": "Routing policy publication failed"}
    _remove(staged)
    return dict(applied=True, restarted=True, transaction=record["transaction"], **changes)


def _matches(selector, target, address):
    """Return (matches, uncertain). Asset-backed selectors stay unresolved."""
    kind, sep, value = selector.partition(":")
    if address is not None:
        if selector == "geoip:private":
            return any(address in network for network in PRIVATE), False
        if sep:
            return False, True
        try:
            return address in ipaddress.IPv4Network(selector, strict=False), False
        except ValueError:
            return False, True
    if not sep:
        return selector.lower() in target, False
    if kind == "regexp":
        try:
            return bool(re.search(value, target)), True
        except (re.error, OverflowError, RecursionError):
            return False, True
    value = value.lower()
    if kind == "domain":
        return target == value or target.endswith("." + value), False
    if kind == "full":
        return target == value, False
    if kind == "keyword":
        return value in target, False
    return False, True


def explain(target, runtime, origins, merged_count):
    try:
        address = ipaddress.IPv4Address(target)
    except ValueError:
        address = None
        target = target.lower().removesuffix(".")
        if (not 1 <= len(target) <= 253 or target.rsplit(".", 1)[-1].isdigit()
                or not all(LABEL.fullmatch(label) for label in target.split("."))):
            raise ValueError("Expected a domain name or IPv4 address") from None
    routing = runtime.get("routing", {})
    rows = routing.get("rules", [])
    offset = len(rows) - merged_count
    result = {"target": target, "outbound": runtime["outbounds"][0].get("tag"), "matched": {"origin": "default"},
              "uncertain": [], "skipped_conditional": []}
    if routing.get("domainStrategy", "AsIs") != "AsIs":
        result["note"] = "Offline explanation does not resolve domains for IP rules"
    for i, row in enumerate(rows):
        if "inboundTag" in row:
            continue
        if (set(row) - {"type", "domain", "ip", "outboundTag"} or "outboundTag" not in row
                or ("ip" in row and "domain" in row)):
            result["skipped_conditional"].append(i)
            continue
        field = "ip" if address is not None else "domain"
        for selector in row.get(field, []):
            match, uncertain = _matches(selector, target, address)
            if uncertain and (not result["uncertain"] or result["uncertain"][-1] != i):
                result["uncertain"].append(i)
            if not match:
                continue
            relative = i - offset
            if relative < 0:
                matched = {"origin": "runtime", "index": i}
            elif relative < len(origins):
                matched = {"origin": "rules", "index": i, "list": origins[relative]["list"], "entry": selector}
            else:
                matched = {"origin": "source", "index": i, "source_index": relative - len(origins)}
            result.update(outbound=row["outboundTag"], matched=matched)
            return result
    return result
