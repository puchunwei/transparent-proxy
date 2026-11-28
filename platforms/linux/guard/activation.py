#!/usr/bin/env python3
"""Boot-scoped activation lease. Checking never creates or changes files.

All writes require root and a trusted existing parent directory. A revoked or
expired deployment cannot be renewed by replaying begin/commit. This gate does
not start services, schedule rollback, or enable anything at the next boot.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time

from manager import GuardError, trusted_path


DEFAULT_STATE = Path("/etc/transparent-proxy/activation.json")
TRANSACTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
BOOT_ID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
FIELDS = {"transaction", "boot_id", "phase", "deadline_monotonic"}
RUNTIME_FIELDS = {"boot_id", "pid1_starttime", "pid1_namespace", "network_namespace"}


def transaction_valid(value):
    return isinstance(value, str) and TRANSACTION.fullmatch(value) is not None


def boot_id():
    value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    if not BOOT_ID.fullmatch(value):
        raise GuardError("boot-id")
    return value


def runtime_identity():
    """Kernel boot alone survives pod recreation; also bind PID1 and namespaces."""
    before = Path("/proc/1/stat").read_text().rsplit(")", 1)[1].split()[19]
    value = {"boot_id": boot_id(), "pid1_starttime": before,
             "pid1_namespace": os.readlink("/proc/self/ns/pid"),
             "network_namespace": os.readlink("/proc/self/ns/net")}
    after = Path("/proc/1/stat").read_text().rsplit(")", 1)[1].split()[19]
    if before != after:
        raise GuardError("runtime-identity")
    validate_runtime(value)
    return value


def validate_runtime(value):
    if (not isinstance(value, dict) or set(value) != RUNTIME_FIELDS or
            not isinstance(value["boot_id"], str) or not BOOT_ID.fullmatch(value["boot_id"]) or
            not isinstance(value["pid1_starttime"], str) or not value["pid1_starttime"].isdigit() or
            not isinstance(value["pid1_namespace"], str) or not re.fullmatch(r"pid:\[[1-9][0-9]*\]", value["pid1_namespace"]) or
            not isinstance(value["network_namespace"], str) or not re.fullmatch(r"net:\[[1-9][0-9]*\]", value["network_namespace"])):
        raise GuardError("runtime-identity")


def validate_path(path, allow_root_owner_uid):
    # The only supported ownership exception is the mapped '/' itself.
    if type(allow_root_owner_uid) is not int or allow_root_owner_uid not in (0, 505):
        raise GuardError("unsafe-path")
    trusted_path(path, allow_root_owner_uid)
    for parent in path.parents:
        if not stat.S_ISDIR(os.lstat(parent).st_mode):
            raise GuardError("unsafe-path")


def validate_leaf(info):
    if (info.st_uid != 0 or info.st_mode & 0o022 or
            not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise GuardError("unsafe-path")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GuardError("state-format")
        result[key] = value
    return result


def load_state(path, allow_root_owner_uid=0):
    path = Path(path)
    validate_path(path, allow_root_owner_uid)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        validate_leaf(os.fstat(stream.fileno()))
        content = stream.read(8193)
        if len(content) > 8192:
            raise GuardError("state-format")
        value = json.loads(content, object_pairs_hook=unique_keys)
    if not isinstance(value, dict) or set(value) not in (FIELDS, FIELDS | {"runtime_identity"}):
        raise GuardError("state-format")
    deadline = value["deadline_monotonic"]
    if (not transaction_valid(value["transaction"]) or
            not isinstance(value["boot_id"], str) or not BOOT_ID.fullmatch(value["boot_id"]) or
            value["phase"] not in ("applying", "committed", "revoked") or
            type(deadline) not in (int, float) or not math.isfinite(deadline) or deadline <= 0):
        raise GuardError("state-format")
    if "runtime_identity" in value:
        validate_runtime(value["runtime_identity"])
    return value


def require_active(state, transaction=None, require_applying=False):
    if transaction is not None and (not transaction_valid(transaction) or transaction != state["transaction"]):
        raise GuardError("transaction")
    if state["phase"] == "revoked":
        raise GuardError("revoked")
    if state["boot_id"] != boot_id():
        raise GuardError("boot-id")
    if state.get("runtime_identity") != runtime_identity():
        raise GuardError("runtime-identity")
    if state["phase"] == "applying":
        if time.monotonic() >= state["deadline_monotonic"]:
            raise GuardError("expired")
    elif require_applying:
        raise GuardError("phase")
    return state["phase"]


def check(path=DEFAULT_STATE, transaction=None, require_applying=False, allow_root_owner_uid=0):
    return require_active(load_state(path, allow_root_owner_uid), transaction, require_applying)


@contextlib.contextmanager
def write_lock(path, allow_root_owner_uid):
    if os.geteuid() != 0:
        raise GuardError("root-required")
    path = Path(path)
    validate_path(path.parent, allow_root_owner_uid)
    if not stat.S_ISDIR(os.lstat(path.parent).st_mode):
        raise GuardError("unsafe-path")
    lock = path.with_name(path.name + ".lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        validate_path(lock, allow_root_owner_uid)
        validate_leaf(os.fstat(fd))
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def atomic_state(path, value, allow_root_owner_uid=0):
    """Called under write_lock; publish root:root 0644, then sync the directory."""
    if os.geteuid() != 0:
        raise GuardError("root-required")
    path = Path(path)
    validate_path(path.parent, allow_root_owner_uid)
    fd, temporary = tempfile.mkstemp(prefix=".activation-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), 0o644)
            json.dump(value, stream, sort_keys=True, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def begin(path, transaction, seconds, allow_root_owner_uid=0):
    if not transaction_valid(transaction) or type(seconds) is not int or not 60 <= seconds <= 1800:
        raise GuardError("arguments")
    with write_lock(path, allow_root_owner_uid):
        try:
            previous = load_state(path, allow_root_owner_uid)
        except FileNotFoundError:
            previous = None
        if previous is not None and (previous["phase"] != "revoked" or previous["transaction"] == transaction):
            raise GuardError("existing-transaction")
        value = dict(transaction=transaction, boot_id=boot_id(), phase="applying",
                     deadline_monotonic=time.monotonic() + seconds, runtime_identity=runtime_identity())
        atomic_state(path, value, allow_root_owner_uid)
    return "applying"


def transition(path, transaction, phase, allow_root_owner_uid=0):
    if not transaction_valid(transaction) or phase not in ("committed", "revoked"):
        raise GuardError("arguments")
    with write_lock(path, allow_root_owner_uid):
        value = load_state(path, allow_root_owner_uid)
        if transaction != value["transaction"]:
            raise GuardError("transaction")
        if phase == "committed":
            require_active(value, transaction, require_applying=True)
        elif value["phase"] == "revoked":
            return "revoked"
        value["phase"] = phase
        atomic_state(path, value, allow_root_owner_uid)
    return phase


def expire(path, transaction, allow_root_owner_uid=0):
    """Timer rollback: atomically revoke applying, but never revoke committed.

    The timer controls when this runs; an already-passed deadline is allowed.
    Returning skipped means commit won the write lock and recovery must not run.
    """
    if not transaction_valid(transaction):
        raise GuardError("arguments")
    with write_lock(path, allow_root_owner_uid):
        value = load_state(path, allow_root_owner_uid)
        if transaction != value["transaction"]:
            raise GuardError("transaction")
        if value["phase"] == "committed":
            return "skipped"
        if value["phase"] == "revoked":
            return "revoked"
        value["phase"] = "revoked"
        atomic_state(path, value, allow_root_owner_uid)
    return "revoked"


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default error includes caller-supplied values.
        raise GuardError("arguments")


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("action", nargs="?", default="check",
                        choices=("check", "begin", "commit", "revoke", "expire"))
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--transaction")
    parser.add_argument("--seconds", type=int)
    parser.add_argument("--require-applying", action="store_true")
    parser.add_argument("--allow-root-owner-uid", type=int, choices=(0, 505), default=0,
                        help="ownership exception for filesystem '/' only")
    try:
        args = parser.parse_args(argv)
        if (args.action != "check" and args.require_applying or
                args.action != "begin" and args.seconds is not None):
            raise GuardError("arguments")
        if args.action == "check":
            phase = check(args.state, args.transaction, args.require_applying, args.allow_root_owner_uid)
        elif args.action == "begin":
            phase = begin(args.state, args.transaction, args.seconds, args.allow_root_owner_uid)
        elif args.action == "expire":
            phase = expire(args.state, args.transaction, args.allow_root_owner_uid)
        else:
            phase = transition(args.state, args.transaction, "committed" if args.action == "commit" else "revoked",
                               args.allow_root_owner_uid)
    except (GuardError, OSError, ValueError, UnicodeError, OverflowError, RecursionError):
        print("activation: denied", file=sys.stderr)
        return 1
    print("activation: " + phase)
    return 2 if phase == "skipped" else 0


if __name__ == "__main__":
    raise SystemExit(main())
