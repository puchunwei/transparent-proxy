"""Bounded policy maintenance for the xray backend.

Changing the backend source normally withdraws capture: the running core no longer
matches the configuration that was approved. A root-owned record can authorize one
short transition (at most 180 seconds) to an explicitly hashed source, so the core
can restart with the new source while capture and the egress gate stay in place.
"""
import json
import math
import os
import re
import stat
import time
from pathlib import Path

MAX_WINDOW = 180
TRANSACTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def validate(record, source_hash, now=None):
    """Accept one short, explicitly hashed transition; never a general bypass."""
    now = time.time() if now is None else now
    keys = {"version", "transaction", "created_at", "deadline", "source_hashes"}
    if not isinstance(record, dict) or set(record) != keys or type(record["version"]) is not int or record["version"] != 1:
        raise ValueError("Invalid policy maintenance record")
    if not isinstance(record["transaction"], str) or not TRANSACTION.match(record["transaction"]):
        raise ValueError("Invalid policy maintenance transaction")
    created, deadline = record["created_at"], record["deadline"]
    if any(type(value) not in (int, float) or not math.isfinite(value) for value in (created, deadline, now)):
        raise ValueError("Invalid policy maintenance time")
    if not created <= now < deadline or not 0 < deadline - created <= MAX_WINDOW:
        raise ValueError("Expired or unbounded policy maintenance")
    hashes = record["source_hashes"]
    if (not isinstance(hashes, list) or not 1 <= len(hashes) <= 2
            or any(not isinstance(value, str) or not DIGEST.match(value) for value in hashes)
            or source_hash not in hashes):
        raise ValueError("Unapproved source during policy maintenance")
    return record


def read(path, source_hash, now=None, owner=0):
    """Return the valid record, None when absent; raise on any unsafe or invalid file."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Unsafe policy maintenance path")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError("Unsafe policy maintenance file") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1 or info.st_size > 8192):
            raise ValueError("Unsafe policy maintenance file")
        for part in path.parents:
            entry = part.lstat()
            if (not stat.S_ISDIR(entry.st_mode) or entry.st_mode & 0o022
                    or entry.st_uid not in (0, owner, os.stat("/").st_uid)):
                raise ValueError("Unsafe policy maintenance parent")
        data = os.read(fd, 8193)
        if len(data) > 8192:
            raise ValueError("Oversized policy maintenance file")
        return validate(json.loads(data), source_hash, now)
    finally:
        os.close(fd)


def record(current_hash, allowed_hash, seconds, now=None):
    """A new record allowing the current and one replacement source for `seconds`."""
    now = time.time() if now is None else now
    if type(seconds) is not int or not 10 <= seconds <= MAX_WINDOW:
        raise ValueError("Maintenance lasts 10 to 180 seconds")
    hashes = list(dict.fromkeys([current_hash, allowed_hash]))
    value = {"version": 1, "transaction": "maintenance-" + str(int(now)), "created_at": now,
             "deadline": now + seconds, "source_hashes": hashes}
    validate(value, allowed_hash, now)
    return value


def publish(path, current, allowed, seconds):
    from tproxy.runtime import atomic
    value = record(current, allowed, seconds)
    atomic(Path(path), value)
    return value
