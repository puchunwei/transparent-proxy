"""Boot-scoped authorization for a single systemd-managed activation."""
import json
import math
import re
import time
import uuid
from pathlib import Path

from core import lifecycle
from tproxy.config import Error
from tproxy.runtime import atomic


class Trial:
    """Mutating methods run under the same operator lock, including expiry."""
    def __init__(self, directory, ops, boot, clock=time.monotonic, *, runtime_identity=None):
        self.path = Path(directory) / "trial-authorization.json"
        self.ops = ops
        self.boot = boot
        self.clock = clock
        self.runtime = runtime_identity
        if runtime_identity is not None:
            self.validate_identity(runtime_identity, boot)

    @classmethod
    def live(cls, directory, ops, boot):
        _, activation = lifecycle.guard()
        return cls(directory, ops, boot, runtime_identity=activation.runtime_identity())

    @staticmethod
    def validate_identity(identity, boot):
        _, activation = lifecycle.guard()
        try:
            activation.validate_runtime(identity)
        except activation.GuardError as error:
            raise Error("Invalid authorization runtime identity") from error
        if identity["boot_id"] != boot:
            raise Error("Authorization boot and runtime identity differ")

    def current(self, record):
        return record["boot"] == self.boot and record.get("runtime_identity") == self.runtime

    def read(self):
        try:
            data = json.loads(self.path.read_bytes())
        except FileNotFoundError:
            return None
        keys = {"phase", "id", "boot", "deadline", "capture", "device"}
        if (not isinstance(data, dict) or set(data) not in (keys, keys | {"runtime_identity"})
                or data["phase"] not in ("arming", "trial", "committed")
                or not isinstance(data["id"], str) or not re.fullmatch(r"[a-f0-9]{32}", data["id"])
                or not isinstance(data["boot"], str) or not data["boot"]
                or not isinstance(data["device"], dict)
                or type(data["deadline"]) not in (float, int) or not math.isfinite(data["deadline"])
                or data["deadline"] <= 0
                or data["capture"] is not None and (
                    not isinstance(data["capture"], str) or not re.fullmatch(r"[a-f0-9]{32}", data["capture"]))
                or data["phase"] == "committed" and data["capture"] is None):
            raise Error("Invalid authorization")
        if "runtime_identity" in data:
            self.validate_identity(data["runtime_identity"], data["boot"])
        return data

    def start(self, device, seconds):
        if self.read() is not None or not 60 <= seconds <= 600:
            raise Error("Conflicting or invalid trial")
        self.ops.preflight(device)
        record = {"id": uuid.uuid4().hex, "phase": "arming", "boot": self.boot,
                  "deadline": self.clock() + seconds, "device": device, "capture": None}
        if self.runtime is not None:
            record["runtime_identity"] = self.runtime
        atomic(self.path, record)
        try:
            self.ops.arm(record["id"], seconds)
            record["phase"] = "trial"
            atomic(self.path, record)
        except BaseException:
            self.path.unlink()
            raise
        try:
            self.ops.start()
            record["capture"] = self.ops.capture()
            if not record["capture"] or self.clock() >= record["deadline"]:
                raise Error("Capture unavailable within trial")
            atomic(self.path, record)
        except BaseException:
            self.off()
            raise
        return record

    def startup(self, device, seconds=300):
        """Durable startup: verify capture once, then hold it for this boot without a rollback timer."""
        data = self.read()
        if data is not None:
            # Same-kernel legacy records cannot distinguish an existing container from its successor.
            if self.current(data) or (data["boot"] == self.boot and "runtime_identity" not in data):
                raise Error("An authorization already exists for this boot")
            if not self.ops.abandoned():
                raise Error("Resources remain from another boot")
            self.path.unlink()
        self.ops.preflight(device)
        record = {"id": uuid.uuid4().hex, "phase": "trial", "boot": self.boot,
                  "deadline": self.clock() + seconds, "device": device, "capture": None}
        if self.runtime is not None:
            record["runtime_identity"] = self.runtime
        atomic(self.path, record)
        try:
            self.ops.start()
            record["capture"] = self.ops.capture()
            if not record["capture"] or self.clock() >= record["deadline"]:
                raise Error("Capture unavailable at startup")
            record["phase"] = "committed"
            atomic(self.path, record)
        except BaseException:
            self.off()
            raise
        return record

    def commit(self):
        data = self.read()
        if (not data or not self.current(data) or data["phase"] != "trial"
                or not data["capture"] or data["capture"] != self.ops.capture()
                or self.clock() >= data["deadline"]):
            raise Error("Trial expired or capture changed")
        data["phase"] = "committed"
        atomic(self.path, data)
        # A queued expiry takes this same lock and sees the committed decision.
        return data["id"]

    def expire(self, transaction):
        data = self.read()
        if (data and self.current(data) and data["id"] == transaction
                and data["phase"] == "trial" and self.clock() >= data["deadline"]):
            self.off()

    def off(self):
        data = self.read()
        if data is None:
            return False
        if not self.current(data) and not (data["boot"] == self.boot and "runtime_identity" not in data):
            if not self.ops.abandoned():
                raise Error("Resources remain from another boot")
        else:
            self.ops.stop()
        self.path.unlink()
        return True
