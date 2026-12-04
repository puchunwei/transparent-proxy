"""Compatibility of installation ownership with the released v0.4.0 manager."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import types
from unittest.mock import patch

from core import installation as inst
from review_tests.test_upgrade import FakeHost, Fixture, WORKER, quiet


class Identity(Fixture):
    def setUp(self):
        linux = patch("platform.system", return_value="Linux")
        linux.start()
        self.addCleanup(linux.stop)
        super().setUp()
        self.manifest_path = self.prefix / inst.MANIFEST

    def identity(self):
        info = self.prefix.stat()
        return {"uid": os.geteuid(), "device": info.st_dev, "inode": info.st_ino}

    def put_identity(self, identity):
        data = json.loads(self.manifest_path.read_bytes())
        data["identity"] = identity
        self.manifest_path.write_text(json.dumps(data))

    def pin(self, name=None):
        device = self.prefix / inst.CONFIG
        device.parent.mkdir(parents=True, exist_ok=True)
        device.write_text(json.dumps({"expect": {"hostname": name or os.uname().nodename}}))
        durable = device.with_name("durable.json")
        durable.write_text(json.dumps({"version": 1, "device_sha256": hashlib.sha256(device.read_bytes()).hexdigest()}))
        for path in (device, durable):
            path.chmod(0o600)

    def test_unchanged_v040_verify_preserves_original_manifest_bytes(self):
        self.put_identity(self.identity())
        before = self.manifest_path.read_bytes()
        self.assertTrue(inst.verify_install(self.prefix))
        self.assertEqual(self.manifest_path.read_bytes(), before)

    def test_copied_prefix_refused_even_with_matching_pinned_hostname(self):
        self.pin()
        self.put_identity(self.identity())
        other = self.base / "copy"
        shutil.copytree(self.prefix, other, symlinks=True)
        with self.assertRaises(inst.InstallationError):
            inst.verify_install(other)

    def test_system_remount_and_interim_candidate_migrate_after_verification(self):
        self.pin()
        previous = dict(self.identity(), device=self.identity()["device"]+1)
        interim = {"uid": os.geteuid(), "hostname": os.uname().nodename}
        with patch.object(inst, "SYSTEM_ROOT", self.prefix, create=True):
            for identity in (previous, interim):
                with self.subTest(identity=identity):
                    self.put_identity(identity)
                    self.assertTrue(inst.verify_install(self.prefix))
                    self.assertEqual(json.loads(self.manifest_path.read_bytes())["identity"], self.identity())

    def test_changed_identity_needs_intact_release_before_replace(self):
        self.pin()
        self.put_identity(dict(self.identity(), device=self.identity()["device"]+1))
        content = {k: (self.prefix / k).read_bytes() for k in inst.FILES}
        modes = {k: (self.prefix / k).stat().st_mode & 0o777 for k in inst.FILES}
        before = self.manifest_path.read_bytes()
        (self.prefix / WORKER).unlink()
        with patch.object(inst, "SYSTEM_ROOT", self.prefix, create=True), self.assertRaises(inst.InstallationError):
            inst.replace_release(self.prefix, content, modes)
        self.assertFalse((self.prefix / WORKER).exists())
        self.assertEqual(self.manifest_path.read_bytes(), before)

    def test_foreign_or_unpinned_system_rejected_without_adoption(self):
        self.put_identity(dict(self.identity(), device=self.identity()["device"]+1))
        with patch.object(inst, "SYSTEM_ROOT", self.prefix, create=True):
            for state in ("absent", "foreign", "changed"):
                if state == "foreign":
                    self.pin("other-workstation")
                if state == "changed":
                    self.pin()
                    with (self.prefix / inst.CONFIG).open("ab") as out:
                        out.write(b" ")
                before = self.manifest_path.read_bytes()
                with self.subTest(state=state), self.assertRaises(inst.InstallationError):
                    inst.verify_install(self.prefix)
                self.assertEqual(self.manifest_path.read_bytes(), before)

    def test_released_manager_rolls_back_after_candidate_verify_and_site_failure(self):
        root = Path(__file__).resolve().parents[1]
        tree = self.base / "released"
        archive = subprocess.run(["git", "-C", str(root), "archive", "v0.4.0"], capture_output=True)
        if archive.returncode:
            self.skipTest("cross-version test requires the v0.4.0 git tag")
        with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as files:
            for relative in inst.FILES.values():
                path = tree / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(files.extractfile(relative).read())

        def load(path):
            module = types.ModuleType(path.stem)
            module.__file__ = str(path)
            exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
            return module

        old = load(tree / "core/installation.py")
        manager = load(tree / "core/upgrade.py")
        manager.inst = old
        prefix = self.base / "released-prefix"
        prefix.mkdir()
        host = FakeHost(prefix)
        with patch.object(old, "_doctor"):
            old.install(prefix)
        plan, directory = manager.prepare(host, prefix=prefix, source=root, state=self.state,
                                          check=["/usr/local/sbin/site-check"], smoke=lambda _: None)
        manager = load(directory / "manager" / inst.LIB / "core/upgrade.py")
        manager.inst = load(directory / "manager" / inst.LIB / "core/installation.py")
        start = host.start
        checked = []

        def start_and_verify():
            start()
            script = prefix / inst.LIB / "core/installation.py"
            candidate = script.read_bytes() == (root / "core/installation.py").read_bytes()
            load(script).verify_install(prefix)
            checked.append(candidate)

        host.start = start_and_verify
        host.check = lambda argv, timeout, release, directory, since: int(release == plan["new_release"])
        with patch.object(manager, "HEALTH_SECONDS", 0), patch.object(manager, "SETTLE_SECONDS", 0):
            result = manager.execute(directory, host, prefix=prefix, out=quiet, sleep=lambda _: None)
        self.assertEqual(result, "rolled_back")
        self.assertEqual(checked, [True, False])
        self.assertEqual(old.installed_release(prefix)[0], plan["old"])
        self.assertTrue(old.verify_install(prefix))
        steps = json.loads((directory / "status.json").read_bytes())["steps"]
        self.assertEqual(next(s for s in steps if s["step"] == "rolling-back")["failures"], ["site-check:exit-1"])
