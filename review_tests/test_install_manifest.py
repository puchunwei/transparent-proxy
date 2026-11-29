"""Installation exercises use an empty staging prefix and a synthetic payload."""
import json
import importlib.util
import configparser
import shlex
import fcntl
import io
import multiprocessing
import os
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cli
from core import installation as inst


def verify_child(prefix, ready, done):
    ready.set()
    done.put(inst.verify_install(prefix))


class ManifestContract(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))
        # The staged image needs a trusted ancestry; a caller's TMPDIR may be shared.
        tmp = tempfile.TemporaryDirectory(dir="/tmp", prefix="tproxy-install-test-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.prefix = self.base / "image"
        self.prefix.mkdir()
        self.source = self.base / "source"
        for path, name in inst.FILES.items():
            src = self.source / name
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_text("fixture for " + name)
        source = patch.object(inst, "SOURCE", self.source)
        source.start()
        self.addCleanup(source.stop)
        doctor = patch.object(inst, "_doctor")
        self.doctor = doctor.start()
        self.addCleanup(doctor.stop)
        self.manifest = self.prefix / inst.MANIFEST

    def test_preview_install_repeat_and_uninstall(self):
        inst.install(self.prefix, dry_run=True)
        self.assertEqual(list(self.prefix.iterdir()), [])
        inst.install(self.prefix)
        self.assertTrue((self.prefix / "usr/local/bin/tproxy").is_symlink())
        before = self.manifest.read_bytes()
        inst.install(self.prefix)
        self.assertEqual(before, self.manifest.read_bytes())
        self.assertTrue(inst.uninstall(self.prefix, dry_run=True)["dry_run"])
        inst.uninstall(self.prefix)
        self.assertFalse(self.manifest.exists())
        self.assertFalse((self.prefix / "usr/local/bin/tproxy").is_symlink())

    def test_unowned_unit_and_symlink_prefix_are_rejected(self):
        unit = self.prefix / "usr/lib/systemd/system/transparent-proxy.service"
        unit.parent.mkdir(parents=True)
        unit.touch()
        with self.assertRaises(inst.InstallationError):
            inst.install(self.prefix)
        self.assertFalse(self.manifest.exists())
        link = self.base / "linked"
        link.symlink_to(self.prefix)
        with self.assertRaises(inst.InstallationError):
            inst.install(link)

    def test_unmanaged_target_and_foreign_manifest_are_not_overwritten(self):
        self.manifest.parent.mkdir(parents=True)
        self.manifest.write_text('{"product":"foreign"}')
        with self.assertRaises(inst.InstallationError):
            inst.install(self.prefix)
        self.assertEqual(self.manifest.read_text(), '{"product":"foreign"}')
        self.manifest.unlink()
        target = self.prefix / "usr/local/lib/transparent-proxy/cli.py"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"other")
        with self.assertRaises(inst.InstallationError):
            inst.install(self.prefix)
        self.assertEqual(target.read_bytes(), b"other")
        self.assertFalse(self.manifest.exists())

    def test_all_legacy_units_block_installation(self):
        units = ("transparent-proxy.service", "transparent-proxy-xray.service", "transparent-proxy-dns.service",
                 "transparent-proxy-dns-health.service", "transparent-proxy-dns-health.timer",
                 "transparent-proxy-gate.service", "transparent-proxy-audit.service",
                 "transparent-proxy-logs.service", "transparent-proxy-observe.service")
        directory = self.prefix / "etc/systemd/system"
        directory.mkdir(parents=True)
        for name in units:
            with self.subTest(unit=name):
                unit = directory / name
                unit.touch()
                with self.assertRaisesRegex(inst.InstallationError, "^Conflicting legacy service$"):
                    inst.install(self.prefix)
                self.assertFalse(self.manifest.exists())
                unit.unlink()
        self.assertTrue(inst.install(self.prefix)["installed"])

    def test_manifest_cannot_authorize_foreign_file_or_escape_prefix(self):
        inst.install(self.prefix)
        victim = self.base / "unrelated"
        victim.write_text("preserve")
        manifest = json.loads(self.manifest.read_text())
        manifest["files"]["../unrelated"] = next(iter(manifest["files"].values()))
        self.manifest.write_text(json.dumps(manifest))
        with self.assertRaises(inst.InstallationError):
            inst.uninstall(self.prefix)
        self.assertEqual(victim.read_text(), "preserve")

    def test_unmanaged_module_in_runtime_directory_is_not_adopted(self):
        library = self.prefix / "usr/local/lib/transparent-proxy"
        library.mkdir(parents=True)
        foreign = library / "argparse.py"
        foreign.write_text("fixture")
        with self.assertRaises(inst.InstallationError):
            inst.install(self.prefix)
        self.doctor.assert_not_called()
        self.assertEqual(list(library.iterdir()), [foreign])

    def test_extra_importable_file_after_install_refuses_launch(self):
        inst.install(self.prefix)
        library = self.prefix / "usr/local/lib/transparent-proxy"
        (library / "sitecustomize.py").touch()
        with self.assertRaises(inst.InstallationError):
            inst.verify_install(self.prefix)

    def test_prefix_with_writable_ancestor_is_rejected(self):
        unsafe = self.base / "unsafe"
        unsafe.mkdir()
        unsafe.chmod(0o777)
        prefix = unsafe / "image"
        prefix.mkdir()
        with self.assertRaises(inst.InstallationError):
            inst.install(prefix)
        self.assertEqual(list(prefix.iterdir()), [])

    def test_modified_binary_or_retargeted_link_blocks_uninstall(self):
        inst.install(self.prefix)
        target = self.prefix / "usr/local/lib/transparent-proxy/cli.py"
        original = target.read_bytes()
        target.write_bytes(b"edited")
        with self.assertRaises(inst.InstallationError):
            inst.uninstall(self.prefix)
        self.assertTrue(self.manifest.exists())
        target.write_bytes(original)
        link = self.prefix / "usr/local/bin/tproxy"
        link.unlink()
        link.symlink_to(self.base)
        with self.assertRaises(inst.InstallationError):
            inst.uninstall(self.prefix)
        self.assertTrue(target.exists())

    def test_parent_symlink_and_doctor_failure_leave_no_payload(self):
        staging = self.base / "other"
        staging.mkdir()
        (self.prefix / "usr").symlink_to(staging)
        with self.assertRaises(inst.InstallationError):
            inst.install(self.prefix)
        self.assertEqual(list(staging.iterdir()), [])
        (self.prefix / "usr").unlink()
        self.doctor.side_effect = inst.InstallationError("doctor failed")
        with self.assertRaises(inst.InstallationError):
            inst.install(self.prefix)
        self.assertEqual(list(self.prefix.iterdir()), [])

    def test_registered_config_is_preserved_then_purged(self):
        inst.install(self.prefix)
        config = self.prefix / "etc/transparent-proxy/device.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("synthetic")
        config.chmod(0o600)
        unrelated = config.with_name("other")
        unrelated.touch()
        inst.register_config(self.prefix, "etc/transparent-proxy/device.json")
        inst.uninstall(self.prefix)
        self.assertTrue(config.is_file())
        inst.uninstall(self.prefix, purge=True)
        self.assertFalse(config.exists())
        self.assertTrue(unrelated.exists())

    def test_changed_config_requires_manual_reconciliation_before_purge(self):
        inst.install(self.prefix)
        config = self.prefix / "etc/transparent-proxy/device.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("synthetic")
        config.chmod(0o600)
        inst.register_config(self.prefix, "etc/transparent-proxy/device.json")
        config.write_text("manual update")
        with self.assertRaises(inst.InstallationError):
            inst.uninstall(self.prefix, purge=True)
        self.assertTrue(config.exists())
        self.assertTrue(self.manifest.exists())

    def test_runtime_verification_rejects_missing_or_modified_worker(self):
        with self.assertRaises(inst.InstallationError):
            inst.verify_install(self.prefix)
        inst.install(self.prefix)
        self.assertIs(inst.verify_install(self.prefix), True)
        worker = self.prefix / "usr/local/lib/transparent-proxy/core/worker.py"
        worker.write_text("modified")
        with self.assertRaises(inst.InstallationError):
            inst.verify_install(self.prefix)

    def test_active_authorization_refuses_uninstall(self):
        inst.install(self.prefix)
        authorization = self.manifest.with_name("trial-authorization.json")
        authorization.touch()
        with self.assertRaisesRegex(inst.InstallationError, "off"):
            inst.uninstall(self.prefix)
        self.assertTrue(authorization.exists())
        self.assertTrue(inst.verify_install(self.prefix))

    def test_held_operator_lock_and_orphaned_ownership_refuse_uninstall(self):
        inst.install(self.prefix)
        path = self.manifest.with_name("operator.lock")
        with path.open("xb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(inst.InstallationError):
                inst.uninstall(self.prefix)
        self.manifest.with_name("ownership.json").touch()
        with self.assertRaises(inst.InstallationError):
            inst.uninstall(self.prefix)
        self.assertTrue(inst.verify_install(self.prefix))

    def test_live_service_audit_refuses_active_or_unverifiable_state(self):
        for rc, state in [(0, "active"), (0, "activating"), (1, ""), (0, "")]:
            with self.subTest(state=state), patch.object(inst.subprocess, "run") as run:
                run.return_value.returncode = rc
                run.return_value.stdout = state
                with self.assertRaises(inst.InstallationError):
                    inst._require_units_stopped()

    def test_cross_process_verification_waits_for_package_transaction(self):
        inst.install(self.prefix)
        context = multiprocessing.get_context("spawn")
        ready, done = context.Event(), context.Queue()
        proc = context.Process(target=verify_child, args=(self.prefix, ready, done))
        with inst._lock(self.prefix):
            proc.start()
            self.assertTrue(ready.wait(3))
            proc.join(0.1)
            self.assertTrue(proc.is_alive())
        proc.join(3)
        if proc.is_alive():
            proc.kill()
            proc.join()
            self.fail("Verification lock did not release")
        self.assertEqual(proc.exitcode, 0)
        self.assertTrue(done.get(timeout=1))

    def test_uninstall_failure_restores_removed_files(self):
        inst.install(self.prefix)
        before = self.manifest.read_bytes()
        replace = inst.os.replace
        def refuse(source, dest):
            if source == self.prefix / "usr/local/lib/transparent-proxy/core/worker.py":
                raise OSError("injected")
            return replace(source, dest)
        with patch.object(inst.os, "replace", side_effect=refuse), self.assertRaises(OSError):
            inst.uninstall(self.prefix)
        self.assertEqual(self.manifest.read_bytes(), before)
        self.assertTrue(inst.verify_install(self.prefix))

    def test_legacy_docker_gate_dropin_blocks_installation(self):
        dropin = self.prefix / "etc/systemd/system/docker.service.d/90-transparent-proxy-gate.conf"
        dropin.parent.mkdir(parents=True)
        dropin.write_text("[Unit]\nRequires=transparent-proxy-gate.service\n")
        with self.assertRaisesRegex(inst.InstallationError, "^Conflicting legacy service$"):
            inst.install(self.prefix)
        self.assertFalse(self.manifest.exists())

    def test_durable_capture_must_be_disabled_before_uninstall(self):
        inst.install(self.prefix)
        lifecycle = self.prefix / "etc/transparent-proxy/lifecycle.json"
        lifecycle.parent.mkdir(parents=True)
        for content in ('{"version": 1, "enabled": true}', "not json"):
            lifecycle.write_text(content)
            with self.subTest(content=content), self.assertRaisesRegex(inst.InstallationError, "tproxy disable"):
                inst.uninstall(self.prefix)
            self.assertTrue((self.prefix / inst.LINK).is_symlink())
        lifecycle.write_text('{"version": 1, "enabled": false}')
        self.assertTrue(inst.uninstall(self.prefix)["changed"])

    def test_public_payload_excludes_private_material_and_legacy_launchers(self):
        for name in inst.FILES.values():
            self.assertTrue(name.endswith((".py", ".service", ".timer", ".conf")))
            self.assertNotIn(name.split("/")[0], {"examples", "guard", "host", "policies", "reviews"})
        self.assertCountEqual([Path(name).name for name in inst.FILES.values() if name.endswith(".service")],
                              ["tproxy.service", "tproxy-core.service", "tproxy-gate.service",
                               "tproxy-network.service", "tproxy-boot.service"])
        self.assertFalse(any(name.endswith(".timer") for name in inst.FILES.values()))
        self.assertIn("systemd/docker.service.d/50-tproxy-gate.conf", inst.FILES.values())

    def directory_names(self):
        return {p.relative_to(self.prefix).as_posix() for p in self.prefix.rglob("*") if p.is_dir()}

    def test_installed_guard_payload(self):
        inst.install(self.prefix)
        files = json.loads(self.manifest.read_bytes())["files"]
        guard = "usr/local/lib/transparent-proxy/platforms/linux/guard/"
        expected = {guard + name + ".py" for name in
                    ("activation", "bootstrap", "bridge", "docker_network", "host_lock", "manager", "recovery")}
        self.assertEqual({name for name in files if name.startswith(guard)}, expected)
        for name in expected:
            self.assertTrue((self.prefix / name).is_file())

    def test_installed_guard_units_resolve_their_scripts(self):
        checkout = Path(__file__).resolve().parents[1]
        with patch.object(inst, "SOURCE", checkout):
            inst.install(self.prefix)
        library = "/usr/local/lib/transparent-proxy/"
        expected = {"gate": "core/worker.py gate", "network": "core/worker.py network", "boot": "core/worker.py boot"}
        for unit, command in expected.items():
            with self.subTest(unit=unit):
                parser = configparser.ConfigParser(interpolation=None)
                parser.read(self.prefix / f"etc/systemd/system/tproxy-{unit}.service")
                argv = shlex.split(parser["Service"]["ExecStart"])
                script, action = command.split()
                self.assertEqual(argv, ["/usr/bin/python3", "-B", library + script, action])
                if unit == "boot":
                    self.assertEqual(shlex.split(parser["Service"]["ExecStartPre"]),
                                     ["/usr/bin/python3", "-B", library + script, "bootstrap"])
                self.assertTrue((self.prefix / argv[2].lstrip("/")).is_file())
                # The gate's lock outlives the unit, as in the legacy deployment.
                self.assertNotIn("ExecStop", parser["Service"])
        dropin = (self.prefix / "etc/systemd/system/docker.service.d/50-tproxy-gate.conf").read_text()
        self.assertIn("After=tproxy-gate.service", dropin)
        self.assertNotIn("Requires=", dropin)

    def init_device(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["--prefix", str(self.prefix), "init", "--backend", "direct"]), 0)

    @staticmethod
    def load_host_lock():
        script = Path(__file__).resolve().parents[1] / "platforms/linux/guard/host_lock.py"
        spec = importlib.util.spec_from_file_location("tested_host_lock", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_gate_default_settings_render_nothing(self):
        host_lock = self.load_host_lock()
        with self.assertRaisesRegex(ValueError, "^No verified upstream addresses$"):
            host_lock.render(inst.GATE_DEFAULT["host_lock"])

    def test_gate_cli_requires_root_before_reading_settings(self):
        host_lock = self.load_host_lock()
        missing = self.prefix / "absent-settings.json"
        self.assertFalse(missing.exists())
        argv = ["host_lock.py", "--config", str(missing), "render"]
        with patch.object(sys, "argv", argv), patch.object(host_lock.os, "geteuid", return_value=1000), \
                patch.object(Path, "read_text", side_effect=AssertionError("unexpected read")) as read:
            with self.assertRaisesRegex(RuntimeError, "^Requires root$"):
                host_lock.main()
            read.assert_not_called()

    def test_gate_init_creates_neutral_registered_settings(self):
        inst.install(self.prefix)
        settings = self.prefix / "etc/transparent-proxy/settings.json"
        device = settings.with_name("device.json")
        settings.parent.mkdir()
        settings.write_text('{"operator":"fixture"}')
        settings.chmod(0o644)
        with redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["--prefix", str(self.prefix), "init", "--gate"]), 1)
        self.assertEqual(settings.read_text(), '{"operator":"fixture"}')
        self.assertFalse(device.exists())
        settings.unlink()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["--prefix", str(self.prefix), "init", "--gate"]), 0)
        self.assertEqual(json.loads(settings.read_bytes()), {"host_lock": {"proxy_ips": [], "proxy_port": 0}})
        self.assertEqual(settings.stat().st_mode & 0o777, 0o644)
        self.assertEqual(settings.stat().st_uid, os.geteuid())
        self.assertFalse(settings.with_name("lifecycle.json").exists())
        self.assertCountEqual(json.loads(self.manifest.read_bytes())["config"],
                              ["etc/transparent-proxy/settings.json", "etc/transparent-proxy/device.json"])
        inst.uninstall(self.prefix)
        self.assertTrue(settings.is_file())
        inst.uninstall(self.prefix, purge=True)
        self.assertFalse(settings.exists())

    def test_init_leaves_gate_opt_in(self):
        inst.install(self.prefix)
        self.init_device()
        self.assertFalse((self.prefix / "etc/transparent-proxy/settings.json").exists())
        self.assertFalse((self.prefix / "etc/transparent-proxy/lifecycle.json").exists())
        self.assertEqual(list(json.loads(self.manifest.read_bytes())["config"]), ["etc/transparent-proxy/device.json"])

    def test_directory_manifest_records_only_created_directories_deepest_first(self):
        (self.prefix / "etc").mkdir()
        before = self.directory_names()
        inst.install(self.prefix)
        manifest = json.loads(self.manifest.read_bytes())
        directories = manifest["directories"]
        self.assertCountEqual(directories, self.directory_names() - before)
        depths = [len(Path(name).parts) for name in directories]
        self.assertEqual(depths, sorted(depths, reverse=True))
        inst.install(self.prefix)
        self.assertEqual(json.loads(self.manifest.read_bytes())["directories"], directories)

        for bad in ["", ".", "..", "../outside", str(self.base), "etc/unrelated"]:
            with self.subTest(directory=bad):
                self.manifest.write_text(json.dumps({**manifest, "directories": [bad]}))
                with self.assertRaises(inst.InstallationError):
                    inst.uninstall(self.prefix, purge=True)
                self.assertTrue((self.prefix / inst.LINK).is_symlink())
        self.manifest.write_text(json.dumps(manifest))
        result = inst.uninstall(self.prefix, purge=True)
        self.assertEqual(self.directory_names(), before)
        self.assertEqual(list((self.prefix / "etc").iterdir()), [])
        self.assertEqual(result["retained_directories"], [])

    def test_directory_purge_after_real_init_restores_empty_prefix(self):
        inst.install(self.prefix)
        first = inst.uninstall(self.prefix, purge=True)
        self.assertEqual(list(self.prefix.iterdir()), [])
        self.assertEqual(first["retained_directories"], [])
        inst.install(self.prefix)
        self.init_device()
        config = self.prefix / "etc/transparent-proxy/device.json"
        self.assertIn("etc/transparent-proxy", json.loads(self.manifest.read_bytes())["directories"])
        tree_before = set(self.prefix.rglob("*"))
        inst.uninstall(self.prefix, purge=True, dry_run=True)
        self.assertEqual(set(self.prefix.rglob("*")), tree_before)
        self.assertTrue(config.is_file())
        result = inst.uninstall(self.prefix, purge=True)
        self.assertEqual(result["retained_directories"], [])
        self.assertEqual(list(self.prefix.iterdir()), [])

    def test_directory_ownership_survives_plain_uninstall_and_legacy_manifest(self):
        inst.install(self.prefix)
        self.init_device()
        config = self.prefix / "etc/transparent-proxy/device.json"
        inst.uninstall(self.prefix)
        self.assertTrue(config.is_file())
        self.assertFalse((self.prefix / "usr/local/lib/transparent-proxy").exists())
        self.assertIn("etc/transparent-proxy", json.loads(self.manifest.read_bytes())["directories"])
        inst.uninstall(self.prefix, purge=True)
        self.assertEqual(list(self.prefix.iterdir()), [])

        config.parent.mkdir(parents=True)
        inst.install(self.prefix)
        self.init_device()
        manifest = json.loads(self.manifest.read_bytes())
        self.assertNotIn("etc/transparent-proxy", manifest["directories"])
        before = self.directory_names()
        del manifest["directories"]
        self.manifest.write_text(json.dumps(manifest))
        inst.uninstall(self.prefix, purge=True)
        self.assertFalse(config.exists())
        self.assertEqual(self.directory_names(), before)

    def test_directory_purge_reports_nonempty_owned_directories_and_preserves_contents(self):
        inst.install(self.prefix)
        keep = self.prefix / "usr/local/lib/transparent-proxy/extra.txt"
        keep.write_bytes(b"operator content")
        result = inst.uninstall(self.prefix, purge=True)
        self.assertEqual(keep.read_bytes(), b"operator content")
        self.assertFalse(self.manifest.exists())
        retained = {"usr/local/lib/transparent-proxy", "usr/local/lib", "usr/local", "usr"}
        self.assertCountEqual(result["retained_directories"], retained)
        self.assertEqual(self.directory_names(), retained)
