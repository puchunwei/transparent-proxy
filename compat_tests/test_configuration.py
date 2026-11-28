import io
import json
import runpy
import stat
import sys
import unittest
from contextlib import ExitStack, redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import mock_open, patch

from platforms.linux.guard import manager
from platforms.linux import controller


class ConfigurationTests(unittest.TestCase):
    def test_controller_default_paths(self):
        self.assertEqual(controller.BASE, Path("/var/lib/transparent-proxy/host/runtime"))
        self.assertEqual(controller.STATE, Path("/var/lib/transparent-proxy/host"))
        self.assertEqual(controller.OWNERSHIP, Path("/var/lib/transparent-proxy/host/ownership.json"))
        self.assertEqual(controller.SOURCE, Path("/etc/xray/config.json"))
        self.assertEqual(controller.DEVICE["xray_binary"], "/usr/local/bin/xray")
        self.assertEqual(controller.DEVICE["asset_dir"], "/usr/local/share/xray")
        self.assertEqual(controller.DEVICE["owner_user"], "root")

    def test_controller_cli_requires_explicit_config(self):
        error = io.StringIO()
        with (
            patch.object(sys, "argv", ["controller", "render"]),
            patch.object(Path, "lstat", side_effect=AssertionError) as check_path,
            patch.object(Path, "read_text", side_effect=AssertionError) as read,
            patch("subprocess.run", side_effect=AssertionError) as run,
            redirect_stderr(error),
            self.assertRaises(SystemExit) as result,
        ):
            runpy.run_path(controller.__file__, run_name="__main__")
        self.assertEqual(result.exception.code, 2)
        self.assertIn("--config", error.getvalue())
        check_path.assert_not_called()
        read.assert_not_called()
        run.assert_not_called()

    def test_manager_cli_requires_explicit_config(self):
        error = io.StringIO()
        with (
            patch.object(manager, "load_settings", side_effect=AssertionError) as load,
            patch.object(manager.os, "geteuid", side_effect=AssertionError) as uid,
            redirect_stderr(error),
            self.assertRaises(SystemExit) as result,
        ):
            manager.main([])
        self.assertEqual(result.exception.code, 2)
        self.assertIn("--config", error.getvalue())
        load.assert_not_called()
        uid.assert_not_called()

    def test_configure_selects_device_paths_and_root_values_win(self):
        path = Path("/fixtures/explicit.json")
        device = {
            "base_dir": "/fixtures/base",
            "state_dir": "/fixtures/state",
            "source_config": "/fixtures/source",
            "xray_binary": "/fixtures/backend",
            "asset_dir": "/fixtures/assets",
            "owner_user": "fixture",
            "bypass_hosts": ["device.example"],
            "health_urls": {},
            "public_probe_url": "https://probe.example/status",
        }
        legacy = {
            "bypass_hosts": ["legacy.example"],
            "force_proxy_domains": ["old.example"],
            "public_probe_mode": "observe",
            "socks_address": "ignored.example",
        }
        legacy_path = Path("/fixtures/base/settings.json")
        records = {path: json.dumps(device), legacy_path: json.dumps(legacy)}
        info = SimpleNamespace(st_mode=0o644, st_uid=0)
        with ExitStack() as stack:
            for key in ("BASE", "STATE", "SOURCE", "OWNERSHIP", "DEVICE"):
                stack.enter_context(patch.object(controller, key, None))
            stack.enter_context(patch.object(Path, "lstat", return_value=info))
            stack.enter_context(patch.object(Path, "exists", lambda p: p in records))
            stack.enter_context(patch.object(Path, "read_text", lambda p: records[p]))
            controller.configure(path)
            self.assertEqual(controller.DEVICE["owner_user"], "fixture")
            self.assertEqual(controller.BASE, Path("/fixtures/base"))
            self.assertEqual(controller.STATE, Path("/fixtures/state"))
            self.assertEqual(controller.SOURCE, Path("/fixtures/source"))
            self.assertEqual(controller.OWNERSHIP, Path("/fixtures/state/ownership.json"))
            self.assertEqual(controller.read_settings(), {
                **device, "force_proxy_domains": ["old.example"], "public_probe_mode": "observe",
            })
            del records[legacy_path]
            self.assertEqual(controller.read_settings(), device)

    def test_invalid_explicit_device_is_rejected_before_legacy_lookup(self):
        path = Path("/fixtures/invalid.json")
        info = SimpleNamespace(st_mode=0o644, st_uid=0)
        with (
            patch.object(Path, "lstat", return_value=info),
            patch.object(Path, "read_text", autospec=True, return_value="{}") as read,
            patch.object(controller, "read_settings", side_effect=AssertionError) as fallback,
            self.assertRaises(ValueError),
        ):
            controller.configure(path)
        read.assert_called_once_with(path)
        fallback.assert_not_called()

    def manager_settings(self, raw):
        config = Path("/fixtures/manager.json")
        leaf = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)
        with (
            patch.object(manager.os, "open", return_value=99) as opened,
            patch.object(manager.os, "fdopen", mock_open(read_data=json.dumps(raw))),
            patch.object(manager.os, "fstat", return_value=leaf),
            patch.object(manager.os, "walk", return_value=[]),
            patch.object(manager, "trusted_path"),
            patch.object(manager, "trusted_python"),
            patch.object(manager, "ensure_directory"),
        ):
            try:
                return manager.load_settings(config)
            finally:
                opened.assert_called_once_with(config, manager.os.O_RDONLY | manager.os.O_NOFOLLOW)

    def test_manager_default_path_roles(self):
        values = self.manager_settings({})
        library = Path("/usr/local/lib/transparent-proxy")
        self.assertEqual(Path(values["library_dir"]), library)
        self.assertEqual(Path(values["state_dir"]), Path("/var/lib/transparent-proxy/guard"))
        self.assertEqual(Path(values["asset_dir"]), library / "assets")
        self.assertEqual(Path(values["xray_binary"]), library / "bin" / "xray")
        self.assertEqual(values["worker_python"], "/usr/bin/python3")

    def test_manager_explicit_fields_override_defaults_independently(self):
        raw = {
            "worker_python": "/fixtures/interpreter/python",
            "library_dir": "/fixtures/modules",
            "state_dir": "/fixtures/data",
            "xray_binary": "/fixtures/executable/backend",
            "asset_dir": "/fixtures/assets",
            "socks_port": 21081,
            "interval_seconds": 5,
        }
        values = self.manager_settings(raw)
        self.assertEqual({key: values[key] for key in raw}, raw)

    def test_manager_rejects_invalid_explicit_settings(self):
        for raw in ({"unrecognized": 1}, {"socks_port": 0}):
            with self.subTest(raw=raw), self.assertRaises(manager.GuardError):
                self.manager_settings(raw)
