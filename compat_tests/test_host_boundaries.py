"""Host lock settings selection and the v1 resolver's rejection boundary."""
import contextlib
import io
import json
import stat
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT / "platforms/linux/guard"), str(ROOT / "platforms/linux"), *sys.path]):
    import host_lock
    import render_nft


class HostLockSelection(unittest.TestCase):
    override = Path("/fixture/overrides/lock.json")

    def invoke(self, args, *, override_text=None, writable=False):
        self.reads = []
        self.rendered = []

        def read(path):
            self.reads.append(path)
            if path == self.override:
                return override_text
            if path.match("/etc/*/settings.json"):
                return '{"host_lock":{"selection":"system"}}'
            self.fail("Unexpected settings role")

        def metadata(path):
            mode = 0o666 if writable and path == self.override else 0o644
            return SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | mode)

        def render(settings, *, protected_only):
            self.rendered.append((settings, protected_only))
            return "synthetic rules"

        with contextlib.ExitStack() as stack:
            for hook in (
                patch.object(sys, "argv", ["host-lock", "render", *args]),
                patch.object(host_lock.os, "geteuid", return_value=0),
                patch.object(Path, "read_text", read),
                patch.object(Path, "lstat", metadata),
                patch.object(Path, "is_symlink", return_value=False),
                patch.object(host_lock, "render", render),
                patch.object(host_lock, "run", side_effect=AssertionError("External command")),
            ):
                stack.enter_context(hook)
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            host_lock.main()

    def test_default_reads_system_settings(self):
        self.invoke([])
        self.assertEqual(self.reads, [Path("/etc/transparent-proxy/settings.json")])
        self.assertEqual(self.rendered, [({"selection": "system"}, False)])

    def test_explicit_file_selects_its_own_lock(self):
        self.invoke(["--config", str(self.override), "--protected-only"],
                    override_text='{"host_lock":{"selection":"override"}}')
        self.assertEqual(self.reads, [self.override])
        self.assertEqual(self.rendered, [({"selection": "override"}, True)])

    def test_invalid_override_cannot_fall_back(self):
        for text, writable, error in (("{", False, json.JSONDecodeError),
                                      ("{}", False, KeyError),
                                      ('{"host_lock":{}}', True, RuntimeError)):
            with self.subTest(error=error), self.assertRaises(error):
                self.invoke(["--config", str(self.override)], override_text=text, writable=writable)
            self.assertEqual(self.reads, [self.override])
            self.assertEqual(self.rendered, [])


class ResolverAcceptance(unittest.TestCase):
    def test_other_private_resolvers_remain_ineligible_for_unified_nft(self):
        # Isolate the resolver check from unrelated device-specific mode settings.
        mode = {"plain": True, "legacy_compat": False}
        for servers in (["10.76.81.93"], ["10.76.81.93", "10.76.81.94"]):
            settings = {"policy_dns": {"internal_servers": servers,
                                       "public_server": "203.0.113.73", "bootstrap_domains": []}}
            with self.subTest(servers=servers), patch.object(
                    render_nft.policy_dns, "managed_options", return_value=mode):
                self.assertEqual(render_nft.policy_dns.options(settings)["internal_servers"], servers)
                with self.assertRaisesRegex(ValueError, "Lease and candidate must agree"):
                    render_nft.render(settings)
