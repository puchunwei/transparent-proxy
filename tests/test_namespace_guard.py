"""Validation tests complement real packet-path integration_namespace_guard.py."""
import importlib.util
import json
import os
import pathlib
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from tproxy.config import Error

SPEC = importlib.util.find_spec('tproxy.namespace_guard')
if SPEC:
    from tproxy.namespace_guard import validate, check_namespace, root_path, source_config, NamespaceWorker


class NamespaceGuardTest(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(SPEC, 'Missing fail-closed namespace worker implementation')
        self.base = {'expected_netns': 'net:[12345]', 'gateway': '172.18.0.1',
                     'state_dir': '/var/lib/test-worker', 'xray_binary': '/usr/bin/xray',
                     'asset_dir': '/usr/share/xray'}

    def test_invalid_input_cannot_broaden_capture_or_gateway_bypass(self):
        cases = [{'gateway': '8.8.8.8'}, {'gateway': '11.0.0.1'}, {'gateway': '127.0.0.1'},
                 {'gateway': '::1'}, {'expected_netns': 'net:[1];flush ruleset'},
                 {'expected_netns': 5}, {'state_dir': '/var/../etc'}, {'state_dir': '/'},
                 {'asset_dir': 'relative'}, {'socks_port': True}, {'socks_port': 0},
                 {'capture_mark': 0x7402}, {'lease_seconds': 2}, {'unknown': True},
                 {'interval_seconds': 30, 'lease_seconds': 30},
                 {'allow_root_owner_uid': True}, {'allow_root_owner_uid': -1}]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(Error):
                validate(dict(self.base, **case))

    def test_tcp22_opt_in_is_empty_by_default_and_restricted_to_canonical_cgnat(self):
        self.assertEqual(validate(self.base)['capture_tcp22_networks'], [])
        self.assertEqual(validate(dict(self.base, capture_tcp22_networks=['100.64.0.0/10', '100.100.0.0/16']))['capture_tcp22_networks'], ['100.64.0.0/10', '100.100.0.0/16'])
        for networks in (None, '100.64.0.0/10', ['10.0.0.0/8'], ['0.0.0.0/0'], ['100.64.1.1/10'], ['::/0'], [True], ['100.64.0.0/10'] * 129):
            with self.subTest(networks=networks), self.assertRaises(Error):
                validate(dict(self.base, capture_tcp22_networks=networks))

    def test_tcp22_capture_precedes_private_bypass_and_marks_every_original_packet(self):
        import tproxy.namespace_guard as ng
        from tproxy.config import validate as runtime_validate
        root = pathlib.Path(os.environ['TPROXY_TEST_ARTIFACTS'])
        with tempfile.TemporaryDirectory(dir=root) as folder:
            runtime_type = getattr(ng, 'NamespaceRuntime', None)
            self.assertIsNotNone(runtime_type, 'Namespace capture must override broad private bypass')
            runtime = runtime_type.__new__(runtime_type)
            runtime.c = runtime_validate({'state_dir': folder})
            runtime.capture_tcp22_networks = ['100.64.0.0/10']
            runtime.connected_networks = ['172.29.200.0/24', '100.90.0.0/24']
            runtime.gateway = '100.100.0.1'
            runtime.socks_port = 22
            runtime.meta = pathlib.Path(folder)/'prepared.json'
            runtime.meta.write_text(json.dumps({'bypass_networks': ['100.64.0.0/10']}))
            rules = runtime.render()
            override = rules.index('ip daddr { 100.64.0.0/10 } tcp dport 22')
            self.assertLess(override, rules.index('ip daddr @bypass4 return'))
            self.assertLess(rules.index('ct direction reply return'), override)
            self.assertLess(rules.index('ct status dnat return'), override)
            self.assertLess(rules.index('fib daddr type local return'), override)
            self.assertLess(rules.index('ip daddr { 172.29.200.0/24, 100.90.0.0/24 } return'), override)
            self.assertLess(rules.index('ip daddr 100.100.0.1 tcp dport 22 return'), override)
            self.assertIn('tcp dport 22 ct mark set 0x7401 meta mark set 0x7401 return', rules)
            self.assertNotIn('ct state new', rules[rules.rfind('\n', 0, override):rules.index('\n', override)])

    def test_connected_route_change_removes_stale_guard_exemptions_before_restart(self):
        worker = NamespaceWorker.__new__(NamespaceWorker)
        worker.c = validate(dict(self.base, capture_tcp22_networks=['100.64.0.0/10']))
        from types import SimpleNamespace
        worker.runtime = SimpleNamespace(connected_networks=['100.90.0.0/24'], read_connected=lambda: [])
        worker.ready = True
        seen = []
        worker.install_guard = lambda: seen.append(list(worker.runtime.connected_networks))
        self.assertTrue(worker.refresh_connected())
        self.assertEqual(seen, [[]])
        self.assertFalse(worker.ready)
        self.assertEqual(worker.error_stage, 'connected-routes')
        worker.c = validate(self.base)
        worker.runtime.read_connected = lambda: self.fail('Default worker must not poll connected routes')
        self.assertFalse(worker.refresh_connected())

    def test_default_namespace_capture_render_matches_generic_runtime(self):
        from tproxy.namespace_guard import NamespaceRuntime
        from tproxy.runtime import Runtime
        from tproxy.config import validate as runtime_validate
        root = pathlib.Path(os.environ['TPROXY_TEST_ARTIFACTS'])
        with tempfile.TemporaryDirectory(dir=root) as folder:
            runtime = NamespaceRuntime.__new__(NamespaceRuntime)
            runtime.capture_tcp22_networks = []
            runtime.c = runtime_validate({'state_dir': folder})
            runtime.meta = pathlib.Path(folder)/'prepared.json'
            runtime.meta.write_text(json.dumps({'bypass_networks': ['10.0.0.0/8']}))
            generic = Runtime.__new__(Runtime)
            generic.c = runtime.c
            generic.meta = runtime.meta
            self.assertEqual(runtime.render(), generic.render())

    def test_host_or_replaced_namespace_is_rejected(self):
        for current, host, expected in [('net:[1]', 'net:[1]', 'net:[1]'),
                                        ('net:[2]', 'net:[1]', 'net:[3]')]:
            with patch('os.readlink', side_effect=lambda p: current if p == '/proc/self/ns/net' else host):
                with self.assertRaises(Error):
                    check_namespace(expected)
        with patch('os.readlink', side_effect=lambda p: 'net:[2]' if p == '/proc/self/ns/net' else 'net:[1]'):
            self.assertEqual(check_namespace('net:[2]'), 'net:[2]')

    def test_optional_root_owner_does_not_trust_descendant_user_owned_paths(self):
        mapped = 4321
        cfg = validate(dict(self.base, allow_root_owner_uid=mapped))
        self.assertEqual(cfg['allow_root_owner_uid'], mapped)
        with patch.object(pathlib.Path, 'is_symlink', return_value=False), \
                patch.object(pathlib.Path, 'exists', return_value=True), \
                patch.object(pathlib.Path, 'is_dir', return_value=True), \
                patch.object(pathlib.Path, 'stat', return_value=SimpleNamespace(st_uid=mapped, st_mode=0o40755)):
            root_path('/', directory=True, allow_root_owner_uid=mapped)
            with self.assertRaisesRegex(Error, 'root-controlled'):
                root_path('/fixture', directory=True, allow_root_owner_uid=mapped)

    def test_generated_backend_has_only_gateway_socks_no_direct_fallback(self):
        cfg = source_config(validate(self.base))
        self.assertEqual(cfg['outbounds'], [{'tag': 'proxy', 'protocol': 'socks',
                         'settings': {'servers': [{'address': '172.18.0.1', 'port': 10808}]}}])
        self.assertNotIn('dns', cfg)
        self.assertNotIn('routing', cfg)

    def test_failed_status_inspection_still_reports_bounded_failure_without_error_text(self):
        root = pathlib.Path(os.environ['TPROXY_TEST_ARTIFACTS'])
        with tempfile.TemporaryDirectory(dir=root) as folder:
            worker = NamespaceWorker.__new__(NamespaceWorker)
            worker.state = pathlib.Path(folder)
            worker.namespace = 'net:[12345]'
            worker.error_stage = 'cleanup'
            def unavailable():
                raise Error('synthetic upstream credential must not appear')
            worker.status = unavailable
            worker.publish()
            status = json.loads((worker.state / 'worker-status.json').read_text())
            self.assertFalse(status['ready'])
            self.assertFalse(status['capture_active'])
            self.assertEqual(status['error_stage'], 'cleanup')
            self.assertEqual(status['namespace'], 'net:[12345]')
            self.assertNotIn('credential', json.dumps(status))

    def test_root_control_check_rejects_user_writable_or_symlink_state(self):
        # No root side effects: ordinary user-owned artifact directory is inherently unsafe.
        root = pathlib.Path(os.environ['TPROXY_TEST_ARTIFACTS'])
        with tempfile.TemporaryDirectory(dir=root) as folder:
            path = pathlib.Path(folder)
            path.chmod(0o777)
            with self.assertRaises(Error):
                root_path(path, directory=True)
            link = path / 'link'
            link.symlink_to('/var/lib')
            with self.assertRaises(Error):
                root_path(link, directory=True)

if __name__ == '__main__':
    unittest.main()
