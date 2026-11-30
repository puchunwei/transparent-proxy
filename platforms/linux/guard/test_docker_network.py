"""Fixed network provisioning with mocked process boundary, never real Docker."""
import contextlib
import copy
import importlib
import io
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
from manager import GuardError

CONFIG = {'name': 'ai-proxy', 'interface': 'br-ai-proxy', 'subnet': '172.16.234.0/24',
          'gateway': '172.16.234.1', 'mtu': 1450, 'internal': True}
OWNED = {'Id': 'a'*64, 'Name': 'ai-proxy', 'Driver': 'bridge', 'Internal': True,
         'EnableIPv6': False, 'Labels': {'com.unboundnetwork.proxy': 'explicit-v1'},
         'Options': {'com.docker.network.bridge.name': 'br-ai-proxy', 'com.docker.network.driver.mtu': '1450'},
         'IPAM': {'Driver': 'default', 'Options': None, 'Config': [{'Subnet': '172.16.234.0/24', 'Gateway': '172.16.234.1'}]},
         'Containers': {'synthetic-private-id': {'Name': 'do-not-expose', 'IPv4Address': '172.16.234.2/24'}}}


class DockerBoundary:
    def __init__(self, networks=(), addresses=(), created=None):
        self.networks = copy.deepcopy(list(networks)); self.addresses = addresses
        self.created = copy.deepcopy(created if created is not None else OWNED)
        self.commands = []; self.creates = 0

    def __call__(self, argv, **kwargs):
        self.commands.append(argv)
        if argv == ['/usr/bin/docker', 'network', 'ls', '--quiet', '--no-trunc']:
            output = '\n'.join(row['Id'] for row in self.networks)
        elif argv[:3] == ['/usr/bin/docker', 'network', 'inspect']:
            output = json.dumps([row for row in self.networks if row['Id'] in argv[3:]])
        elif argv == ['/usr/sbin/ip', '-j', '-4', 'address', 'show']:
            output = json.dumps(self.addresses)
        elif argv[:3] == ['/usr/bin/docker', 'network', 'create']:
            self.creates += 1
            expected = ['/usr/bin/docker', 'network', 'create', '--driver', 'bridge', '--internal',
                '--ipv6=false', '--subnet', '172.16.234.0/24', '--gateway', '172.16.234.1',
                '--opt', 'com.docker.network.bridge.name=br-ai-proxy',
                '--opt', 'com.docker.network.driver.mtu=1450',
                '--label', 'com.unboundnetwork.proxy=explicit-v1', 'ai-proxy']
            if argv != expected: raise AssertionError(f'Unsafe creation command: {argv}')
            self.networks.append(self.created); output = self.created['Id']
        else: raise AssertionError(f'Unexpected process: {argv}')
        return subprocess.CompletedProcess(argv, 0, output, '')


class NetworkTests(unittest.TestCase):
    def setUp(self):
        try: self.module = importlib.import_module('docker_network')
        except ModuleNotFoundError: self.fail('fixed-network provisioner is missing')

    def settings(self): return {'host_lock': {'docker_mode': 'explicit', 'proxy_network': copy.deepcopy(CONFIG)}}

    def test_explicit_retirement_does_not_contact_docker(self):
        def no_command(*a, **kw): self.fail('retired fixed bridge must not contact Docker')
        config = self.settings()
        config['host_lock']['proxy_network'] = None
        with self.assertRaises(ValueError):
            self.module.ensure(config, no_command)
        config['shared_gateway'] = False
        self.assertEqual(self.module.ensure(config, no_command), {'ready': True, 'created': False, 'network': None})

    def test_validates_and_copies_canonical_network_configuration(self):
        value = copy.deepcopy(CONFIG)
        self.assertEqual(self.module.validate_network_config(value), CONFIG)
        self.assertIsNot(self.module.validate_network_config(value), value)
        invalid = [None, [], {}, {**CONFIG, 'extra': 'injected'}]
        invalid += [{**CONFIG, key: value} for key, values in {
            'name': ['bridge', 'host', 'none', '', '-bad', 'ai;rm', True],
            'interface': ['docker0', 'lo', 'eth0', 'br-*', 'br-name-too-long12', None],
            'subnet': ['0.0.0.0/0', '8.8.8.0/24', '172.16.234.1/24', '172.16.234.0/31', None],
            'gateway': ['172.16.234.0', '172.16.234.255', '172.16.235.1', '0.0.0.0', True],
            'mtu': [True, '1450', 575, 65536], 'internal': [False, 1, 'true']}.items() for value in values]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError): self.module.validate_network_config(value)

    def test_creates_one_internal_owned_bridge_then_is_idempotent(self):
        boundary = DockerBoundary(); settings = self.settings(); before = copy.deepcopy(settings)
        first = self.module.ensure(settings, run=boundary)
        self.assertEqual(first, {'ready': True, 'created': True, 'network': CONFIG})
        self.assertEqual(self.module.ensure(settings, run=boundary), {'ready': True, 'created': False, 'network': CONFIG})
        self.assertEqual(boundary.creates, 1)
        self.assertEqual(settings, before)
        self.assertNotIn('do-not-expose', json.dumps(first))

    def test_rejects_nonexplicit_or_bad_settings_before_process_execution(self):
        for value in [{}, None, {'host_lock': []}, {'host_lock': {'docker_mode': 'legacy', 'proxy_network': CONFIG}},
                      {'host_lock': {'docker_mode': 'explicit', 'proxy_network': {**CONFIG, 'internal': False}}}]:
            boundary = DockerBoundary()
            with self.subTest(value=value), self.assertRaises(ValueError): self.module.ensure(value, run=boundary)
            self.assertEqual(boundary.commands, [])

    def test_rejects_existing_unowned_or_incompatible_network_without_recreating(self):
        changes = [{'Driver': 'macvlan'}, {'Internal': False}, {'Internal': 1}, {'EnableIPv6': True}, {'Labels': {}},
            {'Options': {}}, {'Options': {**OWNED['Options'], 'com.docker.network.driver.mtu': '1500'}},
            {'IPAM': {'Config': [{'Subnet': '172.16.235.0/24', 'Gateway': '172.16.235.1'}]}},
            {'IPAM': {'Config': [{'Subnet': '172.16.234.0/24', 'Gateway': '172.16.234.2'}]}},
            {'IPAM': {'Config': OWNED['IPAM']['Config'] + [{'Subnet': '10.0.0.0/24', 'Gateway': '10.0.0.1'}]}},
            {'IPAM': {'Config': [{**OWNED['IPAM']['Config'][0], 'IPRange': '172.16.234.128/25'}]}}]
        for change in changes:
            boundary = DockerBoundary([{**OWNED, **change}])
            with self.subTest(change=change), self.assertRaises(ValueError): self.module.ensure(self.settings(), run=boundary)
            self.assertEqual(boundary.creates, 0)

    def test_rejects_other_network_interface_overlap_gateway_and_host_conflicts(self):
        other = {**OWNED, 'Name': 'foreign', 'Id': 'b'*64}
        for network in [other, {**other, 'Options': {}, 'IPAM': {'Config': [{'Subnet': '172.16.0.0/16'}]}}]:
            boundary = DockerBoundary([network])
            with self.subTest(network=network), self.assertRaises(ValueError): self.module.ensure(self.settings(), run=boundary)
            self.assertEqual(boundary.creates, 0)
        for addresses in [
            [{'ifname': 'br-ai-proxy', 'addr_info': []}],
            [{'ifname': 'eth1', 'addr_info': [{'family': 'inet', 'local': '172.16.234.1', 'prefixlen': 32}]}],
            [{'ifname': 'eth1', 'addr_info': [{'family': 'inet', 'local': '172.16.1.1', 'prefixlen': 16}]}]]:
            boundary = DockerBoundary(addresses=addresses)
            with self.subTest(addresses=addresses), self.assertRaises(ValueError): self.module.ensure(self.settings(), run=boundary)
            self.assertEqual(boundary.creates, 0)

    def test_existing_owned_bridge_address_is_permitted(self):
        boundary = DockerBoundary([OWNED], [{'ifname': 'br-ai-proxy', 'addr_info': [
            {'family': 'inet', 'local': '172.16.234.1', 'prefixlen': 24}]}])
        self.assertTrue(self.module.ensure(self.settings(), run=boundary)['ready'])
        self.assertEqual(boundary.creates, 0)

    def test_default_host_and_none_networks_allow_null_or_empty_ipam_config(self):
        for config in [None, []]:
            defaults = [{'Id': char*64, 'Name': name, 'Driver': driver,
                'Internal': False, 'EnableIPv6': False, 'Options': None,
                'Labels': {}, 'IPAM': {'Driver': 'default', 'Options': None, 'Config': config},
                'Containers': {}} for char, name, driver in [('b', 'host', 'host'), ('c', 'none', 'null')]]
            boundary = DockerBoundary(defaults)
            with self.subTest(config=config):
                self.assertTrue(self.module.ensure(self.settings(), run=boundary)['ready'])
                self.assertEqual(boundary.creates, 1)
                self.assertFalse(self.module.ensure(self.settings(), run=boundary)['created'])

    def test_null_ipam_does_not_exempt_bridges_or_unknown_named_drivers(self):
        for name, driver in [('foreign', 'bridge'), ('host', 'bridge'), ('none', 'bridge'),
                             ('foreign', 'host'), ('foreign', 'null'), ('none', 'host'), ('host', 'null')]:
            boundary = DockerBoundary([{'Id': 'b'*64, 'Name': name, 'Driver': driver,
                'Options': None, 'IPAM': {'Driver': 'default', 'Options': None, 'Config': None}}])
            with self.subTest(name=name, driver=driver), self.assertRaises(ValueError):
                self.module.ensure(self.settings(), run=boundary)
            self.assertEqual(boundary.creates, 0)

    def test_malformed_foreign_inventory_fails_before_network_creation(self):
        other = {**OWNED, 'Name': 'foreign', 'Options': {}, 'IPAM': {'Config': []}}
        for change in [{'Options': []}, {'Options': 'invalid'}, {'IPAM': []},
                       {'IPAM': {'Config': None}}, {'IPAM': {'Config': [None]}},
                       {'IPAM': {'Config': [{'Subnet': 'not-a-subnet'}]}}]:
            boundary = DockerBoundary([{**other, **change}])
            with self.subTest(change=change), self.assertRaises(ValueError): self.module.ensure(self.settings(), run=boundary)
            self.assertEqual(boundary.creates, 0)

    def test_revalidates_created_object_and_never_deletes_on_failure(self):
        boundary = DockerBoundary(created={**OWNED, 'Internal': False})
        with self.assertRaises(ValueError): self.module.ensure(self.settings(), run=boundary)
        self.assertEqual(boundary.creates, 1)
        self.assertTrue(all('rm' not in command and 'remove' not in command for command in boundary.commands))

    def test_failed_process_and_malformed_inventory_do_not_leak_output_or_create(self):
        for response in [subprocess.CompletedProcess([], 1, 'private-secret', 'private-secret'),
                         subprocess.CompletedProcess([], 0, 'private-secret', ''),
                         subprocess.CompletedProcess([], 0, '[]', '')]:
            commands = []
            def run(argv, **kwargs):
                commands.append(argv)
                if 'ls' in argv: return subprocess.CompletedProcess(argv, 0, 'a'*64, '')
                return response
            with self.subTest(response=response), self.assertRaises((ValueError, RuntimeError)) as error:
                self.module.ensure(self.settings(), run=run)
            self.assertNotIn('private-secret', str(error.exception))
            self.assertFalse(any('create' in command for command in commands))

    def test_cli_requires_root_and_trusted_config_before_ensure(self):
        with patch.object(self.module.os, 'geteuid', return_value=1000), patch.object(self.module, 'ensure') as ensure:
            with contextlib.redirect_stderr(io.StringIO()): self.assertEqual(self.module.main(['ensure', '--config', '/synthetic/settings.json']), 1)
            ensure.assert_not_called()
        with patch.object(self.module.os, 'geteuid', return_value=0), patch.object(self.module, 'load_config', side_effect=ValueError('private-secret')):
            output = io.StringIO()
            with contextlib.redirect_stderr(output): self.assertEqual(self.module.main(['ensure', '--config', '/synthetic/settings.json']), 1)
            self.assertNotIn('private-secret', output.getvalue())

    def test_config_loader_rejects_arbitrary_mapped_owner_before_trust_exception(self):
        # Root-owned-leaf and ancestor checks use existing guard helpers.
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'settings.json'; path.write_text(json.dumps({'allow_root_owner_uid': 1000}))
            path.chmod(0o600)
            info = list(path.stat()); info[4] = 0
            with patch.object(self.module.os, 'fstat', return_value=os.stat_result(info)), patch.object(self.module, 'trusted_path') as trust:
                with self.assertRaises(ValueError): self.module.load_config(path)
                trust.assert_not_called()

    def test_config_loader_requires_root_leaf_and_trusted_ancestors(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'settings.json'
            owner = os.stat('/').st_uid
            value = {**self.settings(), 'allow_root_owner_uid': owner}
            path.write_text(json.dumps(value))
            path.chmod(0o600)
            with self.assertRaises(GuardError): self.module.load_config(path)
            info = list(path.stat()); info[4] = 0
            with patch.object(self.module.os, 'fstat', return_value=os.stat_result(info)), patch.object(self.module, 'trusted_path') as trust:
                self.assertEqual(self.module.load_config(path), value)
                trust.assert_called_once_with(path, owner)
            with patch.object(self.module.os, 'fstat', return_value=os.stat_result(info)), patch.object(self.module, 'trusted_path', side_effect=GuardError('unsafe-path')):
                with self.assertRaises(GuardError): self.module.load_config(path)
            link = Path(directory)/'link.json'; link.symlink_to(path)
            with self.assertRaises(OSError): self.module.load_config(link)

    def test_config_owner_must_match_the_filesystem_root(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'settings.json'
            path.touch(mode=0o600)
            info = list(path.stat())
            info[4] = 0
            leaf = os.stat_result(info)
            info[4] = 1234
            with patch.object(os, 'fstat', return_value=leaf), patch.object(os, 'stat', return_value=os.stat_result(info)), \
                    patch.object(self.module, 'trusted_path') as trust:
                for owner in (1234, 505):
                    value = {'allow_root_owner_uid': owner}
                    path.write_text(json.dumps(value))
                    if owner == 1234:
                        self.assertEqual(self.module.load_config(path), value)
                    else:
                        with self.assertRaisesRegex(ValueError, '^network-config-owner$'):
                            self.module.load_config(path)
                trust.assert_called_once_with(path, 1234)


if __name__ == '__main__': unittest.main()
