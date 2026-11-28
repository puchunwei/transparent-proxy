"""Recovery contract tests; all process/network boundaries are simulated."""
import copy
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('candidate_recovery', Path(__file__).with_name('recovery.py'))
r = importlib.util.module_from_spec(spec) if spec else None
if spec and spec.loader and Path(spec.origin).exists():
    spec.loader.exec_module(r)

BOOT = 'abc-boot'
NS = 'net:[12345]'
TOKEN = 'a' * 32

def table(family, name, token):
    return [{'table': {'family': family, 'name': name, 'comment': 'transparent-proxy-owner:' + token}},
            {'chain': {'family': family, 'table': name, 'name': 'owner_' + token}}]

def snapshot():
    return {'namespace': NS, 'boot_id': BOOT,
            'capture': table('ip', 'namespace_proxy', TOKEN),
            'guard': table('inet', 'namespace_egress_guard', hashlib.sha256((BOOT + NS).encode()).hexdigest()[:32]),
            'owner': {'boot_id': BOOT, 'netns': NS, 'token': TOKEN,
                      'capture_mark': 0x7401, 'route_table': 17441, 'rule_priority': 17441,
                      'nft_table': 'namespace_proxy'},
            'rules': [{'priority': 17441, 'table': 17441, 'fwmark': '0x7401', 'src': 'all'}],
            'routes': [{'type': 'local', 'dst': 'default', 'dev': 'lo'}]}


class RecoveryMachine:
    """Synthetic process identities and namespace handles; no host access."""
    host_namespace = 'net:[1]'

    def __init__(self):
        self.identities = {pid: SimpleNamespace(pid=pid, starttime='7', namespace=f'net:[{pid}]')
                           for pid in (101, 102)}
        self.identity_failures = set()

    def containers(self):
        return [SimpleNamespace(pid=pid) for pid in self.identities]

    def identity(self, pid):
        if pid in self.identity_failures: raise r.GuardError('identity')
        return self.identities[pid]

    @contextlib.contextmanager
    def namespace(self, identity):
        yield identity.pid


class SimulatedRecovery(r.Recovery):
    """Replace command/filesystem boundaries, retaining real cleanup decisions."""
    def __init__(self):
        super().__init__('/nonexistent-recovery-fixture')
        self.system = RecoveryMachine()
        self.snapshots = {}
        for pid, identity in self.system.identities.items():
            data = snapshot()
            data['namespace'] = identity.namespace
            data['owner']['netns'] = identity.namespace
            token = hashlib.sha256((BOOT + identity.namespace).encode()).hexdigest()[:32]
            data['guard'] = table('inet', 'namespace_egress_guard', token)
            self.snapshots[pid] = data
        token = hashlib.sha256((BOOT + '\n' + self.system.host_namespace).encode()).hexdigest()[:32]
        self.host_owner = dict(boot_id=BOOT, netns=self.system.host_namespace, token=token)
        self.host_capture = table('ip', 'atlas_transparent', token)
        self.host_lock = [{'table': {'family': 'inet', 'name': 'ai_egress_lock', 'comment': 'ai-egress-lock:v1'}},
                          {'chain': {'family': 'inet', 'table': 'ai_egress_lock', 'name': 'owner_ai_egress_lock'}}]
        self.mutations = []
        self.failed_action = None
        self.active = False
        self.reactivate_after = None
        self.barrier_failure_after = None

    def owner(self, path):
        return copy.deepcopy(self.snapshots[int(path.parent.name)]['owner'])

    def command(self, argv, fd=None, check=True):
        def reply(value):
            return subprocess.CompletedProcess(argv, 0, value, '')
        if argv[0] == '/usr/bin/systemctl':
            if argv[1] == 'show':
                if len(self.mutations) == self.barrier_failure_after: raise r.RecoveryError('command-failed')
                if argv[-1] == '--property=LoadState': return reply('LoadState=loaded\n')
                return reply('LoadState=loaded\nActiveState=' + ('active' if self.active else 'inactive') +
                             '\nMainPID=' + ('200' if self.active else '0') +
                             '\nControlPID=0\nTasksCurrent=0\nControlGroup=\n')
            if argv[1:3] != ['disable', '--now']: raise AssertionError(argv)
        elif argv[:4] == ['nft', '-j', 'list', 'table']:
            if fd is None:
                rows = self.host_capture if argv[-1] == 'atlas_transparent' else self.host_lock
            else:
                rows = self.snapshots[fd]['capture' if argv[-1] == 'namespace_proxy' else 'guard']
            if rows is None: return subprocess.CompletedProcess(argv, 1, '', 'No such file or directory')
            return reply(json.dumps({'nftables': rows}))
        elif argv[:3] == ['ip', '-j', '-4']:
            return reply(json.dumps(self.snapshots[fd]['rules' if argv[3] == 'rule' else 'routes'] if fd else []))
        elif argv == ['/usr/bin/python3', r.CONTROLLER, 'disable']:
            self.host_capture = None
        elif argv[:3] == ['nft', 'delete', 'table']:
            if (fd, argv[-1]) == self.failed_action: raise r.RecoveryError('command-failed')
            if fd is None:
                if argv != ['nft', 'delete', 'table', 'inet', 'ai_egress_lock']: raise AssertionError(argv)
                self.host_lock = None
            else:
                self.snapshots[fd]['capture' if argv[-1] == 'namespace_proxy' else 'guard'] = None
        elif argv[:3] == ['ip', 'rule', 'del']:
            self.snapshots[fd]['rules'] = []
        elif argv[:3] == ['ip', 'route', 'del']:
            self.snapshots[fd]['routes'] = []
        else:
            raise AssertionError(argv)
        self.mutations.append((fd, list(argv)))
        if len(self.mutations) == self.reactivate_after: self.active = True
        return reply('')

    @contextlib.contextmanager
    def isolated(self):
        def read_text(path, *args, **kwargs):
            if path == Path('/proc/sys/kernel/random/boot_id'): return BOOT
            if path == r.OLD_STATE / 'ownership.json': return json.dumps(self.host_owner)
            raise AssertionError(f'unexpected read: {path}')
        with patch.object(r.Path, 'read_text', read_text), patch.object(r.Path, 'iterdir', return_value=[]), \
                patch.object(r.Path, 'exists', return_value=False), \
                patch.object(r.subprocess, 'run', side_effect=AssertionError('host access forbidden')):
            yield


class AggregatedRecoveryTests(unittest.TestCase):
    def assert_second_namespace_and_host_clean(self, task):
        self.assertIsNone(task.snapshots[102]['capture'])
        self.assertIsNone(task.snapshots[102]['guard'])
        self.assertEqual(task.snapshots[102]['rules'], [])
        self.assertEqual(task.snapshots[102]['routes'], [])
        self.assertIsNone(task.host_capture)
        self.assertIsNone(task.host_lock)

    def test_namespace_owner_refusal_does_not_block_other_namespace_or_host(self):
        task = SimulatedRecovery()
        task.snapshots[101]['owner']['boot_id'] = 'stale'
        original = copy.deepcopy(task.snapshots[101])
        with task.isolated(), self.assertRaises(r.RecoveryError) as failure: task.cleanup()
        self.assert_second_namespace_and_host_clean(task)
        self.assertEqual(task.snapshots[101], original)
        self.assertEqual(str(failure.exception), 'recovery-incomplete')

    def test_identity_and_command_errors_are_aggregated_and_host_cleanup_continues(self):
        for failure in ('identity', 'command'):
            task = SimulatedRecovery()
            if failure == 'identity': task.system.identity_failures.add(101)
            else: task.failed_action = (101, 'namespace_proxy')
            with self.subTest(failure=failure), task.isolated(), self.assertRaises((r.RecoveryError, r.GuardError)) as error:
                task.cleanup()
            self.assert_second_namespace_and_host_clean(task)
            self.assertEqual(str(error.exception), 'recovery-incomplete')

    def test_inventory_failure_cleans_owned_host_but_reports_namespaces_unrecovered(self):
        task = SimulatedRecovery()
        original = copy.deepcopy(task.snapshots)
        with task.isolated(), patch.object(task.system, 'containers', side_effect=r.GuardError('command')), \
                patch.object(r.os, 'geteuid', return_value=0), patch.object(r.os, 'readlink', return_value='net:[1]'), \
                patch.object(r.Recovery, 'apply', side_effect=task.cleanup), patch('builtins.print') as output:
            result = r.main(['--apply'])
        self.assertIsNone(task.host_capture)
        self.assertIsNone(task.host_lock)
        self.assertEqual(task.snapshots, original)
        self.assertEqual(result, 1)
        report = json.loads(output.call_args.args[0])
        self.assertFalse(report['recovered'])
        self.assertEqual(report['error'], 'recovery-incomplete')
        self.assertEqual(report['failures'], [{'scope': 'inventory', 'error': 'container-inventory-failed'}])

    def test_reactivation_during_failed_inventory_still_aborts_host_mutations(self):
        task = SimulatedRecovery()
        def failed_inventory():
            task.active = True
            raise r.GuardError('command')
        with task.isolated(), patch.object(task.system, 'containers', side_effect=failed_inventory), \
                self.assertRaises((r.RecoveryError, r.GuardError)) as error:
            task.cleanup()
        self.assertEqual(str(error.exception), 'services-still-active')
        self.assertEqual(task.mutations, [])
        self.assertIsNotNone(task.host_capture)
        self.assertIsNotNone(task.host_lock)

    def test_host_capture_refusal_still_removes_exact_owned_host_lock(self):
        task = SimulatedRecovery()
        task.host_capture[1]['chain']['name'] = 'owner_foreign'
        original = copy.deepcopy(task.host_capture)
        with task.isolated(), self.assertRaises(r.RecoveryError) as failure: task.cleanup()
        self.assertEqual(task.host_capture, original)
        self.assertIsNone(task.host_lock)
        self.assertIn((None, ['nft', 'delete', 'table', 'inet', 'ai_egress_lock']), task.mutations)
        self.assertNotIn((None, ['/usr/bin/python3', r.CONTROLLER, 'disable']), task.mutations)
        self.assertEqual(str(failure.exception), 'recovery-incomplete')

    def test_multiple_failures_return_nonzero_with_bounded_scopes(self):
        task = SimulatedRecovery()
        task.snapshots[101]['owner']['boot_id'] = 'stale'
        task.host_capture[1]['chain']['name'] = 'owner_foreign'
        task.host_lock[0]['table']['comment'] = 'foreign'
        with task.isolated(), patch.object(r.os, 'geteuid', return_value=0), \
                patch.object(r.os, 'readlink', return_value='net:[1]'), \
                patch.object(r.Recovery, 'apply', side_effect=task.cleanup), patch('builtins.print') as output:
            result = r.main(['--apply'])
        self.assertEqual(result, 1)
        report = json.loads(output.call_args.args[0])
        self.assertFalse(report['recovered'])
        self.assertEqual(report['error'], 'recovery-incomplete')
        self.assertEqual({row['scope'] for row in report['failures']}, {'namespace', 'host-capture', 'host-lock'})

    def test_process_reactivation_inside_namespace_aborts_all_later_mutations(self):
        task = SimulatedRecovery()
        task.reactivate_after = 1
        with task.isolated(), self.assertRaisesRegex(r.RecoveryError, 'services-still-active'):
            task.cleanup()
        self.assertEqual(task.mutations, [(101, ['nft', 'delete', 'table', 'ip', 'namespace_proxy'])])
        self.assertIsNotNone(task.snapshots[102]['capture'])
        self.assertIsNotNone(task.host_lock)

    def test_process_reactivation_after_host_disable_keeps_lock_untouched(self):
        task = SimulatedRecovery()
        task.system.identities.clear()
        task.reactivate_after = 1
        with task.isolated(), self.assertRaisesRegex(r.RecoveryError, 'services-still-active'):
            task.cleanup()
        self.assertEqual(task.mutations, [(None, ['/usr/bin/python3', r.CONTROLLER, 'disable'])])
        self.assertIsNotNone(task.host_lock)

    def test_unverifiable_stop_barrier_is_not_aggregated_as_namespace_failure(self):
        task = SimulatedRecovery()
        task.barrier_failure_after = 1
        with task.isolated(), self.assertRaisesRegex(r.RecoveryError, '^command-failed$'):
            task.cleanup()
        self.assertEqual(task.mutations, [(101, ['nft', 'delete', 'table', 'ip', 'namespace_proxy'])])
        self.assertIsNotNone(task.host_lock)

    def test_busy_manager_or_worker_lock_aborts_every_remaining_mutation(self):
        for busy in ('manager.lock', 'namespaces/101/controller.lock'):
            task = SimulatedRecovery()
            handles = {}
            def open_lock(path, *args):
                fd = len(handles) + 900
                handles[fd] = str(path)
                return fd
            def flock(fd, flags):
                if handles[fd].endswith(busy): raise BlockingIOError()
            with self.subTest(busy=busy), task.isolated(), \
                    patch.object(r.Path, 'exists', return_value=True), patch.object(r, 'trusted_path'), \
                    patch.object(r.os, 'open', side_effect=open_lock), \
                    patch.object(r.os, 'fstat', return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)), \
                    patch.object(r.os, 'close'), patch.object(r.fcntl, 'flock', side_effect=flock), \
                    self.assertRaisesRegex(r.RecoveryError, '^controller-still-active$'):
                task.cleanup()
            self.assertEqual(task.mutations, [])
            self.assertIsNotNone(task.host_lock)

    def test_unverifiable_worker_lock_is_also_a_global_barrier(self):
        task = SimulatedRecovery()
        def flock(fd, flags):
            if fd == 901: raise OSError('fixture lock failure, must not be reported verbatim')
        with task.isolated(), patch.object(r.Path, 'exists', return_value=True), \
                patch.object(r, 'trusted_path'), patch.object(r.os, 'open', side_effect=[900, 901, 902]), \
                patch.object(r.os, 'fstat', return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)), \
                patch.object(r.os, 'close'), patch.object(r.fcntl, 'flock', side_effect=flock), \
                self.assertRaises(r.RecoveryError):
            task.cleanup()
        self.assertEqual(task.mutations, [])

    def test_success_is_idempotent_and_never_stops_original_xray_service(self):
        task = SimulatedRecovery()
        with task.isolated():
            task.apply()
            task.apply()
        self.assert_second_namespace_and_host_clean(task)
        self.assertIsNone(task.snapshots[101]['guard'])
        stopped = [argv[-1] for _, argv in task.mutations if argv[0] == '/usr/bin/systemctl']
        self.assertEqual(stopped, list(r.UNITS) * 2)
        self.assertNotIn('xray-client.service', stopped)
        self.assertFalse(any('flush' in argv for _, argv in task.mutations))


class CgroupRecoveryTests(unittest.TestCase):
    def verify(self, mountinfo, existing, tasks):
        task = r.Recovery()
        checked = []
        reply = subprocess.CompletedProcess([], 0, 'LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0\nTasksCurrent=0\nControlGroup=/fixture\n', '')
        def read_text(path, *args, **kwargs):
            if path == Path('/proc/self/mountinfo'): return mountinfo
            if path in tasks: return tasks[path]
            raise FileNotFoundError(path)
        def is_dir(path):
            checked.append(path)
            return path in existing
        with patch.object(task, 'command', return_value=reply), patch.object(r.Path, 'read_text', read_text), \
                patch.object(r.Path, 'is_dir', is_dir), patch.object(r.Path, 'iterdir', return_value=[]), \
                patch.object(r.Path, 'rglob', lambda path, pattern: [p for p in tasks if p.is_relative_to(path)]), \
                patch.object(r.os, 'walk', lambda path, **kwargs: [(str(parent), [], ['cgroup.procs'])
                    for parent in sorted({path, *(p.parent for p in tasks if p.is_relative_to(path))})]):
            task.verify_stopped(('ai-egress-manager.service',))
        return checked

    def test_v1_systemd_mount_tasks_are_checked_even_when_v2_path_is_absent(self):
        directory = Path('/sys/fs/cgroup/systemd/fixture')
        mounts = '1 0 0:1 /container-root /sys/fs/cgroup/systemd rw - cgroup cgroup rw,name=systemd\n'
        with self.assertRaisesRegex(r.RecoveryError, 'cgroup-still-active'):
            self.verify(mounts, {directory}, {directory / 'cgroup.procs': '', directory / 'child/cgroup.procs': '200\n'})

    def test_v1_and_v2_empty_trees_pass(self):
        for kind, target in [('cgroup cgroup rw,name=systemd', '/sys/fs/cgroup/systemd'),
                             ('cgroup2 cgroup rw', '/sys/fs/cgroup')]:
            directory = Path(target) / 'fixture'
            with self.subTest(kind=kind):
                checked = self.verify(f'1 0 0:1 / {target} rw - {kind}\n', {directory}, {directory / 'cgroup.procs': ''})
                self.assertIn(directory, checked)

    def test_unknown_mount_or_missing_directory_or_task_file_is_not_success(self):
        directory = Path('/sys/fs/cgroup/fixture')
        for mounts, existing, tasks in [('', {directory}, {directory / 'cgroup.procs': ''}),
                ('1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n', set(), {}),
                ('1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n', {directory}, {})]:
            with self.subTest(mounts=mounts, existing=existing, tasks=tasks), self.assertRaises(r.RecoveryError):
                self.verify(mounts, existing, tasks)

class OwnershipTests(unittest.TestCase):
    def test_feature_exists(self):
        self.assertTrue(hasattr(r, 'namespace_actions'), 'owner-verified recovery is missing')

    def setUp(self):
        if self._testMethodName != 'test_feature_exists' and not hasattr(r, 'namespace_actions'):
            self.skipTest('feature missing (see test_feature_exists)')

    def test_owned_resources_only_produce_exact_deletes(self):
        actions = r.namespace_actions(snapshot())
        self.assertEqual(len(actions), 4)
        self.assertEqual(actions[0], ['nft', 'delete', 'table', 'ip', 'namespace_proxy'])
        self.assertIn(['ip', 'rule', 'del', 'priority', '17441', 'fwmark', '0x7401/0xffffffff', 'lookup', '17441'], actions)
        self.assertFalse(any('flush' in a for a in actions))

    def test_stale_boot_or_namespace_refuses_every_resource(self):
        for field, value in [('boot_id', 'other'), ('netns', 'net:[77]')]:
            s = snapshot(); s['owner'][field] = value
            with self.subTest(field=field), self.assertRaises(r.RecoveryError): r.namespace_actions(s)

    def test_foreign_rule_routes_guard_table_and_missing_owner_refuse(self):
        cases = []
        s = snapshot(); s['owner'] = None; cases.append(s)
        s = snapshot(); s['rules'][0]['fwmask'] = '0xff'; cases.append(s)
        s = snapshot(); s['rules'][0]['goto'] = 2; cases.append(s)
        s = snapshot(); s['routes'][0]['gateway'] = '10.0.0.1'; cases.append(s)
        s = snapshot(); s['rules'] *= 2; cases.append(s)
        s = snapshot(); s['guard'][0]['table']['comment'] = 'foreign'; cases.append(s)
        s = snapshot(); s['capture'][0]['table']['family'] = 'inet'; cases.append(s)
        s = snapshot(); s['capture'][1]['chain']['name'] = 'owner_foreign'; cases.append(s)
        for s in cases:
            with self.subTest(snapshot=s), self.assertRaises(r.RecoveryError): r.namespace_actions(s)

    def test_clean_namespace_does_not_require_state(self):
        s = snapshot(); s.update(capture=None, guard=None, owner=None, rules=[], routes=[])
        self.assertEqual(r.namespace_actions(s), [])

    def test_guard_can_be_recovered_after_worker_removed_capture_owner(self):
        s = snapshot(); s.update(capture=None, owner=None, rules=[], routes=[])
        self.assertEqual(r.namespace_actions(s), [['nft', 'delete', 'table', 'inet', 'namespace_egress_guard']])

    def test_host_lock_requires_exact_scoped_marker(self):
        data = [{'table': {'family': 'inet', 'name': 'ai_egress_lock', 'comment': 'ai-egress-lock:v1'}},
                {'chain': {'family': 'inet', 'table': 'ai_egress_lock', 'name': 'owner_ai_egress_lock'}}]
        self.assertEqual(r.host_lock_actions(data), [['nft', 'delete', 'table', 'inet', 'ai_egress_lock']])
        for key, value in [('family', 'ip'), ('table', 'foreign'), ('name', 'foreign')]:
            bad = copy.deepcopy(data); bad[1]['chain'][key] = value
            with self.subTest(key=key), self.assertRaises(r.RecoveryError): r.host_lock_actions(bad)

    def test_default_command_performs_no_host_probe_or_mutation(self):
        with patch.object(r.subprocess, 'run', side_effect=AssertionError('host access forbidden')), patch('builtins.print') as output:
            self.assertEqual(r.main([]), 0)
        plan = json.loads(output.call_args.args[0])
        self.assertFalse(plan['apply'])
        self.assertIn('xray-client.service', plan['preserve'])

    def test_manager_must_be_stopped_before_network_mutation(self):
        class Busy(r.Recovery):
            def stop_units(self): self.events.append('stop')
            def verify_stopped(self): raise r.RecoveryError('manager-active')
            def cleanup(self): self.events.append('cleanup')
        task = Busy(); task.events = []
        with self.assertRaises(r.RecoveryError): task.apply()
        self.assertEqual(task.events, ['stop'])

    def test_refusal_reports_bounded_reason(self):
        with patch.object(r.os, 'geteuid', return_value=0), patch.object(r.os, 'readlink', return_value=NS), patch.object(r.Recovery, 'apply', side_effect=r.RecoveryError('foreign-host-lock')), patch('builtins.print') as output:
            self.assertEqual(r.main(['--apply']), 1)
        self.assertEqual(json.loads(output.call_args.args[0])['error'], 'foreign-host-lock')

    def test_foreign_rule_referencing_owned_route_table_is_not_ignored(self):
        task = r.Recovery()
        results = [subprocess.CompletedProcess([], 0, json.dumps([{'priority': 18000, 'table': 17441, 'src': 'all'}]), ''),
                   subprocess.CompletedProcess([], 0, '[]', '')]
        with patch.object(task, 'command', side_effect=results):
            rules, routes = task.policy(None, 17441, 17441)
        self.assertEqual(len(rules), 1)
        s = snapshot(); s.update(rules=rules, routes=routes)
        with self.assertRaises(r.RecoveryError): r.namespace_actions(s)

    def test_namespace_identity_change_stops_before_delete(self):
        task = r.Recovery('/nonexistent-recovery-fixture')
        identity = r.System.identity(__import__('os').getpid())
        identity = type(identity)(identity.pid, identity.starttime, NS)
        with patch.object(task, 'verify_stopped'), patch.object(task, 'nft_table', side_effect=[snapshot()['capture'], snapshot()['guard']]), patch.object(task, 'owner', return_value=snapshot()['owner']), patch.object(task, 'policy', return_value=(snapshot()['rules'], snapshot()['routes'])), patch.object(task.system, 'identity', return_value=None), patch.object(task, 'command') as command:
            with self.assertRaises(r.RecoveryError): task.cleanup_namespace(identity, 99, BOOT)
            command.assert_not_called()

    def test_apply_refuses_non_host_namespace_without_any_mutation(self):
        with patch.object(r.os, 'geteuid', return_value=0), patch.object(r.os, 'readlink', side_effect=['net:[1]', 'net:[2]']), patch.object(r.Recovery, 'apply') as apply, patch('builtins.print') as output:
            self.assertEqual(r.main(['--apply']), 1)
        apply.assert_not_called()
        self.assertEqual(json.loads(output.call_args.args[0])['error'], 'host-namespace-required')

    def test_cgroup_tasks_refuse_even_when_systemd_claims_inactive(self):
        task = r.Recovery()
        reply = subprocess.CompletedProcess([], 0, 'LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0\nTasksCurrent=0\nControlGroup=/fixture\n', '')
        def read_text(path, *args, **kwargs):
            if path == Path('/proc/self/mountinfo'): return '1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n'
            return '123\n'
        with patch.object(task, 'command', return_value=reply), patch.object(r.Path, 'is_dir', return_value=True), patch.object(r.Path, 'rglob', return_value=[Path('/fixture/cgroup.procs')]), patch.object(r.Path, 'read_text', read_text):
            with self.assertRaisesRegex(r.RecoveryError, 'cgroup-still-active'): task.verify_stopped()

    def test_legacy_preflight_requires_boot_namespace_derived_token(self):
        task = r.Recovery()
        owned = table('ip', 'atlas_transparent', TOKEN)
        owner = dict(boot_id=BOOT, netns=NS, token=TOKEN)
        with patch.object(task, 'nft_table', return_value=owned), patch.object(task, 'policy', return_value=([], [])), patch.object(r.Path, 'read_text', side_effect=[json.dumps(owner), BOOT]), patch.object(r.System, 'host_namespace', new_callable=__import__('unittest').mock.PropertyMock, return_value=NS):
            with self.assertRaisesRegex(r.RecoveryError, 'legacy-owner-unverifiable'): task.preflight_legacy()

    def test_manager_is_verified_before_legacy_stop_can_run_exec_stop_post(self):
        class Order(r.Recovery):
            def preflight_legacy(self): pass
            def nft_table(self, *args): return None
            def command(self, argv, *args, **kwargs):
                if 'disable' in argv: self.events.append(argv[-1])
                return subprocess.CompletedProcess([], 0, 'LoadState=loaded\n', '')
            def verify_stopped(self, units=None): self.events.append('barrier')
        task = Order(); task.events = []; task.stop_units()
        self.assertIn('barrier', task.events)
        self.assertLess(task.events.index('barrier'), task.events.index('transparent-proxy.service'))

    def test_missing_units_are_not_mutated(self):
        task = r.Recovery()
        with patch.object(task, 'preflight_legacy'), patch.object(task, 'verify_stopped'), patch.object(task, 'nft_table', return_value=None), patch.object(task, 'command', return_value=subprocess.CompletedProcess([], 0, 'LoadState=not-found\n', '')) as command:
            task.stop_units()
        self.assertTrue(all('disable' not in call.args[0] for call in command.call_args_list))

    def test_missing_nft_table_requires_positive_absence_evidence(self):
        task = r.Recovery()
        with patch.object(task, 'command', return_value=subprocess.CompletedProcess([], 1, '', 'Operation not permitted')):
            with self.assertRaises(r.RecoveryError): task.nft_table(None, 'inet', 'ai_egress_lock')
        with patch.object(task, 'command', return_value=subprocess.CompletedProcess([], 1, '', 'No such file or directory')):
            self.assertIsNone(task.nft_table(None, 'inet', 'ai_egress_lock'))

if __name__ == '__main__': unittest.main()

class PreserveBackendTests(unittest.TestCase):
    def test_preserved_backend_is_neither_stopped_nor_required_inactive(self):
        task=r.Recovery(preserve_backend=True)
        calls=[]
        def command(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv,0,'LoadState=loaded\n','')
        with patch.object(task,'preflight_legacy'),patch.object(task,'nft_table',return_value=None),patch.object(task,'command',side_effect=command),patch.object(task,'_verify_stopped') as verify:
            task.stop_units();task.verify_stopped()
        self.assertFalse(any('transparent-proxy-xray.service' in argv for argv in calls))
        self.assertEqual(verify.call_args.args[0],tuple(u for u in r.UNITS if u!='transparent-proxy-xray.service'))
        self.assertEqual(len([c for c in calls if c[1]=='disable']),3)

    def test_preserve_backend_plan_reports_preservation(self):
        self.assertIn('transparent-proxy-xray.service',r.plan(preserve_backend=True)['preserve'])

    def test_preservation_keeps_cleanup_and_owner_refusals(self):
        for foreign in (False,True):
            task=SimulatedRecovery()
            task.units=tuple(u for u in r.UNITS if u!='transparent-proxy-xray.service')
            if foreign:task.snapshots[101]['owner']['boot_id']='foreign'
            with self.subTest(foreign=foreign),task.isolated():
                if foreign:
                    with self.assertRaises(r.RecoveryIncomplete):task.apply()
                else:task.apply()
            self.assertIsNone(task.snapshots[102]['capture'])
            self.assertIsNone(task.snapshots[102]['guard'])
            self.assertIsNone(task.host_capture)
            self.assertIsNone(task.host_lock)
            self.assertFalse(any('transparent-proxy-xray.service' in argv for _,argv in task.mutations))
