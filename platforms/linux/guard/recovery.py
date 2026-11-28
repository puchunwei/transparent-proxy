#!/usr/bin/env python3
"""Candidate full emergency recovery. Default prints a plan and never probes the host.

--apply is a separate, explicit root operation; it is NOT authorized by candidate
verification. No component is started, no global ruleset is flushed, and original
xray-client, Docker and local workstation services are preserved. Unmarked legacy host capture
cannot be proved owned and is refused for manual incident review.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from manager import System, GuardError, trusted_path, SAFE_ENV

UNITS = ('ai-egress-manager.service', 'transparent-proxy.service',
         'transparent-proxy-xray.service', 'ai-egress-lock.service')
GUARD_STATE = '/var/lib/transparent-proxy/guard'
GUARD_SETTINGS = '/etc/transparent-proxy/settings.json'
CONTROLLER = '/usr/local/lib/transparent-proxy/platforms/linux/controller.py'
OLD_STATE = Path('/var/lib/transparent-proxy/host')
BINS = {'nft': '/usr/sbin/nft', 'ip': '/usr/sbin/ip'}

class RecoveryError(Exception):
    """Bounded stage identifiers only; no command output or credentials."""


class RecoveryBarrierError(RecoveryError):
    """Controller inactivity cannot be proved: abort every remaining mutation."""


class RecoveryIncomplete(RecoveryError):
    def __init__(self, failures):
        super().__init__('recovery-incomplete')
        self.failures = failures


RECOVERY_FAILURES = (RecoveryError, GuardError, OSError, ValueError, KeyError, TypeError)


def error_code(error):
    if isinstance(error, (RecoveryError, GuardError)) and re.fullmatch(r'[a-z][a-z0-9-]{0,80}', str(error)):
        return str(error)
    return 'recovery-refused-or-incomplete'


def cgroup_mount(mountinfo):
    """Locate systemd's visible hierarchy, including v1 container bind mounts."""
    legacy, unified = [], []
    for line in mountinfo.splitlines():
        fields = line.split()
        try:
            separator = fields.index('-')
            filesystem, _, options = fields[separator + 1:separator + 4]
            if separator < 6: raise ValueError()
        except ValueError: raise RecoveryError('cgroup-mount-unverifiable') from None
        if filesystem == 'cgroup' and 'name=systemd' in options.split(','):
            target = legacy
        elif filesystem == 'cgroup2':
            target = unified
        else:
            continue
        decoded = re.sub(r'\\(040|011|012|134)', lambda m: chr(int(m[1], 8)), fields[4])
        path = Path(decoded)
        if not path.is_absolute() or '..' in path.parts:
            raise RecoveryError('cgroup-mount-unverifiable')
        target.append(path)
    # Hybrid systemd uses its named v1 hierarchy. Ambiguous mounts are refused.
    candidates = legacy or unified
    if len(candidates) != 1: raise RecoveryError('cgroup-mount-unverifiable')
    return candidates[0]


def number(value):
    if isinstance(value, bool): raise ValueError()
    return int(str(value), 16 if str(value).startswith('0x') else 10)


def owned_table(rows, family, name, token):
    if not isinstance(token, str) or not re.fullmatch(r'[a-f0-9]{32}', token):
        raise RecoveryError('owner-token-invalid')
    tables = [r['table'] for r in rows if 'table' in r]
    markers = [r['chain'] for r in rows if 'chain' in r and r['chain'].get('name', '').startswith('owner_')]
    if (len(tables) != 1 or tables[0].get('family') != family or tables[0].get('name') != name or
            tables[0].get('comment') not in (None, 'transparent-proxy-owner:' + token) or
            len(markers) != 1 or markers[0].get('name') != 'owner_' + token or
            markers[0].get('family') != family or markers[0].get('table') != name):
        raise RecoveryError('foreign-nft-owner')


def exact_policy(rules, routes, priority, mark, route_table):
    if len(rules) > 1 or len(routes) > 1: raise RecoveryError('foreign-policy')
    for rule in rules:
        if set(rule) - {'priority', 'src', 'table', 'fwmark', 'fwmask', 'protocol'}:
            raise RecoveryError('foreign-policy-rule')
        try:
            valid = (number(rule['priority']) == priority and number(rule['table']) == route_table and
                     number(rule['fwmark']) == mark and number(rule.get('fwmask', '0xffffffff')) == 0xffffffff and
                     rule.get('src', 'all') == 'all')
        except (ValueError, KeyError, TypeError): valid = False
        if not valid: raise RecoveryError('foreign-policy-rule')
    for route in routes:
        if (set(route) - {'type', 'dst', 'dev', 'table', 'protocol', 'scope', 'flags', 'prefsrc'} or
                route.get('type') != 'local' or route.get('dst') not in ('default', '0.0.0.0/0') or
                route.get('dev') != 'lo' or route.get('flags', []) or
                route.get('prefsrc') not in (None, '0.0.0.0') or
                ('table' in route and number(route['table']) != route_table)):
            raise RecoveryError('foreign-policy-route')


def namespace_actions(s):
    namespace, boot = s['namespace'], s['boot_id']
    if not re.fullmatch(r'net:\[[1-9][0-9]*\]', namespace): raise RecoveryError('namespace-identity')
    actions = []
    if s['capture'] or s['rules'] or s['routes']:
        owner = s['owner']
        expected = dict(boot_id=boot, netns=namespace, capture_mark=0x7401,
                        route_table=17441, rule_priority=17441, nft_table='namespace_proxy')
        if not owner or any(owner.get(k) != v for k, v in expected.items()):
            raise RecoveryError('capture-owner-identity')
        if not re.fullmatch(r'[a-f0-9]{32}', str(owner.get('token', ''))): raise RecoveryError('owner-token-invalid')
        if s['capture']:
            owned_table(s['capture'], 'ip', 'namespace_proxy', owner['token'])
            actions.append(['nft', 'delete', 'table', 'ip', 'namespace_proxy'])
        exact_policy(s['rules'], s['routes'], 17441, 0x7401, 17441)
        if s['rules']: actions.append(['ip', 'rule', 'del', 'priority', '17441', 'fwmark', '0x7401/0xffffffff', 'lookup', '17441'])
        if s['routes']: actions.append(['ip', 'route', 'del', 'local', '0.0.0.0/0', 'dev', 'lo', 'table', '17441'])
    if s['guard']:
        token = hashlib.sha256((boot + namespace).encode()).hexdigest()[:32]
        owned_table(s['guard'], 'inet', 'namespace_egress_guard', token)
        actions.append(['nft', 'delete', 'table', 'inet', 'namespace_egress_guard'])
    return actions


def host_lock_actions(rows):
    if rows is None: return []
    tables = [r['table'] for r in rows if 'table' in r]
    markers = [r['chain'] for r in rows if 'chain' in r and r['chain'].get('name', '').startswith('owner_')]
    if (len(tables) != 1 or tables[0].get('family') != 'inet' or tables[0].get('name') != 'ai_egress_lock' or
            tables[0].get('comment') not in (None, 'ai-egress-lock:v1') or len(markers) != 1 or
            any(markers[0].get(k) != v for k, v in {'family': 'inet', 'table': 'ai_egress_lock', 'name': 'owner_ai_egress_lock'}.items())):
        raise RecoveryError('foreign-host-lock')
    return [['nft', 'delete', 'table', 'inet', 'ai_egress_lock']]


def load_protected_settings(path, mapped_root_uid=0):
    from host_lock import secure
    from activation import unique_keys
    secure(path, mapped_root_uid)
    return json.loads(Path(path).read_text(), object_pairs_hook=unique_keys)


def plan(preserve_backend=False, preserve_protected_lock=False):
    return dict(apply=False, candidate=True, state_dir=GUARD_STATE,
                mapped_owner_apply='Root owner mapping requires an explicit --allow-root-owner-uid',
                order=['preflight host ownership before ExecStopPost', 'disable and stop manager, legacy capture' + (', host lock; retain backend' if preserve_backend else '/backend, host lock'),
                       'verify all units inactive, cgroups empty; hold manager and worker controller locks',
                       'enumerate current Docker namespaces; verify PID starttime and anchor namespace fd',
                       'validate boot/namespace/token ownership; remove exact namespace capture, rule, route, guard',
                       'run installed legacy controller disable; remove only marked host lock; verify absence'],
                preserve=(['ai-egress-lock.service (protected-network only)'] if preserve_protected_lock else []) + (['transparent-proxy-xray.service'] if preserve_backend else []) + ['xray-client.service', 'docker.service', 'local workstation services and data', 'foreign tables/routes/rules'],
                refusal=['unknown ownership', 'unmarked legacy capture', 'active workers or services', 'PID reuse', 'incomplete inventory'],
                limitations=['external privileged deployment tasks must be cancelled separately',
                             'only current Docker network namespaces are enumerated; detached namespaces require manual inventory',
                             'network connectivity must be checked separately after recovery'])


class Recovery:
    def __init__(self, state_dir=GUARD_STATE, root_owner=0, controller=None, controller_config=None, host_state_dir=None, preserve_backend=False, preserve_protected_lock=False, settings=GUARD_SETTINGS):
        if preserve_protected_lock and not preserve_backend:
            raise RecoveryError('protected-lock-requires-backend')
        self.preserve_protected_lock = preserve_protected_lock
        self.settings = settings
        self.units = tuple(u for u in UNITS if not (preserve_backend and u == 'transparent-proxy-xray.service')
                           and not (preserve_protected_lock and u == 'ai-egress-lock.service'))
        self.state = Path(state_dir)
        self.root_owner = root_owner
        self.system = System()
        self.controller = controller or CONTROLLER
        self.controller_config = controller_config
        self.host_state = Path(host_state_dir) if host_state_dir else OLD_STATE

    def command(self, argv, fd=None, check=True):
        if argv[0] in BINS: argv = [BINS[argv[0]], *argv[1:]]
        if fd is not None: argv = ['/usr/bin/nsenter', f'--net=/proc/self/fd/{fd}', '--', *argv]
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, timeout=30, env=SAFE_ENV, pass_fds=(() if fd is None else (fd,)))
        except (OSError, subprocess.SubprocessError): raise RecoveryError('command-failed') from None
        if check and result.returncode: raise RecoveryError('command-failed')
        return result

    def nft_table(self, fd, family, name):
        result = self.command(['nft', '-j', 'list', 'table', family, name], fd, check=False)
        if result.returncode == 0: return json.loads(result.stdout)['nftables']
        if result.returncode == 1 and 'No such file or directory' in result.stderr: return None
        raise RecoveryError('table-absence-unproved')

    def policy(self, fd, priority, table):
        rules = json.loads(self.command(['ip', '-j', '-4', 'rule', 'show'], fd).stdout)
        result = self.command(['ip', '-j', '-4', 'route', 'show', 'table', str(table)], fd, check=False)
        if result.returncode:
            if result.returncode != 2 or 'does not exist' not in result.stderr: raise RecoveryError('route-inventory')
            routes = []
        else: routes = json.loads(result.stdout)
        related = []
        for row in rules:
            try: same_table = number(row.get('table', -1)) == table
            except (TypeError, ValueError): same_table = False
            if row.get('priority') == priority or same_table: related.append(row)
        return related, routes

    def owner(self, path):
        if not path.exists() and not path.is_symlink(): return None
        trusted_path(path, self.root_owner)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW)) as stream:
            return json.load(stream)

    def preflight_legacy(self):
        capture = self.nft_table(None, 'ip', 'atlas_transparent')
        rules, routes = self.policy(None, 10601, 10601)
        if not capture and not rules and not routes: return
        # Old releases had only a namespace field; names alone prove no ownership.
        owner = json.loads((self.host_state / 'ownership.json').read_text())
        if owner.get('boot_id') != Path('/proc/sys/kernel/random/boot_id').read_text().strip() or owner.get('netns') != self.system.host_namespace:
            raise RecoveryError('legacy-owner-unverifiable')
        token = hashlib.sha256((owner['boot_id'] + '\n' + owner['netns']).encode()).hexdigest()[:32]
        if owner.get('token') != token: raise RecoveryError('legacy-owner-unverifiable')
        if capture: owned_table(capture, 'ip', 'atlas_transparent', token)
        exact_policy(rules, routes, 10601, 0x6101, 10601)

    def prepare_protected_lock(self):
        config = load_protected_settings(self.settings, self.root_owner)
        if config.get('host_lock', {}).get('docker_mode') != 'explicit':
            raise RecoveryError('protected-lock-requires-explicit-mode')
        # Atomic replacement before any capture stops. A failed validation or apply
        # leaves the previous full lock in place and aborts recovery.
        self.command(['/usr/bin/python3', str(Path(__file__).with_name('host_lock.py')),
                      'apply', '--protected-only', '--config', self.settings])

    def stop_units(self):
        self.preflight_legacy()
        host_lock_actions(self.nft_table(None, 'inet', 'ai_egress_lock'))
        # Disable first prevents boot reactivation, stop waits for KillMode=control-group.
        for unit in self.units:
            result = self.command(['/usr/bin/systemctl', 'show', unit, '--property=LoadState'])
            load_state = result.stdout.strip()
            if load_state == 'LoadState=masked' and unit == UNITS[0]:
                self.verify_stopped((unit,))
                continue
            if load_state not in ('LoadState=not-found', 'LoadState=loaded'): raise RecoveryError('unit-state-unverifiable')
            if load_state == 'LoadState=loaded': self.command(['/usr/bin/systemctl', 'disable', '--now', unit])
            if unit == UNITS[0]: self.verify_stopped((unit,))

    def verify_stopped(self, units=None):
        try:
            self._verify_stopped(self.units if units is None else units)
        except RECOVERY_FAILURES as error:
            raise RecoveryBarrierError(error_code(error)) from None

    def _verify_stopped(self, units):
        for unit in units:
            result = self.command(['/usr/bin/systemctl', 'show', unit, '--property=LoadState,ActiveState,MainPID,ControlPID,TasksCurrent,ControlGroup'])
            values = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
            if values.get('LoadState') == 'not-found': continue
            if (values.get('ActiveState') not in ('inactive', 'failed') or
                    values.get('MainPID') != '0' or values.get('ControlPID') != '0' or
                    values.get('TasksCurrent', '0') not in ('0', '[not set]')):
                raise RecoveryError('services-still-active')
            group = values.get('ControlGroup', '')
            if group:
                if not group.startswith('/') or '..' in Path(group).parts: raise RecoveryError('cgroup-inventory-invalid')
                directory = cgroup_mount(Path('/proc/self/mountinfo').read_text()) / group.lstrip('/')
                if not directory.is_dir(): raise RecoveryError('cgroup-inventory-unverifiable')
                # The root task file is mandatory; absent or unreadable is not empty.
                if (directory / 'cgroup.procs').read_text().strip(): raise RecoveryError('cgroup-still-active')
                def walk_error(error):
                    raise RecoveryError('cgroup-inventory-unverifiable') from None
                for parent, _, _ in os.walk(directory, onerror=walk_error):
                    if (Path(parent) / 'cgroup.procs').read_text().strip(): raise RecoveryError('cgroup-still-active')
        # An unmanaged worker can recreate the guard even after manager unit exit.
        for entry in Path('/proc').iterdir():
            if not entry.name.isdigit(): continue
            try: argv = (entry / 'cmdline').read_bytes().split(b'\0')
            except FileNotFoundError: continue
            except PermissionError: raise RecoveryError('worker-inventory-denied') from None
            if b'tproxy.namespace_guard' in argv: raise RecoveryError('unmanaged-worker-active')

    @contextlib.contextmanager
    def lock(self, path):
        fd = None
        try:
            try:
                trusted_path(path.parent, self.root_owner)
                fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                info = os.fstat(fd)
                if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode): raise RecoveryError('lock-ownership')
                try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError: raise RecoveryError('controller-still-active') from None
            except RECOVERY_FAILURES as error:
                raise RecoveryBarrierError(error_code(error)) from None
            # Errors from the protected cleanup body retain their local scope.
            yield
        finally:
            if fd is not None: os.close(fd)

    def cleanup_namespace(self, identity, fd, boot):
        state = self.state / 'namespaces' / identity.namespace[5:-1]
        with contextlib.ExitStack() as stack:
            if state.exists(): stack.enter_context(self.lock(state / 'controller.lock'))
            self.verify_stopped()
            s = dict(namespace=identity.namespace, boot_id=boot,
                     capture=self.nft_table(fd, 'ip', 'namespace_proxy'),
                     guard=self.nft_table(fd, 'inet', 'namespace_egress_guard'),
                     owner=self.owner(state / 'ownership.json'))
            s['rules'], s['routes'] = self.policy(fd, 17441, 17441)
            actions = namespace_actions(s)
            for action in actions:
                self.verify_stopped()
                if self.system.identity(identity.pid) != identity: raise RecoveryError('namespace-identity-changed')
                self.command(action, fd)
            if (self.nft_table(fd, 'ip', 'namespace_proxy') or self.nft_table(fd, 'inet', 'namespace_egress_guard') or
                    any(self.policy(fd, 17441, 17441))): raise RecoveryError('namespace-cleanup-incomplete')
            # Retain state/ownership evidence; cleanup is idempotent without deleting it.

    def cleanup(self):
        with contextlib.ExitStack() as stack:
            if self.state.exists(): stack.enter_context(self.lock(self.state / 'manager.lock'))
            self.verify_stopped()
            boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            seen = set()
            failures = []
            try:
                containers = self.system.containers()
            except RecoveryBarrierError:
                raise
            except RECOVERY_FAILURES:
                failures.append(dict(scope='inventory', error='container-inventory-failed'))
                containers = []
            for container in containers:
                self.verify_stopped()
                try:
                    identity = self.system.identity(container.pid)
                    if identity.namespace == self.system.host_namespace or identity.namespace in seen: continue
                    seen.add(identity.namespace)
                    with self.system.namespace(identity) as fd:
                        self.cleanup_namespace(identity, fd, boot)
                except RecoveryBarrierError:
                    raise
                except RECOVERY_FAILURES as error:
                    failures.append(dict(scope='namespace', pid=container.pid, error=error_code(error)))
            self.verify_stopped()
            try:
                self.preflight_legacy()
                self.verify_stopped()
                # Use the installed controller, never a replacement or global flush.
                self.command(['/usr/bin/python3', self.controller, 'disable'] +
                             (['--config', self.controller_config] if self.controller_config else []))
                if self.nft_table(None, 'ip', 'atlas_transparent') or any(self.policy(None, 10601, 10601)):
                    raise RecoveryError('legacy-cleanup-incomplete')
            except RecoveryBarrierError:
                raise
            except RECOVERY_FAILURES as error:
                failures.append(dict(scope='host-capture', error=error_code(error)))
            self.verify_stopped()
            try:
                table = self.nft_table(None, 'inet', 'ai_egress_lock')
                actions = host_lock_actions(table)  # Still refuse foreign ownership.
                if self.preserve_protected_lock:
                    if not table: raise RecoveryError('protected-lock-missing')
                else:
                    for action in actions:
                        self.verify_stopped()
                        self.command(action)
                    if self.nft_table(None, 'inet', 'ai_egress_lock'): raise RecoveryError('host-cleanup-incomplete')
            except RecoveryBarrierError:
                raise
            except RECOVERY_FAILURES as error:
                failures.append(dict(scope='host-lock', error=error_code(error)))
            self.verify_stopped()
            if failures: raise RecoveryIncomplete(failures)

    def apply(self):
        if self.preserve_protected_lock: self.prepare_protected_lock()
        self.stop_units()
        self.verify_stopped()
        self.cleanup()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--preserve-backend', action='store_true', help='retain the enabled/running shared host Xray backend')
    parser.add_argument('--preserve-protected-lock', action='store_true', help='retain explicit-network firewall while turning off host capture')
    parser.add_argument('--settings', default=GUARD_SETTINGS)
    parser.add_argument('--apply', action='store_true', help='explicit future root rollback; never needed to review plan')
    parser.add_argument('--state-dir', default=GUARD_STATE)
    parser.add_argument('--allow-root-owner-uid', type=int, default=0)
    parser.add_argument('--controller', default=CONTROLLER)
    parser.add_argument('--controller-config')
    parser.add_argument('--host-state-dir', default=str(OLD_STATE))
    args = parser.parse_args(argv)
    if not args.apply:
        print(json.dumps(plan(args.preserve_backend, args.preserve_protected_lock), sort_keys=True)); return 0
    if os.geteuid() != 0:
        print('recovery: root-required', file=sys.stderr); return 1
    try:
        if os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'):
            raise RecoveryError('host-namespace-required')
        Recovery(args.state_dir, args.allow_root_owner_uid,args.controller,args.controller_config,args.host_state_dir,preserve_backend=args.preserve_backend,preserve_protected_lock=args.preserve_protected_lock,settings=args.settings).apply()
    except RECOVERY_FAILURES as error:
        report = {'recovered': False, 'error': error_code(error), 'manual_review_required': True}
        if isinstance(error, RecoveryIncomplete): report['failures'] = error.failures
        print(json.dumps(report))
        return 1
    print(json.dumps({'recovered': True, 'connectivity_verified': False})); return 0

if __name__ == '__main__': raise SystemExit(main())
