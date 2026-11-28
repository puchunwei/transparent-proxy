"""Secondary-netns TPROXY worker with an independent persistent egress lock.

The generic Runtime intentionally has a fail-open lease and rejects secondary namespaces.
This worker opts into secure=False ONLY after its own root-path and namespace checks;
its separate inet OUTPUT/POSTROUTING guard survives Runtime capture/backend stops.
There is no command to remove that guard. Destroying the namespace removes its resources.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import signal
import stat
import subprocess
import time

from .config import Error, cgnat_networks, validate as validate_runtime
from .runtime import Runtime, atomic, owns

PRIVATE4 = ('10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
            '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16')
GATEWAYS = tuple(ipaddress.ip_network(n) for n in PRIVATE4 if n != '127.0.0.0/8')
DEFAULTS = {'socks_port': 10808, 'listen_port': 12446, 'capture_mark': 0x7401,
            'bypass_mark': 0x7402, 'lease_seconds': 60, 'interval_seconds': 5, 'allow_root_owner_uid': 0, 'capture_tcp22_networks': []}
REQUIRED = {'expected_netns', 'gateway', 'state_dir', 'xray_binary', 'asset_dir'}
GUARD_TABLE = 'namespace_egress_guard'


def validate(data):
    if not isinstance(data, dict) or set(data) - (REQUIRED | set(DEFAULTS)) or REQUIRED - set(data):
        raise Error('Invalid namespace worker configuration fields')
    c = dict(DEFAULTS, **data)
    c['capture_tcp22_networks'] = cgnat_networks(c['capture_tcp22_networks'])
    if not isinstance(c['expected_netns'], str) or not re.fullmatch(r'net:\[[1-9][0-9]*\]', c['expected_netns']):
        raise Error('Invalid expected_netns')
    try:
        address = ipaddress.IPv4Address(c['gateway'])
        if not any(address in n for n in GATEWAYS):
            raise ValueError()
    except (ValueError, TypeError):
        raise Error('Gateway must be a private IPv4 address')
    c['gateway'] = str(address)
    if type(c['socks_port']) is not int or not 1 <= c['socks_port'] <= 65535:
        raise Error('Invalid socks_port')
    if type(c['allow_root_owner_uid']) is not int or not 0 <= c['allow_root_owner_uid'] < 2**32 - 1:
        raise Error('Invalid allow_root_owner_uid')
    # Reuse the generic numeric/path and lease-budget validation without loosening it.
    validate_runtime({k: c[k] for k in ('state_dir', 'xray_binary', 'asset_dir',
                     'listen_port', 'capture_mark', 'bypass_mark', 'lease_seconds', 'interval_seconds')})
    return c


def check_namespace(expected):
    actual = os.readlink('/proc/self/ns/net')
    if actual == os.readlink('/proc/1/ns/net'):
        raise Error('Refusing host network namespace')
    if actual != expected:
        raise Error('Network namespace identity changed')
    return actual


def root_path(path, directory=False, create=False, allow_root_owner_uid=0):
    p = pathlib.Path(path)
    if not p.is_absolute() or '..' in p.parts:
        raise Error('Path must be absolute and canonical')
    for component in [p] + list(p.parents):
        if component.is_symlink():
            raise Error('Symlink in worker path')
        if component.exists():
            st = component.stat()
            # Explicit host trust boundary: only the filesystem root may have a pinned owner.
            # Every descendant, including /etc and all worker inputs, still requires UID 0.
            owner = allow_root_owner_uid if component == pathlib.Path('/') else 0
            if st.st_uid != owner or st.st_mode & 0o022:
                raise Error('Worker path must be root-controlled')
        elif not create:
            raise Error('Missing worker path')
    if create:
        p.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory and not p.is_dir():
        raise Error('Expected worker directory')
    return p


def worker_file(path, allow_root_owner_uid=0, private=False, executable=False):
    p = root_path(path, allow_root_owner_uid=allow_root_owner_uid)
    mode = p.stat().st_mode
    if not stat.S_ISREG(mode) or (private and mode & 0o077):
        raise Error('Worker file must be regular and have safe permissions')
    if executable and not os.access(p, os.X_OK):
        raise Error('Worker binary is not executable')


def load(path):
    if os.geteuid() != 0:
        raise Error('Namespace worker requires root')
    try:
        c = validate(json.loads(pathlib.Path(path).read_text()))
        worker_file(path, c['allow_root_owner_uid'], private=True)
        return c
    except (ValueError, OSError) as exc:
        raise Error('Cannot read namespace worker configuration') from exc


def source_config(c):
    # No Freedom, routing policy, DNS resolver or credential-bearing outbound can be injected.
    return {'outbounds': [{'tag': 'proxy', 'protocol': 'socks', 'settings': {
        'servers': [{'address': c['gateway'], 'port': c['socks_port']}]}}]}


class NamespaceRuntime(Runtime):
    """Namespace-only capture exception; ordinary host Runtime stays unchanged."""
    def __init__(self, *args, capture_tcp22_networks=(), gateway, socks_port, **kwargs):
        super().__init__(*args, **kwargs)
        self.capture_tcp22_networks = list(capture_tcp22_networks)
        self.gateway = gateway
        self.socks_port = socks_port
        self.connected_networks = self.read_connected() if self.capture_tcp22_networks else []

    def read_connected(self):
        routes = json.loads(self.cmd('ip', '-j', '-4', 'route', 'show', 'table', 'main').stdout)
        return sorted({str(ipaddress.IPv4Network(r['dst'])) for r in routes
                       if r.get('scope') == 'link' and r.get('dst') not in (None, 'default')})

    def capture_override(self):
        if not self.capture_tcp22_networks:
            return ''
        connected = ('  ip daddr { ' + ', '.join(self.connected_networks) + ' } return\n') if self.connected_networks else ''
        return ('  fib daddr type local return\n' + connected +
                f'  ip daddr {self.gateway} tcp dport {self.socks_port} return\n' +
                '  udp dport 53 return\n  tcp dport 53 return\n' +
                f"  ip daddr {{ {', '.join(self.capture_tcp22_networks)} }} tcp dport 22 ct mark set {hex(self.c['capture_mark'])} meta mark set {hex(self.c['capture_mark'])} return\n")


class NamespaceWorker:
    def __init__(self, config, config_path):
        self.c = validate(config)
        if os.geteuid() != 0:
            raise Error('Namespace worker requires root')
        self.namespace = check_namespace(self.c['expected_netns'])
        self.path = pathlib.Path(config_path)
        worker_file(self.path, self.c['allow_root_owner_uid'], private=True)
        # Check all root-trusted inputs before Runtime is allowed to mutate anything.
        self.state = root_path(self.c['state_dir'], directory=True, create=True, allow_root_owner_uid=self.c['allow_root_owner_uid'])
        root_path(self.c['asset_dir'], directory=True, allow_root_owner_uid=self.c['allow_root_owner_uid'])
        worker_file(self.c['xray_binary'], self.c['allow_root_owner_uid'], executable=True)
        self.source = self.state/'source.json'
        runtime_config = validate_runtime(dict(
            {k: self.c[k] for k in ('state_dir', 'xray_binary', 'asset_dir', 'listen_port',
                                    'capture_mark', 'bypass_mark', 'lease_seconds', 'interval_seconds')},
            source_config=str(self.source), nft_table='namespace_proxy',
            route_table=17441, rule_priority=17441))
        # Explicit secondary namespace adapter; Runtime's own secure default stays unchanged.
        self.runtime = NamespaceRuntime(runtime_config, self.path, secure=False,
            capture_tcp22_networks=self.c['capture_tcp22_networks'], gateway=self.c['gateway'], socks_port=self.c['socks_port'])
        self.token = hashlib.sha256((self.runtime.identity['boot_id'] + self.namespace).encode()).hexdigest()[:32]
        self.backend = None
        self.error_stage = None
        self.ready = False
        self.stopping = False

    def guard(self):
        result = self.runtime.cmd('nft', '-j', 'list', 'table', 'inet', GUARD_TABLE, check=False)
        if result.returncode == 0:
            content = json.loads(result.stdout)['nftables']
            if not owns(content, self.token):
                raise Error('Foreign namespace guard table; refusing replacement')
            return content
        if result.returncode == 1 and 'No such file or directory' in result.stderr:
            return None
        raise Error('Cannot establish namespace guard state')

    def install_guard(self):
        check_namespace(self.c['expected_netns'])
        existing = self.guard()
        # A delete+replace transaction is atomic; no unguarded window on worker restart.
        delete = 'delete table inet '+GUARD_TABLE+'\n' if existing else ''
        # OUTPUT hook state retains the original oif after nft route rerouting. The
        # capture mark passes OUTPUT; POSTROUTING enforces the actual device as lo.
        selected = ''
        if self.c['capture_tcp22_networks']:
            connected = ('  ip daddr { ' + ', '.join(self.runtime.connected_networks) + ' } return\n') if self.runtime.connected_networks else ''
            # OUTPUT checks the original destination before any broad private accept.
            # POSTROUTING separately rejects a capture mark on every non-loopback path,
            # including packets whose destination was rewritten after OUTPUT.
            selected = ('  ct direction reply return\n  ct status dnat return\n' +
                        '  fib daddr type local return\n' + connected +
                        f"  ip daddr {self.c['gateway']} tcp dport {self.c['socks_port']} return\n" +
                        f"  ip daddr {{ {', '.join(self.c['capture_tcp22_networks'])} }} tcp dport 22 meta mark != {hex(self.c['capture_mark'])} counter name rejected drop\n")
        text = delete + f'''table inet {GUARD_TABLE} {{
 comment "transparent-proxy-owner:{self.token}"
 chain owner_{self.token} {{ }}
 set private4 {{ type ipv4_addr; flags interval; elements = {{ {', '.join(PRIVATE4)} }}; }}
 counter rejected {{ }}
 chain permitted {{
  ct direction reply accept
  ip daddr @private4 accept
  ip6 daddr {{ ::1, fc00::/7, fe80::/10 }} accept
  ip6 daddr ff02::/16 meta l4proto ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept
  counter name rejected drop
 }}
 chain selected_tcp22 {{
{selected} }}
 chain output {{ type filter hook output priority -5; policy drop;
  jump selected_tcp22
  meta nfproto ipv4 meta mark {hex(self.c['capture_mark'])} meta l4proto {{ tcp, udp }} accept
  jump permitted
 }}
 chain postrouting {{ type filter hook postrouting priority 5; policy drop;
  meta nfproto ipv4 meta mark {hex(self.c['capture_mark'])} oifname "lo" meta l4proto {{ tcp, udp }} accept
  meta nfproto ipv4 meta mark {hex(self.c['capture_mark'])} counter name rejected drop
  jump selected_tcp22
  jump permitted
 }}
}}'''
        self.runtime.cmd('nft', '-c', '-f', '-', data=text)
        self.runtime.cmd('nft', '-f', '-', data=text)

    def refresh_connected(self):
        if not self.c['capture_tcp22_networks']:
            return False
        connected = self.runtime.read_connected()
        if connected == self.runtime.connected_networks:
            return False
        # First remove every stale connected exemption from the persistent guard.
        # Capture may still contain an old bypass, so guard must be updated before
        # cleanup/restart. Newly connected routes are exempted only by the new worker.
        self.runtime.connected_networks = []
        self.install_guard()
        self.error_stage = 'connected-routes'
        self.ready = False
        return True

    def status(self):
        active = self.runtime.status()['capture_active']
        backend_alive = self.backend is not None and self.backend.poll() is None
        return {'namespace': self.namespace, 'ready': bool(self.ready and backend_alive and active and self.guard()),
                'capture_active': active, 'pid': os.getpid(), 'error_stage': self.error_stage}

    def publish(self):
        # Do not echo third-party errors, configs or log output to the manager.
        try:
            status = self.status()
        except (Error, OSError, ValueError):
            status = {'namespace': self.namespace, 'ready': False, 'capture_active': False,
                      'pid': os.getpid(), 'error_stage': self.error_stage or 'status'}
        atomic(self.state/'worker-status.json', status)

    def start(self):
        try:
            self.error_stage = 'guard'
            self.install_guard()  # Must precede prepare (which executes xray) and capture.
            self.error_stage = 'prepare'
            atomic(self.source, source_config(self.c))
            self.runtime.prepare()
            self.error_stage = 'backend'
            self.backend = subprocess.Popen([self.c['xray_binary'], 'run', '-config', str(self.state/'runtime.json')],
                env=dict(os.environ, XRAY_LOCATION_ASSET=self.c['asset_dir']),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if self.stopping or self.backend.poll() is not None:
                    raise Error('Namespace backend startup failed')
                port = ':'+str(self.c['listen_port'])
                tcp = self.runtime.cmd('ss', '-H', '-lnt', 'sport', '=', port).stdout.strip()
                udp = self.runtime.cmd('ss', '-H', '-lnu', 'sport', '=', port).stdout.strip()
                if tcp and udp:
                    break
                time.sleep(.1)
            else:
                raise Error('Namespace backend listener timeout')
            self.error_stage = 'capture'
            self.runtime.apply()
            self.ready = True
            self.error_stage = None
            self.publish()
        except BaseException:
            self.stop()
            raise

    def tick(self):
        check_namespace(self.c['expected_netns'])
        if self.refresh_connected():
            raise Error('Namespace connected routes changed; worker restart required')
        if self.backend is None or self.backend.poll() is not None:
            self.error_stage = 'backend'
            raise Error('Namespace backend stopped')
        if not self.guard():
            self.install_guard()
            self.error_stage = 'guard'
            raise Error('Namespace guard was removed')
        if not self.runtime.status()['capture_active']:
            self.error_stage = 'capture'
            raise Error('Namespace capture expired or removed')
        self.runtime.renew()
        self.publish()

    def stop(self):
        self.ready = False
        try:
            self.runtime.cleanup()  # Ownership checked; never touches the separate inet guard.
        except Error:
            self.error_stage = 'cleanup'
        finally:
            if self.backend is not None and self.backend.poll() is None:
                self.backend.terminate()
                try:
                    self.backend.wait(4)
                except subprocess.TimeoutExpired:
                    self.backend.kill(); self.backend.wait()
            self.publish()

    def run(self):
        def stopping(signum, frame):
            self.stopping = True
        previous = {s: signal.signal(s, stopping) for s in (signal.SIGTERM, signal.SIGINT)}
        try:
            with self.runtime.lock():
                try:
                    self.start()
                    while not self.stopping:
                        deadline = time.monotonic() + self.c['interval_seconds']
                        while not self.stopping and time.monotonic() < deadline:
                            time.sleep(min(.2, max(0, deadline - time.monotonic())))
                        if not self.stopping:
                            self.tick()
                finally:
                    self.stop()
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    args = parser.parse_args()
    try:
        NamespaceWorker(load(args.config), args.config).run()
    except (Error, OSError, ValueError):
        # The status file holds a bounded stage; never expose upstream stderr/config.
        print('Namespace guard worker failed; inspect worker-status.json', flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
