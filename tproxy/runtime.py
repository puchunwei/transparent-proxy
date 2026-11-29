"""Ownership-checked local IPv4 TPROXY transactions. Never changes the main routing table."""
import contextlib
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import time
import uuid
from .config import Error, SPECIAL, root_controlled, safe_file, safe_executable, tools


def execute(argv, data=None, check=True, timeout=8):
    try:
        r = subprocess.run(argv, input=data, text=True, capture_output=True, timeout=timeout, env=dict(os.environ,LC_ALL='C'))
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Error('Command unavailable or timed out: '+pathlib.Path(argv[0]).name) from e
    if check and r.returncode:
        # Third-party stderr can contain node credentials: deliberately do not echo it.
        raise Error('Command failed: '+pathlib.Path(argv[0]).name+' (exit '+str(r.returncode)+')')
    return r


def atomic(path, data):
    path = pathlib.Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.'+path.name+'-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(data, stream, indent=2)
            stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


def fingerprint(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def owns(nft, token, prefix='owner_'):
    tables=[x['table'] for x in nft or [] if 'table' in x]
    if not tables:return False
    comment=tables[0].get('comment')
    if comment is not None:return comment=='transparent-proxy-owner:'+token
    # nft 1.0.4 JSON omits table comments: a unique empty marker chain is portable.
    return any(x.get('chain',{}).get('name')==prefix+token for x in nft or [])


def number(value):
    if isinstance(value, int): return value
    return int(str(value), 16 if str(value).startswith('0x') else 10)


class Runtime:
    def __init__(self, config, config_path, secure=True, commands=None):
        self.c = config; self.path = pathlib.Path(config_path); self.secure = secure
        self.state = pathlib.Path(config['state_dir']); self.bin = commands or tools()
        self.owner = self.state/'ownership.json'; self.meta = self.state/'prepared.json'
        self.identity = {'boot_id': pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                         'netns': os.readlink('/proc/self/ns/net')}

    def directory(self):
        if self.secure and os.geteuid() != 0: raise Error('This command requires root')
        p = self.state
        for part in [p]+list(p.parents):
            if part.is_symlink(): raise Error('State directory may not contain symlinks')
            if part.exists() and self.secure:
                st = part.stat()
                if not root_controlled(part, st) or st.st_mode & 0o022: raise Error('State path must be root-controlled')
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
        p.chmod(0o700)

    @contextlib.contextmanager
    def lock(self, name='controller'):
        if name not in ['controller','operator','backend']:raise Error('Invalid lock scope')
        self.directory()
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
        fd = os.open(self.state/(name+'.lock'), flags, 0o600)
        try:
            if self.secure and os.fstat(fd).st_uid != 0: raise Error('Lock not root-owned')
            try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError: raise Error('Another controller owns the deployment')
            yield
        finally: os.close(fd)

    def cmd(self, name, *args, **kwargs):
        return execute([self.bin[name], *map(str, args)], **kwargs)

    def nft(self):
        r = self.cmd('nft', '-j', 'list', 'table', 'ip', self.c['nft_table'], check=False)
        if r.returncode == 0:return json.loads(r.stdout)['nftables']
        if r.returncode==1 and 'No such file or directory' in r.stderr:return None
        raise Error('Cannot inspect nft table; absence not established')

    def rules(self):
        return json.loads(self.cmd('ip', '-j', 'rule', 'show').stdout)

    def table_routes(self):
        r = self.cmd('ip', '-j', 'route', 'show', 'table', self.c['route_table'], check=False)
        if r.returncode:
            # ip uses exit 2 for an absent routing table. Do not treat other failures as empty.
            if r.returncode == 2 and 'does not exist' in r.stderr: return []
            raise Error('Cannot inspect policy routing table')
        return json.loads(r.stdout or '[]')

    def owned_rules(self):
        return [r for r in self.rules() if r.get('priority') == self.c['rule_priority']]

    def rule_matches(self, r):
        try:
            return (r.get('priority') == self.c['rule_priority'] and number(r['table']) == self.c['route_table']
                    and number(r['fwmark']) == self.c['capture_mark']
                    and number(r.get('fwmask', '0xffffffff')) == 0xffffffff
                    and r.get('src', 'all') == 'all' and not any(k in r for k in ['dst', 'iif', 'oif', 'not']))
        except (KeyError, ValueError): return False

    def route_matches(self, r):
        return r.get('type') == 'local' and r.get('dst') in ['default', '0.0.0.0/0'] and r.get('dev') == 'lo'

    def signatures(self):
        files = [self.path, pathlib.Path(self.c['source_config'])]
        if self.c['policy_file']: files.append(pathlib.Path(self.c['policy_file']))
        return {str(p): fingerprint(p) for p in files}

    def policy(self):
        if not self.c['policy_file']: return {}
        if self.secure: safe_file(self.c['policy_file'])
        p = json.loads(pathlib.Path(self.c['policy_file']).read_text())
        if not isinstance(p, dict) or set(p)-{'schema_version','routing','bypass_networks'} or p.get('schema_version') != 1:
            raise Error('Invalid shared policy schema')
        if not isinstance(p.get('routing'), dict) or set(p['routing'])-{'domainStrategy','domainMatcher','rules','balancers'}:
            raise Error('Invalid shared routing')
        if not isinstance(p['routing'].get('rules', []), list) or any(not isinstance(x,dict) for x in p['routing'].get('rules',[])): raise Error('Policy rules must be a list')
        if not isinstance(p.get('bypass_networks', []), list): raise Error('Policy networks must be a list')
        for v in p.get('bypass_networks', []):
            try:
                if ipaddress.ip_network(v).version != 4: raise ValueError()
            except (ValueError, TypeError): raise Error('Invalid shared policy network')
        return p

    def prepare(self):
        self.directory()
        if self.owner.exists():self.cleanup()  # lock excludes an active controller; only verified stale resources are recoverable
        if self.nft():raise Error('Existing foreign capture table; refusing prepare')
        if self.secure:
            safe_file(self.c['source_config'], private=True); safe_executable(self.c['xray_binary'])
        try: source = json.loads(pathlib.Path(self.c['source_config']).read_text())
        except (ValueError, OSError): raise Error('Invalid source Xray JSON')
        if not isinstance(source,dict) or not isinstance(source.get('outbounds'),list):raise Error('Source Xray must have an outbounds list')
        outbounds = source['outbounds']
        for out in outbounds:
            if not isinstance(out,dict) or not isinstance(out.get('settings',{}),dict) or not isinstance(out.get('streamSettings',{}),dict):raise Error('Invalid source outbound object')
            for k in ['servers','vnext']:
                value=out.get('settings',{}).get(k,[])
                if not isinstance(value,list) or any(not isinstance(v,dict) or not isinstance(v.get('address',''),str) for v in value):raise Error('Invalid source outbound addresses')
        if not isinstance(source.get('routing',{}),dict):raise Error('Invalid source routing')
        if not any(x.get('tag') == self.c['proxy_tag'] for x in outbounds): raise Error('proxy_tag absent from source Xray')
        peers = []
        for out in outbounds:
            settings = out.get('settings', {})
            candidates = settings.get('vnext', [])+settings.get('servers', [])
            if settings.get('address'): candidates += [settings]
            peers += [x['address'] for x in candidates if x.get('address')]
        if not peers: raise Error('Cannot identify upstream addresses; refusing loop-prone deployment')
        addresses = set()
        for host in peers+self.c['bypass_hosts']:
            try: addresses.update(x[4][0] for x in socket.getaddrinfo(host, None, socket.AF_INET))
            except OSError: raise Error('Cannot resolve an upstream or bypass host')
        main = json.loads(self.cmd('ip', '-j', '-4', 'route', 'show', 'table', 'main').stdout)
        connected = [r['dst'] for r in main if r.get('scope') == 'link' and r.get('dst') not in [None, 'default']]
        policy = self.policy()
        networks = SPECIAL+self.c['bypass_networks']+policy.get('bypass_networks', [])+connected+list(addresses)
        networks = [str(n) for n in ipaddress.collapse_addresses(ipaddress.ip_network(x, strict=False) for x in networks)]
        runtime = copy.deepcopy(source)
        runtime['log'] = {'loglevel': 'warning', 'access': 'none'}
        for key in ['api', 'stats', 'metrics']: runtime.pop(key, None)
        runtime['inbounds'] = [{'tag': 'transparent-local', 'listen': '127.0.0.1', 'port': self.c['listen_port'],
                               'protocol': 'dokodemo-door', 'settings': {'network': 'tcp,udp', 'followRedirect': True},
                               'sniffing': {'enabled': True, 'destOverride': ['http','tls','quic'], 'routeOnly': True},
                               'streamSettings': {'sockopt': {'tproxy': 'tproxy'}}}]
        if policy: runtime['routing'] = copy.deepcopy(policy['routing'])
        for rule in runtime.get('routing', {}).get('rules', []):
            if rule.get('inboundTag'): raise Error('Shared routing has source-specific inboundTag; review explicitly before reuse')
            tag = rule.get('outboundTag')
            if tag and tag not in [o.get('tag') for o in outbounds]: raise Error('Routing references absent outbound tag')
        for out in runtime['outbounds']: out.setdefault('streamSettings', {}).setdefault('sockopt', {})['mark'] = self.c['bypass_mark']
        if self.c['force_proxy_domains']:
            runtime.setdefault('routing', {}).setdefault('rules', []).insert(0, {'type':'field','domain':['full:'+x for x in self.c['force_proxy_domains']], 'outboundTag':self.c['proxy_tag']})
        atomic(self.state/'runtime.json', runtime)
        execute(['/usr/bin/env', 'XRAY_LOCATION_ASSET='+self.c['asset_dir'], self.c['xray_binary'], 'run', '-test', '-config', str(self.state/'runtime.json')], timeout=15)
        atomic(self.meta, {'signatures': self.signatures(), 'bypass_networks': networks, 'upstream_ips': sorted(addresses),
                           'prepared_at': time.time()})

    def capture_override(self):
        # Secondary namespace adapters may explicitly narrow a private bypass.
        return ''

    def render(self, scope='all', uid=None, token='validation'):
        if scope not in ['all','uid'] or (scope == 'uid' and (type(uid) is not int or uid < 1)):
            raise Error('UID scope requires an explicit non-root uid')
        if not token.replace('-', '').isalnum(): raise Error('Invalid owner token')
        prepared = json.loads(self.meta.read_text())
        networks = ', '.join(prepared['bypass_networks'])
        selector = 'meta skuid != '+str(uid)+' return' if scope == 'uid' else ''
        c = self.c; mark = hex(c['capture_mark']); bypass = hex(c['bypass_mark'])
        return f'''table ip {c['nft_table']} {{
 comment "transparent-proxy-owner:{token}"
 chain owner_{token} {{ }}
 set bypass4 {{ type ipv4_addr; flags interval; elements = {{ {networks} }}; }}
 set active4 {{ type ipv4_addr; flags interval,timeout; timeout {c['lease_seconds']}s; }}
 counter intercepted {{ }}
 chain capture {{
  meta mark != 0 return
  ct direction reply return
  ct status dnat return
  ct state invalid,untracked return
{self.capture_override()}  ip daddr @bypass4 return
  fib daddr type local return
  udp dport 53 return
  tcp dport 53 return
  ct mark {mark} meta l4proto {{ tcp, udp }} meta mark set {mark} return
  ct state established,related return
  meta l4proto {{ tcp, udp }} ct state new ct mark set {mark} meta mark set {mark}
 }}
 chain output {{ type route hook output priority mangle; policy accept;
  {selector}
  ip saddr @active4 jump capture
 }}
 chain prerouting {{ type filter hook prerouting priority mangle; policy accept;
  iifname != "lo" return
  ct direction reply return
  meta mark {bypass} return
  meta mark {mark} meta l4proto {{ tcp, udp }} counter name intercepted tproxy to 127.0.0.1:{c['listen_port']} accept
 }}
}}'''

    def renew(self):
        c = self.c
        self.cmd('nft', '-f', '-', data=f"flush set ip {c['nft_table']} active4\nadd element ip {c['nft_table']} active4 {{ 0.0.0.0/0 timeout {c['lease_seconds']}s }}\n")

    def apply(self, scope='all', uid=None):
        if self.secure:
            if os.readlink('/proc/self/ns/net')!=os.readlink('/proc/1/ns/net'):raise Error('Secondary network namespace is not an install target')
            container=pathlib.Path('/.dockerenv').exists() or any(v in pathlib.Path('/proc/1/cgroup').read_text() for v in ['kubepods','docker','containerd'])
            if container and not self.c['allow_container']:raise Error('Container scope not acknowledged')
            v6=self.cmd('ip','-j','-6','route','show','default')
            if json.loads(v6.stdout) and not self.c['allow_unproxied_ipv6']:raise Error('Unproxied IPv6 not acknowledged')
        if self.owner.exists() or self.nft() or self.owned_rules() or self.table_routes(): raise Error('Capture resources already occupied; refusing overwrite')
        if json.loads(self.meta.read_text())['signatures'] != self.signatures(): raise Error('Config changed after prepare')
        token = uuid.uuid4().hex; text = self.render(scope, uid, token)
        self.cmd('nft', '-c', '-f', '-', data=text)
        atomic(self.owner, dict(self.identity, token=token, pid=os.getpid(), scope=scope, created_at=time.time(),
                               capture_mark=self.c['capture_mark'], route_table=self.c['route_table'], rule_priority=self.c['rule_priority'], nft_table=self.c['nft_table']))
        try:
            self.cmd('ip', 'route', 'add', 'local', '0.0.0.0/0', 'dev', 'lo', 'table', self.c['route_table'])
            self.cmd('ip', 'rule', 'add', 'priority', self.c['rule_priority'], 'fwmark', hex(self.c['capture_mark'])+'/0xffffffff', 'lookup', self.c['route_table'])
            self.cmd('nft', '-f', '-', data=text)
            self.renew()
        except BaseException:
            self.cleanup(); raise

    def cleanup(self):
        if not self.owner.exists():
            if self.nft() or self.owned_rules() or self.table_routes(): raise Error('Resources present without ownership; manual audit required')
            return
        owner = json.loads(self.owner.read_text())
        identity_changed=any(owner.get(k) != v for k,v in self.identity.items())
        for k in ['capture_mark','route_table','rule_priority','nft_table']:
            if owner.get(k) != self.c[k]: raise Error('Config differs from active transaction; use original config')
        nft = self.nft(); rules = self.owned_rules(); routes = self.table_routes()
        if identity_changed:
            if nft or rules or routes:raise Error('Owner belongs to another boot/namespace; manual audit required')
            self.owner.rename(self.state/('ownership-stale-'+uuid.uuid4().hex+'.json'))
            return
        if nft:
            tables = [x['table'] for x in nft if 'table' in x]
            if not owns(nft, owner['token']):
                raise Error('nft table owner mismatch; refusing deletion')
        if any(not self.rule_matches(r) for r in rules) or len(rules) > 1: raise Error('Policy rule ownership mismatch')
        if any(not self.route_matches(r) for r in routes) or len(routes) > 1: raise Error('Policy routing table contains foreign routes')
        if nft: self.cmd('nft','delete','table','ip',self.c['nft_table'])
        if rules: self.cmd('ip','rule','del','priority',self.c['rule_priority'],'fwmark',hex(self.c['capture_mark'])+'/0xffffffff','lookup',self.c['route_table'])
        if routes: self.cmd('ip','route','del','local','0.0.0.0/0','dev','lo','table',self.c['route_table'])
        if self.nft() or self.owned_rules() or self.table_routes(): raise Error('Cleanup incomplete; ownership retained')
        self.owner.unlink()

    def status(self):
        nft = self.nft(); owner = json.loads(self.owner.read_text()) if self.owner.exists() else None
        sets = [x['set'] for x in nft or [] if 'set' in x and x['set']['name'] == 'active4']
        tables = [x['table'] for x in nft or [] if 'table' in x]
        own = bool(owner and all(owner.get(k) == v for k,v in self.identity.items()) and owns(nft, owner['token']))
        rules = self.owned_rules(); routes = self.table_routes()
        routed = len(rules) == 1 and self.rule_matches(rules[0]) and len(routes) == 1 and self.route_matches(routes[0])
        active = own and routed and bool(sets and sets[0].get('elem'))
        return {'capture_active': active, 'table_present': bool(nft), 'owned': own, 'policy_present': routed,
                'coverage': 'local_ipv4_tcp_udp', 'docker_forwarding': False, 'dns_capture':False,'ipv6_capture':False,
                'counters': [x['counter'] for x in nft or [] if 'counter' in x], 'transaction': owner.get('token') if owner else None}
