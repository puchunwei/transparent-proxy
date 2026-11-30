"""Strict, non-secret deployment configuration; Xray credentials remain in a separate file."""
import ipaddress
import json
import os
import pathlib
import shutil
import stat
from urllib.parse import urlsplit

DEFAULTS = {
    'schema_version': 1,
    'source_config': '/etc/xray/config.json',
    'python_binary': '/usr/bin/python3',
    'policy_file': None,
    'xray_binary': '/usr/local/bin/xray',
    'asset_dir': '/usr/local/share/xray',
    'state_dir': '/var/lib/transparent-proxy',
    'listen_port': 12446,
    'nft_table': 'transparent_proxy',
    'route_table': 17401,
    'rule_priority': 17401,
    'capture_mark': 29697,
    'bypass_mark': 29698,
    'lease_seconds': 60,
    'interval_seconds': 5,
    'failure_threshold': 2,
    'bypass_networks': [],
    'bypass_hosts': [],
    'force_proxy_domains': [],
    'proxy_tag': 'proxy',
    'local_checks': [],
    'public_checks': ['https://claude.ai/cdn-cgi/trace'],
    'allow_container': False,
    'allow_unproxied_ipv6': False,
    'observation_hours': 24,
    'observation_interval': 15,
}
SPECIAL = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
           '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4']

class Error(RuntimeError):
    pass

def describe(error):
    """Return one bounded diagnostic without quoting input from a decoder."""
    name = type(error).__name__
    shown = isinstance(error, (Error, OSError))
    if not shown and isinstance(error, (ValueError, RuntimeError)) and not isinstance(error, UnicodeError):
        # int(), ipaddress, json and other parsers can put the original value in
        # their exception. Only publish a literal message from the raising function.
        origin = error.__traceback__
        while origin and origin.tb_next:
            origin = origin.tb_next
        shown = origin and len(error.args) == 1 and error.args[0] in origin.tb_frame.f_code.co_consts
    text = name + ": " + str(error) if shown else name
    printable = "".join(char if char.isprintable() else " " for char in text)
    return " ".join(printable.split())[:300]

def identifier(value, label):
    if not isinstance(value, str) or not value or len(value) > 64 or not value.replace('_', '').isalnum() or not value[0].isalpha() or not value.isascii():
        raise Error('Invalid '+label)
    return value

def cgnat_networks(value):
    """Bound the namespace-only TCP/22 opt-in to canonical CGNAT subnets."""
    if not isinstance(value, list) or len(value) > 128:
        raise Error('Invalid namespace TCP/22 networks')
    result = []
    for item in value:
        try:
            network = ipaddress.ip_network(item) if isinstance(item, str) else None
            if network is None or network.version != 4 or not network.subnet_of(ipaddress.ip_network('100.64.0.0/10')) or str(network) != item:
                raise ValueError()
        except (ValueError, TypeError):
            raise Error('Namespace TCP/22 networks must be canonical CGNAT IPv4 subnets') from None
        if item not in result:
            result.append(item)
    return result


def validate(data):
    if not isinstance(data, dict):
        raise Error('Deployment config must be an object')
    unknown = set(data)-set(DEFAULTS)
    if unknown:
        raise Error('Unknown config fields')
    c = dict(DEFAULTS, **data)
    if type(c['schema_version']) is not int or c['schema_version'] != 1:
        raise Error('Unsupported schema_version')
    for k, lo, hi in [('listen_port', 1024, 65535), ('route_table', 256, 32765),
                      ('rule_priority', 100, 32000), ('capture_mark', 1, 2147483647),
                      ('bypass_mark', 1, 2147483647), ('lease_seconds', 30, 300),
                      ('interval_seconds', 2, 30), ('failure_threshold', 2, 10),
                      ('observation_hours', 1, 24), ('observation_interval', 10, 300)]:
        if type(c[k]) is not int or not lo <= c[k] <= hi:
            raise Error('Invalid '+k)
    if c['capture_mark'] == c['bypass_mark']:
        raise Error('Capture/bypass marks must differ')
    if c['lease_seconds'] < 3*c['interval_seconds']+12:
        raise Error('Lease must exceed the health and renewal budget')
    identifier(c['nft_table'], 'nft_table')
    identifier(c['proxy_tag'], 'proxy_tag')
    for k in ['source_config', 'python_binary', 'xray_binary', 'asset_dir', 'state_dir']:
        p = pathlib.Path(c[k]) if isinstance(c[k], str) else None
        if p is None or not p.is_absolute() or '..' in p.parts or any(ch in str(p) for ch in '\n\r\x00'):
            raise Error('Invalid absolute path: '+k)
        if k == 'state_dir' and len(p.parts) < 3:
            raise Error('State directory too broad')
    for k in ['allow_container', 'allow_unproxied_ipv6']:
        if type(c[k]) is not bool:
            raise Error('Invalid '+k)
    for k in ['bypass_networks', 'bypass_hosts', 'force_proxy_domains', 'local_checks', 'public_checks']:
        if not isinstance(c[k], list) or len(c[k]) > 128 or any(not isinstance(v, str) for v in c[k]):
            raise Error('Invalid '+k)
    for network in c['bypass_networks']:
        try:
            if ipaddress.ip_network(network).version != 4:
                raise ValueError()
        except ValueError:
            raise Error('bypass_networks must be canonical IPv4 CIDRs')
    for k in ['bypass_hosts', 'force_proxy_domains']:
        for host in c[k]:
            if not host or len(host) > 253 or any(ch not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-' for ch in host):
                raise Error('Invalid hostname in '+k)
    if len(c['local_checks']) > 8 or len(c['public_checks']) > 4:
        raise Error('Too many health checks')
    for k in ['local_checks', 'public_checks']:
        for url in c[k]:
            try:
                u = urlsplit(url)
                if u.scheme not in ['http', 'https'] or not u.hostname or u.username or u.password or u.query or u.fragment or any(ch in url for ch in '\r\n\x00'):
                    raise ValueError()
                _ = u.port
            except ValueError:
                raise Error('Health URLs must be HTTP(S) without credentials/query/fragment')
    if c['policy_file'] is not None:
        v=c['policy_file']
        if not isinstance(v,str) or not pathlib.Path(v).is_absolute() or '..' in pathlib.Path(v).parts or any(x in v for x in '\r\n\x00'):
            raise Error('Invalid policy_file')
    for url in c['local_checks']:
        host=urlsplit(url).hostname
        if host!='localhost':
            try:
                if not ipaddress.ip_address(host).is_loopback:raise ValueError()
            except ValueError:raise Error('local_checks must address a literal loopback or localhost')
    return c

def trusted_owners():
    """Root, plus the owner of '/' on hosts (some containers) where a mapped user owns it.

    Whoever owns '/' can already replace every directory below it, so trusting that
    user for directory ownership adds no exposure. On ordinary hosts this is root only."""
    return {0, os.stat('/').st_uid}


def root_controlled(part, st):
    """Directory ownership check; files the tool reads must still be owned by root."""
    return st.st_uid in trusted_owners()


def safe_file(path, private=False):
    p = pathlib.Path(path)
    # Reject symlinks at any component, not only the final file.
    for part in [p]+list(p.parents):
        if part.is_symlink():
            raise Error('Symlink not allowed: '+str(part))
        st=part.stat()
        if part!=p and (not root_controlled(part, st) or st.st_mode & 0o022):
            raise Error('Parent directory is not root-controlled: '+str(part))
    s = p.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise Error('File must be root-owned and not group/world writable: '+str(p))
    if private and s.st_mode & 0o077:
        raise Error('File must have mode 0600: '+str(p))

def safe_executable(path):
    p=pathlib.Path(path)
    # Root-controlled OS executable symlinks (e.g. /usr/bin/python3) are normal.
    for part in [p]+list(p.parents):
        st=part.lstat()
        if not root_controlled(part, st) or (not part.is_symlink() and st.st_mode & 0o022):
            raise Error('Executable path is not root-controlled')
    resolved=p.resolve(strict=True)
    safe_file(resolved)
    if not os.access(resolved,os.X_OK):raise Error('Configured binary is not executable')


def load(path, secure=True):
    if secure:
        safe_file(path, private=True)
    try:
        return validate(json.loads(pathlib.Path(path).read_text()))
    except (ValueError, OSError) as e:
        raise Error('Cannot read deployment config ('+type(e).__name__+')')

def tools():
    result = {}
    for name in ['nft', 'ip', 'ss', 'curl', 'systemctl', 'systemd-run']:
        p = shutil.which(name, path='/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin')
        if not p:
            raise Error('Missing dependency: '+name)
        result[name] = p
    return result
