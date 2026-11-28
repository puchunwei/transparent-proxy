"""Read-only platform and conflict checks. Every result has an explicit scope."""
import json
import os
import pathlib
import socket
from .config import Error, safe_file, safe_executable


def inspect(rt, occupied=False):
    c = rt.c; checks = []
    def add(name, ok, detail): checks.append({'name':name,'ok':bool(ok),'detail':detail})
    add('linux', os.uname().sysname == 'Linux', 'Linux-only; local IPv4 TCP/UDP capture')
    add('root', os.geteuid() == 0, 'Root/CAP_NET_ADMIN required for managed deployment')
    cap = int(next(x.split(':',1)[1] for x in pathlib.Path('/proc/self/status').read_text().splitlines() if x.startswith('CapEff:')).strip(),16)
    add('net_admin', cap & (1<<12), 'Required for policy routing, TPROXY and nft')
    add('net_raw', cap & (1<<13), 'Required by Xray transparent sockets')
    add('systemd', pathlib.Path('/run/systemd/system').is_dir(), 'Systemd service lifecycle required')
    container = pathlib.Path('/.dockerenv').exists() or any(x in pathlib.Path('/proc/1/cgroup').read_text() for x in ['kubepods','docker','containerd'])
    add('container_acknowledged', not container or c['allow_container'], 'Container networking must be explicitly acknowledged')
    add('network_namespace', os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'), 'Operate only in PID 1 network namespace')
    protected=False
    try:
        for p in [rt.path,c['source_config']]: safe_file(p,private=True)
        safe_executable(c['xray_binary']);safe_executable(c['python_binary'])
        if c['policy_file']: safe_file(c['policy_file'])
        protected=True;add('protected_files',True,'Root-controlled config, source and Xray executable')
    except (Error,OSError): add('protected_files',False,'Root-controlled paths required; see CONFIGURATION.md')
    from .runtime import execute
    py=execute([c['python_binary'],'-c','import sys; print(int(sys.version_info >= (3,9)))'],check=False) if protected else None
    add('python_version',py is not None and py.returncode==0 and py.stdout.strip()=='1','Selected interpreter must be Python 3.9+')
    v6 = rt.cmd('ip','-j','-6','route','show','default',check=False)
    ipv6 = bool(json.loads(v6.stdout or '[]')) if v6.returncode == 0 else True
    add('ipv6_acknowledged', not ipv6 or c['allow_unproxied_ipv6'], 'IPv6 is never captured by this version')
    existing = rt.nft(); rules = rt.owned_rules(); routes = rt.table_routes()
    add('resource_conflicts', occupied or not (existing or rules or routes or rt.owner.exists()), 'Dedicated nft table, rule priority and route table must be unoccupied')
    mark_conflicts = []
    for r in rt.rules():
        if 'fwmark' in r:
            from .runtime import number
            mask = number(r.get('fwmask','0xffffffff'))
            if any((number(r['fwmark']) & mask) == (v & mask) for v in [c['capture_mark'], c['bypass_mark']]): mark_conflicts.append(r.get('priority'))
    add('policy_mark_conflicts', occupied or not mark_conflicts, 'Overlapping policy fwmark matches: '+str(mark_conflicts))
    listeners = rt.cmd('ss','-H','-lntu','sport','=',':'+str(c['listen_port']),check=False)
    add('listen_port_free', occupied or not listeners.stdout.strip(), 'Port '+str(c['listen_port']))
    probe='table ip tproxy_doctor_probe { chain pre { type filter hook prerouting priority mangle; policy accept; meta l4proto { tcp, udp } tproxy to 127.0.0.1:'+str(c['listen_port'])+' accept; } }'
    supported=rt.cmd('nft','-c','-f','-',data=probe,check=False)
    add('nft_tproxy_check',supported.returncode==0,'Kernel/ruleset parser check; creates no table')
    # The parser check exercises nft's TPROXY support, but does not create a table.
    # Full TCP/UDP behavior must be checked in a separate namespace before activation.
    return {'ok':all(x['ok'] for x in checks),'checks':checks,'coverage':{'local_ipv4':True,'docker_forwarding':False,'dns53':False,'icmp':False,'ipv6':False},
            'notes':['doctor does not prove remote SSH access or end-to-end model inference','run namespace acceptance, timed trial and a separate remote ingress check before commit']}
