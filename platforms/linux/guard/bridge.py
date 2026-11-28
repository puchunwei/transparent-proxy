#!/usr/bin/env python3
"""Private host SOCKS endpoint and explicit rootful Docker bridge registry.

Only an owned /32 on lo is added. No routes, default gateways, Docker networks,
legacy Xray listeners or application containers are changed. INPUT registration
is applied atomically by the manager; FORWARD public denial never opens.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import activation
from manager import GuardError, System, load_settings

PRIVATE = tuple(ipaddress.IPv4Network(value) for value in ('10.0.0.0/8','100.64.0.0/10','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16'))
INTERFACE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}\Z')


def endpoint(value):
    try:
        address=ipaddress.IPv4Address(value)
        if not any(address in network for network in PRIVATE):raise ValueError()
        return str(address)
    except (ValueError,TypeError):raise GuardError('private-endpoint') from None


def registrations(networks, socks_address):
    destination=ipaddress.IPv4Address(endpoint(socks_address)); result=[]
    for row in networks:
        if row.get('Driver')!='bridge' or row.get('Internal') is not False:continue
        options=row.get('Options') or {}
        name=options.get('com.docker.network.bridge.name')
        if not name:
            identifier=row.get('Id','')
            if not re.fullmatch('[a-f0-9]{64}',identifier):raise GuardError('bridge-id')
            name='docker0' if row.get('Name')=='bridge' else 'br-'+identifier[:12]
        if not isinstance(name,str) or not INTERFACE.fullmatch(name):raise GuardError('bridge-interface')
        for item in row.get('IPAM',{}).get('Config',[]):
            if ':' in item.get('Subnet',''):continue # IPv6 public forwarding stays blocked.
            try:
                network=ipaddress.IPv4Network(item['Subnet'])
                # Docker may allocate a gateway while omitting it from network
                # IPAM metadata. The fixed endpoint needs no gateway allowance.
                gateway=ipaddress.IPv4Address(item['Gateway']) if item.get('Gateway') else None
                if (not any(network.subnet_of(private) for private in PRIVATE) or
                        gateway is not None and gateway not in network or destination in network):raise ValueError()
            except (KeyError,TypeError,ValueError):raise GuardError('bridge-subnet') from None
            registration={'interface':name,'subnet':str(network)}
            if gateway is not None:registration['gateway']=str(gateway)
            result.append(registration)
    return sorted(result,key=lambda row:(row['interface'],row['subnet'],row.get('gateway','')))


class Registry(list):
    """List-compatible allowed INPUT rows plus scoped rejected network identities."""
    def __init__(self):
        super().__init__()
        self.rejected=set()


def discover(system, socks_address):
    endpoint(socks_address) # Device configuration failure is global, not a network.
    result=Registry()
    identifiers=system.command(['/usr/bin/docker','network','ls','--quiet','--no-trunc']).split()
    if not identifiers:return result
    rows=json.loads(system.command(['/usr/bin/docker','network','inspect',*identifiers]))
    if not isinstance(rows,list):raise GuardError('docker-network-inventory')
    for row in rows:
        # Without a stable identity the snapshot cannot safely classify containers.
        if (not isinstance(row,dict) or not isinstance(row.get('Id'),str) or
                not re.fullmatch('[a-f0-9]{64}',row['Id'])):
            raise GuardError('docker-network-inventory')
        try:
            approved=registrations([row],socks_address)
            if row.get('Driver')=='bridge' and row.get('Internal') is False and not approved:
                raise GuardError('bridge-ipv4-unavailable')
            result.extend(approved)
        except (GuardError,KeyError,TypeError,ValueError,AttributeError):
            # One unsupported/malformed bridge cannot kill unrelated workers.
            # Its full registration is omitted, even if earlier IPAM entries passed.
            result.rejected.add(row['Id'])
            if isinstance(row.get('Name'),str):result.rejected.add(row['Name'])
    result.sort(key=lambda row:(row['interface'],row['subnet'],row.get('gateway','')))
    return result


def validate_owner(value):
    if not isinstance(value,dict) or set(value)!={'address','runtime_identity'}:raise GuardError('endpoint-owner')
    endpoint(value['address'])
    activation.validate_runtime(value['runtime_identity'])


def verify_address(rows, address, owner, identity):
    found=[]
    for row in rows:
        for item in row.get('addr_info',[]):
            if item.get('local')==address:found.append((row.get('ifname'),item))
    if not found:return False
    if (len(found)!=1 or found[0][0]!='lo' or found[0][1].get('prefixlen')!=32 or
            found[0][1].get('label')!='lo:tproxy' or
            owner!={'address':address,'runtime_identity':identity}):
        raise GuardError('foreign-endpoint')
    return True


def prepare(settings, system=None):
    if settings['socks_address'] is None:
        lock=settings.get('host_lock')
        if (not isinstance(lock,dict) or lock.get('docker_mode')!='explicit' or
                'socks_address' not in lock or lock['socks_address'] is not None or
                settings.get('shared_gateway',False) is not False):
            raise GuardError('disabled-endpoint-configuration')
        return {'socks_address':None,'ready':True,'enabled':False}
    system=system or System(); address=endpoint(settings['socks_address'])
    path=Path(settings['state_dir'])/'bridge-endpoint.json'; owner_uid=settings.get('allow_root_owner_uid',0)
    with activation.write_lock(path,owner_uid):
        owner=None
        if path.exists() or path.is_symlink():
            activation.validate_path(path,owner_uid)
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,encoding='utf-8') as stream:
                activation.validate_leaf(os.fstat(stream.fileno()))
                content=stream.read(8193)
                if len(content)>8192:raise GuardError('endpoint-owner')
                owner=json.loads(content,object_pairs_hook=activation.unique_keys)
                validate_owner(owner)
        identity=activation.runtime_identity()
        rows=json.loads(system.command(['/usr/sbin/ip','-j','-4','address','show']))
        if not verify_address(rows,address,owner,identity):
            # Persist intent first; after a crash only the exact labelled /32 and
            # same runtime can be recognized. Unknown preexisting addresses fail.
            activation.atomic_state(path,{'address':address,'runtime_identity':identity},owner_uid)
            system.command(['/usr/sbin/ip','address','add',address+'/32','dev','lo','label','lo:tproxy'])
            rows=json.loads(system.command(['/usr/sbin/ip','-j','-4','address','show']))
            if not verify_address(rows,address,{'address':address,'runtime_identity':identity},identity):raise GuardError('endpoint-not-ready')
    return {'socks_address':address,'ready':True}


def main(argv=None):
    parser=activation.Parser(description=__doc__);parser.add_argument('action',choices=['prepare'])
    parser.add_argument('--config',required=True)
    try:
        args=parser.parse_args(argv)
        if os.geteuid()!=0:raise GuardError('root-required')
        print(json.dumps(prepare(load_settings(args.config)),sort_keys=True));return 0
    except (GuardError,OSError,ValueError,KeyError,TypeError):
        print('bridge: denied',file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
