#!/usr/bin/env python3
"""Generate a credential-free transparent adapter to an existing host SOCKS proxy."""
import argparse
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile

DEFAULTS = dict(core_uid=65532, capture_mark=0x6201, proxy_mark=0x6202,
                approval_mark=0x6204, listen_port=12446, dns_port=53,
                route_table=16201, rule_priority=16201, interface='eth0',
                address='172.16.234.2', gateway_address='172.16.234.1', gateway_port=10808,
                direct_tag='direct', public_dns='1.1.1.1')
REQUIRED = {'internal_dns'}
HOST_DEFAULTS = {key:value for key,value in DEFAULTS.items() if key not in ('direct_tag','public_dns')}
HOST_DEFAULTS.update(dns_mode='host',host_dns_address='172.16.234.1',host_dns_port=1053)
GUARD_TABLE = 'shared_gateway_guard'
CAPTURE_TABLE = 'shared_gateway_capture'
PRIVATE_GATEWAYS = [ipaddress.ip_network(n) for n in ('10.0.0.0/8','100.64.0.0/10','172.16.0.0/12','192.168.0.0/16')]


def validate(options):
    if not isinstance(options, dict):
        raise ValueError('Invalid gateway options')
    host_dns=options.get('dns_mode','split')=='host'
    defaults,required=(HOST_DEFAULTS,set()) if host_dns else (DEFAULTS,REQUIRED)
    if set(options) - (set(defaults) | required) or required - set(options):
        raise ValueError('Invalid gateway options')
    o = copy.deepcopy(dict(defaults, **options))
    marks = ('capture_mark','proxy_mark','approval_mark')
    for key in marks:
        if type(o[key]) is not int or not 1 <= o[key] < 2**31: raise ValueError('Invalid mark')
    if len({o[key] for key in marks}) != 3: raise ValueError('Marks must be distinct')
    for key in ('listen_port','dns_port','gateway_port')+(('host_dns_port',) if host_dns else ()):
        if type(o[key]) is not int or not 1 <= o[key] <= 65535: raise ValueError('Invalid port')
    if o['listen_port'] == o['dns_port']: raise ValueError('Listener collision')
    for key in ('core_uid','route_table','rule_priority'):
        if type(o[key]) is not int or not 1 <= o[key] <= 2**31-1: raise ValueError('Invalid identity or routing number')
    if not isinstance(o['interface'],str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}',o['interface']): raise ValueError('Invalid interface')
    if not host_dns:
        if not isinstance(o['direct_tag'],str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}',o['direct_tag']): raise ValueError('Invalid direct tag')
        if not isinstance(o['internal_dns'],list) or not o['internal_dns']: raise ValueError('Missing internal resolvers')
        o['internal_dns'] = list(dict.fromkeys(str(ipaddress.IPv4Address(x)) for x in o['internal_dns']))
    for key in ('address','gateway_address')+(('host_dns_address',) if host_dns else ('public_dns',)):
        o[key]=str(ipaddress.IPv4Address(o[key]))
    if not any(ipaddress.IPv4Address(o['gateway_address']) in network for network in PRIVATE_GATEWAYS):
        raise ValueError('SOCKS gateway must be an explicit private IPv4 address')
    if o['address'] == o['gateway_address']: raise ValueError('Gateway cannot be the adapter itself')
    if host_dns and (o['host_dns_address']!=o['gateway_address'] or o['host_dns_port']==o['gateway_port']):
        raise ValueError('DNS relay must target a distinct listener on the SOCKS gateway')
    return o


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def host_policy_projection(source):
    result=copy.deepcopy({key:source.get(key,{} if key=='routing' else []) for key in ('routing','outbounds')})
    for out in result['outbounds']:
        stream=out.get('streamSettings',{})
        sock=stream.get('sockopt',{})
        for key in ('mark','domainStrategy'):sock.pop(key,None)
        if not sock:stream.pop('sockopt',None)
        if not stream:out.pop('streamSettings',None)
    return result


# Compatibility for the host-side source/runtime semantic comparison only.
business_projection=host_policy_projection


def dns_domains(source,options):
    if not isinstance(source,dict) or not isinstance(source.get('routing'),dict): raise ValueError('Invalid source policy')
    domains=[]
    for rule in source['routing'].get('rules',[]):
        if rule.get('outboundTag') != options['direct_tag'] or not rule.get('domain'): continue
        if rule.get('inboundTag') or rule.get('balancerTag'): raise ValueError('Ambiguous direct DNS domain policy')
        if not isinstance(rule['domain'],list) or any(not isinstance(d,str) for d in rule['domain']):
            raise ValueError('Invalid DNS domain selectors')
        domains.extend(rule['domain'])
    if not domains: raise ValueError('No authoritative internal DNS domain selectors')
    return list(dict.fromkeys(domains))


def render_runtime(source,options):
    o=validate(options)
    host_dns=o.get('dns_mode')=='host'
    result={
        'log':{'loglevel':'none','access':'none','error':'none'},
        'inbounds':[
            {'tag':'gateway-transparent','listen':'127.0.0.1','port':o['listen_port'],'protocol':'dokodemo-door',
             'settings':{'network':'tcp,udp','followRedirect':True},'streamSettings':{'sockopt':{'tproxy':'tproxy'}},
             'sniffing':{'enabled':True,'destOverride':['http','tls','quic'],'routeOnly':False}},
            {'tag':'gateway-dns','listen':'127.0.0.1','port':o['dns_port'],'protocol':'dokodemo-door',
             'settings':{'address':o['host_dns_address'] if host_dns else o['public_dns'],
                         'port':o['host_dns_port'] if host_dns else 53,'network':'tcp,udp'}}],
        'outbounds':[
            {'tag':'gateway-socks','protocol':'socks','settings':{'servers':[{'address':o['gateway_address'],'port':o['gateway_port']}]},
             'streamSettings':{'sockopt':{'mark':o['proxy_mark'],'domainStrategy':'ForceIPv4'}}}],
        'routing':{'domainStrategy':'AsIs','rules':[
            {'type':'field','inboundTag':['gateway-dns'],'outboundTag':'gateway-socks'}]}}
    if host_dns:return result
    domains=dns_domains(source,o)
    result['outbounds'].append({'tag':'gateway-dns-out','protocol':'dns','settings':{'nonIPQuery':'skip'}})
    result['routing']['rules']=[
            {'type':'field','inboundTag':['gateway-dns'],'outboundTag':'gateway-dns-out'},
            {'type':'field','inboundTag':['gateway-dns-query'],'outboundTag':'gateway-socks'}]
    result['dns']={'tag':'gateway-dns-query','queryStrategy':'UseIPv4','disableFallbackIfMatch':True,
               'servers':[{'address':ip,'domains':domains,'skipFallback':True} for ip in o['internal_dns']]+[o['public_dns']]}
    return result


def render_guard(options):
    o=validate(options)
    capture,proxy,approval=(hex(o[k]) for k in ('capture_mark','proxy_mark','approval_mark'))
    uid,address=o['core_uid'],o['address']
    guard=f'''table inet {GUARD_TABLE} {{
 counter denied {{ }}
 counter socks_approved {{ }}
 chain original {{ type filter hook output priority -310; policy accept;
  meta nfproto ipv6 counter name denied drop
  meta mark {{ {capture}, {approval} }} counter name denied drop
  meta skuid {uid} meta mark {proxy} socket mark {proxy} ip daddr {o['gateway_address']} meta l4proto {{ tcp, udp }} th dport {o['gateway_port']} counter name socks_approved meta mark set {approval} return
  meta mark != 0 counter name denied drop
 }}
 chain output {{ type filter hook output priority 100; policy accept;
  meta nfproto ipv6 counter name denied drop
  meta skuid {uid} meta mark {approval} accept
  meta mark {capture} accept
  ip daddr {{ 127.0.0.0/8, {address}/32 }} accept
  ct direction reply ct state established,related accept
  counter name denied drop
 }}
 chain final {{ type filter hook postrouting priority 300; policy accept;
  meta nfproto ipv6 counter name denied drop
  meta skuid {uid} meta mark {approval} ip daddr {o['gateway_address']} meta l4proto {{ tcp, udp }} th dport {o['gateway_port']} accept
  oifname "lo" ip daddr {{ 127.0.0.0/8, {address}/32 }} accept
  oifname "lo" meta mark {capture} accept
  ct direction reply ct state established,related accept
  counter name denied drop
 }}
 chain forward {{ type filter hook forward priority -310; policy drop; }}
}}\n'''
    capture_text=f'''table ip {CAPTURE_TABLE} {{
 counter intercepted {{ }}
 chain output {{ type route hook output priority -150; policy accept;
  meta mark {approval} return
  ct direction reply ct state established,related return
  ip daddr {{ 127.0.0.0/8, {address}/32 }} return
  meta l4proto {{ tcp, udp }} meta mark set {capture}
 }}
 chain prerouting {{ type filter hook prerouting priority -150; policy accept;
  iifname "lo" meta mark {capture} meta l4proto {{ tcp, udp }} counter name intercepted tproxy to 127.0.0.1:{o['listen_port']} accept
 }}
}}\n'''
    return {'guard':guard,'capture':capture_text}


def atomic(path,content,mode=0o600):
    path=Path(path)
    fd,temporary=tempfile.mkstemp(prefix='.'+path.name,dir=path.parent)
    try:
        with os.fdopen(fd,'w') as stream:
            os.fchmod(stream.fileno(),mode)
            stream.write(content);stream.flush();os.fsync(stream.fileno())
        os.replace(temporary,path)
    finally:
        if os.path.exists(temporary):os.unlink(temporary)


def prepare(source_path,options,output):
    o=validate(options)
    host_dns=o.get('dns_mode')=='host'
    source_bytes=None if host_dns else Path(source_path).read_bytes()
    source=None if host_dns else json.loads(source_bytes)
    config=render_runtime(source,o)
    rules=render_guard(o)
    output=Path(output);output.mkdir(parents=True,exist_ok=True,mode=0o700)
    if output.is_symlink():raise ValueError('Symlink bundle directory')
    output.chmod(0o700)
    files={'runtime.json':json.dumps(config,indent=2)+'\n','options.json':json.dumps(o,indent=2)+'\n',
           'guard.nft':rules['guard'],'capture.nft':rules['capture']}
    for filename,content in files.items():atomic(output/filename,content)
    manifest={'schema_version':3 if host_dns else 2,
              'adapter_sha256':digest(config),
              'files':{name:hashlib.sha256(content.encode()).hexdigest() for name,content in files.items()}}
    if host_dns:manifest['dns_mode']='host'
    else:manifest.update(source_sha256=hashlib.sha256(source_bytes).hexdigest(),
                         host_policy_sha256=digest(host_policy_projection(source)),dns_policy_sha256=digest(config['dns']))
    atomic(output/'manifest.json',json.dumps(manifest,indent=2)+'\n')
    return manifest


def check_prepared(output):
    output=Path(output)
    manifest=json.loads((output/'manifest.json').read_text())
    schema=manifest.get('schema_version')
    keys={'schema_version','adapter_sha256','files'}|({'dns_mode'} if schema==3 else {'source_sha256','host_policy_sha256','dns_policy_sha256'})
    if schema not in (2,3) or set(manifest)!=keys or set(manifest['files'])!={'runtime.json','options.json','guard.nft','capture.nft'}:
        raise ValueError('Invalid bundle manifest')
    for name,expected in manifest['files'].items():
        if (output/name).is_symlink() or hashlib.sha256((output/name).read_bytes()).hexdigest()!=expected:
            raise ValueError('Prepared bundle changed')
    options=validate(json.loads((output/'options.json').read_text()))
    config=json.loads((output/'runtime.json').read_text())
    if digest(config)!=manifest['adapter_sha256']:
        raise ValueError('Adapter or DNS digest mismatch')
    if schema==3:
        if manifest['dns_mode']!='host' or options.get('dns_mode')!='host':raise ValueError('DNS transport contract mismatch')
        projection=None
    else:
        if options.get('dns_mode')=='host' or digest(config['dns'])!=manifest['dns_policy_sha256']:
            raise ValueError('Legacy DNS contract mismatch')
        # Reconstruct the legacy source-derived selectors, retained for rollback.
        domains=config['dns']['servers'][0]['domains']
        projection={'routing':{'rules':[{'outboundTag':options['direct_tag'],'domain':domains}]}}
    if render_runtime(projection,options)!=config:raise ValueError('Unexpected adapter content')
    rendered=render_guard(options)
    if any((output/(key+'.nft')).read_text()!=rendered[key] for key in ('guard','capture')):
        raise ValueError('Guard mismatch')
    return manifest


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('prepare');p.add_argument('--source');p.add_argument('--options',required=True);p.add_argument('--output',required=True)
    p=sub.add_parser('check');p.add_argument('--output',required=True)
    args=parser.parse_args()
    try:
        result=prepare(args.source,json.loads(Path(args.options).read_text()),args.output) if args.command=='prepare' else check_prepared(args.output)
        print(json.dumps({'ready':True,**{key:result[key] for key in ('schema_version','dns_mode','source_sha256','host_policy_sha256','adapter_sha256','dns_policy_sha256') if key in result}}))
    except (ValueError,OSError,KeyError,TypeError):
        print(json.dumps({'ready':False,'error':'Gateway bundle validation failed'}));return 1
    return 0


if __name__=='__main__':raise SystemExit(main())
