"""Bounded private metadata sampling. No packet capture or application content."""
import collections
import datetime
import fcntl
import json
import os
import pathlib
import signal
import socket
import time
import uuid
from .config import Error
from .runtime import atomic


def network():
    result={}
    for p in pathlib.Path('/sys/class/net').iterdir():
        try: result[p.name]={k:int((p/'statistics'/k).read_text()) for k in ['rx_bytes','tx_bytes','rx_packets','tx_packets','rx_errors','tx_errors','rx_dropped','tx_dropped']}
        except OSError: continue
    return result


def sockets():
    counts=collections.Counter(); states=collections.Counter()
    for proto in ['tcp','tcp6','udp','udp6']:
        p=pathlib.Path('/proc/net')/proto
        if not p.exists():continue
        for line in p.read_text().splitlines()[1:]:
            f=line.split()
            try:
                address,port=f[2].split(':');port=int(port,16)
                if not port:continue
                raw=bytes.fromhex(address)
                if len(raw)==4: address=socket.inet_ntop(socket.AF_INET,raw[::-1])
                else: address=socket.inet_ntop(socket.AF_INET6,b''.join(raw[i:i+4][::-1] for i in range(0,16,4)))
                counts[(proto,address,port)]+=1;states[proto+':'+f[3]]+=1
            except (IndexError,ValueError):continue
    return {'states':dict(states),'peers':[{'protocol':p,'address':a,'port':port,'sockets':n} for (p,a,port),n in counts.most_common(300)]}


def rules(table, token):
    return f'''table inet {table} {{
 comment "transparent-observer-owner:{token}"
 chain observer_owner_{token} {{ }}
 counter host_in {{ }}
 counter host_out {{ }}
 counter forwarded {{ }}
 chain input {{ type filter hook input priority 300; policy accept; counter name host_in; }}
 chain output {{ type filter hook output priority 300; policy accept; counter name host_out; }}
 chain forward {{ type filter hook forward priority 300; policy accept; counter name forwarded; }}
}}'''


def stats(rt,table):
    r=rt.cmd('nft','-j','list','table','inet',table,check=False)
    if r.returncode:return []
    return [x['counter'] for x in json.loads(r.stdout)['nftables'] if 'counter' in x]


def run(rt):
    rt.directory();table=rt.c['nft_table']+'_observe'
    fd=os.open(rt.state/'observer.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Error('Observer already running')
        existing=rt.cmd('nft','list','table','inet',table,check=False)
        if existing.returncode==0:raise Error('Observer table already exists; audit stale ownership before retry')
        token=uuid.uuid4().hex;text=rules(table,token)
        rt.cmd('nft','-c','-f','-',data=text)
        started=time.time();stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        root=rt.state/'observations'/stamp;root.mkdir(parents=True,mode=0o700);root.parent.chmod(0o700)
        stopped=False
        def stop(*_):
            nonlocal stopped
            stopped=True
        signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
        initial=network();previous=initial;previous_at=time.monotonic();previous_services=None;log_since=time.time();summary={'active':True,'started_at':started,'samples':0,'directory':str(root),'planned_hours':rt.c['observation_hours'],'events':[]}
        installed=False
        try:
            rt.cmd('nft','-f','-',data=text);installed=True
            atomic(rt.state/'observer-owner.json',dict(rt.identity,token=token,table=table))
            atomic(rt.state/'observation-current.json',{'directory':str(root)})
            with open(root/'samples.jsonl','a',encoding='utf8') as stream:
                os.chmod(root/'samples.jsonl',0o600)
                while not stopped and time.time()-started<rt.c['observation_hours']*3600:
                    now=time.monotonic();interfaces=network();dt=max(.001,now-previous_at)
                    states=rt.cmd('systemctl','show','transparent-proxy.service','transparent-proxy-xray.service','-p','Id','-p','ActiveState','-p','SubState',check=False).stdout
                    if previous_services is not None and states!=previous_services:
                        summary['events']=(summary['events']+[{'at':time.time(),'event':'service_transition','services':states}])[-100:]
                    journal=execute_journal(rt,log_since);log_since=time.time()
                    row={'journal_counts':journal,'at':time.time(),'interfaces':interfaces,'rates':{n:{'rx_bytes_per_second':max(0,v['rx_bytes']-previous.get(n,v)['rx_bytes'])/dt,'tx_bytes_per_second':max(0,v['tx_bytes']-previous.get(n,v)['tx_bytes'])/dt} for n,v in interfaces.items()},'traffic_counters':stats(rt,table),'capture':rt.status(),'services':states,'connections':sockets()}
                    # Rolling detail is bounded to ~16MiB; cumulative summary survives wraps.
                    if stream.tell()>16*1024*1024:stream.seek(0);stream.truncate();summary['wraps']=summary.get('wraps',0)+1
                    stream.write(json.dumps(row)+'\n');stream.flush()
                    summary.update(samples=summary['samples']+1,updated_at=time.time(),latest_capture=row['capture'],latest_traffic_counters=row['traffic_counters'],latest_services=states,
                                   interface_delta={n:{k:max(0,v[k]-initial.get(n,v)[k]) for k in v} for n,v in interfaces.items()})
                    atomic(root/'summary.json',summary);previous=interfaces;previous_at=now;previous_services=states
                    while not stopped and time.monotonic()-now<rt.c['observation_interval']:time.sleep(.5)
        finally:
            if installed:
                cleanup(rt)
            summary.update(active=False,ended_at=time.time());atomic(root/'summary.json',summary)
    finally:os.close(fd)


def cleanup(rt):
    owner=rt.state/'observer-owner.json'
    if not owner.exists():return
    o=json.loads(owner.read_text())
    if any(o.get(k)!=v for k,v in rt.identity.items()) or o.get('table')!=rt.c['nft_table']+'_observe':raise Error('Observer ownership mismatch')
    r=rt.cmd('nft','-j','list','table','inet',o['table'],check=False)
    if r.returncode==0:
        tables=[x['table'] for x in json.loads(r.stdout)['nftables'] if 'table' in x]
        if not tables or not any(x.get('chain',{}).get('name')=='observer_owner_'+o['token'] for x in json.loads(r.stdout)['nftables']):raise Error('Observer table owner mismatch')
        rt.cmd('nft','delete','table','inet',o['table'])
    elif 'No such file or directory' not in r.stderr:raise Error('Cannot establish observer table absence; ownership retained')
    owner.unlink()


def execute_journal(rt,since):
    from .runtime import execute
    r=execute(['/usr/bin/journalctl','-q','--no-pager','-o','cat','--since','@'+str(int(since)),'-u','transparent-proxy.service','-u','transparent-proxy-xray.service'],check=False)
    counts=collections.Counter()
    for line in r.stdout.splitlines():
        try:
            d=json.loads(line)
            if isinstance(d,dict) and d.get('event') in ['public_health','local_health_failed','capture_started','capture_removed']:
                counts[d['event']]+=1
                if d['event']=='public_health':counts['public_checks_failed']+=sum(not item.get('ok',False) for item in d.get('checks',[]))
        except ValueError:
            if '[error]' in line.lower():counts['xray_error_lines']+=1
    return dict(counts)


def report(rt):
    p=rt.state/'observation-current.json'
    if not p.exists():return {'active':False,'reason':'No observation started'}
    root=pathlib.Path(json.loads(p.read_text())['directory'])
    if root.parent!=rt.state/'observations' or root.is_symlink():raise Error('Unexpected observation directory')
    d=json.loads((root/'summary.json').read_text())
    d['stale']=time.time()-d.get('updated_at',0)>max(60,3*rt.c['observation_interval'])
    d['observer_service_active']=rt.cmd('systemctl','is-active','--quiet','transparent-proxy-observe.service',check=False).returncode==0
    return d
