#!/usr/bin/python3
"""Configured host transparent IPv4 proxy (legacy adapter defaults retained). Owns one nft table and one marked policy rule.
No default-route, INPUT, Docker NAT, resolver, or original Xray configuration changes.
Capture cleanup never removes independent fail-closed egress guards and therefore
cannot establish that the original network has been restored.
"""
import argparse, copy, datetime, hashlib, importlib.util, ipaddress, json, math, os, pathlib, pwd, queue, re, signal, socket, stat, subprocess, sys, threading, time
STATE=pathlib.Path('/var/lib/transparent-proxy/host')
BASE=STATE/'runtime'
SOURCE=pathlib.Path('/etc/xray/config.json')
NFT='/usr/sbin/nft'; IP='/usr/sbin/ip'; TABLE='atlas_transparent'; RT='10601'; PRIORITY='10601'
MARK='0x6101'; BYPASS='0x6102'; PORT=12346; CANARY_UID=61001; LEASE=45
HEALTH_MAX_AGE=90; PUBLIC_MAX_AGE=120
STOP=False
OWNERSHIP=STATE/'ownership.json'
# Defaults only support the historical adapter. Explicit --config is required by
# the consolidated deployment and carries all device-specific paths/probes.
DEVICE={'xray_binary':'/usr/local/bin/xray','asset_dir':'/usr/local/share/xray',
        'owner_user':'root','bypass_hosts':[],
        'health_urls':{'local':'http://127.0.0.1:2966/','gateway':'http://127.0.0.1:9722/health'},
        'public_probe_url':'https://claude.ai/cdn-cgi/trace'}

# Also works when inspection tools load this controller by absolute filename.
_dns_spec=importlib.util.spec_from_file_location('transparent_proxy_policy_dns',pathlib.Path(__file__).with_name('policy_dns.py'))
policy_dns=importlib.util.module_from_spec(_dns_spec);_dns_spec.loader.exec_module(policy_dns)

def configure(path):
 global BASE,STATE,SOURCE,OWNERSHIP,DEVICE
 # The root installer owns this nonsecret adapter configuration. Reject symlinks,
 # writable components and unknown owners before reading it.
 import stat
 path=pathlib.Path(path)
 if not path.is_absolute() or '..' in path.parts:raise ValueError('Unsafe device configuration')
 for part in [path,*path.parents]:
  info=part.lstat()
  if stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022 or (info.st_uid!=0 and not (part==pathlib.Path('/') and info.st_uid==os.stat('/').st_uid)):
   raise ValueError('Unsafe device configuration')
 device=json.loads(path.read_text())
 if isinstance(device,dict) and 'schema_version' in device and (
    type(device['schema_version']) is not int or device['schema_version']!=1):
  raise ValueError('Use the public CLI for v2 capture')
 required={'base_dir','state_dir','source_config','xray_binary','asset_dir','owner_user','bypass_hosts','health_urls','public_probe_url'}
 if not isinstance(device,dict) or not required<=set(device):raise ValueError('Incomplete device configuration')
 for name in ('base_dir','state_dir','source_config','xray_binary','asset_dir'):
  value=pathlib.Path(device[name])
  if not value.is_absolute() or '..' in value.parts:raise ValueError('Unsafe device path')
 BASE=pathlib.Path(device['base_dir']);STATE=pathlib.Path(device['state_dir']);SOURCE=pathlib.Path(device['source_config'])
 OWNERSHIP=STATE/'ownership.json';DEVICE=device


def command(argv, *, data=None, check=True, timeout=15):
 r=subprocess.run(argv,input=data,text=True,capture_output=True,timeout=timeout)
 if check and r.returncode:raise RuntimeError('Controller command failed; diagnostic withheld')
 return r

def write_json(path,data,mode=0o600):
 path.parent.mkdir(parents=True,exist_ok=True)
 tmp=path.with_name(path.name+'.new');tmp.write_text(json.dumps(data,indent=2)+'\n');tmp.chmod(mode);tmp.replace(path)

def read_settings():
 p=BASE/'settings.json'
 legacy=json.loads(p.read_text()) if p.exists() else {}
 # Compatibility policy only; root device parameters always remain authoritative.
 allowed={'force_proxy_domains','bypass_hosts','public_probe_mode'}
 return {**{k:v for k,v in legacy.items() if k in allowed},**DEVICE}

def render_inbounds(source, settings):
 """Render isolated listeners without mutating the authoritative source."""
 flag=settings.get('preserve_source_inbounds',False)
 if type(flag) is not bool:raise ValueError('Invalid inbound preservation flag')
 listen_port=PORT
 socks_view=settings
 if 'schema_version' in settings:
  from core.config import legacy_device, validate_v2
  if not legacy_device(settings):
   v2=validate_v2(settings)
   listen_port=v2['capture']['tproxy_port']
   # v2 listeners map onto the same explicit-listener rendering as the legacy keys.
   listeners=v2.get('listeners',{})
   flag=listeners.get('preserve_source_inbounds',False)
   socks=listeners.get('socks')
   socks_view={'socks_address':socks['address'],'socks_port':socks['port']} if socks else {}
 inbounds=[{'tag':'transparent','listen':'127.0.0.1','port':listen_port,'protocol':'dokodemo-door',
  'settings':{'network':'tcp,udp','followRedirect':True},
  'sniffing':{'enabled':True,'destOverride':['http','tls','quic'],'routeOnly':False},
  'streamSettings':{'sockopt':{'tproxy':'tproxy'}}}]
 if socks_view.get('socks_address'):
  address=ipaddress.IPv4Address(socks_view['socks_address'])
  private=[ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','100.64.0.0/10','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16')]
  port=socks_view.get('socks_port',10808)
  if not any(address in network for network in private) or type(port) is not int or not 1<=port<=65535:raise ValueError('Unsafe private SOCKS endpoint')
  inbounds.append({'tag':'docker-private-socks','listen':str(address),'port':port,'protocol':'socks',
    'settings':{'auth':'noauth','udp':True,'ip':str(address)},
    'sniffing':{'enabled':True,'destOverride':['http','tls','quic'],'routeOnly':False}})
 if flag:
  preserved=source.get('inbounds',[])
  if not isinstance(preserved,list):raise ValueError('Invalid source inbounds')
  for entry in preserved:
   if not isinstance(entry,dict) or entry.get('protocol') not in ('http','socks'):raise ValueError('Unsupported source inbound')
   options=entry.get('settings')
   if not isinstance(options,dict):raise ValueError('Invalid inbound settings')
   for key in ('accounts',):
    if key in options and (not isinstance(options[key],list) or any(not isinstance(a,dict) or not isinstance(a.get('user'),str) or not isinstance(a.get('pass'),str) for a in options[key])):raise ValueError('Invalid inbound accounts')
   if entry['protocol']=='socks':
    if options.get('auth','noauth') not in ('noauth','password'):raise ValueError('Invalid SOCKS authentication')
    if 'udp' in options and type(options['udp']) is not bool:raise ValueError('Invalid SOCKS UDP setting')
   for key in ('sniffing','streamSettings'):
    if key in entry and not isinstance(entry[key],dict):raise ValueError('Invalid inbound options')
   stream=entry.get('streamSettings',{})
   if 'sockopt' in stream and not isinstance(stream['sockopt'],dict):raise ValueError('Invalid socket options')
  inbounds+=copy.deepcopy(preserved)
 explicit=settings.get('explicit_proxy_listeners',[])
 if not isinstance(explicit,list):raise ValueError('Invalid explicit proxy listeners')
 explicit_private=[ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
 for row in explicit:
  if not isinstance(row,dict) or set(row)!={'address','http_port','socks_port'}:raise ValueError('Invalid explicit proxy listener')
  if not isinstance(row['address'],str):raise ValueError('Unsafe explicit proxy address')
  try:address=ipaddress.IPv4Address(row['address'])
  except (ValueError,TypeError):raise ValueError('Unsafe explicit proxy address') from None
  if not any(address in network for network in explicit_private):raise ValueError('Unsafe explicit proxy address')
  for protocol,key in (('http','http_port'),('socks','socks_port')):
   port=row[key]
   if type(port) is not int or not 1<=port<=65535:raise ValueError('Invalid explicit proxy port')
   options={} if protocol=='http' else {'auth':'noauth','udp':True,'ip':str(address)}
   # Explicit HTTP CONNECT and SOCKS preserve the client's original hostname;
   # sniffing is unnecessary and must not replace that destination.
   inbounds.append({'tag':f'docker-explicit-{protocol}-{address}-{port}',
    'listen':str(address),'port':port,'protocol':protocol,'settings':options})
 if settings.get('policy_dns') is not None:policy_dns.reject_reserved(source)
 # Sniffing entries recover the domain from the FakeDNS pool first; fakedns
 # resolution then wins over a sniffed SNI/Host (core priority), not the order.
 fake_pool=(settings.get('managed_dns') or {}).get('fake_pool')
 if 'schema_version' in settings:
  from core.config import legacy_device, validate_v2
  if not legacy_device(settings):
   fake_pool=(validate_v2(settings).get('dns') or {}).get('fake_pool')
 if fake_pool:
  for entry in inbounds:
   sniff=entry.get('sniffing')
   if isinstance(sniff,dict) and sniff.get('enabled') is True and 'fakedns' not in sniff.get('destOverride',[]):
    entry['sniffing']=dict(sniff,destOverride=['fakedns',*sniff.get('destOverride',[])])
 inbounds+=policy_dns.inbounds(settings)
 tags=set(); endpoints=set()
 private=[ipaddress.IPv4Network(n) for n in ('127.0.0.0/8','10.0.0.0/8','100.64.0.0/10','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16')]
 for entry in inbounds:
  tag=entry.get('tag');port=entry.get('port')
  if not isinstance(tag,str) or not tag.strip() or tag in tags:raise ValueError('Invalid or duplicate inbound tag')
  tags.add(tag)
  if not isinstance(entry.get('listen'),str):raise ValueError('Unsafe inbound address')
  try:address=ipaddress.IPv4Address(entry.get('listen'))
  except (ValueError,TypeError):raise ValueError('Unsafe inbound address') from None
  if not any(address in network for network in private) or type(port) is not int or not 1<=port<=65535:raise ValueError('Unsafe inbound endpoint')
  # HTTP and SOCKS both claim TCP; SOCKS UDP and transparent TCP/UDP
  # are conservatively excluded by the same address/port reservation.
  endpoint=(str(address),port)
  if endpoint in endpoints:raise ValueError('Conflicting inbound endpoint')
  endpoints.add(endpoint)
 return inbounds

def render_config(source, settings):
 """Pure full runtime rendering, shared by prepare and publication checks."""
 device=None
 if 'schema_version' in settings:
  from core.config import legacy_device, validate_v2
  if not legacy_device(settings):
   device=validate_v2(settings)
 config=copy.deepcopy(source)
 config['log']={'loglevel':'warning','access':'none'}
 config.pop('api',None);config.pop('stats',None)
 config['inbounds']=render_inbounds(source,settings)
 if device is not None:
  outbounds=config.get('outbounds')
  if not isinstance(outbounds,list) or not outbounds:raise ValueError('Backend needs an outbound')
  for out in outbounds:
   if not isinstance(out,dict):raise ValueError('Invalid backend outbound')
   key='tproxy_mark' if out.get('tag')=='direct' else 'bypass_mark'
   out.setdefault('streamSettings',{}).setdefault('sockopt',{})['mark']=int(device['capture'][key],16)
  policy_dns.apply_v2(config,device)
  return config
 for out in config['outbounds']:
  out.setdefault('streamSettings',{}).setdefault('sockopt',{})['mark']=0x6103 if out.get('tag')=='direct' else int(BYPASS,16)
 forced=settings.get('force_proxy_domains',[])
 if forced:config.setdefault('routing',{}).setdefault('rules',[]).insert(0,{'type':'field','domain':['full:'+x for x in forced],'outboundTag':'proxy'})
 policy_dns.apply(config,source,settings)
 return config

def startup_ipv4(host,deadline=None):
 if deadline is None:return socket.getaddrinfo(host,None,socket.AF_INET)
 # A still-valid DNS capture lease can point at the core while it restarts.
 # NSS may return NONAME for this outage, or block beyond the entire budget.
 result=queue.Queue(1)
 def lookup():
  try:result.put((socket.getaddrinfo(host,None,socket.AF_INET),None))
  except Exception as error:result.put((None,error))
 while time.monotonic()<deadline:
  threading.Thread(target=lookup,daemon=True).start()
  try:rows,error=result.get(timeout=max(0,deadline-time.monotonic()))
  except queue.Empty:break
  if error is None:return rows
  if not isinstance(error,socket.gaierror) or error.errno not in (socket.EAI_AGAIN,socket.EAI_NONAME):raise error
  time.sleep(min(.5,max(0,deadline-time.monotonic())))
 raise TimeoutError('Startup IPv4 resolution deadline exceeded')

def prepare():
 d=json.loads(SOURCE.read_text());settings=read_settings()
 managed=settings.get('managed_dns')
 single_dns=policy_dns.unified_mode(managed)
 deadline=time.monotonic()+12 if single_dns else None
 peers=[]
 for out in d.get('outbounds',[]):
  s=out.get('settings',{})
  for v in s.get('vnext',[])+s.get('servers',[]):
   if v.get('address'):peers.append(v['address'])
  if s.get('address'):peers.append(s['address'])
 addresses=set()
 for host in peers:
  addresses.update(x[4][0] for x in startup_ipv4(host,deadline))
 if not addresses:raise RuntimeError('No existing proxy endpoint resolved; refusing capture')
 # Only the marked backend socket bypasses capture. Other services sharing the
 # upstream IP (e.g. the HTTPS model gateway) must still be captured.
 proxy_endpoint_ips=sorted(addresses)
 addresses=set()
 networks=['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','224.0.0.0/4','240.0.0.0/4']
 for host in sorted(set(DEVICE.get('bypass_hosts',[])+settings.get('bypass_hosts',[]))):
  addresses.update(x[4][0] for x in startup_ipv4(host,deadline))
 networks+=list(addresses)
 # The production proxy's China/company routing remains the source of truth.
 config=render_config(d,settings)
 forced=settings.get('force_proxy_domains',[])
 write_json(BASE/'runtime.json',config)
 owner=pwd.getpwnam(DEVICE.get('owner_user','root'));os.chown(BASE/'runtime.json',owner.pw_uid,owner.pw_gid)
 meta={'source_sha256':hashlib.sha256(SOURCE.read_bytes()).hexdigest(),'proxy_endpoint_ips':proxy_endpoint_ips,'bypass_networks':networks,'force_proxy_domains':forced,'prepared_at':datetime.datetime.now(datetime.timezone.utc).isoformat()}
 write_json(STATE/'prepared.json',meta)
 command(['/usr/bin/env','XRAY_LOCATION_ASSET='+DEVICE['asset_dir'],DEVICE['xray_binary'],'run','-test','-config',str(BASE/'runtime.json')])
 print('Prepared independent Xray config; original proxy unchanged',flush=True)

def listening_ports():
 r=command(['/usr/sbin/ss','-H','-lntu'])
 ports={22,53,80,443,2966,8099,9722,10808,10809,12346,19222,19723}
 for line in r.stdout.splitlines():
  fields=line.split()
  if len(fields)>4:
   try:ports.add(int(fields[4].rsplit(':',1)[1]))
   except ValueError:pass
 return sorted(ports)

def capture_owner():
 boot_id=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
 netns=os.readlink('/proc/self/ns/net')
 token=hashlib.sha256((boot_id+'\n'+netns).encode()).hexdigest()[:32]
 return {'boot_id':boot_id,'netns':netns,'token':token}

def capture_table():
 # Inventory distinguishes an absent table from a failed table read.
 r=command([NFT,'-j','list','tables'])
 rows=json.loads(r.stdout)['nftables']
 if not any(row.get('table',{}).get('family')=='ip' and row['table'].get('name')==TABLE for row in rows):return None
 return json.loads(command([NFT,'-j','list','table','ip',TABLE]).stdout)['nftables']

def rules(scope):
 owner=capture_owner()
 meta=json.loads((STATE/'prepared.json').read_text())
 # Collapse ranges so no overlapping element can accidentally reject atomic installation.
 networks=list(ipaddress.collapse_addresses(ipaddress.ip_network(x,strict=False) for x in meta['bypass_networks']))
 bypass=', '.join(str(x) for x in networks)
 ports=', '.join(str(x) for x in listening_ports())
 selector=f'meta skuid != {CANARY_UID} return' if scope=='canary' else ''
 return f'''table ip {TABLE} {{
 comment "transparent-proxy-owner:{owner['token']}"
 chain owner_{owner['token']} {{ }}
 set bypass4 {{ type ipv4_addr; flags interval; elements = {{ {bypass} }}; }}
 set active4 {{ type ipv4_addr; flags interval,timeout; timeout {LEASE}s; }}
 set server_ports {{ type inet_service; elements = {{ {ports} }}; }}
 counter outgoing_new {{ }}
 counter intercepted {{ }}
 chain capture {{
  meta mark != 0 return
  ct direction reply return
  ip daddr @bypass4 return
  fib daddr type local return
  ct status dnat return
  ct state invalid,untracked return
  tcp sport @server_ports return
  udp sport @server_ports return
  udp dport 53 return
  tcp dport 53 return
  ct mark {MARK} meta l4proto {{ tcp, udp }} meta mark set {MARK} return
  ct state established,related return
  meta l4proto {{ tcp, udp }} ct state new ct mark set {MARK} meta mark set {MARK}
 }}
 chain output {{
  type route hook output priority mangle; policy accept;
  {selector}
  ip saddr @active4 jump capture
  meta mark {MARK} counter name outgoing_new
 }}
 chain prerouting {{
  type filter hook prerouting priority mangle; policy accept;
  iifname != "lo" return
  ct direction reply return
  meta mark {BYPASS} return
  meta mark {MARK} meta l4proto {{ tcp, udp }} counter name intercepted tproxy to 127.0.0.1:{PORT} accept
 }}
}}'''

def disable():
 rows=capture_table()
 if not OWNERSHIP.exists():
  if rows is not None:raise RuntimeError('Capture ownership could not be verified')
  existing=json.loads(command([IP,'-j','rule','show']).stdout)
  routes=command([IP,'-j','route','show','table',RT],check=False)
  if any(x.get('priority')==int(PRIORITY) for x in existing) or (routes.returncode==0 and json.loads(routes.stdout or '[]')):
   raise RuntimeError('Capture ownership could not be verified')
 else:
  owner=capture_owner();saved=json.loads(OWNERSHIP.read_text())
  if any(saved.get(key)!=value for key,value in owner.items()):
   raise RuntimeError('Capture ownership could not be verified')
  if rows is not None:
   table=any(row.get('table',{}).get('family')=='ip' and row['table'].get('name')==TABLE and
    row['table'].get('comment') in (None,'transparent-proxy-owner:'+owner['token']) for row in rows)
   marker=any(row.get('chain',{}).get('family')=='ip' and row['chain'].get('table')==TABLE and
    row['chain'].get('name')=='owner_'+owner['token'] for row in rows)
   if not table or not marker:raise RuntimeError('Capture ownership could not be verified')
   command([NFT,'delete','table','ip',TABLE])
  # Only our exact rule/route are touched; independent fail-closed locks remain.
  while command([IP,'rule','del','priority',PRIORITY,'fwmark',MARK+'/0xffffffff','lookup',RT],check=False).returncode==0:pass
  command([IP,'route','del','local','0.0.0.0/0','dev','lo','table',RT],check=False)
  OWNERSHIP.unlink(missing_ok=True)
 write_json(STATE/'status.json',{'enabled':False,'updated_at':datetime.datetime.now(datetime.timezone.utc).isoformat()})

def listener_ready():
 r=command(['/usr/sbin/ss','-H','-lnt','sport','=',':'+str(PORT)],check=False)
 return bool(r.stdout.strip())

def enable(scope):
 for _ in range(100):
  if listener_ready():break
  time.sleep(.1)
 else:raise RuntimeError('Independent Xray listener not ready')
 # Never reuse a policy priority/table already owned by something else.
 existing=json.loads(command([IP,'-j','rule','show']).stdout)
 if any(x.get('priority')==int(PRIORITY) for x in existing):raise RuntimeError('Policy priority already in use')
 r=command([IP,'-j','route','show','table',RT],check=False)
 if r.returncode==0 and json.loads(r.stdout or '[]'):raise RuntimeError('Policy table already in use')
 r=command([NFT,'list','table','ip',TABLE],check=False)
 if r.returncode==0:raise RuntimeError('Our nft table already exists; stop it first')
 text=rules(scope)
 command([NFT,'-c','-f','-'],data=text)
 write_json(OWNERSHIP,dict(capture_owner(),pid=os.getpid(),table=TABLE,routing_table=RT,priority=PRIORITY))
 try:
  command([IP,'route','add','local','0.0.0.0/0','dev','lo','table',RT])
  command([IP,'rule','add','priority',PRIORITY,'fwmark',MARK+'/0xffffffff','lookup',RT])
  command([NFT,'-f','-'],data=text)
  renew()
 except BaseException:
  disable();raise
 write_json(STATE/'status.json',{'enabled':True,'scope':scope,'coverage':'local_ipv4_tcp_udp','docker_forwarding':False,'lease_seconds':LEASE,'updated_at':datetime.datetime.now(datetime.timezone.utc).isoformat()})

def renew():
 command([NFT,'-f','-'],data=f'flush set ip {TABLE} active4\nadd element ip {TABLE} active4 {{ 0.0.0.0/0 timeout {LEASE}s }}\n')

def http_ok(url,scope='all',external=False):
 # This budget bounds only our diagnostic GET; no application/model request is altered.
 # Ignore curlrc; diagnostics must not inherit credentials or proxy settings.
 args=['/usr/bin/curl','-q','--noproxy','*','--connect-timeout','10' if external else '3','--max-time','20' if external else '4','-sS','-o','/dev/null','-w','%{http_code}\t%{time_total}',url]
 # curl 7.61.1 needs a home lookup even with -q. A numeric UID has no passwd
 # home in systemd; use curl's own directory override without changing HOME.
 if external and scope=='canary':args=['/usr/bin/setpriv','--reuid='+str(CANARY_UID),'--regid='+str(CANARY_UID),'--clear-groups','/usr/bin/env','CURL_HOME=/nonexistent']+args
 r=command(args,check=False,timeout=23 if external else 6)
 fields=r.stdout.split('\t')
 ok=r.returncode==0 and fields[0] in (['200','204','403'] if external else ['200'])
 if external and not ok:
  # Never log request headers, body, credentials or raw provider errors.
  print('Public probe diagnostic '+json.dumps({'curl_exit':r.returncode,'http':fields[0] if fields else '', 'duration_seconds':fields[1] if len(fields)>1 else None}),flush=True)
 return ok

def signal_stop(*_):
 global STOP
 STOP=True

def validate_policy_update(record, source_hash, *, now=None):
 """Accept one short, explicitly hashed transition; never a general bypass."""
 now=time.time() if now is None else now
 keys={'version','transaction','created_at','deadline','source_hashes'}
 if not isinstance(record,dict) or set(record)!=keys or type(record['version']) is not int or record['version']!=1:
  raise ValueError('Invalid policy maintenance record')
 if not isinstance(record['transaction'],str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}',record['transaction']):
  raise ValueError('Invalid policy maintenance transaction')
 created,deadline=record['created_at'],record['deadline']
 if any(type(value) not in (int,float) or not math.isfinite(value) for value in (created,deadline,now)):
  raise ValueError('Invalid policy maintenance time')
 if not created<=now<deadline or not 0<deadline-created<=180:
  raise ValueError('Expired or unbounded policy maintenance')
 hashes=record['source_hashes']
 if (not isinstance(hashes,list) or not 1<=len(hashes)<=2 or
     any(not isinstance(value,str) or not re.fullmatch(r'[0-9a-f]{64}',value) for value in hashes) or
     source_hash not in hashes):
  raise ValueError('Unapproved source during policy maintenance')
 return record

def policy_update(source_hash, *, now=None):
 """Read root-owned transient authorization without following symlinks."""
 name=DEVICE.get('policy_update_file')
 if name is None:return None
 path=pathlib.Path(name)
 if not path.is_absolute() or '..' in path.parts:raise ValueError('Unsafe policy maintenance path')
 try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 except FileNotFoundError:return None
 except OSError:raise ValueError('Unsafe policy maintenance file') from None
 try:
  info=os.fstat(fd)
  if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600 or
      info.st_nlink!=1 or info.st_size>8192):raise ValueError('Unsafe policy maintenance file')
  for part in path.parents:
   entry=part.lstat()
   if (not stat.S_ISDIR(entry.st_mode) or entry.st_mode&0o022 or
       entry.st_uid!=0 and not (part==pathlib.Path('/') and entry.st_uid==os.stat('/').st_uid)):
    raise ValueError('Unsafe policy maintenance parent')
  data=os.read(fd,8193)
  if len(data)>8192:raise ValueError('Oversized policy maintenance file')
  return validate_policy_update(json.loads(data),source_hash,now=now)
 finally:os.close(fd)

def notify_ready():
 address=os.environ['NOTIFY_SOCKET']
 if address.startswith('@'):address='\0'+address[1:]
 with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as notify:
  notify.connect(address);notify.sendall(b'READY=1')


def supervise(scope):
 signal.signal(signal.SIGTERM,signal_stop);signal.signal(signal.SIGINT,signal_stop)
 failures=0;iteration=0;notified=False;installed=False;public=None;public_checked_at=None
 try:
  enable(scope);installed=True
  print('Transparent capture enabled: '+scope+'; timed gate expires in '+str(LEASE)+'s without renewal',flush=True)
  while not STOP:
   source_hash=hashlib.sha256(SOURCE.read_bytes()).hexdigest()
   maintenance=policy_update(source_hash)
   if maintenance:
    # Keep capture active across the bounded host-core restart. The independent
    # egress lock still rejects native public traffic if that core is unavailable.
    # A recovered notify service must prove actual readiness, not merely the
    # authorization to keep an existing lease during a core transition.
    checks={'listener':listener_ready()}
    if not notified and os.environ.get('NOTIFY_SOCKET') and checks['listener']:
     prepared=json.loads((STATE/'prepared.json').read_text())
     if source_hash==prepared['source_sha256']:
      checks.update({name:http_ok(url) for name,url in DEVICE.get('health_urls',{}).items()})
      if all(checks.values()):
       checks['public']=http_ok(DEVICE['public_probe_url'],scope,True)
       public=checks['public'];public_checked_at=datetime.datetime.now(datetime.timezone.utc).isoformat()
       if public:
        if (hashlib.sha256(SOURCE.read_bytes()).hexdigest()!=source_hash or
            policy_update(source_hash)!=maintenance or
            json.loads((STATE/'prepared.json').read_text())['source_sha256']!=source_hash):
         raise RuntimeError('Policy changed during capture readiness proof')
        notify_ready();notified=True
    write_json(STATE/'health.json',{'state':'MAINTENANCE','transaction':maintenance['transaction'],
     'deadline':maintenance['deadline'],'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
     'checks':checks,'public_checked_at':public_checked_at})
    renew();failures=0
    for _ in range(2):
     if STOP:break
     time.sleep(1)
    continue
   if source_hash!=json.loads((STATE/'prepared.json').read_text())['source_sha256']:
    raise RuntimeError('Original proxy configuration changed; remove capture until regenerated; independent egress locks remain')
   checks={'listener':listener_ready(),**{name:http_ok(url) for name,url in DEVICE.get('health_urls',{}).items()}}
   healthy=all(checks.values())
   if healthy and (iteration%6==0 or failures>0):
    checks['public']=http_ok(DEVICE['public_probe_url'],scope,True)
    public=checks['public'];public_checked_at=datetime.datetime.now(datetime.timezone.utc).isoformat()
    if not checks['public'] and read_settings().get('public_probe_mode','rollback')=='observe':
     print('Public probe failed; observation mode keeps capture active while local checks are healthy',flush=True)
    else:healthy=checks['public']
   # A local-only renewal never erases the last observed public failure.
   checks['public']=public
   health={'checks':checks,'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'public_checked_at':public_checked_at,'public_probe_mode':read_settings().get('public_probe_mode','rollback'),
    'state':'DEGRADED' if any(value is False for value in checks.values()) else 'HEALTHY' if public is True else 'UNKNOWN'}
   write_json(STATE/'health.json',health)
   if healthy:
    failures=0;renew()
    if not notified and os.environ.get('NOTIFY_SOCKET'):
     notify_ready();notified=True
   else:
    failures+=1;print('Health probe failed; count='+str(failures)+' checks='+json.dumps(checks),flush=True)
    if failures>=2:raise RuntimeError('Health probes failed twice; removing capture; independent egress locks remain')
   iteration+=1
   for _ in range(10):
    if STOP:break
    time.sleep(1)
 finally:
  if installed:
   disable();print('Transparent capture removed; independent egress locks may remain; original connectivity is not verified',flush=True)

def status():
 p=STATE/'status.json'; d=json.loads(p.read_text()) if p.exists() else {'enabled':False}
 r=command([NFT,'-j','list','table','ip',TABLE],check=False)
 d['table_present']=r.returncode==0
 d['listener_ready']=listener_ready()
 d['capture_active']=False
 if r.returncode==0:
  data=json.loads(r.stdout);d['counters']=[x['counter'] for x in data.get('nftables',[]) if 'counter' in x]
  active=command([NFT,'-j','list','set','ip',TABLE,'active4'],check=False)
  if active.returncode==0:
   d['lease']=json.loads(active.stdout)['nftables'][-1]['set'].get('elem',[])
   d['capture_active']=bool(d['lease'])
 # Local capture/listener evidence is not an end-to-end connectivity check.
 health_path=STATE/'health.json'
 health=json.loads(health_path.read_text()) if health_path.exists() else {}
 now=datetime.datetime.now(datetime.timezone.utc)
 def age(key):
  try:return max(0,(now-datetime.datetime.fromisoformat(health[key])).total_seconds())
  except (KeyError,ValueError,TypeError):return None
 health['age_seconds']=age('checked_at');health['public_age_seconds']=age('public_checked_at')
 health['stale']=health['age_seconds'] is None or health['age_seconds']>HEALTH_MAX_AGE
 health['public_stale']=health['public_age_seconds'] is None or health['public_age_seconds']>PUBLIC_MAX_AGE
 checks=health.get('checks',{})
 required=('listener','public') + tuple(DEVICE.get('health_urls',{}))
 state='UNKNOWN'
 if any(value is False for value in checks.values()):state='DEGRADED'
 elif not health['stale'] and not health['public_stale'] and all(checks.get(key) is True for key in required):state='HEALTHY'
 if not d.get('enabled'):state='DISABLED'
 elif not d['listener_ready'] or not d['capture_active']:state='DEGRADED'
 d.update(health=health,health_state=state,readiness_scope='local-services-and-public-diagnostic-get',
  end_to_end_ready=state=='HEALTHY' and d['listener_ready'] and d['capture_active'])
 print(json.dumps(d,ensure_ascii=False,indent=2))

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('action',choices=['prepare','render','run','disable','status']);p.add_argument('--scope',choices=['canary','all'],default='canary');p.add_argument('--config',required=True);a=p.parse_args()
 try:
  configure(a.config)
  if DEVICE.get('expected_hostname') and os.uname().nodename!=DEVICE['expected_hostname']:raise RuntimeError('Device identity mismatch')
  if a.action in ['run','disable'] and os.readlink('/proc/self/ns/net')!=os.readlink('/proc/1/ns/net'):
   raise RuntimeError('Refusing to change a secondary network namespace')
  if a.action=='prepare':prepare()
  elif a.action=='render':print(rules(a.scope))
  elif a.action=='run':supervise(a.scope)
  elif a.action=='disable':disable()
  elif a.action=='status':status()
 except Exception:print('controller: failed; diagnostic withheld',file=sys.stderr);sys.exit(1)
