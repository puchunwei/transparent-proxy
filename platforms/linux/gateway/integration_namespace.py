#!/usr/bin/env python3
"""sudo unshare --net python3 gateway/integration_namespace.py --xray /path/xray.
Two namespaces and a veth confined inside the outer unshared namespace.
No production network/configuration/credential access. Real host SOCKS adapter TCP/UDP/DNS.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import runtime
from entrypoint import Gateway, command


def refuse_host():
    assert os.geteuid() == 0
    assert os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'), 'REFUSED host network'


def probe(host, port=18080, udp=False, mark=None, dscp=None):
    with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET,
                       socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.settimeout(.5)
        if mark is not None: sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        if dscp is not None: sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, dscp << 2)
        try:
            if udp: sock.sendto(b'probe', (host, port)); return sock.recvfrom(64)[0].decode()
            sock.connect((host, port)); sock.sendall(b'probe'); return sock.recv(64).decode()
        except OSError: return 'BLOCKED'


def domain_probe():
    with socket.create_connection(('198.18.0.2',18080),3) as sock:
        sock.settimeout(3)
        sock.sendall(b'GET / HTTP/1.1\r\nHost: build.corp.test\r\nConnection: close\r\n\r\n')
        return sock.recv(64).decode()


def sni_probe():
    name=b'build.corp.test'
    server_name=struct.pack('!H',len(name)+3)+b'\0'+struct.pack('!H',len(name))+name
    extension=b'\0\0'+struct.pack('!H',len(server_name))+server_name
    hello=b'\3\3'+b'x'*32+b'\0'+b'\0\2\0\x2f'+b'\1\0'+struct.pack('!H',len(extension))+extension
    handshake=b'\1'+len(hello).to_bytes(3,'big')+hello
    record=b'\x16\3\1'+struct.pack('!H',len(handshake))+handshake
    with socket.create_connection(('198.18.0.2',18080),3) as sock:
        sock.settimeout(3);sock.sendall(record);return sock.recv(64).decode()


def large_udp():
    outcomes={}
    for length in (1200,2048,4096,8192):
        payload=b'bulk'+b'x'*(length-4)
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.settimeout(1);sock.sendto(payload,('198.18.0.2',18080))
            try:
                answer,peer=sock.recvfrom(16384)
                outcomes[length]=len(answer)==length and answer==payload and peer[0]=='198.18.0.2'
            except OSError: outcomes[length]=False
    return outcomes


def dns_query(name, tcp=False, qtype=1):
    message = struct.pack('!HHHHHH', 42, 0x100, 1, 0, 0, 0)
    message += b''.join(bytes([len(part)])+part.encode() for part in name.split('.'))+b'\0'+struct.pack('!HH',qtype,1)
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        if tcp:
            sock.connect(('127.0.0.1',53)); sock.sendall(struct.pack('!H',len(message))+message)
            header=sock.recv(2); length=struct.unpack('!H',header)[0]; answer=sock.recv(length)
        else:
            sock.sendto(message,('127.0.0.1',53)); answer=sock.recvfrom(4096)[0]
        assert struct.unpack('!H',answer[6:8])[0] == 1, answer.hex()
        if qtype!=1:return answer.hex()
        return socket.inet_ntoa(answer[-4:])


def worker():
    refuse_host()
    print(os.readlink('/proc/self/ns/net'), flush=True)
    config=json.loads(sys.stdin.readline())
    gateway=Gateway(config['prepared'],config['state'],config['xray'],config['assets'],config['forbidden'])
    try:
        gateway.start(); print(json.dumps({'ready':gateway.healthy()}),flush=True)
        for line in sys.stdin:
            action=json.loads(line)['action']
            if action=='active':
                result={'tcp':probe('198.18.0.2'),'udp':probe('198.18.0.2',udp=True),
                        'direct_tcp':probe('10.0.0.1'),'direct_udp':probe('10.0.0.1',udp=True),
                        'healthy':gateway.healthy(),'large_udp':large_udp(),'domain_policy':domain_probe(),'sni_policy':sni_probe()}
                try:
                    result.update(internal_dns=dns_query('build.corp.test'),public_dns=dns_query('example.test'),tcp_dns=dns_query('another.test',True))
                except Exception:
                    print(command('nft','list','ruleset').stdout,file=sys.stderr,flush=True)
                    raise
            elif action=='negative':
                result={}
                for mark in (0x6201,0x6202,0x6203,0x6204,0x6205,0x6206):
                    for udp in (False,True): result[f'mark-{mark}-{udp}']=probe('198.18.0.2',udp=udp,mark=mark)
                result['ipv6']=probe('2001:db8::2')
                code="import sys;sys.path.insert(0,sys.argv[1]);from integration_namespace import probe;print(probe('198.18.0.2',mark=0x6202))"
                result['core_wrong_upstream']=command('setpriv','--reuid','65532','--regid','65532','--clear-groups','--inh-caps=+net_admin','--ambient-caps=+net_admin',sys.executable,'-c',code,str(Path(__file__).resolve().parent)).stdout.strip()
            elif action=='dscp':result={str(value):probe('198.18.0.2',dscp=value) for value in (61,62)}
            elif action=='dns-policy':
                result={'private':dns_query('refresh.corp.test'),'public':dns_query('refresh.example.test'),
                        'txt_udp':dns_query('metadata.corp.test',qtype=16),
                        'txt_tcp':dns_query('metadata.corp.test',True,qtype=16),
                        'namespace':gateway.namespace,'supervisor_pid':os.getpid(),'core_pid':gateway.core.pid}
            elif action=='restart':
                gateway.stop();gateway=Gateway(config['prepared'],config['state'],config['xray'],config['assets'],config['forbidden']);gateway.start();result={'healthy':gateway.healthy(),'tcp':probe('198.18.0.2')}
            elif action=='stop-core': gateway.core.terminate();gateway.core.wait(3);result={'healthy':gateway.healthy()}
            elif action=='remove-capture': command('nft','delete','table','ip',runtime.CAPTURE_TABLE);result={'healthy':gateway.healthy()}
            elif action=='blocked': result={'tcp':probe('198.18.0.2'),'udp':probe('198.18.0.2',udp=True),'private':probe('10.0.0.1')}
            elif action=='supervised-recovery':
                gateway.stop()
                runner=subprocess.Popen([sys.executable,str(Path(__file__).resolve().parent/'entrypoint.py'),'run',
                    '--prepared',config['prepared'],'--state-dir',config['state'],'--xray',config['xray'],
                    '--assets',config['assets'],'--forbidden-netns',config['forbidden']],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                try:
                    status_path=Path(config['state'])/'status.json'
                    def await_ready(old_pid=None):
                        for _ in range(160):
                            if runner.poll() is not None: raise AssertionError('Supervisor exited during recovery')
                            status=json.loads(status_path.read_text())
                            if status['ready'] and status['core_pid'] != old_pid: return status
                            time.sleep(.05)
                        raise AssertionError('Supervisor recovery timed out')
                    before=await_ready()
                    os.kill(before['core_pid'],19)
                    resumed=await_ready(before['core_pid'])
                    os.kill(resumed['core_pid'],9)
                    after=await_ready(resumed['core_pid'])
                    result={'same_namespace':before['netns']==after['netns']==gateway.namespace,
                            'supervisor_alive':runner.poll() is None,'new_core':before['core_pid']!=after['core_pid'],
                            'paused_core_recovered':resumed['core_pid']!=before['core_pid'],
                            'tcp':probe('198.18.0.2')}
                finally:
                    runner.terminate();runner.wait(5)
            elif action=='exit': break
            else: raise AssertionError(action)
            print(json.dumps(result),flush=True)
    finally: gateway.stop()


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        data=self.request.recv(4096)
        if not data: return
        if self.server.dns:
            length=struct.unpack('!H',data[:2])[0]
            data=data[2:]
            while len(data)<length: data+=self.request.recv(length-len(data))
            answer=dns_answer(data,self.server.message)
            self.request.sendall(struct.pack('!H',len(answer))+answer)
        else: self.request.sendall(self.server.message)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data,sock=self.request
        answer=dns_answer(data,self.server.message) if self.server.dns else (data if data.startswith(b'bulk') else self.server.message)
        sock.sendto(answer,self.client_address)


def dns_answer(query,address):
    end=12
    while query[end]: end+=query[end]+1
    end+=5
    qtype=struct.unpack('!H',query[end-4:end-2])[0]
    if callable(address):address=address(query)
    rdata=b'\x06raw-ok' if qtype==16 else socket.inet_aton(address)
    return query[:2]+struct.pack('!HHHHH',0x8180,1,1,0,0)+query[12:end]+b'\xc0\x0c'+struct.pack('!HHIH',qtype,1,60,len(rdata))+rdata


def server(address,port,message,udp=False,dns=False):
    cls=socketserver.ThreadingUDPServer if udp else socketserver.ThreadingTCPServer
    cls.allow_reuse_address=True;cls.max_packet_size=65535
    srv=cls((address,port),UDP if udp else TCP);srv.daemon_threads=True;srv.message=message;srv.dns=dns
    threading.Thread(target=srv.serve_forever,daemon=True).start();return srv


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--xray');parser.add_argument('--worker',action='store_true')
    parser.add_argument('--dns-mode',choices=['split','host'],default='split');args=parser.parse_args()
    refuse_host()
    if args.worker: worker();return
    assert args.xray and Path(args.xray).is_file()
    command('ip','link','set','lo','up')
    for ip in ('198.18.0.1','198.18.0.2','10.0.0.1','10.0.0.53','1.1.1.1'):
        command('ip','addr','add',ip+'/32','dev','lo')
    servers=[];processes=[]
    with tempfile.TemporaryDirectory(prefix='gateway-isolated-',dir='/run') as directory:
        root=Path(directory);root.chmod(0o755)
        binary=root/'xray';shutil.copyfile(args.xray,binary);binary.chmod(0o755)
        assets=root/'assets';assets.mkdir()
        try:
            policy={'private':'10.0.0.80','public':'198.18.0.80'}
            def host_dns(query):return policy['private' if b'\x04corp\x04test\x00' in query else 'public']
            for address,port,message,dns in [('127.0.0.1',18081,b'PROXY',False),('10.0.0.1',18080,b'DIRECT',False),
                                            ('10.0.0.53',53,'10.0.0.80',True),('127.0.0.1',5353,'198.18.0.80',True),
                                            ('127.0.0.1',1053,host_dns,True)]:
                for udp in (False,True): servers.append(server(address,port,message,udp,dns))
            upstream_config=root/'upstream.json';upstream_config.write_text(json.dumps({
                'log':{'loglevel':'none'},'inbounds':[{'listen':'0.0.0.0','port':10808,'protocol':'socks','settings':{'udp':True}}],
                'outbounds':[{'tag':'echo','protocol':'freedom','settings':{'redirect':'127.0.0.1:18081'}},{'tag':'dns','protocol':'freedom','settings':{'redirect':'127.0.0.1:5353'}},{'tag':'host-dns','protocol':'freedom','settings':{'redirect':'127.0.0.1:1053'}},{'tag':'direct','protocol':'freedom','settings':{'domainStrategy':'UseIP'}}], 'dns':{'hosts':{'build.corp.test':'10.0.0.1'}},'routing':{'rules':[{'type':'field','domain':['domain:corp.test'],'outboundTag':'direct'},{'type':'field','ip':['1.1.1.1'],'port':'53','outboundTag':'dns'},{'type':'field','ip':['172.29.202.1'],'port':'1053','outboundTag':'host-dns'},{'type':'field','ip':['10.0.0.0/8'],'outboundTag':'direct'}]}}))
            upstream=subprocess.Popen([str(binary),'run','-config',str(upstream_config)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);processes.append(upstream)
            child=subprocess.Popen(['unshare','--net',sys.executable,str(Path(__file__).resolve()),'--worker'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);processes.append(child)
            child_netns=child.stdout.readline().strip();assert child_netns.startswith('net:['),child_netns
            command('ip','link','add','gw-host','type','veth','peer','name','gw-peer')
            command('ip','link','set','gw-peer','netns',child.pid)
            command('ip','addr','add','172.29.202.1/24','dev','gw-host');command('ip','link','set','gw-host','up')
            def ns(*argv): return command('nsenter','--net=/proc/'+str(child.pid)+'/ns/net',*argv)
            ns('ip','link','set','lo','up');ns('ip','addr','add','172.29.202.2/24','dev','gw-peer');ns('ip','link','set','gw-peer','up')
            options={'interface':'gw-peer','address':'172.29.202.2','gateway_address':'172.29.202.1','gateway_port':10808,'internal_dns':['10.0.0.53']}
            if args.dns_mode=='host':
                del options['internal_dns']
                options.update(dns_mode='host',host_dns_address='172.29.202.1',host_dns_port=1053)
            source=root/'source.json';source.write_text(json.dumps({'outbounds':[
                {'tag':'proxy','protocol':'vless','settings':{'vnext':[{'address':'172.29.202.1','port':18443,'users':[{'id':'11111111-1111-1111-1111-111111111111','encryption':'none'}]}]}},
                {'tag':'direct','protocol':'freedom','settings':{'domainStrategy':'AsIs'}}],
                'routing':{'domainStrategy':'AsIs','rules':[{'type':'field','domain':['domain:corp.test'],'outboundTag':'direct'},
                                                         {'type':'field','ip':['10.0.0.0/8'],'outboundTag':'direct'}]}}))
            runtime.prepare(source,options,root/'prepared')
            command('nft','-f','-',data='''table inet witness {
 counter leaked { }
 counter socks { }
 counter reserved_dscp { }
 chain input { type filter hook input priority 0; policy accept;
  iifname "gw-host" ip dscp { 61, 62 } counter name reserved_dscp
  iifname "gw-host" ip daddr 172.29.202.1 meta l4proto { tcp, udp } th dport 10808 counter name socks return
  iifname "gw-host" counter name leaked
 }
}''')
            child.stdin.write(json.dumps({'prepared':str(root/'prepared'),'state':str(root/'state'),'xray':str(binary),'assets':str(assets),'forbidden':os.readlink('/proc/self/ns/net')})+'\n');child.stdin.flush()
            def receive():
                line=child.stdout.readline()
                if not line: raise AssertionError('Worker failed: '+child.stderr.read())
                return json.loads(line)
            def action(name): child.stdin.write(json.dumps({'action':name})+'\n');child.stdin.flush();return receive()
            assert receive()['ready']
            active=action('active');assert active=={'tcp':'PROXY','udp':'PROXY','direct_tcp':'DIRECT','direct_udp':'DIRECT','internal_dns':'10.0.0.80','public_dns':'198.18.0.80','tcp_dns':'198.18.0.80','healthy':True,'large_udp':{'1200':True,'2048':True,'4096':True,'8192':False},'domain_policy':'DIRECT','sni_policy':'DIRECT'},active
            stable_policy=None
            if args.dns_mode=='host':
                before=action('dns-policy')
                assert before['private']=='10.0.0.80' and before['public']=='198.18.0.80',before
                assert before['txt_udp']==before['txt_tcp'] and bytes.fromhex(before['txt_tcp']).endswith(b'\x06raw-ok'),before
                bundle_before={p.name:p.read_bytes() for p in (root/'prepared').iterdir()}
                policy.update(private='10.0.0.81',public='198.18.0.81')
                after=action('dns-policy')
                assert after['private']=='10.0.0.81' and after['public']=='198.18.0.81',after
                assert all(before[key]==after[key] for key in ('namespace','supervisor_pid','core_pid')),(before,after)
                assert bundle_before=={p.name:p.read_bytes() for p in (root/'prepared').iterdir()}
                upstream.terminate();upstream.wait(3)
                blocked=action('blocked');assert all(v=='BLOCKED' for v in blocked.values()),blocked
                upstream=subprocess.Popen([str(binary),'run','-config',str(upstream_config)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);processes.append(upstream)
                time.sleep(.2)
                restored=action('dns-policy')
                assert all(restored[key]==after[key] for key in ('namespace','supervisor_pid','core_pid')),(after,restored)
                stable_policy={'updated_without_gateway_change':True,'raw_txt_tcp_udp':True,'host_core_outage_closed':True,'same_processes_after_host_recovery':True}
            negative=action('negative');assert all(v=='BLOCKED' for v in negative.values()),negative
            assert action('dscp')=={'61':'PROXY','62':'PROXY'}
            rows=json.loads(command('nft','-j','list','table','inet','witness').stdout)['nftables']
            counters={r['counter']['name']:r['counter']['packets'] for r in rows if 'counter'in r}
            assert counters['leaked']==0 and counters['socks']>0 and counters['reserved_dscp']==0,counters
            assert action('restart')=={'healthy':True,'tcp':'PROXY'}
            for failure in ('stop-core','remove-capture'):
                assert not action(failure)['healthy']
                blocked=action('blocked');assert all(v=='BLOCKED' for v in blocked.values()),blocked
            recovery=action('supervised-recovery');assert recovery=={'same_namespace':True,'supervisor_alive':True,'new_core':True,'paused_core_recovered':True,'tcp':'PROXY'},recovery
            child.stdin.write(json.dumps({'action':'exit'})+'\n');child.stdin.flush();child.wait(5);assert child.returncode==0,child.stderr.read()
            print(json.dumps({'dns_mode':args.dns_mode,'stable_host_policy':stable_policy,'active':active,'forged_mark_and_ipv6_blocked':True,'dscp_does_not_bypass_host_socks':True,'core_stop_and_capture_removal_blocked':True,'witness':counters,'same_namespace_supervisor_recovery':recovery,'host_network_changed':False}))
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                    try:process.wait(4)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
            for srv in servers:srv.shutdown();srv.server_close()


if __name__=='__main__': main()
