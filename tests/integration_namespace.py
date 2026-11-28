#!/usr/bin/python3
"""Run with sudo unshare --net python3 tests/integration_namespace.py.
Uses synthetic loopback services and no production credentials or real upstream network.
"""
import json
import os
import pathlib
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from tproxy.config import validate,tools
from tproxy.runtime import Runtime

if os.geteuid()!=0:raise SystemExit('Root is required inside an isolated network namespace')
if os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net'):raise SystemExit('REFUSED: host network namespace')
root=pathlib.Path(os.environ.get('TPROXY_TEST_ARTIFACTS',str(pathlib.Path.cwd()/'.test-artifacts')));root.mkdir(parents=True,exist_ok=True)
BIN=tools()
xray=os.environ.get('TPROXY_TEST_XRAY','/usr/local/bin/xray')
def cmd(*args):return subprocess.run(args,capture_output=True,text=True,check=True)
cmd(BIN['ip'],'link','set','lo','up');cmd(BIN['ip'],'route','add','default','dev','lo')

class TCP(socketserver.BaseRequestHandler):
    def handle(self):self.request.sendall(b'TCP_OK\n')
class UDP(socketserver.BaseRequestHandler):
    def handle(self):data,sock=self.request;sock.sendto(b'UDP_OK',self.client_address)
tcp=socketserver.ThreadingTCPServer(('127.0.0.1',18080),TCP)
udp=socketserver.ThreadingUDPServer(('127.0.0.1',18080),UDP)
for server in [tcp,udp]:threading.Thread(target=server.serve_forever,daemon=True).start()
with tempfile.TemporaryDirectory(dir=root) as directory:
    directory=pathlib.Path(directory)
    source=directory/'source.json';source.write_text(json.dumps({'outbounds':[{'tag':'proxy','protocol':'freedom','settings':{'redirect':'127.0.0.1:18080'}},{'tag':'unused-synthetic-upstream','protocol':'socks','settings':{'servers':[{'address':'127.0.0.1','port':9}]}}]}))
    profile=directory/'config.json'
    c=validate({'source_config':str(source),'xray_binary':xray,'asset_dir':str(directory),'state_dir':str(directory/'state'),'lease_seconds':30})
    profile.write_text(json.dumps(c));rt=Runtime(c,profile,secure=False)
    with rt.lock():rt.prepare()
    process=subprocess.Popen([xray,'run','-config',str(rt.state/'runtime.json')],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):
            if process.poll() is not None:raise RuntimeError('Synthetic backend exited')
            if cmd(BIN['ss'],'-H','-lnt','sport','=',':'+str(c['listen_port'])).stdout.strip():break
            time.sleep(.1)
        with rt.lock():
            rt.apply();status=rt.status();assert status['capture_active'],json.dumps({'status':status,'nft':rt.nft(),'rules':rt.rules(),'routes':rt.table_routes()})
            s=socket.create_connection(('198.18.0.2',18080),3);assert s.recv(30)==b'TCP_OK\n';s.close()
            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.sendto(b'probe',('198.18.0.2',18080));data,peer=s.recvfrom(30);s.close();assert data==b'UDP_OK' and peer[0]=='198.18.0.2'
            table=json.loads(cmd(BIN['nft'],'-j','list','table','ip',c['nft_table']).stdout)
            assert sum(o.get('counter',{}).get('packets',0) for o in table['nftables'])>0
            # An independently expiring short lease exercises actual kernel timeout behavior.
            cmd(BIN['nft'],'flush','set','ip',c['nft_table'],'active4')
            cmd(BIN['nft'],'add','element','ip',c['nft_table'],'active4','{ 0.0.0.0/0 timeout 1s }')
            time.sleep(1.2);assert not rt.status()['capture_active']
            rt.cleanup();rt.cleanup();assert not rt.status()['table_present']
            assert not json.loads(cmd(BIN['ip'],'-j','rule','show').stdout)[1:-2]
        print(json.dumps({'tcp':True,'udp':True,'original_udp_peer':True,'counter_increment':True,'lease_expiry':True,'cleanup':True,'host_network_changed':False}))
    finally:
        process.terminate()
        try:process.wait(3)
        except subprocess.TimeoutExpired:process.kill();process.wait()
for server in [tcp,udp]:server.shutdown();server.server_close()
