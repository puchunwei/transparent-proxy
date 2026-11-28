"""Bounded diagnostic requests, separate from application/model requests."""
import concurrent.futures
import json
import os
import signal
import socket
import time
from .config import Error
from .runtime import execute


def probe(curl, url, external=False):
    connect, total = (10, 20) if external else (2, 3)
    try:
        r = execute([curl, '-q', '--noproxy', '*', '--connect-timeout', str(connect), '--max-time', str(total),
                     '-sS', '-o', '/dev/null', '-w', '%{http_code}\t%{time_total}', url], timeout=total+1, check=False)
        fields = r.stdout.split(chr(9))
        return {'ok': r.returncode == 0 and fields[0] in (['200','204','403'] if external else ['200']),
                'curl_exit': r.returncode, 'http': fields[0], 'seconds': float(fields[1]) if len(fields)>1 else None}
    except (Error, ValueError): return {'ok': False, 'diagnostic_error': True}


def notify():
    address = os.environ.get('NOTIFY_SOCKET')
    if address:
        if address.startswith('@'): address = '\0'+address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(address); sock.sendall(b'READY=1')


def supervise(rt, scope='all', uid=None):
    stopped = False
    def stop(*_):
        nonlocal stopped
        stopped = True
    signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
    external = None; external_at = 0; failures = 0; notified = False
    with rt.lock():
        installed = False
        # Public checks run independently; slow public sites cannot block lease renewals.
        with concurrent.futures.ThreadPoolExecutor(max_workers=9) as pool:
            try:
                deadline=time.monotonic()+10
                while not rt.cmd('ss','-H','-lnt','sport','=',':'+str(rt.c['listen_port']),check=False).stdout.strip():
                    if time.monotonic()>=deadline:raise Error('Backend listener not ready; network unchanged')
                    time.sleep(.1)
                rt.apply(scope, uid); installed = True
                print(json.dumps({'event':'capture_started','scope':scope,'lease_seconds':rt.c['lease_seconds']}), flush=True)
                while not stopped:
                    cycle = time.monotonic()
                    if rt.signatures() != json.loads(rt.meta.read_text())['signatures']:
                        raise Error('Source, shared policy or device config changed; capture will be removed')
                    # Backend service ownership is verified by systemd dependency; socket confirms readiness.
                    port = rt.cmd('ss', '-H', '-lnt', 'sport', '=', ':'+str(rt.c['listen_port']), check=False)
                    local = list(pool.map(lambda u: probe(rt.bin['curl'],u), rt.c['local_checks']))
                    healthy = bool(port.stdout.strip()) and all(x['ok'] for x in local)
                    if healthy:
                        failures = 0; rt.renew()
                        if not notified: notify(); notified = True
                    else:
                        failures += 1
                        print(json.dumps({'event':'local_health_failed','count':failures,'checks':local}), flush=True)
                        if failures >= rt.c['failure_threshold']: raise Error('Local health threshold reached; fail open')
                    if external is not None and external.done():
                        results = external.result()
                        print(json.dumps({'event':'public_health','action':'observe','checks':results}),flush=True)
                        external = None
                    if rt.c['public_checks'] and external is None and cycle-external_at >= 60:
                        external = pool.submit(lambda: [probe(rt.bin['curl'],u,True) for u in rt.c['public_checks']]); external_at = cycle
                    while not stopped and time.monotonic()-cycle < rt.c['interval_seconds']: time.sleep(.2)
            finally:
                # Withdraw routing before waiting for any still-running public diagnostic.
                if installed: rt.cleanup(); print(json.dumps({'event':'capture_removed'}),flush=True)
