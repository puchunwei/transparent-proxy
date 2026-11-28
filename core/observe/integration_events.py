#!/usr/bin/env python3
"""Run only under unshare -n: real allowed/denied packets, no production probes."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import events


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, check=True, capture_output=True).stdout


def main():
    if os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
        raise ValueError('isolated-namespace-required')
    run('ip', 'link', 'set', 'lo', 'up')
    guard = '''table inet synthetic_guard {
 chain clear_trace { type filter hook output priority -100; policy accept;
  meta nftrace set 0
 }
 chain output { type filter hook output priority -10; policy accept;
  meta mark 0x6106 drop
  ip daddr 127.0.0.3 drop
 }
}
'''
    run('nft', '-f', '-', data=guard)
    before = run('nft', '-s', 'list', 'table', 'inet', 'synthetic_guard')
    with tempfile.TemporaryDirectory() as directory:
        process = subprocess.Popen([sys.executable, str(Path(events.__file__)), 'worker', '--directory', directory,
                                    '--scope', 'host', '--bridges'])
        try:
            deadline = time.monotonic()+5
            status = Path(directory)/'host-status.json'
            while not status.exists() and time.monotonic() < deadline:
                assert process.poll() is None
                time.sleep(.05)
            assert status.exists(), 'observer readiness missing'
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0)); listener.listen()
                with socket.create_connection(listener.getsockname(), timeout=1) as client:
                    peer, _ = listener.accept()
                    peer.close()
            for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(socket.AF_INET, protocol) as client:
                    client.settimeout(.15)
                    client.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x6106)
                    try:
                        if protocol == socket.SOCK_STREAM: client.connect(('127.0.0.2', 18231))
                        else: client.sendto(b'NEVER-PERSIST-THIS-PAYLOAD', ('127.0.0.2', 18231))
                    except OSError: pass
                    else: raise AssertionError('synthetic guard did not block')
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
                listener.bind(('127.0.0.1', 0)); listener.settimeout(1)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.sendto(b'allowed', listener.getsockname())
                assert listener.recv(100) == b'allowed'
            deadline = time.monotonic()+5
            while time.monotonic() < deadline:
                report = events.report(Path(directory))
                if report['blocked_samples'] >= 2: break
                time.sleep(.1)
            assert report['blocked_samples'] >= 2, report
            assert {r['protocol'] for r in report['targets']} >= {'tcp', 'udp'}, report
            assert before == run('nft', '-s', 'list', 'table', 'inet', 'synthetic_guard')
            content = '\n'.join(p.read_text() for p in Path(directory).glob('*.jsonl'))
            assert 'NEVER-PERSIST' not in content and '4e45564552' not in content
            # Exceed the sampler rate: the pre-existing guard must still reject.
            for _ in range(100):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    try: client.sendto(b'x', ('127.0.0.3', 18231))
                    except PermissionError: pass
                    else: raise AssertionError('rate limit weakened guard')
        finally:
            process.terminate(); process.wait(timeout=10)
        assert not events.owned()
        assert before == run('nft', '-s', 'list', 'table', 'inet', 'synthetic_guard')
    print(json.dumps(dict(ok=True, tcp_udp_allow_and_deny=True, rate_limit_does_not_allow=True,
                         guard_unchanged=True, observer_removed_on_stop=True, payload_not_saved=True)))


if __name__ == '__main__': main()
