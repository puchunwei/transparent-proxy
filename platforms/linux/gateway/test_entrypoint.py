import os
from pathlib import Path
import socket
import signal
import subprocess
import sys
import tempfile
import unittest

try:
    import entrypoint
except ImportError:
    entrypoint = None


class EntrypointTest(unittest.TestCase):
    def setUp(self): self.assertIsNotNone(entrypoint, 'namespace runner is not implemented')

    def test_namespace_guard_rejects_actual_forbidden_namespace(self):
        with self.assertRaises(ValueError):
            entrypoint.check_namespace(os.readlink('/proc/self/ns/net'))
        with self.assertRaises(ValueError): entrypoint.check_namespace('not-a-namespace')

    def test_static_host_dns_status_does_not_require_source_policy_hash(self):
        gateway=entrypoint.Gateway.__new__(entrypoint.Gateway)
        gateway.namespace='net:[123]';gateway.core=None;gateway.o={'core_uid':65532}
        gateway.manifest={'schema_version':3,'dns_mode':'host','adapter_sha256':'a'*64,'files':{}}
        with tempfile.TemporaryDirectory() as tmp:
            gateway.state=Path(tmp)
            result=gateway.publish(True,'running')
        self.assertEqual(result['schema_version'],3)
        self.assertEqual(result['dns_mode'],'host')
        self.assertNotIn('source_sha256',result)
        self.assertNotIn('host_policy_sha256',result)

    def test_listener_gate_requires_exact_pid_uid_address_and_both_transports(self):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind(('127.0.0.1', 0)); tcp.listen()
            port = tcp.getsockname()[1]
            self.assertFalse(entrypoint.listeners_owned(os.getpid(), os.geteuid(), [port]))
            udp.bind(('127.0.0.1', port))
            self.assertTrue(entrypoint.listeners_owned(os.getpid(), os.geteuid(), [port]))
            self.assertFalse(entrypoint.listeners_owned(os.getpid(), os.geteuid()+1, [port]))
            self.assertFalse(entrypoint.listeners_owned(99999999, os.geteuid(), [port]))


    def test_stopped_zombie_and_gone_core_are_not_usable(self):
        self.assertTrue(hasattr(entrypoint,'process_usable'),'paused-process health gate is not implemented')
        child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])
        try:
            self.assertTrue(entrypoint.process_usable(child.pid))
            os.kill(child.pid,signal.SIGSTOP)
            waited,status=os.waitpid(child.pid,os.WUNTRACED)
            self.assertEqual(waited,child.pid)
            self.assertTrue(os.WIFSTOPPED(status))
            self.assertFalse(entrypoint.process_usable(child.pid))
            os.kill(child.pid,signal.SIGCONT)
            os.kill(child.pid,signal.SIGTERM)
            os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOWAIT)
            self.assertFalse(entrypoint.process_usable(child.pid))
            child.wait()
            self.assertFalse(entrypoint.process_usable(child.pid))
        finally:
            if child.poll() is None:
                child.kill();child.wait()


if __name__ == '__main__': unittest.main()
