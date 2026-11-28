#!/usr/bin/python3
"""Exercise actual owned namespace cleanup only, never systemd or the host netns.

The full emergency CLI is NOT invoked. Service/cgroup control remains simulated
in unit tests; here only nft/ip ownership and exact namespace cleanup are real.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import recovery

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from tproxy.namespace_guard import NamespaceWorker


class IsolatedRecovery(recovery.Recovery):
    def verify_stopped(self):
        # No manager, controller, or backend is launched by this synthetic test.
        assert os.readlink('/proc/self/ns/net') == self.expected_namespace
        assert self.expected_namespace != os.readlink('/proc/1/ns/net')


def main():
    namespace = os.readlink('/proc/self/ns/net')
    assert os.geteuid() == 0
    assert namespace != os.readlink('/proc/1/ns/net'), 'REFUSED host network'
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    # Use a root-controlled parent for the isolated fixture.
    with tempfile.TemporaryDirectory(prefix='tproxy-recovery-test-', dir='/run') as tmp:
        state = Path(tmp)
        number = namespace[5:-1]
        directory = state / 'namespaces' / number
        directory.mkdir(mode=0o700, parents=True)
        root_owner = os.stat('/').st_uid
        c = dict(expected_netns=namespace, gateway='172.29.201.1', state_dir=str(directory),
                 xray_binary='/usr/local/lib/transparent-proxy/bin/xray',
                 asset_dir='/usr/local/lib/transparent-proxy/assets', allow_root_owner_uid=root_owner)
        config = directory / 'worker.json'
        config.write_text(json.dumps(c)); config.chmod(0o600)
        worker = NamespaceWorker(c, config)
        # Install actual worker-owned objects without a backend/process/traffic.
        worker.install_guard()
        worker.source.write_text(json.dumps({'outbounds': [{'protocol': 'socks', 'tag': 'proxy',
                  'settings': {'servers': [{'address': '172.29.201.1', 'port': 10808}]}}]}))
        worker.source.chmod(0o600)
        worker.runtime.prepare()
        worker.runtime.apply()
        r = IsolatedRecovery(state_dir=tmp, root_owner=root_owner)
        r.expected_namespace = namespace
        identity = r.system.identity(os.getpid())
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        fd = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        try:
            assert r.nft_table(fd, 'ip', 'namespace_proxy')
            assert r.nft_table(fd, 'inet', 'namespace_egress_guard')
            r.cleanup_namespace(identity, fd, boot)
            r.cleanup_namespace(identity, fd, boot)
            assert r.nft_table(fd, 'ip', 'namespace_proxy') is None
            assert r.nft_table(fd, 'inet', 'namespace_egress_guard') is None
            assert not any(r.policy(fd, 17441, 17441))
        finally:
            os.close(fd)
        print(json.dumps(dict(namespace=namespace, actual_namespace_cleanup=True,
                              idempotent=True, host_network_changed=False,
                              systemd_apply_executed=False, passed=True)))


if __name__ == '__main__':
    main()
