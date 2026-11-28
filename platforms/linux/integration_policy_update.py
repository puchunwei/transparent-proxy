#!/usr/bin/env python3
"""Root ownership/symlink and expiry tests in a private mount namespace only."""
import json
import os
from pathlib import Path
import subprocess
import time

import controller


def main():
    assert os.geteuid() == 0
    assert os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'), 'REFUSED host mount namespace'
    subprocess.run(['mount', '--make-rprivate', '/'], check=True)
    subprocess.run(['mount', '-t', 'tmpfs', '-o', 'size=1m,mode=0755', 'policy-test', '/run'], check=True)
    directory = Path('/run/policy-update-test'); directory.mkdir(mode=0o700)
    path = directory / 'policy-update.json'
    controller.DEVICE = {'policy_update_file': str(path)}
    now = time.time()
    record = dict(version=1, transaction='isolated-policy-test', created_at=now - 1,
                  deadline=now + 30, source_hashes=['a' * 64, 'b' * 64])
    path.write_text(json.dumps(record)); path.chmod(0o600)
    assert controller.policy_update('a' * 64, now=now) == record
    cases = ['root-private-file-accepted']

    def reject(name, change, undo):
        change()
        try:
            try: controller.policy_update('a' * 64, now=now)
            except ValueError: cases.append(name)
            else: raise AssertionError('unsafe policy maintenance accepted: ' + name)
        finally: undo()

    reject('group-readable-file-rejected', lambda: path.chmod(0o640), lambda: path.chmod(0o600))
    reject('untrusted-owner-rejected', lambda: os.chown(path, 65534, 65534), lambda: os.chown(path, 0, 0))
    reject('writable-parent-rejected', lambda: directory.chmod(0o777), lambda: directory.chmod(0o700))
    alias = directory / 'alias'
    reject('hardlink-rejected', lambda: os.link(path, alias), lambda: alias.unlink())
    target = directory / 'real'
    def link():
        path.rename(target); path.symlink_to(target)
    def unlink():
        path.unlink(); target.rename(path)
    reject('symlink-file-rejected', link, unlink)
    reject('expired-record-rejected', lambda: path.write_text(json.dumps(dict(record, deadline=now - .1))),
           lambda: path.write_text(json.dumps(record)))
    reject('third-source-rejected', lambda: path.write_text(json.dumps(dict(record, source_hashes=['b' * 64]))),
           lambda: path.write_text(json.dumps(record)))
    print(json.dumps({'passed': True, 'host_files_changed': False, 'cases': cases}))


if __name__ == '__main__':
    main()
