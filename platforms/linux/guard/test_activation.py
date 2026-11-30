"""Synthetic activation leases; never access /etc or manage actual services."""
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch

import activation


BOOT_A = "11111111-1111-1111-1111-111111111111"
BOOT_B = "22222222-2222-2222-2222-222222222222"


def owned_by(info, uid):
    fields = list(info)
    fields[4] = uid
    return os.stat_result(fields)


class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="activation-test-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.path = self.directory / "activation.json"
        original_lstat = os.lstat
        external_ancestors = frozenset(self.directory.parents)
        def fixture_lstat(path, **kwargs):
            info = original_lstat(path, **kwargs)
            if Path(path) in external_ancestors:
                # Checkout permissions are not part of the synthetic deployment.
                # Mask write bits only outside the fixture; its own directory,
                # leaves, links and every descendant keep their actual modes.
                fields = list(info)
                fields[0] &= ~0o022
                info = os.stat_result(fields)
            return info
        self.real_lstat, self.real_fstat = fixture_lstat, os.fstat
        self.real_replace = os.replace
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        # Simulate root ownership and trusted external ancestors. Preserve all
        # fixture modes, file types and links for the ownership/security cases.
        self.stack.enter_context(patch.object(activation.os, "lstat", side_effect=lambda p, **kw:
                                             owned_by(self.real_lstat(p, **kw), 0)))
        self.stack.enter_context(patch.object(activation.os, "fstat", side_effect=lambda fd:
                                             owned_by(self.real_fstat(fd), 0)))
        self.uid = self.stack.enter_context(patch.object(activation.os, "geteuid", return_value=0))
        self.chown = self.stack.enter_context(patch.object(activation.os, "fchown"))
        self.boot = self.stack.enter_context(patch.object(activation, "boot_id", return_value=BOOT_A))
        self.identity = self.stack.enter_context(patch.object(activation, "runtime_identity", side_effect=lambda: {"boot_id":self.boot.return_value,"pid1_starttime":"100","pid1_namespace":"pid:[100]","network_namespace":"net:[200]"}))
        self.clock = self.stack.enter_context(patch.object(activation.time, "monotonic", return_value=100.0))

    def write(self, phase="applying", transaction="txn-a", boot=BOOT_A, deadline=160.0):
        self.path.write_text(json.dumps(dict(transaction=transaction, boot_id=boot, phase=phase,
                                             deadline_monotonic=deadline, runtime_identity=activation.runtime_identity())))
        self.path.chmod(0o644)

    def denied(self, call, *args, **kwargs):
        with self.assertRaises(activation.GuardError):
            call(*args, **kwargs)

    def test_default_check_is_read_only_and_available_to_admin(self):
        self.write()
        before = self.path.read_bytes()
        self.uid.return_value = 505
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(activation.main(["--state", str(self.path)]), 0)
        self.assertEqual(out.getvalue(), "activation: applying\n")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.directory.iterdir()), [self.path])

    def test_missing_check_fails_closed_without_creating_files(self):
        with contextlib.redirect_stderr(io.StringIO()) as out:
            self.assertEqual(activation.main(["--state", str(self.path)]), 1)
        self.assertEqual(out.getvalue(), "activation: denied\n")
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_all_writes_require_root_before_creating_lock(self):
        self.write()
        before = self.path.read_bytes()
        self.uid.return_value = 505
        self.denied(activation.begin, self.path, "txn-b", 60)
        self.denied(activation.expire, self.path, "txn-a")
        for phase in ("committed", "revoked"):
            self.denied(activation.transition, self.path, "txn-a", phase)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.directory.iterdir()), [self.path])

    def test_begin_sets_monotonic_deadline_and_expiry_boundary_is_exclusive(self):
        self.assertEqual(activation.begin(self.path, "txn-a", 60), "applying")
        value = json.loads(self.path.read_text())
        self.assertEqual(value, dict(transaction="txn-a", boot_id=BOOT_A, phase="applying",
                                     deadline_monotonic=160.0, runtime_identity=activation.runtime_identity()))
        self.clock.return_value = 159.999
        self.assertEqual(activation.check(self.path, "txn-a", require_applying=True), "applying")
        for now in (160.0, 500.0):
            self.clock.return_value = now
            self.denied(activation.check, self.path)
            self.denied(activation.transition, self.path, "txn-a", "committed")

    def test_wrong_transaction_cannot_check_commit_or_revoke(self):
        self.write()
        before = self.path.read_bytes()
        self.denied(activation.check, self.path, "txn-other")
        for phase in ("committed", "revoked"):
            self.denied(activation.transition, self.path, "txn-other", phase)
        self.assertEqual(self.path.read_bytes(), before)

    def test_expired_lease_can_be_revoked_and_revoke_is_idempotent(self):
        self.write(deadline=99.0)
        self.assertEqual(activation.transition(self.path, "txn-a", "revoked"), "revoked")
        inode = self.path.stat().st_ino
        self.assertEqual(activation.transition(self.path, "txn-a", "revoked"), "revoked")
        self.assertEqual(self.path.stat().st_ino, inode)
        self.denied(activation.check, self.path)

    def test_revoked_lease_cannot_be_revived_by_old_deployment(self):
        self.write(phase="revoked")
        self.denied(activation.check, self.path, "txn-a")
        self.denied(activation.transition, self.path, "txn-a", "committed")
        self.denied(activation.begin, self.path, "txn-a", 1800)
        self.assertEqual(activation.begin(self.path, "txn-b", 60), "applying")
        self.denied(activation.transition, self.path, "txn-a", "revoked")
        self.denied(activation.check, self.path, "txn-a", require_applying=True)
        self.assertEqual(activation.check(self.path, "txn-b"), "applying")

    def test_begin_never_overwrites_existing_live_or_stale_unrevoked_lease(self):
        for phase in ("applying", "committed"):
            for boot in (BOOT_A, BOOT_B):
                for deadline in (99.0, 160.0):
                    with self.subTest(phase=phase, boot=boot, deadline=deadline):
                        self.write(phase=phase, boot=boot, deadline=deadline)
                        before = self.path.read_bytes()
                        for txn in ("txn-a", "txn-b"):
                            self.denied(activation.begin, self.path, txn, 60)
                        self.assertEqual(self.path.read_bytes(), before)

    def test_cross_boot_never_activates_but_can_be_explicitly_revoked(self):
        for phase in ("applying", "committed", "revoked"):
            with self.subTest(phase=phase):
                self.write(phase=phase, boot=BOOT_B)
                self.denied(activation.check, self.path)
                self.denied(activation.transition, self.path, "txn-a", "committed")
                self.assertEqual(activation.transition(self.path, "txn-a", "revoked"), "revoked")

    def test_committed_lease_allows_service_restart_but_denies_deployment_replay(self):
        self.write()
        self.assertEqual(activation.transition(self.path, "txn-a", "committed"), "committed")
        self.clock.return_value = 9999.0
        self.assertEqual(activation.check(self.path, "txn-a"), "committed")
        self.denied(activation.check, self.path, "txn-a", require_applying=True)
        self.denied(activation.transition, self.path, "txn-a", "committed")
        self.assertEqual(activation.transition(self.path, "txn-a", "revoked"), "revoked")
        self.denied(activation.check, self.path)

    def test_expire_before_commit_blocks_commit_and_service_start(self):
        self.write()
        self.assertEqual(activation.expire(self.path, "txn-a"), "revoked")
        self.denied(activation.transition, self.path, "txn-a", "committed")
        self.denied(activation.check, self.path, "txn-a")

    def test_commit_before_expire_is_skipped_without_changing_state(self):
        self.write()
        activation.transition(self.path, "txn-a", "committed")
        before, inode = self.path.read_bytes(), self.path.stat().st_ino
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(activation.main(["expire", "--state", str(self.path),
                                              "--transaction", "txn-a"]), 2)
        self.assertEqual(out.getvalue(), "activation: skipped\n")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.path.stat().st_ino, inode)
        # Explicit manual recovery retains its authority to revoke committed.
        self.assertEqual(activation.transition(self.path, "txn-a", "revoked"), "revoked")

    def test_expire_accepts_passed_deadline_and_is_idempotent(self):
        self.write(deadline=99.0)
        for attempt in range(2):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(activation.main(["expire", "--state", str(self.path),
                                                  "--transaction", "txn-a"]), 0)
            self.assertEqual(out.getvalue(), "activation: revoked\n")
            if attempt == 0:
                inode = self.path.stat().st_ino
            else:
                self.assertEqual(self.path.stat().st_ino, inode)

    def test_expire_old_transaction_never_changes_current_transaction(self):
        for phase in ("applying", "committed", "revoked"):
            with self.subTest(phase=phase):
                self.write(phase=phase, transaction="txn-new")
                before = self.path.read_bytes()
                with contextlib.redirect_stderr(io.StringIO()) as out:
                    self.assertEqual(activation.main(["expire", "--state", str(self.path),
                                                      "--transaction", "txn-old"]), 1)
                self.assertEqual(out.getvalue(), "activation: denied\n")
                self.assertEqual(self.path.read_bytes(), before)

    def test_expire_and_commit_serialize_decisions_under_real_file_lock(self):
        for first_action in ("commit", "expire"):
            with self.subTest(first_action=first_action):
                self.write()
                first_read, release_first, second_started = (threading.Event() for _ in range(3))
                outcomes = {}
                load = activation.load_state
                def paused_read(*args):
                    value = load(*args)
                    if threading.current_thread().name == "activation-first":
                        first_read.set()
                        if not release_first.wait(5):
                            raise AssertionError("synthetic lock test timed out")
                    return value
                def worker(name, action):
                    if name == "second":
                        second_started.set()
                    try:
                        outcomes[name] = (activation.expire(self.path, "txn-a") if action == "expire" else
                                          activation.transition(self.path, "txn-a", "committed"))
                    except activation.GuardError:
                        outcomes[name] = "denied"
                second_action = "expire" if first_action == "commit" else "commit"
                with patch.object(activation, "load_state", side_effect=paused_read):
                    first = threading.Thread(target=worker, args=("first", first_action), name="activation-first")
                    second = threading.Thread(target=worker, args=("second", second_action), name="activation-second")
                    first.start()
                    try:
                        self.assertTrue(first_read.wait(5))
                        # Verify a distinct descriptor cannot acquire the writer lock.
                        lock_path = self.path.with_name(self.path.name + ".lock")
                        with lock_path.open() as stream:
                            with self.assertRaises(BlockingIOError):
                                activation.fcntl.flock(stream.fileno(), activation.fcntl.LOCK_EX |
                                                       activation.fcntl.LOCK_NB)
                        second.start()
                        self.assertTrue(second_started.wait(5))
                    finally:
                        release_first.set()
                        first.join(5)
                        if second.ident is not None:
                            second.join(5)
                    self.assertFalse(first.is_alive())
                    self.assertFalse(second.is_alive())
                expected = ({"first": "committed", "second": "skipped"} if first_action == "commit" else
                            {"first": "revoked", "second": "denied"})
                self.assertEqual(outcomes, expected)
                self.assertEqual(json.loads(self.path.read_text())["phase"], expected["first"])

    def test_bad_begin_arguments_never_create_state(self):
        for seconds in (None, True, 59, 1801, float("inf")):
            self.denied(activation.begin, self.path, "txn-a", seconds)
        for txn in (None, "", "a\nb", "a" * 129, "a/b"):
            self.denied(activation.begin, self.path, txn, 60)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_malformed_metadata_is_rejected(self):
        self.write()
        original = json.loads(self.path.read_text())
        for key, value in (("transaction", ""), ("boot_id", "wrong"), ("phase", []),
                           ("phase", "unknown"), ("deadline_monotonic", True),
                           ("deadline_monotonic", -1), ("deadline_monotonic", float("nan")),
                           ("deadline_monotonic", float("inf"))):
            with self.subTest(key=key, value=value):
                self.path.write_text(json.dumps({**original, key: value}))
                self.denied(activation.load_state, self.path)
        for content in ("[]", "{}", '{"phase":"applying","phase":"revoked"}', " " * 8193):
            self.path.write_text(content)
            self.denied(activation.load_state, self.path)

    def test_unsafe_leaf_and_parent_are_rejected(self):
        self.write()
        self.path.chmod(0o666)
        self.denied(activation.check, self.path)
        self.path.chmod(0o644)
        self.directory.chmod(0o777)
        self.denied(activation.check, self.path)
        self.denied(activation.begin, self.path, "txn-b", 60)
        self.directory.chmod(0o700)
        link = self.directory / "link.json"
        link.symlink_to(self.path)
        self.denied(activation.check, link)
        os.link(self.path, self.directory / "hardlink.json")
        self.denied(activation.check, self.path)

    def test_existing_symlink_lock_cannot_redirect_write(self):
        self.write()
        lock = self.path.with_name(self.path.name + ".lock")
        lock.symlink_to(self.path)
        before = self.path.read_bytes()
        with self.assertRaises(OSError):
            activation.transition(self.path, "txn-a", "revoked")
        self.assertEqual(self.path.read_bytes(), before)

    def test_owner_option_must_match_filesystem_root(self):
        def mapped(path):
            return owned_by(self.real_lstat(path), 1234 if Path(path) == Path("/") else 0)
        with patch.object(os, "stat", return_value=mapped("/")), patch.object(os, "lstat", side_effect=mapped):
            activation.validate_path(self.directory, 1234)
            self.denied(activation.validate_path, self.directory, 505)

    def test_root_505_exception_does_not_extend_to_other_ancestors(self):
        self.stack.enter_context(patch.object(os, "stat", return_value=owned_by(self.real_lstat("/"), 505)))
        def root_mapped(p, **kwargs):
            return owned_by(self.real_lstat(p, **kwargs), 505 if Path(p) == Path("/") else 0)
        with patch.object(activation.os, "lstat", side_effect=root_mapped):
            activation.validate_path(self.directory, 505)
            self.denied(activation.validate_path, self.directory, 0)
        def parent_mapped(p, **kwargs):
            return owned_by(self.real_lstat(p, **kwargs), 505 if Path(p) == self.directory else 0)
        with patch.object(activation.os, "lstat", side_effect=parent_mapped):
            self.denied(activation.validate_path, self.directory, 505)
        self.denied(activation.validate_path, self.directory, 506)
        self.denied(activation.validate_path, Path("relative"), 0)
        self.denied(activation.validate_path, self.directory / "..", 0)

    def test_atomic_publication_has_root_0644_and_preserves_old_state_until_replace(self):
        self.write()
        previous = self.path.read_bytes()
        observed = []
        def replace(source, destination):
            observed.append(True)
            self.assertEqual(self.path.read_bytes(), previous)
            self.assertEqual(stat.S_IMODE(self.real_lstat(source).st_mode), 0o644)
            self.assertEqual(json.loads(Path(source).read_text())["phase"], "revoked")
            self.assertTrue(any(call.args[1:] == (0, 0) for call in self.chown.call_args_list))
            self.real_replace(source, destination)
        with patch.object(activation.os, "replace", side_effect=replace):
            activation.transition(self.path, "txn-a", "revoked")
        self.assertEqual(observed, [True])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.assertEqual(list(self.directory.glob(".activation-*")), [])

    def test_failed_replace_leaves_previous_lease_and_cleans_temporary_file(self):
        self.write()
        previous = self.path.read_bytes()
        with patch.object(activation.os, "replace", side_effect=OSError("synthetic")):
            with self.assertRaises(OSError):
                activation.transition(self.path, "txn-a", "revoked")
        self.assertEqual(self.path.read_bytes(), previous)
        self.assertEqual(list(self.directory.glob(".activation-*")), [])

    def test_mutation_holds_file_lock_across_read_validate_and_write(self):
        self.write()
        events = []
        load, save = activation.load_state, activation.atomic_state
        def locked_read(*args):
            self.assertEqual(events, ["lock"])
            events.append("read")
            return load(*args)
        def locked_write(*args):
            self.assertEqual(events, ["lock", "read"])
            events.append("write")
            return save(*args)
        with patch.object(activation.fcntl, "flock", side_effect=lambda fd, op: events.append("lock")), \
                patch.object(activation, "load_state", side_effect=locked_read), \
                patch.object(activation, "atomic_state", side_effect=locked_write):
            activation.transition(self.path, "txn-a", "revoked")
        self.assertEqual(events, ["lock", "read", "write"])

    def test_cli_errors_are_fixed_and_never_echo_caller_input(self):
        self.write()
        for args in (["--unexpected-sensitive-option"], ["begin", "--seconds", "private-text"],
                     ["check", "--transaction", "private-text"], ["commit", "--require-applying"],
                     ["check", "--seconds", "60"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()) as out:
                self.assertEqual(activation.main([*args, "--state", str(self.path)]), 1)
                self.assertEqual(out.getvalue(), "activation: denied\n")

    def test_extreme_json_cannot_escape_fixed_failure_output(self):
        self.write(deadline=10 ** 400)
        oversized_number = self.path.read_text()
        for content in (oversized_number, "[" * 1500 + "]" * 1500):
            self.path.write_text(content)
            with contextlib.redirect_stderr(io.StringIO()) as out:
                self.assertEqual(activation.main(["--state", str(self.path)]), 1)
                self.assertEqual(out.getvalue(), "activation: denied\n")


if __name__ == "__main__":
    unittest.main()
