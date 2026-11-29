"""In-place upgrade with automatic rollback, on a staging prefix with a simulated host."""
import contextlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from core import installation as inst
from core import upgrade

WORKER = f"{inst.LIB}/core/worker.py"
RENDER = f"{inst.LIB}/platforms/linux/render_nft.py"
GATE = f"{inst.LIB}/platforms/linux/guard/host_lock.py"
UNIT = "etc/systemd/system/tproxy.service"


def quiet(*_, **__):
    pass


class FakeHost(upgrade.Host):
    """Records operations; health follows the release installed in the prefix."""
    def __init__(self, prefix, capture=True):
        self.prefix = prefix
        self.capture = capture
        self.calls = []
        self.bad = set()          # contents whose installation makes health fail
        self.fail_start = set()   # contents whose start raises
        self.snapshot_error = None
        self.check_code = 0
        self.record = 1
        self.running = capture

    @contextlib.contextmanager
    def lock(self):
        self.calls.append("lock")
        yield

    def installed(self):
        return (self.prefix / WORKER).read_bytes()

    def snapshot(self):
        if self.snapshot_error:
            raise self.snapshot_error
        return {"capture": self.capture}

    def stop(self):
        self.calls.append("stop")
        self.running = False

    def start(self):
        self.calls.append(("start", self.installed()))
        if self.installed() in self.fail_start:
            raise RuntimeError("start: capture unavailable")
        self.running = True
        self.record += 1

    def reload(self):
        self.calls.append("reload")

    def shield(self):
        pass

    def run_installed(self, action):
        self.calls.append(("worker", action, (self.prefix / GATE).read_bytes()))

    def sample(self, capture, since):
        failures = ["capture"] if capture and (self.installed() in self.bad or not self.running) else []
        return {"failures": failures, "record": self.record, "units": ["tproxy.service"]}

    def restarts(self, unit):
        return ("active", "0")

    def check(self, argv, timeout, release, directory, since):
        self.calls.append(("check", tuple(argv), release, directory.name))
        return self.check_code if b"release" in self.installed() else 0

    def unit_in_use(self, unit):
        return unit == "tproxy-retired.service"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))
        tmp = tempfile.TemporaryDirectory(dir="/tmp", prefix="tproxy-upgrade-test-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prefix = self.base / "image"
        self.prefix.mkdir()
        self.state = self.base / "state"
        self.state.mkdir(mode=0o700)
        self.old_source = self.write_source("old", "")
        for name, value in (("SOURCE", self.old_source),):
            patcher = patch.object(inst, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        # Fixture checkouts hold placeholder files instead of an installer; they declare today's file set.
        files = patch.object(upgrade, "release_files", lambda source: dict(inst.FILES))
        files.start()
        self.addCleanup(files.stop)
        doctor = patch.object(inst, "_doctor")
        doctor.start()
        self.addCleanup(doctor.stop)
        for name, value in (("HEALTH_SECONDS", 0), ("PRECHECK_SECONDS", 0), ("SETTLE_SECONDS", 0)):
            patcher = patch.object(upgrade, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        inst.install(self.prefix)
        self.old_records = json.loads((self.prefix / inst.MANIFEST).read_bytes())["files"]
        self.host = FakeHost(self.prefix)

    def write_source(self, name, marker, changes=()):
        source = self.base / name
        for target, relative in inst.FILES.items():
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# fixture for " + relative + "\n" + (marker if target in changes else ""))
        return source

    def stage(self, changes=(WORKER,), marker="# release 2\n", check=None):
        source = self.write_source("new-" + marker.strip("# \n").replace(" ", ""), marker, changes)
        plan, directory = upgrade.prepare(self.host, prefix=self.prefix, source=source, state=self.state,
                                          check=check, smoke=lambda library: None)
        return plan, directory

    def execute(self, directory):
        return upgrade.execute(directory, self.host, prefix=self.prefix, out=quiet, sleep=lambda _: None)

    def manifest(self):
        return json.loads((self.prefix / inst.MANIFEST).read_bytes())["files"]


class UpgradeContract(Fixture):
    def test_upgrade_replaces_files_restarts_capture_and_keeps_the_gate(self):
        plan, directory = self.stage(changes=(WORKER, RENDER))
        self.assertEqual(plan["changes"]["changed"], sorted([WORKER, RENDER]))
        self.assertEqual(plan["old_release"], upgrade.pin(self.old_records))
        self.assertEqual(self.execute(directory), "upgraded")
        self.assertEqual(self.manifest(), plan["new"])
        self.assertTrue(inst.verify_install(self.prefix))
        self.assertIn(b"release 2", self.host.installed())
        self.assertEqual([c if isinstance(c, str) else c[0] for c in self.host.calls],
                         ["lock", "stop", "reload", "start"])
        status = json.loads((directory / "status.json").read_bytes())
        self.assertEqual(status["state"], "upgraded")
        self.assertEqual([row["step"] for row in status["steps"]],
                         ["checked", "stopping", "replacing", "starting", "verifying"])
        self.assertEqual(upgrade.pin(self.manifest()), status["new_release"])

    def test_unhealthy_release_is_rolled_back_and_the_previous_capture_restarted(self):
        plan, directory = self.stage()
        self.host.bad.add((directory / "release" / WORKER).read_bytes())
        self.assertEqual(self.execute(directory), "rolled_back")
        self.assertEqual(self.manifest(), self.old_records)
        self.assertTrue(inst.verify_install(self.prefix))
        starts = [c[1] for c in self.host.calls if c[0] == "start"]
        self.assertEqual([b"release 2" in s for s in starts], [True, False])
        status = json.loads((directory / "status.json").read_bytes())
        self.assertEqual(status["steps"][-2]["failures"], ["capture"])
        self.assertEqual(status["rollback"], [])

    def test_failed_start_and_failed_site_check_roll_back(self):
        _, directory = self.stage()
        self.host.fail_start.add((directory / "release" / WORKER).read_bytes())
        self.assertEqual(self.execute(directory), "rolled_back")
        self.assertEqual(self.manifest(), self.old_records)
        self.host.fail_start.clear()
        self.host.check_code = 3
        plan, directory = self.stage(check=["/usr/local/sbin/site-check", "--fast"], marker="# release 3\n")
        self.assertEqual(self.execute(directory), "rolled_back")
        self.assertEqual(self.manifest(), self.old_records)
        self.assertIn(("check", ("/usr/local/sbin/site-check", "--fast"), plan["new_release"], plan["id"]),
                      self.host.calls)
        steps = json.loads((directory / "status.json").read_bytes())["steps"]
        self.assertEqual(next(row for row in steps if row["step"] == "rolling-back")["failures"],
                         ["site-check:exit-3"])
        prior = [c for c in self.host.calls if c[0] == "check"][-1]
        self.assertEqual(prior[2], plan["old_release"])
        self.assertTrue(prior[3].startswith(plan["id"] + "-rollback-"))

    def test_stop_request_during_upgrade_restores_the_previous_release(self):
        _, directory = self.stage()
        original = self.host.start

        def interrupted():
            original()
            if b"release 2" in self.host.installed():
                raise upgrade.Stopped("Stop requested")
        self.host.start = interrupted
        self.assertEqual(self.execute(directory), "rolled_back")
        self.assertEqual(self.manifest(), self.old_records)

    def test_previous_release_that_cannot_start_is_reported(self):
        _, directory = self.stage()
        self.host.bad.add((directory / "release" / WORKER).read_bytes())
        self.host.fail_start.add(self.host.installed())
        self.assertEqual(self.execute(directory), "rollback_failed")
        self.assertEqual(self.manifest(), self.old_records)
        self.assertEqual(sum(1 for c in self.host.calls if c[0] == "start"), 1 + upgrade.START_ATTEMPTS)

    def test_refused_states_change_nothing(self):
        _, directory = self.stage()
        self.host.snapshot_error = upgrade.Refused("A trial is running")
        self.assertEqual(self.execute(directory), "refused")
        self.assertEqual(self.manifest(), self.old_records)
        self.assertNotIn("stop", self.host.calls)
        self.host.snapshot_error = None
        _, directory = self.stage(marker="# release 3\n")
        self.host.bad.add(self.host.installed())
        self.assertEqual(self.execute(directory), "refused")
        self.assertEqual(self.manifest(), self.old_records)
        self.assertNotIn("stop", self.host.calls)

    def test_stopped_capture_stays_stopped(self):
        self.host.capture = False
        _, directory = self.stage()
        self.assertEqual(self.execute(directory), "upgraded")
        self.assertEqual([c for c in self.host.calls if c in ("stop",) or c[0] == "start"], [])

    def test_gate_rules_are_reapplied_without_restarting_their_unit(self):
        _, directory = self.stage(changes=(GATE, WORKER))
        self.host.bad.add((directory / "release" / WORKER).read_bytes())
        self.assertEqual(self.execute(directory), "rolled_back")
        # Applied with the new rules, then again with the restored ones; the unit is never touched.
        workers = [(c[1], b"release 2" in c[2]) for c in self.host.calls if c[0] == "worker"]
        self.assertEqual(workers, [("gate", True), ("gate", False)])
        self.assertEqual(upgrade.helpers({"old": {GATE: 1}, "new": {GATE: 2}}), ["gate"])
        self.assertEqual(upgrade.helpers({"old": {WORKER: 1}, "new": {WORKER: 2}}), [])

    def test_interrupted_upgrade_is_recovered_from_its_backup(self):
        plan, directory = self.stage(changes=(WORKER, RENDER))
        journal = upgrade.Journal(directory, plan, quiet)
        journal.step("checked", capture=True)
        journal.step("replacing")
        # Half of the release was written when the service died.
        new = upgrade.read_tree(directory / "release", plan["new"])
        (self.prefix / WORKER).write_bytes(new[0][WORKER])
        self.assertEqual(upgrade.pending(self.state), directory)
        self.assertEqual(upgrade.recover(directory, self.host, prefix=self.prefix, out=quiet,
                                         sleep=lambda _: None), "rolled_back")
        self.assertEqual(self.manifest(), self.old_records)
        self.assertTrue(inst.verify_install(self.prefix))
        self.assertIsNone(upgrade.pending(self.state))

    def test_interruption_before_any_change_is_closed_without_action(self):
        plan, directory = self.stage()
        upgrade.Journal(directory, plan, quiet).step("checked", capture=True)
        self.assertEqual(upgrade.recover(directory, self.host, prefix=self.prefix, out=quiet), "refused")
        self.assertEqual(self.host.calls, [])

    def test_prepare_preview_unchanged_and_conflicts(self):
        plan, directory = upgrade.prepare(self.host, prefix=self.prefix, source=self.old_source, state=self.state)
        self.assertTrue(plan["unchanged"])
        self.assertIsNone(directory)
        source = self.write_source("preview", "# release 2\n", (WORKER,))
        plan, directory = upgrade.prepare(self.host, prefix=self.prefix, source=source, state=self.state,
                                          dry_run=True)
        self.assertEqual((plan["changes"]["changed"], directory), ([WORKER], None))
        self.assertFalse((self.state / "upgrades").exists())
        _, first = self.stage()
        self.assertEqual(oct((first / "plan.json").stat().st_mode & 0o777), "0o600")
        # The service runs the staged copy of this manager, whatever the target release contains.
        self.assertEqual((first / "manager" / inst.LIB / "core/upgrade.py").read_bytes(),
                         (self.old_source / "core/upgrade.py").read_bytes())
        self.assertEqual(oct((self.state / "upgrades").stat().st_mode & 0o777), "0o700")
        with self.assertRaisesRegex(upgrade.Refused, "has not finished"):
            self.stage(marker="# release 3\n")
        self.execute(first)
        bad = self.write_source("broken", "def broken(:\n", (WORKER,))
        with self.assertRaises(SyntaxError):
            upgrade.prepare(self.host, prefix=self.prefix, source=bad, state=self.state)

    def test_a_removed_unit_that_is_still_in_use_is_refused(self):
        retired = "etc/systemd/system/tproxy-retired.service"
        records = dict(self.old_records, **{retired: inst._record(b"[Unit]\n", 0o644)})
        (self.prefix / retired).write_bytes(b"[Unit]\n")
        manifest = json.loads((self.prefix / inst.MANIFEST).read_bytes())
        inst._save(self.prefix, dict(manifest, files=records))
        with self.assertRaisesRegex(upgrade.Refused, "tproxy-retired.service"):
            self.stage()
        self.host.unit_in_use = lambda unit: False
        plan, directory = self.stage()
        self.assertEqual(plan["changes"]["removed"], [retired])
        self.assertEqual(self.execute(directory), "upgraded")
        self.assertFalse((self.prefix / retired).exists())

    def test_old_runs_are_pruned(self):
        for number in range(upgrade.KEEP + 2):
            _, directory = self.stage(marker=f"# release {number + 2}\n")
            self.execute(directory)
        self.assertLessEqual(len(list((self.state / "upgrades").iterdir())), upgrade.KEEP + 1)

    def test_health_waits_for_capture_and_detects_restarts(self):
        host = FakeHost(self.prefix)
        samples = iter([["capture"], ["dns-lease"], [], []])
        host.sample = lambda capture, since: {"failures": next(samples), "record": 7, "units": ["tproxy.service"]}
        clock = iter(range(100))
        self.assertEqual(upgrade.health(host, True, timeout=50, settle=1, sleep=lambda _: None,
                                        clock=lambda: next(clock)), [])
        counts = iter([("active", "0"), ("active", "1")])
        host.restarts = lambda unit: next(counts)
        host.sample = lambda capture, since: {"failures": [], "record": 7, "units": ["tproxy.service"]}
        self.assertEqual(upgrade.health(host, True, timeout=0, settle=1, sleep=lambda _: None),
                         ["restarted:tproxy.service"])
        records = iter([7, 8])
        host.restarts = lambda unit: ("active", "0")
        host.sample = lambda capture, since: {"failures": [], "record": next(records), "units": []}
        self.assertEqual(upgrade.health(host, True, timeout=0, settle=1, sleep=lambda _: None),
                         ["authorization-changed"])
        host.sample = lambda capture, since: {"failures": ["capture"], "record": None, "units": []}
        self.assertEqual(upgrade.health(host, True, timeout=0, settle=1, sleep=lambda _: None), ["capture"])


class FoldedMigration(Fixture):
    names = ("tproxy-audit.service", "tproxy-bootstrap.service", "tproxy-dns.service",
             "tproxy-dns-health.timer", "tproxy-dns-health.service", "tproxy-logs.service",
             "tproxy-observe.service")

    def setUp(self):
        super().setUp()
        # Keep the old layout explicit so this fixture also runs in the five-unit release.
        sources, modes = upgrade.checkout_release(self.old_source)
        for unit in self.names:
            name = "etc/systemd/system/" + unit
            sources.setdefault(name, b"[Unit]\n")
            modes[name] = 0o644
        inst.replace_release(self.prefix, sources, modes)
        self.old_records = self.manifest()
        self.activity = {u: ("inactive" if u.endswith(("observe.service", "health.service")) else "active")
                         for u in self.names}
        self.initial = dict(self.activity)
        self.links = {}
        for root, unit, target in (("etc", "tproxy-bootstrap.service", "../tproxy-bootstrap.service"),
                                   ("run", "tproxy-audit.service", "/etc/systemd/system/tproxy-audit.service")):
            link = self.prefix / root / "systemd/system/multi-user.target.wants" / unit
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target)
            self.links[link] = target
        self.host.unit_in_use = lambda unit: unit in self.names
        self.host.systemctl = self.systemctl
        self.show_overrides = {}
        self.checks = []
        self.host.check = self.check

    def systemctl(self, verb, *args, **kwargs):
        names = [u for u in args if not u.startswith("-")]
        for u in names:
            self.assertIn(u, self.names)
        unit = names[0]
        if verb == "show":
            fragment = "/etc/systemd/system/" + unit
            exists = (self.prefix / fragment[1:]).exists()
            enabled = [p for p in self.links if p.name == unit and p.is_symlink()]
            file_state = ("enabled-runtime" if "run" in enabled[0].parts else "enabled") if enabled else "static"
            values = dict(Id=unit, Names=unit, ActiveState=self.activity[unit],
                          SubState="waiting" if unit.endswith(".timer") and self.activity[unit] == "active" else "dead",
                          LoadState="loaded" if exists else "not-found", FragmentPath=fragment if exists else "",
                          NeedDaemonReload="no", DropInPaths="", UnitFileState=file_state if exists else "")
            values.update(self.show_overrides)
            return subprocess.CompletedProcess([], 0 if exists else 4,
                                               "\n".join(f"{k}={v}" for k, v in values.items()), "")
        self.assertIn(verb, ("stop", "start"))
        for unit in names:
            self.assertTrue((self.prefix / "etc/systemd/system" / unit).is_file())
            self.activity[unit] = "active" if verb == "start" else "inactive"
        self.host.calls.append((verb + "-unit", names))
        return subprocess.CompletedProcess([], 0, "", "")

    def check(self, argv, timeout, release, directory, since):
        self.assertEqual(release, upgrade.pin(self.manifest()))
        self.assertTrue(directory.is_dir())
        self.checks.append((release, directory, since))
        return 0

    def migration(self):
        files = {name: path for name, path in inst.FILES.items() if name.split("/")[-1] not in self.names}
        with patch.object(upgrade, "release_files", return_value=files):
            return self.stage(check=["/site/check"])

    def test_retires_only_the_owned_links_and_units_while_old_files_exist(self):
        plan, directory = self.migration()
        self.assertEqual(self.execute(directory), "upgraded")
        self.assertEqual(self.manifest(), plan["new"])
        self.assertEqual(set(self.activity.values()), {"inactive"})
        self.assertFalse(any(os.path.lexists(p) for p in self.links))
        self.assertFalse(any((self.prefix / "etc/systemd/system" / u).exists() for u in self.names))

    def test_rollback_restores_links_timer_activity_and_verifies_previous_pin_with_new_evidence(self):
        plan, directory = self.migration()
        def fail_candidate(*args):
            self.check(*args)
            return int(args[2] == plan["new_release"])
        self.host.check = fail_candidate
        self.assertEqual(self.execute(directory), "rolled_back")
        self.assertEqual(self.activity, self.initial)
        self.assertEqual({p: os.readlink(p) for p in self.links}, self.links)
        self.assertEqual([r[0] for r in self.checks], [plan["new_release"], plan["old_release"]])
        self.assertGreater(self.checks[-1][2], self.checks[0][2])
        self.assertNotEqual(self.checks[0][1].name, self.checks[-1][1].name)

    def test_rollback_fails_when_previous_site_check_fails(self):
        _, directory = self.migration()
        self.host.check = lambda *args: 7
        self.assertEqual(self.execute(directory), "rollback_failed")
        self.assertIn("site-check:exit-7", upgrade.status(directory)["failures"])

    def test_refuses_shadowed_unit_before_stopping_capture(self):
        _, directory = self.migration()
        self.show_overrides["FragmentPath"] = "/run/systemd/system/tproxy-audit.service"
        self.assertEqual(self.execute(directory), "refused")
        self.assertEqual(self.manifest(), self.old_records)
        self.assertEqual(self.host.calls, ["lock"])

    def test_a_partial_or_extended_unit_layout_cannot_use_the_migration(self):
        folded = {name: path for name, path in inst.FILES.items() if name.split("/")[-1] not in self.names}
        for extra in ("tproxy-logs.service", "tproxy-unrelated.service"):
            name = "etc/systemd/system/" + extra
            files = {**folded, name: "systemd/tproxy.service"}
            with self.subTest(extra=extra), patch.object(upgrade, "release_files", return_value=files), \
                 self.assertRaises(upgrade.Refused):
                self.stage()

    def test_installed_release_changed_after_staging_is_refused_before_retirement(self):
        _, directory = self.migration()
        (self.prefix / WORKER).write_bytes(b"# local edit\n")
        self.assertEqual(self.execute(directory), "refused")
        self.assertEqual(self.host.calls, ["lock"])

    def test_interruption_after_unlink_uses_persisted_snapshot_on_recovery(self):
        _, directory = self.migration()
        class PowerLoss(BaseException):
            pass
        with patch.object(upgrade, "rollback", side_effect=PowerLoss), \
             patch.object(inst, "replace_release", side_effect=OSError("write failed")), self.assertRaises(PowerLoss):
            self.execute(directory)
        self.assertFalse(any(os.path.lexists(p) for p in self.links))
        self.assertEqual(upgrade.recover(directory, self.host, prefix=self.prefix, out=quiet,
                                         sleep=lambda _: None), "rolled_back")
        self.assertEqual(self.activity, self.initial)
        self.assertEqual({p: os.readlink(p) for p in self.links}, self.links)
        self.assertEqual(self.checks[0][0], upgrade.pin(self.old_records))


class ReplaceRelease(Fixture):
    def release(self, changes, marker="# release 2\n"):
        source = self.write_source("r-" + str(len(changes)) + marker.strip("# \n"), marker, changes)
        return upgrade.checkout_release(source)

    def test_install_still_refuses_and_verification_accepts_a_prior_file_set(self):
        sources, modes = self.release((WORKER,))
        with patch.object(inst, "SOURCE", self.base / ("r-1" + "release 2")):
            with self.assertRaisesRegex(inst.InstallationError, "tproxy upgrade"):
                inst.install(self.prefix)
        # A release without one of today's modules is still a verifiable release.
        smaller = {name: data for name, data in sources.items() if not name.endswith("core/upgrade.py")}
        inst.replace_release(self.prefix, smaller, modes)
        self.assertTrue(inst.verify_install(self.prefix))
        self.assertFalse((self.prefix / inst.LIB / "core/upgrade.py").exists())
        with self.assertRaises(inst.InstallationError):
            inst.uninstall(self.prefix)

    def test_modified_or_foreign_files_are_never_overwritten(self):
        sources, modes = self.release((WORKER,))
        (self.prefix / RENDER).write_bytes(b"# edited by hand\n")
        with self.assertRaisesRegex(inst.InstallationError, "modified"):
            inst.replace_release(self.prefix, sources, modes)
        self.assertEqual((self.prefix / RENDER).read_bytes(), b"# edited by hand\n")
        self.assertEqual(self.manifest(), self.old_records)
        (self.prefix / RENDER).write_bytes(self.old_source.joinpath("platforms/linux/render_nft.py").read_bytes())
        extra = dict(sources, **{f"{inst.LIB}/core/extra.py": b"# new\n"})
        (self.prefix / inst.LIB / "core/extra.py").write_bytes(b"# foreign\n")
        with self.assertRaises(inst.InstallationError):
            inst.replace_release(self.prefix, extra, dict(modes, **{f"{inst.LIB}/core/extra.py": 0o644}))
        self.assertEqual((self.prefix / inst.LIB / "core/extra.py").read_bytes(), b"# foreign\n")
        for name in ("../escape.py", "usr/local/lib/other/x.py", "etc/systemd/system/docker.service"):
            with self.subTest(name=name), self.assertRaisesRegex(inst.InstallationError, "file set"):
                inst.replace_release(self.prefix, dict(sources, **{name: b""}), dict(modes, **{name: 0o644}))

    def test_replacement_is_idempotent_and_reversible(self):
        sources, modes = self.release((WORKER, UNIT))
        first = inst.replace_release(self.prefix, sources, modes)
        self.assertEqual(first["changed"], sorted([WORKER, UNIT]))
        self.assertEqual(inst.replace_release(self.prefix, sources, modes)["changed"], [])
        backup = {name: self.old_source.joinpath(inst.FILES[name]).read_bytes() for name in inst.FILES}
        backup_modes = {name: record["mode"] for name, record in self.old_records.items() if name != inst.LINK}
        inst.replace_release(self.prefix, backup, backup_modes, adopt=inst.release_records(sources, modes))
        self.assertEqual(self.manifest(), self.old_records)
        self.assertEqual(oct((self.prefix / inst.LIB / "cli.py").stat().st_mode & 0o777), "0o755")


class SourceCheckout(unittest.TestCase):
    def test_a_checkout_declares_its_own_file_set_and_layout(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="tproxy-source-test-") as tmp:
            source = Path(tmp)
            installer = (root / "core/installation.py").read_text()
            smaller = installer.replace(' "core/upgrade.py",', "")
            self.assertNotEqual(smaller, installer)
            (source / "core").mkdir()
            (source / "core/installation.py").write_text(smaller)
            files = upgrade.release_files(source)
            self.assertNotIn(f"{inst.LIB}/core/upgrade.py", files)
            self.assertEqual(set(files) | {f"{inst.LIB}/core/upgrade.py"}, set(inst.FILES))
            (source / "core/installation.py").write_text(smaller.replace(
                'LIB = "usr/local/lib/transparent-proxy"', 'LIB = "opt/elsewhere"'))
            with self.assertRaisesRegex(upgrade.Refused, "layout"):
                upgrade.release_files(source)


class StagedManager(Fixture):
    def test_the_staged_manager_runs_an_upgrade_with_only_its_own_files(self):
        # The service imports nothing but the staged MANAGER copy. Run the copy in a separate process,
        # isolated from this checkout, through a complete upgrade of the staging prefix.
        import subprocess
        import sys
        root = Path(__file__).resolve().parents[1]
        with patch.object(inst, "SOURCE", root):
            _, directory = self.stage()
        library = directory / "manager" / inst.LIB
        self.assertEqual(sorted(p.relative_to(library).as_posix() for p in library.rglob("*") if p.is_file()),
                         sorted(upgrade.MANAGER))
        program = f"""
import contextlib, sys
from pathlib import Path
sys.path.insert(0, {str(library)!r})
from core import installation as inst, upgrade
assert Path(upgrade.__file__).is_relative_to({str(library)!r})
inst._doctor = lambda root: None
upgrade.STATE = Path({str(self.state)!r})
host = upgrade.Host()
calls = []
host.snapshot = lambda: {{"capture": True}}
host.stop = lambda: calls.append("stop")
host.start = lambda: calls.append("start")
host.reload = lambda: calls.append("reload")
host.sample = lambda capture, since: {{"failures": [], "record": 1, "units": []}}
host.restarts = lambda unit: None
with upgrade.Host.lock(host):
    pass
host.lock = contextlib.nullcontext
state = upgrade.execute(Path({str(directory)!r}), host, prefix=Path({str(self.prefix)!r}),
                        out=lambda *a, **k: None, sleep=lambda s: None)
print(state, calls)
"""
        result = subprocess.run([sys.executable, "-I", "-B", "-c", program], capture_output=True, text=True, cwd="/")
        self.assertEqual(result.stdout.strip(), "upgraded ['stop', 'reload', 'start']", result.stderr[-800:])


class Payload(unittest.TestCase):
    def test_manager_is_installed_and_launched_from_the_checkout(self):
        root = Path(__file__).resolve().parents[1]
        self.assertIn(f"{inst.LIB}/core/upgrade.py", inst.FILES)
        
        compile(upgrade.OPERATIONS, "operations", "exec")
        sources, modes = upgrade.checkout_release(root)
        self.assertTrue(inst._release_names(inst.release_records(sources, modes)))


if __name__ == "__main__":
    unittest.main()
