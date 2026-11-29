"""Isolated manager lifecycle tests; no Docker daemon or network changes."""
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("egress_manager", Path(__file__).with_name("manager.py"))
manager = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = manager
SPEC.loader.exec_module(manager)


class Child:
    def __init__(self, pid):
        self.pid = pid
        self.returncode = None
        self.terminated = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -9


class Machine:
    """Only replaces external process/namespace operations, not manager state."""
    host_namespace = "net:[1]"

    def __init__(self):
        self.items = []
        self.identities = {}
        self.children = []
        self.gateways = {}
        self.route_hook = lambda: None
        self.spawn_hook = lambda: None
        self.opened = []
        self.closed = []
        self.commands = []
        self.host_ready = True

    def host_lock_ready(self):
        return self.host_ready

    def containers(self):
        return self.items

    def identity(self, pid):
        return self.identities[pid]

    @contextlib.contextmanager
    def namespace(self, identity):
        if self.identity(identity.pid) != identity:
            raise manager.GuardError("identity")
        self.opened.append(identity.namespace)
        try:
            yield 87
        finally:
            self.closed.append(identity.namespace)

    def gateway(self, fd):
        self.route_hook()
        return self.gateways.get(self.opened[-1], "172.19.0.1")

    def spawn(self, fd, config, settings):
        self.commands.append((fd, config, settings))
        child = Child(800 + len(self.children))
        self.children.append(child)
        self.spawn_hook()
        return child


class ManagerTests(unittest.TestCase):
    def setUp(self):
        artifacts = Path(os.environ.get('TPROXY_TEST_ARTIFACTS', str(Path(__file__).parent)))
        artifacts.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="manager-", dir=artifacts)
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.machine = Machine()
        self.settings = dict(state_dir=str(self.state), worker_python="/usr/bin/python3",
                             library_dir="/fixture/lib", xray_binary="/fixture/bin/xray",
                             asset_dir="/fixture/assets", socks_port=10808, interval_seconds=2)
        self.guard = manager.Manager(self.settings, self.machine)

    def add(self, cid, pid, ns=41, drivers=(("bridge", False),), mode="default", network_ids=()):
        identity = manager.Identity(pid, "12345", f"net:[{ns}]")
        self.machine.identities[pid] = identity
        item = manager.Container(cid, cid, pid, mode, tuple(drivers), tuple(network_ids))
        self.machine.items.append(item)
        return item

    def status(self):
        return json.loads((self.state / "manager-status.json").read_text())

    def test_private_endpoint_registered_before_new_worker_and_metadata_not_forwarded(self):
        import bridge, host_lock
        self.settings.update(socks_address="169.254.174.41",host_lock={"proxy_ips":["198.18.0.1"],"proxy_port":443})
        self.add("new",10)
        rows=[{"interface":"br-aaaaaaaaaaaa","subnet":"172.29.0.0/16","gateway":"172.29.0.1"}]
        events=[]
        self.machine.spawn_hook=lambda:events.append("spawn")
        with patch.object(bridge,"discover",return_value=rows),patch.object(host_lock,"apply",side_effect=lambda policy:events.append("registered")):
            self.guard.tick();self.guard.tick()
        self.assertEqual(events,["registered","spawn"])
        config=json.loads(self.machine.commands[0][1].read_text())
        self.assertEqual(config["gateway"],"169.254.174.41")
        self.assertNotIn("host_lock",config)

    def test_bridge_registration_failure_never_spawns_worker(self):
        import bridge, host_lock
        self.settings.update(socks_address="169.254.174.41",host_lock={"proxy_ips":["198.18.0.1"],"proxy_port":443})
        self.add("new",10)
        with patch.object(bridge,"discover",return_value=[]),patch.object(host_lock,"apply",side_effect=RuntimeError("synthetic")):
            self.guard.tick()
        self.assertEqual(self.machine.children,[])
        self.assertEqual(self.status()["error_stage"],"docker-inventory")

    def test_new_conflicting_network_does_not_stop_existing_healthy_worker(self):
        import bridge, host_lock
        self.settings.update(socks_address="172.16.255.254",host_lock={"proxy_ips":["198.18.0.1"],"proxy_port":443})
        healthy={"Id":"a"*64,"Name":"healthy","Driver":"bridge","Internal":False,"Options":{},
                 "IPAM":{"Config":[{"Subnet":"172.29.0.0/16"}]}}
        self.add("healthy",10,network_ids=(healthy["Id"],))
        networks=[healthy]
        def command(argv):
            return " ".join(row["Id"] for row in networks) if "ls" in argv else json.dumps(networks)
        self.machine.command=command
        with patch.object(host_lock,"apply"):
            self.guard.tick()
            child=self.machine.children[0]
            worker_status=self.state/"namespaces"/"41"/"worker-status.json"
            worker_status.write_text(json.dumps(dict(namespace="net:[41]",pid=child.pid,ready=True,capture_active=True)))
            worker_status.chmod(0o600)
            for index,subnet in enumerate(("172.16.0.0/16","8.8.8.0/24")):
                network={**healthy,"Id":str(index+1)*64,"Name":"bad"+str(index),"IPAM":{"Config":[{"Subnet":subnet}]}}
                networks.append(network)
                self.add("bad"+str(index),20+index,ns=50+index,network_ids=(network["Id"],))
                self.guard.tick()
                self.assertFalse(child.terminated)
                self.assertEqual(len(self.machine.children),1)
                self.assertIsNone(self.status()["error_stage"])
                healthy_row=next(row for row in self.status()["namespaces"] if row["namespace"]=="net:[41]")
                self.assertTrue(healthy_row["local_ready"])
                bad=next(row for row in self.status()["namespaces"] if row["namespace"]==f"net:[{50+index}]")
                self.assertEqual(bad["error_stage"],"unsupported-network")
                self.assertFalse(bad["capture_active"])

    def test_shared_namespace_coalesces_and_keeps_worker_until_last_member_exits(self):
        self.add("first", 10)
        self.add("second", 11)
        self.guard.tick()
        self.assertEqual(len(self.machine.children), 1)
        self.assertEqual([m["id"] for m in self.status()["namespaces"][0]["members"]], ["first", "second"])
        self.machine.items.pop(0)
        self.guard.tick()
        self.assertFalse(self.machine.children[0].terminated)
        self.machine.items.clear()
        self.guard.tick()
        self.assertTrue(self.machine.children[0].terminated)
        self.assertEqual(self.status()["namespaces"], [])

    def test_host_internal_and_unsupported_never_claim_worker_coverage(self):
        self.add("host", 10, 1, mode="host")
        self.add("internal", 11, 42, (("bridge", True),))
        self.add("mac", 12, 43, (("macvlan", False),))
        self.add("ipv", 13, 44, (("ipvlan", False),))
        self.guard.tick()
        self.assertEqual(self.machine.children, [])
        stages = {row["namespace"]: row["error_stage"] for row in self.status()["namespaces"]}
        self.assertEqual(stages, {"net:[1]": "host-managed", "net:[42]": "internal-only",
                                  "net:[43]": "unsupported-driver", "net:[44]": "unsupported-driver"})
        self.assertFalse(any(row["ready"] for row in self.status()["namespaces"]))

    def test_shared_container_mode_member_uses_owner_bridge_metadata(self):
        self.add("owner", 10)
        self.add("sidecar", 11, drivers=(), mode="container:owner")
        self.guard.tick()
        self.assertEqual(len(self.machine.children), 1)
        self.machine.items.pop(0)
        self.guard.tick()
        self.assertFalse(self.machine.children[0].terminated, "shared sidecar still holds namespace")

    def test_missing_host_lock_prevents_workers_and_clears_readiness(self):
        self.add("one", 10)
        self.machine.host_ready = False
        self.guard.tick()
        self.assertEqual(self.machine.children, [])
        self.assertEqual(self.status()["error_stage"], "host-lock")
        self.machine.host_ready = True
        self.guard.tick()
        self.machine.host_ready = False
        self.guard.tick()
        self.assertTrue(self.machine.children[0].terminated)
        self.assertFalse(any(row["ready"] for row in self.status()["namespaces"]))

    def test_existing_writable_or_symlink_namespace_directory_is_rejected(self):
        self.add("one", 10)
        nsroot = self.state / "namespaces"
        nsroot.mkdir(mode=0o700)
        other = self.state / "elsewhere"
        other.mkdir(mode=0o700)
        (nsroot / "41").symlink_to(other, target_is_directory=True)
        self.guard.tick()
        self.assertEqual(self.machine.children, [])
        self.assertFalse((other / "worker.json").exists())
        (nsroot / "41").unlink()
        (nsroot / "41").mkdir(mode=0o777)
        (nsroot / "41").chmod(0o777)
        self.guard.tick()
        self.assertEqual(self.machine.children, [])

    def test_no_default_gateway_stays_isolated(self):
        self.add("isolated", 10)
        self.machine.gateways["net:[41]"] = None
        self.guard.tick()
        self.assertEqual(self.machine.children, [])
        self.assertEqual(self.status()["namespaces"][0]["error_stage"], "no-default-gateway")

    def test_pid_reuse_during_gateway_probe_prevents_spawn(self):
        self.add("raced", 10)
        self.machine.route_hook = lambda: self.machine.identities.update({10: manager.Identity(10, "99999", "net:[41]")})
        self.guard.tick()
        self.assertEqual(self.machine.children, [])
        self.assertEqual(self.status()["namespaces"][0]["error_stage"], "identity")
        self.assertEqual(self.machine.opened, self.machine.closed)

    def test_namespace_change_after_spawn_terminates_raced_worker(self):
        self.add("raced", 10)
        self.machine.spawn_hook = lambda: self.machine.identities.update({10: manager.Identity(10, "12345", "net:[99]")})
        self.guard.tick()
        self.assertTrue(self.machine.children[0].terminated)
        self.assertEqual(self.status()["namespaces"][0]["error_stage"], "identity")

    def test_local_readiness_requires_live_child_matching_pid_namespace_and_capture(self):
        self.add("one", 10)
        self.guard.tick()
        nsdir = self.state / "namespaces" / "41"
        self.assertFalse(self.status()["namespaces"][0]["ready"])
        worker_status = nsdir / "worker-status.json"
        worker_status.write_text(json.dumps(dict(namespace="net:[41]", pid=800, ready=True, capture_active=True)))
        worker_status.chmod(0o600)
        self.guard.tick()
        row = self.status()["namespaces"][0]
        self.assertTrue(row["local_ready"])
        self.assertFalse(row["ready"])
        self.assertFalse(row["e2e_ready"])
        self.assertEqual(row["egress_state"], "unverified")
        self.assertEqual(row["readiness_scope"], "local-listener-and-capture-only")
        worker_status.write_text(json.dumps(dict(namespace="net:[99]", pid=800, ready=True, capture_active=True)))
        self.guard.tick()
        self.assertFalse(self.status()["namespaces"][0]["local_ready"])
        self.machine.children[0].returncode = 1
        self.guard.tick()
        self.assertFalse(self.status()["namespaces"][0]["local_ready"])
        self.assertFalse(worker_status.exists(), "stale ready status must be removed on restart")
        self.assertEqual(len(self.machine.children), 2)

    def test_expired_worker_status_never_claims_ready(self):
        self.add("one", 10)
        self.guard.tick()
        worker_status = self.state / "namespaces" / "41" / "worker-status.json"
        worker_status.write_text(json.dumps(dict(namespace="net:[41]", pid=800, ready=True, capture_active=True)))
        worker_status.chmod(0o600)
        os.utime(worker_status, (1, 1))
        self.guard.tick()
        self.assertFalse(self.status()["namespaces"][0]["ready"])
        self.assertEqual(self.status()["namespaces"][0]["error_stage"], "worker-status-stale")

    def test_shutdown_terminates_workers_keeps_locks_and_clears_ready(self):
        self.add("one", 10)
        self.guard.tick()
        lock = self.state / "namespaces" / "41" / "failclosed.lock"
        lock.write_text("retain")
        self.guard.stop()
        self.assertTrue(self.machine.children[0].terminated)
        self.assertTrue(lock.exists())
        self.assertEqual(self.status()["error_stage"], "manager-stopped")
        row = self.status()["namespaces"][0]
        self.assertFalse(row["local_ready"])
        self.assertFalse(row["e2e_ready"])
        self.assertEqual(row["egress_state"], "unverified")
        self.assertFalse(self.status()["namespaces"][0]["ready"])

    def test_worker_config_is_absolute_contract_and_status_private(self):
        self.add("one", 10)
        self.guard.tick()
        fd, config_path, _ = self.machine.commands[0]
        self.assertEqual(fd, 87)
        config = json.loads(Path(config_path).read_text())
        self.assertEqual(config["expected_netns"], "net:[41]")
        self.assertEqual(config["gateway"], "172.19.0.1")
        self.assertEqual(config["socks_port"], 10808)
        self.assertTrue(Path(config["state_dir"]).is_absolute())
        for path in [self.state / "manager-status.json", Path(config_path)]:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(Path(config["state_dir"]).stat().st_mode), 0o700)

    def test_tcp22_opt_in_is_passed_to_namespace_worker_only(self):
        self.settings['namespace_capture_tcp22_networks'] = ['100.64.0.0/10']
        self.add('one', 10)
        self.guard.tick()
        config = json.loads(self.machine.commands[0][1].read_text())
        self.assertEqual(config['capture_tcp22_networks'], ['100.64.0.0/10'])
        self.assertNotIn('namespace_capture_tcp22_networks', config)

    def test_emitted_configuration_passes_actual_worker_validator(self):
        self.settings["allow_root_owner_uid"] = 505
        self.add("one", 10)
        self.guard.tick()
        config_path = self.machine.commands[0][1]
        generic = Path(__file__).resolve().parents[3]
        result = subprocess.run([sys.executable, "-c", "import json,sys; from tproxy.namespace_guard import validate; c=validate(json.load(open(sys.argv[1]))); assert type(c['capture_mark']) is int; assert type(c['bypass_mark']) is int; assert c['allow_root_owner_uid']==505", str(config_path)],
                                env=dict(manager.SAFE_ENV, PYTHONPATH=str(generic)),
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_inventory_failure_stops_children_and_only_persists_safe_stage(self):
        self.add("one", 10)
        self.guard.tick()
        with patch.object(self.machine, "containers", side_effect=RuntimeError("SECRET_ENV=credential")):
            self.guard.tick()
        self.assertTrue(self.machine.children[0].terminated)
        content = (self.state / "manager-status.json").read_text()
        self.assertNotIn("SECRET", content)
        self.assertEqual(json.loads(content)["error_stage"], "docker-inventory")


class SystemTests(unittest.TestCase):
    def test_root_owner_exception_never_applies_to_nonroot_components_or_leaves(self):
        root = types.SimpleNamespace(st_uid=505, st_mode=stat.S_IFDIR | 0o755)
        owned = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        def info(path):
            return root if str(path) == "/" else owned
        with patch.object(manager.os, "lstat", side_effect=info):
            manager.trusted_path(Path("/etc/guard"), 505)
            with self.assertRaises(manager.GuardError):
                manager.trusted_path(Path("/etc/guard"))
        for badpath in ("/etc", "/etc/guard"):
            with patch.object(manager.os, "lstat", side_effect=lambda path: root if str(path) in ("/", badpath) else owned), self.assertRaises(manager.GuardError):
                manager.trusted_path(Path("/etc/guard"), 505)
        root.st_mode = stat.S_IFDIR | 0o777
        with patch.object(manager.os, "lstat", side_effect=info), self.assertRaises(manager.GuardError):
            manager.trusted_path(Path("/etc/guard"), 505)

    def test_distro_python_exception_requires_exact_path_and_pinned_sha256(self):
        settings = {"worker_python": "/usr/bin/python3.11", "trusted_system_python_sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}
        # The interpreter need not exist on the test machine: its file state is synthetic.
        regular = os.stat_result((stat.S_IFREG | 0o755,) + (0,) * 9)
        with patch.object(manager.os, "lstat", return_value=regular), \
                patch.object(Path, "read_bytes", return_value=b"hello"):
            manager.trusted_python(settings)
            settings["trusted_system_python_sha256"] = "0" * 64
            with self.assertRaises(manager.GuardError):
                manager.trusted_python(settings)
        settings["worker_python"] = "/fixture/untrusted/python3.11"
        with patch.object(manager, "trusted_path", side_effect=manager.GuardError("unsafe-path")), self.assertRaises(manager.GuardError):
            manager.trusted_python(settings)

    def test_namespace_tcp22_configuration_rejects_non_cgnat_or_noncanonical_input(self):
        self.assertEqual(manager.capture_tcp22_networks([]), [])
        self.assertEqual(manager.capture_tcp22_networks(['100.80.0.0/16']), ['100.80.0.0/16'])
        for networks in (None, '100.64.0.0/10', [True], ['10.0.0.0/8'], ['100.64.1.1/10'], ['::/0'], ['100.64.0.0/10'] * 129):
            with self.subTest(networks=networks), self.assertRaises(manager.GuardError):
                manager.capture_tcp22_networks(networks)

    def test_settings_accepts_shared_host_lock_object_without_passing_it_to_worker(self):
        leaf = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)
        with patch.object(manager, "trusted_path"), patch.object(manager, "ensure_directory"), patch.object(manager.os, "walk", return_value=[]), patch.object(manager.os, "open", return_value=87), patch.object(manager.os, "fstat", return_value=leaf), patch.object(manager.os, "fdopen", unittest.mock.mock_open(read_data='{"allow_root_owner_uid":505,"host_lock":{"node_ips":["192.0.2.1"]}}')):
            settings = manager.load_settings("/etc/guard.json")
        self.assertEqual(settings["socks_port"], 10808)
        self.assertEqual(settings["allow_root_owner_uid"], 505)
        self.assertEqual(settings["host_lock"], {"node_ips":["192.0.2.1"]})

    def test_settings_accepts_shared_gateway_boolean(self):
        leaf = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)
        for enabled in (True, False):
            with self.subTest(enabled=enabled), patch.object(manager, "trusted_path"), patch.object(manager, "ensure_directory"), patch.object(manager.os, "walk", return_value=[]), patch.object(manager.os, "open", return_value=87), patch.object(manager.os, "fstat", return_value=leaf), patch.object(manager.os, "fdopen", unittest.mock.mock_open(read_data=json.dumps({"shared_gateway": enabled}))):
                settings = manager.load_settings("/etc/guard.json")
            self.assertIs(settings["shared_gateway"], enabled)

    def test_settings_rejects_nonboolean_shared_gateway(self):
        leaf = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)
        for enabled in (1, "true", None):
            with self.subTest(enabled=enabled), patch.object(manager.os, "open", return_value=87), patch.object(manager.os, "fstat", return_value=leaf), patch.object(manager.os, "fdopen", unittest.mock.mock_open(read_data=json.dumps({"shared_gateway": enabled}))), self.assertRaises(manager.GuardError):
                manager.load_settings("/etc/guard.json")

    def load_settings_record(self, value):
        leaf = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)
        with patch.object(manager, "trusted_path"), patch.object(manager, "ensure_directory"), \
                patch.object(manager.os, "walk", return_value=[]), \
                patch.object(manager.os, "open", return_value=87), \
                patch.object(manager.os, "fstat", return_value=leaf), \
                patch.object(manager.os, "fdopen", unittest.mock.mock_open(read_data=json.dumps(value))):
            return manager.load_settings("/etc/guard.json")

    def test_settings_accepts_host_workloads_only_with_explicit_mode(self):
        for enabled in (True, False):
            settings = self.load_settings_record({'host_workloads': enabled,
                                                  'host_lock': {'docker_mode': 'explicit'}})
            self.assertIs(settings['host_workloads'], enabled)
        self.assertIs(self.load_settings_record({})['host_workloads'], False)

    def test_settings_rejects_nonboolean_or_incompatible_host_workloads(self):
        values = [{'host_workloads': value, 'host_lock': {'docker_mode': 'explicit'}}
                  for value in (1, 'true', None)]
        values.extend([{'host_workloads': True}, {'host_workloads': True, 'host_lock': []}])
        values.extend({'host_workloads': True, 'host_lock': {'docker_mode': mode}}
                      for mode in ('legacy', 'transparent', 'explict'))
        values.append({'host_workloads': True, 'shared_gateway': True,
                       'host_lock': {'docker_mode': 'explicit'}})
        for value in values:
            with self.subTest(value=value), self.assertRaises(manager.GuardError):
                self.load_settings_record(value)

    def test_host_workload_support_does_not_accept_unknown_top_level_settings(self):
        with self.assertRaises(manager.GuardError):
            self.load_settings_record({'host_workloads': True,
                                       'host_lock': {'docker_mode': 'explicit'},
                                       'host_workload': False})

    def test_settings_owner_exception_cannot_authorize_nonroot_config_leaf(self):
        leaf = types.SimpleNamespace(st_uid=505, st_mode=stat.S_IFREG | 0o600)
        with patch.object(manager.os, "open", return_value=87), patch.object(manager.os, "fstat", return_value=leaf), patch.object(manager.os, "fdopen", unittest.mock.mock_open(read_data='{"allow_root_owner_uid":505}')), self.assertRaises(manager.GuardError):
            manager.load_settings("/etc/guard.json")

    def test_host_lock_requires_owned_table_and_marker_chain(self):
        system = manager.System()
        good = {"nftables": [{"table": {"family": "inet", "name": "ai_egress_lock", "comment": "ai-egress-lock:v1"}},
                             {"chain": {"family": "inet", "table": "ai_egress_lock", "name": "owner_ai_egress_lock"}},
                             {"chain": {"family": "inet", "table": "ai_egress_lock", "name": "output", "hook": "output", "type": "filter"}},
                             {"chain": {"family": "inet", "table": "ai_egress_lock", "name": "forward", "hook": "forward", "type": "filter"}},
                             {"chain": {"family": "inet", "table": "ai_egress_lock", "name": "postrouting", "hook": "postrouting", "type": "filter"}}]}
        with patch.object(system, "command", return_value=json.dumps(good)):
            self.assertTrue(system.host_lock_ready())
        del good["nftables"][0]["table"]["comment"]
        with patch.object(system, "command", return_value=json.dumps(good)):
            self.assertTrue(system.host_lock_ready(), "nft 1.0.4 omits table comments")
        good["nftables"].pop()
        with patch.object(system, "command", return_value=json.dumps(good)):
            self.assertFalse(system.host_lock_ready(), "capture mark requires mandatory postrouting lock")
    def test_docker_metadata_drops_env_and_network_credentials(self):
        payload = [{"Id": "abc", "Name": "/demo", "State": {"Pid": 42, "Running": True},
                    "Config": {"Env": ["PASSWORD=NEVER_SAVE"]}, "HostConfig": {"NetworkMode": "default"},
                    "NetworkSettings": {"Networks": {"net": {"NetworkID": "netid", "Secret": "NEVER_SAVE"}}}}]
        replies = ["abc\n", json.dumps(payload), '[{"Driver":"bridge","Internal":false}]']
        with patch.object(manager.System, "command", side_effect=replies):
            rows = manager.System().containers()
        self.assertEqual(rows, [manager.Container("abc", "demo", 42, "default", (("bridge", False),), ("netid",))])
        self.assertNotIn("NEVER_SAVE", repr(rows))

    def test_spawn_pins_fd_sanitizes_environment_and_closes_stdio(self):
        settings = dict(worker_python="/usr/bin/python3", library_dir="/root/guard")
        with patch.dict(os.environ, {"TOKEN": "NEVER_FORWARD", "PYTHONPATH": "/bad"}), patch.object(manager.subprocess, "Popen") as popen:
            manager.System().spawn(87, "/root/state/worker.json", settings)
        args, kwargs = popen.call_args
        self.assertEqual(args[0], ["/usr/bin/nsenter", "--net=/proc/self/fd/87", "--", "/usr/bin/python3", "-m", "tproxy.namespace_guard", "--config", "/root/state/worker.json"])
        self.assertEqual(kwargs["pass_fds"], (87,))
        self.assertEqual(kwargs["env"]["PYTHONPATH"], "/root/guard")
        self.assertNotIn("TOKEN", kwargs["env"])
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)

    def test_fd_inode_disagreement_is_rejected_and_fd_is_closed(self):
        identity = manager.Identity(42, "12345", "net:[41]")
        system = manager.System()
        with patch.object(system, "identity", return_value=identity), patch.object(manager.os, "open", return_value=87), patch.object(manager.os, "fstat", return_value=types.SimpleNamespace(st_ino=99)), patch.object(manager.os, "close") as close:
            with self.assertRaises(manager.GuardError):
                with system.namespace(identity):
                    self.fail("wrong namespace fd accepted")
        close.assert_called_once_with(87)

    def test_trusted_path_rejects_nonroot_writable_or_symlink_components(self):
        for bad in [types.SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o755),
                    types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o777),
                    types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFLNK | 0o777)]:
            with self.subTest(bad=bad), patch.object(manager.os, "lstat", return_value=bad):
                with self.assertRaises(manager.GuardError):
                    manager.trusted_path(Path("/root/guard"))


if __name__ == "__main__":
    unittest.main()
