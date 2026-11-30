#!/usr/bin/env python3
"""Offline rendering and boot-scoped Linux proxy trials."""
import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True

from core.config import direct_source, minimal_device, validate_v2
from tproxy.config import describe

DEFAULT_DEVICE = Path("etc/transparent-proxy/device.json")


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse includes the supplied value for unknown options and bad choices.
        if message.startswith("unrecognized arguments:"):
            message = "unrecognized arguments"
        elif not message.startswith("the following arguments are required:"):
            arg, _, detail = message.partition(": ")
            if not re.fullmatch(r"argument [\w/-]+", arg):
                message = "invalid argument"
            elif detail != "expected one argument":
                message = arg + ": invalid value or combination"
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def routing_source(device, source_path, rules_path, *, pending=False, installed=False):
    version = device.get("schema_version", 1)
    if type(version) is not int or version not in (1, 2):
        raise ValueError("Unsupported device version")
    if rules_path is not None and (version != 2 or device["backend"] != "xray"):
        raise ValueError("Routing rules apply to the xray backend")
    if version == 2 and device["backend"] == "direct":
        if source_path is not None:
            raise ValueError("Direct backend generates its source")
        source = direct_source()
    else:
        path = Path(source_path or device["source_config"])
        if installed:
            from tproxy.config import safe_file
            safe_file(path, private=True)
        source = json.loads(path.read_bytes())
    if version == 2 and (rules_path is not None or "rules_file" in device):
        from core import rules
        path = Path(rules_path or device["rules_file"])
        data = rules.read_file(rules.sibling(path, ".pending") if pending else path, installed)
        if data is None and (rules_path is not None or pending):
            raise ValueError("Specified rules file is missing")
        return rules.with_policy(source, data, device)
    if pending:
        raise ValueError("Set rules_file in the device configuration to manage rules")
    return source, []


def render(device, source_path=None, rules_path=None):
    from platforms.linux import controller, render_nft
    version = device.get("schema_version", 1)
    if type(version) is int and version == 2:
        device = validate_v2(device)
    source, _ = routing_source(device, source_path, rules_path)
    backend = controller.render_config(source, device)
    nft = render_nft.render(device)
    if version == 2:
        nft = render_nft.render_capture(device) + "\n" + nft
    return {"backend": backend, "nft": nft}


def write_new(path, data):
    # Never overwrite: an existing device file, live or not, stays untouched.
    path = Path(os.path.abspath(path))
    if path.is_symlink() or path.parent.resolve() != path.parent:
        raise ValueError("Unsafe output path")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
    return path


def maintenance(path, allowed, seconds):
    """Authorize one bounded switch of the xray source; the record is root-owned and private."""
    from core import policy, rules
    if os.geteuid() != 0 or path != Path("/") / DEFAULT_DEVICE:
        raise ValueError("Maintenance requires root and the installed configuration")
    device = validate_v2(json.loads(path.read_bytes()))
    if "policy_update_file" not in device:
        raise ValueError("The device has no policy_update_file")
    current = rules.installed_digest(device)
    if not re.fullmatch("[0-9a-f]{64}", allowed):
        raise ValueError("Expected a SHA-256 digest")
    record = policy.publish(device["policy_update_file"], current, allowed, seconds)
    return {"transaction": record["transaction"], "deadline": record["deadline"], "source_hashes": record["source_hashes"]}


def parser():
    common = SafeParser(add_help=False)
    common.add_argument("--config", type=Path, default=argparse.SUPPRESS)
    common.add_argument("--prefix", type=Path, default=argparse.SUPPRESS)
    result = SafeParser(prog="tproxy", parents=[common])
    commands = result.add_subparsers(dest="action", required=True)
    for name in ("doctor", "init", "render", "migrate-config", "maintenance", "up", "commit", "enable", "disable", "off",
                 "upgrade", "uninstall", "observe", "rule", "route"):
        command = commands.add_parser(name, parents=[common])
        if name == "rule":
            sub = command.add_subparsers(dest="operation", required=True)
            for op in ("add", "remove", "list", "diff", "discard", "apply"):
                leaf = sub.add_parser(op, parents=[common])
                if op == "add":
                    leaf.add_argument("list_name", choices=("direct", "proxy", "block"))
                if op in ("add", "remove"):
                    leaf.add_argument("entries", nargs="+")
                if op in ("list", "diff"):
                    leaf.add_argument("--rules", type=Path)
                if op == "list":
                    leaf.add_argument("--pending", action="store_true")
                if op == "apply":
                    leaf.add_argument("--seconds", type=int, default=120)
                    leaf.add_argument("--check")
                    leaf.add_argument("--check-timeout", type=int, default=120)
                    leaf.add_argument("--dry-run", action="store_true")
        elif name == "route":
            leaf = command.add_subparsers(dest="operation", required=True).add_parser("explain", parents=[common])
            leaf.add_argument("target")
            leaf.add_argument("--pending", action="store_true")
            leaf.add_argument("--source", type=Path)
            leaf.add_argument("--rules", type=Path)
        elif name == "doctor":
            command.add_argument("--dependencies-only", action="store_true")
        elif name == "init":
            command.add_argument("--backend", choices=("direct",), default="direct")
            command.add_argument("--gate", action="store_true", help="Initialize host gate settings for this prefix")
            command.add_argument("--from", dest="device_from", type=Path, metavar="V2_DEVICE",
                                 help="Register a prepared v2 device instead of the minimal one")
        elif name == "render":
            command.add_argument("--source", type=Path)
            command.add_argument("--rules", type=Path)
            command.add_argument("--format", choices=("both", "backend", "nft"), default="both")
            command.add_argument("--diff", type=Path, metavar="RENDERED_FILE")
        elif name == "maintenance":
            command.add_argument("--allow", required=True, metavar="SOURCE_SHA256")
            command.add_argument("--seconds", type=int, default=120)
        elif name == "migrate-config":
            command.add_argument("--from", dest="legacy_device", type=Path, required=True, metavar="V1_DEVICE")
            command.add_argument("--write", type=Path, metavar="NEW_V2_DEVICE")
        elif name == "up":
            command.add_argument("--trial", default="10m")
        elif name == "upgrade":
            mode = command.add_mutually_exclusive_group()
            mode.add_argument("--version", dest="release", metavar="TAG",
                              help="install this published release (vX.Y.Z, prereleases too); default: latest")
            mode.add_argument("--from", dest="source", type=Path, metavar="CHECKOUT",
                              help="install a local checkout instead of a published release")
            mode.add_argument("--status", action="store_true", help="print the latest upgrade result")
            mode.add_argument("--recover", action="store_true",
                              help="restore the previous release after an interrupted upgrade")
            command.add_argument("--dry-run", action="store_true", help="list the files that would change")
            site = command.add_mutually_exclusive_group()
            site.add_argument("--check", metavar="COMMAND",
                              help="replace the configured site acceptance command for this run")
            site.add_argument("--no-site-check", action="store_true",
                              help="skip the configured site acceptance command for this run")
            command.add_argument("--check-timeout", type=int, metavar="SECONDS")
            command.add_argument("--no-follow", action="store_true", help="return once the upgrade service started")
        elif name == "uninstall":
            command.add_argument("--purge", action="store_true")
            command.add_argument("--dry-run", action="store_true")
    return result


def operate(action, path, seconds=None):
    from core.worker import operate as run
    return run(action, path, seconds)


def duration(value):
    match = re.fullmatch(r"([0-9]{1,3})([sm])", value)
    if not match:
        raise ValueError("Use seconds or minutes")
    seconds = int(match[1]) * (60 if match[2] == "m" else 1)
    if not 60 <= seconds <= 600:
        raise ValueError("Trial must be one to ten minutes")
    return seconds


def installed_device(path, prefix):
    from tproxy.config import safe_file
    if os.geteuid() != 0 or prefix != Path("/") or path != Path("/") / DEFAULT_DEVICE:
        raise ValueError("Live commands require root and the installed configuration")
    safe_file(path, private=True)
    return validate_v2(json.loads(path.read_bytes()))


def rule_command(args, path, prefix):
    from core import rules
    if args.operation in ("list", "diff"):
        if args.rules is None:
            target = rules.rules_path(installed_device(path, prefix))
        else:
            if hasattr(args, "config"):
                validate_v2(json.loads(path.read_bytes()))
            target = args.rules
        return rules.view(target, args.operation, getattr(args, "pending", False), args.rules is None)
    from core.worker import context, operator_lock
    if os.geteuid() != 0 or prefix != Path("/") or path != Path("/") / DEFAULT_DEVICE:
        raise ValueError("Live commands require root and the installed configuration")
    with operator_lock(context()):
        device = installed_device(path, prefix)
        if args.operation == "apply":
            from core.worker import Capture
            rules.rules_path(device)
            rt = Capture(device)
            return rules.apply(rt, rules.PublishSystem(rt), seconds=args.seconds, check=args.check,
                               check_timeout=args.check_timeout, dry_run=args.dry_run)
        return rules.edit(device, args.operation, getattr(args, "list_name", None), getattr(args, "entries", ()))


def main(argv=None):
    try:
        args = parser().parse_args(argv)
    except ValueError as error:
        print(f"tproxy: invalid arguments: {error}"[:300], file=sys.stderr)
        return 2
    try:
        prefix = getattr(args, "prefix", Path("/"))
        if not prefix.is_absolute() or ".." in prefix.parts or prefix.resolve() != prefix:
            raise ValueError("Invalid prefix")
        path = getattr(args, "config", prefix / DEFAULT_DEVICE)
        if args.action == "init":
            if path.is_symlink() or path.parent.resolve() != path.parent.absolute():
                raise ValueError("Unsafe config path")
            device = minimal_device()
            if args.device_from is not None:
                device = json.loads(args.device_from.read_bytes())
                validate_v2(device)
            content = (canonical(device) + "\n").encode("utf-8")
            if args.gate and path != prefix / DEFAULT_DEVICE:
                raise ValueError("Gate initialization requires the prefix device configuration")
            if path == prefix / DEFAULT_DEVICE and (args.gate or (prefix / "var/lib/transparent-proxy/install-manifest.json").exists()):
                from core.installation import register_config
                register_config(prefix, str(DEFAULT_DEVICE), create=content, gate=args.gate)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(content)
            info = {"created": str(path)}
        elif args.action == "rule":
            info = rule_command(args, path, prefix)
            if info.get("applied") is False:
                print(canonical(info))
                if not info["rolled_back"]:
                    print("Run tproxy off to restore ordinary networking", file=sys.stderr)
                return 1
        elif args.action == "route":
            from core.rules import explain
            from platforms.linux.controller import render_config
            live = not (hasattr(args, "config") or args.source or args.rules)
            device = installed_device(path, prefix) if live else validate_v2(json.loads(path.read_bytes()))
            source, origins = routing_source(device, args.source, args.rules, installed=live, pending=args.pending)
            info = explain(args.target, render_config(source, device), origins, len(source.get("routing", {}).get("rules", [])))
        elif args.action == "render":
            data = render(json.loads(path.read_bytes()), args.source, args.rules)
            content = (data["nft"] if args.format == "nft" else
                       canonical(data["backend"] if args.format == "backend" else data))
            if args.diff is None:
                sys.stdout.write(content)
                return 0
            expected = hashlib.sha256(args.diff.read_bytes()).hexdigest()
            actual = hashlib.sha256(content.encode()).hexdigest()
            print(canonical({"identical": actual == expected, "reference_sha256": expected, "rendered_sha256": actual}))
            return int(actual != expected)
        elif args.action == "maintenance":
            info = maintenance(path, args.allow, args.seconds)
        elif args.action == "migrate-config":
            from core.migrate import migrate_v1
            info = migrate_v1(json.loads(args.legacy_device.read_bytes()))
            if args.write is not None:
                info["written"] = str(write_new(args.write, (canonical(info["device"]) + "\n").encode("utf-8")))
        elif args.action == "doctor":
            # An alternate prefix inventories the staging tree without probing live services.
            info = {"platform": sys.platform, "mode": "offline"}
            if not args.dependencies_only:
                info["configured"] = path.is_file()
                if info["configured"]:
                    render(json.loads(path.read_bytes()))
            if prefix == Path("/"):
                info["dependencies"] = {name: bool(shutil.which(name, path="/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin"))
                                        for name in ("systemctl", "systemd-run", "ip", "nft", "ss", "xray", "setpriv")}
            info["ok"] = sys.platform == "linux" and all(info.get("dependencies", {}).values())
            print(canonical(info))
            return int(not info["ok"])
        elif args.action == "upgrade":
            if prefix != Path("/"):
                raise ValueError("Upgrades apply to the installed system")
            from core import upgrade
            if (args.status or args.recover) and (args.dry_run or args.check or args.no_site_check
                                                  or args.check_timeout or args.no_follow):
                raise ValueError("--status and --recover take no other options")
            return upgrade.command(source=args.source, version=args.release, check=args.check,
                                   skip_check=args.no_site_check, check_timeout=args.check_timeout,
                                   dry_run=args.dry_run, show_status=args.status, recover_only=args.recover,
                                   no_follow=args.no_follow)
        elif args.action == "uninstall":
            from core.installation import uninstall
            info = uninstall(prefix=prefix, purge=args.purge, dry_run=args.dry_run)
        else:
            if prefix != Path("/") or path != Path("/") / DEFAULT_DEVICE:
                raise ValueError("Live commands require the installed configuration")
            if args.action == "observe":
                from core.worker import run_worker
                run_worker("observe")
                return 0
            seconds = duration(args.trial) if args.action == "up" else None
            if seconds is not None:
                print(f"Recovery: tproxy off. Automatic rollback in {seconds}s unless committed from a verified connection.",
                      file=sys.stderr, flush=True)
            info = operate(args.action, path, seconds)
        print(canonical(info))
        return 0
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError) as error:
        # Source configurations and subprocess diagnostics can contain authentication material.
        # runtime.execute never includes subprocess output in an exception.
        print(f"tproxy {args.action}: rejected: {describe(error)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
