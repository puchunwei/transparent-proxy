#!/usr/bin/env python3
"""Provision one explicitly owned internal Docker bridge, without adoption or repair.

No containers, listeners, nft rules, routes or existing Docker objects are changed.
Configuration/network conflicts fail closed; operators resolve them separately.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from activation import unique_keys, validate_leaf
from manager import GuardError, SAFE_ENV, trusted_path

OWNER_KEY = 'com.unboundnetwork.proxy'
OWNER_VALUE = 'explicit-v1'
BRIDGE_KEY = 'com.docker.network.bridge.name'
MTU_KEY = 'com.docker.network.driver.mtu'
PRIVATE = tuple(ipaddress.IPv4Network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))


def validate_network_config(value):
    """Return canonical nonsecret settings; refuse unsafe names and public ranges."""
    keys = {'name', 'interface', 'subnet', 'gateway', 'mtu', 'internal'}
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError('network-configuration')
    name = value['name']; interface = value['interface']
    if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}', name)
            or name in ('bridge', 'host', 'none') or not isinstance(interface, str)
            or not re.fullmatch(r'br-[A-Za-z0-9_][A-Za-z0-9_.-]{0,11}', interface)):
        raise ValueError('network-name')
    try:
        if not isinstance(value['subnet'], str) or not isinstance(value['gateway'], str):
            raise ValueError()
        subnet = ipaddress.IPv4Network(value['subnet'])
        gateway = ipaddress.IPv4Address(value['gateway'])
        if (str(subnet) != value['subnet'] or str(gateway) != value['gateway']
                or subnet.prefixlen > 30 or not any(subnet.subnet_of(n) for n in PRIVATE)
                or gateway not in subnet or gateway in (subnet.network_address, subnet.broadcast_address)):
            raise ValueError()
    except (ValueError, TypeError):
        raise ValueError('network-address') from None
    if (type(value['mtu']) is not int or not 576 <= value['mtu'] <= 65535
            or value['internal'] is not True):
        raise ValueError('network-options')
    return {key: value[key] for key in ('name', 'interface', 'subnet', 'gateway', 'mtu', 'internal')}


def _command(run, argv):
    try:
        result = run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                     check=False, timeout=20, env=SAFE_ENV)
        if result.returncode != 0 or not isinstance(result.stdout, str):
            raise RuntimeError('network-command')
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('network-command') from None


def _json(text):
    try:
        return json.loads(text, object_pairs_hook=unique_keys)
    except (ValueError, TypeError, GuardError):
        raise ValueError('network-inventory') from None


def _inventory(run):
    identifiers = _command(run, ['/usr/bin/docker', 'network', 'ls', '--quiet', '--no-trunc']).split()
    if (len(identifiers) != len(set(identifiers))
            or any(not re.fullmatch(r'[a-f0-9]{64}', item) for item in identifiers)):
        raise ValueError('network-inventory')
    if not identifiers:
        return []
    rows = _json(_command(run, ['/usr/bin/docker', 'network', 'inspect', *identifiers]))
    if not isinstance(rows, list) or len(rows) != len(identifiers):
        raise ValueError('network-inventory')
    if (any(not isinstance(row, dict) or not isinstance(row.get('Id'), str)
            or not isinstance(row.get('Name'), str) for row in rows)
            or {row['Id'] for row in rows} != set(identifiers)):
        raise ValueError('network-inventory')
    return rows


def _ipam(row):
    ipam = row.get('IPAM')
    if not isinstance(ipam, dict):
        raise ValueError('network-ipam')
    config = ipam.get('Config', [])
    # Docker's two built-in non-bridge networks have no allocatable subnets
    # and report Config as null on supported daemons. Do not extend this
    # exception to bridges or unknown name/driver combinations.
    if config is None and (row.get('Name'), row.get('Driver')) in (('host', 'host'), ('none', 'null')):
        config = []
    if not isinstance(config, list):
        raise ValueError('network-ipam')
    result = []
    for item in config:
        try:
            if not isinstance(item, dict) or not isinstance(item.get('Subnet'), str):
                raise ValueError()
            subnet = ipaddress.ip_network(item['Subnet'])
            gateway = ipaddress.ip_address(item['Gateway']) if item.get('Gateway') else None
            if gateway is not None and (gateway.version != subnet.version or gateway not in subnet):
                raise ValueError()
        except (ValueError, TypeError):
            raise ValueError('network-ipam') from None
        result.append((subnet, gateway))
    return result


def _verify_owned(row, config):
    expected_options = {BRIDGE_KEY: config['interface'], MTU_KEY: str(config['mtu'])}
    ipam = row.get('IPAM', {})
    if (row.get('Driver') != 'bridge' or row.get('Internal') is not True
            or row.get('EnableIPv6') is not False or not isinstance(row.get('Labels'), dict)
            or row['Labels'].get(OWNER_KEY) != OWNER_VALUE or row.get('Options') != expected_options
            or not isinstance(ipam, dict) or ipam.get('Driver') != 'default' or ipam.get('Options')
            or ipam.get('Config') != [{'Subnet': config['subnet'], 'Gateway': config['gateway']}]):
        raise ValueError('network-incompatible')


def _conflicts(rows, addresses, config):
    subnet = ipaddress.IPv4Network(config['subnet'])
    matches = [row for row in rows if row['Name'] == config['name']]
    if len(matches) > 1:
        raise ValueError('network-name-conflict')
    owned = matches[0] if matches else None
    if owned is not None:
        _verify_owned(owned, config)
    for row in rows:
        options = row.get('Options')
        if options is None:
            options = {}
        if not isinstance(options, dict):
            raise ValueError('network-options')
        ranges = _ipam(row)
        if row is owned:
            continue
        if options.get(BRIDGE_KEY) == config['interface']:
            raise ValueError('network-interface-conflict')
        if any(n.version == 4 and n.overlaps(subnet) for n, _ in ranges):
            raise ValueError('network-subnet-conflict')
    if not isinstance(addresses, list):
        raise ValueError('network-host-inventory')
    for row in addresses:
        if (not isinstance(row, dict) or not isinstance(row.get('ifname'), str)
                or not isinstance(row.get('addr_info'), list)):
            raise ValueError('network-host-inventory')
        expected_interface = row['ifname'] == config['interface']
        if expected_interface and owned is None:
            raise ValueError('network-interface-conflict')
        for item in row['addr_info']:
            try:
                if not isinstance(item, dict):
                    raise ValueError()
                if item.get('family') != 'inet':
                    continue
                if not isinstance(item.get('local'), str) or type(item.get('prefixlen')) is not int:
                    raise ValueError()
                interface = ipaddress.IPv4Interface(f"{item['local']}/{item['prefixlen']}")
            except (ValueError, TypeError):
                raise ValueError('network-host-inventory') from None
            if expected_interface:
                if str(interface) != config['gateway'] + '/' + str(subnet.prefixlen):
                    raise ValueError('network-interface-conflict')
            elif interface.network.overlaps(subnet):
                raise ValueError('network-host-subnet-conflict')
    return owned


def ensure(settings, run=subprocess.run):
    """Validate before mutation, create at most one network, then verify Docker."""
    if (not isinstance(settings, dict) or not isinstance(settings.get('host_lock'), dict)
            or settings['host_lock'].get('docker_mode') != 'explicit'):
        raise ValueError('network-mode')
    lock = settings['host_lock']
    if 'proxy_network' in lock and lock['proxy_network'] is None and settings.get('shared_gateway') is False:
        return {'ready': True, 'created': False, 'network': None}
    config = validate_network_config(lock.get('proxy_network'))
    rows = _inventory(run)
    addresses = _json(_command(run, ['/usr/sbin/ip', '-j', '-4', 'address', 'show']))
    created = _conflicts(rows, addresses, config) is None
    if created:
        _command(run, ['/usr/bin/docker', 'network', 'create', '--driver', 'bridge', '--internal',
            '--ipv6=false', '--subnet', config['subnet'], '--gateway', config['gateway'],
            '--opt', BRIDGE_KEY + '=' + config['interface'], '--opt', MTU_KEY + '=' + str(config['mtu']),
            '--label', OWNER_KEY + '=' + OWNER_VALUE, config['name']])
        # Do not trust create's output or silently repair a partial/racing object.
        rows = _inventory(run)
        addresses = _json(_command(run, ['/usr/sbin/ip', '-j', '-4', 'address', 'show']))
        if _conflicts(rows, addresses, config) is None:
            raise ValueError('network-not-created')
    return {'ready': True, 'created': created, 'network': config}


def load_config(path):
    """Read a root-owned leaf, then validate ancestors using only the '/' exception."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('network-config-path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, encoding='utf-8') as stream:
        validate_leaf(os.fstat(stream.fileno()))
        text = stream.read(1048577)
        if len(text) > 1048576:
            raise ValueError('network-config-size')
        value = _json(text)
    owner = value.get('allow_root_owner_uid', 0) if isinstance(value, dict) else None
    if type(owner) is not int or owner not in (0, os.stat('/').st_uid):
        raise ValueError('network-config-owner')
    trusted_path(path, owner)
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['ensure'])
    parser.add_argument('--config', required=True)
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise ValueError('root-required')
        print(json.dumps(ensure(load_config(args.config)), sort_keys=True))
        return 0
    except (GuardError, OSError, ValueError, RuntimeError, TypeError, KeyError):
        print('docker-network: denied', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
