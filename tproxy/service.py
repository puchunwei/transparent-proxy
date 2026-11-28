"""Managed service descriptions; filenames and public service names are stable across machines."""
import json
import pathlib
import sys
from .config import Error

MARKER = '# Managed by linux-transparent-proxy v1\n'
NAMES = ['transparent-proxy','transparent-proxy-xray','transparent-proxy-observe']


def quote(value):
    return json.dumps(str(value).replace('%','%%').replace('$','$$'),ensure_ascii=False)


def units(config_path, config):
    launcher='/usr/local/lib/transparent-proxy/cli.py'
    command = quote(config['python_binary'])+' '+quote(launcher)+' --config '+quote(config_path)+' '
    units = {}
    units['transparent-proxy'] = MARKER+f'''[Unit]
Description=Local IPv4 transparent proxy with fail-open lease
Requires=transparent-proxy-xray.service
BindsTo=transparent-proxy-xray.service
After=transparent-proxy-xray.service
[Service]
Type=notify
NotifyAccess=main
UMask=0077
ExecStart={command}run
ExecStopPost={command}cleanup
Restart=no
TimeoutStartSec=30
TimeoutStopSec=30
[Install]
WantedBy=multi-user.target
'''
    units['transparent-proxy-xray'] = MARKER+f'''[Unit]
Description=Independent Xray backend for transparent proxy
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
UMask=0077
ExecStartPre={command}prepare
ExecStart={quote(config['xray_binary'])} run -config {quote(pathlib.Path(config['state_dir'])/'runtime.json')}
Environment={json.dumps("XRAY_LOCATION_ASSET="+config["asset_dir"].replace("%","%%"),ensure_ascii=False)}
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
'''
    units['transparent-proxy-observe'] = MARKER+f'''[Unit]
Description=Bounded local traffic metadata observation
After=network-online.target
[Service]
Type=simple
UMask=0077
ExecStart={command}observe-run
ExecStopPost={command}observe-cleanup
Restart=no
RuntimeMaxSec=87000
TimeoutStopSec=30
'''
    return units
