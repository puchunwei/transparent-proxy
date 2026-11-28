# Quickstart

## Render locally

Use an ordinary account in the checkout. These commands operate on synthetic examples.

```sh
python3 cli.py render --config examples/device.v2.minimal.json --format nft
python3 cli.py render --config examples/device.v2.host-dns.json --format backend
```

## Run a disposable VM trial

Use an IPv4-only Linux VM, its hypervisor console and a second terminal for connectivity checks. Install Python 3.10+, Xray, nftables, iproute2, curl and systemd. The VM needs kernel support for IPv4 TPROXY and policy routing. Use a root shell in the VM for the remaining commands.

```sh
./install.sh --dry-run
./install.sh
systemctl daemon-reload
tproxy init --backend direct
tproxy doctor
tproxy render --format nft
```

Set `PROBE_URL` to an HTTPS endpoint you control that is reachable over IPv4. Compare its response before and during capture. Keep the console open.

```sh
curl -4 --noproxy '*' --fail --max-time 10 "$PROBE_URL"
tproxy up --trial 5m
curl -4 --noproxy '*' --fail --max-time 10 "$PROBE_URL"
```

Leave the first trial uncommitted to exercise the rollback timer. After five minutes, check service state, connectivity and the route and nft inventory against your initial snapshot. For a second trial, `tproxy commit` keeps the verified capture active for the current boot. End a trial early or stop committed capture with `tproxy off`.

```sh
tproxy off
curl -4 --noproxy '*' --fail --max-time 10 "$PROBE_URL"
tproxy uninstall --dry-run
```

To remove installed code and units, run `tproxy uninstall` and reload the systemd manager. To remove the registered, unchanged device as well, choose `tproxy uninstall --purge` at uninstall time. [Troubleshooting](troubleshooting.md)
