# transparent-proxy · Linux implemented, macOS planned

Preview Linux IPv4 traffic capture rules and the matching Xray configuration before starting a timed trial. The live profile captures eligible host TCP and UDP connections and forwards them through a local **direct** Xray outbound. A direct trial keeps the host's normal egress address.

From a checkout with Python 3.10 or newer, preview the synthetic example as an ordinary user:

```sh
python3 cli.py render --config examples/device.v2.minimal.json --format nft
python3 cli.py render --config examples/device.v2.minimal.json --format backend
```

| Profile | Offline render | Live trial |
| --- | --- | --- |
| v2 direct IPv4 host capture | Yes | Linux host with systemd and Xray |
| v2 host DNS in `relay`, `split` or `fake` mode | Yes | Same, plus the lease and health units |
| v2 external Xray source with explicit listeners, exclusions, audit and maintenance | Yes | Same, with the source as a root-owned private file |
| v2 gateway destinations | Yes | Rejected at preflight |
| v1 device | Compatibility render using independent operator settings | Separate legacy deployment |

`tproxy migrate-config --from V1_DEVICE` prints a v2 draft and lists which legacy keys the public runtime can already execute and which capability areas are still missing. It writes nothing by default.

For a new deployment, use `./install.sh` on a disposable VM with console access and supply a trusted Xray executable separately. The installer provides the host/direct IPv4 runtime, seven guard modules and eleven systemd units and a Docker ordering drop-in: capture, backend, observation, egress gate, startup authorization and durable startup, Docker explicit network, the host DNS lease with its health service and timer, and the egress audit. Gateway and backend binaries require separate provisioning. The retained `install.py` describes the legacy installation layout. Both installers target the same library directory, so use a clean VM for migration. [Migration](docs/migration.md)

The default trial lasts ten minutes. To keep it for the current boot, verify connectivity and run `tproxy commit`; `tproxy enable` then starts the verified device at every boot. Run `tproxy off` to remove owned capture resources. [Quickstart](docs/quickstart.md) · [Compatibility record](docs/compatibility.md)

[Configuration](CONFIGURATION.md) · [Design](DESIGN.md) · [Testing](TESTING.md) · [Security](SECURITY.md) · [Troubleshooting](docs/troubleshooting.md) · [Migration](docs/migration.md)
