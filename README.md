# transparent-proxy · Linux implemented, macOS planned

Capture eligible IPv4 TCP and UDP connections from a Linux host, and optionally divert its DNS queries to a local Xray core. Use the direct profile to test capture with the host's usual egress, or supply a private Xray configuration to route traffic through your own upstream. [Deploy DNS and proxy on your host](docs/deploy-host.md)

From a checkout with Python 3.10 or newer, preview the synthetic example as an ordinary user:

```sh
python3 cli.py render --config examples/device.v2.minimal.json --format nft
python3 cli.py render --config examples/device.v2.minimal.json --format backend
```

| Profile | Offline render | Live trial |
| --- | --- | --- |
| v2 direct IPv4 host capture | Yes | Linux host with systemd and Xray |
| v2 host DNS in `relay`, `split` or `fake` mode | Yes | The capture supervisor renews the lease and reports DNS health |
| v2 external Xray source with explicit listeners, exclusions, audit and maintenance | Yes | Same, with the source as a root-owned private file |
| v2 gateway destinations | Yes | Rejected at preflight |
| v1 device | Compatibility render using independent operator settings | Separate legacy deployment |

`tproxy migrate-config --from V1_DEVICE` prints a v2 draft and lists which legacy keys the public runtime can already execute and which capability areas are still missing. It writes nothing by default.

For a new deployment, use `./install.sh` on a disposable VM with console access and supply a trusted Xray executable separately. The installer includes five permanent systemd services for the egress gate, Docker network, backend, boot and capture, plus a Docker ordering drop-in. The capture supervisor also runs configured DNS, egress checks and traffic logging. The retained `install.py` describes the legacy installation layout. Both installers target the same library directory, so use a clean VM for migration. [Migration](docs/migration.md) Upgrade an installed host to a published release with `tproxy upgrade`, which rolls back automatically if the new release does not come up healthy. [Upgrade](docs/deploy-host.md#upgrade-in-place)

The default trial lasts ten minutes. To keep it for the current boot, verify connectivity and run `tproxy commit`; `tproxy enable` then starts the verified device at every boot. Run `tproxy off` to remove owned capture resources. [Quickstart](docs/quickstart.md) · [Compatibility record](docs/compatibility.md)

[Configuration](CONFIGURATION.md) · [Design](DESIGN.md) · [Testing](TESTING.md) · [Security](SECURITY.md) · [Troubleshooting](docs/troubleshooting.md) · [Migration](docs/migration.md)
