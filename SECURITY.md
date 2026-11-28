# Security

## Deployment boundaries

Use root-controlled binaries, installation directories and a private installed device. Preflight checks for existing systemd services, route or mark collisions, the capture table and an occupied listener. The worker rejects an IPv6 default route outside capture coverage. Start trials in a disposable IPv4 Linux VM with independent console access.

An active lease gates host capture. If renewal stops, eligible traffic can resume using ordinary host routing after lease expiry. Treat egress restrictions, container protection and site-specific firewall controls as separate deployment responsibilities. [Design](DESIGN.md)

## Data handling

A backend render can contain node details or credentials from the selected external source. Use a private output directory, set `umask 077` and share only synthetic examples or hashes. Keep live device files, source configs, parity references and operational logs outside the checkout and outside public CI.

Only trusted operators should supply v1 authorization values. Use a clean, ordinary-user environment for offline compatibility checks. A privilege-transition invocation ignores the inherited profile. [Migration](docs/migration.md)

## Ownership and recovery

Stop an active trial with `tproxy off`. The runtime checks the boot ID, network namespace, nft owner and policy-route parameters before cleanup. On a mismatch preserve the ownership ledger for inspection from the VM console. Uninstall verifies each recorded file against the manifest and normally preserves the initialized device. [Troubleshooting](docs/troubleshooting.md)
