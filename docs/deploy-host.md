# Deploy host DNS and transparent proxy

This example routes a Linux host's eligible IPv4 TCP and UDP connections through an operator-provided Xray configuration. It also relays the host's UDP and TCP DNS requests destined for a designated private resolver. The core listens on loopback. Applications running in the host network namespace use the same path. Forwarded LAN traffic and containers with their own network namespaces require a separate deployment or an explicitly configured client proxy.

## Prepare your host

Use a Linux VM with systemd, IPv4 TPROXY, policy routing, Python 3.10+, Xray and its required assets, nftables, iproute2, util-linux (`setpriv`), curl, and dig for the checks below. Keep console access for the initial trial. Pick unused numeric UID and GID values for the core, an available listener port, and the private DNS resolver your host actually uses. Confirm the resolver is reachable from the host. The runtime refuses an IPv6 default route. See the [configuration reference](../CONFIGURATION.md) for supported capture scopes, marks, bypasses and DNS modes.

Run the following as root from a trusted checkout on a fresh host. Keep the operator configuration outside the public repository. Replace `/secure/operator/xray-source.json` with your own valid Xray client configuration containing its outbounds, routing rules and any upstream credentials.

```sh
umask 077
T=/usr/local/bin/tproxy
./install.sh --dry-run
./install.sh
systemctl daemon-reload
install -d -m 700 /root/tproxy-site
install -d -m 755 /etc/transparent-proxy
install -m 600 -o root -g root /secure/operator/xray-source.json /etc/transparent-proxy/xray-source.json
install -m 600 examples/device.v2.private-host.json /root/tproxy-site/device.v2.json
```

Edit the private copy. Set `expect.hostname` to the output of `uname -n`, choose the core UID/GID, and replace both example resolver addresses with the actual RFC 1918 resolver address. A host using a local stub needs to send upstream DNS to that resolver. Set the source configuration's default outbound to the upstream you want to use and review its direct routes. The [synthetic device](../examples/device.v2.private-host.json) enables DNS relay. Use `split` for separate local and public resolvers or `fake` for address-pool answers and name recovery. Those modes also need host-specific fields. [DNS fields](../CONFIGURATION.md)

```sh
"$T" init --from /root/tproxy-site/device.v2.json
"$T" doctor
"$T" render --format nft > /root/tproxy-site/preview.nft
```

This example leaves the optional egress gate unconfigured. If capture stops, ordinary host routing can resume. Sites requiring fail-closed egress must supply and test their own gate settings, including allowances for their actual upstream. The DNS `fallback` setting controls queries to the designated resolver during a DNS lease failure. [Gate behavior](../CONFIGURATION.md)

## Verify the trial

Set these values in the same root shell. Use a hostname that your resolver should answer and an HTTPS trace endpoint you approve which returns a line of the form `ip=ADDRESS`. Use the public IPv4 address that your upstream is expected to report. Test every trace endpoint required by your site. These probes need no token and send no model requests.

```sh
RESOLVER=10.23.0.53
DNS_NAME=service.example.test
TRACE_URL=https://trace.example.test/cdn-cgi/trace
EXPECTED_EXIT=203.0.113.10
ip -4 rule show > /root/tproxy-site/rules.before
nft list tables > /root/tproxy-site/tables.before
dig +time=3 +tries=1 @"$RESOLVER" "$DNS_NAME" A
"$T" up --trial 10m
systemctl is-active tproxy.service
systemctl is-active tproxy-core.service
"$T" observe
journalctl -b -u tproxy.service -n 30 --no-pager
dig +time=3 +tries=1 @"$RESOLVER" "$DNS_NAME" A
dig +tcp +time=3 +tries=1 @"$RESOLVER" "$DNS_NAME" A
getent ahostsv4 "$DNS_NAME"
curl -q -4fsS --noproxy '*' --max-time 15 "$TRACE_URL" |
  grep -Fx "ip=$EXPECTED_EXIT"
```

Compare DNS answers with the records expected by your site, confirm the current DNS journal shows `enabled`, and repeat the site's application and UDP checks. A matching IP validates that specific HTTP request. If any required check fails, run `"$T" off` and verify original connectivity. To rehearse recovery, leave the first trial uncommitted and verify the original routes, nft table names, DNS and service behavior after the timer expires.

## Enable and verify startup

Start a fresh trial after a rollback. Repeat your checks and issue the following from a verified connection while the trial is active.

```sh
"$T" commit
"$T" enable
systemctl is-enabled tproxy-boot.service
systemctl is-enabled tproxy-gate.service
```

Schedule a reboot with console access and your site's recovery procedure ready. After reconnecting, check the five installed services individually with `systemctl is-active`. They are `tproxy-gate`, `tproxy-network`, `tproxy-core`, `tproxy-boot` and `tproxy`. Read `journalctl -b -u tproxy-boot.service` for bootstrap authorization. Repeat the DNS, egress, UDP and application checks above to validate this boot. The installed program verifies the device digest, PID 1 and namespace identity. It refuses startup on conflicting authorization or leftover resources.

To opt into event sampling, add `"logging": {"enabled": true}` when preparing the device. A child of the capture supervisor records sampled host firewall verdict metadata and core error categories under `/var/lib/transparent-proxy/events`. Inspect the host and proxy status timestamps. For periodic egress checks, configure your own `audit.trace_url` and `audit.expected_exit_ip`.

For each configured feature, inspect `dns-lease.json`, `dns-health.json`, `logging.json` or `audit.json` in `/var/lib/transparent-proxy`. Check that `generation` matches the current `tproxy observe` generation, `ok` is true, and `at` is fresh. DNS leases expire in seven seconds. The logger checks its workers every second. DNS health and egress audit run about once a minute. Confirm the redirect, DNS answers and egress with real traffic.

## Upgrade in place

Releases are published on GitHub as `transparent-proxy-VERSION.tar.gz` with a `.sha256` file. To install them, register the repository, and optionally the site's acceptance command, in `/etc/transparent-proxy/upgrade.json` (root-owned, mode 0600):

```json
{"repository": "OWNER/transparent-proxy", "check": ["/root/tproxy-site/acceptance.sh"], "check_timeout": 900}
```

```sh
"$T" upgrade --dry-run           # files that would change
"$T" upgrade                     # latest stable release
"$T" upgrade --version v0.3.0    # a specific release, also a prerelease or an older one
"$T" upgrade --from /path/repo   # a local checkout (development or when GitHub is unreachable)
"$T" upgrade --status
```

The archive's SHA-256 must match the published checksum, and only regular files and directories are unpacked, into `/var/lib/transparent-proxy/downloads/`. A failed download changes nothing. A running trial is refused; durable capture or stopped capture can be upgraded.

The upgrade runs in a transient `tproxy-upgrade-ID.service`, so a closed terminal does not interrupt it. It stops only the capture services, replaces the files, reloads systemd and starts capture through the durable startup path. The egress gate, the Docker network service and Docker stay up; the gate's rules are reapplied in one transaction when they change. Capture, the DNS lease, the configured listeners, a fresh egress audit sample and services that stay up without restarting for 15 seconds must all pass, followed by the configured `check` (run as root, output discarded, `TPROXY_RELEASE` holds the new release digest and `TPROXY_UPGRADE_DIR` the upgrade's private directory). `--check COMMAND` replaces it for one run and `--no-site-check` skips it, which the result records. Any failure, or a stop request, restores the previous files and restarts the previous capture. During the switch the host has no transparent capture for a few seconds and the gate keeps blocking native traffic. Records are kept under `/var/lib/transparent-proxy/upgrades/` and name the release or checkout installed. If the host restarts during an upgrade, run `"$T" upgrade --recover` to restore the previous release.

Maintainers publish by setting `version` in `pyproject.toml`, committing to `main` and pushing a `vX.Y.Z` tag (`vX.Y.Z-rc1` for a prerelease). The release workflow refuses a tag that is not on `main` or does not match the version, runs the public suites, builds with `scripts/build-release.py` and creates the release.

To retire capture and its durable intent, run `"$T" off`, verify original connectivity, then `"$T" uninstall --dry-run`. The normal uninstall preserves private configuration. Redistribute the public project with its [MIT license](../LICENSE) and keep your credentials, real device, renders, audit records and operational logs in your own private storage.
### Upgrading to the five-unit layout

Install and verify v0.2.3 first when upgrading from v0.2.2 or earlier. This bridge keeps all twelve unit definitions. The installed manager handles the next upgrade and can retire the seven old helpers. Before stopping capture, it verifies the installed files and records each helper's active state, timer state and persistent or runtime dependency links. A locally overridden unit requires operator review.

Configure the site acceptance command before migration. It receives the digest of the installed candidate or restored release in `TPROXY_RELEASE` and the phase start time in `TPROXY_ACCEPTANCE_SINCE`. Store evidence under `TPROXY_UPGRADE_DIR`. Each rollback attempt gets its own directory. A failed check on the restored release produces `rollback_failed`.
