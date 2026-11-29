# Configuration

The minimal v2 document is `{"schema_version":2,"backend":"direct"}`. Create it with `tproxy init --backend direct` or inspect the checked-in examples. Initialization uses mode `0600` and refuses to overwrite an existing file.

| Field | Accepted values |
| --- | --- |
| `schema_version` | Integer `2` |
| `backend` | `direct` generates a freedom outbound. `xray` requires an absolute `source_config` for offline render |
| `capture.scope` | `all` (default) or `canary` for traffic from `capture.canary_uid` |
| `capture.mark`, `capture.bypass_mark`, `capture.tproxy_mark`, `capture.dns_ct_mark` | Four distinct unsigned nonzero 32-bit marks. Accept integers or hexadecimal strings |
| `capture.tproxy_port`, `capture.divert_port`, `dns.port` | Distinct listener ports from 1 through 65535 |
| `capture.canary_uid`, `capture.exclude_uid`, `capture.exclude_gid` | Nonzero numeric IDs. The latter two identify the v2 diversion exemptions |
| `capture.lease_seconds` | 15 through 3600 seconds, default 45 |
| `capture.route_table`, `capture.rule_priority` | Policy routing table (1 through 4294967295 except 253 to 255) and rule priority (1 through 32765), both default 10601 |
| `dns.internal_resolvers`, `dns.lease_resolvers` | Each contains 1 to 16 distinct RFC 1918 IPv4 addresses. Their sets must match exactly |
| `dns.mode` | `relay` (default) forwards queries unchanged to the authorized resolver. `split` answers `local_domains`, bootstrap names, outbound peers and direct-routing domains from the internal resolvers and the rest through DoH at `public_resolver`. `fake` also hands out `fake_pool` addresses for routed names so the core can always recover the name |
| `dns.fallback` | `drop` (default) discards authorized DNS queries while the core's DNS lease is expired; `direct` sends them to the original resolver |
| `dns.public_resolver` | Global IPv4 address of a DoH resolver at `https://ADDRESS/dns-query`, reached through the first outbound. `split` and `fake` only |
| `dns.local_domains`, `dns.bootstrap_domains` | `domain:` or `full:` selectors answered by the internal resolvers. `local_domains` needs at least one entry. `split` and `fake` only |
| `dns.sources` | Up to 8 extra local source addresses allowed to query the core besides `127.0.0.1`. Include the host's own source address toward the internal resolvers: diverted system queries keep it. `split` and `fake` only |
| `dns.fake_pool`, `dns.search_suffixes` | A /16 to /24 inside `198.18.0.0/15`, and up to 8 resolver search suffixes whose expansions of other names stay with the internal resolvers. `fake` only |
| `dns.lease_probes`, `dns.health_probes` | Up to 8 objects with `name`, optional `transport` (`udp` or `tcp`) and `expect`: `fake` (one pool address, `fake` mode) or an IPv4 network that every answer must fall in. Lease probes gate the DNS diversion; health probes are reported only |
| `gateway.destinations` | 1 to 64 distinct objects with an RFC 1918 IPv4 `address` and TCP `port`. Port 53 is reserved for DNS |
| `checks.local` | Up to 8 distinct HTTP(S) URLs on `localhost` or a loopback address, without credentials, query or fragment. Repeated local failures withdraw capture |
| `checks.public` | Up to 4 distinct HTTP(S) URLs without credentials, query or fragment. Failures are logged and never withdraw capture |
| `expect.hostname` | Host name that must match the machine before `tproxy up` starts a trial. Cleanup and `tproxy off` ignore it |
| `expect.allow_container` | Defaults to `false`. Set to `true` only for a named container whose network namespace is dedicated to the deployment. Requires a matching `expect.hostname`. |
| `logging.enabled` | Defaults to `false`. Set to `true` to start host firewall verdict sampling and core error categorization with capture. Each scope retains up to 14 days or 32 MiB of metadata. |
| `exclusions.networks`, `exclusions.hosts` | Up to 64 canonical IPv4 CIDRs and 32 host names left uncaptured in addition to the built-in private and special ranges. Host names are resolved to IPv4 just before activation; a failed lookup refuses activation and leaves the network unchanged |
| `listeners.socks` | Optional private SOCKS listener (`address` in 10/8, 100.64/10, 169.254/16, 172.16/12 or 192.168/16, and a distinct `port`) served by the core |
| `listeners.preserve_source_inbounds` | `xray` backend only. Keeps the source configuration's HTTP and SOCKS inbounds in the core next to the transparent listener |
| `audit.expected_exit_ip`, `audit.trace_url` | Global IPv4 address that captured traffic should leave from, and an HTTPS URL returning an `ip=ADDRESS` line. The capture supervisor samples the endpoint every minute and records the result in `audit.json`. |
| `policy_update_file` | `xray` backend only. Absolute path of a root-owned `0600` maintenance record written by `tproxy maintenance` |

Split and fake modes reference `geoip:private` and need the Xray geo assets. The core runs as `capture.exclude_uid`/`capture.exclude_gid` with only `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`, reading its configuration from standard input so the rendered file stays root-only. The DNS diversion exempts that identity, so the core's own lookups for a recovered FakeDNS name reach the real resolver. Choose IDs that no other process uses. The validator rejects unknown fields and fields that the selected DNS mode does not use. The defaults and complete synthetic inputs are available in the repository. [Defaults](core/config.py) · [Direct](examples/device.v2.minimal.json) · [Host DNS](examples/device.v2.host-dns.json) · [Gateway](examples/device.v2.gateway.json)

The default marks, listener ports and policy routing identifiers match the legacy deployment on purpose, so its components can be replaced one at a time. The trial preflight refuses to start while any of those resources is still in use. The bundled egress gate accepts traffic carrying `capture.mark`, `capture.bypass_mark` and `capture.tproxy_mark` only at their defaults; when `/etc/transparent-proxy/settings.json` exists, `tproxy up` refuses other values for these three marks.

## Backend sources and maintenance

With `backend: xray`, `source_config` names the operator's Xray configuration. It must be a root-owned `0600` file; it holds node credentials and never enters the repository. The trial renders the runtime from it, adds the transparent listener and marks every outbound. A changed source or device withdraws capture.

To switch the source during capture, set `policy_update_file` and run `tproxy maintenance --allow NEW_SOURCE_SHA256 --seconds 120`. Replace the source atomically and restart `tproxy-core.service` within the window. The core checks the capture transaction and requires the window to cover both the prepared source hash and the replacement hash. To roll back, restore the original source and restart the core while those hashes are still authorized. After the window closes, normal listener, source and local health checks govern the capture lease. Verify the real traffic paths after each restart.

## Durable startup, egress gate and Docker network

`tproxy up` and `tproxy commit` last for the current boot. To start capture at every boot, run `tproxy enable` while a committed trial of the installed device is running. It pins that device's SHA-256 in `/etc/transparent-proxy/durable.json`, records the intent in `lifecycle.json` and enables `tproxy-boot.service`, `tproxy-gate.service` and `tproxy-network.service`. At startup the boot service's pre-start step authorizes the new boot, PID 1 and network namespace. Capture starts only if the installed device still matches the approved digest. After editing a device, run a fresh trial and enable it again. `tproxy disable` turns the intent off. `tproxy off` stops capture and also turns the intent off. `tproxy uninstall` refuses while durable capture is enabled.

`tproxy-gate.service` runs before Docker. With durable capture enabled it applies the full egress lock from `/etc/transparent-proxy/settings.json`; with it disabled it keeps only the protected-network lock of explicit Docker mode, or nothing. The lock outlives the unit, and reapplying it replaces the table in one transaction. The installed Docker drop-in only orders Docker after the gate; a site that must not start Docker without the lock adds its own drop-in with `Requires=tproxy-gate.service`.

In explicit Docker mode (`host_lock.docker_mode: explicit`), `tproxy-network.service` creates or verifies the owned internal Docker network described by `host_lock.proxy_network` before the core starts, so explicit listeners on its gateway address can bind.

## Inputs and outputs

`--config` selects the device. The installed default is `/etc/transparent-proxy/device.json`. `render --source FILE` selects an alternative source for an external-source or v1 render. `render --format nft` emits nft text, `--format backend` emits canonical JSON and the default emits a JSON object with both.

`render --diff FILE` compares the exact output bytes of the selected format to a saved render, prints hashes and returns zero on equality. Save both sides in the same format and keep file permissions private for renders using external sources. Live commands require the installed configuration and root prefix. [Migration](docs/migration.md)

`init --from V2_DEVICE` registers a prepared and validated v2 device instead of the minimal one. `migrate-config --from V1_DEVICE` prints a v2 draft and a report that classifies every legacy key. It writes nothing unless `--write NEW_FILE` names a file that does not exist yet; the new file uses mode `0600` and symlinked targets or parent directories are refused.
