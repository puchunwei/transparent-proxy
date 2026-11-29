# Compatibility and review

This checkout targets Linux IPv4. The macOS implementation is planned.

On 2026-11-29 with Python 3.11.13, the public suites passed 251 base and adapter tests, 27 compatibility tests and 118 public review tests (396 total, zero skips, exit code 0 per run) under umask `0002` and `0022`, and again with the private wordlist under `0002`. After the temporary-prefix install, initialization, ordinary uninstall and purge, the prefix contained 0 files, 0 symbolic links and 0 directories. The installed CLI ran `migrate-config`.

| Check | Evidence and scope |
| --- | --- |
| Original suites | Five suites cover the Linux adapters and the legacy runtime using synthetic inputs. |
| Compatibility suite | Covers default and explicit paths, startup authorization, ownership, refusal and recovery reporting. |
| Public CLI and schema | Synthetic direct and external-source rendering, separate DNS lease authorization, parameter overrides, health checks, expected host name, legacy device migration and invalid input. |
| Installer | Temporary-prefix installation, invocation of the installed CLI, idempotency, integrity checks, ordinary uninstall and registered configuration purge. |
| Transaction | Local tests simulate the service manager and kernel. They check timer arming, capture identity, expiry, commit, off and rollback after an error. |
| Private v1 parity | Passed on 2026-11-29 in the operator's private environment for this checkout: source, backend and nft hashes and the structural assertions matched the reference. |
| Real-kernel v2 capture | Passed on 2026-11-29 in unprivileged namespaces on Linux 5.10, nftables 1.0.4, iproute2 6.2.0 and Xray 26.4.25 for the default and a custom identifier set: TCP and UDP capture, original UDP peer, private destinations untouched, lease expiry and renewal, exact cleanup. Split host DNS with `drop` and `direct` fallback: real lease checks, diversion of system DNS to the core, local names answered, unleased behavior and DNS table removal. In a mapped user namespace: the core as `exclude_uid`/`exclude_gid` with `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE` only, FakeDNS end to end, host-name exclusion, the xray backend through a SOCKS proxy outbound, a preserved SOCKS inbound, and the bundled egress lock in front of a running capture: core proxy traffic admitted, native traffic that bypasses capture dropped, and reapplying the lock replacing its table in one transaction. Host policy rules, routes, links, nft tables, mounts and `/etc/resolv.conf` were unchanged. Host policy rules, routes, links and nft tables were unchanged. |
| Durable startup and gate policy | Unit-tested with synthetic inputs: enable only from a committed trial of the installed device, device pinning, startup refusal after an edited device, gate mode by durable intent and Docker mode, and the explicit network only in explicit mode. Boot ordering on a real host is pending with the VM check below. |
| Live replacement of a legacy deployment | On 2026-11-29 one Linux 5.10 container host moved from the legacy deployment to this tree with the xray backend, FakeDNS host DNS, explicit listeners, host-name exclusions, audit and the bundled egress gate. Without a reboot: the running backend matched the legacy renderer for DNS, FakeDNS, inbounds and routing; capture, DNS lease, explicit HTTP and SOCKS listeners, local services, the expected exit address, the egress lock and inbound connections to local services all worked; committed trials ignored their expiry timers. The capture table omits the legacy `sport @server_ports` exemption and the DNS table omits drop rules for retired FakeDNS pools. Durable startup after a reboot is still pending. |
| Ubuntu 22.04/24.04 and packet path | Pending on a disposable IPv4 VM with systemd, Xray and console access. Verify systemd ordering, connectivity during trial, timer delivery and restoration after off. |

Use [Testing](../TESTING.md) to reproduce the local checks. The [VM procedure](quickstart.md) describes the independent live test. An authorized VM tester should record the distribution, kernel, systemd and Xray versions, prior rules, routes, test traffic and final inventories.

## Review scope

The [candidate file inventory](public-files.txt) is the list of files intended for the first commit. The public-tree test compares it with Git's candidate names before opening any file. The manifest in the installer separately lists the smaller installed runtime. The legacy Python package supplies runtime functions used by the worker.

The v1 resolver and fixed-domain authorization inputs come from the operator. Validate them independently of the proposed device. The public trial implementation accepts the v2 direct IPv4 host profile. DNS diversion, gateway destinations and externally supplied backend configurations currently support offline rendering. Future deployment decisions require the private render comparison and VM observations above.
