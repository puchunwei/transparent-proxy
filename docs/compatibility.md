# Compatibility and review

This checkout targets Linux IPv4. The macOS implementation is planned.

On 2026-11-28 with Python 3.11.13, all four public test runs passed: 251 base and adapter tests, 27 compatibility tests and 58 public review tests (336 total, zero skips, exit code 0 per run). Each umask (`0002` and `0022`) was tested both with and without the private wordlist. After the temporary-prefix install and uninstall round trip, purge left 0 files, 0 symbolic links and 0 directories.

| Check | Evidence and scope |
| --- | --- |
| Original suites | Five suites cover the Linux adapters and the legacy runtime using synthetic inputs. |
| Compatibility suite | Covers default and explicit paths, startup authorization, ownership, refusal and recovery reporting. |
| Public CLI and schema | Synthetic direct and external-source rendering, separate DNS lease authorization, parameter overrides and invalid input. |
| Installer | Temporary-prefix installation, invocation of the installed CLI, idempotency, integrity checks, ordinary uninstall and registered configuration purge. |
| Transaction | Local tests simulate the service manager and kernel. They check timer arming, capture identity, expiry, commit, off and rollback after an error. |
| Private v1 parity | Pending for the current checkout. The operator must compare the original source, backend and nft hashes and the structural assertions. |
| Ubuntu 22.04/24.04 and packet path | Pending on a disposable IPv4 VM with systemd, Xray and console access. Verify capture, connectivity during trial, timer delivery and restoration after off. |

Use [Testing](../TESTING.md) to reproduce the local checks. The [VM procedure](quickstart.md) describes the independent live test. An authorized VM tester should record the distribution, kernel, systemd and Xray versions, prior rules, routes, test traffic and final inventories.

## Review scope

The [candidate file inventory](public-files.txt) is the list of files intended for the first commit. The public-tree test compares it with Git's candidate names before opening any file. The manifest in the installer separately lists the smaller installed runtime. The legacy Python package supplies runtime functions used by the worker.

The v1 resolver and fixed-domain authorization inputs come from the operator. Validate them independently of the proposed device. The public trial implementation accepts the v2 direct IPv4 host profile. DNS diversion, gateway destinations and externally supplied backend configurations currently support offline rendering. Future deployment decisions require the private render comparison and VM observations above.
