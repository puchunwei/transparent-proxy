# Migration

The public renderer supports legacy device JSON and an explicitly versioned v2 schema. Keep the original device, its backend source and render references in an access-controlled operator directory. Give the offline renderer read access to those approved inputs.

## Check a v1 render

Set `TPROXY_V1_RESOLVER` to the authoritative IPv4 resolver recorded by the deployment's lease configuration. The unified nft renderer requires the device's resolver list to equal this single address. Fixed-domain mappings and the legacy DNS handler also require the operator-provided `TPROXY_V1_SUFFIX`. For fixed mappings the renderer derives exact approved names under that suffix. A plain unified DNS mode can run without a suffix.

Run the comparison as an ordinary user. Set `V1_DEVICE` and `REFERENCE_NFT` to the approved file paths outside the checkout.

```sh
python3 cli.py render --config "$V1_DEVICE" --format nft --diff "$REFERENCE_NFT"
```

Compare the backend with `--format backend` and the corresponding exact-byte reference. Record the hashes and exit status. Use the four private parity assertions for release verification. [Testing](../TESTING.md)

## Introduce v2

Start with `examples/device.v2.minimal.json`. Set the capture parameters explicitly where the deployment requires a different port, mark or scope. For an offline external-source render, select `backend: xray` and provide `source_config`. For DNS, document the approved lease allowlist independently and compare it with the proposed resolver set.

Validate the offline output and use a fresh VM for live direct IPv4 trials. [Quickstart](quickstart.md)

## Convert a v1 device

`tproxy migrate-config --from V1_DEVICE` reads a legacy host device and prints a v2 draft together with a report. Every legacy key receives exactly one status, and unknown keys are reported instead of being dropped:

| Status | Meaning |
| --- | --- |
| `mapped` | Copied to the named v2 field, which the public runtime executes |
| `equivalent` | No v2 field is needed because the public runtime already behaves the same way |
| `layout` | Fixed by the public installation; the note names any operator action, such as placing Xray on the search path |
| `informational` | Descriptive only, without runtime behavior |
| `deferred` | The public runtime cannot execute it yet; `area` names the missing capability |
| `unsupported` | The value cannot be expressed in v2 as written |
| `unknown` | Not recognized; review it before relying on the draft |

The draft only contains fields that the public runtime executes: the backend source, `checks.local`, `checks.public`, `expect.hostname` and, for the unified plain host DNS, a `dns` section in `split` or `fake` mode with `fallback: direct`, which keeps the legacy behavior of sending system DNS to the platform resolver while the core is unhealthy. Other legacy DNS forms are `unsupported`. The legacy lease checked site-specific names; add them as `dns.lease_probes` in the deployment's own device file. It also maps host-name exclusions, the private SOCKS listener, preserved source inbounds, the expected exit address (audited through `public_probe_url`) and policy maintenance, and reports the pinned not-required native UDP baseline as `equivalent`. The legacy `policy_update_file` path belongs to the legacy deployment, so the draft uses `/etc/transparent-proxy/policy-update.json`. The guard's `settings.json` is not converted: copy the `host_lock` section the deployment already uses into `/etc/transparent-proxy/settings.json`. The public `tproxy-gate` uses the same egress lock table, so it can take over a legacy lock in one transaction; the installer refuses to coexist with the legacy gate unit or its Docker drop-in. While any key is `deferred`, the public runtime would behave differently from the legacy deployment, so keep the legacy deployment in service.

The command writes nothing by default. `--write NEW_FILE` creates a new `0600` file and never overwrites an existing one. Keep drafts and reports for a real deployment outside the checkout, next to the deployment's own records.

## Installation boundaries

| Resource | Legacy installer (`install.py`) | Public installer (`install.sh`) |
| --- | --- | --- |
| Launcher | `/usr/local/bin/transparent-proxy` | `/usr/local/bin/tproxy` |
| Configuration | `/etc/transparent-proxy/config.json` by default, operator-selected at installation | `/etc/transparent-proxy/device.json`, created on request by `tproxy init` |
| Runtime units | `transparent-proxy.service`, `transparent-proxy-xray.service`, `transparent-proxy-observe.service` | `tproxy.service` and `tproxy-core.service`. Run `tproxy observe` for a live snapshot. |
| Egress gate | Deployment gate | `tproxy-gate.service` reads `/etc/transparent-proxy/settings.json` created by `tproxy init --gate`. An empty `proxy_ips` list rejects activation. |
| Bootstrap | Deployment bootstrap | The pre-start step of `tproxy-boot.service` reads `/etc/transparent-proxy/lifecycle.json` and manages `/etc/transparent-proxy/activation.json`. |
| Install manifest | `/usr/local/lib/transparent-proxy/installation.json` | `/var/lib/transparent-proxy/install-manifest.json` |
| Library directory | `/usr/local/lib/transparent-proxy` | `/usr/local/lib/transparent-proxy` |

The retained Python installer documents an older layout. Use the shell installer for new deployments. Its preflight rejects a conflicting legacy service, foreign manifest or occupied unmanaged destination. A shared library directory can block installation even when all old services are stopped. Each installer owns its recorded file list. Keep the legacy configuration, code, units and manifest together for recovery.

There is no automatic migration. The public installer leaves the legacy configuration, units and manifest in place. It uses its own manifest, and `tproxy init` creates a new device file only on request. Choose a clean target for an operator-led cutover. Supply Xray as a trusted executable on the worker's search path (`/usr/local/bin`, `/usr/bin`, `/usr/sbin`). The package includes seven guard scripts, eleven units and a Docker ordering drop-in. Gateway and backend binaries require separate provisioning. A pre-release manifest for the older three-unit payload will be rejected because its recorded file set differs.

`tproxy init --gate` seeds an empty upstream list and port zero. Configure verified upstreams before starting the gate. The gate runs once before Docker when both are scheduled. Its failure alone permits Docker startup. A site that requires a hard dependency must supply its own Docker drop-in with `Requires=tproxy-gate.service`. `tproxy init --gate` registers `settings.json` with the installation. Once you add upstreams the file no longer matches its recorded identity: plain uninstall keeps it, and `tproxy uninstall --purge` refuses removal until you review it. Without an existing installation, `init --gate` writes the device and gate files unregistered; a later installation does not adopt them and purge does not remove them.

Bootstrap records a separate durable opt-in. Immediately after `tproxy init --gate`, `prepare` reports `bootstrap: denied` with the internal reason `lifecycle-missing`. In this release no other unit or command reads the bootstrap result, so a failed bootstrap does not stop `tproxy up` or the capture service. On the target system the operator records the opt-in with `/usr/bin/python3 -B /usr/local/lib/transparent-proxy/platforms/linux/guard/bootstrap.py set-enabled --enabled true`.

## Rollback and removal

1. Run `tproxy off` in the trial VM to stop the public runtime and clean up its verified capture table, rule and route. Check connectivity from the console against your pre-trial baseline.
2. Preview `tproxy uninstall --dry-run`. Ordinary uninstall removes recorded program files and units while preserving the registered device. To remove that device as well, choose `tproxy uninstall --purge` while the installation is present. Only a configuration registered by this installation and matching its recorded identity is eligible. A modified file requires operator review.
3. If the previous deployment must resume, restore its original, verified installation and configuration using that deployment's runbook. The public rollback and uninstaller operate only on their own resources. Restarting an older deployment and verifying its routing and health are explicit operator steps.

## Legacy identifiers

Keep these v1 identifiers to match existing kernel resources, unit names and ownership records. A rename requires a separately versioned migration. Each row identifies the source or synthetic fixture and its precise use. Cleanup also verifies ownership before removing a resource. Byte-for-byte verification of the current v1 renderer is pending the four private parity checks.

| Source file | Identifier | Role |
| --- | --- | --- |
| `platforms/linux/controller.py` | `atlas_transparent` | Legacy host capture table associated with the boot, namespace and owner token. |
| `platforms/linux/render_nft.py` | `atlas_unified_dns` | Exact legacy unified DNS table name emitted by the v1 renderer. |
| `platforms/linux/guard/host_lock.py` | `ai_egress_lock` | Table targeted by the host firewall renderer and ownership check. |
| `platforms/linux/guard/host_lock.py` | `owner_ai_egress_lock` | Ownership chain used to distinguish the host lock from a foreign table. |
| `platforms/linux/guard/host_lock.py` | `ai-egress-lock:v1` | Versioned table comment emitted alongside the marker chain. |
| `platforms/linux/guard/manager.py` | `ai_egress_lock` | Host table inspected before admitting namespace workers. |
| `platforms/linux/guard/manager.py` | `owner_ai_egress_lock` | Chain required by the manager's ownership check. |
| `platforms/linux/guard/manager.py` | `ai-egress-lock:v1` | Recognized ownership comment when the nft inventory includes comments. |
| `platforms/linux/guard/recovery.py` | `atlas_transparent` | Legacy capture preflight and post-cleanup verification target. |
| `platforms/linux/guard/recovery.py` | `ai_egress_lock` | Exact firewall table checked before retaining or removing the host lock. |
| `platforms/linux/guard/recovery.py` | `owner_ai_egress_lock` | Chain marker verified before removing a host lock. |
| `platforms/linux/guard/recovery.py` | `ai-egress-lock:v1` | Comment validated together with chain, table name and family. |
| `platforms/linux/guard/recovery.py` | `ai-egress-manager.service` | Legacy namespace manager stop barrier before cleanup. |
| `platforms/linux/guard/recovery.py` | `ai-egress-lock.service` | Legacy firewall unit handled according to protected-lock preservation mode. |
| `core/observe/events.py` | `ai_egress_lock` | Observer reads named counters for this existing table. |
| `core/observe/test_events.py` | `ai_egress_lock` | Synthetic observer fixture attributes a trace event to the legacy firewall. |
| `platforms/linux/guard/test_manager.py` | `ai_egress_lock` | Synthetic table inventory for worker admission. |
| `platforms/linux/guard/test_manager.py` | `owner_ai_egress_lock` | Synthetic owner-chain identity used in admission tests. |
| `platforms/linux/guard/test_manager.py` | `ai-egress-lock:v1` | Synthetic table identity comment for admission tests. |
| `platforms/linux/guard/test_recovery.py` | `atlas_transparent` | Synthetic owner validation for legacy capture cleanup. |
| `platforms/linux/guard/test_recovery.py` | `ai_egress_lock` | Synthetic inventory for exact host cleanup. |
| `platforms/linux/guard/test_recovery.py` | `owner_ai_egress_lock` | Synthetic marker for accepted and rejected ownership scenarios. |
| `platforms/linux/guard/test_recovery.py` | `ai-egress-lock:v1` | Synthetic ownership comment for exact-table checks. |
| `platforms/linux/guard/test_recovery.py` | `ai-egress-manager.service` | Synthetic manager stop barrier in teardown tests. |
| `platforms/linux/guard/test_protected_recovery.py` | `ai_egress_lock` | Synthetic firewall in protected recovery scenarios. |
| `platforms/linux/guard/test_protected_recovery.py` | `ai-egress-lock.service` | Synthetic unit retained in protected mode. |
| `platforms/linux/guard/test_protected_recovery.py` | `ai-egress-manager.service` | Synthetic unit used to exercise the manager stop barrier. |
