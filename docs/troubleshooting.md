# Troubleshooting

| Symptom | What to check |
| --- | --- |
| `doctor` fails | Check Linux, executable availability and permissions. Run `tproxy doctor --dependencies-only` to separate executable discovery from configuration rendering |
| `render` rejects a device | Check integer schema version, backend type, unknown keys, port conflicts and duplicate marks. A v2 DNS device needs matching candidate and authorized resolver sets |
| A v1 render rejects a previously valid device | Supply the deployment's independent exact resolver and, when the selected mode requires it, its fixed suffix. Run an ordinary-user render with authorized access to inputs |
| `up` rejects a profile | Check the installed config path, ownership and manifest, local IPv4-only direct scope, service and listener state, and conflicting routing marks |
| Capture loses connectivity | Run `tproxy off` from the VM console or allow the armed trial deadline to expire. Check both service units and verify your original endpoint and route inventory |
| `commit` rejects a running trial | Check the current boot, deadline, unit state and capture transaction. An expired or changed trial needs orderly cleanup before another trial |
| Uninstall refuses a file | Compare the recorded hash, mode, symlink target and prefix identity to the installed file. Preserve modified data for review, then restore a known owned file before retrying |

In the trial VM, `systemctl status tproxy.service tproxy-core.service` and `journalctl -u tproxy.service -u tproxy-core.service` provide lifecycle evidence. Redact local details before sharing diagnostics. If ownership cleanup fails, preserve the manifest and authorization ledger and compare the specific table, rule and route against the initial inventory. [Design](../DESIGN.md)

During an authorized trial or committed run, `tproxy observe` prints one
read-only JSON snapshot. The record contains the authorization
phase, capture generation and three booleans, `table_present`, `policy_present` and
`capture_active`. The last field requires the live ownership token to match the
current authorization. An authorization change during sampling discards the
sample. Each kernel query has an eight-second timeout.
