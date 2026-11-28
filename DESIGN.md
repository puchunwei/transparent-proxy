# Design

`cli.py` exposes `doctor`, `init`, `render`, `up`, `commit`, `off` and `uninstall`. The renderer takes an operator device and an optional Xray source. It returns nft text and backend JSON. A direct profile generates its source in memory. An external-source profile reads its source explicitly. Rendering requires neither root nor a network connection.

| Component | Responsibility |
| --- | --- |
| `core/config.py` | Check v2 fields and produce normalized ports, marks, resolver lists and optional gateway endpoints |
| `platforms/linux/` | Render matching nft rules, transparent listeners and Xray routing |
| `core/state.py` | Serialize authorization, bind it to the boot and enforce a monotonic deadline |
| `core/worker.py` | Preflight resources, arm systemd expiry, start the backend, verify its listener and supervise capture |
| `tproxy/runtime.py` | Track nft and policy-route ownership, renew the capture lease and verify cleanup |
| `core/installation.py` | Install a fixed file list and verify it against a prefix-bound manifest |

## Traffic path

The output chain selects eligible IPv4 TCP and UDP traffic from the active timeout set. Captured packets receive a mark. A policy rule routes that mark to loopback, where TPROXY hands the connection to Xray. Marked backend connections and established replies avoid recursive capture. The host capture rules exempt local destinations, specified address ranges and DNS traffic.

The optional v2 DNS renderer matches the configured resolver set and a second timeout set before redirecting queries. The backend accepts only the authorized resolver addresses and port 53 on that listener. Gateway diversion similarly enumerates destination-address and TCP-port pairs. These two profiles currently support offline rendering.

## Trial lifecycle

The operator lock serializes start, commit, expiry and shutdown. Start records the boot and transaction ID, arms an independent timer, then starts the services. Readiness checks the installed backend's listener and capture identity. Commit checks the deadline and active capture transaction. A queued expiry only removes the same uncommitted trial.

The capture lease and the rollback deadline serve different purposes. Lease expiry removes new traffic from capture eligibility. Trial expiry stops services and removes verified resources. On conflicting ownership, cleanup retains evidence for the operator. [Security](SECURITY.md)
