# Testing

Run the public suites from the repository root.

```sh
./run-tests.sh
```

The default run checks **254 base and adapter + 27 compatibility + 153 public review = 434 tests**. The first five suites contain 30 base, 144 guard, 57 host, 11 observation and 12 gateway tests. All seven suites use synthetic inputs and report their own counts. A skipped test or an unexpected count fails the run. Use `TPROXY_TEST_ARTIFACTS` to choose a writable scratch directory.

## Pre-release word check

Keep site-specific terms and addresses in a mode-0600 file outside the repository, one term per line. The public gate stores generic matching rules and the reviewed address allowlist. Set `PRIVATE_WORDLIST` to the external file and run the full suite before publishing.

```sh
TPROXY_REVIEW_FORBIDDEN="$(cat "$PRIVATE_WORDLIST")" ./run-tests.sh
```

## Private v1 parity

An operator supplies `TPROXY_PARITY_DEVICE` and `TPROXY_PARITY_GOLDEN` as paths to protected files outside the checkout. The v1 device points to the operator-managed backend source. Supply the independent `TPROXY_V1_RESOLVER`, and `TPROXY_V1_SUFFIX` for modes that use the fixed domain profile. Use an ordinary-user shell with read access to the authorized inputs.

```sh
./run-tests.sh --parity
```

Require **434 + 4 OK**, with zero skipped tests. Missing inputs, skipped assertions or changed hashes fail the gate. Keep this check in an authorized private environment. Public CI uses synthetic examples. Installation tests exercise temporary prefixes. Systemd ordering, timer delivery and network restoration need a VM trial. [Compatibility record](docs/compatibility.md)

## Real-kernel capture check

`tests/integration_v2_capture.py` applies the same nft rules, policy routing and direct Xray backend that `tproxy up` installs, inside throwaway namespaces. Run it as an ordinary user; the unprivileged user namespace cannot change the host network:

```sh
unshare --user --map-root-user --net --mount \
  python3 -I -B tests/integration_v2_capture.py \
  --host-netns "$(readlink /proc/self/ns/net)" --host-mntns "$(readlink /proc/self/ns/mnt)" \
  --xray /path/to/xray --assets /path/to/xray/assets
```

The script refuses to start in the host network or mount namespace, or in a namespace that is not empty. For the default identifiers and for a custom set it checks TCP and UDP capture, UDP replies from the original destination, untouched private destinations, lease expiry, renewal and exact cleanup, With `--assets` (the Xray directory holding `geoip.dat`) it also runs split host DNS with both fallbacks: the real lease checks, diversion of system DNS to the core, local names answered through it, behavior while the lease is absent and removal of the DNS table. It ends with `{"result": "pass"}`. It needs a kernel with nftables TPROXY and unprivileged user namespaces, and takes about a minute.

The reduced-privilege core needs a second user ID, which an unprivileged user namespace cannot map. `sudo python3 -I -B tests/integration_v2_capture.py ... --launch-mapped` uses root only to create a user namespace that maps IDs 0-65535 to host IDs 100000-165535 (it refuses if any account uses that range), then runs the same check inside it. This adds: the core running as `capture.exclude_uid`/`exclude_gid` with only its three capabilities, FakeDNS end to end (a pool answer, a connection to it reaching the named service through the core's own exempted lookup), a host-name exclusion staying direct, an ordinary socket reusing the core's source port still reaching the core, a container behind source NAT on that port still getting its answer, the xray backend leaving through a SOCKS proxy outbound, and a preserved SOCKS inbound using the same proxy. Compare the host's policy rules, routes, links and nft tables before and after a run.
