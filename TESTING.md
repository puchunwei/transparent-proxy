# Testing

Run the public suites from the repository root.

```sh
./run-tests.sh
```

The default run checks **251 base and adapter + 27 compatibility + 69 public review = 347 tests**. The first five suites contain 30 base, 144 guard, 57 host, 8 observation and 12 gateway tests. All seven suites use synthetic inputs and report their own counts. A skipped test or an unexpected count fails the run. Use `TPROXY_TEST_ARTIFACTS` to choose a writable scratch directory.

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

Require **347 + 4 OK**, with zero skipped tests. Missing inputs, skipped assertions or changed hashes fail the gate. Keep this check in an authorized private environment. Public CI uses synthetic examples. Installation tests exercise temporary prefixes. Host packet traversal, timer delivery and network restoration need a VM trial. [Compatibility record](docs/compatibility.md)
