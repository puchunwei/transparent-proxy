#!/bin/sh
set -eu
cd "$(dirname "$0")"
case "$#:$*" in
    0:) parity=0 ;;
    1:--parity) parity=1 ;;
    *) echo 'Usage: ./run-tests.sh [--parity]' >&2; exit 2 ;;
esac

if [ "$parity" = 1 ]; then
    : "${TPROXY_PARITY_DEVICE:?--parity requires TPROXY_PARITY_DEVICE}"
    : "${TPROXY_PARITY_GOLDEN:?--parity requires TPROXY_PARITY_GOLDEN}"
fi
export PYTHONDONTWRITEBYTECODE=1
: "${TPROXY_TEST_ARTIFACTS:=$PWD/.test-artifacts}"
mkdir -p -- "$TPROXY_TEST_ARTIFACTS"
export TPROXY_TEST_ARTIFACTS
export TMPDIR="$TPROXY_TEST_ARTIFACTS"

# Each suite has its own import path. Keep parity out of ordinary discovery.
run_suite() {
    python3 -c '
from pathlib import Path
import sys
import unittest

folder, expected, *options = sys.argv[1:]
directory = Path(folder).resolve()
sys.path.insert(0, str(directory))
parity_only = options == ["--parity"]
modules = [
    path.stem for path in sorted(directory.glob("test_*.py"))
    if (path.stem == "test_render_parity") == parity_only
]
print(folder + (" (parity)" if parity_only else ""), flush=True)
suite = unittest.defaultTestLoader.loadTestsFromNames(modules)
result = unittest.TextTestRunner(verbosity=2 if parity_only else 1).run(suite)
if not result.wasSuccessful() or result.skipped:
    sys.exit(1)
if result.testsRun != int(expected):
    sys.exit(f"Expected {expected} tests, ran {result.testsRun}")
' "$@"
}

(
    export TPROXY_V1_RESOLVER=10.76.45.53 TPROXY_V1_SUFFIX=corp.example.test
    unset NOTIFY_SOCKET
    run_suite tests 30
    run_suite platforms/linux/guard 144
    run_suite platforms/linux 57
    run_suite core/observe 11
    run_suite platforms/linux/gateway 12
    run_suite compat_tests 27
    run_suite review_tests 164
)
echo '445 public tests OK'
if [ "$parity" = 1 ]; then
    run_suite tests 4 --parity
    echo '445 + 4 OK'
fi
