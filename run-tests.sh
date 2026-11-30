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
: "${TPROXY_TEST_ARTIFACTS:=${XDG_CACHE_HOME:-$HOME/.cache}/tproxy-test-artifacts}"
python3 -c '
import os
from pathlib import Path
import sys

path = Path(sys.argv[1]).absolute()
def reject(directory):
    print(f"Unsafe scratch directory {directory}; set TPROXY_TEST_ARTIFACTS to a private directory", file=sys.stderr)
    sys.exit(2)

if ".." in path.parts or path == Path("/"):
    reject(path)
# Validate the part that exists before creating or changing anything.
missing, existing = [], path
while not os.path.lexists(existing):
    missing.append(existing)
    existing = existing.parent
# An existing directory is used as is: never change the mode of a directory this script did not create.
if existing == path and (path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o077):
    reject(path)
ancestors = [*existing.parents, *existing.resolve().parents] + ([] if existing == path else [existing, existing.resolve()])
for parent in ancestors:
    if parent.stat().st_mode & 0o022:
        reject(parent)
try:
    for directory in reversed(missing):
        os.mkdir(directory, 0o700)
        os.chmod(directory, 0o700)
except OSError:
    reject(path)
if path.is_symlink() or path.stat().st_mode & 0o077:
    reject(path)
' "$TPROXY_TEST_ARTIFACTS"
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
    run_suite platforms/linux/guard 146
    run_suite platforms/linux 57
    run_suite core/observe 11
    run_suite platforms/linux/gateway 12
    run_suite compat_tests 27
    run_suite review_tests 215
)
echo '498 public tests OK'
if [ "$parity" = 1 ]; then
    run_suite tests 4 --parity
    echo '498 + 4 OK'
fi
