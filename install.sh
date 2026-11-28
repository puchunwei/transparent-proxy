#!/bin/sh
set -eu
src=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd)
exec python3 -I -B "$src/core/installation.py" "$@"
