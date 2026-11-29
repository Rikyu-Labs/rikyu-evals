#!/bin/sh
# WHY: exercise the HTTP upstream identity negative control in a scratch copy.
set -eu
exec python3 "$(dirname "$0")/../brief17_mutations.py" --log target/control-logs/17/nc-60.log "$@"
