#!/bin/sh
# WHY: prove production refuses the embedded recorder and the restored artifact writes no trace.
set -eu
exec python3 "$(dirname "$0")/../production_profile_check.py" "$@"
