#!/bin/sh
# WHY: prove NC-27 against the production redaction/replay mechanism in a scratch tree.
set -eu
exec python3 "$(dirname "$0")/../redaction_negative_controls.py" NC-27 "$@"
