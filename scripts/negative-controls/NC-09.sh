#!/bin/sh
# WHY: run the cap-boundary mutation in an isolated scratch source tree.
set -eu
exec python3 "$(dirname "$0")/../providers_negative_controls.py" NC-09 "$@"
