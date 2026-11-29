#!/bin/sh
# WHY: prove S0 disagreement counts depend on cell identity rather than storage order.
set -eu
exec python3 "$(dirname "$0")/../providers_negative_controls.py" NC-37 "$@"
