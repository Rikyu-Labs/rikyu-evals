#!/bin/sh
# WHY: prove the decoy-key scrubber test turns red when response scrubbing is removed.
set -eu
exec python3 "$(dirname "$0")/../providers_negative_controls.py" NC-13 "$@"
