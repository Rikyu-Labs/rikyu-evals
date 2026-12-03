#!/usr/bin/env bash
# WHY: preserve the default two-target local build and add explicit CI fragment/assembly modes.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=4
exec python3 scripts/release_build.py "$@"
