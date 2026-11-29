#!/usr/bin/env bash
# WHY: freshness metadata can only be replaced by rebuilding a complete genuine generation.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=4
exec python3 scripts/nc68_store.py "$@"
