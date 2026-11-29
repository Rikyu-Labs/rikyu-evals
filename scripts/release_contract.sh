#!/usr/bin/env bash
# WHY: publishing requires a genuine candidate check and independent stored-generation controls.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
if [[ $# -lt 2 || $# -gt 3 || ( $# == 3 && $3 != --dev ) ]]; then
  echo 'usage: release_contract.sh <candidate-dir> <evidence-dir> [--dev]' >&2
  exit 1
fi
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=4
candidate=$1; evidence=$2
shift 2
first=0; second=0
python3 scripts/release_check.py "$candidate" --evidence "$evidence" "$@" || first=$?
python3 scripts/release_contract_controls.py || second=$?
if [[ $first == 2 || $second == 2 ]]; then exit 2; fi
if [[ $first != 0 || $second != 0 ]]; then exit 1; fi
