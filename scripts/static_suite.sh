#!/bin/sh
# WHY: all deterministic controls are mandatory, including localhost fixtures.
# Run the release static lane OUTSIDE the Codex sandbox: localhost binding is required.
# Sandbox failures remain nonzero and must never be interpreted as semantic red/green.
set -u
cd "$(dirname "$0")/.." || exit 1
export CARGO_NET_OFFLINE=true
export PYTHONDONTWRITEBYTECODE=1
status=0
python3 scripts/suite_guard.py || status=1
python3 scripts/scratch_controls_check.py || status=1
python3 scripts/docs_check.py || status=1
python3 scripts/pilot_onboarding_check.py || status=1
python3 scripts/release_unit_tests.py || status=1
python3 scripts/third_party_notices.py --check || status=1
python3 scripts/notices_decoy.py || status=1
python3 scripts/static_controls.py || status=1
python3 scripts/cargo_test.py --workspace --locked -j 4 --no-fail-fast || status=1
exit "$status"
