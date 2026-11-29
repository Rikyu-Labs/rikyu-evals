# WHY: prove both constant-fixture reset mutations break the consecutive fixture-dependent trials.
python3 "$(dirname "$0")/../mcp_negative_controls.py" --control NC-49-empty "$@" || exit "$?"
exec python3 "$(dirname "$0")/../mcp_negative_controls.py" --control NC-49-staged "$@"
