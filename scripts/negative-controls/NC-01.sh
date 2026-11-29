set -e
# WHY: prove NC-01 rejects its scoped MCP mutation and restores green in a scratch copy.
python3 "$(dirname "$0")/../mcp_negative_controls.py" --control NC-01 "$@"

exec python3 "$(dirname "$0")/../brief17_http_mutations.py" --control NC-01 --log target/control-logs/17/nc-01-http.log
