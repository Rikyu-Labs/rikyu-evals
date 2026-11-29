# WHY: prove NC-06 rejects its scoped MCP mutation and restores green in a scratch copy.
exec python3 "$(dirname "$0")/../mcp_negative_controls.py" --control NC-06 "$@"
