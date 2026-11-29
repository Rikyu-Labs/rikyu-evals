# WHY: prove NC-44 rejects all four prescribed pairing mutations and restores green in a scratch copy.
exec python3 "$(dirname "$0")/../mcp_negative_controls.py" --control NC-44 "$@"
