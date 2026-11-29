# WHY: prove that the real stdio recorder cannot omit handshake evidence and still pass scoring.
exec python3 "$(dirname "$0")/../mcp_negative_controls.py" "$@"
