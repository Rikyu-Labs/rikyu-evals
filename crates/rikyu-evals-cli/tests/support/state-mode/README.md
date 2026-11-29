<!-- WHY: identify synthetic state-mode fixtures and the origin of exact-byte compatibility expectations. -->
# State-mode fixtures

`server.py` independently wraps the bundled fake MCP sandbox and captures inbound
method names. It can refuse state extensions, support snapshots only, or forward
all state extensions. It never connects to an external server.

`reset-report.json` and `reset-report.md` preserve output bytes from the unchanged
CLI at base `08fff20`, rendering an independently chosen deterministic synthetic
PASS row (one request, one millisecond, unknown usage). Their report schemas have
no comment field, so this file supplies their WHY and origin. These are golden
compatibility expectations, not live evidence or qualification. The Markdown
brand is represented by `{product}` and expanded from the central name module
before comparison so the existing single-file rename contract still applies;
all other bytes are compared exactly.
