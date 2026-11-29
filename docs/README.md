<!-- WHY: make user documentation and contributor contracts discoverable. -->
# Documentation index

Start with the [user guide](../README.md), [first-run guide](first-run-guide.md), and [contribution workflow](../CONTRIBUTING.md). [Reporting findings](pilot-onboarding.md) describes the optional local summary command.

## Design notes

- [Core loader and scorer](core-loader-scorer.md)
- [Read-only MCP server](mcp-server.md): Claude Code/Cursor setup, tools, confinement and limits.
- [MCP stdio sandbox](mcp-stdio-sandbox.md)
- [Principals and permission probes](principals.md)
- [Providers and headless clients](providers-cli-headless.md)
- [Dependencies](dependencies.md)
- [Schema changelog](schema-changelog.md)
- [Redaction threat model](redaction-threat-model.md)

Both bundled transport profiles are unqualified. Exploratory runs need `--allow-unqualified`; releases require a qualified profile with evidence bound to its digest and source revision. See the [stdio profile](../crates/rikyu-evals-mcp/profiles/initialize-v1.json) and [HTTP profile](../crates/rikyu-evals-mcp/profiles/initialize-v1-streamable-http.json).

The [provenance manifest](provenance.yaml) inventories tracked files; the [denylist](provenance-denylist.txt) supports independent identifier checks. Detached approvals are separate trust inputs. The public export starts with pending review metadata.

[Fixtures](../fixtures/README.md) · [Corpus](../corpus/README.md) · [Scripts](../scripts/README.md) · [Core](../crates/rikyu-evals-core/README.md) · [MCP](../crates/rikyu-evals-mcp/README.md) · [CLI](../crates/rikyu-evals-cli/README.md).
