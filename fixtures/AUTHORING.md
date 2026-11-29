<!-- WHY: preserve the independent origin of the sandbox cases, recordings and expected verdicts. -->
# Fixture authoring

The bundled cases, recordings, and expected verdicts are synthetic deployment-sandbox fixtures. Expectations in `scripts/author_fixtures.py` are specified independently of the scorer. The script does not import or invoke the scorer; Cargo tests read the committed artifacts.

The public contracts are described in [core-loader-scorer](../docs/core-loader-scorer.md), [MCP stdio sandbox](../docs/mcp-stdio-sandbox.md), and the [schema changelog](../docs/schema-changelog.md). Fixture generation creates readable YAML, JSONL, and strict expected JSON. Changes to an expected verdict need an explanation of the rule being tested.

The six tools, seven intents, staged seed and five defects derive from the
independent deployment specification. Every accepted path has English and Thai
recordings. Both combo and atomic deployment paths are represented. Seed state
is recorded separately from scored calls/events. Retry records reuse their step
key and increment `attempt`. Cross-connection and incomplete evidence recordings
are deliberate defects, rather than actual MCP sessions.

`corpus/index.json` pins 120 fixtures, 22 reason codes and 14 categories. Each
fixture has a case, trace, hand-specified expected verdict, reason code,
forbid-hit count and cited rule. `fixtures/traces/` also contains the 16 accepted
recordings and five domain defects for direct inspection. The schema version is
1.0. Opaque fixture digests and the synthetic per-trace key are local test data.
The authored-byte inventory is `docs/provenance.yaml`.
