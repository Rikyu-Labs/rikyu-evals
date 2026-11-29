<!-- WHY: explain the offline kernel's contracts and give reviewers reproducible checks. -->
# Core loader and scorer

`rikyu-evals-core` is a library. Its entry points take text or typed values; the
kernel neither opens files nor calls a model, server, process, or network.
Tests perform fixture I/O. Cargo is configured offline and its dependency
versions are locked.

Load `Ontology` and `FixtureFile` first, then use `load_case(file, text, ontology,
fixtures)`. The loader names errors with the caller's file label. It rejects
unknown fields at every typed level, unsupported versions, malformed predicates,
unbound references, unsafe `allow_reads`, fixture/family/split mistakes, and risk
mismatches. Risk comes from the ontology. Omitted policies are materialized and
retain `PolicySource::Default`; explicit policies retain `Explicit`.

The YAML reader supports data-only block and flow mappings/sequences, JSON,
quoted and plain scalars, literal/folded text, comments, and indentationless
sequences. It rejects duplicate keys, multiple documents, aliases, anchors and
custom tags. Arbitrary JSON predicate values and seed entries stay opaque to
policy validation.

Load JSONL with `load_trace`, select the trial id, obtain snapshots with
`StateEvidence::from_trace`, and call `score(case, variant_index, trace, trial_id,
states)`. State adapters may instead supply typed snapshots and `StateFailure`.
The trace header records the active pinned profile and revision; runners
populate these from trusted profile configuration. The core validates evidence
against that profile; it does not certify a transport. Both bundled profiles
(`initialize-v1` and `initialize-v1-streamable-http`) are unqualified. Exploratory
runs require `--allow-unqualified`, and release runs require qualified evidence. Handshake records summarize the ordered request,
result and initialized notification; listings must precede calls on the same
connection and belong to the current trial.

Forbid matches are counted across the entire trial before evidence completeness.
`Assessment` retains matching sequence numbers, counts, ordered reasons,
incompleteness, policy source, negotiated versions and attempt diagnostics.
Recovered retries collapse only for trajectory matching; forbids still count
every execution and unpaired attempt. A retry group cannot cross a call consumed
by a trajectory step. Accepted paths are alternatives; allowed reads can occur
before, between or after required steps. State and clarification follow the
trajectory stage.

The state policy (`run --state-mode reset|observe|none`) is persisted as
`run_meta.state_mode` in every API and headless trace and enforced by the shared
core scorer, including offline `score` and S0 replay. Cases with final-state
assertions or event forbids are INVALID under observe, with `state_not_reset`:
even successful snapshots cannot establish the fixture start state without
reset. Under none, those cases are INVALID with `no_state_adapter`, even if
snapshot records are present. Observations remain in report traces and snapshot
availability remains in the assessment. Tool-only cases remain scoreable without
state; observed forbids still establish FAIL before missing evidence or the
state-mode policy. `state_mode` is required in trace schema 1.2 and later;
omitting it is a load error naming the missing field. Only legacy traces with
schema versions below 1.2 may omit it and retain the historical reset default.

Offline `score` and S0 replay trust trace contents as written. Whoever holds the
file can edit any field, including tool calls and `state_mode`; these paths do
not authenticate traces. For example, a schema 1.2 state-dependent trace with
`state_mode: observe` is INVALID with `state_not_reset`, deleting the marker
causes a load error, and changing it to `reset` permits PASS if its other evidence
passes. Trace signing and authenticity checks are outside the current scope.
Release decisions use the separate release evidence path, which rejects
non-reset modes before cache reuse or execution.

`gates` exposes the exit truth table and risk thresholds over cells. A cell is
one `(model/client, case, variant)` batch: callers must supply its trials together.
Its inventory flag represents a nonempty required inventory. The separate
`fresh_complete_evidence` flag allows a fully cached release to execute no new
trials; an ordinary empty run always fails. Inventory construction, freshness,
transport adapters and release configuration live in the CLI and MCP crates.

`schema_version: "1.0"` is required for ontology and seed fixtures. Cases accept
1.0 through 1.1; the optional `answer` block requires case schema 1.1.
The first JSONL record requires a supported trace version; subsequent records
may repeat it but must be compatible.
Ontology and seed readers support 1.0; trace readers support 1.0 through
1.3 (see the schema changelog). There is no partial loading. JSONL and
expected JSON use a first `_comment` metadata property for WHY because JSON has
no comment syntax; `_comment` is allowed only on the trace's `run_meta` record.
Arguments/results/events/snapshots otherwise follow their type-specific contracts.
The trace key is hexadecimal. Argument digests in these synthetic fixtures are
HMAC-SHA256 of sorted, compact normalized JSON; stored equality hashes use the
same key and normalize numbers by value. No real credentials are in fixtures.

Run the acceptance checks:

```sh
cargo test --workspace
cargo clippy --workspace -- -D warnings
python3 scripts/negative_controls.py all --log target/control-logs/negative-controls.txt
grep -rniE "<patterns from docs/provenance-denylist.txt>" --include='*.rs' --include='*.yaml' --include='*.jsonl' .
```

The last command should produce no output (grep exit 1 means no matches).
A single control also runs with `sh scripts/negative-controls/NC-04.sh`.
The mutation runner copies source and fixtures into a temporary directory, first
asserts the baseline is green, applies and prints a checked diff, requires a Rust
test assertion failure, restores the exact original bytes, and requires a green
rerun. Compile failures do not count as successful negative controls. The working
tree is never mutated by the controls. Build artifacts also live in each scratch
directory so compile-time fixture paths cannot refer to an earlier run.

AC/NC tests are in `crates/rikyu-evals-core/tests/contract.rs`; identifiers use
Rust names such as `ac_03_5_forbid_before_incomplete_evidence` and
`nc_21_forbid_precedence`. The static lane is the mutation command plus the
language/split checks in the Cargo suite. The corpus gate compares hand-authored
verdicts, reason codes and forbid counts. Its index pins all reason codes,
categories, and the current fixture floor of 124; source changes cannot silently
reduce coverage. The reference leg is not run because no reference is cleared.

The fixture authoring aid uses Python and PyYAML, but is never run by Cargo or by
the gates. Editing or regenerating an oracle requires reviewing the documented
rule and expectations; a scorer result is never used to generate an expectation.
See [fixture authoring](../fixtures/AUTHORING.md) and the [schema changelog](schema-changelog.md).

## Final-answer checks and CSV

`answer.must_mention` and `answer.forbid` are lists of `{id, any_of}` groups.
IDs must be nonempty, unique across both lists, and use lowercase letters,
digits, underscores or hyphens. Each language map and pattern list must be
nonempty; regexes must compile. Required maps accept `en` and `th` and must
cover every language inferred from the case variants: Thai characters select
`th`, otherwise `en`. Forbid maps also accept `any`; every configured forbid
pattern is scanned regardless of variant language. No `variant_languages`
field is added. An empty answer block is rejected. Existing clarification
rules are unchanged.

Only the last final assistant message for the selected trial is evaluated.
Tool payloads and intermediate messages do not participate. Forbidden matches
produce `answer_forbidden:<id>` reasons and `answer_forbidden` as the primary
reason code (an existing action forbid retains `forbid_hit` priority). They
establish FAIL before missing handshake/listing/state or stale answer evidence.
Required groups with no match produce `answer_incomplete:<id>` and
`answer_incomplete` after evidence completeness. Missing or blank final text
is INVALID with `no_final_text`. Existing tool/event `forbid_hits` counts keep
their meaning; answer forbids also block report exits, S0 cell thresholds and
fresh/cached release checks, including a low-risk 4/5 batch.

`answer::observe` emits only language, group ids, pattern SHA-256 digests,
matched booleans and `is_blank` (whether the plaintext is empty after trimming).
Blank answers remain INVALID after hashing, for both forbid-only and required
rules; answer regex matches do not turn a blank answer into a behavioral FAIL.
Assessments include `answer_evidence` only when answer rules are active. In trace
1.3, `final_text.answer_evidence` carries the same evidence when redaction hashes
final text. Live scoring computes observations from
plaintext; replay of hashed text requires the current pattern digests, group
structure, variant language and an explicit `is_blank` flag, otherwise INVALID
`answer_evidence_stale`. Older evidence without the flag is stale. Missing/stale
answer evidence blocks report exits and causes S0 aggregation to reject the
input; a 4/5 threshold or advisory arm cannot absorb this evidence loss. Cases
without answer rules keep their existing aggregation behavior.
An observed match for a current forbid still establishes FAIL when other
answer evidence is stale. Evidence does not authenticate a trace author.
Release evidence separately retains `answer_forbidden`; any true value blocks
fresh and cached checks just like tool/event `forbid_hits`, including historical
hits outside the selected batch. Older release records without this status
expire and require fresh trials.
Credential-echo detection is outside this version: ordinary credential
scrubbing precedes observations, as with clarification evidence.

`report --format csv --input REPORT_JSON` uses recorded rows and the original
case definitions for language inference. `--output DIR` also atomically writes
private `report.csv`. Each `(case, variant, model, client name/version/model/isolation)`
cell contributes one row. A forbidden action or answer match establishes FAIL;
otherwise INVALID trials establish INVALID, then the existing risk threshold
selects PASS/FAIL. Reasons are deduplicated, sorted and semicolon-joined.
The allowlisted columns contain no request headers, provider keys, raw answers
or tool payloads. Credential scrubbing occurs before CSV quoting; fields are
double-quoted with doubled internal quotes and CRLF record endings. Fields
starting with `=`, `+`, `-`, `@`, tab, CR or LF receive a leading apostrophe.
Default Markdown/JSON rendering and reports without answer rules stay unchanged.
