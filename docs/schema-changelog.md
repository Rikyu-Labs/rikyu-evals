<!-- WHY: make format compatibility explicit before later slices add fields or change semantics. -->
# Schema changelog

## Trace 1.1 — 2026-11-12

Trace readers now accept 1.0 through 1.1. Case, ontology and seed contracts
remain 1.0. The stdio recorder began emitting trace 1.1; the existing 1.0 corpus stays
unchanged and remains readable. The future-minor rejection control now uses 1.3.

Optional trace fields: `run_meta.permission_mode` and `attempts_observable`;
`tools_list.response` (the full SDK response) and `expected_digest` (the run
baseline); `state_snapshot.event_cursor` and `failure`. A failed snapshot holds
an empty map plus a typed failure (`no_state_adapter`, `reset_failed`,
`settle_timeout`, or `fixture_unsupported` with its fixture id). Replay treats
that map as unavailable evidence and preserves the failure reason. These
fields are defined in the shared core schema. The scorer still re-exports
`StateFailure` for API compatibility.

## 1.0 — 2026-11-12

Initial independent contracts for case YAML, ontology YAML, seed YAML and trace
JSONL. Readers accept their own major and minors up to their supported minor;
this reader supports exactly 1.0. Missing, different-major and future-minor
versions are errors naming the source, found version and supported range.

Cases include family, risk, variants, setup, trajectories, reads, forbids, state,
clarification and explicit/default tool-error policy. Ontology risk is authoritative.
Trace records have strictly increasing sequences and a closed type-specific
field set; JSON comment metadata is confined to the first `run_meta` object.
MCP results normalize to structured, JSON text or plain text without demanding
an object-shaped normalized value.

A new optional field requires a minor bump; removing, renaming or changing a
field's meaning requires a major bump. Committed 1.0 examples are the seven cases
under `fixtures/cases/`, `fixtures/ontology.yaml`, `fixtures/fixtures.yaml`, and
all `*.trace.jsonl` files in `corpus/`. The valid and invalid construct examples
live in `examples/`. The compatibility and exact-error tests run with Cargo.

## 2026-11-17: additive report findings (schema 1.0)

`report.json` now includes `findings` in stored row order: FAIL, INVALID, SKIP
and any row with forbid hits. Each has deterministic `F-0001` style ids,
`trial_id`, `intent`, `verdict`, and `forbid_hits`. Older reports remain readable
by existing readers, but `pilot-report` requires the persisted findings list.
The report digest hashes the exact file bytes, without reserialization.

## Report 1.1 — 2026-11-29: explicit nondefault state mode

API and headless reports for `run --state-mode observe|none` declare schema 1.1
and add `state_mode` (`observe` or `none`) plus a Markdown run-header line.
Each nondefault trial assessment records `state_available`; unavailable evidence
also carries `state_unavailable_reason`, including for otherwise passing tool-only cases.
Under observe, assessments for cases with final-state assertions or event forbids
carry `state_not_reset` and INVALID even when `state_available` is true: the
fixture start state is not established. An observed forbid retains FAIL and
`forbid_hit`; the missing reset is still listed in `incomplete_evidence` and
`reasons`. Snapshot records remain in the report's traces.
Schema 1.0 reports omit this field and mean `reset`; default runs retain exact
legacy output bytes. Readers default an absent field to reset and retain the
field when regenerating reports. This compatibility representation avoids
rewriting existing default-mode reports. Cases and release evidence/configuration retain their
current schemas. Release requires reset before cache reuse because evidence 1.0 cannot distinguish alternate policies.

## Trace 1.2 — 2026-11-29: replayable state mode

All newly recorded API and headless traces declare schema 1.2 and persist
`run_meta.state_mode` as `reset`, `observe`, or `none`, including the default
`reset`. The marker is required for trace schema 1.2 and later; a missing marker
is a load error naming `state_mode`, consistent with other missing required
fields. Trace readers accept 1.0 through 1.2 and reject unknown state modes.
Only traces with schema versions below 1.2 may omit this marker and be treated
as `reset`, preserving their previous scoring behavior; existing corpus traces
remain unchanged.

The shared core scorer applies the same rule during live scoring, offline
`score`, and S0 replay: cases with final-state assertions or event-based forbids
are INVALID under `observe` (`state_not_reset`) and under `none`
(`no_state_adapter`), even when the trace contains successful snapshots.
Forbidden calls still produce FAIL (`forbid_hit`) and retain their evidence.
Tool-only scoring is unchanged. Report versions and default report bytes remain
unchanged; this additive trace field requires the trace minor-version bump.

Offline `score` and S0 replay trust trace contents as written. Whoever holds a
trace file can edit any field, including tool calls and `state_mode`; no trace
signing or authenticity checks are provided. A schema 1.2 trace marked `observe`
is INVALID with `state_not_reset` for a state-dependent case; deleting the marker
causes a load error, while changing it to `reset` permits PASS when the remaining
evidence passes. Release decisions use the separate release evidence path,
which rejects non-reset modes before cache reuse or execution.

## Case 1.1 and trace 1.3 — 2026-11-29: final-answer rules

Case readers accept 1.0 through 1.1. The optional `answer` block requires 1.1
and contains `must_mention` and `forbid` lists of `{id, any_of}` regex groups.
Required patterns are selected by the variant's inferred `en`/`th` language;
forbid groups scan every configured pattern, including `any`. Lint rejects
invalid regexes, empty groups, duplicate ids and missing required-language
coverage. Ontology and seed schemas remain 1.0; no variant-language field is
introduced. Cases without answer rules retain their existing report bytes.

Trace readers accept 1.0 through 1.3; recorders emit 1.3. The optional
`final_text.answer_evidence` field requires 1.3 and stores language, group ids,
pattern digests, match booleans and `is_blank` for redacted replay. The blank
flag preserves INVALID `no_final_text` through hashing; older evidence without
it is stale. Missing/stale evidence for hashed final text is INVALID
(`answer_evidence_stale`). Missing final text
retains `no_final_text`. New behavioral codes are `answer_forbidden` and
`answer_incomplete`, with colon-separated rule ids in `reasons`. Observed answer
forbids preserve FAIL before completeness checks and client errors, and block
report/S0/release gates. Missing/stale answer evidence blocks report exits and
rejects S0 aggregation, even at a low-risk 4/5 threshold. Release evidence retains
an explicit `answer_forbidden` status, checked in both fresh and cached records;
older release caches without it expire and require rerunning affected trials.
Existing tool/event forbid counts are unchanged. Optional
assessment evidence is omitted for cases without answer rules; report versions
and default output stay unchanged. Three independently authored answer fixtures
raise the parity floor to 124 (26 reason codes, 15 categories).

`report --format csv` adds a local cell export without changing persisted
report schemas. It quotes fields with RFC 4180 CRLF records, neutralizes leading
formula characters and exports only the documented columns with credential
scrubbing. Default report rendering remains Markdown.

## Case 1.2, principal manifest 1.0 and report 1.2 — 2026-11-29

Case readers now accept 1.0 through 1.2. Optional `permissions` requires case 1.2
and maps principal labels to `allow` or `deny`. Lint validates exact membership
against a separate `--principals` manifest. The manifest is a closed 1.0 contract:
`principals: [{id, headers_env | headers_file}]`; credentials stay outside core.
Ontology and seed fixture versions are unchanged. See trace 1.4 below; release
1.0 rejects role/permission evidence.

Principal-aware reports declare 1.2 and add optional `rows[].principal` plus labels
in cell/intent summaries. More than one exercised principal adds `principal_grid`
to JSON and a Markdown grid; one or zero principals omit the grid. The new `probe`
command emits deterministic case-level permission assessments (`permission_leak`,
`permission_overblock`, `permission_unavailable`) with structural observations.
These codes belong to permission assessments, separate from trajectory scoring.
Probe reports contain no raw tool payloads or credentials. CSV reuses the existing
exporter and appends a principal column only for principal-aware rows. All legacy
report fields and output bytes remain unchanged when principals are absent.
See [principals](principals.md) for denial, state and write-probe semantics.

## Trace 1.4 and permission evidence hardening — 2026-11-29

Trace readers accept 1.0–1.4. New writers require `run_meta.principal`, either a
manifest label or explicit null; 1.0–1.3 traces have no principal and reject that
field. Offline scoring retains the label and makes missing/unknown identity for
permission-bearing cases INVALID (`principal_evidence_missing`). S0 groups by
principal/intent/variant with five trials per role per side per cell, and rejects
incomplete role batches. Legacy unlabelled report bytes are unchanged.

Principal manifest 1.0 adds optional `denial_markers` with required full-message
`message_regex`, optional integer `code` and optional `data_shape` (exact RPC data
keys mapped to full-value regexes for strings/numbers). Constraints within a marker
AND, markers OR. The default is empty. Denied requires an exact raw JSON-RPC error
or single-text-block tool-error shape; extra keys, undeclared data and duplicate
JSON members are INVALID. See [the allowlist invariant](principals.md). Credential
detection labels INVALID diagnostics only and cannot establish or veto Denied.
HTTP failures (including 401/403), transport failures and unrecognised errors are INVALID.
Release 1.0 rejects permission-bearing cases and principal evidence/configuration,
including plans and cached/current rows, until a release contract for roles exists.
The parity corpus adds a missing-principal INVALID fixture and a 27th reason code;
the reviewed parity floor is unchanged.
