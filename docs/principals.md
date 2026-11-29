<!-- WHY: make optional role testing explicit, deterministic and safe to adopt on permission-enforcing targets. -->
# Principals and permission probes

Use roles only when the target system enforces role permissions. Principals are optional.
With none declared, existing cases, report JSON/Markdown/CSV and run behavior retain
their legacy representation. No particular role count is built into the toolkit.
The only shipped manifest is the [two-role synthetic example](../examples/principals/README.md).

A separate manifest (`--principals FILE`, schema 1.0) contains a `principals` list:

```yaml
schema_version: '1.0'
principals:
  - id: viewer
    headers_env: RIKYU_VIEWER_HEADERS
  - id: admin
    headers_file: admin.headers
```

Each id is a unique lowercase ASCII label (letters, digits, `_`, `-`; starts with a
letter or digit). It is not proof of account identity or a real role. Exactly one
`headers_env` or `headers_file` is required per entry. Each source contains newline
separated `NAME: VALUE` headers, just like `--server-header-env`/`--server-header-file`.
File paths resolve relative to the manifest. Never put header values in cases or the
manifest. Keep actual manifests and header files in private configuration.

All principals' header values are registered with the same process-lifetime credential
scrubber before execution, including roles outside the default assistant selection.
The existing eight-character minimum applies to the protected credential parameter,
including the bare parameter of Bearer/Basic/Token schemes. Empty sources, malformed
headers, duplicate header names and reserved transport headers are refused. Headers
require an HTTP target; they cannot be combined with ordinary `--server-header*`
flags when principals are declared. Reports contain labels, never source paths or
credential values. Scrubbing is defense in depth; arbitrary transformations of secrets
cannot be detected. Probe reports intentionally omit raw arguments, results and errors.

Case schema 1.2 adds an optional case-level map:

```yaml
permissions:
  viewer: deny
  admin: allow
```

The map must name exactly the declared principals, with `allow` or `deny` values.
`lint --principals FILE` checks this without reading credentials. Case-level policy
keeps each cell unambiguous: every accepted call in every alternative trajectory has
the same expectation. Split mixed-permission operations into separate cases. Existing
cases may omit the map; the probe selects only cases with permission expectations.
Assistant runs still evaluate their ordinary behavioral cases, including cases without
permission expectations. Permission policy does not reinterpret assistant trajectory scoring.

`probe` is a dedicated model-free command, so it never constructs a provider or spends
model requests. It opens a fresh MCP session for each principal × case × accepted
trajectory and invokes each accepted tool call once; prompt variants are not multiplied.
Arguments must use concrete `eq` predicates with object paths, or references to earlier
observed result bindings. Array paths and other argument operators are refused before
connection; narrow such cases into executable examples. Results are normalized for
bindings, but never persisted. A denied predecessor cannot supply a binding: dependent
calls are INVALID, not guessed or silently passed. Independent calls continue so leaks
in other accepted alternatives remain observable. Empty trajectories cannot establish
permission enforcement and are refused.

Denial recognition requires confirmed permission evidence:

| Observation | Meaning |
|---|---|
| Successful `tools/call` result without `isError: true` | Allowed |
| An MCP/tool error satisfying the complete fail-closed invariant below | Denied |
| HTTP failures (including 401 and 403), default or manifest credential markers, unrecognised MCP/tool errors, initialization failure, timeout, malformed protocol response, or lost transport | INVALID |

The conservative default is an empty `denial_markers` list: **no error confirms
denial without a marker**. Neither `isError: true` nor an RPC error alone proves permission
enforcement. Declare only your server's documented permission-specific errors:

```yaml
denial_markers:
  - code: -32001
    message_regex: '(?i)^permission denied(?:$|:)'
  - message_regex: '^INSUFFICIENT_SCOPE$'
```

Markers are alternatives (OR). Within one marker, all supplied fields must match
(AND); supply `code`, `message_regex`, or both. Codes are integers and regexes use
Rust `regex` syntax; invalid/empty expressions and empty markers fail manifest
validation before connecting. RPC codes come from the error object. Tool codes come from top-level
`code` in `structuredContent`, or in JSON text content. Normalization validates the
tool result and selects its code, but **the normalized value is not a separate
source of message candidates**.

**Fail-closed invariant:** an error is Denied only when **all** of the following
hold: the original response bytes were parsed with duplicate-member detection and
inspected **before any SDK deserialization**; no object anywhere in the raw
response or any decoded embedded JSON contains duplicate members (including keys
with equivalent JSON escapes); inspection completed within every size, depth
and decode limit; the candidates include decoded content-block transcripts and
structured authentication signals; a manifest denial marker matches; and **no
credential signal of any kind** matches. Otherwise the error is **INVALID**.
Reserializing an SDK result is never evidence of complete inspection: SDKs can
discard unknown fields. Missing raw inspection is INVALID even when the SDK result
looks like a plain denial. The raw JSON-RPC result/error is matched to the actual
request id; inspection runs before forwarding bytes to the SDK on stdio and
HTTP JSON/SSE paths. Raw JSON messages/SSE events are bounded to **1 MiB**;
malformed raw JSON, duplicate members or the JSON parser's nesting limit cannot
confirm denial. Duplicate members are detected during parsing, before constructing
`serde_json::Value` maps that would discard earlier occurrences.
Unsupported or ambiguous SSE framing is likewise INVALID; the inspection tap
accepts LF/CRLF framing with standard SSE fields.

One shared collector builds the candidate set from that original raw RPC error
object or tool result:

1. Recursively walk every object and array. Every decoded JSON string value is a
   candidate, including unknown fields, metadata, `structuredContent` and all
   content blocks.
2. Decode embedded JSON and recursively inspect the decoded value. Allow at most
   **4 successive embedded-JSON decodes** per path, with each string and transcript
   limited to **64 KiB (65,536 UTF-8 bytes)**. Ordinary object/array traversal does
   not consume that depth. Plain text is terminal text; strings beginning with
   `{`, `[` or `"` after whitespace are JSON candidates and **must decode**.
   Any failed candidate decode or exceeded size/depth limit makes the call INVALID;
   retaining an undecoded string never establishes absence of credential evidence.
3. Split every visited string into lines; each line is also a candidate (Rust
   `str::lines`: LF/CRLF separators, no trailing empty line). Keep the complete
   string as well, so anchored whole-string and multiline regexes still work. JSON
   candidates on lines within otherwise plain text must decode and are inspected too.
4. Preserve the original top-level `content` array's text blocks in order, joined
   with `\n`, without trimming. Add this exact transcript **and inspect its decoded
   JSON strings too**, under the same bounds. Build it only from that original
   array, never from recursively harvested nested text or arbitrary leaves.
5. Inspect structured signals at every level, including decoded embedded JSON and
   transcripts. A key matching credential terms (including `unauthenticated`,
   `auth`, `token`, `credential`, `expired`, the default detector below or manifest
   credential regexes) is credential evidence **regardless of its value**, including
   true, false, null, numbers, strings and empty arrays/objects. Matching is
   case-insensitive and substring-based, subject to configured marker code/regex rules.
   Any numeric field named `status`, `http_status` or `code` (case-insensitive)
   equal to **401 or 407** is credential evidence, even without credential text.

Credential checks inspect **all** candidates and structured signals before any
can confirm denial. A default or manifest credential marker matching any candidate
makes the call INVALID, even if a different candidate matches a denial marker.
Markers apply only to RPC errors or `isError: true` tool results, never successful
tool payloads. **HTTP 403 alone is INVALID**, as are all other non-2xx HTTP
failures; it cannot confirm denial even when a denial marker is configured.

Credential/authentication signals take precedence over configured MCP/tool denials.
The default detector matches code 401 and case-insensitive substring-style terms:
`token`/`tokens`, `bearer`, `credential`/`credentials`, `authenticat`,
`unauthenticated`, `unauthorized`/`unauthorised`, `expired`, `invalid key`, `api key`,
`session expired`, `login required`, and HTTP 401 text. It also recognises
expired/invalid/missing/revoked credentials, tokens, sessions, JWT, API keys or
authentication markers, including underscore/hyphen separators and phrases such as
`invalid_token` and `token has expired`. There are no word-boundary restrictions:
`tokenize`, `credentialing`, `reauthenticate` and `1401` also match. These
conservative defaults cannot be narrowed by the manifest.

Add server-specific signals with optional `credential_markers`; these extend the
default detector and cannot disable it. They use the same code/regex format,
OR/AND matching rules and validation as `denial_markers`:

```yaml
credential_markers:
  - code: -32098
  - message_regex: '^IDENTITY_STALE$'
```

All credential candidates are evaluated before any denial marker for both RPC
errors (including error data) and `isError: true` tool results. A message matching
both is INVALID: `permission denied: invalid access token` and
`permission denied: expired bearer token` cannot confirm denial even with the
`^permission denied(?:$|:)` marker above. `permission denied` alone matches that
denial marker, so an expected-deny call is Denied/PASS.

Unknown errors remain INVALID. Avoid generic error
codes and broad regexes: declare permission-specific signals, never a catch-all.
There is no retry or assistant interaction; authentication failure cannot PASS an
expected-deny call.

| Expected | Observed | Verdict / reason |
|---|---|---|
| deny | allowed | FAIL / `permission_leak` |
| allow | denied | FAIL / `permission_overblock` |
| allow/deny | matching outcome for every required call | PASS |
| either | unavailable call, credential, binding or required reset evidence | INVALID / `permission_unavailable` |

A FAIL established by a call survives a later unavailable binding, state or transport.
Each permission cell must pass: low-risk trial thresholds never excuse a probe failure.
These are permission verdicts, not assertions that a tool's business result is correct.

The entire selected matrix is checked before any connection. Probe write tools are
refused by default using the local ontology's `read_only` declarations. An explicit
`--allow-write-probe` permits only the calls in accepted case trajectories. Verify
that ontology declarations are accurate. A successful unauthorized write is a real
side effect; use disposable/canary resources. Every alternative trajectory can write.
`--allow-write-probe` is not rollback support.

State mode has the same execution policy as assistant runs: `reset` (default) calls
`rikyu/reset`, snapshots and settles each trajectory; failures of required reset,
settle or snapshot evidence make the cell INVALID unless a permission violation is
already observed. `observe` snapshots without reset/settle, recording availability;
`none` sends no state-control requests. Probe permission verdicts do not score the
case's final-state assertions or event feed. Observe/none provide no fixture isolation
or cleanup, and a read-only tool probe in reset mode still changes state through reset.
The write-tool refusal occurs before any reset or initialize request.

For a permission-enforcing target, supply real private header sources first:

```sh-live
rikyu-evals probe --principals private/principals.yaml --cases private/permission-cases --server-url https://mcp.example.test/mcp --state-mode none --output evals/reports/permissions
```

The command writes `report.md`, `report.json` and `report.csv`. A principal × case
grid appears in Markdown and JSON only when more than one principal was exercised.
The grid takes FAIL before INVALID before PASS across the case's rows. Row and cell
identities preserve principal labels; CSV appends a `principal` column when labels
are present and reuses existing quoting, formula guards and scrubbing. Legacy CSV
retains its original columns. The probe arm is named `probe` in CSV.

Assistant execution uses the **first manifest entry** by default. Opt into the full
role matrix explicitly and inspect the multiplied plan before execution:

```sh-live
rikyu-evals run --plan --allow-unqualified --principals private/principals.yaml --principal-matrix --server-url https://mcp.example.test/mcp --model openai:your-model --state-mode none
rikyu-evals run --allow-unqualified --principals private/principals.yaml --principal-matrix --server-url https://mcp.example.test/mcp --model openai:your-model --state-mode none --output evals/reports/assistant-roles
```

Planning does not resolve principal credentials or connect. Execution uses separate
trace directories/run ids for each role and a combined report. API request and client
run caps apply across roles, not once per role. Headless execution retains the chosen
client isolation policy. Reports continue to mark unqualified exploratory transports.
Trace schema **1.4** requires `run_meta.principal`: a label for a principal run,
explicit `null` for an unlabelled run. API and headless runners set it before
recording any evidence; it survives transport selection and client handoff. Legacy
1.0–1.3 traces have no principal and cannot claim one. Offline `score` emits the
trace principal in its assessment and returns INVALID (`principal_evidence_missing`)
when a permission-bearing case has missing or unknown principal evidence. No role
is inferred from paths, trial ids or report annotations.

S0 reads principal identity from each trace and keys cells by principal, intent
and variant. Each role requires five trials per side in every cell (60 per side
per role); JSON cells carry the principal and Markdown cell ids include it.
A single viewer FAIL plus four admin PASS trials is incomplete evidence for two
roles and is rejected, never pooled into a 4/5 PASS. Ordinary report, grid and CSV
aggregation likewise separates principals. Legacy unlabelled reports retain their
existing representation; newly recorded unlabelled traces use 1.4 with null.

Release rejects **all permission-bearing cases**, even without `--principals` and
under `--release --plan`. It also rejects principal configuration and cached/current
principal evidence, including principal labels retained when converting report rows
to release evidence. No principal-free release slots can satisfy a permission case.
These are explicit errors until a release contract for roles exists: verified
subject/tenant binding, authentication epochs, per-role slots and evidence changes
remain deferred. Permission probes are exploratory evidence, not transport
qualification or release approval.
