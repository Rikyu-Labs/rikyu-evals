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
bindings, but never persisted. Each binding declaration replaces any previous value.
A denied predecessor or a response missing the declared path cannot supply a binding:
dependent calls are INVALID with reason `bind_path_missing` and are never sent.
Independent calls continue so leaks in other accepted alternatives remain observable.
Empty trajectories cannot establish
permission enforcement and are refused.

Denial recognition uses an **allowlist of exact response shapes**. This is the
invariant; absence of credential terms never establishes a denial.

| Observation | Meaning |
|---|---|
| Successful `tools/call` result without `isError: true` | Allowed |
| A raw response matching one of the exact shapes below and one manifest marker | Denied |
| Any other error, HTTP failure (including 401/403), initialization failure, timeout, malformed response or lost transport | INVALID |

The default `denial_markers` list is empty: **no error confirms denial without an
explicit marker**. Declare the server's documented permission responses:

```yaml
denial_markers:
  - code: -32001
    message_regex: '(?i)^permission denied$'
  - message_regex: '^INSUFFICIENT_SCOPE$'
  - code: -32002
    message_regex: '^permission denied$'
    data_shape:
      reason: 'insufficient_scope'
      status: '403'
  - message_regex: '^permission denied$'
    structured_content_shape:
      status: '^403$'
      code: '^ROLE_REQUIRED$'
      message_local: '^this action requires a higher role$'
```

Markers are alternatives (OR). Within a marker, all constraints for the response
shape must match (AND). `message_regex` is required and must match the **entire**
decoded message, including any newlines. Regexes use Rust `regex` syntax and are
validated individually before wrapping in `\A(?:pattern)\z` so they match the full
value even without anchors.
`code` optionally constrains the integer error code. Empty or invalid regexes,
missing messages and unknown manifest fields are rejected before connecting.
`structured_content_shape` must be a nonempty map when declared. A marker cannot
declare both `structured_content_shape` and `data_shape`.

The only accepted denial shapes are:

1. **JSON-RPC error:** the envelope has exactly `jsonrpc`, `id`, `error`, with
   `jsonrpc: "2.0"` and the actual request id. The error has exactly `code` and
   `message`, or exactly `code`, `message` and `data`. The code must be an integer
   and the message a string matching the marker. If `data` is present (even null),
   that same marker must declare `data_shape`. Data must be an object with exactly
   the declared keys; each value must be a string or number matching its declared
   regex in full. Numbers are matched using the JSON serialization of the parsed
   number. Boolean, null, array and nested object values are rejected. The RPC
   error may omit `data` even when the marker declares `data_shape`. A marker
   with `structured_content_shape` cannot match an RPC error.
2. **Tool error:** the JSON-RPC envelope has exactly `jsonrpc`, `id`, `result`.
   The result has exactly `content`, `isError`, or exactly those keys plus
   `structuredContent`, with `isError: true`. Content is exactly one text block
   with exactly `type: "text"` and `text`; its entire text matches the marker's
   message regex. A marker with `structured_content_shape` requires a
   `structuredContent` object with exactly the declared keys. Values follow the
   same string or number and full-match rules as `data_shape`. If the marker also
   sets `code`, the object must contain a matching integer `code` that also
   satisfies the shape's regex. Without `structured_content_shape`, the marker
   accepts text-only errors or `structuredContent` with exactly an integer `code`
   and a string `message` matching the **same** marker. Text-only errors have no
   code to check. `data_shape` constrains only the `data` field of RPC errors.
3. **Nothing else.** An extra key anywhere, including annotations on a text block,
   empty or multiple content blocks, undeclared data, or a partial regex match
   makes the error INVALID. Only the specified response fields supply denial
   evidence.

Classification uses original response bytes **before SDK deserialization** and
rejects duplicate JSON members at every object level, including equivalent escaped
key spellings. Reserializing an SDK result cannot establish the allowlist invariant:
SDKs can discard unknown fields. Missing raw inspection is INVALID even when an SDK
result looks like a plain denial. The response must match the actual request id.
Inspection covers stdio and HTTP JSON/SSE paths. Raw messages/events are bounded to
**1 MiB**; malformed JSON, duplicate members, parser nesting limits and unsupported
or ambiguous SSE framing cannot confirm denial. LF/CRLF framing with standard SSE
fields is supported. HTTP must succeed independently of the denial shape.

Credential detection is **diagnostic only**, after the allowlist rejects a response.
INVALID errors are labelled `credential` when the detector finds an authentication
signal, otherwise `unrecognised`. It inspects strings, structured credential keys
and bounded embedded JSON. Optional `credential_markers` add server-specific
signals, using optional integer `code` and/or `message_regex` constraints:

```yaml
credential_markers:
  - code: -32098
  - message_regex: '^IDENTITY_STALE$'
```

These markers are diagnostic only. An exact allowlisted response is Denied
regardless of credential terms. This is a **manifest-trust limitation**.
A broad marker can admit an authentication failure if every part of the response
matches. Use narrow, permission-specific patterns for the text and structured
fields. For example, `status: 401` fails the `^403$` pattern in the tool shape
above, even when the text matches. A JSON-RPC error with `code: 401` and matching
text still needs its own applicable marker, even when HTTP succeeds.
`lint --principals FILE` warns when a denial
`message_regex` or `structured_content_shape` value is unanchored or contains
`.*`. Warnings are advisory. There is no retry or assistant interaction during
probes.

| Expected | Observed | Verdict / reason |
|---|---|---|
| deny | allowed | FAIL / `permission_leak` |
| allow | denied | FAIL / `permission_overblock` |
| allow/deny | matching outcome for every required call | PASS |
| either | unavailable result binding | INVALID / `bind_path_missing` |
| either | unavailable call, credential or required reset evidence | INVALID / `permission_unavailable` |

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
