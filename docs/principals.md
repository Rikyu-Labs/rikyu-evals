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

Denial recognition is deliberately structural:

| Observation | Meaning |
|---|---|
| Successful `tools/call` result without `isError: true` | Allowed |
| Tool result with `isError: true`, a typed MCP RPC error from `tools/call`, or HTTP 403 responding to that tool POST | Denied |
| HTTP 401, initialization/authentication failure (including initialization HTTP 403), timeout, malformed protocol response, or lost transport | INVALID |

This convention treats **every** MCP/tool error as denial; servers whose errors mean
validation/business failures need narrowly authored known-good calls. No free-text
error matching or user-defined denial expressions are used in this slice. HTTP 401
never proves correct permission enforcement. There is no retry or assistant interaction.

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
Principal runs cannot use `--release`: verified subject/tenant binding, authentication
epochs, per-role release slots and release evidence changes are deferred. Permission
probes are exploratory evidence, not transport qualification or release approval.
