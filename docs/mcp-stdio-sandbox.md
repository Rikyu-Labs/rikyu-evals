<!-- WHY: document the eval-only stdio boundary, replayable evidence, and the scoped acceptance checks. -->
# MCP stdio sandbox

Historical scope: this document describes the initial stdio implementation slice.
The current crate also includes HTTP transports, provider/client integration, an
embedded recorder, and field-class redaction; see the [current MCP modules](../crates/rikyu-evals-mcp/README.md) and [redaction contract](redaction-threat-model.md).
Statements below about later work apply only to that initial slice.

The `rikyu-evals-mcp` crate supplies `rikyu-evals-sandbox`, a fresh in-memory
MCP server with six tools: `plan_deploy`, `deploy`, `promote`,
`deploy_and_promote`, `rollback`, and `get_deployment`. It has no network or
external deployment effects. Its embedded seed data comes from
`fixtures/fixtures.yaml`. Tool annotations describe the actual effects;
reset and observation never add tools to discovery.

Build with `CARGO_NET_OFFLINE=true cargo build --workspace --locked`, then run
the server with `./target/debug/rikyu-evals-sandbox`. Stdout contains only MCP stdio traffic. Use an MCP
client to communicate with it; it is not a line-oriented shell interface.

On Linux, `cargo run` injects `SSL_CERT_FILE`/`SSL_CERT_DIR` into child
processes. HTTP(S) runs refuse these ambient CA overrides by design. Build
first, then run `./target/debug/rikyu-evals` directly (or use
`$CARGO_TARGET_DIR/debug/rikyu-evals` with a custom target directory).

`StdioServer` spawns any configured command with `env_clear`, then adds only
its explicit environment allowlist and `RIKYU_EVALS_RUN_ID`. `Runner` selects
`SpawnScope::PerRun` or `PerTrial`. Connection/handshake failures return errors
containing `server unreachable`; there is no SKIP path. Connection and request
timeouts are bounded. rmcp performs protocol handling. Calls use the SDK's
single-request helper, so retries cannot happen invisibly.

The bundled data profile in `crates/rikyu-evals-mcp/profiles/initialize-v1.json`
pins rmcp 3.9.0, stdio, and protocol revision 2025-06-18. This explicitly avoids
the SDK's newer stateless default. The transport observer forwards typed SDK
messages unchanged and records a handshake only after observing the actual
request, successful result, and successfully sent initialized notification.
A new connection always has a new id and handshake. The fixture-conversation
test byte-compares serialized messages in both directions.

`Recorder::create(directory, run_id, permission_mode, attempts_observable)`
atomically reserves `<directory>/<run_id>.jsonl` with mode 0600. Create it before
connecting; a collision returns `run id in use`, with existing bytes unchanged.
Run ids cannot contain path separators. Supply the run's `traces` directory.
Each trial has id `<run>/<intent>/<variant>/scripted/<k>`, its own listing and
full discovery response, and its listing digest compared with the run baseline.
The trace uses the core `RecordKind` types, never a parallel evidence schema.
A random per-trace key produces canonical HMAC-SHA256 argument digests through
the core's existing hashing function. This slice stores synthetic evidence in
plaintext; field-class redaction is a later slice.

The runner uses `StateAdapter` to reset the selected fixture, settle, and capture
BEFORE plus its event cursor before executing scored calls. It settles again
before AFTER and fetches only events since BEFORE. Reset restores the complete
seed without emitting setup calls or events. Events remain append-only across
resets. Failed reset or bounded settle timeout records a typed state failure,
scores INVALID unless a forbid already fired, and stops further trials on that
state. Replay reconstructs that failure through `StateEvidence::from_trace`.
`NoState` permits state-independent cases; assertions or event forbids without
state evidence are INVALID.

The sandbox's eval-only custom requests are `rikyu/reset` (`fixture`),
`rikyu/settle`, `rikyu/snapshot` (snapshot plus cursor), and `rikyu/events`
(`since`). They are state-probe hooks outside `tools/list`, not scored tools.
Other servers may use a different `StateAdapter` implementation.

`Script` supplies calls and final client text without a model. Tests replay the
16 accepted fixture traces (both languages and both production paths) and the
five defect traces against the real spawned binary, compare their independent
expected verdicts and reason codes, and replay the recorded JSONL through core.
The two fixture-dependent intents also run consecutively for 15 PASS trials.
`merge_attempts` retains transcript tool-use ids, order, status and arguments;
core performs one-to-one pairing inside each trial. Refused and unconfirmed
attempts remain evidence. Only server executions can consume a paired attempt.
Permission mode and observability are in `run_meta`; a caller without a
transcript sets `attempts_observable` false rather than claiming zero attempts.

Scoped tests live in `crates/rikyu-evals-mcp/tests/stdio.rs` and the transport
observer unit test. They cover AC-01.1/01.3, AC-03.1/03.2, AC-04.1..04.5,
AC-09.1/09.6/09.8..09.11, and NC-01/06/10/32/33/34/35/44/49. AC-01.2 requires
the later HTTP adapter. No model provider, real client, production-embedded
recorder, or HTTP adapter is part of this stdio slice.

Verification:

```sh
CARGO_NET_OFFLINE=true cargo test --workspace
CARGO_NET_OFFLINE=true cargo clippy --workspace -- -D warnings
sh scripts/negative-controls/NC-32-stdio.sh --log target/control-logs/nc-32-stdio.txt
grep -v "^#" docs/provenance-denylist.txt | grep -rniEf - crates fixtures corpus
```

The mutation script checks a green scratch baseline, prints a checked diff,
requires a test assertion failure (compile failures do not qualify), restores
exact original bytes, and requires green again. It uses a separate target
directory so fixture paths refer to the scratch tree. Other scoped mutations
are available through `scripts/mcp_negative_controls.py --control`; NC-49 has
both constant-empty and constant-staged twins. Existing core NC-32/33 scripts
continue to test scorer-level handshake completeness and inheritance.
