<!-- WHY: give users reproducible entry points and explicit limits. -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png">
    <img alt="rikyu/evals" src="docs/assets/logo-light.png" width="360">
  </picture>
</p>

<p align="center"><strong>Does the model call the right tool?</strong><br>
Evals for MCP servers: per model, per client, per release.</p>

<p align="center">
  <a href="https://evals.rikyulabs.com">Website</a> ·
  <a href="LICENSE">MIT license</a> ·
  <a href="https://github.com/Rikyu-Labs/rikyu-evals/issues">Report a finding</a>
</p>

<p align="center"><a href="https://evals.rikyulabs.com"><img alt="Landing page at evals.rikyulabs.com" src="docs/assets/screenshot-hero.png" width="860"></a></p>

# rikyu-evals

The toolkit evaluates whether models and MCP clients call the intended tools.
It checks accepted trajectories, forbidden actions, and recorded state against cases.
It produces evidence and per-model/client verdicts for release decisions.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.png">
  <img alt="Four steps: write the case, point it at your server, run models and clients, read the verdict. The case goes to a model or client, a recorder sits between it and your MCP server and writes every call and result, and the trace feeds a verdict grid of PASS, FAIL or INVALID per case and model" src="docs/assets/how-it-works-light.png" width="860">
</picture>

## A case, and the run

A case is a YAML file: the prompt in each language, the tool calls you accept, and the ones you forbid. One command runs it against API models or a headless client. The picture shows an excerpt; the full case is [fixtures/cases/ambiguous.yaml](fixtures/cases/ambiguous.yaml).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/landing-cases-dark.png">
  <img alt="An excerpt of the case file fixtures/cases/ambiguous.yaml next to the run commands for API models, a headless client and your own server" src="docs/assets/landing-cases-light.png" width="860">
</picture>

Each cell of the result is PASS, FAIL or INVALID for one case on one model or client. The first matched run (2026-11-14, synthetic deployment sandbox, Thai and English, five trials each):

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/landing-results-dark.png">
  <img alt="Results table: twelve intent variants, API and client arms, all 5/5 PASS and in agreement" src="docs/assets/landing-results-light.png" width="860">
</picture>

This image predates the public source export. The build ids in it (53cf808, e8eacc7) are pre-export commits that are not in this repository's history. The public v0.1.3 tag is 4b308d6.

## Optional role permissions

For servers that enforce role permissions, use a separate principal manifest and
case-level allow/deny expectations. `rikyu-evals probe` calls accepted tools directly
without a model and writes a role × case PASS/FAIL/INVALID grid plus CSV. Write tools
require `--allow-write-probe`; review state mode and use isolated resources.
Assistant role matrices require explicit `--principal-matrix`; the default uses one
principal. Existing runs without principals keep their report format and behavior.
See [principals and permission probes](docs/principals.md) and the
[two-role synthetic example](examples/principals/README.md).
Denial requires a manifest error marker without credential evidence; HTTP failures remain INVALID.
Trace 1.4 preserves principal identity for offline scoring and S0. Release rejects
permission cases and principal evidence until a release contract for roles exists.

## Status and installation

The toolkit is open source under the [MIT license](LICENSE). Prebuilt binaries for macOS arm64 and Linux x86_64 are on the [v0.1.3 release](https://github.com/Rikyu-Labs/rikyu-evals/releases/tag/v0.1.3). To build from source instead (Rust with edition 2024 support):

```text
git clone https://github.com/Rikyu-Labs/rikyu-evals.git
cd rikyu-evals
cargo build --workspace --locked
./target/debug/rikyu-evals --help
```

The binary installation example below uses v0.1.3, the first public release, built from tag `v0.1.3` (4b308d6). Bring your own model keys (BYO); no model service or credits are included. Published binary packages cover macOS arm64 and Linux x86_64 (static musl). Other platforms require a source build and are not qualified release targets.

Release packages target `linux-x86_64` and `macos-arm64` and include `SHA256SUMS`. Build from source if an archive is unavailable. Verify `SHA256SUMS` before use with `shasum -a 256 -c SHA256SUMS` on macOS, or `sha256sum -c SHA256SUMS` on stock Linux images that lack `shasum`.

Binary releases also provide `THIRD-PARTY-NOTICES.txt` as a separate asset listed in `SHA256SUMS`. The installer downloads and verifies it, then retains it beside the installed binaries; keep it for redistribution. The archives contain exactly the two executables.

Start with the [first-run guide](docs/first-run-guide.md). To share a finding, see [reporting findings](docs/pilot-onboarding.md).

With GitHub CLI installed, download into a new empty directory. This block needs network access; the archive must hold exactly its two binaries under one top directory, so both binaries remain together:

```sh-live
mkdir toolkit-v0.1.3
cd toolkit-v0.1.3
gh release download v0.1.3 --repo Rikyu-Labs/rikyu-evals --pattern '*.tar.gz' --pattern SHA256SUMS --pattern THIRD-PARTY-NOTICES.txt
VERSION=0.1.3
TARGET="$(uname -s | sed 's/Darwin/macos/' | tr '[:upper:]' '[:lower:]')-$(uname -m)"
TOP="rikyu-evals-$VERSION-$TARGET"
ARCHIVE="$TOP.tar.gz"
STAGE="$TOP-unpacked"
NOTICES=THIRD-PARTY-NOTICES.txt
TOOLKIT_EXE=
sumcheck() { if command -v sha256sum >/dev/null 2>&1; then sha256sum -c "$@"; else shasum -a 256 -c "$@"; fi; }
ESC=$(printf '%s' "$TOP" | sed 's/[.]/[.]/g')
SUMPAT="^[0-9a-f]{64} [ *]${ESC}[.]tar[.]gz\$"
NOTICEPAT='^[0-9a-f]{64} [ *]THIRD-PARTY-NOTICES[.]txt$'
if [ -f "$NOTICES" ] && [ "$(grep -acE "$NOTICEPAT" SHA256SUMS 2>/dev/null)" = 1 ] && grep -aE "$NOTICEPAT" SHA256SUMS | sumcheck - &&
  [ -f "$ARCHIVE" ] && [ "$(grep -acE "$SUMPAT" SHA256SUMS 2>/dev/null)" = 1 ] && grep -aE "$SUMPAT" SHA256SUMS | sumcheck - &&
  [ "$(head -c 3 "$ARCHIVE" | od -An -tx1 | tr -d ' \n')" = 1f8b08 ] && gzip -t "$ARCHIVE" 2>/dev/null && NAMES=$(tar -tzf "$ARCHIVE") && LISTING=$(tar -tvzf "$ARCHIVE") &&
  [ "$(printf '%s\n' "$NAMES" | wc -l | tr -d ' ')" = 2 ] && [ "$(printf '%s\n' "$LISTING" | wc -l | tr -d ' ')" = 2 ] &&
  [ "$(printf '%s\n' "$NAMES" | grep -cxF "$TOP/rikyu-evals")" = 1 ] &&
  [ "$(printf '%s\n' "$NAMES" | grep -cxF "$TOP/rikyu-evals-sandbox")" = 1 ] &&
  [ "$(printf '%s\n' "$LISTING" | grep -cE ' (link to|->) ')" = 0 ] &&
  [ "$(printf '%s\n' "$LISTING" | grep -cE "^-rwxr-xr-x .* ${ESC}/rikyu-evals\$")" = 1 ] &&
  [ "$(printf '%s\n' "$LISTING" | grep -cE "^-rwxr-xr-x .* ${ESC}/rikyu-evals-sandbox\$")" = 1 ] &&
  mkdir "$STAGE" && tar -xzf "$ARCHIVE" -C "$STAGE" &&
  [ "$(find "$STAGE" -print | wc -l | tr -d ' ')" = 4 ] &&
  [ "$(find "$STAGE/$TOP" -type f -links 1 \( -name rikyu-evals -o -name rikyu-evals-sandbox \) -print | wc -l | tr -d ' ')" = 2 ] &&
  cp "$NOTICES" "$STAGE/$TOP/$NOTICES"; then
  TOOLKIT_EXE="$PWD/$STAGE/$TOP/rikyu-evals"
fi
if [ -n "$TOOLKIT_EXE" ] && [ -x "$TOOLKIT_EXE" ]; then
  export PATH="$(dirname "$TOOLKIT_EXE"):$PATH"
  rikyu-evals --help
else
  echo "no usable published binary for $TARGET: $ARCHIVE or $NOTICES is missing, SHA256SUMS has no single line for either asset, a checksum failed or no sha256sum/shasum was found, the archive is not gzip or could not be listed or is not exactly the two regular 0755 binaries under $TOP, the notices could not be retained, or $STAGE already exists (use a new empty directory); build from source (see below)" >&2
  false
fi
```

Keep this PATH setting in your shell configuration if desired. Obtain the matching source checkout for the corpus, snapshots, and offline checks below; run them from its root. Source prerequisites: Rust/Cargo supporting edition 2024, Python 3, Git, and cached locked dependencies. Build offline:

```sh
CARGO_NET_OFFLINE=true cargo build --workspace --locked
./target/debug/rikyu-evals --help
```

If the Cargo cache is empty, populate it in an authorized network-enabled environment first. The debug CLI locates the sibling sandbox binary automatically.

## Five-minute offline quickstart

No keys, paid calls, or real clients. The model id is a planning placeholder. Snapshot discovers the bundled stdio sandbox; parity replays the independently authored sandbox corpus.

```sh
./target/debug/rikyu-evals plan --model anthropic:planning-only --trials 5
./target/debug/rikyu-evals snapshot
./target/debug/rikyu-evals coverage
./target/debug/rikyu-evals lint
./target/debug/rikyu-evals parity
```

On Linux, `cargo run` injects `SSL_CERT_FILE`/`SSL_CERT_DIR` into child
processes. HTTP(S) runs refuse these ambient CA overrides by design. Build
first, then run `./target/debug/rikyu-evals` directly (or use
`$CARGO_TARGET_DIR/debug/rikyu-evals` with a custom target directory).

Expect 70 initial requests / 560 maximum requests in the plan, six covered tools, and 125 parity fixtures with no mismatches. These checks do not execute the plan.

## Concepts

| Term | Meaning |
| --- | --- |
| Case | YAML policy for one intent: setup, risk, acceptable trajectories, forbids, optional state/clarification expectations. |
| Variant | One prompt in that case, including independently authored language variants. |
| Trial | One recorded execution of a variant with a model or client. |
| Cell | Trials for one intent, variant, and model/client. High risk requires all trials passing; other risks require at least 80%. |
| Verdict | PASS meets the case; FAIL violates it; INVALID lacks valid evidence. INVALID stays in the denominator. |
| Forbid | An observed prohibited action; it takes precedence over missing evidence and fails even an advisory model. |
| Gated / advisory | Gated cells determine thresholds; advisory cells are reported but only their forbids block. |
| Evidence | Recorded handshake, tool listing, calls/results, final text, and applicable BEFORE/AFTER state and events. |
| Freshness | Release reuse requires matching policy/schema/profile/target/build keys and evidence no older than 14 days; client isolation must also match. |

Five trials are diagnostic, not statistical certification. A missing state adapter is not a passing state check.

## Your own MCP server

Testing your server requires your own cases, ontology and fixtures. State integration is optional for cases whose verdict needs only tool trajectories and tool forbids. Start from [fixture authoring](fixtures/README.md). The CLI's stdio executable selector is named `--sandbox` even for another server. It takes an executable path, not a shell command with arguments; provide an executable wrapper if arguments are needed. A server must support the pinned initialize handshake and tool listing. The default API state mode calls `rikyu/reset` and `rikyu/snapshot` before requesting a model response. Use `--state-mode none` for tool-only evaluation of servers without a state adapter, or `observe` to probe snapshot support without reset. Reset mode uses the full `rikyu/reset`, `rikyu/settle`, `rikyu/snapshot`, and `rikyu/events` adapter contract; see [MCP modules](crates/rikyu-evals-mcp/README.md). Arbitrary servers do not automatically provide it.

Set `SERVER_BIN`, `CASES_DIR`, `ONTOLOGY_FILE`, `FIXTURES_FILE`, and a selectable `ANTHROPIC_MODEL` before this live example. Supply `ANTHROPIC_API_KEY` through your environment, never a committed file:

```sh-live
rikyu-evals run --allow-unqualified --sandbox "${SERVER_BIN:?}" --cases "${CASES_DIR:?}" --ontology "${ONTOLOGY_FILE:?}" --fixtures "${FIXTURES_FILE:?}" --model "anthropic:${ANTHROPIC_MODEL:?}" --trials 1 --max-calls 8
```

Streamable HTTP runs use `--server-url`. Set `SERVER_URL` to an `https://` or loopback `http://` MCP endpoint and `TOOL_SNAPSHOT` to your reviewed tool-schema snapshot. The HTTP profile is selected automatically:

```sh-live
rikyu-evals run --allow-unqualified --server-url "${SERVER_URL:?}" --tool-snapshot "${TOOL_SNAPSHOT:?}" --cases "${CASES_DIR:?}" --ontology "${ONTOLOGY_FILE:?}" --fixtures "${FIXTURES_FILE:?}" --model "anthropic:${ANTHROPIC_MODEL:?}" --trials 1 --max-calls 8
```

Choose `--state-mode reset|observe|none` for API or headless trials:

| Mode | State behavior |
| --- | --- |
| `reset` (default) | API trials reset the case fixture, snapshot, settle and collect events as before. The headless sandbox seeds the fixture; the headless HTTP proxy retains its existing behavior without automatic state evidence. |
| `observe` | Never reset or seed the case fixture. Probe `rikyu/snapshot` once before each trial; if supported, snapshot after execution and request events when an event forbid requires them. No `rikyu/settle` call. Unavailable snapshots/events remain missing evidence. |
| `none` | Never send any `rikyu/*` request or collect state evidence. Score tool trajectories and tool forbids normally. |

Cases with final-state assertions or event-based forbids are INVALID under
observe (`state_not_reset`), even when snapshots succeed: without reset, the
fixture start state is not established. Observations remain recorded in the
report's traces, with snapshot availability in the assessment. Under none,
these cases are INVALID (`no state adapter`). Observed forbids keep FAIL
precedence in both modes. Tool-only cases remain scoreable. The bundled headless
stdio sandbox observes its own fresh empty state in observe mode; none mode
suppresses its snapshots/events.

Reports explicitly record `observe`/`none` in the run header and JSON `state_mode`
(report schema 1.1). Omission means `reset` in schema 1.0, preserving existing
default report bytes. Release runs require `reset` before consulting cached
evidence: release evidence 1.0 cannot bind alternate state policies or prove
fixture isolation. This conservative rule also applies to trajectory-only suites.

For scheduled exploratory production and post-deploy pre-production runs, adapt
[the GitHub Actions example](docs/examples/scheduled-runs.yml). It uses `none`,
read-only upstream credentials and `--allow-unqualified`; reports carry UNQUALIFIED.
The file is an example, not an installed workflow.

Supply upstream authentication with `--server-header-env VAR` (header lines read from an environment variable) or `--server-header-file PATH` (one `NAME: VALUE` per line) so the secret stays out of shell history and process listings; repeated `--server-header 'NAME: VALUE'` also works. Every header value, and the parameter after an auth scheme such as `Bearer`, is scrubbed from traces and reports; a credential whose secret part is shorter than 8 characters is refused (exit 2) because it cannot be scrubbed safely. HTTPS MCP upstreams use rustls with OS trust roots through a single loader. Optional `--ca-file PATH` adds a PEM private CA; reports record `trust.ca_file: provided` and its SHA-256 digest, and CA changes expire release evidence as `trust policy changed`. Certificate and hostname verification cannot be disabled. Redirects are refused; plaintext upstreams must be loopback (including resolved localhost). HTTP(S) headless runs use the recording proxy only: the client receives a plain loopback `/runs/<token>/mcp` URL, while upstream headers and the CA path stay in the proxy. Provider HTTPS endpoints are supported. `--server-url` conflicts with `--sandbox` and `--release`; release HTTP target identity instead comes from release configuration. All three header flags also apply to `run --release` HTTP targets, including schema discovery, API execution and the headless proxy; credentials stay out of release configuration and saved evidence. Protocol revision is pinned to `2025-06-18`; qualification is enforced before execution. Both bundled profiles are currently unqualified: exploratory runs require `--allow-unqualified` and carry `UNQUALIFIED` in the header and every report row set (`qualification.status: unqualified` in JSON). A qualified profile requires `status: qualified`, nonempty `spec_urls`, `read_date`, `evidence_ref`, and `tested_source_revision`. `run --release` requires a qualified profile and rejects `--allow-unqualified`; unqualified or unmarked cached evidence cannot satisfy it.

## API models and real clients

Use repeated `--model anthropic:ID` / `--model openai:ID` for gated models, or `--advisory-model` for diagnostics. Anthropic uses `ANTHROPIC_API_KEY`; OpenAI-compatible services use `OPENAI_API_KEY`. Real-client runs pass the client only its own auth (`CLAUDE_CODE_OAUTH_TOKEN`); provider keys are not forwarded to the client. For OpenRouter, place its key in `OPENAI_API_KEY`, set `OPENROUTER_MODEL` to an available model id, and use the complete endpoint:

```sh-live
rikyu-evals run --allow-unqualified --model "openai:${OPENROUTER_MODEL:?}" --openai-endpoint https://openrouter.ai/api/v1/chat/completions --openai-extra-body '{"max_tokens":1024,"provider":{"allow_fallbacks":false}}' --trials 1 --max-calls 8
```

The extra body must be a JSON object; use it for endpoint-specific token limits/provider pins. Check availability and billing with your provider before running.

Claude Code headless needs an installed, authenticated client and its actual version in `CLIENT_VERSION`. By default the driver isolates HOME and cwd, allowlists environment variables, and supplies strict MCP configuration. This example runs against the bundled sandbox:

```sh-live
rikyu-evals run --allow-unqualified --client --client-version "${CLIENT_VERSION:?}" --client-tools '' --trials 1 --max-client-runs 14 --client-timeout 120
```

`--claude-bin` chooses the executable; `--client-model` selects a model; `--permission-mode` records the chosen mode. `--client-tools ''` allows MCP tools only. If you deliberately need your existing client login/settings, add `--client-isolation inherit`; that opts into the operator's HOME/cwd and changes evidence freshness. It does not guarantee authentication. Client request counts are not observable; run count and timeout are bounded.

For an HTTP(S) MCP target, replace `--sandbox` with `--server-url`. Use the same verified upstream trust and header options as API runs; `--ca-file` is needed only for a private CA. The strict client definition contains only the proxy URL. Passing an upstream URL as the client's `--sandbox` is refused with `direct upstream not supported for headless` before any call.

```sh-live
rikyu-evals run --allow-unqualified --client --client-version "${CLIENT_VERSION:?}" --server-url "${SERVER_URL:?}" --server-header-env UPSTREAM_HEADERS --cases "${CASES_DIR:?}" --ontology "${ONTOLOGY_FILE:?}" --fixtures "${FIXTURES_FILE:?}" --trials 1 --max-client-runs 2
```

## Final-answer rules

Case schema 1.1 adds optional regex groups for the final assistant answer:

```yaml
schema_version: "1.1"
# Add to an otherwise complete case with English and Thai variants.
answer:
  must_mention:
    - id: purpose
      any_of:
        en: ['(?i)deployment']
        th: ['การปรับใช้']
  forbid:
    - id: internal-name
      any_of:
        any: ['internal_lookup']
```

Every required group must match a pattern in the variant's language. Variants
containing Thai characters use `th`; other variants use `en`. Lint requires each
required group to cover all variant languages. Forbids scan all configured
languages, including `any`. A hit is FAIL with `answer_forbidden:<id>`, even if
other evidence is missing; a missing required group is FAIL with
`answer_incomplete:<id>`. Missing final text is INVALID. Redacted traces retain
pattern digests and group ids for offline scoring; missing or changed evidence
is INVALID (`answer_evidence_stale`). Cases without `answer` retain their
existing behavior. See [loader/scorer contracts](docs/core-loader-scorer.md).

## Read-only MCP for coding assistants

Run `rikyu-evals mcp --root /absolute/path/to/evaluation-workspace` to expose
`validate_case`, `lint_cases`, `plan_run` and sanitized `read_report` over stdio.
The server uses bounded inputs/outputs and confines file reads to the selected
root. It makes no network calls, spawns no targets and writes no files.
Run/execute/write tools, shell passthrough, environment/credential access and
release/provenance approval are excluded: they require separate execution and
authorization controls. See [MCP setup and safety](docs/mcp-server.md) for
tool arguments and limits. For Claude Code, replace the absolute paths and add
the stdio server:

```sh-live
claude mcp add --transport stdio rikyu-evals -- /absolute/path/to/rikyu-evals mcp --root /absolute/path/to/evaluation-workspace
```

For Cursor, add a `mcpServers.rikyu-evals` entry in `.cursor/mcp.json` with
`command` set to the installed executable and `args` set to
`["mcp", "--root", "/absolute/path/to/evaluation-workspace"]`.
The [MCP guide](docs/mcp-server.md) includes the complete JSON configuration.

## Reports and exit codes

Runs save `report.json`, `report.md`, and traces under `evals/reports/<run-id>` unless `--output` overrides it. `--run-id` must be fresh. Reports show cell fractions, FAIL/INVALID/SKIP counts, forbid counts with runs examined, usage, and latency; unknown tokens stay unknown. Re-render an existing report with `rikyu-evals report --input REPORT_JSON --output REPORT_DIR`, replacing the paths with your saved report and destination; this makes no API calls. For an entirely bundled offline scoring example:

```sh
./target/debug/rikyu-evals score --trace fixtures/traces/no-tool-0-en.jsonl --case fixtures/cases/no-tool.yaml
```

| Condition | Evaluation exit |
| --- | --- |
| Nonempty complete run; all gated thresholds pass; no forbids | 0 |
| Any tool/event forbid or answer forbidden match, including advisory | 1 |
| Gated cell below threshold | 1 |
| Advisory FAIL/INVALID without forbid, with otherwise passing gates | 0 |
| Partial run, unreachable server, illegal skip, or empty inventory | 1 |
| Release missing/stale evidence or any gated INVALID | 1 |

Export saved cells with `rikyu-evals report --input REPORT_JSON --format csv
--output REPORT_DIR`. It prints CSV and writes `report.csv`; it makes no API or
client calls. For custom cases, supply the original `--cases CASE_DIR` (and
`--ontology` / `--fixtures` if customized) so variant languages can be resolved.
Columns are case, variant (zero-based), language, model/client, arm, verdict,
semicolon-joined reasons, state mode, and run id. Trials aggregate per cell;
headless identities include client version and isolation. A forbidden match
makes the cell FAIL; otherwise any INVALID makes it INVALID, then the existing
risk pass threshold determines PASS/FAIL. CSV uses CRLF records, quotes fields,
and prefixes formula-like fields with an apostrophe. It excludes headers, keys,
raw answers and tool payloads and applies registered credential scrubbing.

Outside release mode, INVALID affects the pass fraction rather than universally overriding it. Argument parsing errors are nonzero (Clap uses 2); runtime errors use 1. Do not treat a printed report as success without checking the process exit.

## Release mode and provenance pins

`run --release` derives the full inventory from committed release configuration, never selection flags. Supply `--release-config`, `--protocol-profile`, `--tool-snapshot`, and optionally `--evidence` for cached evidence. Configuration schema 1.0 requires `protocol_profile`, `trials: 5`, exactly one Anthropic and one OpenAI gated model (`provider`, `id`), advisory models, one `claude-code-headless` client (`name`, `version`), `target`, and optional `server_build`. High-risk variants require client slots too. No ready-to-use `release.yaml` is shipped: pin your actual target/model/client choices first.

`--plan` prints pending slots without calls and can exit 1 for incomplete evidence. Without it, missing slots can launch paid API/client runs. Cached evidence is never reused without a known server build; changed case/fixture bytes, tool schemas, profile rules, target identity, build, or isolation invalidate reuse. HTTP identity includes the configured path/query, not a temporary connector. Complete evidence can avoid new calls. Release output includes `release.json` and, when execution occurs, `evidence.json`.

Provenance pins are separate from evaluation evidence: after every authored-byte change, stage and refresh the manifest, obtain per-PR review of changed entries, and update the detached working pin. Before a release obtain a separately approved release digest; refresh alone leaves review pending. Use `provenance --pin`, `--denylist-pin`, and `--release-pin` with reviewer-supplied digests. See [contribution rules](CONTRIBUTING.md).

## Cost controls and troubleshooting

Plan first. The small live examples above may stop partially at their eight-request cap; inspect the report before increasing it. Default caps are five trials, eight turns, 32 tool calls per trial, 1,000 API requests per matrix, 60 client runs, and 120 seconds per client run. `--max-calls` charges every attempted request, including errors; hidden HTTP retries/redirects are disabled. Caps leave partial evidence and a failing exit when work remains. Provider extra-body token limits complement these caps; there is no currency-cost guarantee.

| Symptom | Action |
| --- | --- |
| Not logged in / OAuth token missing | Authenticate the client in the intended environment; isolated HOME does not reuse your ordinary login. Deliberately choose inherit only when needed. |
| Protocol revision mismatch / incomplete handshake | Compare the pinned profile with actual initialize evidence; do not edit recordings to manufacture a pass. |
| Run id in use | Choose a new `--run-id` and output location; preserve old evidence. |
| HTTP 402 / no credit | Fund the selected provider account or choose an authorized endpoint/model; failed attempts still count. |
| Snapshot drift | Review schema changes before explicitly approving a replacement. |
| INVALID state evidence | Implement/reset/settle the required state adapter and inspect the trace. |
| Localhost tests fail with permission denied | Run the static lane outside the restrictive sandbox; blocked tests are not green. |

Known limits: release binaries for macOS arm64 and Linux x86_64 only; BYO keys; five-trial diagnostic thresholds; verified HTTPS upstreams with OS roots and optional private CA; loopback-only plaintext upstreams; HTTP(S) headless through the recording proxy only, with direct upstream client configuration refused; qualification enforced, with bundled profiles unqualified and exploratory opt-in required; under `--release` the qualification evidence file must match its pinned SHA-256 and the binary's build revision (AC-01.7, which protects against evidence from another commit, not local tampering of a dirty build); arbitrary state adapters are not supplied automatically. No hosted service is included.

## Further reading

[Documentation index](docs/README.md) · [Fixtures](fixtures/README.md) · [Corpus](corpus/README.md) · [Scripts](scripts/README.md) · [Contributing](CONTRIBUTING.md) · [Core](crates/rikyu-evals-core/README.md) · [MCP](crates/rikyu-evals-mcp/README.md) · [CLI](crates/rikyu-evals-cli/README.md).
