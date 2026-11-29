<!-- WHY: make offline verification and mutation safety discoverable without running live clients. -->
# Verification scripts

Run `sh scripts/static_suite.sh` from the checkout for the static lane. It runs suite/lane guards, scratch-safety checks, documentation examples, all retained negative controls, and workspace tests, continuing after failures and returning nonzero if any fail. Run this lane **outside the restrictive sandbox**: local HTTP fixture servers need localhost binding. It needs cached Cargo dependencies, Python 3, Git and a shell, but no model keys or real clients.

On Linux, `cargo run` injects `SSL_CERT_FILE`/`SSL_CERT_DIR` into child
processes. HTTP(S) runs refuse these ambient CA overrides by design. Build
first, then run `./target/debug/rikyu-evals` directly (or use
`$CARGO_TARGET_DIR/debug/rikyu-evals` with a custom target directory).

`cargo_test.py` builds selected test targets with Cargo JSON artifacts, then runs
each test binary from its package directory with both CA overrides removed.
Nested test harnesses and CI share this entry point; libtest filters and flags
follow the usual Cargo syntax. All selected binaries run even after a failure.
Product commands and directly invoked test binaries still reject ambient CAs.

`python3 scripts/docs_check.py` builds the locked debug binaries, discovers every repository `README.md` plus `CONTRIBUTING.md`, `docs/pilot-onboarding.md`, and `docs/first-run-guide.md`, and executes each `sh` fence from the repository root with debug binaries on PATH. Each block gets a fresh `sh -eu`; failures include file/line and are never swallowed. `sh-live` blocks are listed but never executed. Use `sh` only for self-contained offline, keyless examples; expected nonzero exits must be asserted explicitly inside the block. Do not put the checker or the full static suite inside a checked block (recursion). Commands requiring operator artifacts are described inline rather than made into misleading runnable offline examples.

```sh
python3 scripts/suite_guard.py --lanes-only
```

`static_controls.py` enumerates `negative-controls/*.sh`, mutation scripts, and negative-control Python entry points. `suite_guard.py` checks collection against `fixtures/test-floor.json` and the explicit lanes; only reviewed changes use `--approve`. `scratch_controls_check.py` proves the caller guard detects altered tracked bytes.

All mutation harnesses are scratch-only. `scratch_controls.isolated_main` copies the current files into a temporary repository before mutation; `checkout_guard` hashes the caller's tracked contents/modes before and after. Logs are printed from scratch, never written over reviewed checkout evidence. `RIKYU_CONTROL_TARGET` can share a disposable compilation target across harnesses. Never bypass the guard to get a passing control.

The `brief07`, `brief08`, `brief12`, `brief15`, and `brief17` mutation harnesses cover budgets/release, report exits, coverage gaps, naming/recorder bytes, and HTTP freshness/transport. The `brief18_qualification_mutations.py` harness covers NC-61 and NC-62 with independent fail-closed, marker, release-opt-in, cache-exclusion and digest mutations; static discovery includes it automatically. The `brief18_headless_mutations.py` harness covers NC-66: header/CA leakage through argv, environment and MCP definition, replacement of the active endpoint, and direct-upstream guard bypasses through CLI and library entry points. Static discovery includes it automatically. Other entry points cover MCP, providers, parity, redaction, provenance, snapshots, suite floors/lanes, and static policy checks. Every control needs baseline green, the intended mutation assertion red, exact restoration, and restored green. Bind-denied is blocked, not successful evidence.

`author_fixtures.py` records independently specified synthetic expectations; review generated changes, never bless the scorer's own answers. `production_profile_check.py` and `rename_contract.py` test build/profile and one-file rename contracts in scratch.

After changing authored bytes, stage all intended files and run `CARGO_NET_OFFLINE=true cargo run --locked -q -p rikyu-evals-cli -- provenance refresh`. New/changed entries become pending; reviewers supply origins/review dates and approve fresh detached pins. A refresh is not approval. See [CONTRIBUTING](../CONTRIBUTING.md).

`brief21_qualification_mutations.py` covers NC-67: skip the evidence digest,
hash the path instead of bytes, skip the source revision, accept a missing file,
and persist a qualification result across CLI invocations. Static controls discover
it automatically. Each control prints the exact landed source diff before running
the named CLI regression, including fixture decoy proofs, and requires an assertion
failure followed by exact restoration and green. It and the qualification-sensitive
NC-40/61/62 and rename harnesses compile scratch source against read-only source Git metadata
so their binaries have the source revision; they never invent a qualification revision
or commit. The source checkout remains guarded against changes.

Release builds use `build-release.sh` (clean tag required) or `build-release.sh --dev`
(never publishable). `release_check.py` runs every production layer; its CLI has no
layer-skip option. `release_contract.sh <candidate-dir> <evidence-dir> [--dev]`
also runs controls against a separately prepared dev generation, including the
stock-Linux smoke. Image pinning and Docker commands belong to the orchestrator;
prepare the pinned build images before running release builds. Builds and the static suite limit Cargo to
four jobs.

`prepare_nc68_artifacts.sh --rebuild` rebuilds the entire genuine artifact store;
there is no digest-only refresh. Every reader honours `NC68_STORE` (default
`target/nc68-artifacts`). `release_artifact_mutations.py` audits scratch copies
without Docker; `release_contract_controls.py` runs full CLI checks with Docker.
Missing/stale stores and unprepared decoys exit 2 and print `BLOCKED`, never
green. `release_unit_tests.py` uses the bundled genuine map excerpts in both linker formats. `pilot_onboarding_check.py` checks public finding instructions
and the first-run guide; static discovery runs its `nc69_mutations.py` harness and
`brief23_pilot_report_mutations.py` alongside NC-68 exactly once.

Release dependency checks use `release/dependency-baseline.toml`, an independent snapshot of the public export’s allowed package identities. Review baseline changes separately from candidate lock changes.

`python3 scripts/third_party_notices.py` writes `THIRD-PARTY-NOTICES.txt` offline
from the normal dependency graphs for both release targets and the local Cargo
registry license/notice files. Dev, build-only, and proc-macro tools are excluded.
`--check` checks the committed output; missing local licenses fail generation.
`python3 scripts/notices_decoy.py` removes a compiled-crate section and proves
the production release notices layer rejects it, then accepts exact restoration.
`build-release.sh` places notices beside the two archives and lists all three
assets in SHA256SUMS. Archive contents remain exactly the two binaries.

The Linux `ac_15_4_e_network_observed` test reports `SKIP` with a reason when the Docker executable is absent or
`RIKYU_PILOT_OBSERVER=unprovisioned` explicitly opts out. Any other value fails. With Docker present, an unavailable daemon,
missing observer image, or failed tracing is an error. Host runs use the local
`rikyu-pilot-observer` image (override with `RIKYU_PILOT_OBSERVER_IMAGE`) by its
inspected immutable ID and launch it with `--network none`. The image must support
the supplied Linux binary's ABI. Runs already inside the prepared network-none
container use its tracer directly.

CI does not build this image: `release/Dockerfile.pilot-observer` needs a reviewed
offline `observer-apks` build context absent from this checkout, and the
`build-musl` pin in `release/images.lock` is a local image ID, not a pullable
registry digest. CI uses the explicit opt-out and records it in the step summary. Fix the pin in
`release/images.lock` and provision the reviewed APK closure and image to remove
the opt-out and run the Docker evidence lane. Without the opt-out, a missing
image fails instead of claiming evidence.
