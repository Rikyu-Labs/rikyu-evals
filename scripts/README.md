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
stock-Linux smoke. Prepare and verify the pinned build images with
`python3 scripts/image_inventory.py build` before running release builds. Builds and the static suite limit Cargo to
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

CI does not build the observer: `release/Dockerfile.pilot-observer` needs a
reviewed offline `observer-apks` build context absent from this checkout.
`ci.yml` retains its explicit observer opt-out and step summary. The release-build
workflow provides no observer coverage. The observer Dockerfile retains its old
local parent ID; separately provision its parent, reviewed APK closure and image
before removing the existing opt-out. Without that opt-out, a missing observer
image fails.

The `release-build.yml` workflow builds native `macos-arm64` on `macos-15` and
`linux-x86_64` using Docker `linux/amd64` on `ubuntu-24.04`. Both builds use
`--dev`, so `release_eligible=false`; this workflow cannot publish. It uses a
read-only token, persists no checkout credentials, and has no secrets, registry
login, tags or release step. All actions are SHA-pinned. The existing checkout/Rust pins come from `ci.yml`;
artifact action commits were verified from upstream release pages after `gh api`
failed to connect: [upload v4.6.2](https://github.com/actions/upload-artifact/commit/ea165f8d65b6e75b540449e92b4886f43607fa02)
and [download v4.3.0](https://github.com/actions/download-artifact/commit/d3f86a106a0bac45b974a628896c90dbdf5c8093).

Image baselines are content pins: the base registry digests in `images.lock`,
the SHA256 of each Dockerfile, and the SHA256 of a committed reviewed inventory.
The three `release/image-inventory-<name>.txt` files and their lock pins are
currently marked Docker-required placeholders and deliberately fail verification.
To generate a fresh baseline, run **`python3 scripts/image_inventory.py write`**
from the repository root on a machine with Docker and network access. This builds
all three images in order from their pinned bases (OpenSSL uses the newly built
musl parent), writes all inventories and updates their Dockerfile/inventory pins
in `images.lock`. Review and commit those four files before CI. Write mode grants
no verified-build receipt. Do not regenerate a baseline just to make drift green.

`python3 scripts/image_inventory.py build` rebuilds with `--no-cache`, compares
recipes and inventories exactly, pulls smoke by digest, and records inspected
local image IDs in ignored `target/release-images/verified.json`. Package drift,
missing packages, missing checksums, mirror removal, placeholders and malformed
pins fail. Alpine rows contain name, version and the installed database `C:`
checksum, cross-checked against `apk info -vv`; Debian rows use `dpkg-query -W`
identities/versions plus a SHA256 of each package's dpkg status and installed
checksum manifest. Both include exact `rustc -vV` and `cargo -V` output. The
inventory is a package metadata/toolchain baseline, not a digest of every
filesystem byte or a promise of identical image IDs across builds.
`python3 scripts/image_inventory.py extract --image sha256:<local-id>` prints
an inventory; `python3 scripts/image_inventory.py verify --name build-musl
--image sha256:<local-id>` checks it without changing the baseline. All existing
image consumers resolve the verified local IDs; `docker_ready()` also extracts
and compares current contents before executing. Missing/stale verified receipts
remain blocked. There is no environment bypass.

The default `bash scripts/build-release.sh [--dev]` still builds both targets
locally and preserves the clean-tag requirement without `--dev`. CI uses
`bash scripts/build-release.sh --dev --target macos-arm64` and
`bash scripts/build-release.sh --dev --target linux-x86_64` to write
`target/release-fragments/<target>/{candidate,evidence}`. Target modes assert native
runner architecture; only Linux initializes Docker. Cargo dependencies are fetched
online with `cargo fetch --locked` first. Subsequent Cargo builds remain locked
and offline, with read-only host registry mounts and `--network none` containers.
On Linux CI, disposable target/evidence directories use `umask 000` so UID 1000
can write them.

The macOS fragment contains the archived binaries, fresh native maps, std
inventory and a receipt of an actual native `rikyu-evals --version` execution,
including exact command/stdout, both binary SHA256 values, commit SHA, repository,
run ID and attempt. Linux uses `needs: macos` to require job success and downloads
the named artifact from the same run ID/attempt. Assembly is
`bash scripts/build-release.sh --dev --assemble
target/release-fragments/linux-x86_64 target/release-fragments/macos-arm64
--macos-job-result success` within that workflow. It requires both targets, matching
source/version/lock/crate map/generation, and retains each builder's actual
identity and timestamps. Every Linux checker invocation (including scratch
negative controls) binds its receipt to the independently downloaded artifact at
the fixed macOS fragment path, current workflow identity and actual archived
bytes; candidate JSON cannot self-authorize a new receipt. Native macOS local
checks continue to execute the binary directly. Missing, tampered or replayed
receipts fail the version layer.

`bash scripts/prepare_nc68_artifacts.sh --rebuild --assembled` consumes that fresh
complete CI assembly, performs a full candidate check, archives its smoke source,
and genuinely rebuilds all three decoy kinds. It never refreshes only a digest.
Generation hashes include release inventories and Python/shell build/check
scripts, excluding Python bytecode. The workflow runs `release_check.py`,
`python3 scripts/release_unit_tests.py`, **`python3 scripts/release_contract_controls.py`**
without `--only` (all ordinary controls plus builder-path, scan-coverage,
dynamic-glibc and static-openssl), and `python3 scripts/notices_decoy.py`.
The controls require the intended layer red, exact restoration and green;
`BLOCKED` is failure. Final candidate artifacts are uploaded only after every gate
passes; failure evidence is uploaded separately.
