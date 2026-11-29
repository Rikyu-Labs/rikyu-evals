<!-- WHY: explain contribution, independent authorship, and reproducible offline checks. -->
# Contributing

Describe the problem and intended behavior in an issue or pull request. Read the relevant [design notes](docs/README.md) and existing tests, keep changes scoped, and include verification commands and any blocked checks in the pull request. Preserve unrelated changes.

Build with `CARGO_NET_OFFLINE=true cargo build --workspace --locked`. Run `python3 scripts/docs_check.py`, then `CARGO_NET_OFFLINE=true cargo test --workspace --locked`; also use `--no-fail-fast` when an early failure could hide later test targets. Run localhost-binding tests and `sh scripts/static_suite.sh` outside restrictive sandboxes. Never label a bind failure a pass or remove/ignore a test to make it green. Default tests use synthetic transports/fake clients; live API/client roots are excluded from Cargo collection. No paid call is authorized by running the offline lane.

The formatting bar is `cargo fmt --all -- --check`; the lint bar is `CARGO_NET_OFFLINE=true cargo clippy --workspace --all-targets --locked -- -D warnings`. Dependencies remain locked and cached for offline work. Add tests that prove behavior and update explicit test-lane mapping when adding a test file; reviewed floor increases use the guard's `--approve` option.

For acceptance controls, show baseline green, intended assertion red under mutation, exact-byte restore, restored green. Use the [scratch harnesses](scripts/README.md), never mutate the real checkout. Record environmental failures separately. Documentation commands take their flags from the built binary's `--help`; mark every shell fence `sh` (offline/keyless) or `sh-live` (live prerequisites). Make offline blocks self-contained from repo root; document expected nonzero statuses with an explicit assertion. Keep orchestration commands inline to avoid recursive docs checks.

Maintain independent authorship: independently author code, schemas, tool descriptions, cases, traces and examples from documented specifications or public sources. Do not open or copy proprietary source repositories, tenant data or study-note contents; sanitizing a copy does not establish independence. State origin honestly, including conceptual lineage. Give every new file a WHY header comment. Keep branding centralized in the name module, use `rikyu-evals` or “the toolkit” in docs, and avoid personal paths, secrets, and denylisted names.

At the end of each change, run `git add -A` only after inspecting intended changes, then `CARGO_NET_OFFLINE=true cargo run --locked -q -p rikyu-evals-cli -- provenance refresh`. Refresh inventories tracked files, marks changed/new entries pending, and removes obsolete entries. With a read-only index, disclose staging failure; a temporary index/object store may inventory new files for refresh without changing the real index. A later ordinary refresh must use the correctly staged inventory.

Each PR needs review of changed byte hashes, classifications, origins, reviewer/date fields, and the detached manifest/denylist working pins. After reviewer metadata changes, approve the final manifest digest outside the checked tree. Release approval is a separate cadence: approve a release digest for reviewed bytes and check with `provenance --pin`, `--denylist-pin`, and `--release-pin`. Never approve your own refresh by merely recording its new hash; pending review is a real remaining gate.

Sign off every commit under the [Developer Certificate of Origin 1.1](https://developercertificate.org/): `git commit -s` adds `Signed-off-by: Your Name <you@example.com>`, matching the commit author, to certify that you have the right to submit the change under the MIT license. No contributor licence agreement is required. The `dco` check rejects pull request commits without a matching sign-off; Merge commits are checked too. `git commit -s` and `git rebase --signoff <base>` sign with your committer identity, so they fix your own commits only when your committer name and email match the author; commits authored by someone else need that author's own sign-off. Force-push your branch after the fix.

Use concise English commit subjects describing the concrete change. Pull requests should describe the problem, resulting behavior, verification, and limitations. Include negative-control evidence where applicable.

Release binaries are built only with `scripts/build-release.sh`: it strips symbols (release profile), remaps the build environment’s repository, Cargo, and home paths at build time, and fails if the builder's user name is still in a binary.

For an initial source import whose former Git history will not be public, run
`CARGO_NET_OFFLINE=true cargo run --locked -q -p rikyu-evals-cli -- provenance refresh --public-export initial-public-export-v1`
after preparing the intended inventory. This explicit stable label sets each
entry's origin to `Public source export initial-public-export-v1` and its
`origin_commit` to `public-export:initial-public-export-v1`, without asserting
that a private/scratch commit is available. Labels contain ASCII letters,
digits, `.`, `_`, or `-`. Relabeling resets review to pending; the command never
supplies reviewer approval. Ordinary subsequent refreshes preserve these labels.
