<!-- WHY: orient contributors to the cli crate and its verification boundaries. -->
# rikyu-evals-cli

Command parsing, bounded model/client execution, reports and release/provenance orchestration over the shared kernel.

Main modules: `main`: CLI flags/dispatch; `budget`: keyless planning and caps; `providers`: Anthropic/OpenAI-compatible wire adapters; `runner`: API matrices; `driver`: isolated headless clients; `report`: JSON/Markdown and exits; `release`: inventory and freshness; `provenance`: manifest/pins; `s0`: stored API/client comparison.

Tests: `tests/` contains matrix, providers, headless, HTTP, release, provenance, static checks, suite controls, parity, rename, build-profile, redaction and S0 integration tests. Inline provider tests use synthetic wire fixtures; localhost tests require binding permissions. Run `CARGO_NET_OFFLINE=true cargo test -p rikyu-evals-cli --locked` from the repository root. Default tests never call a real model or client. Use the full workspace/static lane before review; see [CONTRIBUTING](../../CONTRIBUTING.md).

[User guide](../../README.md) · [Documentation index](../../docs/README.md).

Release qualification: `run --release` first requires a qualification block with
`evidence_sha256` (exactly 64 lowercase hexadecimal characters). It reads the raw
`evidence_ref` file bytes on every invocation, compares their SHA-256 with that pin,
then compares `tested_source_revision` with the binary's compile-time Git revision.
`--version` includes that revision; builds without Git identity show `unidentified`
and always refuse release qualification. There is no runtime revision override.
Clean builds use the full commit SHA. Dirty builds use `<sha>-dirty-<id>`, where
Git hashes the binary tracked diff against HEAD and a sorted, framed listing of
untracked, non-ignored paths and blob hashes. Repeated bytes reproduce the identity;
different dirty source bytes change it. Build-time Git commands disable optional
locks and never write the index or object store. Release and exploratory API runs
both honor `--anthropic-endpoint` and `--openai-endpoint` through the same
HTTPS-or-loopback validation.
Relative evidence refs resolve against the selected profile file's directory;
absolute refs stay absolute. Symlinks and `..` are allowed because this local reader
is not a filesystem confinement boundary: the digest authenticates the bytes at
any location. Unreadable evidence is reported as missing. Non-release runs,
including `--allow-unqualified`, skip file and revision verification. Bundled
profiles remain unqualified. Both the pin and tested revision are canonical
profile fields, so changing either expires cached evidence as `protocol profile changed`.
