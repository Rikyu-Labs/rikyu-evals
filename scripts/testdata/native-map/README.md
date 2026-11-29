<!-- WHY: parser acceptance must be grounded in actual target linkers, not invented healthy maps. -->
# Genuine linker-map excerpts

These are linker-map excerpts from genuine macOS arm64 and Linux x86_64 builds. The per-target baselines contain the allowed C/T/N/S inputs. The excerpts exercise parsing, rather than candidate freshness or release eligibility.

- `linux-x86_64.map`: GNU ld archive inclusions (including two ordinary `tempfile`
  Rust members and one ring native member), a discarded Rust member, memory-map
  and `LOAD` records, real `EXCLUDE_FILE` selectors, and output binding. Selectors
  describe the linker script; they are not contributing files or metadata entries.
- `macos-arm64.map`: Apple ld output binding and object-table rows, including
  index-zero `linker synthesized`, standalone Rust objects, two ordinary `tempfile`
  Rust members, ring Rust/native members, `symbols.o`, and a system SDK stub.

Each `.json` is the self-contained fixture interface:

- `source_map`, `source_map_sha256`, and `source_run_id` identify the complete
  original map. `source_line_ranges` are ordered, one-based, inclusive ranges;
  concatenate those original byte lines to reproduce the excerpt exactly.
  `excerpt_sha256` pins the trimmed file. No line is generated or rewritten.
- `environment` contains the original manifest's normalization roots and rustc
  identity. `crate_names` comes from locked offline Cargo metadata checked against
  the build manifest, and `std_names` from the manifest-hash-verified inventory.
- `linker_output` and `expected_records` pin parsing independently of classification.
  `baseline` contains only the excerpt's reviewed C/T/N/S approvals and is checked
  against the production baseline. `ordinary_rlib` identifies the dependency whose
  Rust members must pass independently, without native approvals.
- `discarded_only_inputs` identifies GNU members present only in the excerpt's
  discarded section. This says nothing about their contribution elsewhere in the
  complete source map.

The tests require genuine acceptance, duplicate-container acceptance, refusal of
an extra `foo.o` in an approved rlib, GNU discarded-only exclusion and selector
handling, Apple synthesized metadata acceptance, and unknown Apple entry refusal.
Apple's genuine object table lists contributing archive members, with no separate
searched-archive container rows. The Apple duplicate-container rows are therefore
explicit test mutations derived from an existing member's archive path. All added
container, `foo.o`, unknown-entry and discarded-section lines exist only in test
memory and are never labelled genuine source lines. Missing excerpts fail tests.

Both supplied target inventories record the required rustc **1.96.0**. The full release CLI also requires Docker for the stock-Linux smoke. Complete source maps are not distributed with these excerpts; the source digests in the fixture metadata identify their origins and are not claims of current release qualification.

**Redaction (2026-11-18).** The only change from the genuine lines: two builder-local
prefixes were replaced, byte for byte, in the excerpts and the JSON. They are the
checkout root, now `/build/rikyu-evals`, and the rustup home, now `/build/rustup`.
This keeps a personal home path out of the repository. `excerpt_sha256` pins the
redacted excerpt. `source_map_sha256` still names the original, unredacted map.
