# Changelog

Notable changes to Rikyu Evals. Dates are merge dates on `main` (UTC+7). There is no tagged binary release yet, so every entry below sits under **Unreleased**; build from source as described in the [README](README.md#status-and-installation). Report and case schema changes are tracked separately in [docs/schema-changelog.md](docs/schema-changelog.md).

## Unreleased

### Added
- Principals denial markers can declare a nonempty `structured_content_shape` to recognize tool errors by their exact `structuredContent` keys and full-match scalar regexes. These markers apply only to tool errors and cannot declare `data_shape`. Lint warns about broad patterns in the declared shape. See [principals and permission probes](docs/principals.md).

### Fixed
- Principals manifest loading rejects `message_regex` and `data_shape` patterns that are invalid on their own. This prevents unbalanced patterns from escaping the full-match wrapper and admitting partial matches.
- Each denial marker must be a YAML map. A positional sequence is now a load error.

### 2026-11-30

#### Added
- **Optional role permissions** ([#7](https://github.com/Rikyu-Labs/rikyu-evals/pull/7)). For systems that enforce role permissions: `--principals FILE` maps each role to its own credentials, cases declare allow/deny per role, and `rikyu-evals probe` calls accepted tools directly per role without a model. Leaks and over-blocking score FAIL. HTTP and transport failures, and errors outside the manifest's denial allowlist, score INVALID unless a permission leak or over-blocking establishes FAIL; responses matching both an allowlisted raw response shape and a declared denial marker are trusted as denials, even when they contain credential terms. Write tools are refused unless `--allow-write-probe` is set. Reports, JSON and CSV gain a principal column, with a role x case grid when more than one principal was exercised. Runs without a principals file are unchanged. See [docs/principals.md](docs/principals.md).

### 2026-11-29

#### Added
- **Read-only MCP mode** ([#6](https://github.com/Rikyu-Labs/rikyu-evals/pull/6)). `rikyu-evals mcp --root DIR` serves `validate_case`, `lint_cases`, `plan_run` and `read_report` over stdio for coding assistants. Paths are confined to the root, inputs and outputs are bounded, and it makes no network calls, spawns no targets and writes no files. Running evaluations from chat is not exposed. See [docs/mcp-server.md](docs/mcp-server.md).
- **Final-answer rules** ([#5](https://github.com/Rikyu-Labs/rikyu-evals/pull/5)). Cases can declare `answer.must_mention` groups and `answer.forbid` patterns per language. A forbidden match is FAIL; a missing required group is FAIL once the rest of the evidence is complete; a missing final answer is INVALID. Lint reports bad patterns, empty groups and missing languages. See [Final-answer rules](README.md#final-answer-rules).
- **CSV export** ([#5](https://github.com/Rikyu-Labs/rikyu-evals/pull/5)). `rikyu-evals report --input REPORT_JSON --format csv --output REPORT_DIR` writes `report.csv` with one row per cell with RFC 4180 quoting and a spreadsheet formula guard. See [Reports and exit codes](README.md#reports-and-exit-codes).
- **`--state-mode reset|observe|none`** ([#4](https://github.com/Rikyu-Labs/rikyu-evals/pull/4)). Servers without a `rikyu/reset` adapter can now be evaluated. The default stays `reset`. State-dependent cases cannot PASS in `none` or `observe`: they score INVALID unless an observed tool, event or final-answer forbid establishes FAIL. The mode is recorded in the report.
- **Linux CI** ([#2](https://github.com/Rikyu-Labs/rikyu-evals/pull/2)) runs the offline checks on every pull request, and a DCO sign-off is required on pull request commits ([#3](https://github.com/Rikyu-Labs/rikyu-evals/pull/3)).

#### Fixed
- `run --release` now applies `--server-header*` values to the upstream, so authenticated servers work in release mode ([#4](https://github.com/Rikyu-Labs/rikyu-evals/pull/4)). Header values are scrubbed and never stored.

#### Changed
- README opens with the product header, website link and screenshot ([#1](https://github.com/Rikyu-Labs/rikyu-evals/pull/1)).

### 2026-11-29: initial public release

- Rikyu Evals published under the MIT license: YAML cases with accepted trajectories, forbidden tools, argument predicates and state checks; stdio and Streamable HTTP servers; Anthropic and OpenAI-compatible API models and Claude Code headless; PASS, FAIL and INVALID verdicts; an offline parity corpus that tests the evaluator itself.
