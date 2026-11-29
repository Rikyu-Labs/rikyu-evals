<!-- WHY: orient contributors to the core crate and its verification boundaries. -->
# rikyu-evals-core

Pure policy loading, deterministic scoring and gates; no model or client transport.

Main modules: `schema` / `yaml` / `loader`: closed versioned contracts and validation; `predicate`: comparisons/bindings; `trace`: recorded evidence; `scorer`: verdict precedence and state; `gates`: thresholds and exit truth table; `coverage`: policy/name checks; `parity`: independent corpus replay; `name`: the sole display-name literal.

Tests: `tests/contract.rs` replays the independent corpus and exercises policy, state, evidence and gate contracts. Run `CARGO_NET_OFFLINE=true cargo test -p rikyu-evals-core --locked` from the repository root. Default tests never call a real model or client. Use the full workspace/static lane before review; see [CONTRIBUTING](../../CONTRIBUTING.md).

[User guide](../../README.md) · [Documentation index](../../docs/README.md).
