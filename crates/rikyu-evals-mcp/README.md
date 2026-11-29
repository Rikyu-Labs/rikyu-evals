<!-- WHY: orient contributors to the mcp crate and its verification boundaries. -->
# rikyu-evals-mcp

Protocol adapters and evidence recording around the server under test, plus the independently authored eval-only sandbox.

Main modules: `adapter`: stdio and session lifecycle; `http`: Streamable HTTP transport; `proxy`: raw recording proxy; `recorder` / `redact`: trace ownership and credential handling; `state`: reset/settle/snapshot/events adapter; `schemas` / `sandbox`: synthetic tools; `recording_sandbox`: client recording wrapper; `runner`: scripted offline execution; `bin/sandbox`: server entry point.

The eval-only remote state contract uses MCP custom requests: `rikyu/reset` with `{"fixture":"NAME"}` returns `{"reset":true}`; `rikyu/settle` with `{}` returns `{"settled":true}`; `rikyu/snapshot` returns `{"snapshot":{...},"cursor":N}`; `rikyu/events` with `{"since":N}` returns `{"events":[...]}`. State snapshots map collection names to row arrays. These operations stay outside the model-visible tool surface. See `state.rs` and the synthetic server for exact event shapes; the API runner calls reset and snapshot even for no-tool cases, so an external server must provide compatible state integration for every API run.

`profiles/` pins revision `2025-06-18` and transport-specific handshake rules. HTTP uses loopback-only plaintext or verified HTTPS upstreams. TLS uses rustls, OS roots through one loader, and an optional private CA; redirects and verification bypasses are refused. HTTP(S) headless execution uses an SDK-backed recording proxy with a plain loopback run-token endpoint. Upstream headers and TLS trust remain inside the proxy; direct upstream client configuration is refused. The CLI enforces qualification before execution. Both bundled profiles are unqualified under the required metadata contract; exploratory runs need `--allow-unqualified`, while release runs require a qualified profile.

Tests: `tests/stdio.rs`, `state_contract.rs`, and `raw_proxy.rs` cover protocol, state and byte preservation. Inline `adapter/tests.rs` and HTTP wire tests cover sessions and localhost transport. Run `CARGO_NET_OFFLINE=true cargo test -p rikyu-evals-mcp --locked` from the repository root. Default tests never call a real model or client. Use the full workspace/static lane before review; see [CONTRIBUTING](../../CONTRIBUTING.md).

[User guide](../../README.md) · [Documentation index](../../docs/README.md).
