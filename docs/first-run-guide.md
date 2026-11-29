<!-- WHY: validate a minimal case and both transport examples before a team adapts them. -->
# First run on your server

See the [installation instructions](../README.md#status-and-installation) first. Build the workspace from source with `CARGO_NET_OFFLINE=true cargo build --workspace --locked -j 4`. From the repository root, add the source-build binaries to your shell PATH with `export PATH="$PWD/target/debug:$PATH"`. The offline checker below uses the bundled sandbox and a synthetic local model fixture; your own run uses your server, ontology, fixtures, and model account.

The API runner calls `rikyu/reset` and `rikyu/snapshot` before requesting a model response, including for this no-tool example. Your server therefore needs the [state adapter contract](../crates/rikyu-evals-mcp/README.md) even when the case has no state assertions. The bundled sandbox implements it; an ordinary MCP server does not automatically provide these requests.

Save this case-file template as `eval-cases/no-tool.yaml`. This initial case expects a text answer without tool calls. Adapt the intent, family, setup and accepted trajectories to your own ontology and fixture set before testing tool behavior.

```yaml
# WHY: start with a minimal bilingual case that needs no write operation.
schema_version: '1.0'
intent: no-tool
family: chat
risk: low
setup:
  fixture: empty
variants:
  - Explain what this server does without calling tools.
  - อธิบายว่าเซิร์ฟเวอร์นี้ทำอะไรโดยไม่เรียกเครื่องมือ
accept_trajectories:
  - []
```

Set `EVAL_CASES` to that directory, `EVAL_MODEL` to `openai:YOUR_MODEL`, `EVAL_MODEL_ENDPOINT` to your provider's complete chat-completions endpoint, and `OPENAI_API_KEY` to your own key. Set `EVAL_REPORT_DIR` to a fresh output directory. Bring your own ontology and fixture files when moving beyond this template. Bundled transport profiles are unqualified; exploratory runs explicitly use `--allow-unqualified` and cannot satisfy a release.

For stdio, set `EVAL_STDIO` to the executable command for your MCP server. A wrapper executable can provide its arguments and environment. The example uses the bundled ontology and fixtures:

<!-- example: stdio -->
```sh-live
rikyu-evals run --allow-unqualified --cases "$EVAL_CASES" --ontology fixtures/ontology.yaml --fixtures fixtures/fixtures.yaml --model "$EVAL_MODEL" --openai-endpoint "$EVAL_MODEL_ENDPOINT" --trials 1 --max-calls 2 --sandbox "$EVAL_STDIO" --output "$EVAL_REPORT_DIR" --run-id first-run-stdio
```

For Streamable HTTP, set `EVAL_SERVER_URL` to your MCP endpoint. Plain HTTP is permitted only on loopback; remote servers require verified HTTPS. Add `--server-header-env` for authentication and `--ca-file` for an explicit private CA when needed. Never put credentials in a URL.

<!-- example: http -->
```sh-live
rikyu-evals run --allow-unqualified --cases "$EVAL_CASES" --ontology fixtures/ontology.yaml --fixtures fixtures/fixtures.yaml --model "$EVAL_MODEL" --openai-endpoint "$EVAL_MODEL_ENDPOINT" --trials 1 --max-calls 2 --server-url "$EVAL_SERVER_URL" --output "$EVAL_REPORT_DIR" --run-id first-run-http
```

For this exploratory run, `Run qualification: UNQUALIFIED` and `partial: not releasable` are expected: the transport profile is unqualified and the command selects one model outside a release run. These labels do not mean that a trial is INVALID. With the checker's synthetic completed answer, both variants must PASS, with INVALID 0, pending 0 and `partial: false` in the saved report. Your own model can produce FAIL or INVALID; inspect the trial diagnostics before proceeding. This template checks a no-tool trajectory, so a PASS does not establish answer quality or tool behavior.

The onboarding checker loads the template through the production CLI loader and exercises both commands offline against bundled fixtures. It requires exit 0 and two valid passing variants while preserving UNQUALIFIED status. It reports incomplete if localhost binding is blocked. To repeat these checks:

```sh
python3 scripts/pilot_onboarding_check.py
```

Read `report.md` and `report.json` locally, then follow the optional [finding reporting instructions](pilot-onboarding.md).
