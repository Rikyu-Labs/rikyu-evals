<!-- WHY: explain the independently authored policies, recordings, and explicit approval boundaries. -->
# Fixtures

All domain examples are synthetic deployment cases. Schema version is `1.0`; unknown policy fields fail closed. See [core schema](../crates/rikyu-evals-core/src/schema.rs) for the exact accepted fields and [authoring record](AUTHORING.md) for origin history.

| File | Contract |
| --- | --- |
| `cases/*.yaml` | `intent`, `family`, `risk`, nonempty prompt `variants`, accepted step sequences in `accept_trajectories`; optional `setup.fixture`, `allow_reads`, `forbid`, `final_state`, clarification and error policy. Step predicates match arguments/results and may bind values for later references. |
| `ontology.yaml` | Tools and read-only flags, intents with family/risk, family train/held-out split, confusable tool pairs. Coverage must include every tool, pair and high-risk intent. |
| `fixtures.yaml` | Named fixtures with `seed` mapping collection names to arrays of state rows. |
| `tool-snapshot.json` | Reviewed canonical tool listing; snapshot detects discovery drift against the bundled server. |
| `traces/*.jsonl` | One versioned trace record per line: connection/run/trial identity, handshake, listing, calls/results, state and final text. Contains accepted and deliberately defective recordings. |
| `providers/*.json` | Synthetic provider wire responses; [details](providers/README.md). |
| `test-floor.json` / `test-lanes.json` | Minimum collected Cargo test count and explicit file-to-lane mapping. Default lanes: static, unit, contract, replay, provenance. Live API/client roots stay outside Cargo collection. |
| `parity-floor.json` | Approved fixture/reason/category coverage floor for the corpus. |

To add a case, specify the policy independently before obtaining scorer output. Add its ontology intent/family/tools as needed, declare a fixture, write distinct variants and accepted trajectories, and specify forbidden effects explicitly. Add independently expected passing and defective recordings to the [corpus](../corpus/README.md). A new file is selected using `--cases fixtures/cases`; the CLI's embedded default list must also be updated if it should become bundled. Keep held-out families separate.

```sh
./target/debug/rikyu-evals coverage --cases fixtures/cases --ontology fixtures/ontology.yaml --fixtures fixtures/fixtures.yaml
./target/debug/rikyu-evals lint --cases fixtures/cases --ontology fixtures/ontology.yaml --fixtures fixtures/fixtures.yaml
```

For a new external fixture, implement the state adapter as well as its seed; YAML alone cannot reset a server. Never copy proprietary traces or derive expected verdicts from the scorer under test.

Plain checks never approve drift. After review, `snapshot --approve` replaces the tool snapshot (use `--snapshot` and `--sandbox` for alternate paths); `parity --approve` refreshes the parity floor; `python3 scripts/suite_guard.py --approve` updates the exact collected-test floor. Do not lower floors to hide missing coverage. Stage changes and refresh provenance as described in [CONTRIBUTING](../CONTRIBUTING.md).
