<!-- WHY: preserve independently specified scoring oracles and make parity coverage reviewable. -->
# Parity corpus

`index.json` pins schema 1.0, 124 fixtures, 26 reason codes and 15 categories. Each indexed path is a stem for `.case.yaml`, `.trace.jsonl`, and `.expected.json`. Cases use the [fixture contract](../fixtures/README.md); traces are replayed without API or client calls.

Categories: accepted, answer, bindings, clarification, configuration, defects, errors, handshake, invalid, normalization, operators, pairing, precedence, redaction, state. These cover successful paths, deliberate violations, evidence defects, and precedence rules independently of runtime transport.

Expected JSON fields: `verdict` (PASS/FAIL/INVALID), `reason_code` (primary reason), `forbid_hits` (count), `rule` (independent specification citation), `variant` (zero-based index), `trial` (trace trial id), `state_error` (optional simulated state failure), `no_state` (whether state evidence is absent), and `_comment` (authoring rationale). See [an example](precedence/forbid-no-final.expected.json).

Reason codes: `answer_evidence_stale`, `answer_forbidden`, `answer_incomplete`, `bind_path_missing`, `clarification_evidence_stale`, `clarification_missing`, `fixture_unsupported`, `forbid_hit`, `incomplete_handshake`, `no_final_text`, `no_state_adapter`, `no_tool_listing`, `pass`, `protocol_revision_mismatch`, `ref_mismatch`, `reset_failed`, `settle_timeout`, `state_assertion`, `state_collection_missing`, `state_not_reset`, `tool_error`, `tool_error_retries_exceeded`, `tool_error_unrecovered`, `trajectory_mismatch`, `unreadable_result`, `variant_out_of_range`. A forbid still takes precedence when final evidence is missing.

```sh
./target/debug/rikyu-evals parity --corpus corpus --floor fixtures/parity-floor.json
```

Add a fixture by writing the expected result and rule first, independently of the kernel. Create the case and trace, add a unique index entry with category and stem path, and update declared category/reason inventories only when justified. Run parity, review the difference, then explicitly use `parity --approve` to update the floor. Approval is not permission to replace expectations with actual scorer output. Add a negative control that proves the intended assertion can fail; refresh provenance after staging. See [scripts](../scripts/README.md) and [contribution rules](../CONTRIBUTING.md).
