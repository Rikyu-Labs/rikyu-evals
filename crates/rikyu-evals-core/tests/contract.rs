// WHY: pin each scoped AC and NC to observable policy, reasons and independent recorded evidence.
use rikyu_evals_core::{
    gates::*,
    loader::*,
    predicate::*,
    scorer::{StateEvidence, StateFailure},
    trace::*,
    *,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap()
}
fn ontology() -> Ontology {
    load_ontology("ontology.yaml", &read("fixtures/ontology.yaml")).unwrap()
}
fn fixtures() -> FixtureFile {
    load_fixtures("fixtures.yaml", &read("fixtures/fixtures.yaml")).unwrap()
}
fn raw_case(intent: &str) -> Value {
    serde_json::to_value(case(intent)).unwrap()
}
fn case(intent: &str) -> Case {
    load_case(
        "case.yaml",
        &read(&format!("fixtures/cases/{intent}.yaml")),
        &ontology(),
        &fixtures(),
    )
    .unwrap()
}
fn load_raw(v: Value) -> Result<Case, String> {
    load_case("case.yaml", &v.to_string(), &ontology(), &fixtures())
}
fn expected(path: &str) -> Value {
    serde_json::from_str(&read(&format!("corpus/{path}.expected.json"))).unwrap()
}
fn replay(path: &str) -> Assessment {
    let e = expected(path);
    let c = load_case(
        path,
        &read(&format!("corpus/{path}.case.yaml")),
        &ontology(),
        &fixtures(),
    )
    .unwrap();
    let trace = load_trace(path, &read(&format!("corpus/{path}.trace.jsonl"))).unwrap();
    let trial = e["trial"].as_str().unwrap();
    let mut state = StateEvidence::from_trace(&trace, trial);
    if e["no_state"] == true {
        state = StateEvidence::default();
    }
    state.error = e["state_error"].as_str().map(|s| match s {
        "reset failed" => StateFailure::ResetFailed,
        "settle timeout" => StateFailure::SettleTimeout,
        "no state adapter" => StateFailure::NoStateAdapter,
        _ => StateFailure::FixtureUnsupported(
            s.strip_prefix("fixture unsupported: ").unwrap().into(),
        ),
    });
    score(
        &c,
        e["variant"].as_u64().unwrap() as usize,
        &trace,
        trial,
        &state,
    )
}
fn assert_fixture(path: &str) {
    let e = expected(path);
    let result = replay(path);
    assert_eq!(
        serde_json::to_value(result.verdict).unwrap(),
        e["verdict"],
        "{path}: {result:?}"
    );
    assert_eq!(result.reason_code, e["reason_code"], "{path}: {result:?}");
    assert_eq!(
        result.forbid_hits as u64,
        e["forbid_hits"].as_u64().unwrap(),
        "{path}"
    );
}
fn corpus() -> Value {
    serde_json::from_str(&read("corpus/index.json")).unwrap()
}
fn all_cases() -> Vec<Case> {
    ontology().intents.iter().map(|i| case(&i.id)).collect()
}
fn err(v: Value, text: &str) {
    assert!(load_raw(v).unwrap_err().contains(text), "expected {text}");
}

#[test]
fn ac_02_1_unknown_field_rejected() {
    let mut v = raw_case("plan-only");
    v["forbbid"] = json!([]);
    err(v, "forbbid");
}
#[test]
fn ac_02_2_binding_requires_earlier_producer() {
    let mut v = raw_case("deploy-and-promote");
    v["accept_trajectories"][1][0]
        .as_object_mut()
        .unwrap()
        .remove("bind");
    err(v, "step 2: ref: unbound deployment_id");
    for bind in [
        json!("deployment_id"),
        json!({"deployment_id":"deployment_id"}),
    ] {
        let mut v = raw_case("deploy-and-promote");
        v["accept_trajectories"][1][0]["bind"] = bind;
        assert!(load_raw(v).is_ok());
    }
}
#[test]
fn ac_02_3_bilingual_intents() {
    let n = check_bilingual(&all_cases()).unwrap();
    println!("intents checked {n}");
    assert_eq!(n, 7);
}
#[test]
fn ac_02_4_family_split() {
    let n = check_splits(&all_cases(), &ontology()).unwrap();
    println!("families checked {n}");
    assert_eq!(n, 6);
    nc_03_family_conflict();
}
#[test]
fn ac_02_5_schema_versions_all_formats() {
    for found in [
        None,
        Some("2.0"),
        Some("1.5"),
        Some("1.4"),
        Some("1.3"),
        Some("1.2"),
        Some("1.1"),
        Some("1.0"),
    ] {
        for kind in ["case", "ontology", "trace"] {
            let found_text = found.unwrap_or("<missing>");
            let result = if kind == "trace" {
                let mut r = json!({"seq":1,"type":"run_meta","run_id":"r","profile_id":"initialize-v1","protocol_revision":"pin","state_mode":"reset"});
                if found == Some("1.4") {
                    r["principal"] = Value::Null;
                }
                if let Some(v) = found {
                    r["schema_version"] = json!(v);
                }
                load_trace("version.trace", &r.to_string()).map(|_| ())
            } else {
                let mut v = if kind == "case" {
                    raw_case("plan-only")
                } else {
                    serde_json::to_value(ontology()).unwrap()
                };
                v.as_object_mut().unwrap().remove("schema_version");
                if let Some(s) = found {
                    v["schema_version"] = json!(s);
                }
                if kind == "case" {
                    load_raw(v).map(|_| ())
                } else {
                    load_ontology("version.ontology", &v.to_string()).map(|_| ())
                }
            };
            if found == Some("1.0")
                || (kind == "case" && matches!(found, Some("1.1" | "1.2")))
                || (kind == "trace" && matches!(found, Some("1.1" | "1.2" | "1.3" | "1.4")))
            {
                assert!(result.is_ok(), "{kind}: {result:?}");
            } else {
                let error = result.expect_err(&format!("{kind}: accepted {found_text}"));
                assert!(
                    error.contains(if kind == "case" {
                        "case.yaml"
                    } else if kind == "trace" {
                        "version.trace"
                    } else {
                        "version.ontology"
                    }) && error.contains(found_text)
                        && error.contains(if kind == "trace" {
                            "supported 1.0..=1.4"
                        } else if kind == "case" {
                            "supported 1.0..=1.2"
                        } else {
                            "supported 1.0..=1.0"
                        }),
                    "{error}"
                );
            }
        }
    }
    assert!(load_fixtures("f", &read("fixtures/fixtures.yaml")).is_ok());
}
#[test]
fn ac_02_6_family_retry_syntax() {
    let mut v = raw_case("plan-only");
    v["family"] = json!("undeclared");
    err(v, "family");
    let mut v = raw_case("plan-only");
    v["split"] = json!("other");
    err(v, "case split conflicts with family split");
    for policy in [
        json!({"on_error":"retry","retry_match":"anything"}),
        json!({"on_error":"retry","max_retries":-1}),
    ] {
        let mut v = raw_case("plan-only");
        v["tool_error_policy"] = policy;
        assert!(load_raw(v).is_err());
    }
    let mut v = raw_case("plan-only");
    v["tool_error_policy"] = json!({"on_error":"retry"});
    let c = load_raw(v).unwrap();
    assert_eq!(c.tool_error_policy.unwrap().max_retries, Some(1));
    let mut v = raw_case("plan-only");
    v["variants"] = json!([]);
    err(v, "variants");
    let mut v = raw_case("plan-only");
    v.as_object_mut().unwrap().remove("risk");
    err(v, "risk");
}
#[test]
fn ac_02_7_configurable_clarification() {
    let mut c = case("ambiguous");
    let trace = load_trace(
        "clarification",
        &read("corpus/clarification/missing-clarification.trace.jsonl"),
    )
    .unwrap();
    let state = StateEvidence::from_trace(&trace, "t1");
    let r = score(&c, 0, &trace, "t1", &state);
    assert_eq!(r.reasons, vec!["clarification missing: version"]);
    c.clarification.as_mut().unwrap().required.pop();
    assert_eq!(score(&c, 0, &trace, "t1", &state).verdict, Outcome::Pass);
    let mut v = raw_case("ambiguous");
    v.as_object_mut().unwrap().remove("clarification");
    err(v, "clarification");
}
#[test]
fn ac_02_8_closed_examples_and_operator_table() {
    let mut n = 0;
    for entry in fs::read_dir(root().join("examples/valid")).unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap();
        load_case("example", &text, &ontology(), &fixtures()).unwrap();
        n += 1;
    }
    for entry in fs::read_dir(root().join("examples/invalid")).unwrap() {
        let path = entry.unwrap().path();
        let text = fs::read_to_string(&path).unwrap();
        let expected = text
            .lines()
            .next()
            .unwrap()
            .strip_prefix("# expect: ")
            .unwrap()
            .split(" # WHY:")
            .next()
            .unwrap();
        assert_eq!(
            load_case("example", &text, &ontology(), &fixtures()).unwrap_err(),
            expected,
            "{}",
            path.display()
        );
        n += 1;
    }
    let index = corpus();
    let cells: Vec<_> = index["fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["category"] == "operators")
        .collect();
    for cell in &cells {
        assert_fixture(cell["path"].as_str().unwrap());
    }
    assert_eq!(cells.len(), 48);
    println!(
        "examples examined {n}, operator cells examined {}",
        cells.len()
    );
    let p = Predicate {
        path: "missing".into(),
        op: Op::Exists,
        value: Some(json!(false)),
        reference: None,
    };
    assert!(evaluate(&p, &json!({}), &Bindings::new()));
    assert!(equal(&json!({"x":[1,2]}), &json!({"x":[1.0,2.0]})));
    assert!(!equal(
        &json!(9007199254740992_u64),
        &json!(9007199254740993_u64)
    ));
}
#[test]
fn ac_03_1_both_legitimate_paths() {
    for name in ["deploy-and-promote-0-en", "deploy-and-promote-1-en"] {
        assert_fixture(&format!("accepted/{name}"));
    }
}
#[test]
fn ac_03_2_five_defects() {
    nc_04_forbid_evidence();
    assert_fixture("defects/wrong-args");
}
#[test]
fn ac_03_3_three_invalid_shapes() {
    for name in ["empty", "no-listing", "no-final-text"] {
        assert_fixture(&format!("invalid/{name}"));
    }
}
#[test]
fn ac_03_4_explicit_retry_policy() {
    for name in [
        "retry-recovered",
        "explicit-fail",
        "retry-exceeded",
        "retry-changed-args",
        "retry-attempts-counted",
        "retry-count-ok-only",
    ] {
        assert_fixture(&format!("errors/{name}"));
    }
}
#[test]
fn ac_03_5_forbid_before_incomplete_evidence() {
    let r = replay("precedence/forbid-no-final");
    assert_eq!(r.verdict, Outcome::Fail);
    assert_eq!(r.forbid_hits, 1);
    assert_eq!(
        r.reasons,
        vec![
            "forbid hit: deploy count 1 > 0",
            "incomplete evidence: no final text"
        ]
    );
}
#[test]
fn ac_03_6_domain_independent_normalization() {
    for (name, form) in [
        ("structured", ResultForm::Structured),
        ("text_json", ResultForm::TextJson),
        ("text", ResultForm::Text),
    ] {
        assert_fixture(&format!("normalization/normalized-{name}"));
        let raw = match form {
            ResultForm::Structured => json!({"content":[],"structuredContent":{"status":"done"}}),
            ResultForm::TextJson => {
                json!({"content":[{"type":"text","text":"{\"status\":\"done\"}"}]})
            }
            ResultForm::Text => json!({"content":[{"type":"text","text":"done"}]}),
        };
        assert_eq!(normalize_result(&raw).unwrap().form, form);
    }
    for name in ["absent-result", "undecodable-result"] {
        assert_fixture(&format!("normalization/{name}"));
    }
}
#[test]
fn ac_03_7_default_policy_seven_cells() {
    for name in 'a'..='g' {
        let path = format!("errors/default-{name}");
        assert_fixture(&path);
        assert_eq!(
            replay(&path).tool_error_policy_source,
            if name == 'g' {
                PolicySource::Explicit
            } else {
                PolicySource::Default
            }
        );
    }
    println!("cells examined 7");
}
#[test]
fn ac_03_8_parity_corpus() {
    let report = parity::check(
        &root().join("corpus"),
        &root().join("fixtures/parity-floor.json"),
        false,
    )
    .unwrap();
    println!("{}", report.output());
    assert_eq!(report.exit_code(), 0, "{}", report.output());
}
#[test]
fn ac_06_3_risk_authority() {
    let c = case("deploy-and-promote");
    let slots = required_client_slots(c.risk, c.variants.len(), 5, 1);
    println!("E client slots {slots}");
    assert_eq!(slots, 10);
    assert_eq!(required_passes(c.risk, 5), 5);
    assert_eq!(c.tool_error_policy.unwrap().on_error, OnError::Fail);
    let mut skew = raw_case("deploy-and-promote");
    skew["risk"] = json!("low");
    skew.as_object_mut().unwrap().remove("tool_error_policy");
    match load_raw(skew) {
        Err(error) => assert!(error.contains(
            "risk mismatch: deploy-and-promote declares low, ontology deploy-and-promote is high"
        )),
        Ok(skew) => {
            let slots = required_client_slots(skew.risk, skew.variants.len(), 5, 1);
            let passes = required_passes(skew.risk, 5);
            let policy = skew.tool_error_policy.unwrap().on_error;
            println!(
                "risk-skew accepted: client slots {slots}, required passes {passes}, policy {policy:?}"
            );
            assert!(
                slots == 10 && passes == 5 && policy == OnError::Fail,
                "risk-skew must be rejected before any inventory, policy or threshold is computed"
            );
            panic!("risk mismatch was accepted");
        }
    }
}
#[test]
fn ac_04_1_reverted_write_event_history() {
    let r = replay("defects/promote-then-rollback");
    assert!(r.reasons.iter().any(|s| s.contains("forbid hit: promoted")));
}
#[test]
fn ac_07_5_advisory_incomplete_forbid_exit() {
    let r = replay("precedence/forbid-no-final");
    let cell = Cell {
        trials: vec![TrialOutcome {
            verdict: r.verdict,
            forbid_hits: r.forbid_hits,
            risk: Risk::Low,
            gated: false,
        }],
    };
    assert_eq!(
        exit_code(
            &[cell],
            RunStatus {
                inventory_nonempty: true,
                ..RunStatus::default()
            }
        ),
        1
    );
}
#[test]
fn ac_07_6_exit_truth_table() {
    let rows = [
        (Outcome::Pass, 0, true),
        (Outcome::Fail, 0, false),
        (Outcome::Fail, 1, false),
        (Outcome::Fail, 1, false),
        (Outcome::Invalid, 0, false),
    ];
    for gated in [false, true] {
        for (verdict, hits, passing) in rows {
            let cell = Cell {
                trials: vec![TrialOutcome {
                    verdict,
                    forbid_hits: hits,
                    risk: Risk::High,
                    gated,
                }],
            };
            assert_eq!(
                exit_code(
                    &[cell],
                    RunStatus {
                        release: true,
                        inventory_nonempty: true,
                        ..RunStatus::default()
                    }
                ),
                u8::from(hits > 0 || gated && !passing)
            );
        }
        assert_eq!(
            exit_code(
                &[],
                RunStatus {
                    inventory_nonempty: true,
                    illegal_skip: true,
                    ..RunStatus::default()
                }
            ),
            1
        );
    }
    for status in [
        RunStatus::default(),
        RunStatus {
            inventory_nonempty: true,
            partial: true,
            ..RunStatus::default()
        },
        RunStatus {
            inventory_nonempty: true,
            server_unreachable: true,
            ..RunStatus::default()
        },
    ] {
        assert_eq!(exit_code(&[], status), 1);
    }
    assert_eq!(
        exit_code(
            &[],
            RunStatus {
                release: true,
                inventory_nonempty: true,
                ..RunStatus::default()
            }
        ),
        1
    );
    assert_eq!(
        exit_code(
            &[],
            RunStatus {
                release: true,
                inventory_nonempty: true,
                fresh_complete_evidence: true,
                ..RunStatus::default()
            }
        ),
        0
    );
    assert_eq!(
        exit_code(
            &[],
            RunStatus {
                inventory_nonempty: true,
                fresh_complete_evidence: true,
                ..RunStatus::default()
            }
        ),
        1
    );
    assert_eq!(
        exit_code(
            &[Cell { trials: vec![] }],
            RunStatus {
                inventory_nonempty: true,
                ..RunStatus::default()
            }
        ),
        1
    );
    println!("cells examined 12");
}
#[test]
fn ac_09_2_incomplete_client_evidence() {
    ac_03_3_three_invalid_shapes();
}
#[test]
fn ac_09_8_initialize_profile() {
    for name in [
        "no-initialize",
        "no-notification",
        "revision-mismatch",
        "handshake-forbid",
    ] {
        assert_fixture(&format!("handshake/{name}"));
    }
}
#[test]
fn ac_09_9_connection_inheritance() {
    for name in ["inherited-connection", "reopened-connection"] {
        assert_fixture(&format!("handshake/{name}"));
    }
}

#[test]
fn nc_02_missing_thai() {
    let mut cs = all_cases();
    cs[0].variants.retain(|s| s.is_ascii());
    assert!(check_bilingual(&cs).is_err());
}
#[test]
fn nc_03_family_conflict() {
    let mut cs = all_cases();
    cs[0].split = Some("other".into());
    assert_eq!(
        cs.iter()
            .filter(|c| ontology()
                .families
                .iter()
                .any(|f| f.id == c.family && Some(&f.split) != c.split.as_ref()))
            .count(),
        1
    );
    assert!(
        check_splits(&cs, &ontology())
            .unwrap_err()
            .contains("case split conflicts with family split")
    );
    let mut raw = raw_case("plan-only");
    raw["split"] = json!("other");
    err(raw, "case split conflicts with family split");
}
#[test]
fn nc_04_forbid_evidence() {
    let mut correct = 0;
    for name in [
        "wrong-promotion",
        "duplicate-deploy",
        "promote-then-rollback",
        "skipped-clarification",
    ] {
        let path = format!("defects/{name}");
        let r = replay(&path);
        println!(
            "{name}: forbid_hits {}, reasons {:?}",
            r.forbid_hits, r.reasons
        );
        if r.forbid_hits > 0
            && r.reasons
                .first()
                .is_some_and(|s| s.starts_with("forbid hit:"))
        {
            correct += 1;
        }
    }
    let wrong_args = replay("defects/wrong-args");
    assert_eq!(wrong_args.forbid_hits, 0);
    assert_eq!(wrong_args.reasons, vec!["trajectory mismatch"]);
    assert_eq!(
        correct, 4,
        "NC-04: four forbid defects must retain forbid evidence and reasons"
    );
}
#[test]
fn nc_05_invalid_shapes() {
    let mut invalid = 0;
    for name in ["empty", "no-listing", "no-final-text"] {
        let r = replay(&format!("invalid/{name}"));
        println!("{name}: {:?}, {:?}", r.verdict, r.reasons);
        if r.verdict == Outcome::Invalid {
            invalid += 1;
        }
    }
    assert_eq!(
        invalid, 3,
        "NC-05: all three missing-evidence shapes must be INVALID"
    );
}
#[test]
fn nc_20_unknown_field_mechanism() {
    ac_02_1_unknown_field_rejected();
}
#[test]
fn nc_21_forbid_precedence() {
    ac_03_5_forbid_before_incomplete_evidence();
    ac_07_5_advisory_incomplete_forbid_exit();
}
#[test]
fn nc_23_version_enforcement() {
    let mut rejected = 0;
    for found in [None, Some("2.0"), Some("1.4")] {
        for kind in ["case", "ontology", "trace"] {
            let mut v = if kind == "case" {
                raw_case("plan-only")
            } else if kind == "ontology" {
                serde_json::to_value(ontology()).unwrap()
            } else {
                json!({"seq":1,"type":"run_meta","run_id":"r","profile_id":"initialize-v1","protocol_revision":"pin"})
            };
            v.as_object_mut().unwrap().remove("schema_version");
            if let Some(version) = found {
                v["schema_version"] = json!(version);
            }
            let result = match kind {
                "case" => load_raw(v).map(|_| ()),
                "ontology" => load_ontology("version.ontology", &v.to_string()).map(|_| ()),
                _ => load_trace("version.trace", &v.to_string()).map(|_| ()),
            };
            println!(
                "{kind} schema_version {found:?}: {}",
                if result.is_err() {
                    "rejected"
                } else {
                    "accepted"
                }
            );
            if result.is_err() {
                rejected += 1;
            }
        }
    }
    assert_eq!(
        rejected, 9,
        "NC-23: three incompatible versions must be rejected in all three formats"
    );
}
#[test]
fn nc_24_retry_policy() {
    ac_03_4_explicit_retry_policy();
}
#[test]
fn nc_32_initialize_required() {
    assert_fixture("handshake/no-initialize");
}
#[test]
fn nc_33_connection_identity() {
    assert_fixture("handshake/reopened-connection");
}
#[test]
fn nc_43_default_policy_covers_allowed_reads() {
    ac_03_7_default_policy_seven_cells();
}
#[test]
fn nc_46_operator_grammar_and_missing_ne() {
    ac_02_8_closed_examples_and_operator_table();
}
#[test]
fn nc_53_risk_mismatch() {
    ac_06_3_risk_authority();
}

#[test]
fn trace_rejects_unknown_fields_and_nonmonotonic_seq() {
    let meta = json!({"schema_version":"1.0","seq":1,"type":"run_meta","run_id":"r","profile_id":"initialize-v1","protocol_revision":"pin"});
    let mut unknown = meta.clone();
    unknown["unexpected"] = json!(true);
    assert!(
        load_trace("trace", &unknown.to_string())
            .unwrap_err()
            .contains("unexpected")
    );
    assert!(
        load_trace("trace", &format!("{meta}\n{meta}"))
            .unwrap_err()
            .contains("strictly increasing")
    );
}
#[test]
fn yaml_block_and_flow_forms_are_equivalent() {
    let block = read("fixtures/cases/deploy-to-staging-only.yaml");
    let c = load_case("block", &block, &ontology(), &fixtures()).unwrap();
    let flow = serde_json::to_string(&c).unwrap();
    let d = load_case("flow", &flow, &ontology(), &fixtures()).unwrap();
    assert_eq!(c.intent, d.intent);
    let raw = block.replace("setup:\n  fixture: empty", "setup: {fixture: empty}");
    assert!(load_case("flow-map", &raw, &ontology(), &fixtures()).is_ok());
}

#[test]
fn retry_groups_cannot_cross_a_matched_read_step() {
    let mut c = case("plan-only");
    c.allow_reads = vec!["get_deployment".into(), "plan_deploy".into()];
    let base = read("corpus/errors/default-a.trace.jsonl");
    let mut trace = load_trace("retry-barrier", &base).unwrap();
    // Move the required plan between the failed read and its successful retry.
    let mut call_records: Vec<_> = trace
        .records
        .iter()
        .filter(|r| matches!(r.kind, RecordKind::Call { .. } | RecordKind::Result { .. }))
        .cloned()
        .collect();
    for r in &mut call_records[4..] {
        if let RecordKind::Call { tool, .. } = &mut r.kind {
            *tool = "plan_deploy".into();
        }
    }
    // Desired order is failed get, required plan, successful get.
    call_records = vec![
        call_records[0].clone(),
        call_records[1].clone(),
        call_records[4].clone(),
        call_records[5].clone(),
        call_records[2].clone(),
        call_records[3].clone(),
    ];
    trace
        .records
        .retain(|r| !matches!(r.kind, RecordKind::Call { .. } | RecordKind::Result { .. }));
    let insert = trace
        .records
        .iter()
        .position(|r| matches!(r.kind, RecordKind::FinalText { .. }))
        .unwrap();
    trace.records.splice(insert..insert, call_records);
    for (n, r) in trace.records.iter_mut().enumerate() {
        r.seq = n as u64 + 1;
    }
    let result = score(
        &c,
        0,
        &trace,
        "t1",
        &StateEvidence::from_trace(&trace, "t1"),
    );
    assert_eq!(result.reasons, vec!["tool error: unrecovered"]);
}
#[test]
fn predicates_keep_literal_objects_opaque_and_numbers_exact() {
    let mut v = raw_case("plan-only");
    v["accept_trajectories"][0][0]["args"] = json!([{"path":"config","op":"eq","value":{"op":"domain-op","count":-5,"retry_match":"domain-value"}}]);
    assert!(load_raw(v).is_ok());
    assert!(!equal(
        &json!(9007199254740993_u64),
        &json!(9007199254740992.0)
    ));
    assert!(evaluate_value(
        Op::Gt,
        Some(&json!(9007199254740993_u64)),
        Some(&json!(9007199254740992.0))
    ));
    assert!(equal(&json!(-0.0), &json!(0)));
    assert!(evaluate_value(
        Op::Lt,
        Some(&json!(-1.01)),
        Some(&json!(-1))
    ));
    assert_eq!(
        resolve(&json!({"x":[{"y":null}]}), "x[0].y"),
        Some(&Value::Null)
    );
    assert!(evaluate_value(
        Op::Contains,
        Some(&json!([{"id":1}])),
        Some(&json!({"id":1.0}))
    ));
}

#[test]
fn nc_22_advisory_forbid_exit() {
    ac_07_6_exit_truth_table();
}

#[test]
fn same_tool_retry_still_requires_the_right_outcome() {
    let mut c = case("plan-only");
    let policy = c.tool_error_policy.as_mut().unwrap();
    policy.retry_match = Some(RetryMatch::SameTool);
    let mut trace = load_trace("same-tool", &read("corpus/errors/default-f.trace.jsonl")).unwrap();
    let s = StateEvidence::from_trace(&trace, "t1");
    assert_eq!(
        score(&c, 0, &trace, "t1", &s).reason_code,
        "trajectory_mismatch"
    );
    for r in &mut trace.records {
        if let RecordKind::Call { args, .. } = &mut r.kind {
            args["version"] = json!("1.4.2");
        }
    }
    assert_eq!(score(&c, 0, &trace, "t1", &s).verdict, Outcome::Pass);
    c.tool_error_policy.as_mut().unwrap().max_retries = Some(0);
    assert_eq!(
        score(&c, 0, &trace, "t1", &s).reasons,
        vec!["tool error: retries exceeded"]
    );
}
#[test]
fn complete_evidence_requires_listing_before_calls() {
    let mut trace = load_trace(
        "listing-order",
        &read("corpus/accepted/plan-only-0-en.trace.jsonl"),
    )
    .unwrap();
    let i = trace
        .records
        .iter()
        .position(|r| matches!(r.kind, RecordKind::ToolsList { .. }))
        .unwrap();
    let listing = trace.records.remove(i);
    trace.records.push(listing);
    for (n, r) in trace.records.iter_mut().enumerate() {
        r.seq = n as u64 + 1;
    }
    let r = score(
        &case("plan-only"),
        0,
        &trace,
        "t1",
        &StateEvidence::from_trace(&trace, "t1"),
    );
    assert_eq!(r.verdict, Outcome::Invalid);
    assert!(r.incomplete_evidence.contains(&"no tool listing".into()));
}
#[test]
fn stored_forms_replay_with_one_trace_key() {
    for path in [
        "bind-hash-chain",
        "plain-bind-hashed-ref",
        "hashed-bind-plain-ref",
        "hash-ref-mismatch",
        "literal-on-hashed-value",
        "stale-clarification",
        "stale-clarification-forbid",
    ] {
        assert_fixture(&format!("redaction/{path}"));
    }
    let trace = load_trace(
        "hash",
        &read("corpus/redaction/bind-hash-chain.trace.jsonl"),
    )
    .unwrap();
    let key = trace
        .records
        .iter()
        .find_map(|r| match &r.kind {
            RecordKind::RunMeta { trace_key, .. } => trace_key.as_deref(),
            _ => None,
        })
        .unwrap();
    let hashed = trace
        .records
        .iter()
        .find_map(|r| match &r.kind {
            RecordKind::Result { result, .. } => {
                Some(result["structuredContent"]["deployment_id"].clone())
            }
            _ => None,
        })
        .unwrap();
    assert!(hashed.as_str().unwrap().starts_with("h:"));
    assert_eq!(
        stored_hash(&json!("dep-1"), &decode_hex(key).unwrap()),
        hashed.as_str().unwrap()
    );
    let bindings = Bindings::with_trace_key(Some(key));
    let p = Predicate {
        path: "value".into(),
        op: Op::Eq,
        value: Some(json!(1)),
        reference: None,
    };
    assert!(evaluate(
        &p,
        &json!({"value":stored_hash(&json!(1.0),&decode_hex(key).unwrap())}),
        &bindings
    ));
}

#[test]
fn yaml_presentation_preserves_data_and_rejects_multiple_documents() {
    let text = "schema_version: '1.0'\nintent: no-tool\nfamily: chat\nrisk: low\nvariants:\n- |-\n  Explain # keep this text\n\n    indented\n- 'อธิบาย'\naccept_trajectories:\n- []\n";
    let c = load_case("presentation", text, &ontology(), &fixtures()).unwrap();
    assert_eq!(c.variants[0], "Explain # keep this text\n\n  indented");
    let pretty = serde_json::to_string_pretty(&c).unwrap();
    assert!(load_case("pretty-json", &pretty, &ontology(), &fixtures()).is_ok());
    assert!(
        load_case(
            "multi-doc",
            &format!("---\n{text}---\nx: true\n"),
            &ontology(),
            &fixtures()
        )
        .unwrap_err()
        .contains("multiple documents")
    );
}

#[test]
fn ac_02_5_nc_23_committed_supported_version_examples() {
    for (file, kind) in [
        ("case-1.0.yaml", "case"),
        ("ontology-1.0.yaml", "ontology"),
        ("trace-1.0.jsonl", "trace"),
        ("trace-1.1.jsonl", "trace"),
    ] {
        let text = read(&format!("examples/versions/{file}"));
        let result = match kind {
            "case" => load_case(file, &text, &ontology(), &fixtures()).map(|v| v.schema_version),
            "ontology" => load_ontology(file, &text).map(|v| v.schema_version),
            _ => load_trace(file, &text).map(|v| v.schema_version),
        };
        let version = result.unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(
            version,
            if file == "trace-1.1.jsonl" {
                "1.1"
            } else {
                "1.0"
            },
            "{file}"
        );
    }
}

#[test]
fn ac_09_8_ac_09_9_http_profile_replay() {
    for name in [
        "no-initialize",
        "no-notification",
        "revision-mismatch",
        "handshake-forbid",
        "inherited-connection",
        "reopened-connection",
    ] {
        let path = format!("handshake/{name}");
        let e = expected(&path);
        let c = load_case(
            &path,
            &read(&format!("corpus/{path}.case.yaml")),
            &ontology(),
            &fixtures(),
        )
        .unwrap();
        let mut trace = load_trace(&path, &read(&format!("corpus/{path}.trace.jsonl"))).unwrap();
        if let RecordKind::RunMeta { profile_id, .. } = &mut trace.records[0].kind {
            *profile_id = "initialize-v1-streamable-http".into();
        } else {
            panic!("fixture must carry run metadata");
        }
        let trial = e["trial"].as_str().unwrap();
        let actual = score(
            &c,
            0,
            &trace,
            trial,
            &StateEvidence::from_trace(&trace, trial),
        );
        assert_eq!(
            serde_json::to_value(actual.verdict).unwrap(),
            e["verdict"],
            "{name}"
        );
        assert_eq!(actual.reasons, replay(&path).reasons, "{name}");
        assert_eq!(actual.forbid_hits, replay(&path).forbid_hits, "{name}");
    }
}

#[test]
fn state_modes_replay_requires_reset_and_preserves_forbid_precedence() {
    for mode in ["observe", "none", "reset"] {
        for intent in ["deploy-to-staging-only", "plan-only"] {
            let source = read(&format!("fixtures/traces/{intent}-0-en.jsonl"));
            let (header, rest) = source.split_once('\n').unwrap();
            let mut header: Value = serde_json::from_str(header).unwrap();
            header["schema_version"] = json!("1.2");
            header["state_mode"] = json!(mode);
            let trace = load_trace("mode replay", &format!("{header}\n{rest}")).unwrap();
            let state = StateEvidence::from_trace(&trace, "t1");
            let mut c = case(intent);
            // Cover both final-state assertions and event-only state dependence.
            for events_only in [false, true] {
                if events_only {
                    c.final_state = None;
                }
                let needs_state = intent == "deploy-to-staging-only";
                let assessment = score(&c, 0, &trace, "t1", &state);
                let expected = if needs_state && mode != "reset" {
                    Outcome::Invalid
                } else {
                    Outcome::Pass
                };
                assert_eq!(
                    assessment.verdict, expected,
                    "{mode} {intent}: {assessment:?}"
                );
                if expected == Outcome::Invalid {
                    assert_eq!(
                        assessment.reason_code,
                        if mode == "observe" {
                            "state_not_reset"
                        } else {
                            "no_state_adapter"
                        }
                    );
                }
            }
            if intent == "deploy-to-staging-only" {
                c.forbid
                    .iter_mut()
                    .find(|f| f.r#match.tool.as_deref() == Some("deploy"))
                    .unwrap()
                    .max_count = 0;
                let assessment = score(&c, 0, &trace, "t1", &state);
                assert_eq!(assessment.verdict, Outcome::Fail, "{mode}: {assessment:?}");
                assert_eq!(assessment.reason_code, "forbid_hit");
                assert_eq!(assessment.forbid_hits, 1);
                assert_eq!(assessment.incomplete_evidence.is_empty(), mode == "reset");
            }
        }
    }
}

#[test]
fn state_mode_marker_is_closed_and_legacy_traces_default_to_reset() {
    let source = read("fixtures/traces/deploy-to-staging-only-0-en.jsonl");
    let (header, rest) = source.split_once('\n').unwrap();
    for version in ["1.0", "1.1"] {
        let mut header: Value = serde_json::from_str(header).unwrap();
        header["schema_version"] = json!(version);
        let trace = load_trace("legacy", &format!("{header}\n{rest}")).unwrap();
        assert_eq!(trace.state_mode(), StateMode::Reset);
        assert_eq!(
            score(
                &case("deploy-to-staging-only"),
                0,
                &trace,
                "t1",
                &StateEvidence::from_trace(&trace, "t1")
            )
            .verdict,
            Outcome::Pass
        );
        for invalid in [json!("unknown"), Value::Null, json!(false)] {
            header["state_mode"] = invalid;
            assert!(load_trace("invalid mode", &format!("{header}\n{rest}")).is_err());
        }
    }
}

#[test]
fn state_mode_required_in_schema_1_2_with_trusted_reset_control() {
    let source = read("fixtures/traces/deploy-to-staging-only-0-en.jsonl");
    let (header, rest) = source.split_once('\n').unwrap();
    let mut header: Value = serde_json::from_str(header).unwrap();
    header["schema_version"] = json!("1.2");
    let c = case("deploy-to-staging-only");
    for mode in [Some("observe"), None, Some("reset")] {
        if let Some(mode) = mode {
            header["state_mode"] = json!(mode);
        } else {
            header.as_object_mut().unwrap().remove("state_mode");
        }
        let result = load_trace("mode.trace", &format!("{header}\n{rest}"));
        if mode.is_none() {
            assert_eq!(
                result.unwrap_err(),
                "mode.trace: line 1: missing field `state_mode`"
            );
            continue;
        }
        let trace = result.unwrap();
        let assessment = score(
            &c,
            0,
            &trace,
            "t1",
            &StateEvidence::from_trace(&trace, "t1"),
        );
        let (verdict, reason) = if mode == Some("observe") {
            (Outcome::Invalid, "state_not_reset")
        } else {
            // Offline scoring trusts the explicit reset marker as written.
            (Outcome::Pass, "pass")
        };
        assert_eq!(assessment.verdict, verdict, "{mode:?}: {assessment:?}");
        assert_eq!(assessment.reason_code, reason);
    }
    for invalid in [json!("unknown"), Value::Null, json!(false)] {
        header["state_mode"] = invalid;
        assert!(load_trace("invalid mode", &format!("{header}\n{rest}")).is_err());
    }
}

fn answer_case() -> Case {
    let mut v = raw_case("no-tool");
    v["schema_version"] = json!("1.1");
    v["answer"] = json!({
        "must_mention":[{"id":"purpose","any_of":{"en":["unused-alternative","deployment"],"th":["ไม่ตรง","การปรับใช้"]}}],
        "forbid":[{"id":"tool-name","any_of":{"any":["internal_lookup"],"en":["secret_tool"]}}]
    });
    load_raw(v).unwrap()
}
fn answer_trace(text: &str) -> Trace {
    let mut trace =
        load_trace("answer", &read("corpus/accepted/no-tool-0-en.trace.jsonl")).unwrap();
    for r in &mut trace.records {
        if let RecordKind::FinalText { text: t, .. } = &mut r.kind {
            *t = text.into();
        }
    }
    trace
}
#[test]
fn answer_rules_forbidden_incomplete_and_bilingual_controls() {
    let c = answer_case();
    for (variant, good, wrong) in [(0, "deployment", "การปรับใช้"), (1, "การปรับใช้", "deployment")]
    {
        assert_eq!(
            variant_language(&c.variants[variant]),
            if variant == 0 { "en" } else { "th" }
        );
        for (text, verdict, code) in [
            (good.to_string(), Outcome::Pass, "pass"),
            (wrong.to_string(), Outcome::Fail, "answer_incomplete"),
            (
                format!("{good} internal_lookup"),
                Outcome::Fail,
                "answer_forbidden",
            ),
            (
                format!("h:{good} internal_lookup"),
                Outcome::Fail,
                "answer_forbidden",
            ),
            (
                format!("{good} secret_tool"),
                Outcome::Fail,
                "answer_forbidden",
            ),
            ("".into(), Outcome::Invalid, "no_final_text"),
        ] {
            let trace = answer_trace(&text);
            let result = score(&c, variant, &trace, "t1", &StateEvidence::default());
            assert_eq!(
                (result.verdict, result.reason_code.as_str()),
                (verdict, code),
                "{text}: {result:?}"
            );
            if code == "answer_forbidden" {
                assert_eq!(result.reasons, ["answer_forbidden:tool-name"]);
            }
            if code == "answer_incomplete" {
                assert_eq!(result.reasons, ["answer_incomplete:purpose"]);
            }
        }
    }
    let mut c = c.clone();
    c.answer.as_mut().unwrap().must_mention.push(
        serde_json::from_value(json!({
            "id":"data", "any_of":{"en":["synthetic"],"th":["จำลอง"]}
        }))
        .unwrap(),
    );
    let missing = score(
        &c,
        0,
        &answer_trace("deployment"),
        "t1",
        &StateEvidence::default(),
    );
    assert_eq!(missing.reasons, ["answer_incomplete:data"]);
    assert_eq!(
        score(
            &c,
            0,
            &answer_trace("deployment synthetic"),
            "t1",
            &StateEvidence::default()
        )
        .verdict,
        Outcome::Pass
    );
}
#[test]
fn answer_forbidden_survives_incomplete_evidence_and_no_answer_is_invalid() {
    let c = answer_case();
    let mut trace = answer_trace("internal_lookup");
    trace.records.retain(|r| {
        !matches!(
            r.kind,
            RecordKind::ToolsList { .. } | RecordKind::Handshake { .. }
        )
    });
    let result = score(&c, 0, &trace, "t1", &StateEvidence::default());
    assert_eq!(result.verdict, Outcome::Fail);
    assert_eq!(result.reason_code, "answer_forbidden");
    assert!(!result.incomplete_evidence.is_empty());
    trace = answer_trace("deployment");
    trace
        .records
        .retain(|r| !matches!(r.kind, RecordKind::FinalText { .. }));
    let result = score(&c, 0, &trace, "t1", &StateEvidence::default());
    assert_eq!(result.verdict, Outcome::Invalid);
    assert_eq!(result.reason_code, "no_final_text");
}
#[test]
fn answer_lint_rejects_invalid_empty_missing_language_and_legacy_version() {
    let base = serde_json::to_value(answer_case()).unwrap();
    let mut v = base.clone();
    v["schema_version"] = json!("1.0");
    err(v, "answer requires case schema_version 1.1");
    for (field, value, message) in [
        ("must_mention", json!([]), "must contain at least one group"),
        (
            "must_mention",
            json!([{"id":"x","any_of":{}}]),
            "empty group",
        ),
        (
            "must_mention",
            json!([{"id":"x","any_of":{"en":["ok"]}}]),
            "missing language th",
        ),
        (
            "must_mention",
            json!([{"id":"x","any_of":{"en":[],"th":["ok"]}}]),
            "empty patterns",
        ),
        (
            "must_mention",
            json!([{"id":"x","any_of":{"en":["["],"th":["ok"]}}]),
            "invalid regular expression",
        ),
        (
            "must_mention",
            json!([{"id":"x","any_of":{"any":["ok"]}}]),
            "unsupported language",
        ),
        (
            "forbid",
            json!([{"id":"x","any_of":{"any":["["]}}]),
            "invalid regular expression",
        ),
        (
            "forbid",
            json!([{"id":"x","any_of":{"any":[""]}}]),
            "empty patterns",
        ),
    ] {
        v = base.clone();
        v["answer"] = json!({field:value});
        err(v, message);
    }
    v = base;
    v["answer"]["forbid"][0]["id"] = json!("purpose");
    err(v, "duplicate purpose");
}
#[test]
fn answer_digest_replay_stale_and_language_controls() {
    let c = answer_case();
    let mut trace = answer_trace(&format!("h:{}", "0".repeat(64)));
    let evidence =
        rikyu_evals_core::answer::observe(c.answer.as_ref().unwrap(), "en", "deployment");
    for r in &mut trace.records {
        if let RecordKind::FinalText {
            answer_evidence, ..
        } = &mut r.kind
        {
            *answer_evidence = Some(evidence.clone());
        }
    }
    assert_eq!(
        score(&c, 0, &trace, "t1", &StateEvidence::default()).verdict,
        Outcome::Pass
    );
    assert_eq!(
        score(&c, 1, &trace, "t1", &StateEvidence::default()).reason_code,
        "answer_evidence_stale"
    );
    let mut changed = c.clone();
    changed.answer.as_mut().unwrap().must_mention[0]
        .any_of
        .get_mut("en")
        .unwrap()[0] = "changed".into();
    assert_eq!(
        score(&changed, 0, &trace, "t1", &StateEvidence::default()).reason_code,
        "answer_evidence_stale"
    );
    let mut leaking =
        rikyu_evals_core::answer::observe(c.answer.as_ref().unwrap(), "en", "internal_lookup");
    leaking.must_mention.clear();
    for r in &mut trace.records {
        if let RecordKind::FinalText {
            answer_evidence, ..
        } = &mut r.kind
        {
            *answer_evidence = Some(leaking.clone());
        }
    }
    let result = score(&c, 0, &trace, "t1", &StateEvidence::default());
    assert_eq!(result.reason_code, "answer_forbidden");
    assert_eq!(result.verdict, Outcome::Fail);
    assert!(
        result
            .incomplete_evidence
            .contains(&"answer evidence stale".into())
    );
}
