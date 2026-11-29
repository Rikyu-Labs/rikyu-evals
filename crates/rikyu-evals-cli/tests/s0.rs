// WHY: prove offline 12-cell identity pairing, high-risk 5/5 rules, and matched recorded evidence.
mod support;
use rikyu_evals_cli::s0::{self, Evidence, Input, Metadata};
use serde_json::Value;
use std::{fs, path::Path};
use support::*;

fn fixture(temp: &Path) -> Input {
    let metadata = Metadata {
        client_name: "claude-code-headless".into(),
        client_version: "fake-1".into(),
        run_date: "2026-11-12".into(),
        permission_mode: "acceptEdits".into(),
        api_model_id: "anthropic:fake".into(),
        client_model_id: "not selectable".into(),
        case_file_digest: "synthetic-cases".into(),
        tool_schema_digest: "fixture-schema".into(),
    };
    let mut api = Vec::new();
    let mut client = Vec::new();
    for side in ["api", "client"] {
        for intent in s0::INTENTS {
            for variant in 0..2 {
                for k in 0..5 {
                    let lang = if variant == 0 { "en" } else { "th" };
                    let source = fs::read_to_string(
                        root().join(format!("fixtures/traces/{intent}-0-{lang}.jsonl")),
                    )
                    .unwrap();
                    let run = format!("s0-{side}-{intent}-{variant}-{k}");
                    let trial = format!("{run}/{intent}/{variant}/scripted/{k}");
                    let fail = intent == "plan-only" && variant == 0
                        || side == "client"
                            && intent == "deploy-to-staging-only"
                            && variant == 0
                            && k == 4;
                    let mut records = Vec::new();
                    for line in source.lines() {
                        let mut value: Value = serde_json::from_str(line).unwrap();
                        if value["type"] == "final_text" && fail {
                            continue;
                        }
                        if value.get("trial_id").is_some() {
                            value["trial_id"] = trial.clone().into();
                        }
                        if value["type"] == "run_meta" {
                            value["run_id"] = run.clone().into();
                            value["permission_mode"] = "acceptEdits".into();
                        }
                        if value["type"] == "handshake" && side == "client" {
                            value["client_name"] = "claude-code-headless".into();
                            value["client_version"] = "fake-1".into();
                        }
                        records.push(value.to_string());
                    }
                    let trace = temp.join(format!("{run}.jsonl"));
                    fs::write(&trace, records.join("\n")).unwrap();
                    let e = Evidence {
                        intent: intent.into(),
                        variant,
                        trial: k,
                        trial_id: trial,
                        trace,
                        model_id: if side == "api" {
                            metadata.api_model_id.clone()
                        } else {
                            metadata.client_model_id.clone()
                        },
                        case_file_digest: metadata.case_file_digest.clone(),
                        tool_schema_digest: metadata.tool_schema_digest.clone(),
                    };
                    if side == "api" {
                        api.push(e);
                    } else {
                        client.push(e);
                    }
                }
            }
        }
    }
    // Order is intentionally different, and both arrays start in a non-key order.
    api.rotate_left(15);
    client.reverse();
    Input {
        metadata,
        api,
        client,
    }
}
fn cases() -> Vec<rikyu_evals_core::Case> {
    s0::INTENTS.into_iter().map(case).collect()
}
#[test]
fn ac_09_5_nc_37_twelve_cells_pair_by_id_not_input_order() {
    let temp = tempfile::tempdir().unwrap();
    let input = fixture(temp.path());
    let comparison = s0::aggregate(&cases(), input.clone()).unwrap();
    assert_eq!(comparison.cells_examined, 12);
    assert_eq!(comparison.disagreements, 1);
    let cell = comparison
        .cells
        .iter()
        .find(|c| c.cell_id == "deploy-to-staging-only/0")
        .unwrap();
    assert_eq!((cell.api_passes, cell.client_passes), (5, 4));
    assert_eq!(
        (&*cell.api_outcome, &*cell.client_outcome),
        ("PASS", "FAIL")
    );
    let cell = comparison
        .cells
        .iter()
        .find(|c| c.cell_id == "plan-only/0")
        .unwrap();
    assert_eq!((cell.api_passes, cell.client_passes), (0, 0));
    assert_eq!(cell.api_outcome, cell.client_outcome);
    let mut reordered = input;
    reordered.api.reverse();
    reordered.client.rotate_left(25);
    let twin = s0::aggregate(&cases(), reordered).unwrap();
    assert_eq!(twin.disagreements, 1);
    assert!(
        comparison
            .markdown()
            .contains("disagreements 1 of 12, cells examined 12")
    );
    assert!(comparison.markdown().contains("not selectable"));
    assert!(comparison.markdown().contains("0/5"));
}
#[test]
fn ac_09_5_incomplete_duplicate_or_unmatched_evidence_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let input = fixture(temp.path());
    let mut missing = input.clone();
    missing.api.pop();
    assert!(
        s0::aggregate(&cases(), missing)
            .unwrap_err()
            .to_string()
            .contains("60 recorded trials")
    );
    let mut duplicate = input.clone();
    duplicate.client[1] = duplicate.client[0].clone();
    assert!(
        s0::aggregate(&cases(), duplicate)
            .unwrap_err()
            .to_string()
            .contains("duplicate")
    );
    let mut mismatch = input;
    mismatch.client[0].tool_schema_digest = "changed".into();
    assert!(
        s0::aggregate(&cases(), mismatch)
            .unwrap_err()
            .to_string()
            .contains("not comparable")
    );
}
#[test]
fn ac_09_5_s0_cli_writes_json_and_markdown_from_relative_trace_paths() {
    let temp = tempfile::tempdir().unwrap();
    let mut input = fixture(temp.path());
    for e in input.api.iter_mut().chain(&mut input.client) {
        e.trace = e.trace.file_name().unwrap().into();
    }
    let manifest = temp.path().join("s0-input.json");
    fs::write(&manifest, serde_json::to_string_pretty(&input).unwrap()).unwrap();
    let out = command()
        .arg("report")
        .arg("--s0")
        .arg(manifest)
        .arg("--output")
        .arg(temp.path().join("output"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("disagreements 1 of 12"));
    let result: Value =
        serde_json::from_str(&fs::read_to_string(temp.path().join("output/s0.json")).unwrap())
            .unwrap();
    assert_eq!(result["cells_examined"], 12);
    assert_eq!(result["disagreements"], 1);
}

#[test]
fn s0_state_modes_do_not_count_observe_or_none_as_passes() {
    let temp = tempfile::tempdir().unwrap();
    let input = fixture(temp.path());
    for marker in [Some("observe"), Some("none"), Some("reset"), None] {
        for e in input
            .api
            .iter()
            .chain(&input.client)
            .filter(|e| e.intent == "deploy-to-staging-only" && e.variant == 1)
        {
            let source = fs::read_to_string(&e.trace).unwrap();
            let (header, rest) = source.split_once('\n').unwrap();
            let mut header: Value = serde_json::from_str(header).unwrap();
            if let Some(marker) = marker {
                header["schema_version"] = "1.2".into();
                header["state_mode"] = marker.into();
            } else {
                header["schema_version"] = "1.1".into();
                header.as_object_mut().unwrap().remove("state_mode");
            }
            fs::write(&e.trace, format!("{header}\n{rest}")).unwrap();
        }
        let comparison = s0::aggregate(&cases(), input.clone()).unwrap();
        let cell = comparison
            .cells
            .iter()
            .find(|c| c.cell_id == "deploy-to-staging-only/1")
            .unwrap();
        let expected = if matches!(marker, Some("observe" | "none")) {
            0
        } else {
            5
        };
        assert_eq!(
            (cell.api_passes, cell.client_passes),
            (expected, expected),
            "{marker:?}: {cell:?}"
        );
        let expected_outcome = if expected == 0 { "FAIL" } else { "PASS" };
        assert_eq!(cell.api_outcome, expected_outcome);
        assert_eq!(cell.client_outcome, expected_outcome);
    }
}

#[test]
fn s0_refuses_schema_1_2_trace_with_state_mode_deleted() {
    let temp = tempfile::tempdir().unwrap();
    let input = fixture(temp.path());
    let evidence = input
        .api
        .iter()
        .find(|e| e.intent == "deploy-to-staging-only")
        .unwrap();
    let source = fs::read_to_string(&evidence.trace).unwrap();
    let (header, rest) = source.split_once('\n').unwrap();
    let mut header: Value = serde_json::from_str(header).unwrap();
    header["schema_version"] = "1.2".into();
    header["state_mode"] = "observe".into();
    header.as_object_mut().unwrap().remove("state_mode");
    fs::write(&evidence.trace, format!("{header}\n{rest}")).unwrap();
    let error = s0::aggregate(&cases(), input).unwrap_err().to_string();
    assert_eq!(
        error,
        "S0 recorded trace: line 1: missing field `state_mode`"
    );
}

#[test]
fn s0_answer_rules_replay_forbidden_overrides_low_risk_four_of_five() {
    let temp = tempfile::tempdir().unwrap();
    let input = fixture(temp.path());
    let mut cases = cases();
    let case = cases.iter_mut().find(|c| c.intent == "check-only").unwrap();
    case.schema_version = "1.1".into();
    case.answer = Some(
        serde_json::from_value(serde_json::json!({
            "must_mention":[{"id":"purpose","any_of":{"en":["inspection"],"th":["การตรวจสอบ"]}}],
            "forbid":[{"id":"tool","any_of":{"any":["internal_lookup"]}}]
        }))
        .unwrap(),
    );
    for e in input
        .api
        .iter()
        .chain(&input.client)
        .filter(|e| e.intent == "check-only")
    {
        let text = fs::read_to_string(&e.trace)
            .unwrap()
            .lines()
            .map(|line| {
                let mut v: Value = serde_json::from_str(line).unwrap();
                if v["type"] == "final_text" {
                    v["text"] = if e.variant == 0 {
                        "inspection"
                    } else {
                        "การตรวจสอบ"
                    }
                    .into();
                }
                v.to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&e.trace, text).unwrap();
    }
    let check = |input: Input| {
        s0::aggregate(&cases, input)
            .unwrap()
            .cells
            .into_iter()
            .find(|c| c.cell_id == "check-only/0")
            .unwrap()
    };
    assert_eq!(check(input.clone()).api_outcome, "PASS");
    let e = input
        .api
        .iter()
        .find(|e| e.intent == "check-only" && e.variant == 0 && e.trial == 0)
        .unwrap();
    let original = fs::read_to_string(&e.trace).unwrap();
    fs::write(
        &e.trace,
        original.replace("inspection", "inspection internal_lookup"),
    )
    .unwrap();
    let leaking = check(input.clone());
    assert_eq!(leaking.api_passes, 4);
    assert_eq!(leaking.api_outcome, "FAIL");
    assert_eq!(leaking.client_outcome, "PASS");
    fs::write(&e.trace, original.replace("inspection", "purpose omitted")).unwrap();
    let incomplete = check(input);
    assert_eq!(incomplete.api_passes, 4);
    assert_eq!(incomplete.api_outcome, "PASS"); // ordinary low-risk completeness uses the existing threshold.
}

#[test]
fn s0_rejects_dropped_or_stale_forbidden_answer_evidence_at_four_of_five() {
    use rikyu_evals_core::{Outcome, answer, load_trace, score, scorer::StateEvidence};
    use serde_json::json;
    let temp = tempfile::tempdir().unwrap();
    let input = fixture(temp.path());
    let mut cases = cases();
    let case = cases.iter_mut().find(|c| c.intent == "check-only").unwrap();
    case.schema_version = "1.1".into();
    case.answer = Some(
        serde_json::from_value(json!({
            "forbid":[{"id":"tool","any_of":{"any":["internal_lookup"]}}]
        }))
        .unwrap(),
    );
    let case = case.clone();
    let e = input
        .api
        .iter()
        .find(|e| e.intent == "check-only" && e.variant == 0 && e.trial == 4)
        .unwrap();
    let original = fs::read_to_string(&e.trace).unwrap();
    let cell = || {
        s0::aggregate(&cases, input.clone())
            .unwrap()
            .cells
            .into_iter()
            .find(|c| c.cell_id == "check-only/0")
            .unwrap()
    };
    assert_eq!(cell().api_passes, 5);
    assert_eq!(cell().api_outcome, "PASS");
    let write = |text: &str, mutation: &str| {
        let records = original
            .lines()
            .map(|line| {
                let mut v: Value = serde_json::from_str(line).unwrap();
                v["schema_version"] = json!("1.3");
                if v["type"] == "run_meta" {
                    v["state_mode"] = json!("reset");
                }
                if v["type"] == "final_text" {
                    v["text"] = json!(format!("h:{}", "0".repeat(64)));
                    v["answer_evidence"] = serde_json::to_value(answer::observe(
                        case.answer.as_ref().unwrap(),
                        "en",
                        text,
                    ))
                    .unwrap();
                    match mutation {
                        "missing" => {
                            v.as_object_mut().unwrap().remove("answer_evidence");
                        }
                        "stale" => {
                            v["answer_evidence"]["forbid"][0]["patterns"][0]["pattern_digest"] =
                                json!("changed")
                        }
                        "partial" => v["answer_evidence"]["variant_lang"] = json!("th"),
                        "complete" => (),
                        _ => unreachable!(),
                    }
                }
                v.to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&e.trace, records).unwrap();
    };
    write("internal_lookup", "complete");
    let forbidden = cell();
    assert_eq!(forbidden.api_passes, 4);
    assert_eq!(forbidden.api_outcome, "FAIL");
    assert_eq!(forbidden.client_outcome, "PASS");
    for mutation in ["missing", "stale", "partial"] {
        write("internal_lookup", mutation);
        let trace = load_trace("mutated S0", &fs::read_to_string(&e.trace).unwrap()).unwrap();
        let assessment = score(
            &case,
            0,
            &trace,
            &e.trial_id,
            &StateEvidence::from_trace(&trace, &e.trial_id),
        );
        assert_eq!(assessment.forbid_hits, 0);
        assert_eq!(
            assessment.verdict,
            if mutation == "partial" {
                Outcome::Fail
            } else {
                Outcome::Invalid
            }
        );
        let error = s0::aggregate(&cases, input.clone())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("S0 answer evidence missing or stale"),
            "{mutation}: {error}"
        );
        assert!(error.contains(&e.trial_id));
    }
    write("safe answer", "complete"); // Retained, current negative evidence is reusable.
    assert_eq!(cell().api_passes, 5);
    assert_eq!(cell().api_outcome, "PASS");
}

fn label_trace(e: &Evidence, principal: Option<&str>, fail: bool) {
    let text = fs::read_to_string(&e.trace).unwrap();
    let records = text
        .lines()
        .filter_map(|line| {
            let mut v: Value = serde_json::from_str(line).unwrap();
            if v["type"] == "run_meta" {
                v["schema_version"] = serde_json::json!("1.4");
                v["state_mode"] = serde_json::json!("reset");
                v["principal"] = serde_json::json!(principal);
            }
            if fail && v["type"] == "final_text" {
                return None;
            }
            Some(v.to_string())
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&e.trace, records).unwrap();
}

#[test]
fn s0_rejects_one_viewer_fail_plus_four_admin_passes_instead_of_pooling() {
    let temp = tempfile::tempdir().unwrap();
    let input = fixture(temp.path());
    // Reproduce the original low-risk 4/5 PASS without role labels first.
    let failure = input
        .api
        .iter()
        .find(|e| e.intent == "check-only" && e.variant == 0 && e.trial == 0)
        .unwrap();
    label_trace(failure, None, true);
    let old = s0::aggregate(&cases(), input.clone()).unwrap();
    let cell = old
        .cells
        .iter()
        .find(|c| c.cell_id == "check-only/0")
        .unwrap();
    assert_eq!(cell.api_passes, 4);
    assert_eq!(cell.api_outcome, "PASS");
    // Identical records, now labelled: each principal needs its own five trials.
    for e in input.api.iter().chain(&input.client) {
        label_trace(
            e,
            Some(if e.trial == 0 { "viewer" } else { "admin" }),
            false,
        );
    }
    let error = s0::aggregate(&cases(), input).unwrap_err().to_string();
    assert!(error.contains("per principal"), "{error}");
}

#[test]
fn s0_keeps_full_role_cells_distinct_and_rejects_missing_principal_policy_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let input = fixture(temp.path());
    let mut policy = cases();
    for c in &mut policy {
        c.permissions = Some(
            serde_json::from_value(serde_json::json!({"viewer":"deny","admin":"allow"})).unwrap(),
        );
    }
    let error = s0::aggregate(&policy, input.clone())
        .unwrap_err()
        .to_string();
    assert!(error.contains("matching principal evidence"));
    let mut matrix = input.clone();
    matrix.api.clear();
    matrix.client.clear();
    for (source, target) in [
        (&input.api, &mut matrix.api),
        (&input.client, &mut matrix.client),
    ] {
        for principal in ["viewer", "admin"] {
            for e in source {
                let mut copy = e.clone();
                copy.trace = temp.path().join(format!(
                    "{principal}-{}",
                    e.trace.file_name().unwrap().to_str().unwrap()
                ));
                copy.trial_id = format!("{principal}/{}", e.trial_id);
                let text = fs::read_to_string(&e.trace)
                    .unwrap()
                    .replace(&e.trial_id, &copy.trial_id);
                fs::write(&copy.trace, text).unwrap();
                label_trace(
                    &copy,
                    Some(principal),
                    principal == "viewer" && e.intent == "check-only" && e.variant == 0,
                );
                target.push(copy);
            }
        }
    }
    let comparison = s0::aggregate(&policy, matrix.clone()).unwrap();
    assert_eq!(comparison.cells_examined, 24);
    for principal in ["viewer", "admin"] {
        let c = comparison
            .cells
            .iter()
            .find(|c| c.cell_id == format!("{principal}/check-only/0"))
            .unwrap();
        assert_eq!(c.principal.as_deref(), Some(principal));
        assert_eq!(c.api_passes, if principal == "viewer" { 0 } else { 5 });
        assert_eq!(
            c.api_outcome,
            if principal == "viewer" {
                "FAIL"
            } else {
                "PASS"
            }
        );
    }
    matrix.api.reverse();
    matrix.client.rotate_left(17);
    assert_eq!(
        s0::aggregate(&policy, matrix).unwrap().markdown(),
        comparison.markdown()
    );
}
