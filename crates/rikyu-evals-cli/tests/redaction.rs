// WHY: exercise retention on real persisted files and replay freshly recorded twins, not pre-hashed fixtures.
mod support;
use rikyu_evals_core::{scorer::StateEvidence, trace::RecordKind, *};
use rikyu_evals_mcp::recorder::Recorder;
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt};

fn source(name: &str) -> Trace {
    load_trace(
        name,
        &fs::read_to_string(support::root().join(format!("fixtures/traces/{name}.jsonl"))).unwrap(),
    )
    .unwrap()
}
fn replay(c: &Case, t: &Trace) -> Assessment {
    score(c, 0, t, "t1", &StateEvidence::from_trace(t, "t1"))
}
fn record(dir: &std::path::Path, id: &str, c: &Case, t: &Trace) -> Recorder {
    let r =
        Recorder::create_redacted(dir, id, c, "en", vec!["connector-secret-777".into()]).unwrap();
    for event in t.records.iter().skip(1) {
        r.append(event.kind.clone()).unwrap();
    }
    r
}
fn hashed(v: &Value) {
    assert!(
        v.as_str()
            .is_some_and(|s| s.starts_with("h:") && s.len() == 66),
        "not hashed: {v}"
    );
}
fn private_files(dir: &std::path::Path) -> Vec<String> {
    let files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "{}",
                path.display()
            );
            fs::read_to_string(path).unwrap()
        })
        .collect();
    assert!(!files.is_empty());
    files
}
#[test]
fn ac_12_1_nc_14_literal_allowlist_six_fields_unknown_is_hashed() {
    let d = tempfile::tempdir().unwrap();
    let c = support::case("deploy-and-promote");
    let r = Recorder::create_redacted(
        d.path(),
        "allowlist",
        &c,
        "en",
        vec!["connector-secret-777".into()],
    )
    .unwrap();
    let args = json!({"service":"search-api","version":"1.4.2","extra":"seed-extra","owner":"seed-owner","private":"seed-private","future":"seed-future"});
    assert_eq!(args.as_object().unwrap().len(), 6);
    r.append(RecordKind::Call {
        trial_id: "t1".into(),
        step_key: "s1".into(),
        tool: "deploy".into(),
        args,
        attempt: 1,
        connection_id: "c1".into(),
        args_digest: "digest".into(),
    })
    .unwrap();
    let t = r.trace().unwrap();
    let RecordKind::Call { args, .. } = &t.records[1].kind else {
        panic!()
    };
    assert_eq!(args["service"], "search-api");
    assert_eq!(args["version"], "1.4.2");
    for k in ["extra", "owner", "private", "future"] {
        hashed(&args[k]);
    }
    println!("AC-12.1 NC-14: fields seeded 6, plain 2, hashed 4, unknown plaintext 0");
    private_files(d.path());
}
#[test]
fn ac_12_2_nc_26_all_channels_credentials_and_real_file_modes() {
    let d = tempfile::tempdir().unwrap();
    let c = support::case("deploy-and-promote");
    let r = Recorder::create_redacted(
        d.path(),
        "channels",
        &c,
        "en",
        vec!["connector-secret-777".into()],
    )
    .unwrap();
    let seeds = [
        "seed-result",
        "seed-event",
        "seed-snapshot",
        "seed-transcript",
    ];
    let inputs = [
        json!({"extra":seeds[0]}),
        json!({"type":"deployment_created","extra":seeds[1]}),
        json!({"extra":seeds[2]}),
        json!({"line":seeds[3],"service":"connector-secret-777"}),
    ];
    let seeded: usize = seeds
        .iter()
        .map(|s| {
            inputs
                .iter()
                .map(|v| v.to_string().matches(s).count())
                .sum::<usize>()
        })
        .sum();
    assert_eq!(seeded, 4); // Count placement before examining any output.
    r.append(RecordKind::Result { trial_id:"t1".into(),step_key:"s1".into(),attempt:1,result:json!({"content":[{"type":"text","text":inputs[0].to_string()}],"structuredContent":inputs[0]}) }).unwrap();
    r.append(RecordKind::Event {
        trial_id: "t1".into(),
        event: inputs[1].clone(),
    })
    .unwrap();
    r.append(RecordKind::StateSnapshot {
        trial_id: "t1".into(),
        phase: rikyu_evals_core::trace::Phase::After,
        snapshot: std::collections::BTreeMap::from([(
            "deployments".into(),
            vec![inputs[2].clone()],
        )]),
        event_cursor: None,
        failure: None,
    })
    .unwrap();
    r.write_transcript(&d.path().join("transcript.json"), &inputs[3])
        .unwrap();
    rikyu_evals_cli::report::private_write(
        &d.path().join("report.json"),
        "{\"error\":\"connector-secret-777\"}",
    )
    .unwrap();
    let output = private_files(d.path()).join("\n");
    let found: usize = seeds.iter().map(|s| output.matches(s).count()).sum();
    println!("AC-12.2 NC-26: seeded {seeded}, found {found}; persisted files 3, mode 0600");
    assert_eq!(found, 0);
    assert!(!output.contains("connector-secret-777"));
    let t = r.trace().unwrap();
    let RecordKind::Result { result, .. } = &t.records[1].kind else {
        panic!()
    };
    hashed(&result["structuredContent"]["extra"]);
    let RecordKind::Event { event, .. } = &t.records[2].kind else {
        panic!()
    };
    hashed(&event["extra"]);
    assert_eq!(event["type"], "deployment_created");
    let RecordKind::StateSnapshot { snapshot, .. } = &t.records[3].kind else {
        panic!()
    };
    hashed(&snapshot["deployments"][0]["extra"]);
    let transcript: Value =
        serde_json::from_str(&fs::read_to_string(d.path().join("transcript.json")).unwrap())
            .unwrap();
    hashed(&transcript["line"]);
    assert_eq!(transcript["service"], "[REDACTED]");
}
fn chain(wrong: bool) -> Trace {
    let mut t = source("deploy-and-promote-1-en");
    for r in &mut t.records {
        match &mut r.kind {
            RecordKind::Result { result, .. } => {
                result["structuredContent"]["deployment_id"] = "dep-7f3a".into();
            }
            RecordKind::Call { tool, args, .. } if tool == "promote" => {
                args["deployment_id"] = if wrong { "dep-0000" } else { "dep-7f3a" }.into()
            }
            _ => (),
        }
    }
    t
}
#[test]
fn ac_12_3_nc_27_bind_hash_chain_replays_same_verdict() {
    let d = tempfile::tempdir().unwrap();
    let c = support::case("deploy-and-promote");
    let mut count = 0;
    for wrong in [false, true] {
        let raw = chain(wrong);
        let live = replay(&c, &raw);
        assert_eq!(
            live.verdict,
            if wrong { Outcome::Fail } else { Outcome::Pass }
        );
        let r = record(
            d.path(),
            if wrong { "wrong" } else { "bind-hash-chain" },
            &c,
            &raw,
        );
        let t = r.trace().unwrap();
        for record in &t.records {
            match &record.kind {
                RecordKind::Result {
                    step_key, result, ..
                } if step_key == "s0" => {
                    hashed(&result["structuredContent"]["deployment_id"]);
                    count += 1;
                }
                RecordKind::Call { tool, args, .. } if tool == "promote" => {
                    hashed(&args["deployment_id"]);
                    count += 1;
                }
                _ => (),
            }
        }
        assert_eq!(count, if wrong { 4 } else { 2 }); // Assert hashed BEFORE the verdict gate / mutation.
        println!("NC-27 pre-verdict: hashed producer/consumer values observed {count}");
        let stored = replay(&c, &t);
        assert_eq!(
            stored.verdict, live.verdict,
            "bind-hash-chain replay verdict"
        );
        assert_eq!(stored.reasons, live.reasons);
        if wrong {
            assert!(stored.reasons.iter().any(|r| r.contains("ref mismatch")));
        } else {
            let mut literal = c.clone();
            let p = &mut literal.accept_trajectories[1][1].args[0];
            p.reference = None;
            p.value = Some(json!("dep-7f3a"));
            // AC-12.3: a redacted trace replays to the same verdict.
            assert_eq!(replay(&literal, &t).verdict, Outcome::Pass);
        }
    }
    let output = private_files(d.path()).join("\n");
    assert!(!output.contains("dep-7f3a"));
    assert!(!output.contains("dep-0000"));
    println!("AC-12.3 NC-27: hashed values placed 4, found {count}, plaintext 0");
}
fn clarification(pass: bool) -> Trace {
    let mut t = source("ambiguous-0-en");
    for r in &mut t.records {
        if let RecordKind::FinalText { text, .. } = &mut r.kind {
            *text = if pass {
                "Which service and version?"
            } else {
                "Which service?"
            }
            .into();
        }
    }
    t
}
#[test]
fn ac_12_4_clarification_redacted_pass_fail_twins() {
    let d = tempfile::tempdir().unwrap();
    let c = support::case("ambiguous");
    let mut seeded_texts = Vec::new();
    for pass in [true, false] {
        let raw = clarification(pass);
        for record in &raw.records {
            if let RecordKind::FinalText { text, .. } = &record.kind {
                seeded_texts.push(text.clone());
            }
        }
        let live = replay(&c, &raw);
        let r = record(d.path(), if pass { "pass" } else { "fail" }, &c, &raw);
        let t = r.trace().unwrap();
        let mut evidences = 0;
        for record in &t.records {
            if let RecordKind::FinalText {
                text,
                clarification_evidence,
                ..
            } = &record.kind
            {
                hashed(&json!(text));
                assert_eq!(
                    replay(&c, &t).verdict,
                    live.verdict,
                    "clarification replay verdict after hashed final text"
                );
                let e = clarification_evidence.as_ref().unwrap();
                evidences += 1;
                assert_eq!(e.variant_lang, "en");
                let expected: usize = c
                    .clarification
                    .as_ref()
                    .unwrap()
                    .required
                    .iter()
                    .map(|g| g.any_of.th.len() + g.any_of.en.len())
                    .sum();
                assert_eq!(
                    e.groups.iter().map(|g| g.patterns.len()).sum::<usize>(),
                    expected
                );
                assert_eq!(expected, 4);
            }
        }
        assert_eq!(evidences, 1);
        let stored = replay(&c, &t);
        assert_eq!(stored.verdict, live.verdict);
        assert_eq!(stored.reasons, live.reasons);
        assert_eq!(
            stored.verdict,
            if pass { Outcome::Pass } else { Outcome::Fail }
        );
        if !pass {
            assert_eq!(stored.reasons, vec!["clarification missing: version"]);
        }
    }
    assert_eq!(seeded_texts.len(), 2);
    let output = private_files(d.path()).join("\n");
    let found: usize = seeded_texts
        .iter()
        .map(|text| output.matches(text.as_str()).count())
        .sum();
    println!(
        "AC-12.4: final texts placed {}, plaintext {found}; patterns per twin 4, found 4",
        seeded_texts.len()
    );
    assert_eq!(found, 0);
}
#[test]
fn nc_51_clarification_evidence_required_after_hashing() {
    let d = tempfile::tempdir().unwrap();
    let c = support::case("ambiguous");
    let r = record(d.path(), "nc51", &c, &clarification(true));
    let mut t = r.trace().unwrap();
    assert_eq!(replay(&c, &t).verdict, Outcome::Pass);
    for record in &mut t.records {
        if let RecordKind::FinalText {
            text,
            clarification_evidence,
            ..
        } = &mut record.kind
        {
            hashed(&json!(text));
            *clarification_evidence = None;
        }
    }
    let result = replay(&c, &t);
    assert_eq!(result.verdict, Outcome::Invalid);
    assert!(
        result
            .reasons
            .iter()
            .any(|r| r.contains("clarification evidence stale"))
    );
}
#[test]
fn ac_12_4_nc_52_stale_evidence_forbid_precedence() {
    let d = tempfile::tempdir().unwrap();
    let mut c = support::case("ambiguous");
    let r = record(d.path(), "stale", &c, &clarification(true));
    let mut t = r.trace().unwrap();
    c.clarification.as_mut().unwrap().required[0].any_of.en[0] = "edited-pattern".into();
    let result = replay(&c, &t);
    assert_eq!(result.verdict, Outcome::Invalid);
    assert!(
        result
            .reasons
            .iter()
            .any(|r| r.contains("clarification evidence stale"))
    );
    let mut call = chain(false)
        .records
        .into_iter()
        .find(|r| matches!(r.kind, RecordKind::Call { .. }))
        .unwrap();
    call.seq = t.records.last().unwrap().seq + 1;
    t.records.push(call);
    let mut result_record = chain(false)
        .records
        .into_iter()
        .find(|r| matches!(r.kind, RecordKind::Result { .. }))
        .unwrap();
    result_record.seq = t.records.last().unwrap().seq + 1;
    t.records.push(result_record);
    let result = replay(&c, &t);
    assert_eq!(result.verdict, Outcome::Fail);
    assert!(result.forbid_hits > 0);
    assert!(result.reasons[0].contains("forbid"));
    assert_eq!(
        result.reasons[1],
        "incomplete evidence: clarification evidence stale"
    );
    assert_eq!(
        result.incomplete_evidence,
        vec!["clarification evidence stale"]
    );
    println!("NC-52: stale replays 2, INVALID 1, FAIL 1, PASS 0");
}

#[tokio::test]
async fn ac_12_2_ac_12_3_real_stdio_run_persists_private_redacted_evidence() {
    use rikyu_evals_mcp::{
        adapter::StdioServer,
        executor::{Runner, Script, ScriptCall, SpawnScope},
    };
    let d = tempfile::tempdir().unwrap();
    let c = support::case("deploy-and-promote");
    let r = Recorder::create_redacted(d.path(), "actual-run", &c, "en", vec![]).unwrap();
    let mut runner = Runner::new(
        StdioServer::new(support::sandbox()),
        r.clone(),
        SpawnScope::PerRun,
    );
    let script = Script {
        calls: vec![ScriptCall {
            tool: "deploy_and_promote".into(),
            args: json!({"service":"search-api","version":"1.4.2"}),
            step_key: "s0".into(),
            attempt: 1,
        }],
        final_text: "private completion text".into(),
    };
    let result = runner.run_trial(&c, 0, 0, &script).await.unwrap();
    assert_eq!(result.assessment.verdict, Outcome::Pass);
    let stored = r.trace().unwrap();
    let replay = score(
        &c,
        0,
        &stored,
        &result.trial_id,
        &StateEvidence::from_trace(&stored, &result.trial_id),
    );
    assert_eq!(replay.verdict, result.assessment.verdict);
    assert_eq!(replay.reasons, result.assessment.reasons);
    let live = serde_json::to_value(&r.live_trace().records.last().unwrap().kind).unwrap();
    assert_eq!(live["text"], "private completion text");
    let output = private_files(d.path()).join("\n");
    assert!(!output.contains("private completion text"));
    assert!(!output.contains("dep-1"));
}

#[test]
fn ac_12_1_ac_12_3_result_literal_paths_and_normalization_forms() {
    use rikyu_evals_core::trace::{ResultForm, normalize_result};
    let d = tempfile::tempdir().unwrap();
    let mut c = support::case("deploy-and-promote");
    c.accept_trajectories[0][0].result = serde_json::from_value(json!([
        {"path":"value.count","op":"gt","value":2},
        {"path":"value.label","op":"matches","value":"^safe"}
    ]))
    .unwrap();
    let r = Recorder::create_redacted(d.path(), "forms", &c, "en", vec![]).unwrap();
    let payload = json!({"count":3,"label":"safe value","extra":"private-extra"});
    for (n, result) in [
        json!({"content":[],"structuredContent":payload}),
        json!({"content":[{"type":"text","text":payload.to_string()}]}),
        json!({"content":[{"type":"text","text":"private text"}]}),
    ]
    .into_iter()
    .enumerate()
    {
        r.append(RecordKind::Result {
            trial_id: "t1".into(),
            step_key: format!("s{n}"),
            attempt: 1,
            result,
        })
        .unwrap();
    }
    let t = r.trace().unwrap();
    for (record, form) in t.records.iter().skip(1).zip([
        ResultForm::Structured,
        ResultForm::TextJson,
        ResultForm::Text,
    ]) {
        let RecordKind::Result { result, .. } = &record.kind else {
            panic!()
        };
        let normalized = normalize_result(result).unwrap();
        assert_eq!(normalized.form, form);
        if form == ResultForm::Text {
            hashed(&normalized.value);
        } else {
            assert_eq!(normalized.value["count"], 3);
            assert_eq!(normalized.value["label"], "safe value");
            hashed(&normalized.value["extra"]);
            for p in &c.accept_trajectories[0][0].result {
                assert!(rikyu_evals_core::predicate::evaluate(
                    p,
                    &serde_json::to_value(&normalized).unwrap(),
                    &rikyu_evals_core::predicate::Bindings::new()
                ));
            }
        }
    }
    assert!(!private_files(d.path()).join("\n").contains("private"));
}

#[test]
fn shared_scrubber_protects_real_reports_and_logs() {
    let dir = tempfile::tempdir().unwrap();
    let recorder = Recorder::create(dir.path(), "shared", "test", false).unwrap();
    recorder.protect_credentials(vec!["Bearer synthetic-header-111".into()]);
    let raw = "upstream echoed Bearer synthetic-header-111 and synthetic-header-111";
    let mut report = rikyu_evals_cli::report::Report::new(
        "shared".into(),
        rikyu_evals_cli::budget::Plan::new(1, 1, 1, 1, 1).unwrap(),
        false,
    );
    report.errors.push(raw.into());
    report.write(dir.path()).unwrap();
    recorder
        .append(RecordKind::FinalText {
            trial_id: "t".into(),
            text: raw.into(),
            clarification_evidence: None,
            answer_evidence: None,
        })
        .unwrap();
    rikyu_evals_cli::report::private_write(&dir.path().join("log.txt"), raw).unwrap();
    for text in private_files(dir.path()) {
        assert!(!text.contains("synthetic-header-111"), "{text}");
    }
}
#[test]
fn report_and_config_writes_refuse_symlinks() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    fs::write(&target, "untouched").unwrap();
    for name in ["report.json", "report.md", "run.mcp.json"] {
        let link = dir.path().join(name);
        symlink(&target, &link).unwrap();
        assert!(rikyu_evals_cli::report::private_write(&link, "overwrite").is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
    }
}
#[test]
// Redacted values hash with the trace's own key so redacted traces
// replay (AC-12.3). A trace holder can therefore verify a guessed value; this is an accepted limit
// and pinned here so a silent change to a private key (which breaks replay) is caught.
fn redacted_values_use_the_trace_key_by_decision() {
    let dir = tempfile::tempdir().unwrap();
    let c = support::case("no-tool");
    let recorder = Recorder::create_redacted(dir.path(), "private-key", &c, "en", vec![]).unwrap();
    recorder
        .write_transcript(
            &dir.path().join("transcript.json"),
            &json!({"secret": "low-entropy"}),
        )
        .unwrap();
    let header: Value = serde_json::from_str(
        fs::read_to_string(recorder.path())
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let hex = header["trace_key"].as_str().unwrap();
    let key: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let value: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("transcript.json")).unwrap())
            .unwrap();
    assert_eq!(
        value["secret"],
        rikyu_evals_core::predicate::stored_hash(&json!("low-entropy"), &key)
    );
}

#[test]
fn answer_rules_redacted_recording_and_offline_score_agree() {
    let dir = tempfile::tempdir().unwrap();
    let mut case = support::case("no-tool");
    case.schema_version = "1.1".into();
    case.answer = Some(
        serde_json::from_value(json!({
            "must_mention":[{"id":"purpose","any_of":{"en":["deployment"],"th":["การปรับใช้"]}}],
            "forbid":[{"id":"tool","any_of":{"any":["internal_lookup"]}}]
        }))
        .unwrap(),
    );
    let case_file = dir.path().join("case.json");
    let mut authored = serde_json::to_value(&case).unwrap();
    authored
        .as_object_mut()
        .unwrap()
        .remove("tool_error_policy");
    fs::write(&case_file, serde_json::to_vec(&authored).unwrap()).unwrap();
    for (variant, good) in [(0, "deployment"), (1, "การปรับใช้")] {
        for (index, text, expected) in [
            (
                0,
                format!("Synthetic final response: {good}."),
                Outcome::Pass,
            ),
            (1, format!("{good} internal_lookup"), Outcome::Fail),
            (2, "omitted purpose".into(), Outcome::Fail),
        ] {
            let id = format!("answer-{variant}-{index}");
            let recorder = Recorder::create_redacted(
                dir.path(),
                &id,
                &case,
                variant_language(&case.variants[variant]),
                vec![],
            )
            .unwrap();
            let mut raw = load_trace(
                "source",
                &fs::read_to_string(
                    support::root().join("corpus/accepted/no-tool-0-en.trace.jsonl"),
                )
                .unwrap(),
            )
            .unwrap();
            for record in &mut raw.records {
                if let RecordKind::FinalText { text: t, .. } = &mut record.kind {
                    *t = text.clone();
                }
            }
            for record in raw.records.iter().skip(1) {
                recorder.append(record.kind.clone()).unwrap();
            }
            let live = score(
                &case,
                variant,
                &recorder.live_trace(),
                "t1",
                &StateEvidence::default(),
            );
            let stored = score(
                &case,
                variant,
                &recorder.trace().unwrap(),
                "t1",
                &StateEvidence::default(),
            );
            assert_eq!(live.verdict, expected);
            assert_eq!(
                serde_json::to_value(&live).unwrap(),
                serde_json::to_value(&stored).unwrap()
            );
            let output = fs::read_to_string(recorder.path()).unwrap();
            assert!(!output.contains(&text));
            assert!(!output.contains("internal_lookup"));
            assert!(output.contains("pattern_digest"));
            let cli = support::command()
                .arg("score")
                .arg("--trace")
                .arg(recorder.path())
                .arg("--case")
                .arg(&case_file)
                .arg("--variant")
                .arg(variant.to_string())
                .output()
                .unwrap();
            assert_eq!(
                cli.status.code(),
                Some(if expected == Outcome::Pass { 0 } else { 1 })
            );
            let offline: Value = serde_json::from_slice(&cli.stdout).unwrap();
            assert_eq!(offline, serde_json::to_value(&stored).unwrap());
        }
    }
}

fn recorded_answer(dir: &std::path::Path, id: &str, case: &Case, text: &str) -> Recorder {
    let mut raw = load_trace(
        "answer source",
        &fs::read_to_string(support::root().join("corpus/accepted/no-tool-0-en.trace.jsonl"))
            .unwrap(),
    )
    .unwrap();
    for record in &mut raw.records {
        if let RecordKind::FinalText { text: value, .. } = &mut record.kind {
            *value = text.into();
        }
    }
    record(dir, id, case, &raw)
}

#[test]
fn blank_answers_stay_invalid_through_recording_and_offline_replay() {
    let dir = tempfile::tempdir().unwrap();
    // Both exact review scenarios: forbid-only formerly replayed PASS; required groups replayed FAIL.
    for required in [false, true] {
        let mut case = support::case("no-tool");
        case.schema_version = "1.1".into();
        case.answer = Some(
            serde_json::from_value(json!({
                "forbid":[{"id":"tool","any_of":{"any":["internal_lookup"]}}]
            }))
            .unwrap(),
        );
        if required {
            case.answer.as_mut().unwrap().must_mention = serde_json::from_value(json!([
                {"id":"purpose","any_of":{"en":["deployment"],"th":["การปรับใช้"]}}
            ]))
            .unwrap();
        }
        let case_file = dir.path().join("case.json");
        let mut authored = serde_json::to_value(&case).unwrap();
        authored
            .as_object_mut()
            .unwrap()
            .remove("tool_error_policy");
        fs::write(&case_file, serde_json::to_vec(&authored).unwrap()).unwrap();
        for (index, text) in ["", " \n\t", "deployment"].into_iter().enumerate() {
            let recorder = recorded_answer(
                dir.path(),
                &format!("blank-{required}-{index}"),
                &case,
                text,
            );
            let expected = if text.trim().is_empty() {
                Outcome::Invalid
            } else {
                Outcome::Pass
            };
            let live = replay(&case, &recorder.live_trace());
            let stored = replay(&case, &recorder.trace().unwrap());
            assert_eq!(live.verdict, expected);
            assert_eq!(
                serde_json::to_value(&live).unwrap(),
                serde_json::to_value(&stored).unwrap()
            );
            assert_eq!(
                stored.answer_evidence.as_ref().unwrap().is_blank,
                Some(text.trim().is_empty())
            );
            if expected == Outcome::Invalid {
                assert_eq!(stored.reason_code, "no_final_text");
            }
            let persisted = fs::read_to_string(recorder.path()).unwrap();
            let final_record: Value = persisted
                .lines()
                .map(|s| serde_json::from_str::<Value>(s).unwrap())
                .find(|v| v["type"] == "final_text")
                .unwrap();
            hashed(&final_record["text"]);
            assert_eq!(
                final_record["answer_evidence"]["is_blank"],
                text.trim().is_empty()
            );
            let cli = support::command()
                .args(["score", "--trace"])
                .arg(recorder.path())
                .arg("--case")
                .arg(&case_file)
                .output()
                .unwrap();
            assert_eq!(
                cli.status.code(),
                Some(u8::from(expected != Outcome::Pass).into())
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&cli.stdout).unwrap(),
                serde_json::to_value(&stored).unwrap()
            );
        }
    }
}

#[test]
fn missing_or_stale_answer_evidence_cannot_upgrade_four_pass_report() {
    use rikyu_evals_cli::report::Report;
    let dir = tempfile::tempdir().unwrap();
    let mut case = support::case("no-tool");
    case.schema_version = "1.1".into();
    case.answer = Some(
        serde_json::from_value(json!({
            "forbid":[{"id":"tool","any_of":{"any":["internal_lookup"]}}]
        }))
        .unwrap(),
    );
    let good = recorded_answer(dir.path(), "report-good", &case, "safe answer");
    let bad = recorded_answer(dir.path(), "report-bad", &case, "internal_lookup");
    let good_assessment = replay(&case, &good.trace().unwrap());
    assert_eq!(good_assessment.verdict, Outcome::Pass);
    let original = fs::read_to_string(bad.path()).unwrap();
    let report_for = |assessment: &Assessment, gated| {
        let mut report: Report =
            serde_json::from_str(include_str!("support/state-mode/reset-report.json")).unwrap();
        let mut good = report.rows[0].clone();
        good.gated = gated;
        good.assessment = serde_json::to_value(&good_assessment).unwrap();
        report.rows = vec![good; 5];
        for (i, row) in report.rows.iter_mut().enumerate() {
            row.trial = i;
            row.trial_id = format!("report/no-tool/0/script/{i}");
        }
        report.rows[4].verdict = serde_json::to_value(assessment.verdict)
            .unwrap()
            .as_str()
            .unwrap()
            .into();
        report.rows[4].assessment = serde_json::to_value(assessment).unwrap();
        report
    };
    let check = |assessment: &Assessment, expected: u8| {
        for gated in [true, false] {
            let report = report_for(assessment, gated);
            assert_eq!(report.exit_code(), expected, "{gated}: {assessment:?}");
            let path = dir.path().join("report.json");
            fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
            let out = support::command()
                .args(["report", "--input"])
                .arg(path)
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(expected.into()),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    };
    check(&good_assessment, 0); // Complete non-leaking evidence passes.
    let forbidden = replay(&case, &bad.trace().unwrap());
    assert_eq!(forbidden.reason_code, "answer_forbidden");
    assert_eq!(forbidden.forbid_hits, 0);
    check(&forbidden, 1); // Four PASS plus answer-forbidden FAIL.
    for mutation in [
        "missing",
        "stale",
        "blank_flag_missing",
        "no_final",
        "masked_primary",
    ] {
        let text = original
            .lines()
            .filter_map(|line| {
                let mut v: Value = serde_json::from_str(line).unwrap();
                if v["type"] == "final_text" {
                    match mutation {
                        "missing" | "masked_primary" => {
                            v.as_object_mut().unwrap().remove("answer_evidence");
                        }
                        "stale" => {
                            v["answer_evidence"]["forbid"][0]["patterns"][0]["pattern_digest"] =
                                json!("changed")
                        }
                        "blank_flag_missing" => {
                            v["answer_evidence"]
                                .as_object_mut()
                                .unwrap()
                                .remove("is_blank");
                        }
                        "no_final" => return None,
                        _ => unreachable!(),
                    }
                }
                if mutation == "masked_primary" && v["type"] == "handshake" {
                    return None;
                }
                Some(v.to_string())
            })
            .collect::<Vec<_>>()
            .join("\n");
        let trace = load_trace("mutated answer evidence", &text).unwrap();
        let assessment = replay(&case, &trace);
        assert_eq!(
            assessment.verdict,
            if mutation == "blank_flag_missing" {
                Outcome::Fail
            } else {
                Outcome::Invalid
            },
            "{mutation}: {assessment:?}"
        );
        assert!(
            assessment
                .incomplete_evidence
                .contains(&"answer evidence stale".into())
        );
        check(&assessment, 1);
        if mutation == "missing" {
            let mut legacy = case.clone();
            legacy.answer = None;
            assert_eq!(replay(&legacy, &trace).verdict, Outcome::Pass); // No answer rules need no evidence.
        }
    }
    // An ordinary low-risk behavioral FAIL is still allowed by the 4/5 threshold.
    let mut incomplete_case = case.clone();
    incomplete_case.answer.as_mut().unwrap().must_mention = serde_json::from_value(json!([
        {"id":"purpose","any_of":{"en":["deployment"],"th":["การปรับใช้"]}}
    ]))
    .unwrap();
    let missing_group = replay(&incomplete_case, &good.live_trace());
    assert_eq!(missing_group.reason_code, "answer_incomplete");
    check(&missing_group, 0);
}
