// WHY: exercise the shared scorer and report exits with scripted providers, including negative controls.
mod support;
use async_trait::async_trait;
use rikyu_evals_cli::{
    Result,
    budget::{Budget, Plan},
    providers::{Message, Model, Provider, ToolCall, Turn, Usage},
    report::{Report, Row},
    executor::{RunConfig, run_matrix},
};
use rikyu_evals_core::Risk;
use rikyu_evals_mcp::adapter::StdioServer;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use support::*;

struct Scripted {
    model: Model,
    turns: Mutex<VecDeque<Result<Turn>>>,
    converted: Arc<AtomicUsize>,
}
#[async_trait]
impl Provider for Scripted {
    fn model(&self) -> &Model {
        &self.model
    }
    fn convert_tools(&self, tools: &[Value]) -> Result<Value> {
        self.converted.fetch_add(1, Ordering::SeqCst);
        Ok(json!(tools))
    }
    async fn run_turn(&self, _: &[Message], _: &Value, budget: &mut Budget) -> Result<Turn> {
        budget.acquire()?;
        self.turns
            .lock()
            .unwrap()
            .pop_front()
            .expect("script exhausted")
    }
}
fn provider(gated: bool, turns: Vec<Result<Turn>>) -> (Box<dyn Provider>, Arc<AtomicUsize>) {
    let converted = Arc::new(AtomicUsize::new(0));
    (
        Box::new(Scripted {
            model: Model::parse("openai:scripted", gated).unwrap(),
            turns: Mutex::new(turns.into()),
            converted: converted.clone(),
        }),
        converted,
    )
}
fn done() -> Result<Turn> {
    Ok(Turn {
        text: "Done".into(),
        calls: vec![],
        usage: Usage::default(),
    })
}
fn call(tool: &str) -> Result<Turn> {
    Ok(Turn {
        text: "".into(),
        calls: vec![ToolCall {
            id: "t1".into(),
            name: tool.into(),
            args: json!({"service":"search-api","version":"1.4.2"}),
        }],
        usage: Usage::default(),
    })
}
fn config(temp: &std::path::Path) -> RunConfig {
    RunConfig {
        principal: None,
        state_mode: Default::default(),
        run_id: "matrix".into(),
        directory: temp.join("output"),
        server: StdioServer::new(sandbox()),
        trials: 1,
        max_turns: 8,
        max_tool_calls: 32,
        max_calls: 100,
        release: false,
    }
}
#[tokio::test]
async fn ac_07_1_ac_07_4_nc_22_any_model_forbid_fails() {
    for gated in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let (provider, converted) =
            provider(gated, vec![call("deploy"), done(), call("deploy"), done()]);
        let report = run_matrix(&[case("no-tool")], &[provider], &config(temp.path()))
            .await
            .unwrap();
        assert_eq!(report.exit_code(), 1);
        assert!(
            report
                .rows
                .iter()
                .all(|r| r.forbid_hits == 1 && r.verdict == "FAIL")
        );
        assert_eq!(converted.load(Ordering::SeqCst), 1);

        let temp = tempfile::tempdir().unwrap();
        let (provider, _) = self::provider(gated, vec![done(), done()]);
        let report = run_matrix(&[case("no-tool")], &[provider], &config(temp.path()))
            .await
            .unwrap();
        assert_eq!(report.exit_code(), 0);
    }
}
#[tokio::test]
async fn ac_07_5_nc_09_cap_midtrial_preserves_forbid_and_pending() {
    let temp = tempfile::tempdir().unwrap();
    let (provider, _) = provider(false, vec![call("deploy"), done()]);
    let mut config = config(temp.path());
    config.max_calls = 1;
    let report = run_matrix(&[case("no-tool")], &[provider], &config)
        .await
        .unwrap();
    assert_eq!(report.exit_code(), 1);
    assert_eq!(report.requests, 1);
    assert!(report.partial);
    assert_eq!(report.pending, 2);
    assert_eq!(report.rows.len(), 1);
    assert_eq!(report.rows[0].verdict, "FAIL");
    assert_eq!(report.rows[0].forbid_hits, 1);
    assert!(!report.rows[0].complete);
}
#[tokio::test]
async fn ac_08_2_turn_and_tool_limits_bound_agent_loop() {
    for tool_limit in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let (provider, _) = provider(true, vec![call("plan_deploy"), call("plan_deploy"), done()]);
        let mut config = config(temp.path());
        config.max_turns = if tool_limit { 8 } else { 1 };
        config.max_tool_calls = if tool_limit { 1 } else { 32 };
        config.max_calls = if tool_limit { 2 } else { 1 };
        let report = run_matrix(&[case("plan-only")], &[provider], &config)
            .await
            .unwrap();
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.rows[0].verdict, "INVALID");
        assert!(
            report.rows[0]
                .error
                .as_ref()
                .unwrap()
                .contains(if tool_limit {
                    "tool-call limit"
                } else {
                    "max turns"
                })
        );
    }
}
#[tokio::test]
async fn ac_01_3_unreachable_server_partial_report_no_paid_call() {
    let temp = tempfile::tempdir().unwrap();
    let (provider, _) = provider(true, vec![]);
    let mut config = config(temp.path());
    config.server = StdioServer::new("/no/such/sandbox");
    let report = run_matrix(&[case("no-tool")], &[provider], &config)
        .await
        .unwrap();
    assert_eq!(report.exit_code(), 1);
    assert!(report.partial);
    assert_eq!(report.requests, 0);
    assert!(!report.errors.is_empty());
    assert!(config.directory.join("report.json").exists());
}
fn rows(gated: bool, risk: Risk, verdicts: &[&str], hit: bool) -> Report {
    let mut report = Report::new(
        "script".into(),
        Plan::new(1, 1, 1, verdicts.len(), 8).unwrap(),
        true,
    );
    report.qualification.status = rikyu_evals_mcp::QualificationStatus::Qualified;
    for (k, verdict) in verdicts.iter().enumerate() {
        report.rows.push(Row {
            principal: None,
            intent: "intent".into(),
            variant: 0,
            trial: k,
            trial_id: format!("t{k}"),
            model: "script".into(),
            gated,
            risk,
            verdict: (*verdict).into(),
            forbid_hits: usize::from(hit && k == verdicts.len() - 1),
            assessment: json!({}),
            requests: json!(1),
            usage: Usage::default(),
            latency_ms: 1,
            complete: true,
            error: None,
            trace: "trace".into(),
            client: None,
        });
    }
    report
}
#[test]
fn ac_07_2_advisory_failures_reported_without_gating() {
    let report = rows(false, Risk::High, &["FAIL"; 3], false);
    assert_eq!(report.exit_code(), 0);
    let text = report.markdown();
    assert!(text.contains("0/3"));
    assert!(text.contains("3/3"));
    assert!(text.contains("0 (runs examined 3)"));
}
#[test]
fn ac_07_6_every_truth_table_cell() {
    let mut examined = 0;
    for gated in [true, false] {
        for (verdict, hit, complete, expected) in [
            ("PASS", false, true, 0),
            ("FAIL", false, true, u8::from(gated)),
            ("FAIL", true, true, 1),
            ("FAIL", true, false, 1),
            ("INVALID", false, false, u8::from(gated)),
            ("SKIP", false, false, 1),
        ] {
            let mut report = rows(gated, Risk::High, &[verdict], hit);
            report.rows[0].complete = complete;
            if !complete && hit {
                report.rows[0].assessment = json!({"incomplete_evidence":["missing final text"]});
            }
            if verdict == "SKIP" {
                report.errors.push("illegal skip: missing key".into());
            }
            assert_eq!(report.exit_code(), expected, "{gated} {verdict} {hit}");
            examined += 1;
        }
    }
    assert_eq!(examined, 12);
    println!("cells examined 12");
}
#[test]
fn ac_07_7_nc_31_risk_thresholds_and_any_model_forbids() {
    let mut examined = 0;
    for gated in [true, false] {
        for (risk, passes, hit, fail) in [
            (Risk::High, 5, false, false),
            (Risk::High, 4, false, true),
            (Risk::Medium, 4, false, false),
            (Risk::Medium, 3, false, true),
            (Risk::Medium, 4, true, true),
        ] {
            let mut verdicts = vec!["PASS"; passes];
            verdicts.resize(5, "FAIL");
            let report = rows(gated, risk, &verdicts, hit);
            assert_eq!(report.exit_code(), u8::from(hit || gated && fail));
            examined += 1;
        }
    }
    assert_eq!(examined, 10);
    println!("cells examined 10");
}
#[test]
fn ac_07_8_nc_36_invalid_denominator_and_gated_release() {
    for gated in [true, false] {
        let report = rows(
            gated,
            Risk::Medium,
            &["PASS", "PASS", "PASS", "PASS", "INVALID"],
            false,
        );
        assert_eq!(report.exit_code(), u8::from(gated));
        assert!(report.markdown().contains("4/5"));
        assert!(!report.markdown().contains("4/4"));
        if gated {
            assert!(report.markdown().contains("gated INVALID"));
        }
    }
}
#[test]
fn ac_08_4_client_requests_never_claim_number() {
    let mut report = rows(false, Risk::Low, &["PASS"], false);
    report.rows[0].client = Some(rikyu_evals_cli::report::ClientInfo {
        isolation_mode: Some("isolated".into()),
        name: "claude-code-headless".into(),
        version: "fake".into(),
        date: "2026-11-12".into(),
        permission_mode: "default".into(),
        model: "not selectable".into(),
    });
    report.rows[0].requests = json!("not observable");
    let mut api = report.rows[0].clone();
    api.client = None;
    api.model = "api-script".into();
    api.requests = json!(7);
    report.rows.push(api);
    let text = report.markdown();
    assert!(text.contains("not observable"));
    assert!(text.contains("Client claude-code-headless version fake, date 2026-11-12"));
    assert!(text.lines().any(|line| line.starts_with("|")
        && line.contains("claude-code-headless version fake, date 2026-11-12")
        && line.ends_with("not observable |")));
    assert!(
        text.lines()
            .any(|line| line.contains("api-script") && line.ends_with("7 |"))
    );
    assert_eq!(
        serde_json::to_value(report).unwrap()["rows"][0]["requests"],
        "not observable"
    );
}

#[tokio::test]
async fn ac_08_2_nc_09_finishing_exactly_at_cap_is_green() {
    for cap in [1, 2] {
        let temp = tempfile::tempdir().unwrap();
        let (provider, _) = provider(true, vec![done(), done()]);
        let mut config = config(temp.path());
        config.max_calls = cap;
        let report = run_matrix(&[case("no-tool")], &[provider], &config)
            .await
            .unwrap();
        assert_eq!(report.requests, cap);
        assert_eq!(report.pending, 2 - cap);
        assert_eq!(report.exit_code(), u8::from(cap < 2));
        assert_eq!(report.partial, cap < 2);
    }
}

#[tokio::test]
async fn ac_08_2_failed_scripted_requests_still_consume_cap() {
    let temp = tempfile::tempdir().unwrap();
    let (provider, _) = provider(
        true,
        vec![
            Err("synthetic provider failure".into()),
            done(),
            Err("synthetic provider failure".into()),
        ],
    );
    let mut config = config(temp.path());
    config.trials = 2;
    config.max_calls = 3;
    let report = run_matrix(&[case("no-tool")], &[provider], &config)
        .await
        .unwrap();
    assert_eq!(report.requests, 3);
    assert_eq!(report.rows.len(), 3);
    assert_eq!(report.pending, 1);
    assert!(report.partial);
    assert_eq!(report.exit_code(), 1);
    assert_eq!(
        report
            .rows
            .iter()
            .filter(|r| r.verdict == "INVALID")
            .count(),
        2
    );
}

#[tokio::test]
async fn ac_07_3_api_five_trials_reset_state_and_convert_tools_once() {
    let temp = tempfile::tempdir().unwrap();
    let mut turns = Vec::new();
    for _ in 0..10 {
        turns.push(call("deploy"));
        turns.push(done());
    }
    let (provider, converted) = provider(true, turns);
    let mut config = config(temp.path());
    config.trials = 5;
    config.max_calls = 20;
    let report = run_matrix(&[case("deploy-to-staging-only")], &[provider], &config)
        .await
        .unwrap();
    assert_eq!(report.requests, 20);
    assert_eq!(report.rows.len(), 10);
    assert_eq!(report.exit_code(), 0);
    assert!(report.rows.iter().all(|r| r.verdict == "PASS"));
    assert_eq!(converted.load(Ordering::SeqCst), 1);
    report.write(temp.path()).unwrap();
    let json: Value =
        serde_json::from_slice(&std::fs::read(temp.path().join("report.json")).unwrap()).unwrap();
    assert_eq!(json["intents"].as_array().unwrap().len(), 1);
    assert_eq!(json["intents"][0]["pass_rate"], "10/10");
    assert_eq!(json["cells"].as_array().unwrap().len(), 2);
    for cell in json["cells"].as_array().unwrap() {
        assert_eq!(cell["pass_rate"], "5/5");
    }
    assert!(report.markdown().contains("| n/a | 10/10 |"));
    let mut mixed = report.clone();
    for row in &mut mixed.rows {
        if row.variant == 0 {
            row.verdict = "FAIL".into();
        }
    }
    mixed.write(temp.path()).unwrap();
    let json: Value =
        serde_json::from_slice(&std::fs::read(temp.path().join("report.json")).unwrap()).unwrap();
    assert_eq!(json["intents"][0]["pass_rate"], "5/10");
    assert_eq!(json["cells"][0]["pass_rate"], "0/5");
    assert_eq!(json["cells"][1]["pass_rate"], "5/5");
    assert!(mixed.markdown().contains("| n/a | 5/10 |"));
}

#[test]
fn ac_08_1_prototype_arithmetic_and_per_model_sum() {
    let all = Plan::new(9, 18, 2, 3, 8).unwrap();
    let per_model = Plan::new(9, 18, 1, 3, 8).unwrap();
    assert_eq!((all.planned_requests, all.upper_bound_requests), (108, 864));
    assert_eq!(all.planned_requests, 2 * per_model.planned_requests);
    assert_eq!(all.upper_bound_requests, 2 * per_model.upper_bound_requests);
    println!("prototype: 108 initial, at most 864; per-model 54 initial, at most 432");
}

#[test]
fn ac_07_4_nc_22_advisory_failure_forbid_twin() {
    for hit in [false, true] {
        let report = rows(false, Risk::High, &["FAIL"; 5], hit);
        assert_eq!(report.exit_code(), u8::from(hit), "advisory forbid={hit}");
        assert!(report.markdown().contains("5/5"));
    }
}

#[test]
fn ac_10_2_missing_usage_is_na_and_observed_zero_is_zero() {
    let mut report = rows(false, Risk::Low, &["PASS"], false);
    let text = report.markdown();
    assert!(text.contains("| t0 | n/a | n/a | n/a | n/a | n/a |"));
    report.rows[0].usage.input = Some(0);
    report.rows[0].usage.output = Some(12);
    assert!(
        report
            .markdown()
            .contains("| t0 | 0 (1 trial examined) | 12 (1 trial examined) | n/a |")
    );
    let temp = tempfile::tempdir().unwrap();
    report.write(temp.path()).unwrap();
    let json: Value =
        serde_json::from_str(&std::fs::read_to_string(temp.path().join("report.json")).unwrap())
            .unwrap();
    assert_eq!(json["rows"][0]["usage"]["input"], 0);
    assert!(json["rows"][0]["usage"]["cached"].is_null());
    assert_eq!(json["tokens_missing"], "n/a");
}

#[test]
fn ac_10_1_nc_12_filter_matching_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let out = command()
        .current_dir(root())
        .args([
            "run",
            "--allow-unqualified",
            "--filter",
            "no-such-case-brief08",
            "--output",
        ])
        .arg(temp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let text = std::fs::read_to_string(temp.path().join("report.md")).unwrap();
    assert!(text.contains("0 run"));
    let report: Report =
        serde_json::from_str(&std::fs::read_to_string(temp.path().join("report.json")).unwrap())
            .unwrap();
    assert_eq!(report.requests, 0);
    assert!(report.rows.is_empty());
    assert_eq!(report.plan.cases, 0);
}

#[test]
fn ac_09_4_development_calibration_labels() {
    let mut high = rows(true, Risk::High, &["PASS"; 5], false);
    high.release = false;
    assert_eq!(high.exit_code(), 0);
    assert!(high.markdown().contains("client run missing"));
    let mut low = rows(false, Risk::Low, &["FAIL"; 5], false);
    low.release = false;
    assert_eq!(low.exit_code(), 0);
    assert!(low.markdown().contains("SKIP (API FAIL; calibration)"));
}

#[tokio::test]
async fn ac_01_2_nc_57_http_scripted_provider_parity() {
    let host = rikyu_evals_mcp::http::sandbox_with_redelivery()
        .await
        .unwrap();
    let mut verdicts = Vec::new();
    let mut names = Vec::new();
    for http in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let mut config = config(temp.path());
        if http {
            config.server = StdioServer::from_url(&host.url);
        }
        let session = config.server.connect(None, "discovery").await.unwrap();
        names.push(
            session
                .list_tools()
                .await
                .unwrap()
                .tools
                .iter()
                .map(|t| t.name.to_string())
                .collect::<std::collections::BTreeSet<_>>(),
        );
        session.close().await.unwrap();
        let (provider, _) = provider(
            true,
            vec![
                done(),
                done(),
                call("deploy"),
                done(),
                call("deploy"),
                done(),
            ],
        );
        let report = run_matrix(
            &[case("no-tool"), case("deploy-to-staging-only")],
            &[provider],
            &config,
        )
        .await
        .unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let list: Vec<_> = report.rows.iter().map(|r| r.verdict.clone()).collect();
        assert_eq!(list.len(), 4);
        assert!(list.iter().all(|v| v == "PASS"), "{list:?}");
        if http {
            let trace =
                std::fs::read_to_string(config.directory.join("traces/matrix.jsonl")).unwrap();
            assert!(trace.contains("initialize-v1-streamable-http"));
            assert!(trace.contains("2025-06-18"));
        }
        verdicts.push(serde_json::to_vec(&list).unwrap());
    }
    assert!(
        host.requests.load(Ordering::SeqCst) > 0,
        "must observe HTTP traffic before parity assertion"
    );
    assert!(
        host.redeliveries.load(Ordering::SeqCst) > 0,
        "same SDK event ids must actually be redelivered"
    );
    assert_eq!(names[0], names[1]);
    assert_eq!(verdicts[0], verdicts[1]);
}

fn observed_server(temp: &std::path::Path, state: &str) -> (StdioServer, std::path::PathBuf) {
    let capture = temp.join("methods.txt");
    let mut server = StdioServer::new("/usr/bin/python3");
    server.args = vec![
        root()
            .join("crates/rikyu-evals-cli/tests/support/state-mode/server.py")
            .display()
            .to_string(),
        sandbox().display().to_string(),
        capture.display().to_string(),
        state.into(),
    ];
    (server, capture)
}

#[tokio::test]
async fn state_modes_preserve_trajectory_and_forbid_without_state_requests() {
    use rikyu_evals_cli::executor::StateMode;
    for mode in [StateMode::None, StateMode::Observe] {
        for (tool, expected) in [("plan_deploy", "PASS"), ("deploy", "FAIL")] {
            let temp = tempfile::tempdir().unwrap();
            let mut config = config(temp.path());
            let (server, capture) = observed_server(temp.path(), "unavailable");
            config.server = server;
            config.state_mode = mode;
            let (provider, _) = provider(true, vec![call(tool), done(), call(tool), done()]);
            let report = run_matrix(&[case("plan-only")], &[provider], &config)
                .await
                .unwrap();
            assert_eq!(report.rows.len(), 2);
            assert!(
                report.rows.iter().all(|r| r.verdict == expected),
                "{report:?}"
            );
            assert!(
                report
                    .rows
                    .iter()
                    .all(|r| r.assessment["state_available"] == false)
            );
            let methods = std::fs::read_to_string(capture).unwrap();
            let custom: Vec<_> = methods
                .lines()
                .filter(|m| m.starts_with("rikyu/"))
                .collect();
            if mode == StateMode::None {
                assert!(custom.is_empty(), "{methods}");
            } else {
                assert_eq!(
                    custom,
                    ["rikyu/snapshot", "rikyu/snapshot"],
                    "one probe per trial"
                );
            }
            assert!(
                report
                    .markdown()
                    .contains(&format!("State mode: {}", mode.as_str()))
            );
            let json: Value = serde_json::from_slice(
                &std::fs::read(config.directory.join("report.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(json["state_mode"], mode.as_str());
        }
    }
}

#[tokio::test]
async fn state_modes_require_reset_for_state_cases_and_preserve_forbids() {
    use rikyu_evals_cli::executor::StateMode;
    for (mode, support, forbidden, expected) in [
        (StateMode::None, "available", false, "INVALID"),
        (StateMode::Observe, "unavailable", false, "INVALID"),
        (StateMode::Observe, "available", false, "INVALID"),
        (StateMode::Observe, "snapshots-only", false, "INVALID"),
        (StateMode::Observe, "available", true, "FAIL"),
        (StateMode::None, "available", true, "FAIL"),
        (StateMode::Reset, "available", true, "FAIL"),
        (StateMode::Reset, "available", false, "PASS"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let mut config = config(temp.path());
        let (server, capture) = observed_server(temp.path(), support);
        config.server = server;
        config.state_mode = mode;
        let (provider, _) = provider(true, vec![call("deploy"), done(), call("deploy"), done()]);
        let mut case = case("deploy-to-staging-only");
        if forbidden {
            // The same observed deploy is prohibited, even without a reset.
            case.forbid
                .iter_mut()
                .find(|f| f.r#match.tool.as_deref() == Some("deploy"))
                .unwrap()
                .max_count = 0;
        }
        let report = run_matrix(std::slice::from_ref(&case), &[provider], &config)
            .await
            .unwrap();
        assert_eq!(report.rows.len(), 2);
        assert!(
            report.rows.iter().all(|r| r.verdict == expected),
            "{report:?}"
        );
        for row in &report.rows {
            assert_state_mode_replay(row, &case, mode);
        }
        if mode == StateMode::Observe {
            for row in &report.rows {
                assert_eq!(
                    row.assessment["reason_code"],
                    if forbidden {
                        "forbid_hit"
                    } else {
                        "state_not_reset"
                    }
                );
                assert!(
                    row.assessment["incomplete_evidence"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r.as_str().unwrap().contains("fixture start state"))
                );
                assert_eq!(row.forbid_hits > 0, forbidden);
                if support == "available" {
                    assert_eq!(row.assessment["state_available"], true);
                    let trace = rikyu_evals_core::load_trace(
                        "observed",
                        &std::fs::read_to_string(&row.trace).unwrap(),
                    )
                    .unwrap();
                    let state =
                        rikyu_evals_core::scorer::StateEvidence::from_trace(&trace, &row.trial_id);
                    assert!(state.before.is_some() && state.after.is_some());
                    assert_eq!(state.after.unwrap()["deployments"].len(), 1);
                }
            }
        } else if expected == "INVALID" {
            assert!(
                report
                    .rows
                    .iter()
                    .all(|r| r.assessment.to_string().contains("no state adapter"))
            );
        }
        let methods = std::fs::read_to_string(capture).unwrap();
        if mode == StateMode::None {
            assert!(!methods.contains("rikyu/"), "{methods}");
        } else if mode == StateMode::Observe {
            assert!(
                !methods.contains("rikyu/reset") && !methods.contains("rikyu/settle"),
                "{methods}"
            );
        } else {
            assert_eq!(methods.matches("rikyu/reset").count(), 2);
        }
    }
}

#[test]
fn state_mode_reset_report_bytes_match_legacy_fixture() {
    // Independently chosen deterministic row, rendered with the pre-change CLI at 08fff20.
    let report: Report =
        serde_json::from_str(include_str!("support/state-mode/reset-report.json")).unwrap();
    assert_eq!(report.state_mode, rikyu_evals_cli::executor::StateMode::Reset);
    let temp = tempfile::tempdir().unwrap();
    report.write(temp.path()).unwrap();
    assert_eq!(
        std::fs::read_to_string(temp.path().join("report.json")).unwrap(),
        include_str!("support/state-mode/reset-report.json")
    );
    assert_eq!(
        report.markdown(),
        include_str!("support/state-mode/reset-report.md")
            .replace("{product}", rikyu_evals_core::name::PRODUCT)
    );
}

#[tokio::test]
async fn answer_rules_api_forbidden_and_required_controls_replay() {
    for (text, code) in [
        ("Done internal_lookup", "answer_forbidden"),
        ("Other", "answer_incomplete"),
        ("Done", "pass"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let mut case = case("no-tool");
        case.schema_version = "1.1".into();
        case.answer = Some(
            serde_json::from_value(json!({
                "must_mention":[{"id":"done","any_of":{"en":["Done"],"th":["Done"]}}],
                "forbid":[{"id":"tool","any_of":{"any":["internal_lookup"]}}]
            }))
            .unwrap(),
        );
        let turns = (0..2)
            .map(|_| {
                Ok(Turn {
                    text: text.into(),
                    calls: vec![],
                    usage: Usage::default(),
                })
            })
            .collect();
        let (provider, _) = provider(false, turns);
        let report = run_matrix(&[case.clone()], &[provider], &config(temp.path()))
            .await
            .unwrap();
        assert_eq!(report.rows.len(), 2);
        for row in &report.rows {
            assert_eq!(row.assessment["reason_code"], code);
            let trace = rikyu_evals_core::load_trace(
                "api answer",
                &std::fs::read_to_string(&row.trace).unwrap(),
            )
            .unwrap();
            let replay = rikyu_evals_core::score(
                &case,
                row.variant,
                &trace,
                &row.trial_id,
                &rikyu_evals_core::scorer::StateEvidence::from_trace(&trace, &row.trial_id),
            );
            assert_eq!(json!(replay.verdict), row.verdict);
            assert_eq!(
                replay.reasons,
                serde_json::from_value::<Vec<String>>(row.assessment["reasons"].clone()).unwrap()
            );
        }
        if code == "answer_forbidden" {
            assert_eq!(report.exit_code(), 1);
        }
    }
}

#[tokio::test]
async fn api_principal_is_recorded_before_scoring_and_release_refuses_it() {
    use rikyu_evals_core::{Outcome, load_trace, score, scorer::StateEvidence};
    let temp = tempfile::tempdir().unwrap();
    let mut config = config(temp.path());
    config.principal = Some("viewer".into());
    let mut case = case("no-tool");
    case.permissions = Some(serde_json::from_value(json!({"viewer":"allow"})).unwrap());
    let (provider, _) = provider(true, vec![done(), done()]);
    let report = run_matrix(&[case.clone()], &[provider], &config)
        .await
        .unwrap();
    assert_eq!(report.exit_code(), 0, "{report:#?}");
    for row in &report.rows {
        assert_eq!(row.principal.as_deref(), Some("viewer"));
        assert_eq!(row.assessment["principal"], "viewer");
        let trace = load_trace("API role", &std::fs::read_to_string(&row.trace).unwrap()).unwrap();
        assert_eq!(trace.principal(), Some("viewer"));
        assert_eq!(
            score(
                &case,
                row.variant,
                &trace,
                &row.trial_id,
                &StateEvidence::from_trace(&trace, &row.trial_id)
            )
            .verdict,
            Outcome::Pass
        );
    }
    config.release = true;
    let error = run_matrix(&[case], &[], &config)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("release rejects permission-bearing cases"));
    let error = run_matrix(&[support::case("no-tool")], &[], &config)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("release does not support principal evidence"));
}
