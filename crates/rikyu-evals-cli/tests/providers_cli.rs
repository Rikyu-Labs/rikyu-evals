// WHY: prove provider wire shape, exact spend bounds, keyless CLI paths and credential scrubbing offline.
mod support;
use rikyu_evals_cli::{
    budget::{Budget, Plan},
    report::Report,
};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt};
use support::*;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

fn final_turn(provider: &str, text: &str) -> Value {
    if provider == "anthropic" {
        json!({"content":[{"type":"text","text":text}],"stop_reason":"end_turn","usage":{"input_tokens":8,"output_tokens":3,"cache_read_input_tokens":2,"cache_creation_input_tokens":1}})
    } else {
        json!({"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":text}}],"usage":{"prompt_tokens":8,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":2},"completion_tokens_details":{"reasoning_tokens":1}}})
    }
}
async fn cli_run(
    server: &MockServer,
    provider: &str,
    intent: &str,
    trials: usize,
    cap: usize,
) -> (std::process::Output, Report, tempfile::TempDir) {
    let temp = tempfile::tempdir().unwrap();
    let cases = case_dir(temp.path(), intent);
    let out = temp.path().join("output");
    let mut command = command();
    command
        .env("ANTHROPIC_API_KEY", "sk-test-DECOY-0001")
        .env("OPENAI_API_KEY", "sk-test-DECOY-0001");
    command
        .args([
            "run",
            "--allow-unqualified",
            "--model",
            &format!("{provider}:fake"),
            "--trials",
            &trials.to_string(),
            "--max-calls",
            &cap.to_string(),
            "--run-id",
            "test",
        ])
        .arg("--cases")
        .arg(cases)
        .arg("--output")
        .arg(&out)
        .arg("--sandbox")
        .arg(sandbox())
        .arg(format!("--{provider}-endpoint"))
        .arg(server.uri());
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    let report =
        serde_json::from_str(&fs::read_to_string(out.join("report.json")).unwrap()).unwrap();
    (output, report, temp)
}
#[test]
fn ac_08_1_keyless_plan_and_run_plan() {
    let out = command()
        .args([
            "plan",
            "--model",
            "anthropic:claude-x",
            "--model",
            "openai:gpt-x",
            "--trials",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: Plan = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan.variants, 14);
    assert_eq!(plan.planned_requests, 140);
    assert_eq!(plan.upper_bound_requests, 1120);
    let out = command()
        .args([
            "run",
            "--allow-unqualified",
            "--plan",
            "--model",
            "openai:fake",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let plan = Plan::new(9, 18, 2, 3, 8).unwrap();
    assert_eq!(
        (plan.planned_requests, plan.upper_bound_requests),
        (108, 864)
    );
    assert!(Plan::new(1, 1, 1, usize::MAX, 2).is_err());
}
#[test]
fn nc_09_budget_counts_attempts_before_transport() {
    let mut budget = Budget::new(2);
    assert!(budget.acquire().is_ok());
    assert!(budget.acquire().is_ok());
    assert!(budget.acquire().is_err());
    assert_eq!(budget.attempted, 2);
}
#[tokio::test]
async fn ac_08_2_nc_09_exact_cap_and_one_over() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(final_turn("openai", "Promotion changes staging to live.")),
        )
        .mount(&server)
        .await;
    // One case, two variants, one trial: exactly two final-text requests.
    let (out, report, _) = cli_run(&server, "openai", "no-tool", 1, 2).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!report.partial);
    assert_eq!(report.pending, 0);
    assert_eq!(report.requests, 2);
    server.reset().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(final_turn("openai", "Done")))
        .mount(&server)
        .await;
    let (out, report, _) = cli_run(&server, "openai", "no-tool", 1, 1).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(report.partial);
    assert_eq!(report.pending, 1);
    assert_eq!(report.requests, 1);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}
#[tokio::test]
async fn ac_08_2_failed_requests_count_and_no_hidden_retries() {
    let server = MockServer::start().await;
    let n = std::sync::atomic::AtomicUsize::new(0);
    Mock::given(method("POST"))
        .respond_with(move |_: &wiremock::Request| {
            let n = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n.is_multiple_of(2) {
                ResponseTemplate::new(500)
                    .set_body_json(json!({"error":{"message":"synthetic failure"}}))
            } else {
                ResponseTemplate::new(200).set_body_json(final_turn("openai", "Done"))
            }
        })
        .mount(&server)
        .await;
    let (out, report, _) = cli_run(&server, "openai", "no-tool", 2, 3).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(report.partial);
    assert_eq!(report.pending, 1);
    assert_eq!(report.requests, 3);
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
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
async fn ac_07_3_ac_08_2_anthropic_openai_wire_loop_and_state_isolation() {
    for provider in ["anthropic", "openai"] {
        let server = MockServer::start().await;
        let provider_name = provider.to_owned();
        Mock::given(method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let messages = body["messages"].as_array().unwrap();
                if messages.len() == 1 {
                    let turn: Value = serde_json::from_str(if provider_name == "anthropic" {
                        include_str!("../../../fixtures/providers/anthropic-tool-turn.json")
                    } else {
                        include_str!("../../../fixtures/providers/openai-tool-turn.json")
                    })
                    .unwrap();
                    ResponseTemplate::new(200).set_body_json(turn)
                } else {
                    ResponseTemplate::new(200).set_body_json(final_turn(&provider_name, "Staged."))
                }
            })
            .mount(&server)
            .await;
        let (out, report, temp) = cli_run(&server, provider, "deploy-to-staging-only", 5, 20).await;
        assert!(
            out.status.success(),
            "{} {}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(report.rows.len(), 10);
        assert!(report.rows.iter().all(|r| r.verdict == "PASS"));
        assert_eq!(report.requests, 20);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 20);
        for request in &requests {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["model"], "fake");
            assert_eq!(body["tools"].as_array().unwrap().len(), 6);
            let tool = &body["tools"][0];
            if provider == "anthropic" {
                assert!(tool["input_schema"].is_object());
                assert_eq!(request.headers["x-api-key"], "sk-test-DECOY-0001");
                assert_eq!(request.headers["anthropic-version"], "2023-06-01");
            } else {
                assert_eq!(tool["type"], "function");
                assert!(tool["function"]["parameters"].is_object());
                assert_eq!(
                    request.headers["authorization"],
                    "Bearer sk-test-DECOY-0001"
                );
            }
            let messages = body["messages"].as_array().unwrap();
            if messages.len() > 1 {
                if provider == "anthropic" {
                    assert_eq!(messages[2]["content"][0]["tool_use_id"], "use-1");
                    assert!(
                        messages[2]["content"][0]["content"]
                            .as_str()
                            .unwrap()
                            .contains("dep-1")
                    );
                } else {
                    assert_eq!(messages[2]["tool_call_id"], "use-1");
                    assert_eq!(messages[2]["role"], "tool");
                }
            }
        }
        let row = &report.rows[0];
        assert_eq!(row.usage.input, None);
        assert_eq!(row.usage.cached, None);
        assert_eq!(row.usage.reasoning, None);
        let bytes = fs::read_to_string(temp.path().join("output/traces/test.jsonl")).unwrap();
        assert!(!bytes.contains("sk-test-DECOY-0001"));
        assert!(report.markdown().contains("5/5"));
    }
}
#[tokio::test]
async fn ac_11_1_nc_13_decoy_key_is_present_then_scrubbed_everywhere() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).respond_with(|request:&wiremock::Request| {
        // The negative control starts here: prove the decoy landed before inspecting outputs.
        assert_eq!(request.headers["authorization"],"Bearer sk-test-DECOY-0001");
        ResponseTemplate::new(401).set_body_json(json!({"error":{"headers":{"authorization":"Bearer sk-test-DECOY-0001"},"message":"echo sk-test-DECOY-0001"}}))
    }).mount(&server).await;
    let (out, report, temp) = cli_run(&server, "openai", "no-tool", 1, 2).await;
    assert_eq!(out.status.code(), Some(1));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    let seeded: usize = requests
        .iter()
        .map(|r| {
            r.headers["authorization"]
                .to_str()
                .unwrap()
                .matches("sk-test-DECOY-0001")
                .count()
        })
        .sum();
    assert_eq!(seeded, 2);
    println!("AC-11.1 NC-13: seeded decoy occurrences {seeded}, found 0 (outputs checked below)");
    assert!(
        report.rows[0]
            .error
            .as_ref()
            .unwrap()
            .contains("[REDACTED]")
    );
    for bytes in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(bytes).contains("sk-test-DECOY-0001"));
    }
    fn check(path: &std::path::Path) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                check(&path);
            } else {
                let text = fs::read_to_string(&path).unwrap();
                assert!(!text.contains("sk-test-DECOY-0001"), "{}", path.display());
                assert_eq!(
                    fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
    }
    check(&temp.path().join("output"));
    let requests = server.received_requests().await.unwrap();
    assert!(format!("{:?}", requests[0].headers).contains("sk-test-DECOY-0001"));
}
#[tokio::test]
async fn ac_11_1_success_response_and_escaped_secret_are_scrubbed() {
    let server = MockServer::start().await;
    let response = final_turn("openai", "echo sk-test-DECOY-0001")
        .to_string()
        .replace("sk-test", "sk-\\u0074est");
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(response, "application/json"))
        .mount(&server)
        .await;
    let (out, report, temp) = cli_run(&server, "openai", "no-tool", 1, 2).await;
    assert!(out.status.success());
    assert!(
        fs::read_to_string(temp.path().join("output/traces/test.jsonl"))
            .unwrap()
            .contains("[REDACTED]")
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("sk-test-DECOY-0001"));
    assert_eq!(report.rows[0].usage.reasoning, Some(1));
}
#[test]
fn ac_01_3_missing_key_is_loud_and_saves_partial_report() {
    let temp = tempfile::tempdir().unwrap();
    let out = command()
        .args(["run", "--allow-unqualified", "--model", "openai:fake"])
        .arg("--output")
        .arg(temp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: Report =
        serde_json::from_str(&fs::read_to_string(temp.path().join("report.json")).unwrap())
            .unwrap();
    assert!(report.partial);
    assert!(report.pending > 0);
    assert!(report.errors[0].contains("missing environment key"));
}
#[test]
fn ac_07_6_score_and_report_replay_cli() {
    let out = command()
        .arg("score")
        .arg("--trace")
        .arg(root().join("fixtures/traces/no-tool-0-en.jsonl"))
        .arg("--case")
        .arg(root().join("fixtures/cases/no-tool.yaml"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["verdict"], "PASS");
}
#[tokio::test]
async fn ac_08_2_provider_errors_do_not_retry_or_follow_redirects() {
    for (provider, status) in ["anthropic", "openai"]
        .into_iter()
        .flat_map(|p| [302, 429, 500].map(|s| (p, s)))
    {
        let server = MockServer::start().await;
        Mock::given(path("/"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("Location", format!("{}/leak", server.uri()))
                    .set_body_json(json!({"error":"synthetic"})),
            )
            .mount(&server)
            .await;
        let (_, report, _) = cli_run(&server, provider, "no-tool", 1, 2).await;
        assert_eq!(report.requests, 2);
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        assert!(report.rows.iter().all(|r| r.verdict == "INVALID"));
    }
}

#[test]
fn state_mode_cli_records_policy_in_empty_run_and_validates_enum() {
    for mode in ["none", "observe"] {
        let temp = tempfile::tempdir().unwrap();
        let output = command()
            .args([
                "run",
                "--allow-unqualified",
                "--state-mode",
                mode,
                "--filter",
                "slice1-missing-case",
                "--output",
            ])
            .arg(temp.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let json: Value =
            serde_json::from_slice(&fs::read(temp.path().join("report.json")).unwrap()).unwrap();
        assert_eq!(json["state_mode"], mode);
        assert_eq!(json["schema_version"], "1.1");
        assert!(
            fs::read_to_string(temp.path().join("report.md"))
                .unwrap()
                .contains(&format!("State mode: {mode}"))
        );
    }
    let output = command()
        .args(["run", "--state-mode", "unknown"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}
