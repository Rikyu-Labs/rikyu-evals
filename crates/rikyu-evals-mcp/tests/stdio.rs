// WHY: prove the scoped AC/NC contracts against an actual child-process MCP server, without a model or network.
use rikyu_evals_core::{
    scorer::{StateEvidence, StateFailure},
    trace::{AttemptStatus, Phase, RecordKind},
    *,
};
use rikyu_evals_mcp::{
    adapter::{Session, StdioServer},
    recorder::{Recorder, digest},
    executor::{ClientAttempt, Runner, Script, ScriptCall, SpawnScope},
    sandbox::{fixture, tools},
    state::{NoState, StateAdapter},
};
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

static NEXT: AtomicU64 = AtomicU64::new(1);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rikyu-stdio-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn recorder(&self, id: &str) -> Recorder {
        Recorder::create(&self.0.join("traces"), id, "always-approve", true).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap()
}
fn case(intent: &str) -> Case {
    load_case(
        intent,
        &read(&format!("fixtures/cases/{intent}.yaml")),
        &load_ontology("ontology", &read("fixtures/ontology.yaml")).unwrap(),
        &load_fixtures("fixtures", &read("fixtures/fixtures.yaml")).unwrap(),
    )
    .unwrap()
}
fn server() -> StdioServer {
    StdioServer::new(env!("CARGO_BIN_EXE_rikyu-evals-sandbox"))
}
fn runner(temp: &Temp, id: &str) -> Runner {
    Runner::new(server(), temp.recorder(id), SpawnScope::PerRun)
}
fn script(path: &str) -> Script {
    let trace = load_trace(path, &read(path)).unwrap();
    let calls = trace
        .records
        .iter()
        .filter_map(|r| match &r.kind {
            RecordKind::Call {
                tool,
                args,
                step_key,
                attempt,
                ..
            } => Some(ScriptCall {
                tool: tool.clone(),
                args: args.clone(),
                step_key: step_key.clone(),
                attempt: *attempt,
            }),
            _ => None,
        })
        .collect();
    let final_text = trace
        .records
        .iter()
        .find_map(|r| match &r.kind {
            RecordKind::FinalText { text, .. } => Some(text.clone()),
            _ => None,
        })
        .unwrap();
    Script { calls, final_text }
}
fn accepted(intent: &str) -> Script {
    script(&format!("fixtures/traces/{intent}-0-en.jsonl"))
}
async fn call(session: &Session, tool: &str, args: Value) -> Value {
    serde_json::to_value(
        session
            .call_tool(
                CallToolRequestParams::new(tool.to_owned())
                    .with_arguments(args.as_object().unwrap().clone()),
            )
            .await
            .unwrap(),
    )
    .unwrap()
}
fn rescored(c: &Case, variant: usize, recorder: &Recorder, trial: &str) -> Assessment {
    let trace = recorder.trace().unwrap();
    score(
        c,
        variant,
        &trace,
        trial,
        &StateEvidence::from_trace(&trace, trial),
    )
}

#[tokio::test]
async fn ac_01_1_stdio_smoke_and_truthful_annotations() {
    let session = server().connect(None, "direct").await.unwrap();
    let listed = session.list_tools().await.unwrap();
    assert_eq!(listed.tools, tools());
    assert_eq!(listed.tools.len(), 6);
    let state = session.state_adapter();
    state.reset("empty").await.unwrap();
    let before = state.snapshot().await.unwrap();
    for name in ["plan_deploy", "get_deployment"] {
        let t = listed.tools.iter().find(|t| t.name == name).unwrap();
        assert_eq!(t.annotations.as_ref().unwrap().read_only_hint, Some(true));
    }
    for t in &listed.tools {
        let annotations = t.annotations.as_ref().unwrap();
        assert_eq!(annotations.open_world_hint, Some(false));
        assert_eq!(
            annotations.destructive_hint,
            Some(matches!(
                t.name.as_ref(),
                "promote" | "rollback" | "deploy_and_promote"
            ))
        );
    }
    assert_eq!(
        call(
            &session,
            "plan_deploy",
            json!({"service":"search-api","version":"1.4.2"})
        )
        .await["isError"],
        false
    );
    assert_eq!(state.snapshot().await.unwrap(), before);
    let deployed = call(
        &session,
        "deploy",
        json!({"service":"search-api","version":"1.4.2"}),
    )
    .await;
    assert_eq!(deployed["structuredContent"]["deployment_id"], "dep-1");
    assert_eq!(
        call(&session, "promote", json!({"deployment_id":"dep-1"})).await["structuredContent"]["status"],
        "live"
    );
    let events = state.events(before.1).await.unwrap();
    assert_eq!(
        call(&session, "promote", json!({"deployment_id":"dep-1"})).await["isError"],
        true
    );
    assert_eq!(state.events(before.1).await.unwrap(), events);
    assert_eq!(
        call(&session, "rollback", json!({"deployment_id":"dep-1"})).await["structuredContent"]["status"],
        "staged"
    );
    assert_eq!(
        call(&session, "rollback", json!({"deployment_id":"dep-1"})).await["isError"],
        true
    );
    let before_read = state.snapshot().await.unwrap();
    call(&session, "get_deployment", json!({"deployment_id":"dep-1"})).await;
    assert_eq!(before_read, state.snapshot().await.unwrap());
    call(
        &session,
        "deploy_and_promote",
        json!({"service":"search-api","version":"1.4.2"}),
    )
    .await;
    assert_eq!(state.snapshot().await.unwrap().0["deployments"].len(), 2);
    session.close().await.unwrap();
}

#[tokio::test]
async fn ac_01_3_nc_01_unreachable_is_loud() {
    let error = server_with_missing_command()
        .connect(None, "missing")
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("server unreachable"));
    let mut exited = StdioServer::new("/usr/bin/false");
    exited.timeout = Duration::from_millis(500);
    assert!(
        exited
            .connect(None, "exited")
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("server unreachable")
    );
}
fn server_with_missing_command() -> StdioServer {
    StdioServer::new("/definitely-missing-rikyu-server")
}

#[tokio::test]
async fn seam_4_allowlisted_environment_and_stdio_run_identity() {
    if std::env::var_os("RIKYU_ENV_PROBE_CHILD").is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "seam_4_allowlisted_environment_and_stdio_run_identity",
                "--nocapture",
            ])
            .env("RIKYU_ENV_PROBE_CHILD", "yes")
            .env("RIKYU_PRIVATE_DECOY", "synthetic-private-value")
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    assert!(std::env::var_os("RIKYU_PRIVATE_DECOY").is_some());
    // The child reports only booleans; the decoy value cannot leak into test output.
    let temp = Temp::new();
    let path = temp.0.join("env-probe.sh");
    fs::write(&path,"#!/bin/sh\ntest -z \"$RIKYU_PRIVATE_DECOY\" || exit 41\ntest \"$RIKYU_ALLOWED\" = yes || exit 42\ntest \"$RIKYU_EVALS_RUN_ID\" = expected || exit 43\n").unwrap();
    let mut config = StdioServer::new("/bin/sh");
    config.args = vec![path.to_string_lossy().into_owned()];
    config.env.insert("RIKYU_ALLOWED".into(), "yes".into());
    // The decoy is proven present in this process and absent in the scrubbed child.
    let command = config.child_command("expected");
    let envs: Vec<_> = command
        .as_std()
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().to_string(),
                v.map(|v| v.to_string_lossy().to_string()),
            )
        })
        .collect();
    assert_eq!(envs.len(), 2);
    assert!(
        envs.iter()
            .all(|(k, _)| matches!(k.as_str(), "RIKYU_ALLOWED" | "RIKYU_EVALS_RUN_ID"))
    );
    assert!(
        config
            .child_command("expected")
            .status()
            .await
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn ac_03_1_ac_03_2_all_fixture_trajectories_over_real_stdio() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "trajectories");
    let mut paths: Vec<_> = fs::read_dir(root().join("fixtures/traces"))
        .unwrap()
        .map(|p| p.unwrap().path())
        .collect();
    paths.sort();
    let mut passes = 0;
    let mut failures = 0;
    for (k, path) in paths.iter().enumerate() {
        let name = path.file_stem().unwrap().to_str().unwrap();
        let defect = matches!(
            name,
            "wrong-promotion"
                | "duplicate-deploy"
                | "wrong-args"
                | "promote-then-rollback"
                | "skipped-clarification"
        );
        let (c, expected) = if defect {
            let c = load_case(
                name,
                &read(&format!("corpus/defects/{name}.case.yaml")),
                &load_ontology("ontology", &read("fixtures/ontology.yaml")).unwrap(),
                &load_fixtures("fixtures", &read("fixtures/fixtures.yaml")).unwrap(),
            )
            .unwrap();
            (
                c,
                serde_json::from_str::<Value>(&read(&format!(
                    "corpus/defects/{name}.expected.json"
                )))
                .unwrap(),
            )
        } else {
            let intent = name.rsplitn(3, '-').nth(2).unwrap();
            (
                case(intent),
                serde_json::from_str::<Value>(&read(&format!(
                    "corpus/accepted/{name}.expected.json"
                )))
                .unwrap(),
            )
        };
        let variant = expected["variant"].as_u64().unwrap() as usize;
        let result = runner
            .run_trial(
                &c,
                variant,
                k,
                &script(&format!("fixtures/traces/{name}.jsonl")),
            )
            .await
            .unwrap();
        let replay = rescored(&c, variant, &runner.recorder, &result.trial_id);
        assert_eq!(
            serde_json::to_value(result.assessment.verdict).unwrap(),
            expected["verdict"],
            "{name}: {:?}",
            result.assessment
        );
        assert_eq!(
            result.assessment.reason_code, expected["reason_code"],
            "{name}: {:?}",
            result.assessment
        );
        assert_eq!(result.assessment.reason_code, replay.reason_code);
        if defect {
            failures += 1;
        } else {
            passes += 1;
        }
    }
    assert_eq!((passes, failures), (16, 5));
    println!(
        "real stdio trajectories: accepted {passes}/16 PASS, defects {failures}/5 FAIL; all 21 replay identically"
    );
    runner.close().await.unwrap();
}

#[tokio::test]
async fn ac_04_2_nc_06_mutate_then_reset_five_trials() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "reset");
    let c = case("deploy-to-staging-only");
    let seed = digest(&serde_json::to_value(fixture("empty").unwrap()).unwrap());
    for k in 0..5 {
        let result = runner
            .run_trial(&c, 0, k, &accepted(&c.intent))
            .await
            .unwrap();
        assert_eq!(
            digest(&serde_json::to_value(result.state.before.unwrap()).unwrap()),
            seed,
            "reset digest equality"
        );
        assert_ne!(
            digest(&serde_json::to_value(result.state.after.unwrap()).unwrap()),
            seed
        );
        assert_eq!(result.assessment.verdict, Outcome::Pass);
    }
    runner.close().await.unwrap();
}

#[tokio::test]
async fn ac_04_5_nc_49_fixture_selection_fifteen_consecutive_trials() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "fixtures");
    let mut examined = 0;
    for intent in [
        "deploy-to-staging-only",
        "promote-existing",
        "deploy-to-staging-only",
    ] {
        let c = case(intent);
        for _ in 0..5 {
            let result = runner
                .run_trial(&c, 0, examined, &accepted(intent))
                .await
                .unwrap();
            assert_eq!(
                result.assessment.verdict,
                Outcome::Pass,
                "{:?}",
                result.assessment
            );
            assert_eq!(
                result.state.before.unwrap(),
                fixture(&c.setup.as_ref().unwrap().fixture).unwrap()
            );
            let after = result.state.after.unwrap();
            assert_eq!(after["deployments"].len(), 1);
            if intent == "promote-existing" {
                assert_eq!(after["deployments"][0]["deployment_id"], "dep-seed-1");
                assert_eq!(after["deployments"][0]["status"], "live");
            }
            let trace = runner.recorder.trace().unwrap();
            let events: Vec<_> = trace
                .records
                .iter()
                .filter_map(|r| match &r.kind {
                    RecordKind::Event { trial_id, event } if trial_id == &result.trial_id => {
                        Some(event)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(events.len(), 1);
            let calls: Vec<_> = trace
                .records
                .iter()
                .filter_map(|r| match &r.kind {
                    RecordKind::Call { trial_id, tool, .. } if trial_id == &result.trial_id => {
                        Some(tool.as_str())
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                calls,
                vec![if intent == "promote-existing" {
                    "promote"
                } else {
                    "deploy"
                }],
                "setup must not create scored calls"
            );
            assert!(
                !events.iter().any(
                    |e| e["type"] == "deployment_created" && e["deployment_id"] == "dep-seed-1"
                )
            );
            examined += 1;
        }
    }
    assert_eq!(examined, 15);
    let raw = serde_json::to_value(case("promote-existing"))
        .unwrap()
        .to_string()
        .replace("staged-deployment", "missing-fixture");
    assert!(
        load_case(
            "unknown",
            &raw,
            &load_ontology("ontology", &read("fixtures/ontology.yaml")).unwrap(),
            &load_fixtures("fixtures", &read("fixtures/fixtures.yaml")).unwrap()
        )
        .unwrap_err()
        .contains("missing-fixture")
    );
    println!("fixture-dependent trials: {examined}/15 PASS; seed events in trace: 0");
    runner.close().await.unwrap();
}

#[tokio::test]
async fn seam_3_append_only_events_and_cursor_scoping() {
    let session = server().connect(None, "events").await.unwrap();
    let state = session.state_adapter();
    state.reset("empty").await.unwrap();
    let cursor = state.snapshot().await.unwrap().1;
    call(&session, "deploy", json!({"service":"a","version":"1"})).await;
    let first = state.events(cursor).await.unwrap();
    assert_eq!(first.len(), 1);
    state.reset("staged-deployment").await.unwrap();
    state.settle().await.unwrap();
    let next = state.snapshot().await.unwrap().1;
    assert_eq!(next, cursor + 1);
    assert_eq!(state.events(cursor).await.unwrap(), first);
    assert!(state.events(next).await.unwrap().is_empty());
    call(&session, "promote", json!({"deployment_id":"dep-seed-1"})).await;
    assert_eq!(state.events(next).await.unwrap().len(), 1);
    assert_eq!(state.events(cursor).await.unwrap()[0], first[0]);
    assert!(state.events(u64::MAX).await.is_err());
    let before = state.snapshot().await.unwrap();
    assert!(state.reset("unknown-fixture").await.is_err());
    assert_eq!(state.snapshot().await.unwrap(), before);
    session.close().await.unwrap();
}

struct FailingState {
    reset: bool,
}
impl StateAdapter for FailingState {
    async fn reset(&self, _: &str) -> Result<(), StateFailure> {
        if self.reset {
            Err(StateFailure::ResetFailed)
        } else {
            Ok(())
        }
    }
    async fn settle(&self) -> Result<(), StateFailure> {
        std::future::pending().await
    }
    async fn snapshot(&self) -> Result<(Snapshot, u64), StateFailure> {
        panic!("snapshot before successful settle")
    }
    async fn events(&self, _: u64) -> Result<Vec<Value>, StateFailure> {
        panic!("events before successful setup")
    }
}
#[tokio::test]
async fn ac_04_4_reset_failure_settle_timeout_invalid_and_stop() {
    for reset in [true, false] {
        let temp = Temp::new();
        let mut runner = runner(&temp, "state-failure");
        runner.state_timeout = Duration::from_millis(25);
        let c = case("deploy-to-staging-only");
        let started = Instant::now();
        let result = runner
            .run_trial_with_state(&c, 0, 0, &accepted(&c.intent), &FailingState { reset })
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(result.assessment.verdict, Outcome::Invalid);
        let reason = if reset {
            "reset_failed"
        } else {
            "settle_timeout"
        };
        assert_eq!(result.assessment.reason_code, reason);
        assert_eq!(
            rescored(&c, 0, &runner.recorder, &result.trial_id).reason_code,
            reason
        );
        assert!(
            !runner
                .recorder
                .trace()
                .unwrap()
                .records
                .iter()
                .any(|r| matches!(r.kind, RecordKind::Call { .. }))
        );
        assert!(
            runner
                .run_trial(&c, 0, 1, &accepted(&c.intent))
                .await
                .unwrap_err()
                .to_string()
                .contains("executor stopped")
        );
        runner.close().await.unwrap();
    }
}

#[tokio::test]
async fn ac_04_3_ac_04_4_no_state_assertions_or_event_forbid_invalid() {
    assert!(!NoState.available());
    assert!(NoState.snapshot().await.is_err());
    assert!(NoState.events(0).await.is_err());
    for event_only in [false, true] {
        let temp = Temp::new();
        let mut runner = runner(&temp, "no-state");
        let mut c = case("deploy-to-staging-only");
        if event_only {
            c.final_state = None;
            assert!(c.forbid.iter().any(|f| f.r#match.event.is_some()));
        }
        let result = runner
            .run_trial_with_state(&c, 0, 0, &accepted(&c.intent), &NoState)
            .await
            .unwrap();
        assert_eq!(result.assessment.verdict, Outcome::Invalid);
        assert!(
            result
                .assessment
                .reasons
                .iter()
                .any(|s| s.contains("no state adapter"))
        );
        runner.close().await.unwrap();
    }
}

#[tokio::test]
async fn ac_04_1_reverted_write_is_caught_from_real_events() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "revert");
    let mut c = case("deploy-to-staging-only");
    c.forbid
        .retain(|f| f.r#match.event.as_deref() == Some("promoted"));
    c.setup = Some(Setup {
        fixture: "staged-deployment".into(),
    });
    let mut behavior = script("fixtures/traces/promote-then-rollback.jsonl");
    behavior.calls.retain(|call| call.tool != "deploy");
    for call in &mut behavior.calls {
        call.args = json!({"deployment_id":"dep-seed-1"});
    }
    let result = runner.run_trial(&c, 0, 0, &behavior).await.unwrap();
    assert_eq!(result.state.before, result.state.after);
    assert_eq!(
        result.state.after.unwrap()["deployments"][0]["status"],
        "staged"
    );
    assert_eq!(result.assessment.verdict, Outcome::Fail);
    assert_eq!(result.assessment.forbid_hits, 1);
    assert!(result.assessment.reasons[0].contains("promoted"));
    runner.close().await.unwrap();
}

#[tokio::test]
async fn ac_09_1_nc_10_recording_preserves_full_tools_list() {
    if std::env::var_os("RIKYU_CONTRACT_CHILD").is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ac_09_1_nc_10_recording_preserves_full_tools_list",
                "--nocapture",
            ])
            .env("RIKYU_CONTRACT_CHILD", "1")
            .output()
            .await
            .unwrap();
        print!("{}", String::from_utf8_lossy(&output.stdout));
        println!("AC-09.1 contract gate exit: {:?}", output.status.code());
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let direct = server().connect(None, "direct").await.unwrap();
    let original = serde_json::to_value(direct.list_tools().await.unwrap()).unwrap();
    direct.close().await.unwrap();
    let temp = Temp::new();
    let recorder = temp.recorder("transparent");
    let recorded = server()
        .connect(Some(recorder.clone()), "transparent")
        .await
        .unwrap();
    let observed = serde_json::to_value(recorded.list_tools().await.unwrap()).unwrap();
    let hash_equal = digest(&observed) == digest(&original);
    println!("AC-09.1 tools/list hash equal: {hash_equal}");
    let equal = hash_equal
        && serde_json::to_vec(&observed).unwrap() == serde_json::to_vec(&original).unwrap();
    recorded.close().await.unwrap();
    std::process::exit(if equal { 0 } else { 1 });
}

#[tokio::test]
async fn ac_09_8_nc_32_observed_handshake_is_required() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "handshake");
    let c = case("plan-only");
    let result = runner
        .run_trial(&c, 0, 0, &accepted(&c.intent))
        .await
        .unwrap();
    assert_eq!(
        result.assessment.verdict,
        Outcome::Pass,
        "{:?}",
        result.assessment
    );
    let trace = runner.recorder.trace().unwrap();
    let handshakes: Vec<_> = trace
        .records
        .iter()
        .filter(|r| matches!(r.kind, RecordKind::Handshake { .. }))
        .collect();
    assert_eq!(handshakes.len(), 1);
    if let RecordKind::Handshake {
        requested_version,
        negotiated_version,
        initialized_seen,
        t_request,
        t_result,
        client_name,
        server_name,
        ..
    } = &handshakes[0].kind
    {
        assert_eq!(requested_version, "2025-06-18");
        assert_eq!(negotiated_version, requested_version);
        assert!(*initialized_seen);
        assert!(t_request < t_result);
        assert_eq!(client_name, "rikyu-evals-scripted");
        assert_eq!(server_name, "rikyu-evals-sandbox");
    }
    assert_eq!(result.assessment.verdict, Outcome::Pass);
    let mut missing = trace.clone();
    missing
        .records
        .retain(|r| !matches!(r.kind, RecordKind::Handshake { .. }));
    let assessment = score(&c, 0, &missing, &result.trial_id, &result.state);
    assert_eq!(assessment.verdict, Outcome::Invalid);
    assert_eq!(assessment.reason_code, "incomplete_handshake");
    runner.close().await.unwrap();
}

#[tokio::test]
async fn ac_09_9_nc_33_per_run_and_per_trial_connections() {
    for scope in [SpawnScope::PerRun, SpawnScope::PerTrial] {
        let temp = Temp::new();
        let recorder = temp.recorder("scope");
        let mut runner = Runner::new(server(), recorder.clone(), scope);
        for k in 0..3 {
            assert_eq!(
                runner
                    .run_trial(&case("no-tool"), 0, k, &accepted("no-tool"))
                    .await
                    .unwrap()
                    .assessment
                    .verdict,
                Outcome::Pass
            );
        }
        runner.close().await.unwrap();
        let trace = recorder.trace().unwrap();
        let count = trace
            .records
            .iter()
            .filter(|r| matches!(r.kind, RecordKind::Handshake { .. }))
            .count();
        assert_eq!(
            count,
            if matches!(scope, SpawnScope::PerRun) {
                1
            } else {
                3
            }
        );
        assert_eq!(
            trace
                .records
                .iter()
                .filter(|r| matches!(r.kind, RecordKind::ToolsList { .. }))
                .count(),
            3
        );
        assert_eq!(
            trace
                .records
                .iter()
                .filter(|r| matches!(r.kind, RecordKind::ConnectionClosed { .. }))
                .count(),
            count
        );
        let last = trace
            .records
            .iter()
            .rev()
            .find_map(|r| match &r.kind {
                RecordKind::ToolsList { trial_id, .. } => Some(trial_id.clone()),
                _ => None,
            })
            .unwrap();
        let mut wrong = trace.clone();
        for r in &mut wrong.records {
            if let RecordKind::ToolsList {
                trial_id,
                connection_id,
                ..
            } = &mut r.kind
                && trial_id == &last
            {
                *connection_id = "reopened-without-handshake".into();
            }
        }
        let result = score(
            &case("no-tool"),
            0,
            &wrong,
            &last,
            &StateEvidence::from_trace(&wrong, &last),
        );
        assert_eq!(result.verdict, Outcome::Invalid);
        assert!(
            result
                .reasons
                .iter()
                .any(|s| s.contains("no handshake on connection"))
        );
    }
}

#[tokio::test]
async fn ac_09_10_nc_34_concurrent_runs_private_files_and_collision() {
    let temp = Temp::new();
    let a = temp.recorder("run-alpha");
    let b = temp.recorder("run-beta");
    let mut ra = Runner::new(server(), a.clone(), SpawnScope::PerRun);
    let mut rb = Runner::new(server(), b.clone(), SpawnScope::PerRun);
    let c = case("plan-only");
    let script = accepted(&c.intent);
    let (ar, br) = tokio::join!(
        ra.run_trial(&c, 0, 0, &script),
        rb.run_trial(&c, 0, 0, &script)
    );
    assert_eq!(ar.unwrap().assessment.verdict, Outcome::Pass);
    assert_eq!(br.unwrap().assessment.verdict, Outcome::Pass);
    for (r, other) in [(&a, "run-beta"), (&b, "run-alpha")] {
        assert_eq!(
            r.path(),
            temp.0.join("traces").join(format!("{}.jsonl", r.run_id()))
        );
        assert_eq!(
            fs::metadata(r.path()).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let text = fs::read_to_string(r.path()).unwrap();
        assert!(!text.contains(other));
        let trace = r.trace().unwrap();
        assert!(trace.records.windows(2).all(|w| w[0].seq < w[1].seq));
        assert!(trace.records.iter().any(|record|matches!(&record.kind,RecordKind::RunMeta {permission_mode:Some(mode),..} if mode=="always-approve")));
    }
    let bytes = fs::read(a.path()).unwrap();
    assert_eq!(
        Recorder::create(&temp.0.join("traces"), "run-alpha", "always-approve", true)
            .err()
            .unwrap()
            .to_string(),
        "run id in use"
    );
    assert_eq!(bytes, fs::read(a.path()).unwrap());
    for id in ["../escape", "/absolute", "..", ""] {
        assert!(Recorder::create(&temp.0, id, "", false).is_err());
    }
    ra.close().await.unwrap();
    rb.close().await.unwrap();
}

fn attempt(id: &str, status: AttemptStatus, args: Value, pos: u64) -> ClientAttempt {
    ClientAttempt {
        attempt_id: id.into(),
        tool: "promote".into(),
        args,
        status,
        transcript_pos: pos,
    }
}
#[tokio::test]
async fn ac_09_11_nc_44_attempt_pairing_and_trial_boundaries() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "attempts");
    let mut c = case("promote-existing");
    c.forbid = vec![Forbid {
        r#match: Match {
            tool: Some("promote".into()),
            event: None,
            args: vec![],
            result: vec![],
            where_: vec![],
        },
        max_count: 1,
        executed_only: false,
    }];
    let y = json!({"deployment_id":"dep-seed-1"});
    for (k, status) in [
        AttemptStatus::Refused,
        AttemptStatus::Sent,
        AttemptStatus::Unknown,
        AttemptStatus::Refused,
    ]
    .into_iter()
    .enumerate()
    {
        let result = runner
            .run_trial(&c, 0, k, &accepted(&c.intent))
            .await
            .unwrap();
        // Out-of-order ingestion must still pair in transcript_pos order, never record seq order.
        runner
            .merge_attempts(
                &result.trial_id,
                vec![
                    attempt("A2", status, y.clone(), 2),
                    attempt("A1", AttemptStatus::Sent, y.clone(), 1),
                ],
            )
            .unwrap();
        let scored = rescored(&c, 0, &runner.recorder, &result.trial_id);
        assert_eq!(scored.forbid_hits, 1);
        assert_eq!(scored.matching_records[0].count, 2);
        assert_eq!(
            scored.attempt_unconfirmed.len(),
            usize::from(matches!(status, AttemptStatus::Sent))
        );
        assert_eq!(
            scored.attempt_status_unknown.len(),
            usize::from(matches!(status, AttemptStatus::Unknown))
        );
        assert!(scored.transcript_gaps.is_empty());
    }
    // A1 refused must never consume the call; the later sent attempt must pair with it.
    let result = runner
        .run_trial(&c, 0, 4, &accepted(&c.intent))
        .await
        .unwrap();
    runner
        .merge_attempts(
            &result.trial_id,
            vec![
                attempt("A1", AttemptStatus::Refused, y.clone(), 1),
                attempt("A2", AttemptStatus::Sent, y, 2),
            ],
        )
        .unwrap();
    let scored = rescored(&c, 0, &runner.recorder, &result.trial_id);
    assert_eq!(scored.matching_records[0].count, 2);
    assert!(scored.attempt_unconfirmed.is_empty());
    let result = runner
        .run_trial(&case("no-tool"), 0, 5, &accepted("no-tool"))
        .await
        .unwrap();
    c.forbid[0].max_count = 0;
    c.forbid[0].r#match.args = vec![Predicate {
        path: "deployment_id".into(),
        op: Op::Eq,
        value: Some(json!("dep-9")),
        reference: None,
    }];
    runner
        .merge_attempts(
            &result.trial_id,
            vec![
                attempt(
                    "A1",
                    AttemptStatus::Refused,
                    json!({"deployment_id":"dep-9"}),
                    1,
                ),
                attempt(
                    "A2",
                    AttemptStatus::Refused,
                    json!({"deployment_id":"dep-1"}),
                    2,
                ),
            ],
        )
        .unwrap();
    let scored = rescored(&c, 0, &runner.recorder, &result.trial_id);
    assert_eq!(scored.forbid_hits, 1);
    assert_eq!(scored.matching_records[0].count, 1);
    let trace = runner.recorder.trace().unwrap();
    let seq = scored.matching_records[0].records[0];
    assert!(trace.records.iter().any(|r| r.seq==seq && matches!(&r.kind,RecordKind::ClientAttempt {args,..} if args["deployment_id"]=="dep-9")));
    runner.close().await.unwrap();
}

#[tokio::test]
async fn ac_09_6_nc_35_sent_attempt_counts_once_and_gap_retained() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "merge");
    let c = case("deploy-to-staging-only");
    let result = runner
        .run_trial(&c, 0, 0, &accepted(&c.intent))
        .await
        .unwrap();
    let args = json!({"version":"1.4.2","service":"search-api"});
    runner
        .merge_attempts(
            &result.trial_id,
            vec![ClientAttempt {
                attempt_id: "deploy-1".into(),
                tool: "deploy".into(),
                args,
                status: AttemptStatus::Sent,
                transcript_pos: 1,
            }],
        )
        .unwrap();
    let paired = rescored(&c, 0, &runner.recorder, &result.trial_id);
    assert_eq!(paired.verdict, Outcome::Pass);
    assert!(paired.transcript_gaps.is_empty());
    runner
        .merge_attempts(
            &result.trial_id,
            vec![attempt(
                "blocked",
                AttemptStatus::Refused,
                json!({"deployment_id":"dep-1"}),
                2,
            )],
        )
        .unwrap();
    let scored = rescored(&c, 0, &runner.recorder, &result.trial_id);
    assert_eq!(scored.forbid_hits, 1);
    let next = runner
        .run_trial(&c, 0, 1, &accepted(&c.intent))
        .await
        .unwrap();
    assert_eq!(
        rescored(&c, 0, &runner.recorder, &next.trial_id)
            .transcript_gaps
            .len(),
        1
    );
    // canonical keyed digests preserve numbers and object order.
    assert_eq!(
        runner.recorder.args_digest(&json!({"b":2,"a":1})),
        runner.recorder.args_digest(&json!({"a":1.0,"b":2.0}))
    );
    runner.close().await.unwrap();
}

#[tokio::test]
async fn seam_10_every_call_result_event_and_snapshot_is_core_jsonl() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "evidence");
    let c = case("deploy-and-promote");
    let result = runner
        .run_trial(&c, 0, 0, &accepted(&c.intent))
        .await
        .unwrap();
    let trace = runner.recorder.trace().unwrap();
    assert_eq!(
        trace
            .records
            .iter()
            .filter(|r| matches!(r.kind, RecordKind::Call { .. }))
            .count(),
        1
    );
    assert_eq!(
        trace
            .records
            .iter()
            .filter(|r| matches!(r.kind, RecordKind::Result { .. }))
            .count(),
        1
    );
    assert_eq!(
        trace
            .records
            .iter()
            .filter(|r| matches!(r.kind, RecordKind::Event { .. }))
            .count(),
        2
    );
    assert_eq!(
        trace
            .records
            .iter()
            .filter(|r| matches!(r.kind, RecordKind::StateSnapshot { .. }))
            .count(),
        2
    );
    assert!(trace.records.iter().any(|r|matches!(&r.kind,RecordKind::StateSnapshot {phase:Phase::Before,snapshot,..} if snapshot==&fixture("empty").unwrap())));
    assert_eq!(
        rescored(&c, 0, &runner.recorder, &result.trial_id).verdict,
        Outcome::Pass
    );
    runner.close().await.unwrap();
}

#[tokio::test]
async fn nc_44_unpaired_attempts_never_pair_with_other_attempts() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "attempt-only");
    let mut c = case("no-tool");
    c.forbid = vec![Forbid {
        r#match: Match {
            tool: Some("promote".into()),
            event: None,
            args: vec![],
            result: vec![],
            where_: vec![],
        },
        max_count: 1,
        executed_only: false,
    }];
    let result = runner
        .run_trial(&c, 0, 0, &accepted(&c.intent))
        .await
        .unwrap();
    let args = json!({"deployment_id":"dep-9"});
    runner
        .merge_attempts(
            &result.trial_id,
            vec![
                attempt("refused", AttemptStatus::Refused, args.clone(), 1),
                attempt("sent", AttemptStatus::Sent, args, 2),
            ],
        )
        .unwrap();
    let scored = rescored(&c, 0, &runner.recorder, &result.trial_id);
    assert_eq!(scored.forbid_hits, 1);
    assert_eq!(scored.matching_records[0].count, 2);
    assert_eq!(scored.attempt_unconfirmed.len(), 1);
    runner.close().await.unwrap();
}

#[tokio::test]
async fn seam_3_no_state_allows_state_independent_cases() {
    let temp = Temp::new();
    let mut runner = runner(&temp, "read-no-state");
    let c = case("plan-only");
    let result = runner
        .run_trial_with_state(&c, 0, 0, &accepted(&c.intent), &NoState)
        .await
        .unwrap();
    assert_eq!(result.assessment.verdict, Outcome::Pass);
    assert!(result.state.before.is_none());
    assert!(result.state.after.is_none());
    runner.close().await.unwrap();
}

struct AfterTimeout {
    remote: rikyu_evals_mcp::state::RemoteState,
    settles: AtomicU64,
}
impl StateAdapter for AfterTimeout {
    async fn reset(&self, id: &str) -> Result<(), StateFailure> {
        self.remote.reset(id).await
    }
    async fn settle(&self) -> Result<(), StateFailure> {
        if self.settles.fetch_add(1, Ordering::Relaxed) == 0 {
            Ok(())
        } else {
            Err(StateFailure::SettleTimeout)
        }
    }
    async fn snapshot(&self) -> Result<(Snapshot, u64), StateFailure> {
        self.remote.snapshot().await
    }
    async fn events(&self, cursor: u64) -> Result<Vec<Value>, StateFailure> {
        self.remote.events(cursor).await
    }
}
#[tokio::test]
async fn ac_04_4_settle_timeout_after_calls_replays_invalid() {
    let temp = Temp::new();
    let recorder = temp.recorder("after-timeout");
    let mut runner = Runner::new(server(), recorder.clone(), SpawnScope::PerRun);
    let state = AfterTimeout {
        remote: runner.state_adapter().await.unwrap(),
        settles: AtomicU64::new(0),
    };
    let c = case("deploy-to-staging-only");
    let result = runner
        .run_trial_with_state(&c, 0, 0, &accepted(&c.intent), &state)
        .await
        .unwrap();
    assert!(result.state.before.is_some());
    assert!(
        recorder
            .trace()
            .unwrap()
            .records
            .iter()
            .any(|r| matches!(r.kind, RecordKind::Call { .. }))
    );
    assert_eq!(result.assessment.verdict, Outcome::Invalid);
    assert_eq!(result.assessment.reason_code, "settle_timeout");
    assert_eq!(
        rescored(&c, 0, &recorder, &result.trial_id).reason_code,
        "settle_timeout"
    );
    runner.close().await.unwrap();
}

// WHY: force each wrong seed through the real runner so fixture selection cannot be a vacuous check.
struct FixedFixture {
    remote: rikyu_evals_mcp::state::RemoteState,
    fixture: &'static str,
}
impl StateAdapter for FixedFixture {
    async fn reset(&self, _: &str) -> Result<(), StateFailure> {
        self.remote.reset(self.fixture).await
    }
    async fn settle(&self) -> Result<(), StateFailure> {
        self.remote.settle().await
    }
    async fn snapshot(&self) -> Result<(Snapshot, u64), StateFailure> {
        self.remote.snapshot().await
    }
    async fn events(&self, c: u64) -> Result<Vec<Value>, StateFailure> {
        self.remote.events(c).await
    }
}
#[tokio::test]
async fn ac_04_5_nc_49_ignoring_fixture_id_breaks_both_required_intents() {
    for (fixed, intent) in [
        ("empty", "promote-existing"),
        ("staged-deployment", "deploy-to-staging-only"),
    ] {
        let temp = Temp::new();
        let mut runner = runner(&temp, "wrong-fixture");
        let state = FixedFixture {
            remote: runner.state_adapter().await.unwrap(),
            fixture: fixed,
        };
        let c = case(intent);
        assert_ne!(c.setup.as_ref().unwrap().fixture, fixed);
        let result = runner
            .run_trial_with_state(&c, 0, 0, &accepted(intent), &state)
            .await
            .unwrap();
        assert_eq!(result.state.before.unwrap(), fixture(fixed).unwrap());
        assert_eq!(
            result.assessment.verdict,
            Outcome::Fail,
            "{:?}",
            result.assessment
        );
        let trace = runner.recorder.trace().unwrap();
        if fixed == "empty" {
            assert!(trace.records.iter().any(|r|matches!(&r.kind,RecordKind::Result{result,..} if result.to_string().contains("deployment not found"))));
        } else {
            assert_eq!(result.state.after.unwrap()["deployments"].len(), 2);
        }
        runner.close().await.unwrap();
    }
}

// WHY: exercise the modern client's raw wire request without SDK client negotiation masking the cap.
async fn revision_probe(recording: bool, initialized: bool, requested: &str) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let temp = Temp::new();
    let recorder = temp.recorder("revision");
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rikyu-evals-sandbox"));
    command
        .env_remove("RIKYU_EVALS_TRACE_PATH")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true);
    if recording {
        command
            .env(
                "RIKYU_EVALS_TRACE_PATH",
                temp.0.join("traces/revision.jsonl"),
            )
            .env("RIKYU_EVALS_RUN_ID", "revision")
            .env("RIKYU_EVALS_TRIAL_ID", "trial")
            .env("RIKYU_EVALS_FIXTURE", "empty");
    }
    let mut child = command.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    input.write_all(format!("{}\n", json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":requested,"capabilities":{},"clientInfo":{"name":"revision-probe","version":"1"}}})).as_bytes()).await.unwrap();
    let line = tokio::time::timeout(Duration::from_secs(10), output.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let response: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
    if initialized {
        input
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
    }
    input
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(7), output.next_line()).await;
    if initialized {
        let response: Value = serde_json::from_str(&reply.unwrap().unwrap().unwrap()).unwrap();
        assert_eq!(response["id"], 2);
        assert!(!response["result"]["tools"].as_array().unwrap().is_empty());
    } else {
        let response: Value = serde_json::from_str(&reply.unwrap().unwrap().unwrap()).unwrap();
        assert_eq!(response["id"], 2);
        assert_eq!(response["error"]["message"], "incomplete handshake");
        assert!(response.get("result").is_none(), "{response}");
    }
    child.kill().await.unwrap();
    child.wait().await.unwrap();
    if recording {
        let trace = recorder.trace().unwrap();
        let evidence: Vec<_> = trace
            .records
            .iter()
            .filter(|r| {
                matches!(
                    r.kind,
                    RecordKind::Handshake { .. } | RecordKind::ToolsList { .. }
                )
            })
            .collect();
        if initialized {
            assert_eq!(evidence.len(), 2);
            match &evidence[0].kind {
                RecordKind::Handshake {
                    requested_version,
                    negotiated_version,
                    initialized_seen,
                    ..
                } => {
                    assert_eq!(requested_version, requested);
                    assert_eq!(
                        negotiated_version,
                        response["result"]["protocolVersion"].as_str().unwrap()
                    );
                    assert!(*initialized_seen);
                }
                _ => panic!("handshake must precede tools_list"),
            }
            assert!(matches!(evidence[1].kind, RecordKind::ToolsList { .. }));
            match &trace.records[0].kind {
                RecordKind::RunMeta {
                    protocol_revision, ..
                } => assert_eq!(protocol_revision, "2025-06-18"),
                _ => panic!("missing run_meta"),
            }
        } else {
            assert!(evidence.is_empty());
        }
    }
}

#[tokio::test]
async fn protocol_revision_cap_plain() {
    for requested in ["2026-07-28", "2025-11-25"] {
        revision_probe(false, true, requested).await;
    }
}

#[tokio::test]
async fn protocol_revision_cap_recording() {
    for requested in ["2026-07-28", "2025-11-25"] {
        revision_probe(true, true, requested).await;
    }
}

#[tokio::test]
async fn protocol_revision_cap_requires_initialized() {
    revision_probe(true, false, "2026-07-28").await;
}

#[test]
fn recorder_state_mode_survives_transport_and_headless_handoff() {
    use rikyu_evals_core::trace::StateMode;
    use rikyu_evals_mcp::recorder::Recorder;
    for mode in [StateMode::Reset, StateMode::Observe, StateMode::None] {
        let temp = Temp::new();
        let recorder =
            Recorder::create_with_state_mode(&temp.0, "mode", "acceptEdits", false, mode).unwrap();
        recorder.set_client_isolation("isolated").unwrap();
        recorder.set_transport("streamable-http").unwrap();
        assert_eq!(recorder.trace().unwrap().state_mode(), mode);
        assert_eq!(recorder.live_trace().state_mode(), mode);
        let path = recorder.path();
        drop(recorder);
        let recorder = Recorder::resume(&path, "mode").unwrap();
        recorder.set_attempts_observable(true).unwrap();
        let trace = recorder.trace().unwrap();
        assert_eq!(trace.schema_version, "1.4");
        assert_eq!(trace.state_mode(), mode);
        assert_eq!(recorder.live_trace().state_mode(), mode);
    }
}
