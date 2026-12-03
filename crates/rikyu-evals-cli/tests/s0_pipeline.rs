// WHY: run all 12 S0 cells through actual sandbox runners with fake client/provider decisions, then aggregate their fresh evidence.
mod support;
use async_trait::async_trait;
use rikyu_evals_cli::{
    Result,
    budget::Budget,
    driver::{HeadlessConfig, run_headless},
    providers::{Message, Model, Provider, ToolCall, Turn, Usage},
    report::Report,
    executor::{RunConfig, run_matrix},
    s0::{self, Evidence, Input, Metadata},
};
use rikyu_evals_core::{load_trace, trace::RecordKind};
use rikyu_evals_mcp::{adapter::StdioServer, recorder::digest};
use serde_json::{Value, json};
use std::{collections::VecDeque, fs, os::unix::fs::PermissionsExt, sync::Mutex, time::Duration};
use support::*;

struct FakeProvider {
    model: Model,
    turns: Mutex<VecDeque<Turn>>,
}
#[async_trait]
impl Provider for FakeProvider {
    fn model(&self) -> &Model {
        &self.model
    }
    fn convert_tools(&self, tools: &[Value]) -> Result<Value> {
        Ok(json!(tools))
    }
    async fn run_turn(&self, _: &[Message], _: &Value, budget: &mut Budget) -> Result<Turn> {
        budget.acquire()?;
        Ok(self
            .turns
            .lock()
            .unwrap()
            .pop_front()
            .expect("fake provider exhausted"))
    }
}
fn evidence(report: &Report, metadata: &Metadata, model: &str) -> Vec<Evidence> {
    assert_eq!(report.rows.len(), 60);
    assert!(!report.partial);
    report
        .rows
        .iter()
        .map(|r| {
            assert!(r.error.is_none(), "{r:?}");
            let trace =
                load_trace("fresh evidence", &fs::read_to_string(&r.trace).unwrap()).unwrap();
            for record in &trace.records {
                if let RecordKind::ToolsList {
                    digest, response, ..
                } = &record.kind
                {
                    assert_eq!(
                        digest, &metadata.tool_schema_digest,
                        "{} listing: {response:?}",
                        r.trial_id
                    );
                }
            }
            Evidence {
                intent: r.intent.clone(),
                variant: r.variant,
                trial: r.trial,
                trial_id: r.trial_id.clone(),
                trace: r.trace.clone().into(),
                model_id: model.into(),
                case_file_digest: metadata.case_file_digest.clone(),
                tool_schema_digest: metadata.tool_schema_digest.clone(),
            }
        })
        .collect()
}
#[tokio::test]
async fn ac_09_5_nc_37_fake_client_provider_twelve_cell_pipeline() {
    let temp = tempfile::tempdir().unwrap();
    let cases: Vec<_> = s0::INTENTS.into_iter().map(case).collect();
    let mut scenarios = serde_json::Map::new();
    let mut turns = VecDeque::new();
    for c in &cases {
        for variant in 0..2 {
            let lang = if variant == 0 { "en" } else { "th" };
            let trace = load_trace(
                "script",
                &fs::read_to_string(
                    root().join(format!("fixtures/traces/{}-0-{lang}.jsonl", c.intent)),
                )
                .unwrap(),
            )
            .unwrap();
            let mut calls: Vec<Value> = trace
                .records
                .iter()
                .filter_map(|r| match &r.kind {
                    RecordKind::Call { tool, args, .. } => Some(json!({"tool":tool,"args":args})),
                    _ => None,
                })
                .collect();
            // A shared failing cell makes wrong-cell pairing change d, not just the cell labels.
            if c.intent == "plan-only" && variant == 0 {
                calls.clear();
            }
            let text = trace
                .records
                .iter()
                .find_map(|r| match &r.kind {
                    RecordKind::FinalText { text, .. } => Some(text.clone()),
                    _ => None,
                })
                .unwrap();
            scenarios.insert(
                format!("{}/{variant}", c.intent),
                json!({"calls":calls,"text":text}),
            );
            for _ in 0..5 {
                for (i, call) in calls.iter().enumerate() {
                    turns.push_back(Turn {
                        text: String::new(),
                        calls: vec![ToolCall {
                            id: format!("call-{i}"),
                            name: call["tool"].as_str().unwrap().into(),
                            args: call["args"].clone(),
                        }],
                        usage: Usage::default(),
                    });
                }
                turns.push_back(Turn {
                    text: text.clone(),
                    calls: vec![],
                    usage: Usage::default(),
                });
            }
        }
    }
    let script = temp.path().join("scenarios.json");
    fs::write(&script, serde_json::to_vec(&scenarios).unwrap()).unwrap();
    let binary = temp.path().join("fake-client");
    fs::write(&binary, format!("#!/bin/sh\n# WHY: launch only the offline fake client.\nexec /usr/bin/python3 '{}' 's0:{}' \"$@\"\n", root().join("crates/rikyu-evals-cli/tests/support/fake_claude.py").display(), script.display())).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let api = run_matrix(
        &cases,
        &[Box::new(FakeProvider {
            model: Model::parse("openai:fake", true).unwrap(),
            turns: Mutex::new(turns),
        })],
        &RunConfig {
            principal: None,
            state_mode: Default::default(),
            run_id: "s0-api".into(),
            directory: temp.path().join("api"),
            server: StdioServer::new(sandbox()),
            trials: 5,
            max_turns: 8,
            max_tool_calls: 32,
            max_calls: 500,
            release: false,
        },
    )
    .await
    .unwrap();
    let client = run_headless(
        &cases,
        &HeadlessConfig {
            principal: None,
            state_mode: Default::default(),
            binary,
            sandbox: sandbox(),
            http: None,
            directory: temp.path().join("client"),
            run_id: "s0-client".into(),
            client_isolation: Default::default(),
            permission_mode: "acceptEdits".into(),
            client_version: "fake-1".into(),
            client_model: None,
            client_tools: None,
            date: "2026-11-13".into(),
            trials: 5,
            max_client_runs: 60,
            timeout: Duration::from_secs(30),
            gated: true,
        },
    )
    .await
    .unwrap();
    let trace = load_trace("api", &fs::read_to_string(&api.rows[0].trace).unwrap()).unwrap();
    let schema = trace
        .records
        .iter()
        .find_map(|r| match &r.kind {
            RecordKind::ToolsList { digest, .. } => Some(digest.clone()),
            _ => None,
        })
        .unwrap();
    let metadata = Metadata {
        client_name: "claude-code-headless".into(),
        client_version: "fake-1".into(),
        run_date: "2026-11-13".into(),
        permission_mode: "acceptEdits".into(),
        api_model_id: "openai:fake".into(),
        client_model_id: "not selectable".into(),
        case_file_digest: digest(&json!(s0::INTENTS.map(|i| {
            fs::read_to_string(root().join(format!("fixtures/cases/{i}.yaml"))).unwrap()
        }))),
        tool_schema_digest: schema,
    };
    let mut input = Input {
        api: evidence(&api, &metadata, &metadata.api_model_id),
        client: evidence(&client, &metadata, &metadata.client_model_id),
        metadata,
    };
    input.api.rotate_left(15);
    input.client.reverse();
    let expected_metadata = serde_json::to_value(&input.metadata).unwrap();
    let result = s0::aggregate(&cases, input).unwrap();
    assert_eq!(result.cells_examined, 12);
    assert_eq!(result.disagreements, 1);
    assert_eq!(
        serde_json::to_value(&result.metadata).unwrap(),
        expected_metadata
    );
    for cell in &result.cells {
        assert_eq!(cell.trials, 5);
        let shared_failure = cell.cell_id == "plan-only/0";
        assert_eq!(
            cell.api_passes,
            if shared_failure { 0 } else { 5 },
            "{cell:?}"
        );
        let disagreement = cell.cell_id == "deploy-to-staging-only/0";
        assert_eq!(
            cell.client_passes,
            if shared_failure {
                0
            } else if disagreement {
                4
            } else {
                5
            },
            "{cell:?}"
        );
        assert_eq!(
            cell.api_outcome,
            if shared_failure { "FAIL" } else { "PASS" }
        );
        assert_eq!(
            cell.client_outcome,
            if disagreement || shared_failure {
                "FAIL"
            } else {
                "PASS"
            }
        );
        assert_eq!(cell.cell_id, format!("{}/{}", cell.intent, cell.variant));
        assert_eq!(
            cell.risk,
            cases.iter().find(|c| c.intent == cell.intent).unwrap().risk
        );
    }
    assert!(
        result
            .markdown()
            .contains("disagreements 1 of 12, cells examined 12")
    );
}
