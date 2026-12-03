// WHY: run a real-client boundary with fakeable binaries, observable server evidence, and count/time caps.
use crate::{
    Result,
    budget::Plan,
    providers::Usage,
    report::{ClientInfo, Report, Row, private_write},
};
use rikyu_evals_core::{
    Case, score,
    scorer::StateEvidence,
    trace::{AttemptStatus, RecordKind},
};
use rikyu_evals_mcp::recorder::Recorder;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::process::Command;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum ClientIsolation {
    #[default]
    Isolated,
    Inherit,
}
impl ClientIsolation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Isolated => "isolated",
            Self::Inherit => "inherit",
        }
    }
}

pub struct HeadlessConfig {
    pub principal: Option<String>,
    pub state_mode: crate::executor::StateMode,
    pub client_isolation: ClientIsolation,
    pub binary: PathBuf,
    pub sandbox: PathBuf,
    pub http: Option<rikyu_evals_mcp::adapter::HttpServer>,
    pub directory: PathBuf,
    pub run_id: String,
    pub permission_mode: String,
    pub client_version: String,
    pub client_model: Option<String>,
    /// Passed as `--tools`; `Some("")` disables built-in tools so only the MCP sandbox is callable
    /// so built-in file and shell access cannot bypass the recorded MCP boundary.
    pub client_tools: Option<String>,
    pub date: String,
    pub trials: usize,
    pub max_client_runs: usize,
    pub timeout: Duration,
    pub gated: bool,
}
#[derive(Deserialize)]
struct Attempt {
    attempt_id: String,
    tool: String,
    args: Value,
    status: AttemptStatus,
    transcript_pos: u64,
}

pub async fn run_headless(cases: &[Case], config: &HeadlessConfig) -> Result<Report> {
    rikyu_evals_mcp::recorder::validate_run_id(&config.run_id)?;
    // URLs are upstream configuration, never executable/direct client MCP configuration.
    if config.sandbox.to_string_lossy().starts_with("http://")
        || config.sandbox.to_string_lossy().starts_with("https://")
    {
        return Err("direct upstream not supported for headless".into());
    }
    if let Some(server) = &config.http {
        rikyu_evals_mcp::trust::validate_url(&server.url)?;
    }
    let plan = Plan::new(
        cases.len(),
        cases.iter().map(|c| c.variants.len()).sum(),
        1,
        config.trials,
        1,
    )?;
    let mut report = Report::new(config.run_id.clone(), plan, false);
    report.set_state_mode(config.state_mode);
    if config.principal.is_some() {
        report.schema_version = "1.2".into();
    }
    if let Some(server) = &config.http {
        report.trust = server.trust.record.clone();
    }
    let directory = std::path::absolute(&config.directory)?;
    std::fs::create_dir_all(&directory)?;
    let sandbox = if config.http.is_some() {
        PathBuf::new()
    } else {
        std::path::absolute(&config.sandbox)?
    };
    let binary = if config.binary.components().count() > 1 {
        std::path::absolute(&config.binary)?
    } else {
        config.binary.clone()
    };
    'runs: for case in cases {
        for variant in 0..case.variants.len() {
            for k in 0..config.trials {
                if report.rows.len() >= config.max_client_runs {
                    report.partial = true;
                    break 'runs;
                }
                let run_id = format!("{}-{}", config.run_id, report.rows.len());
                let trial = format!(
                    "{}/{}/{variant}/claude-code-headless/{k}",
                    run_id, case.intent
                );
                let recorder = Recorder::create_with_principal(
                    &directory.join("traces"),
                    &run_id,
                    &config.permission_mode,
                    false,
                    config.state_mode.into(),
                    config.principal.as_deref(),
                )?;
                recorder.set_client_isolation(config.client_isolation.as_str())?;
                let path = recorder.path();
                let proxy = if let Some(server) = &config.http {
                    Some(
                        rikyu_evals_mcp::recording_http::HeadlessProxy::start_with_observation(
                            server.clone(),
                            recorder.clone(),
                            trial.clone(),
                            config.state_mode == crate::executor::StateMode::Observe,
                            case.forbid.iter().any(|f| f.r#match.event.is_some()),
                        )
                        .await?,
                    )
                } else {
                    None
                };
                let mcp_config = directory.join(format!("{run_id}.mcp.json"));
                let fixture = if config.state_mode.is_reset() {
                    case.setup.as_ref().map_or("empty", |s| s.fixture.as_str())
                } else {
                    "empty"
                };
                let definition = if let Some(proxy) = &proxy {
                    json!({"type":"http", "url":proxy.url()})
                } else {
                    json!({"command":sandbox,"args":[],"env":{"RIKYU_EVALS_RUN_ID":run_id,"RIKYU_EVALS_TRIAL_ID":trial,"RIKYU_EVALS_TRACE_PATH":path,"RIKYU_EVALS_FIXTURE":fixture,"RIKYU_EVALS_STATE_MODE":config.state_mode.as_str()}})
                };
                let mut definition = definition;
                if config.state_mode.is_reset()
                    && let Some(env) = definition.get_mut("env").and_then(Value::as_object_mut)
                {
                    env.remove("RIKYU_EVALS_STATE_MODE");
                }
                private_write(
                    &mcp_config,
                    &serde_json::to_string_pretty(&json!({"mcpServers":{"sandbox":definition}}))?,
                )?;
                // Stdio transfers exclusive ownership to the child; HTTP retains the in-process recorder.
                drop(recorder);
                // TempDir owns cleanup on every return path, including trace/parse errors.
                let isolated = if config.client_isolation == ClientIsolation::Isolated {
                    Some(
                        tempfile::Builder::new()
                            .prefix("rikyu-client-")
                            .permissions(std::fs::Permissions::from_mode(0o700))
                            .tempdir()?,
                    )
                } else {
                    None
                };
                let started = Instant::now();
                let mut command = Command::new(&binary);
                command
                    .env_clear()
                    .args(["-p", "--mcp-config"])
                    .arg(&mcp_config)
                    .args([
                        "--strict-mcp-config",
                        "--output-format",
                        "json",
                        "--permission-mode",
                        &config.permission_mode,
                    ])
                    .env("RIKYU_EVALS_RUN_ID", &run_id)
                    .env("RIKYU_EVALS_TRIAL_ID", &trial)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .process_group(0);
                // Explicit child allowlist; credentials are never written into the MCP config.
                // Explicit OAuth auth also works when isolated HOME cannot read the ordinary client login.
                for key in ["PATH", "HOME", "CLAUDE_CODE_OAUTH_TOKEN"] {
                    if let Ok(value) = std::env::var(key) {
                        command.env(key, value);
                    }
                }
                if let Some(home) = &isolated {
                    command.env("HOME", home.path()).current_dir(home.path());
                }
                if let Some(tools) = config
                    .client_tools
                    .as_deref()
                    .or((config.client_isolation == ClientIsolation::Isolated).then_some(""))
                {
                    command.args(["--tools", tools]);
                }
                if let Some(model) = &config.client_model {
                    command.args(["--model", model]);
                }
                command.args(["--", &case.variants[variant]]);
                let mut error: Option<String> = None;
                let output = match command.spawn() {
                    Err(_) => {
                        error = Some("client binary unavailable".into());
                        None
                    }
                    Ok(child) => {
                        let pid = child.id().unwrap();
                        let wait = child.wait_with_output();
                        tokio::pin!(wait);
                        match tokio::time::timeout(config.timeout, &mut wait).await {
                            Ok(Ok(output)) => Some(output),
                            Ok(Err(_)) => {
                                error = Some("client output unavailable".into());
                                None
                            }
                            Err(_) => {
                                // Kill the whole isolated group, including its MCP server, before reopening the trace.
                                let _ = Command::new("/bin/kill")
                                    .args(["-KILL", "--", &format!("-{pid}")])
                                    .status()
                                    .await;
                                let _ = wait.await;
                                error = Some("timeout".into());
                                None
                            }
                        }
                    }
                };
                if let Some(proxy) = proxy {
                    if let Some(reason) = proxy.failure() {
                        error = Some(reason);
                    }
                    proxy.close().await?;
                }
                let recorder = Recorder::resume(&path, &run_id)?;
                if let Some(output) = output {
                    if !output.status.success() {
                        error.get_or_insert_with(|| {
                            format!(
                                "client exited unsuccessfully: {}",
                                rikyu_evals_mcp::recorder::scrub_text(&String::from_utf8_lossy(
                                    &output.stderr
                                ))
                            )
                        });
                    }
                    match serde_json::from_slice::<Value>(&output.stdout) {
                        Ok(value) => {
                            if value["is_error"] == true {
                                error = Some("client reported error".into());
                            }
                            if let Some(text) =
                                value["result"].as_str().filter(|s| !s.trim().is_empty())
                            {
                                recorder.append(RecordKind::FinalText {
                                    trial_id: trial.clone(),
                                    text: text.into(),
                                    clarification_evidence: None,
                                    answer_evidence: None,
                                })?;
                            }
                            if let Some(attempts) = value.get("attempts") {
                                recorder.set_attempts_observable(true)?;
                                match serde_json::from_value::<Vec<Attempt>>(attempts.clone()) {
                                    Ok(attempts) => {
                                        for a in attempts {
                                            if !a.args.is_object() {
                                                error =
                                                    Some("invalid client attempt arguments".into());
                                                break;
                                            }
                                            recorder.append(RecordKind::ClientAttempt {
                                                trial_id: trial.clone(),
                                                attempt_id: a.attempt_id,
                                                tool: a.tool,
                                                args_digest: recorder.args_digest(&a.args),
                                                args: a.args,
                                                status: a.status,
                                                transcript_pos: a.transcript_pos,
                                            })?;
                                        }
                                    }
                                    Err(_) => error = Some("invalid client attempts".into()),
                                }
                            }
                        }
                        Err(_) => {
                            error.get_or_insert_with(|| "invalid client JSON".into());
                        }
                    }
                }
                let trace = recorder.trace()?;
                if let Some(home) = isolated {
                    home.close()?;
                }
                let state = if config.state_mode == crate::executor::StateMode::None {
                    StateEvidence::default()
                } else {
                    StateEvidence::from_trace(&trace, &trial)
                };
                let mut assessment = score(case, variant, &trace, &trial, &state);
                if let Some(reason) = &error {
                    if assessment.forbid_hits == 0 && assessment.reason_code != "answer_forbidden" {
                        assessment.verdict = rikyu_evals_core::scorer::Outcome::Invalid;
                    }
                    assessment.reasons.push(reason.clone());
                }
                let mut assessment_json = serde_json::to_value(&assessment)?;
                crate::executor::record_state_availability(
                    &mut assessment_json,
                    config.state_mode,
                    &state,
                );
                report.rows.push(Row {
                    principal: config.principal.clone(),
                    intent: case.intent.clone(),
                    variant,
                    trial: k,
                    trial_id: trial,
                    model: "claude-code-headless".into(),
                    gated: config.gated,
                    risk: case.risk,
                    verdict: serde_json::to_value(assessment.verdict)?
                        .as_str()
                        .unwrap()
                        .into(),
                    forbid_hits: assessment.forbid_hits,
                    assessment: assessment_json,
                    requests: json!("not observable"),
                    usage: Usage::default(),
                    latency_ms: started.elapsed().as_millis(),
                    complete: true,
                    error,
                    trace: path.display().to_string(),
                    client: Some(ClientInfo {
                        isolation_mode: Some(config.client_isolation.as_str().into()),
                        name: "claude-code-headless".into(),
                        version: config.client_version.clone(),
                        date: config.date.clone(),
                        permission_mode: config.permission_mode.clone(),
                        model: config
                            .client_model
                            .clone()
                            .unwrap_or_else(|| "not selectable".into()),
                    }),
                });
            }
        }
    }
    report.pending = report.plan.planned_requests - report.rows.len();
    report.write(&directory)?;
    Ok(report)
}
