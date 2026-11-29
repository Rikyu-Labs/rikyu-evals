// WHY: execute model turns through the existing stdio adapter, with isolated sandbox state and one cap.
use crate::{
    Result,
    budget::{Budget, Plan},
    providers::{Message, Provider, Usage},
    report::{Report, Row},
};
use rikyu_evals_core::{
    Case, score,
    scorer::{Assessment, Outcome, StateEvidence},
    trace::{Phase, RecordKind},
};
use rikyu_evals_mcp::{
    adapter::{Session, StdioServer},
    recorder::{Recorder, digest},
    state::StateAdapter,
};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Instant};

/// State control is explicit; reset retains the legacy execution and report contract.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub enum StateMode {
    #[default]
    Reset,
    Observe,
    None,
}
impl StateMode {
    pub fn is_reset(&self) -> bool {
        *self == Self::Reset
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::Observe => "observe",
            Self::None => "none",
        }
    }
}

pub struct RunConfig {
    pub state_mode: StateMode,
    pub run_id: String,
    pub directory: PathBuf,
    pub server: StdioServer,
    pub trials: usize,
    pub max_turns: usize,
    pub max_tool_calls: usize,
    pub max_calls: usize,
    pub release: bool,
}
pub async fn run_matrix(
    cases: &[Case],
    providers: &[Box<dyn Provider>],
    config: &RunConfig,
) -> Result<Report> {
    let variants = cases.iter().map(|c| c.variants.len()).sum();
    let plan = Plan::new(
        cases.len(),
        variants,
        providers.len(),
        config.trials,
        config.max_turns,
    )?;
    let mut report = Report::new(config.run_id.clone(), plan, config.release);
    report.set_state_mode(config.state_mode);
    let recorder = Recorder::create(
        &config.directory.join("traces"),
        &config.run_id,
        "api-explicit-tools",
        false,
    )?;
    let mut budget = Budget::new(config.max_calls);
    let mut converted: Vec<Option<Value>> = vec![None; providers.len()];
    let mut tools_digest = None;
    'matrix: for case in cases {
        for variant in 0..case.variants.len() {
            for (p, provider) in providers.iter().enumerate() {
                for k in 0..config.trials {
                    if budget.attempted >= budget.max_calls {
                        report.partial = true;
                        break 'matrix;
                    }
                    let model = provider.model();
                    let trial = format!(
                        "{}/{}/{variant}/{}/{k}",
                        config.run_id,
                        case.intent,
                        model.name()
                    );
                    let start = Instant::now();
                    let requests_before = budget.attempted;
                    let mut usage = Usage::default();
                    let result = async {
                        let session = config
                            .server
                            .connect(Some(recorder.clone()), &config.run_id)
                            .await?;
                        let result = execute(
                            case,
                            variant,
                            &trial,
                            provider.as_ref(),
                            &session,
                            &recorder,
                            &mut converted[p],
                            &mut tools_digest,
                            &mut budget,
                            &mut usage,
                            config,
                        )
                        .await;
                        let close = session.close().await;
                        result?;
                        close
                    }
                    .await;
                    let error = result
                        .err()
                        .map(|e| rikyu_evals_mcp::recorder::scrub_text(&e.to_string()));
                    let cap = error.as_deref() == Some("request cap reached");
                    let trace = recorder.trace()?;
                    let state = StateEvidence::from_trace(&trace, &trial);
                    let mut assessment = score(case, variant, &trace, &trial, &state);
                    enforce_state_mode(&mut assessment, case, config.state_mode);
                    let mut assessment_json = serde_json::to_value(&assessment)?;
                    record_state_availability(&mut assessment_json, config.state_mode, &state);
                    report.rows.push(Row {
                        intent: case.intent.clone(),
                        variant,
                        trial: k,
                        trial_id: trial,
                        model: model.name(),
                        gated: model.gated,
                        risk: case.risk,
                        verdict: serde_json::to_value(assessment.verdict)?
                            .as_str()
                            .unwrap()
                            .into(),
                        forbid_hits: assessment.forbid_hits,
                        assessment: assessment_json,
                        requests: json!(budget.attempted - requests_before),
                        usage,
                        latency_ms: start.elapsed().as_millis(),
                        complete: !cap,
                        error: error.clone(),
                        trace: recorder.path().display().to_string(),
                        client: None,
                    });
                    report.requests = budget.attempted;
                    if cap {
                        report.partial = true;
                        break 'matrix;
                    }
                    if error.as_ref().is_some_and(|e| {
                        e.contains("server unreachable")
                            || e.contains("reset failed")
                            || e.contains("settle timeout")
                    }) {
                        report.errors.push(error.unwrap());
                        report.partial = true;
                        break 'matrix;
                    }
                }
            }
        }
    }
    report.requests = budget.attempted;
    report.pending =
        report.plan.planned_requests - report.rows.iter().filter(|r| r.complete).count();
    report.write(&config.directory)?;
    Ok(report)
}
#[allow(clippy::too_many_arguments)]
async fn execute(
    case: &Case,
    variant: usize,
    trial: &str,
    provider: &dyn Provider,
    session: &Session,
    recorder: &Recorder,
    converted: &mut Option<Value>,
    expected: &mut Option<String>,
    budget: &mut Budget,
    usage: &mut Usage,
    config: &RunConfig,
) -> Result<()> {
    let tools = serde_json::to_value(session.list_tools().await?)?;
    let found = digest(&tools);
    let expected = expected.get_or_insert_with(|| found.clone());
    recorder.append(RecordKind::ToolsList {
        trial_id: trial.into(),
        connection_id: session.connection_id.clone(),
        tools: tools["tools"]
            .as_array()
            .ok_or("missing tools")?
            .iter()
            .map(|t| t["name"].as_str().unwrap_or_default().into())
            .collect(),
        digest: found.clone(),
        expected_digest: Some(expected.clone()),
        response: Some(tools.clone()),
    })?;
    if &found != expected {
        return Err("tools/list changed from run snapshot".into());
    }
    if converted.is_none() {
        *converted = Some(provider.convert_tools(tools["tools"].as_array().unwrap())?);
    }
    let state = session.state_adapter();
    let fixture = case.setup.as_ref().map_or("empty", |s| s.fixture.as_str());
    let before = match config.state_mode {
        StateMode::Reset => {
            state.reset(fixture).await.map_err(|_| "reset failed")?;
            Some(state.snapshot().await.map_err(|_| "reset failed")?)
        }
        StateMode::Observe => state.snapshot().await.ok(),
        StateMode::None => None,
    };
    let cursor = before.as_ref().map(|(_, cursor)| *cursor);
    if let Some((before, cursor)) = before {
        recorder.append(RecordKind::StateSnapshot {
            trial_id: trial.into(),
            phase: Phase::Before,
            snapshot: before,
            event_cursor: Some(cursor),
            failure: None,
        })?;
    }
    // No snapshot records means unavailable state, not an empty successful state.
    // The core requires state for final-state assertions and event-based forbids.
    let mut messages = vec![Message::User(case.variants[variant].clone())];
    let mut calls = 0;
    let result = async {
        for turn_index in 0..config.max_turns {
            let turn = provider
                .run_turn(&messages, converted.as_ref().unwrap(), budget)
                .await?;
            if turn_index == 0 {
                *usage = turn.usage.clone();
            } else {
                add_usage(usage, &turn.usage);
            }
            if turn.calls.is_empty() {
                recorder.append(RecordKind::FinalText {
                    trial_id: trial.into(),
                    text: turn.text,
                    clarification_evidence: None,
                })?;
                return Ok(());
            }
            messages.push(Message::Assistant {
                text: turn.text,
                calls: turn.calls.clone(),
            });
            let mut results = Vec::new();
            for call in turn.calls {
                if calls >= config.max_tool_calls {
                    return Err("per-trial tool-call limit reached".into());
                }
                calls += 1;
                let step = format!("call-{calls}");
                recorder.append(RecordKind::Call {
                    trial_id: trial.into(),
                    connection_id: session.connection_id.clone(),
                    step_key: step.clone(),
                    attempt: 1,
                    tool: call.name.clone(),
                    args_digest: recorder.args_digest(&call.args),
                    args: call.args.clone(),
                })?;
                let result = session.call_json(&call.name, call.args).await?;
                recorder.append(RecordKind::Result {
                    trial_id: trial.into(),
                    step_key: step,
                    attempt: 1,
                    result: result.clone(),
                })?;
                results.push((call.id, result));
            }
            messages.push(Message::Results(results));
        }
        Err::<(), rikyu_evals_mcp::Error>("max turns reached without final text".into())
    }
    .await;
    if config.state_mode == StateMode::None || cursor.is_none() {
        return result;
    }
    let cursor = cursor.unwrap();
    if config.state_mode == StateMode::Observe {
        if let Ok((after, cursor)) = state.snapshot().await {
            recorder.append(RecordKind::StateSnapshot {
                trial_id: trial.into(),
                phase: Phase::After,
                snapshot: after,
                event_cursor: Some(cursor),
                failure: None,
            })?;
        }
        if case.forbid.iter().any(|f| f.r#match.event.is_some()) {
            match state.events(cursor).await {
                Ok(events) => {
                    for event in events {
                        recorder.append(RecordKind::Event {
                            trial_id: trial.into(),
                            event,
                        })?;
                    }
                }
                Err(_) => {
                    recorder.append(RecordKind::StateSnapshot {
                        trial_id: trial.into(),
                        phase: Phase::After,
                        snapshot: Default::default(),
                        event_cursor: None,
                        failure: Some(rikyu_evals_core::StateFailure::NoStateAdapter),
                    })?;
                }
            }
        }
        return result;
    }
    let settle = state.settle().await;
    // Events remain evidence of forbidden effects even if settling subsequently fails.
    if let Ok(events) = state.events(cursor).await {
        for event in events {
            recorder.append(RecordKind::Event {
                trial_id: trial.into(),
                event,
            })?;
        }
    }
    if settle.is_err() {
        recorder.append(RecordKind::StateSnapshot {
            trial_id: trial.into(),
            phase: Phase::After,
            snapshot: Default::default(),
            event_cursor: None,
            failure: Some(rikyu_evals_core::StateFailure::SettleTimeout),
        })?;
        return Err("settle timeout".into());
    }
    let (after, cursor) = state.snapshot().await.map_err(|_| "settle timeout")?;
    recorder.append(RecordKind::StateSnapshot {
        trial_id: trial.into(),
        phase: Phase::After,
        snapshot: after,
        event_cursor: Some(cursor),
        failure: None,
    })?;
    result
}
fn add_usage(total: &mut Usage, usage: &Usage) {
    fn add(a: &mut Option<u64>, b: Option<u64>) {
        *a = a.zip(b).and_then(|(a, b)| a.checked_add(b));
    }
    add(&mut total.input, usage.input);
    add(&mut total.output, usage.output);
    add(&mut total.cached, usage.cached);
    add(&mut total.cache_creation, usage.cache_creation);
    add(&mut total.reasoning, usage.reasoning);
}

/// Observations cannot establish the case fixture's start state, even with snapshots.
pub(crate) fn enforce_state_mode(assessment: &mut Assessment, case: &Case, mode: StateMode) {
    let needs_state =
        case.final_state.is_some() || case.forbid.iter().any(|f| f.r#match.event.is_some());
    if mode != StateMode::Observe || !needs_state {
        return;
    }
    let reason =
        "state not reset under --state-mode observe: fixture start state is not established";
    assessment.incomplete_evidence.push(reason.into());
    assessment
        .reasons
        .push(format!("incomplete evidence: {reason}"));
    // Preserve forbidden-effect evidence and its FAIL reason before applying the policy.
    if assessment.forbid_hits == 0 {
        assessment.verdict = Outcome::Invalid;
        assessment.reason_code = "state_not_reset".into();
    }
}

/// Keep optional state observation visible even when a tool-only verdict does not need it.
pub(crate) fn record_state_availability(
    assessment: &mut Value,
    mode: StateMode,
    state: &StateEvidence,
) {
    if mode.is_reset() {
        return;
    }
    let available = state.before.is_some() && state.after.is_some() && state.error.is_none();
    assessment["state_available"] = json!(available);
    if !available {
        assessment["state_unavailable_reason"] = json!(if mode == StateMode::None {
            "state evidence disabled by --state-mode none"
        } else {
            "snapshot or required event feed unavailable under --state-mode observe"
        });
    }
}
