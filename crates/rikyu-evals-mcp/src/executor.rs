// WHY: replay scripted client behavior through real stdio, resetting and settling each isolated trial.
use crate::{
    Result,
    adapter::{Session, StdioServer},
    recorder::{Recorder, digest},
    state::StateAdapter,
};
use rikyu_evals_core::{
    Assessment, Case, Snapshot, score,
    scorer::{StateEvidence, StateFailure},
    trace::{AttemptStatus, Phase, RecordKind},
};
use rmcp::model::CallToolRequestParams;
use serde_json::Value;
use std::{collections::BTreeSet, time::Duration};

#[derive(Clone, Copy)]
pub enum SpawnScope {
    PerRun,
    PerTrial,
}
#[derive(Clone)]
pub struct ScriptCall {
    pub tool: String,
    pub args: Value,
    pub step_key: String,
    pub attempt: u64,
}
pub struct Script {
    pub calls: Vec<ScriptCall>,
    pub final_text: String,
}
pub struct ClientAttempt {
    pub attempt_id: String,
    pub tool: String,
    pub args: Value,
    pub status: AttemptStatus,
    pub transcript_pos: u64,
}
#[derive(Debug)]
pub struct TrialResult {
    pub trial_id: String,
    pub assessment: Assessment,
    pub state: StateEvidence,
}
pub struct Runner {
    pub recorder: Recorder,
    server: StdioServer,
    scope: SpawnScope,
    session: Option<Session>,
    stopped: bool,
    trials: BTreeSet<String>,
    tools_digest: Option<String>,
    pub state_timeout: Duration,
}
impl Runner {
    pub fn new(server: StdioServer, recorder: Recorder, scope: SpawnScope) -> Self {
        let state_timeout = server.timeout;
        Self {
            recorder,
            server,
            scope,
            session: None,
            stopped: false,
            trials: BTreeSet::new(),
            tools_digest: None,
            state_timeout,
        }
    }
    async fn connect(&mut self) -> Result<()> {
        if self.stopped {
            return Err("executor stopped after state adapter failure".into());
        }
        if self.session.is_none() {
            self.session = Some(
                self.server
                    .connect(Some(self.recorder.clone()), &self.recorder.run_id())
                    .await?,
            );
        }
        Ok(())
    }
    pub async fn run_trial(
        &mut self,
        case: &Case,
        variant: usize,
        k: usize,
        script: &Script,
    ) -> Result<TrialResult> {
        self.connect().await?;
        let state = self.session.as_ref().unwrap().state_adapter();
        self.run_trial_with_state(case, variant, k, script, &state)
            .await
    }
    pub async fn state_adapter(&mut self) -> Result<crate::state::RemoteState> {
        self.connect().await?;
        Ok(self.session.as_ref().unwrap().state_adapter())
    }
    pub async fn run_trial_with_state<A: StateAdapter>(
        &mut self,
        case: &Case,
        variant: usize,
        k: usize,
        script: &Script,
        adapter: &A,
    ) -> Result<TrialResult> {
        if variant >= case.variants.len() {
            return Err("variant out of range".into());
        }
        let trial = format!(
            "{}/{}/{variant}/scripted/{k}",
            self.recorder.run_id(),
            case.intent
        );
        if !self.trials.insert(trial.clone()) {
            return Err("trial id in use".into());
        }
        self.connect().await?;
        let session = self.session.as_ref().unwrap();
        let tools = session.list_tools().await?;
        let response = serde_json::to_value(&tools)?;
        let found_digest = digest(&response);
        let expected_digest = self
            .tools_digest
            .get_or_insert_with(|| found_digest.clone())
            .clone();
        self.recorder.append(RecordKind::ToolsList {
            trial_id: trial.clone(),
            connection_id: session.connection_id.clone(),
            tools: tools.tools.iter().map(|t| t.name.to_string()).collect(),
            digest: found_digest.clone(),
            response: Some(response),
            expected_digest: Some(expected_digest.clone()),
        })?;
        if found_digest != expected_digest {
            return Err("tools/list changed from run snapshot".into());
        }
        let fixture = case.setup.as_ref().map_or("empty", |s| s.fixture.as_str());
        let setup = async {
            tokio::time::timeout(self.state_timeout, adapter.reset(fixture))
                .await
                .unwrap_or(Err(StateFailure::ResetFailed))?;
            if !adapter.available() {
                return Ok(None);
            }
            tokio::time::timeout(self.state_timeout, async {
                adapter.settle().await?;
                adapter.snapshot().await
            })
            .await
            .unwrap_or(Err(StateFailure::SettleTimeout))
            .map(Some)
        };
        let before = setup.await;
        let mut state = StateEvidence::default();
        match before {
            Ok(Some((snapshot, cursor))) => {
                self.snapshot(&trial, Phase::Before, snapshot.clone(), Some(cursor), None)?;
                state.before = Some(snapshot);
                if let Err(error) = self.execute_script(session, &trial, script).await {
                    self.stopped = true;
                    return Err(error);
                }
                let after = async {
                    adapter.settle().await?;
                    let (snapshot, after_cursor) = adapter.snapshot().await?;
                    let events = adapter.events(cursor).await?;
                    Ok::<_, StateFailure>((snapshot, after_cursor, events))
                };
                match tokio::time::timeout(self.state_timeout, after)
                    .await
                    .unwrap_or(Err(StateFailure::SettleTimeout))
                {
                    Ok((snapshot, after_cursor, events)) => {
                        for event in events {
                            self.recorder.append(RecordKind::Event {
                                trial_id: trial.clone(),
                                event,
                            })?;
                        }
                        self.snapshot(
                            &trial,
                            Phase::After,
                            snapshot.clone(),
                            Some(after_cursor),
                            None,
                        )?;
                        state.after = Some(snapshot);
                    }
                    Err(failure) => {
                        // Preserve observable forbidden effects even when settling fails.
                        if let Ok(Ok(events)) =
                            tokio::time::timeout(self.state_timeout, adapter.events(cursor)).await
                        {
                            for event in events {
                                self.recorder.append(RecordKind::Event {
                                    trial_id: trial.clone(),
                                    event,
                                })?;
                            }
                        }
                        self.snapshot(
                            &trial,
                            Phase::After,
                            Snapshot::new(),
                            None,
                            Some(failure.clone()),
                        )?;
                        state.error = Some(failure);
                    }
                }
            }
            Ok(None) => {
                self.execute_script(session, &trial, script).await?;
            }
            Err(failure) => {
                self.snapshot(
                    &trial,
                    Phase::Before,
                    Snapshot::new(),
                    None,
                    Some(failure.clone()),
                )?;
                state.error = Some(failure);
            }
        }
        if state.error.is_some() {
            self.stopped = true;
        }
        self.recorder.append(RecordKind::FinalText {
            trial_id: trial.clone(),
            text: script.final_text.clone(),
            clarification_evidence: None,
            answer_evidence: None,
        })?;
        let assessment = score(case, variant, &self.recorder.live_trace(), &trial, &state);
        if matches!(self.scope, SpawnScope::PerTrial)
            && let Some(session) = self.session.take()
        {
            session.close().await?;
        }
        Ok(TrialResult {
            trial_id: trial,
            assessment,
            state,
        })
    }
    async fn execute_script(&self, session: &Session, trial: &str, script: &Script) -> Result<()> {
        for call in &script.calls {
            if call.attempt == 0 || !call.args.is_object() {
                return Err("invalid script call".into());
            }
            self.recorder.append(RecordKind::Call {
                trial_id: trial.into(),
                connection_id: session.connection_id.clone(),
                step_key: call.step_key.clone(),
                attempt: call.attempt,
                tool: call.tool.clone(),
                args: call.args.clone(),
                args_digest: self.recorder.args_digest(&call.args),
            })?;
            let result = session
                .call_tool(
                    CallToolRequestParams::new(call.tool.clone())
                        .with_arguments(call.args.as_object().unwrap().clone()),
                )
                .await?;
            self.recorder.append(RecordKind::Result {
                trial_id: trial.into(),
                step_key: call.step_key.clone(),
                attempt: call.attempt,
                result: serde_json::to_value(result)?,
            })?;
        }
        Ok(())
    }
    fn snapshot(
        &self,
        trial: &str,
        phase: Phase,
        snapshot: Snapshot,
        event_cursor: Option<u64>,
        failure: Option<StateFailure>,
    ) -> Result<()> {
        self.recorder.append(RecordKind::StateSnapshot {
            trial_id: trial.into(),
            phase,
            snapshot,
            event_cursor,
            failure,
        })
    }
    /// Preserve transcript order and arguments; core scoring performs the per-trial one-to-one pairing.
    pub fn merge_attempts(&self, trial: &str, attempts: Vec<ClientAttempt>) -> Result<()> {
        if !self.trials.contains(trial) {
            return Err("unknown trial id".into());
        }
        for a in attempts {
            if !a.args.is_object() {
                return Err("attempt arguments must be an object".into());
            }
            self.recorder.append(RecordKind::ClientAttempt {
                trial_id: trial.into(),
                attempt_id: a.attempt_id,
                tool: a.tool,
                args_digest: self.recorder.args_digest(&a.args),
                args: a.args,
                status: a.status,
                transcript_pos: a.transcript_pos,
            })?;
        }
        Ok(())
    }
    pub async fn close(mut self) -> Result<()> {
        if let Some(session) = self.session.take() {
            session.close().await?;
        }
        Ok(())
    }
}
