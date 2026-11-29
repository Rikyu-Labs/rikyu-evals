// WHY: capture actual headless-client protocol evidence without adding tools or inventing a handshake.
use crate::{
    Result,
    recorder::{Recorder, digest, timestamp},
    sandbox::Sandbox,
};
use rikyu_evals_core::trace::{Phase, RecordKind};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::*,
    service::{NotificationContext, RequestContext},
};
use serde_json::json;
use std::sync::Mutex;

pub struct RecordingSandbox {
    sandbox: Sandbox,
    state_observable: bool,
    recorder: Recorder,
    trial: String,
    connection: String,
    handshake: Mutex<Option<RecordKind>>,
    events: Mutex<usize>,
    calls: Mutex<u64>,
    listed: Mutex<bool>,
    initialized: tokio::sync::watch::Sender<bool>,
}
impl RecordingSandbox {
    pub fn new(recorder: Recorder, trial: String, fixture: &str) -> Result<Self> {
        Self::with_state_observation(recorder, trial, fixture, true)
    }
    pub fn with_state_observation(
        recorder: Recorder,
        trial: String,
        fixture: &str,
        state_observable: bool,
    ) -> Result<Self> {
        Ok(Self {
            state_observable,
            sandbox: Sandbox::seeded(fixture)?,
            connection: recorder.connection_id(),
            recorder,
            trial,
            handshake: Mutex::new(None),
            events: Mutex::new(0),
            calls: Mutex::new(0),
            listed: Mutex::new(false),
            initialized: tokio::sync::watch::channel(false).0,
        })
    }
    fn append(&self, record: RecordKind) -> std::result::Result<(), ErrorData> {
        self.recorder
            .append(record)
            .map_err(|_| ErrorData::internal_error("trace write failed", None))
    }
    fn snapshot(&self, phase: Phase) -> std::result::Result<(), ErrorData> {
        if !self.state_observable {
            return Ok(());
        }
        let (snapshot, events) = self.sandbox.evidence();
        let mut cursor = self.events.lock().unwrap();
        for event in &events[*cursor..] {
            self.append(RecordKind::Event {
                trial_id: self.trial.clone(),
                event: event.clone(),
            })?;
        }
        *cursor = events.len();
        self.append(RecordKind::StateSnapshot {
            trial_id: self.trial.clone(),
            phase,
            snapshot,
            event_cursor: Some(events.len() as u64),
            failure: None,
        })
    }
}
impl ServerHandler for RecordingSandbox {
    // WHY: newer SDK revisions omit initialized, which this qualified profile requires.
    fn supported_protocol_versions(&self) -> std::borrow::Cow<'static, [ProtocolVersion]> {
        std::borrow::Cow::Borrowed(ProtocolVersion::known_up_to(&crate::PROTOCOL_REVISION))
    }

    fn get_info(&self) -> ServerConfig {
        self.sandbox.get_info()
    }
    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<InitializeResult, ErrorData> {
        let t_request = timestamp();
        context.peer.set_peer_info(request.clone());
        let result = self.negotiate_initialize(&request)?;
        let raw = serde_json::to_value(&result).unwrap();
        *self.handshake.lock().unwrap() = Some(RecordKind::Handshake {
            connection_id: self.connection.clone(),
            client_name: request.client_info.name.clone(),
            client_version: request.client_info.version.clone(),
            requested_version: request.protocol_version.to_string(),
            negotiated_version: result.protocol_version.to_string(),
            server_name: result.server_info.name.clone(),
            server_version: result.server_info.version.clone(),
            capability_keys: raw["capabilities"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect(),
            initialized_seen: true,
            t_request,
            t_result: timestamp().max(t_request + 1),
        });
        Ok(result)
    }
    async fn on_initialized(&self, _: NotificationContext<RoleServer>) {
        if let Some(record) = self.handshake.lock().unwrap().take() {
            // Notification handlers cannot return errors; abort rather than silently lose evidence.
            if self.append(record).is_err() {
                std::process::exit(1);
            }
            self.initialized.send_replace(true);
        }
    }
    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<ListToolsResult, ErrorData> {
        // rmcp may schedule notification and request handlers concurrently. Wait for the observed
        // notification record rather than letting tools/list overtake it in the evidence sequence.
        let mut initialized = self.initialized.subscribe();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            initialized.wait_for(|ready| *ready),
        )
        .await
        .map_err(|_| ErrorData::internal_error("incomplete handshake", None))?
        .map_err(|_| ErrorData::internal_error("handshake observer closed", None))?;
        let tools = self.sandbox.list_tools(request, context).await?;
        // The pinned 2025-06-18 handler strips the SDK's complete-result discriminator
        // before sending. Hash and retain that same wire shape for matched API/client evidence.
        let mut wire = ServerResult::ListToolsResult(tools.clone());
        wire.strip_result_type_for_legacy_peer();
        let response = serde_json::to_value(&wire).unwrap();
        self.append(RecordKind::ToolsList {
            trial_id: self.trial.clone(),
            connection_id: self.connection.clone(),
            tools: tools.tools.iter().map(|t| t.name.to_string()).collect(),
            digest: digest(&response),
            expected_digest: Some(digest(&response)),
            response: Some(response),
        })?;
        let first = {
            let mut listed = self.listed.lock().unwrap();
            let first = !*listed;
            *listed = true;
            first
        };
        if first {
            self.snapshot(Phase::Before)?;
        }
        self.snapshot(Phase::After)?;
        Ok(tools)
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<CallToolResponse, ErrorData> {
        let step = {
            let mut n = self.calls.lock().unwrap();
            *n += 1;
            format!("call-{n}")
        };
        let args = json!(request.arguments.clone().unwrap_or_default());
        self.append(RecordKind::Call {
            trial_id: self.trial.clone(),
            connection_id: self.connection.clone(),
            step_key: step.clone(),
            attempt: 1,
            tool: request.name.to_string(),
            args_digest: self.recorder.args_digest(&args),
            args,
        })?;
        let result = self.sandbox.call_tool(request, context).await?;
        let value = match &result {
            CallToolResponse::Complete(result) => serde_json::to_value(result).unwrap(),
            _ => {
                return Err(ErrorData::internal_error(
                    "unexpected sandbox response",
                    None,
                ));
            }
        };
        self.append(RecordKind::Result {
            trial_id: self.trial.clone(),
            step_key: step,
            attempt: 1,
            result: value,
        })?;
        self.snapshot(Phase::After)?;
        Ok(result)
    }
}
