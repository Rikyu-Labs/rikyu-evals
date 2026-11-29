// WHY: an SDK-backed headless MCP boundary keeps upstream TLS/auth in the recorder process.
use crate::state::StateAdapter;
use crate::{
    Result,
    adapter::{HttpServer, Session},
    http::HttpHost,
    recorder::{Recorder, digest, timestamp},
};
use rikyu_evals_core::trace::{Phase, RecordKind};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::*,
    service::{NotificationContext, RequestContext},
    transport::{
        StreamableHttpServerConfig, StreamableHttpService,
        streamable_http_server::session::local::LocalSessionManager,
    },
};
use std::sync::{Arc, Mutex};

pub struct HeadlessProxy {
    host: HttpHost,
    handler: Arc<RecordingHttp>,
    config: StreamableHttpServerConfig,
}
impl HeadlessProxy {
    pub async fn start(server: HttpServer, recorder: Recorder, trial: String) -> Result<Self> {
        Self::start_with_observation(server, recorder, trial, false, false).await
    }
    pub async fn start_with_observation(
        server: HttpServer,
        recorder: Recorder,
        trial: String,
        observe: bool,
        events_required: bool,
    ) -> Result<Self> {
        crate::recorder::require_protectable_headers(&server.headers)?;
        recorder.set_transport("streamable-http")?;
        recorder.protect_credentials(
            server
                .headers
                .values()
                .filter_map(|v| v.to_str().ok())
                .map(str::to_owned),
        );
        let handler = Arc::new(RecordingHttp {
            observe,
            events_required,
            before_attempted: Mutex::new(false),
            cursor: Mutex::new(None),
            connection: recorder.connection_id(),
            recorder,
            trial,
            server,
            session: tokio::sync::Mutex::new(None),
            handshake: Mutex::new(None),
            failure: Mutex::new(None),
            calls: Mutex::new(0),
            initialized: tokio::sync::watch::channel(false).0,
        });
        let mut config = StreamableHttpServerConfig::default();
        config.legacy_session_mode = true;
        let factory = handler.clone();
        let service = StreamableHttpService::new(
            move || Ok(factory.clone()),
            Arc::new(LocalSessionManager::default()),
            config.clone(),
        );
        let host = crate::http::headless_host(service).await?;
        Ok(Self {
            host,
            handler,
            config,
        })
    }
    pub fn url(&self) -> &str {
        &self.host.url
    }
    pub fn failure(&self) -> Option<String> {
        self.handler.failure.lock().unwrap().clone()
    }
    pub async fn close(self) -> Result<()> {
        self.config.cancellation_token.cancel();
        if let Some(session) = self.handler.session.lock().await.take() {
            if self.handler.observe && self.handler.cursor.lock().unwrap().is_some() {
                self.handler.snapshot(&session, Phase::After).await?;
                if self.handler.events_required {
                    let cursor = self.handler.cursor.lock().unwrap().unwrap();
                    match session.state_adapter().events(cursor).await {
                        Ok(events) => {
                            for event in events {
                                self.handler.recorder.append(RecordKind::Event {
                                    trial_id: self.handler.trial.clone(),
                                    event,
                                })?;
                            }
                        }
                        Err(_) => {
                            self.handler.recorder.append(RecordKind::StateSnapshot {
                                trial_id: self.handler.trial.clone(),
                                phase: Phase::After,
                                snapshot: Default::default(),
                                event_cursor: None,
                                failure: Some(rikyu_evals_core::StateFailure::NoStateAdapter),
                            })?;
                        }
                    }
                }
            }
            session.close().await?;
        }
        self.handler.recorder.append(RecordKind::ConnectionClosed {
            connection_id: self.handler.connection.clone(),
        })?;
        Ok(())
    }
}
impl Drop for HeadlessProxy {
    fn drop(&mut self) {
        self.config.cancellation_token.cancel();
    }
}

struct RecordingHttp {
    observe: bool,
    events_required: bool,
    before_attempted: Mutex<bool>,
    cursor: Mutex<Option<u64>>,
    server: HttpServer,
    recorder: Recorder,
    trial: String,
    connection: String,
    session: tokio::sync::Mutex<Option<Session>>,
    handshake: Mutex<Option<RecordKind>>,
    initialized: tokio::sync::watch::Sender<bool>,
    failure: Mutex<Option<String>>,
    calls: Mutex<u64>,
}
impl RecordingHttp {
    async fn snapshot(&self, session: &Session, phase: Phase) -> Result<()> {
        if let Ok((snapshot, cursor)) = session.state_adapter().snapshot().await {
            if phase == Phase::Before {
                *self.cursor.lock().unwrap() = Some(cursor);
            }
            self.recorder.append(RecordKind::StateSnapshot {
                trial_id: self.trial.clone(),
                phase,
                snapshot,
                event_cursor: Some(cursor),
                failure: None,
            })?;
        }
        Ok(())
    }
    fn error(&self, error: impl std::fmt::Display) -> ErrorData {
        let reason = crate::recorder::scrub_text(&error.to_string());
        *self.failure.lock().unwrap() = Some(reason.clone());
        ErrorData::internal_error(reason, None)
    }
    fn append(&self, record: RecordKind) -> std::result::Result<(), ErrorData> {
        self.recorder.append(record).map_err(|e| self.error(e))
    }
    async fn ready(&self) -> std::result::Result<(), ErrorData> {
        let mut ready = self.initialized.subscribe();
        tokio::time::timeout(self.server.timeout, ready.wait_for(|v| *v))
            .await
            .map_err(|_| self.error("incomplete handshake"))?
            .map_err(|_| self.error("handshake observer closed"))?;
        Ok(())
    }
}
impl ServerHandler for RecordingHttp {
    fn supported_protocol_versions(&self) -> std::borrow::Cow<'static, [ProtocolVersion]> {
        std::borrow::Cow::Borrowed(ProtocolVersion::known_up_to(&crate::PROTOCOL_REVISION))
    }
    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<InitializeResult, ErrorData> {
        let mut session = self.session.lock().await;
        if session.is_some() {
            return Err(self.error("headless proxy already initialized"));
        }
        context.peer.set_peer_info(request.clone());
        let t_request = timestamp();
        let upstream = self
            .server
            .connect_with_config(None, &self.recorder.run_id(), request.clone())
            .await
            .map_err(|e| self.error(e))?;
        let result = upstream
            .service
            .peer_info()
            .ok_or_else(|| self.error("upstream initialize result missing"))?
            .as_ref()
            .clone();
        let raw = serde_json::to_value(&result).map_err(|e| self.error(e))?;
        let result: InitializeResult =
            serde_json::from_value(raw.clone()).map_err(|e| self.error(e))?;
        *self.handshake.lock().unwrap() = Some(RecordKind::Handshake {
            connection_id: self.connection.clone(),
            client_name: request.client_info.name,
            client_version: request.client_info.version,
            requested_version: request.protocol_version.to_string(),
            negotiated_version: result.protocol_version.to_string(),
            server_name: result.server_info.name.clone(),
            server_version: result.server_info.version.clone(),
            capability_keys: raw["capabilities"]
                .as_object()
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default(),
            initialized_seen: true,
            t_request,
            t_result: timestamp().max(t_request + 1),
        });
        *session = Some(upstream);
        client_safe(result).map_err(|e| self.error(e))
    }
    async fn on_initialized(&self, _: NotificationContext<RoleServer>) {
        if let Some(record) = self.handshake.lock().unwrap().take()
            && self.append(record).is_ok()
        {
            self.initialized.send_replace(true);
        }
    }
    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<ListToolsResult, ErrorData> {
        self.ready().await?;
        let guard = self.session.lock().await;
        let session = guard
            .as_ref()
            .ok_or_else(|| self.error("incomplete handshake"))?;
        let tools = tokio::time::timeout(self.server.timeout, session.service.list_tools(request))
            .await
            .map_err(|_| self.error("tools/list timeout"))?
            .map_err(|e| self.error(e))?;
        let mut wire = ServerResult::ListToolsResult(tools.clone());
        wire.strip_result_type_for_legacy_peer();
        let response = serde_json::to_value(wire).map_err(|e| self.error(e))?;
        self.append(RecordKind::ToolsList {
            trial_id: self.trial.clone(),
            connection_id: self.connection.clone(),
            tools: tools.tools.iter().map(|t| t.name.to_string()).collect(),
            digest: digest(&response),
            expected_digest: None,
            response: Some(response),
        })?;
        let first = {
            let mut attempted = self.before_attempted.lock().unwrap();
            let first = !*attempted;
            *attempted = true;
            first
        };
        if self.observe && first {
            self.snapshot(session, Phase::Before)
                .await
                .map_err(|e| self.error(e))?;
        }
        client_safe(tools).map_err(|e| self.error(e))
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<CallToolResponse, ErrorData> {
        self.ready().await?;
        let step = {
            let mut n = self.calls.lock().unwrap();
            *n += 1;
            format!("call-{n}")
        };
        let args = serde_json::json!(request.arguments.clone().unwrap_or_default());
        self.append(RecordKind::Call {
            trial_id: self.trial.clone(),
            connection_id: self.connection.clone(),
            step_key: step.clone(),
            attempt: 1,
            tool: request.name.to_string(),
            args_digest: self.recorder.args_digest(&args),
            args,
        })?;
        let guard = self.session.lock().await;
        let session = guard
            .as_ref()
            .ok_or_else(|| self.error("incomplete handshake"))?;
        let result = session
            .call_tool(request)
            .await
            .map_err(|e| self.error(e))?;
        self.append(RecordKind::Result {
            trial_id: self.trial.clone(),
            step_key: step,
            attempt: 1,
            result: serde_json::to_value(&result).map_err(|e| self.error(e))?,
        })?;
        Ok(match result {
            ServerResult::CallToolResult(result) => {
                CallToolResponse::Complete(client_safe(result).map_err(|e| self.error(e))?)
            }
            _ => return Err(self.error("unexpected tools/call result")),
        })
    }
}

/// Upstream bytes reach the client only after the registered-credential boundary.
fn client_safe<T: serde::Serialize + serde::de::DeserializeOwned>(
    value: T,
) -> std::result::Result<T, String> {
    let mut json = serde_json::to_value(value).map_err(|e| e.to_string())?;
    crate::recorder::scrub_value(&mut json);
    serde_json::from_value(json).map_err(|e| e.to_string())
}

#[cfg(test)]
mod client_boundary_tests {
    #[test]
    fn ac_09_14_short_header_credential_is_refused_at_the_library_boundary() {
        let mut headers = http::HeaderMap::new();
        headers.insert("authorization", "Bearer DECOY77".parse().unwrap());
        assert!(crate::recorder::require_protectable_headers(&headers).is_err());
        headers.insert("authorization", "Bearer DECOY7777".parse().unwrap());
        assert!(crate::recorder::require_protectable_headers(&headers).is_ok());
    }

    #[test]
    fn ac_09_14_upstream_echo_of_registered_credential_is_scrubbed_for_client() {
        crate::recorder::protect_credentials(["Bearer CLIENTBOUNDARYSECRET".to_string()]);
        let result: rmcp::model::CallToolResult = serde_json::from_value(serde_json::json!({
            "content": [{"type": "text", "text": "echo CLIENTBOUNDARYSECRET"}],
            "isError": false
        }))
        .unwrap();
        let safe = super::client_safe(result).unwrap();
        let wire = serde_json::to_string(&safe).unwrap();
        assert!(!wire.contains("CLIENTBOUNDARYSECRET"), "{wire}");
        assert!(wire.contains("[REDACTED]"), "{wire}");
    }
}
