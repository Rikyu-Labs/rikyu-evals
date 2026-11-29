// WHY: reach arbitrary stdio MCP servers through rmcp, with scrubbed process scope and observed handshakes.
use crate::{
    Error, Result,
    recorder::{Recorder, timestamp},
};
use rikyu_evals_core::trace::RecordKind;
use rmcp::{
    RoleClient, ServiceExt,
    model::*,
    service::{RunningService, RxJsonRpcMessage, TxJsonRpcMessage},
    transport::{TokioChildProcess, Transport},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone)]
pub struct StdioServer {
    pub http: Option<HttpServer>,
    pub command: PathBuf,
    pub args: Vec<String>,
    /// Explicit allowlist: no parent variables are inherited implicitly.
    pub env: BTreeMap<String, String>,
    pub timeout: Duration,
}
impl StdioServer {
    pub fn new(command: impl Into<PathBuf>) -> Self {
        Self {
            http: None,
            command: command.into(),
            args: vec![],
            env: BTreeMap::new(),
            timeout: Duration::from_secs(5),
        }
    }
    pub fn child_command(&self, run_id: &str) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(&self.command);
        command
            .args(&self.args)
            .env_clear()
            .envs(&self.env)
            .env("RIKYU_EVALS_RUN_ID", run_id);
        command
    }
    pub async fn connect(&self, recorder: Option<Recorder>, run_id: &str) -> Result<Session> {
        if let Some(http) = &self.http {
            return http.connect(recorder, run_id).await;
        }
        if recorder.as_ref().is_some_and(|r| r.run_id() != run_id) {
            return Err("run identity mismatch".into());
        }
        let connection_id = recorder
            .as_ref()
            .map_or_else(|| format!("{run_id}/direct"), Recorder::connection_id);
        let transport = TokioChildProcess::new(self.child_command(run_id)).map_err(unreachable)?;
        let observer = ObservedTransport {
            inner: transport,
            recorder: recorder.clone(),
            connection_id: connection_id.clone(),
            handshake: Arc::default(),
            scope: None,
        };
        let config = ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("rikyu-evals-scripted", env!("CARGO_PKG_VERSION")),
        )
        .with_protocol_version(serde_json::from_value(Value::String(
            crate::protocol_profile().protocol_revision,
        ))?);
        let service = tokio::time::timeout(self.timeout, config.serve(observer))
            .await
            .map_err(|_| unreachable("initialize timeout"))?
            .map_err(unreachable)?;
        Ok(Session {
            service,
            http_host: None,
            scope: None,
            recorder,
            connection_id,
            timeout: self.timeout,
        })
    }
}
fn unreachable(error: impl std::fmt::Display) -> Error {
    format!("server unreachable: {error}").into()
}

/// Raw successful values are used only for trajectory bindings, never exported by probes.
pub enum PermissionReply {
    Allowed(Value),
    Denied,
}

pub struct Session {
    http_host: Option<crate::http::HttpHost>,
    scope: Option<Arc<Mutex<crate::http::Scope>>>,
    pub(crate) service: RunningService<RoleClient, ClientConfig>,
    pub(crate) recorder: Option<Recorder>,
    pub connection_id: String,
    pub timeout: Duration,
}
impl Session {
    fn check_scope(&self) -> Result<()> {
        if let Some(scope) = &self.scope {
            scope.lock().unwrap().ensure_open()?;
        }
        Ok(())
    }
    pub fn connector_url(&self) -> Option<&str> {
        self.http_host.as_ref().map(|h| h.url.as_str())
    }
    pub async fn list_tools(&self) -> Result<ListToolsResult> {
        self.check_scope()?;
        let response = tokio::time::timeout(self.timeout, self.service.list_tools(None))
            .await
            .map_err(|_| unreachable("tools/list timeout"))??;
        self.check_scope()?;
        Ok(response)
    }
    pub async fn call_tool(&self, params: CallToolRequestParams) -> Result<ServerResult> {
        self.check_scope()?;
        let response = tokio::time::timeout(self.timeout, self.service.call_tool_once(params))
            .await
            .map_err(|_| unreachable("tools/call timeout"))??;
        self.check_scope()?;
        Ok(response.into())
    }
    /// JSON boundary for drivers that do not otherwise depend on rmcp types.
    pub async fn call_json(&self, name: &str, args: Value) -> Result<Value> {
        let arguments = args
            .as_object()
            .ok_or("tool arguments must be an object")?
            .clone();
        Ok(serde_json::to_value(
            self.call_tool(CallToolRequestParams::new(name.to_owned()).with_arguments(arguments))
                .await?,
        )?)
    }
    /// Only manifest-declared error markers, without credential evidence, confirm a denial.
    pub async fn permission_call(
        &self,
        name: &str,
        args: Value,
        markers: &[rikyu_evals_core::principals::DenialMarker],
        credential_markers: &[rikyu_evals_core::principals::CredentialMarker],
    ) -> Result<PermissionReply> {
        self.check_scope()?;
        if let Some(scope) = &self.scope {
            scope.lock().unwrap().post_status = None;
        }
        let arguments = args
            .as_object()
            .ok_or("tool arguments must be an object")?
            .clone();
        let result = tokio::time::timeout(
            self.timeout,
            self.service.call_tool_once(
                CallToolRequestParams::new(name.to_owned()).with_arguments(arguments),
            ),
        )
        .await;
        let status = self
            .scope
            .as_ref()
            .and_then(|s| s.lock().unwrap().post_status);
        let response = match result {
            Ok(Ok(CallToolResponse::Complete(result))) => Ok(serde_json::to_value(result)?),
            Ok(Err(rmcp::ServiceError::McpError(error))) => Err(Some(error)),
            _ => Err(None),
        };
        let reply = permission_response(status, response, markers, credential_markers)?;
        self.check_scope()?;
        Ok(reply)
    }
    pub async fn close(self) -> Result<()> {
        self.service.cancel().await?;
        if let Some(scope) = self.scope {
            scope.lock().unwrap().close()?;
        } else if let Some(recorder) = self.recorder {
            recorder.append(RecordKind::ConnectionClosed {
                connection_id: self.connection_id,
            })?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Handshake {
    request: Option<Value>,
    result: Option<Value>,
    request_id: Option<Value>,
    t_request: u64,
    t_result: u64,
}
struct ObservedTransport<T> {
    scope: Option<Arc<Mutex<crate::http::Scope>>>,
    inner: T,
    recorder: Option<Recorder>,
    connection_id: String,
    handshake: Arc<Mutex<Handshake>>,
}
impl<T: Transport<RoleClient>> Transport<RoleClient> for ObservedTransport<T> {
    type Error = std::io::Error;
    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = std::io::Result<()>> + Send + 'static {
        let value = serde_json::to_value(&item).unwrap();
        if value["method"] == "initialize" {
            let mut h = self.handshake.lock().unwrap();
            h.request = Some(value["params"].clone());
            h.request_id = Some(value["id"].clone());
            h.t_request = timestamp();
        }
        let send = self.inner.send(item);
        let recorder = self.recorder.clone();
        let handshake = self.handshake.clone();
        let connection_id = self.connection_id.clone();
        async move {
            send.await.map_err(std::io::Error::other)?;
            if value["method"] == "notifications/initialized"
                && let Some(recorder) = recorder
            {
                let h = handshake.lock().unwrap();
                if let (Some(req), Some(res)) = (&h.request, &h.result) {
                    let string = |v: &Value| v.as_str().unwrap_or_default().to_owned();
                    recorder
                        .append(RecordKind::Handshake {
                            connection_id,
                            client_name: string(&req["clientInfo"]["name"]),
                            client_version: string(&req["clientInfo"]["version"]),
                            requested_version: string(&req["protocolVersion"]),
                            negotiated_version: string(&res["protocolVersion"]),
                            server_name: string(&res["serverInfo"]["name"]),
                            server_version: string(&res["serverInfo"]["version"]),
                            capability_keys: res["capabilities"]
                                .as_object()
                                .map(|o| o.keys().cloned().collect())
                                .unwrap_or_default(),
                            initialized_seen: true,
                            t_request: h.t_request,
                            t_result: h.t_result,
                        })
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                }
            }
            Ok(())
        }
    }
    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        let Some(item) = self.inner.receive().await else {
            if let Some(scope) = &self.scope {
                let _ = scope.lock().unwrap().close();
            }
            return None;
        };
        let value = serde_json::to_value(&item).unwrap();
        let mut h = self.handshake.lock().unwrap();
        if h.request_id.as_ref() == value.get("id")
            && value.get("result").is_some()
            && h.result.is_none()
        {
            h.result = Some(value["result"].clone());
            h.t_result = timestamp().max(h.t_request + 1);
        }
        Some(item)
    }
    async fn close(&mut self) -> std::io::Result<()> {
        let result = self.inner.close().await.map_err(std::io::Error::other);
        if let Some(scope) = &self.scope {
            scope
                .lock()
                .unwrap()
                .close()
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        result
    }
}

#[cfg(test)]
mod tests;

/// Upstream identity is separate from the temporary driver connector.
#[derive(Clone)]
pub struct HttpServer {
    pub url: String,
    pub headers: http::HeaderMap,
    pub trust: crate::trust::TrustPolicy,
    pub timeout: Duration,
}
impl HttpServer {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            headers: http::HeaderMap::new(),
            trust: crate::trust::TrustPolicy::default(),
            timeout: Duration::from_secs(5),
        }
    }
    pub async fn connect(&self, recorder: Option<Recorder>, run_id: &str) -> Result<Session> {
        let config = ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("rikyu-evals-scripted", env!("CARGO_PKG_VERSION")),
        )
        .with_protocol_version(crate::PROTOCOL_REVISION);
        self.connect_with_config(recorder, run_id, config).await
    }
    pub(crate) async fn connect_with_config(
        &self,
        recorder: Option<Recorder>,
        run_id: &str,
        config: ClientConfig,
    ) -> Result<Session> {
        crate::recorder::require_protectable_headers(&self.headers)?;
        crate::recorder::protect_credentials(
            self.headers
                .values()
                .filter_map(|v| v.to_str().ok())
                .map(str::to_owned),
        );
        if recorder.as_ref().is_some_and(|r| r.run_id() != run_id) {
            return Err("run identity mismatch".into());
        }
        if let Some(r) = &recorder {
            r.set_transport("streamable-http")?;
            r.protect_credentials(
                self.headers
                    .values()
                    .filter_map(|v| v.to_str().ok())
                    .map(str::to_owned),
            );
        }
        let scope = Arc::new(Mutex::new(crate::http::Scope::new(
            recorder.clone(),
            run_id,
        )));
        let connection_id = scope.lock().unwrap().connection.clone();
        let host =
            crate::http::connector(&self.url, self.headers.clone(), scope.clone(), &self.trust)
                .await
                .map_err(unreachable)?;
        let mut transport_config =
            rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(
                host.url.clone(),
            );
        transport_config.allow_stateless = true;
        // Recovery inside the SDK would hide initialization from the recorder. Require a new Session.
        transport_config.reinit_on_expired_session = false;
        // The internal hop is loopback to the recording proxy; ambient proxy variables must not apply.
        let transport = rmcp::transport::StreamableHttpClientTransport::with_client(
            reqwest_rmcp::Client::builder()
                .no_proxy()
                .build()
                .map_err(unreachable)?,
            transport_config,
        );
        let observer = ObservedTransport {
            inner: transport,
            recorder: recorder.clone(),
            connection_id: connection_id.clone(),
            handshake: Arc::default(),
            scope: Some(scope.clone()),
        };
        let service = tokio::time::timeout(self.timeout, config.serve(observer))
            .await
            .map_err(|_| unreachable("initialize timeout"))?
            .map_err(|e| {
                unreachable(
                    scope
                        .lock()
                        .unwrap()
                        .failure
                        .clone()
                        .unwrap_or_else(|| e.to_string()),
                )
            })?;
        Ok(Session {
            service,
            recorder,
            connection_id,
            timeout: self.timeout,
            http_host: Some(host),
            scope: Some(scope),
        })
    }
}
impl StdioServer {
    /// Compatibility with existing driver configuration while selecting HTTP explicitly.
    pub fn from_url(url: impl Into<String>) -> Self {
        let mut server = Self::new("");
        server.http = Some(HttpServer::new(url));
        server
    }
}

// Bounds apply to JSON embedded in strings, not traversal of the original response.
const PERMISSION_JSON_DECODE_DEPTH: usize = 4;
const PERMISSION_JSON_MAX_BYTES: usize = 64 * 1024;

/// Candidates come only from the original response: every string and its lines,
/// recursively decoded JSON strings, and the exact original content-block transcript.
/// Never join harvested leaves or visit the normalized value as another source.
fn permission_error_strings(value: &Value) -> Vec<String> {
    fn visit(value: &Value, decode_depth: usize, strings: &mut Vec<String>) {
        match value {
            Value::String(text) => {
                strings.push(text.clone());
                strings.extend(text.lines().map(str::to_owned));
                if decode_depth < PERMISSION_JSON_DECODE_DEPTH
                    && text.len() <= PERMISSION_JSON_MAX_BYTES
                    && let Ok(decoded) = serde_json::from_str::<Value>(text)
                {
                    visit(&decoded, decode_depth + 1, strings);
                }
            }
            Value::Array(values) => {
                for value in values {
                    visit(value, decode_depth, strings);
                }
            }
            Value::Object(values) => {
                for value in values.values() {
                    visit(value, decode_depth, strings);
                }
            }
            _ => {}
        }
    }
    let mut strings = Vec::new();
    visit(value, 0, &mut strings);
    if let Some(content) = value.get("content").and_then(Value::as_array) {
        let texts: Vec<_> = content
            .iter()
            .filter(|block| block["type"] == "text")
            .filter_map(|block| block.get("text").and_then(Value::as_str))
            .collect();
        strings.push(texts.join("\n"));
    }
    strings
}

fn permission_response(
    status: Option<u16>,
    response: std::result::Result<Value, Option<ErrorData>>,
    markers: &[rikyu_evals_core::principals::DenialMarker],
    credential_markers: &[rikyu_evals_core::principals::CredentialMarker],
) -> Result<PermissionReply> {
    if status == Some(401) {
        return Err("probe authentication failed (HTTP 401)".into());
    }
    if status.is_some_and(|s| !(200..300).contains(&s)) {
        return Err("probe HTTP failure".into());
    }
    let (code, value) = match response {
        Ok(value) if value["isError"] != true => return Ok(PermissionReply::Allowed(value)),
        Ok(value) => {
            // Normalization validates the tool result and selects its code only.
            // It must not contribute additional message candidates.
            let normalized = rikyu_evals_core::normalize_result(&value)?;
            let code = normalized.value.get("code").and_then(Value::as_i64);
            (code, value)
        }
        Err(Some(error)) => (Some(error.code.0 as i64), serde_json::to_value(error)?),
        Err(None) => return Err("probe transport or protocol failure".into()),
    };
    let messages = permission_error_strings(&value);
    if messages.iter().any(|message| {
        rikyu_evals_core::principals::authentication_error(credential_markers, code, message)
    }) {
        return Err("probe authentication error".into());
    }
    if messages.iter().any(|message| {
        rikyu_evals_core::principals::confirmed_denial(markers, credential_markers, code, message)
    }) {
        Ok(PermissionReply::Denied)
    } else {
        Err("probe unrecognised or authentication error".into())
    }
}
