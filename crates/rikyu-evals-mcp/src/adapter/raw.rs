// WHY: inspect wire JSON before rmcp can discard unknown response fields.
use super::{PermissionReply, permission_response};
use crate::Result;
use rikyu_evals_core::principals::{CredentialMarker, DenialMarker};
use rmcp::{
    RoleClient,
    service::{RxJsonRpcMessage, TxJsonRpcMessage},
    transport::{Transport, async_rw::AsyncRwTransport},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, ReadBuf};

const MAX_RAW_BYTES: usize = 1024 * 1024;

struct State {
    markers: Vec<DenialMarker>,
    credentials: Vec<CredentialMarker>,
    reply: Option<std::result::Result<PermissionReply, String>>,
}

#[derive(Clone)]
pub(super) struct Inspection(Arc<Mutex<State>>);
impl Inspection {
    pub fn new(markers: &[DenialMarker], credentials: &[CredentialMarker]) -> Self {
        Self(Arc::new(Mutex::new(State {
            markers: markers.to_vec(),
            credentials: credentials.to_vec(),
            reply: None,
        })))
    }
    pub fn take(&self) -> Result<PermissionReply> {
        self.0
            .lock()
            .unwrap()
            .reply
            .take()
            .ok_or("probe raw response inspection missing")?
            .map_err(Into::into)
    }
}

#[derive(Clone, Default)]
pub(crate) struct Inspector(Arc<Mutex<BTreeMap<String, Weak<Mutex<State>>>>>);
impl Inspector {
    pub(super) fn register(&self, id: Value, inspection: &Inspection) {
        let mut pending = self.0.lock().unwrap();
        pending.retain(|_, state| state.strong_count() > 0);
        pending.insert(id.to_string(), Arc::downgrade(&inspection.0));
    }
    fn fail(&self) {
        for state in self.0.lock().unwrap().values().filter_map(Weak::upgrade) {
            state.lock().unwrap().reply =
                Some(Err("probe raw response inspection incomplete".into()));
        }
    }
    fn inspect(&self, bytes: &[u8]) -> bool {
        // Reject duplicate members before Value maps or SDK types can erase them.
        let Ok(wire) = super::json::from_slice(bytes) else {
            return false;
        };
        let Some(id) = wire.get("id") else {
            return true;
        };
        let Some(state) = self
            .0
            .lock()
            .unwrap()
            .get(&id.to_string())
            .and_then(Weak::upgrade)
        else {
            return true;
        };
        let mut state = state.lock().unwrap();
        if state.reply.is_some() {
            return true;
        }
        state.reply = Some(
            permission_response(&wire, &state.markers, &state.credentials)
                .map_err(|e| e.to_string()),
        );
        true
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Framing {
    Json,
    Stdio,
    Sse,
}

/// A bounded, observation-only tap. Bytes are forwarded unchanged after inspection.
/// Unsupported/malformed framing cannot create a captured Denied reply.
pub(crate) struct WireTap {
    inspector: Inspector,
    framing: Framing,
    line: Vec<u8>,
    data: Vec<u8>,
    event: Vec<u8>,
    seen_fields: u8,
    uncertain: bool,
    size: usize,
    overflow: bool,
}
impl WireTap {
    pub fn new(inspector: Inspector, framing: Framing) -> Self {
        Self {
            inspector,
            framing,
            line: Vec::new(),
            data: Vec::new(),
            event: Vec::new(),
            seen_fields: 0,
            uncertain: false,
            size: 0,
            overflow: false,
        }
    }
    pub fn feed(&mut self, bytes: &[u8]) {
        if matches!(self.framing, Framing::Json) {
            if self.overflow {
                return;
            }
            if self.line.len().saturating_add(bytes.len()) > MAX_RAW_BYTES {
                self.inspector.fail();
                self.line.clear();
                self.overflow = true;
                return;
            }
            self.line.extend_from_slice(bytes);
            self.inspector.inspect(&self.line);
            return;
        }
        for &byte in bytes {
            if byte == b'\n' {
                if self.line.last() == Some(&b'\r') {
                    self.line.pop();
                }
                self.finish_line();
                self.line.clear();
            } else {
                // Only LF/CRLF framing is accepted here. A bare CR can change
                // the SDK's SSE event boundaries, so uncertainty fails closed.
                if self.line.last() == Some(&b'\r') {
                    self.inspector.fail();
                    self.uncertain = true;
                }
                self.size += 1;
                if self.size > MAX_RAW_BYTES {
                    self.inspector.fail();
                    self.line.clear();
                    self.data.clear();
                    self.overflow = true;
                }
                if !self.overflow {
                    self.line.push(byte);
                }
            }
        }
    }
    fn finish_line(&mut self) {
        match self.framing {
            Framing::Stdio => {
                if !self.overflow && !self.inspector.inspect(&self.line) {
                    self.inspector.fail();
                }
                self.size = 0;
                self.overflow = false;
            }
            Framing::Sse => {
                if std::str::from_utf8(&self.line).is_err() {
                    self.uncertain = true;
                }
                if self.line.is_empty() {
                    if self.uncertain
                        || self.overflow
                        || (!self.data.is_empty()
                            && matches!(self.event.as_slice(), b"" | b"message")
                            && !self.inspector.inspect(&self.data))
                    {
                        self.inspector.fail();
                    }
                    self.data.clear();
                    self.event.clear();
                    self.seen_fields = 0;
                    self.size = 0;
                    self.overflow = false;
                } else if let Some(data) = self.line.strip_prefix(b"data:") {
                    if !self.data.is_empty() {
                        self.data.push(b'\n');
                    }
                    self.data
                        .extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
                } else if let Some(event) = self.line.strip_prefix(b"event:") {
                    self.uncertain |= self.seen_fields & 1 != 0;
                    self.seen_fields |= 1;
                    self.event = event.strip_prefix(b" ").unwrap_or(event).to_vec();
                } else if self.line.starts_with(b"id:") {
                    self.uncertain |= self.seen_fields & 2 != 0;
                    self.seen_fields |= 2;
                } else if let Some(retry) = self.line.strip_prefix(b"retry:") {
                    self.uncertain |= self.seen_fields & 4 != 0
                        || std::str::from_utf8(retry)
                            .ok()
                            .and_then(|s| s.trim_ascii().parse::<u64>().ok())
                            .is_none();
                    self.seen_fields |= 4;
                } else if !self.line.starts_with(b":") {
                    // Unsupported SSE framing (including BOM-prefixed fields)
                    // must never supply evidence the SDK might ignore.
                    self.uncertain = true;
                }
            }
            Framing::Json => unreachable!(),
        }
    }
}

struct InspectedRead<R> {
    inner: R,
    tap: WireTap,
}
impl<R: AsyncRead + Unpin> AsyncRead for InspectedRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let start = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                self.tap.feed(&buf.filled()[start..]);
                Poll::Ready(Ok(()))
            }
            result => result,
        }
    }
}

pub(super) struct ChildTransport {
    inner: AsyncRwTransport<
        RoleClient,
        InspectedRead<tokio::process::ChildStdout>,
        tokio::process::ChildStdin,
    >,
    child: tokio::process::Child,
}
impl ChildTransport {
    pub fn spawn(
        mut command: tokio::process::Command,
        inspector: Inspector,
    ) -> std::io::Result<Self> {
        let mut child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("missing child stdout"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("missing child stdin"))?;
        Ok(Self {
            inner: AsyncRwTransport::new(
                InspectedRead {
                    inner: stdout,
                    tap: WireTap::new(inspector, Framing::Stdio),
                },
                stdin,
            ),
            child,
        })
    }
}
impl Transport<RoleClient> for ChildTransport {
    type Error = std::io::Error;
    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = std::io::Result<()>> + Send + 'static {
        self.inner.send(item)
    }
    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        self.inner.receive().await
    }
    async fn close(&mut self) -> std::io::Result<()> {
        self.inner.close().await?;
        match tokio::time::timeout(std::time::Duration::from_secs(3), self.child.wait()).await {
            Ok(result) => {
                result?;
            }
            Err(_) => self.child.kill().await?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{ObservedTransport, Session};
    use rikyu_evals_core::principals::{Observation, Permission, assess};
    use rmcp::{ServiceExt, model::*};
    use serde_json::json;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    fn markers() -> [DenialMarker; 1] {
        [DenialMarker {
            code: Some(-32001),
            message_regex: "(?i)^permission denied(?:$|:)".into(),
            data_shape: None,
            structured_content_shape: None,
        }]
    }
    fn observation(reply: Result<PermissionReply>) -> Observation {
        match reply {
            Ok(PermissionReply::Denied) => Observation::Denied,
            Ok(PermissionReply::Allowed(_)) => Observation::Allowed,
            Err(_) => Observation::Invalid,
        }
    }
    fn review1_to5_and8_inputs() -> Vec<(&'static str, String, Observation)> {
        let mut inputs = Vec::new();
        let rpc = |error: Value| format!("\"error\":{error}");
        let tool = |content: Value, structured: Value| {
            format!(
                "\"result\":{}",
                json!({
                    "isError":true, "content":content, "structuredContent":structured
                })
            )
        };
        let structured = json!({"code":-32001,"message":"permission denied"});
        for (name, message) in [
            ("review1 expired RPC credentials", "credentials expired"),
            ("review1 invalid RPC credentials", "invalid credentials"),
            (
                "review1 ambiguous RPC failure",
                "business validation failed",
            ),
            (
                "review2 compound invalid access token",
                "permission denied: invalid access token",
            ),
            (
                "review2 compound expired bearer token",
                "permission denied: expired bearer token",
            ),
        ] {
            inputs.push((
                name,
                rpc(json!({"code":-32001,"message":message})),
                Observation::Invalid,
            ));
            inputs.push((
                name,
                tool(
                    json!([{"type":"text","text":message}]),
                    json!({"code":-32001,"message":message}),
                ),
                Observation::Invalid,
            ));
        }
        inputs.push((
            "review3 separate anchored credential block",
            tool(
                json!([
                    {"type":"text","text":"permission denied"},
                    {"type":"text","text":"IDENTITY_STALE"}
                ]),
                structured.clone(),
            ),
            Observation::Invalid,
        ));
        for (name, data) in [
            ("review4 anchored data string", json!("IDENTITY_STALE")),
            ("review4 escaped newline", json!("\nunauthenticated")),
        ] {
            inputs.push((
                name,
                rpc(json!({"code":-32001,"message":"permission denied","data":data})),
                Observation::Invalid,
            ));
        }
        for (name, text) in [
            (
                "review5 embedded anchored credential",
                r#"{"reason":"IDENTITY_STALE"}"#,
            ),
            (
                "review5 embedded escaped newline",
                r#"{"reason":"\nunauthenticated"}"#,
            ),
            ("review5 formerly safe JSON control", r#"{"reason":"safe"}"#),
        ] {
            inputs.push((
                name,
                tool(json!([{"type":"text","text":text}]), structured.clone()),
                Observation::Invalid,
            ));
        }
        inputs.push((
            "review5 original joined transcript with nested text",
            tool(
                json!([
                    {"type":"text","text":"IDENTITY"}, {"type":"text","text":"STALE"}
                ]),
                json!({"code":-32001,"message":"permission denied",
            "detail":{"type":"text","text":"permission denied"}}),
            ),
            Observation::Invalid,
        ));
        inputs.push((
            "review8 envelope auth evidence",
            format!(
                "{},\"auth\":{}",
                rpc(structured.clone()),
                json!({"authenticated":false,"reason":"invalid token"})
            ),
            Observation::Invalid,
        ));
        inputs.push(("review8 envelope embedded duplicate evidence",
            r#""error":{"code":-32001,"message":"permission denied"},"details":"{\"reason\":\"invalid \\u0074oken\",\"reason\":\"safe\"}""#.into(), Observation::Invalid));
        for (name, data) in [
            ("review8 structured JWT", json!({"jwt":"revoked"})),
            ("review8 embedded JWT", json!(r#"{"jwt":"re\u0076oked"}"#)),
        ] {
            inputs.push((
                name,
                rpc(json!({"code":-32001,"message":"permission denied","data":data})),
                Observation::Invalid,
            ));
        }
        inputs
    }

    fn review_inputs() -> Vec<(&'static str, String, Observation)> {
        review1_to5_and8_inputs()
            .into_iter()
            .chain(review6_inputs())
            .chain(review7_inputs())
            .collect()
    }

    fn review6_inputs() -> Vec<(&'static str, String, Observation)> {
        // Review 6 findings 1, 3 and 4, verbatim JSON inputs. Finding 2 uses
        // the exact Python recipe below in the same tool-result wrapper.
        let transcript = r#"{
     "isError": true,
     "structuredContent": {"code": -32001, "message": "permission denied"},
     "content": [
       {"type": "text", "text": "{\"reason\":"},
       {"type": "text", "text": "\"invalid \\u0074oken\"}"}
     ]
   }"#;
        let structured = r#"{
     "code": -32001,
     "message": "permission denied",
     "data": {
       "http_status": 401,
       "unauthenticated": true
     }
   }"#;
        let unknown = r#"{
     "isError": true,
     "structuredContent": {"code": -32001, "message": "permission denied"},
     "content": [],
     "reason": "invalid token"
   }"#;
        // inner = r'{"reason":"invalid \u0074oken"}'
        // text = " " * 65536 + inner  # 65,567 UTF-8 bytes
        // or: text = inner; for _ in range(4): text = json.dumps(text)
        let inner = r#"{"reason":"invalid \u0074oken"}"#;
        let oversized = format!("{}{inner}", " ".repeat(65536));
        assert_eq!(oversized.len(), 65567);
        let mut deep = inner.to_owned();
        for _ in 0..4 {
            deep = serde_json::to_string(&deep).unwrap();
        }
        let tool = |text| {
            json!({
                "isError": true,
                "structuredContent": {"code": -32001, "message": "permission denied"},
                "content": [{"type": "text", "text": text}]
            })
        };
        vec![
            (
                "finding 1 decoded transcript",
                format!("\"result\":{transcript}"),
                Observation::Invalid,
            ),
            (
                "finding 2 byte limit",
                format!("\"result\":{}", tool(oversized)),
                Observation::Invalid,
            ),
            (
                "finding 2 decode depth",
                format!("\"result\":{}", tool(deep)),
                Observation::Invalid,
            ),
            (
                "finding 3 structured authentication",
                format!("\"error\":{structured}"),
                Observation::Invalid,
            ),
            (
                "finding 4 unknown wire field",
                format!("\"result\":{unknown}"),
                Observation::Invalid,
            ),
            (
                "plain denial control",
                r#""result":{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied"},"content":[{"type":"text","text":"permission denied"}]}"#.into(),
                Observation::Denied,
            ),
        ]
    }

    fn review7_inputs() -> Vec<(&'static str, String, Observation)> {
        vec![
            (
                "review7 duplicate members (raw)",
                r#""error":{"code":-32001,"message":"permission denied","data":{"reason":"invalid token","reason":"safe"}}"#.into(),
                Observation::Invalid,
            ),
            (
                "review7 duplicate members (embedded)",
                r#""error":{"code":-32001,"message":"permission denied","data":"{\"reason\":\"invalid \\u0074oken\",\"reason\":\"safe\"}"}"#.into(),
                Observation::Invalid,
            ),
            (
                "review7 false credential flags (raw)",
                r#""error":{"code":-32001,"message":"permission denied","data":{"authenticated":false,"credentials_valid":false}}"#.into(),
                Observation::Invalid,
            ),
            (
                "review7 false credential flags (embedded)",
                r#""error":{"code":-32001,"message":"permission denied","data":"{\"authenticated\":false,\"credentials_valid\":false}"}"#.into(),
                Observation::Invalid,
            ),
            (
                "review7 plain denial control",
                r#""error":{"code":-32001,"message":"permission denied"}"#.into(),
                Observation::Denied,
            ),
            (
                "duplicate members outside the error, nested in an array",
                r#""extra":[{"safe":1,"safe":2}],"error":{"code":-32001,"message":"permission denied"}"#.into(),
                Observation::Invalid,
            ),
            (
                "equivalent escaped duplicate keys (embedded)",
                r#""error":{"code":-32001,"message":"permission denied","data":"[{\"safe\":1,\"s\\u0061fe\":2}]"}"#.into(),
                Observation::Invalid,
            ),
        ]
    }

    #[test]
    fn permission_review_raw_json_sse_and_stdio_regressions() {
        for (name, body, expected) in review_inputs() {
            // Keep the review JSON bytes verbatim inside the RPC envelope.
            let bytes = format!(r#"{{"jsonrpc":"2.0","id":7,{body}}}"#).into_bytes();
            for framing in [Framing::Json, Framing::Sse, Framing::Stdio] {
                let inspector = Inspector::default();
                let inspection = Inspection::new(&markers(), &[]);
                inspector.register(json!(7), &inspection);
                let framed = match framing {
                    Framing::Json => bytes.clone(),
                    Framing::Stdio => {
                        // Fixture newlines are outside strings. Preserve duplicate
                        // members rather than round-tripping through Value maps.
                        let mut line: Vec<_> = bytes
                            .iter()
                            .copied()
                            .filter(|b| !matches!(b, b'\r' | b'\n'))
                            .collect();
                        line.push(b'\n');
                        line
                    }
                    Framing::Sse => {
                        let mut event = b"event: message\r\n".to_vec();
                        for line in bytes.split(|b| *b == b'\n') {
                            event.extend_from_slice(b"data: ");
                            event.extend_from_slice(line);
                            event.extend_from_slice(b"\r\n");
                        }
                        event.extend_from_slice(b"\r\n");
                        event
                    }
                };
                let mut tap = WireTap::new(inspector, framing);
                // Exercise framing/UTF-8/escape boundaries across many body frames.
                for chunk in framed.chunks(17) {
                    tap.feed(chunk);
                }
                let observed = observation(inspection.take());
                assert_eq!(observed, expected, "{name}");
                assert_eq!(
                    assess(Permission::Deny, &[observed]).0,
                    if expected == Observation::Denied {
                        rikyu_evals_core::Outcome::Pass
                    } else {
                        rikyu_evals_core::Outcome::Invalid
                    },
                    "{name}"
                );
                // Only AFTER raw inspection do we pass the same bytes to rmcp.
                let sdk: ServerJsonRpcMessage = serde_json::from_slice(&bytes).unwrap();
                if name == "finding 4 unknown wire field" {
                    assert!(
                        serde_json::to_value(sdk).unwrap()["result"]
                            .get("reason")
                            .is_none()
                    );
                }
            }
        }
    }

    /// Drive the production permission_call and SDK over memory pipes, without sockets.
    async fn memory_session(reply: String, inspect_raw: bool) -> Session {
        let (client, server) = tokio::io::duplex(128 * 1024);
        let (read, mut write) = tokio::io::split(server);
        tokio::spawn(async move {
            let mut lines = BufReader::new(read).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                let request: Value = serde_json::from_str(&line).unwrap();
                let response = match request["method"].as_str() {
                    Some("initialize") => format!(
                        "\"result\":{}",
                        json!({
                            "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                            "serverInfo": {"name": "fixture", "version": "1"}
                        })
                    ),
                    Some("tools/call") => reply.clone(),
                    _ => continue,
                };
                let response = format!(r#"{{"jsonrpc":"2.0","id":{},{response}}}"#, request["id"]);
                write
                    .write_all(response.replace(['\r', '\n'], "").as_bytes())
                    .await
                    .unwrap();
                write.write_all(b"\n").await.unwrap();
            }
        });
        let inspector = Inspector::default();
        let (read, write) = tokio::io::split(client);
        let reader_inspector = if inspect_raw {
            inspector.clone()
        } else {
            Inspector::default()
        };
        let transport = AsyncRwTransport::new(
            InspectedRead {
                inner: read,
                tap: WireTap::new(reader_inspector, Framing::Stdio),
            },
            write,
        );
        let observer = ObservedTransport {
            inner: transport,
            inspection: inspector,
            recorder: None,
            connection_id: "memory/direct".into(),
            handshake: Arc::default(),
            scope: None,
        };
        let service = ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("fixture", "1"),
        )
        .serve(observer)
        .await
        .unwrap();
        Session {
            service,
            http_host: None,
            scope: None,
            recorder: None,
            connection_id: "memory/direct".into(),
            timeout: Duration::from_secs(2),
        }
    }

    #[tokio::test]
    async fn permission_review_production_call_uses_raw_inspection() {
        for (name, reply, expected) in review_inputs() {
            let session = memory_session(reply, true).await;
            assert_eq!(
                observation(
                    session
                        .permission_call("fixture", json!({}), &markers(), &[])
                        .await
                ),
                expected,
                "{name}"
            );
            session.close().await.unwrap();
        }
        // A perfectly valid SDK denial cannot pass without original-byte inspection.
        let reply = json!({"result": {"isError": true, "content": [{"type":"text","text":"permission denied"}],
            "structuredContent": {"code": -32001, "message": "permission denied"}}});
        let session = memory_session(format!("\"result\":{}", reply["result"]), false).await;
        assert_eq!(
            observation(
                session
                    .permission_call("fixture", json!({}), &markers(), &[])
                    .await
            ),
            Observation::Invalid
        );
        session.close().await.unwrap();
    }

    fn allowed_shapes() -> Vec<Value> {
        vec![
            json!({"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"permission denied"}}),
            json!({"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"permission denied","data":{"reason":"role","status":403}}}),
            json!({"jsonrpc":"2.0","id":7,"result":{"isError":true,"content":[{"type":"text","text":"permission denied"}]}}),
            json!({"jsonrpc":"2.0","id":7,"result":{"isError":true,"content":[{"type":"text","text":"permission denied"}],"structuredContent":{"code":-32001,"message":"permission denied"}}}),
        ]
    }
    fn declared_markers() -> Vec<DenialMarker> {
        rikyu_evals_core::principals::Principals::load(
            r#"
schema_version: '1.0'
principals: []
denial_markers:
  - code: -32001
    message_regex: '(?i)^permission denied(?:$|:)'
    data_shape:
      reason: 'role'
      status: '403'
"#,
        )
        .unwrap()
        .denial_markers
    }
    fn inspect_json(wire: &[u8], markers: &[DenialMarker]) -> Result<PermissionReply> {
        let inspector = Inspector::default();
        let inspection = Inspection::new(markers, &[]);
        inspector.register(json!(7), &inspection);
        let mut tap = WireTap::new(inspector, Framing::Json);
        tap.feed(wire);
        inspection.take()
    }

    fn structured_denial_markers() -> Vec<DenialMarker> {
        rikyu_evals_core::principals::Principals::load(
            r#"
schema_version: '1.0'
principals: []
denial_markers:
  - code: -32001
    message_regex: '^permission denied$'
    structured_content_shape:
      code: '^-3200[12]$'
      status: '403'
      message_local: '^role lacks permission$'
"#,
        )
        .unwrap()
        .denial_markers
    }

    #[tokio::test]
    async fn permission_tool_error_accepts_declared_structured_content() {
        let result = json!({"isError":true,"content":[{"type":"text","text":"permission denied"}],
            "structuredContent":{"status":403,"code":-32001,"message_local":"role lacks permission"}});
        let session = memory_session(format!("\"result\":{result}"), true).await;
        assert_eq!(
            observation(
                session
                    .permission_call("fixture", json!({}), &structured_denial_markers(), &[])
                    .await
            ),
            Observation::Denied
        );
        session.close().await.unwrap();
    }

    #[test]
    fn permission_rpc_error_cannot_match_a_tool_shape_marker() {
        let mut declared = structured_denial_markers();
        declared[0].code = None;
        for code in [401, -32001] {
            let wire = json!({"jsonrpc":"2.0","id":7,"error":{
                "code":code,"message":"permission denied"
            }});
            let bytes = serde_json::to_vec(&wire).unwrap();
            let observed = observation(inspect_json(&bytes, &declared));
            assert_eq!(observed, Observation::Invalid, "RPC error code {code}");
            assert_eq!(
                assess(Permission::Deny, &[observed]),
                (rikyu_evals_core::Outcome::Invalid, "permission_unavailable")
            );
        }
    }

    #[test]
    fn permission_tool_error_rejects_nonmatching_structured_content() {
        let mut wire = json!({"jsonrpc":"2.0","id":7,"result":{"isError":true,
            "content":[{"type":"text","text":"permission denied"}],
            "structuredContent":{"status":403,"code":-32001,"message_local":"role lacks permission"}}});
        let declared = structured_denial_markers();
        let inspect = |wire: &Value, markers: &[DenialMarker]| {
            observation(inspect_json(&serde_json::to_vec(wire).unwrap(), markers))
        };
        assert_eq!(inspect(&wire, &declared_markers()), Observation::Invalid);
        let mut mixed = structured_denial_markers();
        mixed[0].message_regex = "^forbidden$".into();
        mixed.extend(declared_markers());
        assert_eq!(inspect(&wire, &mixed), Observation::Invalid);
        let mut no_code = structured_denial_markers();
        no_code[0].code = None;
        wire["result"]["structuredContent"]["code"] = json!("-32001");
        assert_eq!(inspect(&wire, &no_code), Observation::Denied);
        assert_eq!(inspect(&wire, &declared), Observation::Invalid);

        for structured in [
            json!({"status":403,"code":-32001,"message_local":"role lacks permission","extra":0}),
            json!({"status":403,"code":-32001}),
            json!({"status":403,"code":-32001,"message":"role lacks permission"}),
            json!({"status":401,"code":-32001,"message_local":"role lacks permission"}),
            json!({"status":403,"code":-32001,"message_local":"credentials expired"}),
            json!({"status":1403,"code":-32001,"message_local":"role lacks permission"}),
            json!({"status":403,"code":-32002,"message_local":"role lacks permission"}),
            json!({"status":true,"code":-32001,"message_local":"role lacks permission"}),
            json!({"status":null,"code":-32001,"message_local":"role lacks permission"}),
            json!({"status":[403],"code":-32001,"message_local":"role lacks permission"}),
            json!({"status":{"value":403},"code":-32001,"message_local":"role lacks permission"}),
            Value::Null,
        ] {
            wire["result"]["structuredContent"] = structured;
            assert_eq!(inspect(&wire, &declared), Observation::Invalid, "{wire}");
        }
        wire["result"]
            .as_object_mut()
            .unwrap()
            .remove("structuredContent");
        assert_eq!(inspect(&wire, &declared), Observation::Invalid);
        assert_eq!(inspect(&wire, &declared_markers()), Observation::Denied);

        let duplicate = br#"{"jsonrpc":"2.0","id":7,"result":{"isError":true,"content":[{"type":"text","text":"permission denied"}],"structuredContent":{"status":401,"st\u0061tus":403,"code":-32001,"message_local":"role lacks permission"}}}"#;
        assert_eq!(
            observation(inspect_json(duplicate, &declared)),
            Observation::Invalid
        );
    }

    #[test]
    fn permission_allowlist_accepts_only_exact_shapes_and_full_matches() {
        let declared = declared_markers();
        for wire in allowed_shapes() {
            assert_eq!(
                observation(inspect_json(&serde_json::to_vec(&wire).unwrap(), &declared)),
                Observation::Denied
            );
            // Add one harmless key to every object, at every location. Shape,
            // rather than a credential term, must reject each mutation.
            fn paths(value: &Value, prefix: String, output: &mut Vec<String>) {
                match value {
                    Value::Object(object) => {
                        output.push(prefix.clone());
                        for (key, value) in object {
                            paths(value, format!("{prefix}/{key}"), output);
                        }
                    }
                    Value::Array(array) => {
                        for (i, value) in array.iter().enumerate() {
                            paths(value, format!("{prefix}/{i}"), output);
                        }
                    }
                    _ => {}
                }
            }
            let mut objects = Vec::new();
            paths(&wire, String::new(), &mut objects);
            for path in objects {
                let mut extra = wire.clone();
                extra
                    .pointer_mut(&path)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .insert("extra".into(), json!("safe"));
                assert_eq!(
                    observation(inspect_json(
                        &serde_json::to_vec(&extra).unwrap(),
                        &declared
                    )),
                    Observation::Invalid,
                    "extra key at {path}: {extra}"
                );
            }
        }
        for data in [
            Value::Null,
            json!({}),
            json!({"reason":"role"}),
            json!({"reason":"role","status":403,"extra":0}),
            json!({"reason":"role suffix","status":403}),
            json!({"reason":"role","status":1403}),
            json!({"reason":["role"],"status":403}),
            json!({"reason":{"value":"role"},"status":403}),
            json!({"reason":"role","status":true}),
            json!({"reason":"role","status":null}),
            json!(r#"{"reason":"role","status":403}"#),
        ] {
            let wire = json!({"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"permission denied","data":data}});
            assert_eq!(
                observation(inspect_json(&serde_json::to_vec(&wire).unwrap(), &declared)),
                Observation::Invalid,
                "{wire}"
            );
        }
        for wire in allowed_shapes().into_iter().skip(1).take(1) {
            assert_eq!(
                observation(inspect_json(
                    &serde_json::to_vec(&wire).unwrap(),
                    &markers()
                )),
                Observation::Invalid,
                "undeclared data"
            );
        }
        // Regexes are full matches even when the manifest uses an unanchored pattern.
        let broad = rikyu_evals_core::principals::Principals::load("schema_version: '1.0'\nprincipals: []\ndenial_markers: [{code: -32001, message_regex: 'permission denied'}]").unwrap();
        for message in [
            "permission denied: invalid token",
            "prefix permission denied",
            "permission denied\n",
            "permission denied\npermission denied",
        ] {
            for mut wire in allowed_shapes() {
                let pointer = if wire.get("error").is_some() {
                    "/error/message"
                } else {
                    "/result/content/0/text"
                };
                *wire.pointer_mut(pointer).unwrap() = json!(message);
                assert_eq!(
                    observation(inspect_json(
                        &serde_json::to_vec(&wire).unwrap(),
                        &broad.denial_markers
                    )),
                    Observation::Invalid,
                    "{wire}"
                );
            }
        }
        for wire in [
            r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"permission denied","message":"permission denied"}}"#,
            r#"{"jsonrpc":"2.0","id":7,"id":7,"error":{"code":-32001,"message":"permission denied"}}"#,
            r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"permission denied","data":{"reason":"role","re\u0061son":"role","status":403}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"result":{"isError":true,"content":[{"type":"text","text":"permission denied","text":"permission denied"}]}}"#,
        ] {
            assert_eq!(
                observation(inspect_json(wire.as_bytes(), &declared)),
                Observation::Invalid,
                "{wire}"
            );
        }
    }

    #[test]
    fn permission_allowlist_rejects_malformed_shapes_and_mixed_markers() {
        let manifest = rikyu_evals_core::principals::Principals::load(
            r#"
schema_version: '1.0'
principals: []
denial_markers:
  - code: -32001
    message_regex: 'permission denied'
  - code: -32002
    message_regex: 'forbidden'
    data_shape: {reason: 'role'}
"#,
        )
        .unwrap();
        for wire in allowed_shapes() {
            assert_eq!(
                observation(inspect_json(&serde_json::to_vec(&wire).unwrap(), &[])),
                Observation::Invalid
            );
        }
        for error in [
            json!({"code":-32002,"message":"permission denied"}),
            json!({"code":"-32001","message":"permission denied"}),
            json!({"code":-32001.0,"message":"permission denied"}),
            json!({"code":-32001,"message":null}),
            json!({"message":"permission denied"}),
            json!({"code":-32001}),
            // The data declaration belongs to a different marker.
            json!({"code":-32001,"message":"permission denied","data":{"reason":"role"}}),
        ] {
            let wire = json!({"jsonrpc":"2.0","id":7,"error":error});
            assert_eq!(
                observation(inspect_json(
                    &serde_json::to_vec(&wire).unwrap(),
                    &manifest.denial_markers
                )),
                Observation::Invalid,
                "{wire}"
            );
        }
        for result in [
            json!({"isError":true,"content":[]}),
            json!({"isError":true,"content":[{"type":"text","text":"permission denied"},{"type":"text","text":"permission denied"}]}),
            json!({"isError":true,"content":[{"type":"image","text":"permission denied"}]}),
            json!({"isError":true,"content":[{"type":"text","text":null}]}),
            json!({"isError":true,"content":[{"text":"permission denied"}]}),
            json!({"isError":true,"content":"permission denied"}),
            json!({"isError":true}),
            json!({"isError":"true","content":[{"type":"text","text":"permission denied"}]}),
            json!({"isError":null,"content":[{"type":"text","text":"permission denied"}]}),
            json!({"isError":true,"content":[{"type":"text","text":"permission denied"}],"structuredContent":null}),
            json!({"isError":true,"content":[{"type":"text","text":"permission denied"}],"structuredContent":{"code":-32001}}),
            // Each component matches some marker, but none matches them both.
            json!({"isError":true,"content":[{"type":"text","text":"permission denied"}],"structuredContent":{"code":-32002,"message":"forbidden"}}),
        ] {
            let wire = json!({"jsonrpc":"2.0","id":7,"result":result});
            assert_eq!(
                observation(inspect_json(
                    &serde_json::to_vec(&wire).unwrap(),
                    &manifest.denial_markers
                )),
                Observation::Invalid,
                "{wire}"
            );
        }
        for mut wire in allowed_shapes() {
            wire["jsonrpc"] = json!("1.0");
            assert_eq!(
                observation(inspect_json(
                    &serde_json::to_vec(&wire).unwrap(),
                    &manifest.denial_markers
                )),
                Observation::Invalid
            );
        }
        // Successful calls retain Allowed even when their payload mentions credentials.
        let success = json!({"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"invalid token"}],"isError":false}});
        assert_eq!(
            observation(inspect_json(&serde_json::to_vec(&success).unwrap(), &[])),
            Observation::Allowed
        );
    }

    #[tokio::test]
    async fn permission_allowlist_controls_through_production_call() {
        for wire in allowed_shapes() {
            let key = if wire.get("error").is_some() {
                "error"
            } else {
                "result"
            };
            let reply = format!("\"{key}\":{}", wire[key]);
            let session = memory_session(reply, true).await;
            assert_eq!(
                observation(
                    session
                        .permission_call("fixture", json!({}), &declared_markers(), &[])
                        .await
                ),
                Observation::Denied,
                "{wire}"
            );
            session.close().await.unwrap();
        }
    }

    #[test]
    fn permission_raw_inspection_requires_matching_id_and_complete_bounded_json() {
        for framing in [Framing::Json, Framing::Sse, Framing::Stdio] {
            let inspector = Inspector::default();
            let inspection = Inspection::new(&markers(), &[]);
            inspector.register(json!(7), &inspection);
            let mut tap = WireTap::new(inspector, framing);
            tap.feed(&vec![b' '; MAX_RAW_BYTES + 1]);
            assert!(inspection.take().is_err());
        }
        // A JSON body may parse before its trailing whitespace arrives. A
        // later size-limit hit must still veto the provisional classification.
        let inspector = Inspector::default();
        let inspection = Inspection::new(&markers(), &[]);
        inspector.register(json!(7), &inspection);
        let mut tap = WireTap::new(inspector, Framing::Json);
        tap.feed(
            br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"permission denied"}}"#,
        );
        tap.feed(&vec![b' '; MAX_RAW_BYTES]);
        assert_eq!(observation(inspection.take()), Observation::Invalid);

        let inspector = Inspector::default();
        let inspection = Inspection::new(&markers(), &[]);
        inspector.register(json!(7), &inspection);
        assert!(!inspector.inspect(br#"{"jsonrpc":"2.0","id":7,"result": "#));
        assert!(inspection.take().is_err());
        assert!(inspector.inspect(
            br#"{"jsonrpc":"2.0","id":8,"error":{"code":-32001,"message":"permission denied"}}"#
        ));
        assert!(inspection.take().is_err());
    }

    #[test]
    fn permission_sse_control_frames_cannot_supply_denial_evidence() {
        let denial =
            br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"permission denied"}}"#;
        let auth = br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"permission denied","data":{"auth":true}}}"#;
        for prefix in [
            b"event: endpoint\n".as_slice(),
            b"event: endpoint\nevent: message\n",
            b"\xef\xbb\xbfevent: endpoint\n",
        ] {
            let inspector = Inspector::default();
            let inspection = Inspection::new(&markers(), &[]);
            inspector.register(json!(7), &inspection);
            let mut tap = WireTap::new(inspector, Framing::Sse);
            tap.feed(&[prefix, b"data: ", denial, b"\n\n"].concat());
            // rmcp ignores control events; only the later message can answer
            // the call. Unsupported/ambiguous framing must also fail closed.
            tap.feed(&[b"event: message\ndata: ".as_slice(), auth, b"\n\n"].concat());
            assert_eq!(observation(inspection.take()), Observation::Invalid);
        }
    }
}
