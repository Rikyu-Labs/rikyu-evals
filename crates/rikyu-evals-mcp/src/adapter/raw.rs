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
        let response = match (wire.get("result"), wire.get("error")) {
            (Some(result), None) => Ok(result.clone()),
            (None, Some(error)) => Err(Some(error.clone())),
            _ => Err(None),
        };
        state.reply = Some(
            permission_response(None, response, &state.markers, &state.credentials)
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
            message_regex: Some("(?i)^permission denied(?:$|:)".into()),
        }]
    }
    fn observation(reply: Result<PermissionReply>) -> Observation {
        match reply {
            Ok(PermissionReply::Denied) => Observation::Denied,
            Ok(PermissionReply::Allowed(_)) => Observation::Allowed,
            Err(_) => Observation::Invalid,
        }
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
                r#""result":{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied"},"content":[]}"#.into(),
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
        for (name, body, expected) in review6_inputs().into_iter().chain(review7_inputs()) {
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
        for (name, reply, expected) in review6_inputs().into_iter().chain(review7_inputs()) {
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
        let reply = json!({"result": {"isError": true, "content": [],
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
