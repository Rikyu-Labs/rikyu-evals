// WHY: host the official SDK and forward opaque HTTP bodies through run-bound localhost connectors.
use crate::{Result, recorder::Recorder};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rikyu_evals_core::trace::RecordKind;
use rmcp::transport::{
    StreamableHttpService, streamable_http_server::session::local::LocalSessionManager,
};
use std::{
    convert::Infallible,
    io::Read,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

type Body = BoxBody<Bytes, crate::Error>;
fn empty(status: u16) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::new())
                .map_err(|e: Infallible| -> crate::Error { match e {} })
                .boxed(),
        )
        .unwrap()
}

/// A logical SDK session, independent of requests, sockets and response streams.
pub(crate) struct Scope {
    pub connection: String,
    pub failure: Option<String>,
    pub post_status: Option<u16>,
    pub(crate) inspection: crate::adapter::raw::Inspector,
    recorder: Option<Recorder>,
    closed: bool,
    bound: bool,
    session: Option<http::HeaderValue>,
}
impl Scope {
    pub fn new(recorder: Option<Recorder>, run: &str) -> Self {
        Self {
            failure: None,
            post_status: None,
            inspection: crate::adapter::raw::Inspector::default(),
            connection: recorder
                .as_ref()
                .map_or_else(|| format!("{run}/direct"), Recorder::connection_id),
            recorder,
            closed: false,
            bound: false,
            session: None,
        }
    }
    pub fn ensure_open(&self) -> Result<()> {
        if self.closed {
            Err(
                "server unreachable: HTTP session association closed; initialize a new Session"
                    .into(),
            )
        } else {
            Ok(())
        }
    }
    fn authorize(&mut self, session: Option<&http::HeaderValue>) -> Result<()> {
        self.ensure_open()?;
        if self.bound && self.session.as_ref() != session {
            self.close()?;
            return Err("HTTP session association lost".into());
        }
        Ok(())
    }
    pub fn close(&mut self) -> Result<()> {
        if !self.closed {
            self.closed = true;
            if let Some(r) = &self.recorder {
                r.append(RecordKind::ConnectionClosed {
                    connection_id: self.connection.clone(),
                })?;
            }
        }
        Ok(())
    }
    fn response(
        &mut self,
        status: http::StatusCode,
        request_session: bool,
        delete: bool,
        session: Option<&http::HeaderValue>,
    ) -> Result<()> {
        if (status == http::StatusCode::NOT_FOUND && request_session) || delete {
            return self.close();
        }
        if status.is_success() {
            if !self.bound {
                self.bound = true;
                self.session = session.cloned();
            } else if session.is_some() && self.session.as_ref() != session {
                self.close()?;
            }
        }
        Ok(())
    }
}

pub struct HttpHost {
    pub url: String,
    pub requests: Arc<AtomicUsize>,
    /// POST requests only: the client's background SSE GET streams open asynchronously,
    /// so forwarding assertions count message posts, not every HTTP request.
    pub posts: Arc<AtomicUsize>,
    pub redeliveries: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
    sessions: Option<Arc<LocalSessionManager>>,
    reconnect: Option<tokio::sync::mpsc::Sender<()>>,
}
impl HttpHost {
    /// Drop only network connections; the SDK's logical sessions remain alive.
    pub async fn reconnect_sockets(&self) {
        if let Some(sender) = &self.reconnect {
            let _ = sender.send(()).await;
        }
    }

    /// Fixture seam: expire SDK-owned sessions without synthesizing MCP messages.
    pub async fn expire_sessions(&self) {
        if let Some(manager) = &self.sessions {
            manager.sessions.write().await.clear();
        }
    }
}
impl Drop for HttpHost {
    fn drop(&mut self) {
        self.task.abort();
    }
}
/// Ephemeral loopback fixture. All MCP framing, sessions and SSE are handled by rmcp.
pub async fn sandbox() -> Result<HttpHost> {
    sandbox_with_sessions(true).await
}

pub async fn sandbox_with_sessions(stateful: bool) -> Result<HttpHost> {
    sandbox_fixture(stateful, false).await
}
/// Replay complete SDK-produced SSE bytes; never author or parse SSE framing.
pub async fn sandbox_with_redelivery() -> Result<HttpHost> {
    sandbox_fixture(true, true).await
}
async fn sandbox_fixture(stateful: bool, redeliver: bool) -> Result<HttpHost> {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let posts = Arc::new(AtomicUsize::new(0));
    let post_counter = posts.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    let redeliveries = Arc::new(AtomicUsize::new(0));
    let replay_count = redeliveries.clone();
    let sessions = Arc::new(LocalSessionManager::default());
    let (reconnect, mut reconnect_rx) = tokio::sync::mpsc::channel(1);
    let mut config = rmcp::transport::StreamableHttpServerConfig::default();
    config.legacy_session_mode = stateful;
    let service = StreamableHttpService::new(
        || Ok(crate::sandbox::Sandbox::default()),
        sessions.clone(),
        config,
    );
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let socket = tokio::select! {
                accepted = listener.accept() => match accepted { Ok((socket, _)) => socket, Err(_) => break },
                Some(()) = reconnect_rx.recv() => { connections.abort_all(); continue; }
            };
            let service = service.clone();
            let counter = counter.clone();
            let post_counter = post_counter.clone();
            let replay_count = replay_count.clone();
            connections.spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(socket),
                        service_fn(move |request: Request<Incoming>| {
                            counter.fetch_add(1, Ordering::SeqCst);
                            if request.method() == http::Method::POST {
                                post_counter.fetch_add(1, Ordering::SeqCst);
                            }
                            let service = service.clone();
                            let replay_count = replay_count.clone();
                            async move {
                                let (parts, body) = request.into_parts();
                                let bytes = match body.collect().await {
                                    Ok(body) => body.to_bytes(),
                                    Err(_) => {
                                        return Ok::<_, Infallible>(Response::new(
                                            Full::new(Bytes::new()).boxed(),
                                        ));
                                    }
                                };
                                let is_call = redeliver
                                    && serde_json::from_slice::<serde_json::Value>(&bytes)
                                        .ok()
                                        .is_some_and(|v| v["method"] == "tools/call");
                                let response = service
                                    .handle(Request::from_parts(parts, Full::new(bytes)))
                                    .await;
                                if is_call
                                    && response.headers().get("content-type").is_some_and(|v| {
                                        v.as_bytes().starts_with(b"text/event-stream")
                                    })
                                {
                                    let (parts, body) = response.into_parts();
                                    let bytes = body.collect().await.unwrap().to_bytes();
                                    // Observation only: require the SDK to have supplied an event id.
                                    if String::from_utf8_lossy(&bytes)
                                        .lines()
                                        .any(|line| line.starts_with("id:"))
                                    {
                                        replay_count.fetch_add(1, Ordering::SeqCst);
                                        let mut repeated = bytes.to_vec();
                                        repeated.extend_from_slice(&bytes);
                                        return Ok(Response::from_parts(
                                            parts,
                                            Full::new(Bytes::from(repeated)).boxed(),
                                        ));
                                    }
                                    return Ok(Response::from_parts(
                                        parts,
                                        Full::new(bytes).boxed(),
                                    ));
                                }
                                Ok(response)
                            }
                        }),
                    )
                    .await;
            });
            while connections.try_join_next().is_some() {}
        }
    });
    Ok(HttpHost {
        url,
        requests,
        posts,
        task,
        redeliveries,
        sessions: Some(sessions),
        reconnect: Some(reconnect),
    })
}

/// Immutable routing is established only after Recorder::create has checked trace collisions.
pub(crate) async fn connector(
    upstream: &str,
    headers: http::HeaderMap,
    scope: Arc<Mutex<Scope>>,
    policy: &crate::trust::TrustPolicy,
) -> Result<HttpHost> {
    for name in headers.keys() {
        if name.as_str().starts_with("mcp-")
            || matches!(
                name.as_str(),
                "host"
                    | "last-event-id"
                    | "content-type"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "accept"
            )
        {
            return Err("configured headers may not replace MCP transport headers".into());
        }
    }
    let client = crate::trust::upstream_client(upstream, policy).await?;
    let upstream = crate::trust::validate_url(upstream)?;
    let route = run_route()?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let url = format!("http://{}{route}", listener.local_addr()?);
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let (route, upstream, client, headers, scope, counter) = (
                route.clone(),
                upstream.clone(),
                client.clone(),
                headers.clone(),
                scope.clone(),
                counter.clone(),
            );
            connections.spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(socket),
                        service_fn(move |mut request: Request<Incoming>| {
                            let (upstream, client, headers, scope, counter) = (
                                upstream.clone(),
                                client.clone(),
                                headers.clone(),
                                scope.clone(),
                                counter.clone(),
                            );
                            let allowed = request.uri().path() == route
                                && request.uri().query().is_none()
                                && scope
                                    .lock()
                                    .unwrap()
                                    .authorize(request.headers().get("mcp-session-id"))
                                    .is_ok();
                            async move {
                                if !allowed {
                                    return Ok::<_, Infallible>(empty(404));
                                }
                                let has_session = request.headers().contains_key("mcp-session-id");
                                let delete = request.method() == http::Method::DELETE;
                                let post = request.method() == http::Method::POST;
                                request.headers_mut().remove(http::header::HOST);
                                for (name, value) in &headers {
                                    request.headers_mut().insert(name.clone(), value.clone());
                                }
                                let forward = async {
                                    let (parts, body) = request.into_parts();
                                    let response = client
                                        .request(parts.method, upstream.clone())
                                        .headers(parts.headers)
                                        .body(reqwest::Body::wrap(body))
                                        .send()
                                        .await
                                        .map_err(|error| {
                                            use std::error::Error;
                                            let mut source: &dyn Error = &error;
                                            let mut tls = false;
                                            loop {
                                                let text = source.to_string().to_lowercase();
                                                tls |= text.contains("certificate")
                                                    || text.contains("tls");
                                                match source.source() {
                                                    Some(next) => source = next,
                                                    None => break,
                                                }
                                            }
                                            if tls {
                                                "tls verification failed"
                                            } else {
                                                "server unreachable"
                                            }
                                        })?;
                                    counter.fetch_add(1, Ordering::SeqCst);
                                    if response.status().is_redirection() {
                                        return Err(
                                            "redirect refused: upstream redirect response received"
                                                .into(),
                                        );
                                    }
                                    if post {
                                        scope.lock().unwrap().post_status =
                                            Some(response.status().as_u16());
                                    }
                                    scope.lock().unwrap().response(
                                        response.status(),
                                        has_session,
                                        delete,
                                        response.headers().get("mcp-session-id"),
                                    )?;
                                    let mut builder = Response::builder().status(response.status());
                                    *builder.headers_mut().unwrap() = response.headers().clone();
                                    let framing =
                                        if response.headers().get("content-type").is_some_and(|v| {
                                            v.as_bytes().starts_with(b"text/event-stream")
                                        }) {
                                            crate::adapter::raw::Framing::Sse
                                        } else {
                                            crate::adapter::raw::Framing::Json
                                        };
                                    let mut tap = crate::adapter::raw::WireTap::new(
                                        scope.lock().unwrap().inspection.clone(),
                                        framing,
                                    );
                                    let body = reqwest::Body::from(response)
                                        .map_frame(move |frame| {
                                            if let Some(bytes) = frame.data_ref() {
                                                tap.feed(bytes);
                                            }
                                            frame
                                        })
                                        .map_err(|e| -> crate::Error { Box::new(e) })
                                        .boxed();
                                    Ok::<_, crate::Error>(builder.body(body)?)
                                }
                                .await;
                                Ok(forward.unwrap_or_else(|error| {
                                    scope.lock().unwrap().failure = Some(error.to_string());
                                    empty(502)
                                }))
                            }
                        }),
                    )
                    .await;
            });
            while connections.try_join_next().is_some() {}
        }
    });
    Ok(HttpHost {
        url,
        requests,
        posts: Arc::new(AtomicUsize::new(0)),
        task,
        redeliveries: Arc::new(AtomicUsize::new(0)),
        sessions: None,
        reconnect: None,
    })
}

impl Drop for Scope {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ac_09_13_nc_59_http_scope_invalidation_and_reconnect() {
        let id = http::HeaderValue::from_static("opaque-session");
        for header in [None, Some(&id)] {
            let mut scope = Scope::new(None, "r");
            scope
                .response(http::StatusCode::OK, false, false, header)
                .unwrap();
            let connection = scope.connection.clone();
            // Pool/SSE reconnects and successful responses do not mint a scope.
            for _ in 0..3 {
                scope
                    .response(http::StatusCode::OK, header.is_some(), false, header)
                    .unwrap();
                assert_eq!(scope.connection, connection);
                assert!(scope.ensure_open().is_ok());
            }
            scope
                .response(http::StatusCode::NOT_FOUND, true, false, None)
                .unwrap();
            assert!(
                scope.ensure_open().is_err(),
                "session invalidation must close scope"
            );
        }
        let mut scope = Scope::new(None, "r");
        scope
            .response(http::StatusCode::OK, false, false, Some(&id))
            .unwrap();
        scope
            .response(
                http::StatusCode::OK,
                true,
                false,
                Some(&http::HeaderValue::from_static("replacement")),
            )
            .unwrap();
        assert!(scope.ensure_open().is_err());
        let mut lost = Scope::new(None, "r");
        lost.response(http::StatusCode::OK, false, false, Some(&id))
            .unwrap();
        assert!(lost.authorize(None).is_err());
        assert!(lost.ensure_open().is_err());
        let mut scope = Scope::new(None, "r");
        scope
            .response(http::StatusCode::NO_CONTENT, true, true, None)
            .unwrap();
        assert!(scope.ensure_open().is_err());
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    async fn post(url: &str, payload: &'static str) -> (http::StatusCode, Bytes) {
        let uri: http::Uri = url.parse().unwrap();
        let socket = tokio::net::TcpStream::connect((uri.host().unwrap(), uri.port_u16().unwrap()))
            .await
            .unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method("POST")
            .uri(uri.path_and_query().unwrap().as_str())
            .header("host", uri.authority().unwrap().as_str())
            .header("mcp-session-id", "raw-session")
            .header("mcp-protocol-version", "2025-06-18")
            .header("last-event-id", "event-7")
            .body(Full::new(Bytes::from_static(payload.as_bytes())))
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        (
            response.status(),
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    }
    #[tokio::test]
    async fn ac_09_10_http_message_bytes_headers_and_retired_route() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!(
            "http://{}/upstream?tenant=fixture",
            listener.local_addr().unwrap()
        );
        let observed = Arc::new(Mutex::new(Vec::new()));
        let capture = observed.clone();
        let echo = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((socket, _)) = listener.accept().await {
                let capture = capture.clone();
                connections.spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |request: Request<Incoming>| {
                                let capture = capture.clone();
                                async move {
                                    let (parts, body) = request.into_parts();
                                    let bytes = body.collect().await.unwrap().to_bytes();
                                    capture.lock().unwrap().push((
                                        parts.uri,
                                        parts.headers,
                                        bytes.clone(),
                                    ));
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .header("mcp-session-id", "raw-session")
                                            .body(Full::new(bytes))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        let scope = Arc::new(Mutex::new(Scope::new(None, "bound-run")));
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "authorization",
            http::HeaderValue::from_static("Bearer synthetic"),
        );
        let connector = connector(
            &upstream,
            headers,
            scope.clone(),
            &crate::trust::TrustPolicy::default(),
        )
        .await
        .unwrap();
        let payload = "{  \"jsonrpc\": \"2.0\", \"unknown\": [1, 2] }\n";
        let direct = post(&upstream, payload).await;
        let proxied = post(&connector.url, payload).await;
        assert_eq!(direct, proxied);
        {
            let records = observed.lock().unwrap();
            assert_eq!(records.len(), 2);
            assert_eq!(records[0].0, records[1].0);
            assert_eq!(records[0].2, records[1].2);
            for name in ["mcp-session-id", "mcp-protocol-version", "last-event-id"] {
                assert_eq!(records[0].1[name], records[1].1[name]);
            }
            assert_eq!(records[1].1["authorization"], "Bearer synthetic");
            assert!(!format!("{:?}", records[1]).contains("/runs/"));
            assert!(!format!("{:?}", records[1]).contains("bound-run"));
        }
        scope.lock().unwrap().close().unwrap();
        assert_eq!(post(&connector.url, payload).await.0, 404);
        assert_eq!(observed.lock().unwrap().len(), 2);
        echo.abort();
    }
}

#[cfg(test)]
fn upstream_address(upstream: &http::Uri) -> Result<(String, u16, String)> {
    let host = upstream
        .host()
        .ok_or("HTTP upstream has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = upstream.port_u16().unwrap_or(80);
    let authority = upstream
        .authority()
        .ok_or("HTTP upstream has no authority")?
        .as_str()
        .to_owned();
    if authority.contains('@') {
        return Err("HTTP upstream userinfo is not allowed; use headers".into());
    }
    Ok((host, port, authority))
}
#[cfg(test)]
mod url_validation_tests {
    #[test]
    fn ipv6_and_userinfo() {
        let (host, port, authority) =
            super::upstream_address(&"http://[::1]:8123/mcp".parse().unwrap()).unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 8123);
        assert_eq!(authority, "[::1]:8123");
        assert!(
            super::upstream_address(&"http://user:password@localhost/mcp".parse().unwrap())
                .is_err()
        );
    }
}

fn run_route() -> Result<String> {
    let mut token = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut token)?;
    Ok(format!(
        "/runs/{}/mcp",
        token.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

/// SDK-owned client-facing HTTP/SSE; only the minted route reaches the recorder.
pub(crate) async fn headless_host<S: rmcp::ServerHandler>(
    service: StreamableHttpService<S, LocalSessionManager>,
) -> Result<HttpHost> {
    let route = run_route()?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let url = format!("http://{}{route}", listener.local_addr()?);
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let (service, route, counter) = (service.clone(), route.clone(), counter.clone());
            connections.spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(socket),
                        service_fn(move |request: Request<Incoming>| {
                            let service = service.clone();
                            let allowed =
                                request.uri().path() == route && request.uri().query().is_none();
                            let counter = counter.clone();
                            async move {
                                if !allowed {
                                    return Ok::<_, Infallible>(empty(404));
                                }
                                counter.fetch_add(1, Ordering::SeqCst);
                                let response = service.handle(request).await.map(|body| {
                                    body.map_err(|e: Infallible| -> crate::Error { match e {} })
                                        .boxed()
                                });
                                Ok(response)
                            }
                        }),
                    )
                    .await;
            });
            while connections.try_join_next().is_some() {}
        }
    });
    Ok(HttpHost {
        url,
        requests,
        posts: Arc::new(AtomicUsize::new(0)),
        task,
        redeliveries: Arc::new(AtomicUsize::new(0)),
        sessions: None,
        reconnect: None,
    })
}
