// WHY: check the recorder's transport boundary against an unchanged fixture conversation in both directions.
use super::*;
use serde_json::json;
use std::collections::VecDeque;

struct FixtureTransport {
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    replies: VecDeque<RxJsonRpcMessage<RoleClient>>,
}
impl Transport<RoleClient> for FixtureTransport {
    type Error = std::io::Error;
    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = std::io::Result<()>> + Send + 'static {
        self.sent
            .lock()
            .unwrap()
            .push(serde_json::to_vec(&item).unwrap());
        std::future::ready(Ok(()))
    }
    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        self.replies.pop_front()
    }
    async fn close(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
#[tokio::test]
async fn seam_10_fixture_conversation_forwarded_unchanged() {
    let directory =
        std::env::temp_dir().join(format!("rikyu-wire-{}-{}", std::process::id(), timestamp()));
    let recorder = Recorder::create(&directory, "wire", "always-approve", false).unwrap();
    let requests = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deploy","arguments":{"service":"search-api","version":"1.4.2"}}}),
    ];
    let replies = [
        json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fixture-server","version":"1"}}}),
        json!({"jsonrpc":"2.0","id":2,"result":{"tools":[]}}),
        json!({"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"done"}],"isError":false}}),
    ];
    let replies: Vec<RxJsonRpcMessage<RoleClient>> = replies
        .into_iter()
        .map(|v| serde_json::from_value(v).unwrap())
        .collect();
    let expected_replies: Vec<_> = replies
        .iter()
        .map(|v| serde_json::to_vec(v).unwrap())
        .collect();
    let sent = Arc::default();
    let mut observed = ObservedTransport {
        inspection: raw::Inspector::default(),
        scope: None,
        inner: FixtureTransport {
            sent: Arc::clone(&sent),
            replies: replies.into(),
        },
        recorder: Some(recorder.clone()),
        connection_id: "wire/c1".into(),
        handshake: Arc::default(),
    };
    let mut expected_requests = Vec::new();
    let mut observed_replies = Vec::new();
    for (index, request) in requests.into_iter().enumerate() {
        let request: TxJsonRpcMessage<RoleClient> = serde_json::from_value(request).unwrap();
        expected_requests.push(serde_json::to_vec(&request).unwrap());
        observed.send(request).await.unwrap();
        if index != 1 {
            observed_replies.push(serde_json::to_vec(&observed.receive().await.unwrap()).unwrap());
        }
    }
    observed.close().await.unwrap();
    assert_eq!(*sent.lock().unwrap(), expected_requests);
    assert_eq!(observed_replies, expected_replies);
    assert_eq!(
        recorder
            .trace()
            .unwrap()
            .records
            .iter()
            .filter(|r| matches!(r.kind, RecordKind::Handshake { .. }))
            .count(),
        1
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn ac_01_2_http_profile_transport_mismatch() {
    let stdio = crate::profile_for_transport("stdio").unwrap();
    let http = crate::profile_for_transport("streamable-http").unwrap();
    assert_eq!(http.profile_id, "initialize-v1-streamable-http");
    assert_eq!(http.protocol_revision, "2025-06-18");
    assert_eq!(http.sdk_version, "rmcp 3.9.0");
    assert!(stdio.validate_transport("stdio").is_ok());
    assert!(http.validate_transport("streamable-http").is_ok());
    assert_eq!(
        http.validate_transport("stdio").unwrap_err().to_string(),
        "adapter/profile transport mismatch"
    );
    assert!(stdio.validate_transport("streamable-http").is_err());
    assert_eq!(&http.handshake_rule[..4], &stdio.handshake_rule);
}

#[test]
fn permission_invalid_diagnostics_do_not_control_the_allowlist() {
    use rikyu_evals_core::principals::Principals;
    let manifest = Principals::load(
        r#"
schema_version: '1.0'
principals: []
denial_markers:
  - code: -32001
    message_regex: 'permission denied'
    data_shape: {token: 'expired'}
credential_markers:
  - message_regex: '^permission denied$'
"#,
    )
    .unwrap();
    // Even a configured credential marker does not veto an exact declared denial.
    let wire = json!({"jsonrpc":"2.0", "id":7, "error":{
        "code":-32001, "message":"permission denied", "data":{"token":"expired"}
    }});
    assert!(matches!(
        permission_response(
            &wire,
            &manifest.denial_markers,
            &manifest.credential_markers
        ),
        Ok(PermissionReply::Denied)
    ));
    for (error, diagnostic) in [
        (json!({"message":"invalid token"}), "credential"),
        (
            json!({"message":"business validation failed"}),
            "unrecognised",
        ),
        (json!({"data":r#"{"jwt":"re\u0076oked"}"#}), "credential"),
    ] {
        let wire = json!({"jsonrpc":"2.0", "id":7, "error":error});
        assert!(
            permission_response(
                &wire,
                &manifest.denial_markers,
                &manifest.credential_markers
            )
            .err()
            .unwrap()
            .to_string()
            .contains(diagnostic)
        );
    }
}
