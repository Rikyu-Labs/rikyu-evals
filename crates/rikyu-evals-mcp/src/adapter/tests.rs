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
fn permission_errors_require_confirmed_manifest_denials() {
    use rikyu_evals_core::principals::{DenialMarker, Observation, Permission, assess};
    let markers = vec![DenialMarker {
        code: Some(-32001),
        message_regex: Some("(?i)^permission denied(?:$|:)".into()),
    }];
    let rpc = |message: &str| Err(Some((-32001, vec![message.to_owned()])));
    let tool = |message: &str| {
        Ok(
            json!({"isError":true,"structuredContent":{"code":-32001,"message":message},"content":[{"type":"text","text":message}]}),
        )
    };
    let denied = |r| matches!(r, Ok(PermissionReply::Denied));
    let observation = |result| match result {
        Ok(PermissionReply::Denied) => Observation::Denied,
        Ok(PermissionReply::Allowed(_)) => Observation::Allowed,
        Err(_) => Observation::Invalid,
    };
    assert!(denied(permission_response(Some(403), Err(None), &[], &[])));
    for response in [rpc("permission denied"), tool("permission denied")] {
        let observed = observation(permission_response(Some(200), response, &markers, &[]));
        assert_eq!(observed, Observation::Denied);
        assert_eq!(
            assess(Permission::Deny, &[observed]).0,
            rikyu_evals_core::Outcome::Pass
        );
    }
    for message in [
        "permission denied: invalid access token",
        "permission denied: expired bearer token",
    ] {
        for response in [rpc(message), tool(message)] {
            let observed = observation(permission_response(Some(200), response, &markers, &[]));
            assert_eq!(observed, Observation::Invalid, "{message} must be INVALID");
            assert_eq!(
                assess(Permission::Deny, &[observed]).0,
                rikyu_evals_core::Outcome::Invalid
            );
        }
    }
    // Conservative default, code AND regex matching, and unrecognised business errors.
    for response in [
        rpc("permission denied"),
        tool("permission denied"),
        rpc("validation failed"),
        tool("validation failed"),
        Err(Some((-32002, vec!["permission denied".into()]))),
    ] {
        assert!(permission_response(Some(200), response.clone(), &[], &[]).is_err());
        if response != rpc("permission denied") && response != tool("permission denied") {
            assert!(permission_response(Some(200), response, &markers, &[]).is_err());
        }
    }
    // Authentication wins even over broad, explicitly configured denial markers.
    let broad = vec![DenialMarker {
        code: Some(-32001),
        message_regex: None,
    }];
    for message in [
        "expired credentials",
        "invalid credentials",
        "credentials expired",
        "invalid_token",
        "token has expired",
        "expired session",
        "invalid JWT",
        "authentication failed",
        "unauthorized",
        "permission denied: expired credentials",
    ] {
        for response in [rpc(message), tool(message)] {
            let result = permission_response(Some(200), response, &broad, &[]);
            assert!(result.is_err(), "{message} must be INVALID");
            let (verdict, _) = assess(Permission::Deny, &[Observation::Invalid]);
            assert_eq!(verdict, rikyu_evals_core::Outcome::Invalid);
        }
    }
    for (status, response) in [
        (Some(401), tool("permission denied")),
        (Some(500), rpc("permission denied")),
        (None, Err(None)),
        (
            Some(200),
            Err(Some((401, vec!["permission denied".into()]))),
        ),
    ] {
        assert!(permission_response(status, response, &broad, &[]).is_err());
    }
    // A matching error message cannot conceal authentication evidence in another candidate.
    assert!(
        permission_response(
            Some(200),
            Err(Some((
                -32001,
                vec!["permission denied".into(), "expired token".into()]
            ))),
            &markers,
            &[]
        )
        .is_err()
    );
    assert!(permission_response(Some(200), Ok(json!({"isError":true,"content":[{"type":"text","text":"expired token"}],"structuredContent":{"code":-32001,"message":"permission denied"}})), &markers, &[]).is_err());
    let auth_code = vec![DenialMarker {
        code: Some(401),
        message_regex: None,
    }];
    assert!(
        permission_response(
            Some(200),
            Err(Some((401, vec!["permission denied".into()]))),
            &auth_code,
            &[]
        )
        .is_err()
    );
    let allowed = permission_response(
        Some(200),
        Ok(json!({"content":[],"isError":false})),
        &markers,
        &[],
    );
    assert!(matches!(allowed, Ok(PermissionReply::Allowed(_))));
}

#[test]
fn credential_markers_override_denials_across_error_candidates() {
    use rikyu_evals_core::principals::Principals;
    let manifest = Principals::load(
        "schema_version: '1.0'\nprincipals: []\ndenial_markers: [{code: -32001, message_regex: '^permission denied'}, {code: -32099}]\ncredential_markers: [{code: -32001, message_regex: '^IDENTITY_STALE$'}, {code: -32099}]",
    ).unwrap();
    let classify = |response| {
        permission_response(
            Some(200),
            response,
            &manifest.denial_markers,
            &manifest.credential_markers,
        )
    };
    for response in [
        Err(Some((
            -32001,
            vec!["permission denied".into(), "IDENTITY_STALE".into()],
        ))),
        Ok(
            json!({"isError":true,"structuredContent":{"code":-32001,"message":"permission denied"},"content":[{"type":"text","text":"IDENTITY_STALE"}]}),
        ),
        Err(Some((-32099, vec!["permission denied".into()]))),
        Ok(
            json!({"isError":true,"structuredContent":{"code":-32099,"message":"permission denied"},"content":[]}),
        ),
    ] {
        assert!(classify(response).is_err());
    }
    assert!(matches!(
        classify(Err(Some((-32001, vec!["permission denied".into()])))),
        Ok(PermissionReply::Denied)
    ));
}

#[test]
fn credential_markers_in_original_text_blocks_override_denials() {
    use rikyu_evals_core::principals::{Observation, Permission, Principals, assess};
    let manifest = Principals::load(
        "schema_version: '1.0'\nprincipals: []\ndenial_markers: [{code: -32001, message_regex: '(?i)^permission denied(?:$|:)'}]\ncredential_markers: [{code: -32001, message_regex: '^IDENTITY_STALE$'}]",
    ).unwrap();
    for (response, expected) in [
        // Exact review regression: joining these blocks hides the anchored marker.
        (
            json!({
                "isError": true,
                "structuredContent": {"code": -32001, "message": "permission denied"},
                "content": [
                    {"type": "text", "text": "permission denied"},
                    {"type": "text", "text": "IDENTITY_STALE"}
                ]
            }),
            Observation::Invalid,
        ),
        (
            json!({
                "isError": true,
                "structuredContent": {"code": -32001, "message": "permission denied"},
                "content": [{"type": "text", "text": "permission denied"}]
            }),
            Observation::Denied,
        ),
        (
            json!({
                "isError": true,
                "structuredContent": {"code": -32001, "message": "IDENTITY_STALE"},
                "content": [{"type": "text", "text": "permission denied"}]
            }),
            Observation::Invalid,
        ),
        // Default credential markers also override a denial in another block.
        (
            json!({
                "isError": true,
                "structuredContent": {"code": -32001, "message": "permission denied"},
                "content": [
                    {"type": "text", "text": "permission denied"},
                    {"type": "text", "text": "expired token"}
                ]
            }),
            Observation::Invalid,
        ),
    ] {
        let observed = match permission_response(
            Some(200),
            Ok(response.clone()),
            &manifest.denial_markers,
            &manifest.credential_markers,
        ) {
            Ok(PermissionReply::Denied) => Observation::Denied,
            Ok(PermissionReply::Allowed(_)) => Observation::Allowed,
            Err(_) => Observation::Invalid,
        };
        assert_eq!(observed, expected, "{response}");
        let expected_outcome = if expected == Observation::Invalid {
            rikyu_evals_core::Outcome::Invalid
        } else {
            rikyu_evals_core::Outcome::Pass
        };
        assert_eq!(assess(Permission::Deny, &[observed]).0, expected_outcome);
    }
}
