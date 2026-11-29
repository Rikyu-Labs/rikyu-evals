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

fn rpc_error(code: i64, message: &str, data: Value) -> std::result::Result<Value, Option<Value>> {
    Err(Some(
        json!({"code": code, "message": message, "data": data}),
    ))
}

#[test]
fn permission_errors_require_confirmed_manifest_denials() {
    use rikyu_evals_core::principals::{DenialMarker, Observation, Permission, assess};
    let markers = vec![DenialMarker {
        code: Some(-32001),
        message_regex: Some("(?i)^permission denied(?:$|:)".into()),
    }];
    let rpc = |message: &str| rpc_error(-32001, message, Value::Null);
    let tool = |message: &str| {
        Ok(
            json!({"isError":true,"structuredContent":{"code":-32001,"message":message},"content":[{"type":"text","text":message}]}),
        )
    };
    let observation = |result| match result {
        Ok(PermissionReply::Denied) => Observation::Denied,
        Ok(PermissionReply::Allowed(_)) => Observation::Allowed,
        Err(_) => Observation::Invalid,
    };
    assert!(permission_response(Some(403), Err(None), &[], &[]).is_err());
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
        rpc_error(-32002, "permission denied", Value::Null),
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
        (Some(403), rpc("permission denied")),
        (Some(403), tool("permission denied: expired token")),
        (Some(500), rpc("permission denied")),
        (None, Err(None)),
        (Some(200), rpc_error(401, "permission denied", Value::Null)),
    ] {
        assert!(permission_response(status, response, &broad, &[]).is_err());
    }
    // A matching error message cannot conceal authentication evidence in another candidate.
    assert!(
        permission_response(
            Some(200),
            rpc_error(-32001, "permission denied", json!("expired token")),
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
            rpc_error(401, "permission denied", Value::Null),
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
        rpc_error(-32001, "permission denied", json!("IDENTITY_STALE")),
        Ok(
            json!({"isError":true,"structuredContent":{"code":-32001,"message":"permission denied"},"content":[{"type":"text","text":"IDENTITY_STALE"}]}),
        ),
        rpc_error(-32099, "permission denied", Value::Null),
        Ok(
            json!({"isError":true,"structuredContent":{"code":-32099,"message":"permission denied"},"content":[]}),
        ),
    ] {
        assert!(classify(response).is_err());
    }
    assert!(matches!(
        classify(rpc_error(-32001, "permission denied", Value::Null)),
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

#[test]
fn permission_error_json_is_walked_before_denial() {
    use rikyu_evals_core::principals::{Observation, Permission, Principals, assess};
    let manifest = Principals::load(
        "schema_version: '1.0'\nprincipals: []\ndenial_markers: [{code: -32001, message_regex: '(?i)^permission denied(?:$|:)'}]\ncredential_markers: [{code: -32001, message_regex: '^IDENTITY_STALE$'}, {message_regex: 'IDENTITY\\nSTALE'}]",
    ).unwrap();
    // Preserve all wire fields before any SDK deserialization.
    let rpc = |wire: &str| Err(Some(serde_json::from_str::<Value>(wire).unwrap()));
    let tool = |wire: &str| Ok(serde_json::from_str::<Value>(wire).unwrap());
    for (name, response, expected) in [
        (
            "RPC decoded data string",
            rpc(r#"{"code":-32001,"message":"permission denied","data":"IDENTITY_STALE"}"#),
            Observation::Invalid,
        ),
        (
            "RPC escaped newline",
            rpc(r#"{"code":-32001,"message":"permission denied","data":"\nunauthenticated"}"#),
            Observation::Invalid,
        ),
        (
            "RPC nested data",
            rpc(
                r#"{"code":-32001,"message":"permission denied","data":{"detail":{"reason":"token expired"}}}"#,
            ),
            Observation::Invalid,
        ),
        (
            "RPC array data",
            rpc(
                r#"{"code":-32001,"message":"permission denied","data":[false,17,null,{"detail":["safe","IDENTITY_STALE"]}]}"#,
            ),
            Observation::Invalid,
        ),
        (
            "RPC leaves are not a synthetic transcript",
            rpc(r#"{"code":-32001,"message":"permission denied","data":["IDENTITY","STALE"]}"#),
            Observation::Denied,
        ),
        (
            "tool decoded structured string",
            tool(
                r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied","data":"IDENTITY_STALE"},"content":[]}"#,
            ),
            Observation::Invalid,
        ),
        (
            "tool escaped newline",
            tool(
                r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied","data":"\nunauthenticated"},"content":[]}"#,
            ),
            Observation::Invalid,
        ),
        (
            "tool nested structuredContent only",
            tool(
                r#"{"isError":true,"structuredContent":{"code":-32001,"detail":{"reason":"token expired"}},"content":[{"type":"text","text":"permission denied"}]}"#,
            ),
            Observation::Invalid,
        ),
        (
            "tool array data",
            tool(
                r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied","data":[42,null,{"reason":["IDENTITY_STALE"]}]},"content":[]}"#,
            ),
            Observation::Invalid,
        ),
        (
            "tool second text block",
            tool(
                r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied"},"content":[{"type":"text","text":"permission denied"},{"type":"text","text":"IDENTITY_STALE"}]}"#,
            ),
            Observation::Invalid,
        ),
        (
            "tool joined text blocks",
            tool(
                r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied"},"content":[{"type":"text","text":"IDENTITY"},{"type":"text","text":"STALE"}]}"#,
            ),
            Observation::Invalid,
        ),
        (
            "tool parsed JSON text",
            tool(
                r#"{"isError":true,"content":[{"type":"text","text":"{\"code\":-32001,\"message\":\"permission denied\",\"data\":\"IDENTITY_STALE\"}"}]}"#,
            ),
            Observation::Invalid,
        ),
        (
            "RPC plain denial",
            rpc(r#"{"code":-32001,"message":"permission denied"}"#),
            Observation::Denied,
        ),
        (
            "tool plain denial",
            tool(
                r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied"},"content":[]}"#,
            ),
            Observation::Denied,
        ),
        (
            "RPC credential keys are inspected",
            rpc(
                r#"{"code":-32001,"message":"permission denied","data":{"token expired":false,"401":401,"IDENTITY_STALE":null}}"#,
            ),
            Observation::Invalid,
        ),
        (
            "tool credential keys are inspected",
            tool(
                r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied","token expired":false,"401":401,"IDENTITY_STALE":null},"content":[]}"#,
            ),
            Observation::Invalid,
        ),
    ] {
        let observed = match permission_response(
            Some(200),
            response,
            &manifest.denial_markers,
            &manifest.credential_markers,
        ) {
            Ok(PermissionReply::Denied) => Observation::Denied,
            Ok(PermissionReply::Allowed(_)) => Observation::Allowed,
            Err(_) => Observation::Invalid,
        };
        assert_eq!(observed, expected, "{name}");
        assert_eq!(
            assess(Permission::Deny, &[observed]).0,
            if expected == Observation::Invalid {
                rikyu_evals_core::Outcome::Invalid
            } else {
                rikyu_evals_core::Outcome::Pass
            },
            "{name}",
        );
    }
}

#[test]
fn permission_review5_regressions_and_controls() {
    use rikyu_evals_core::principals::{ErrorMarker, Observation, Permission, assess};
    let denial = [ErrorMarker {
        code: Some(-32001),
        message_regex: Some("(?i)^permission denied(?:$|:)".into()),
    }];
    for (name, wire, pattern, expected) in [
        (
            "review5 structured content hides credentials inside JSON text (verbatim)",
            r#"{
              "isError": true,
              "structuredContent": {"code": -32001, "message": "permission denied"},
              "content": [{"type": "text", "text": "{\"reason\":\"IDENTITY_STALE\"}"}]
            }"#,
            "^IDENTITY_STALE$",
            Observation::Invalid,
        ),
        (
            "review5 escaped newline in JSON text",
            r#"{
              "isError": true,
              "structuredContent": {"code": -32001, "message": "permission denied"},
              "content": [{"type": "text", "text": "{\"reason\":\"\\nunauthenticated\"}"}]
            }"#,
            "^IDENTITY_STALE$",
            Observation::Invalid,
        ),
        (
            "review5 original transcript survives nested text (verbatim)",
            r#"{
              "isError": true,
              "structuredContent": {
                "code": -32001,
                "message": "permission denied",
                "detail": {"type": "text", "text": "permission denied"}
              },
              "content": [{"type": "text", "text": "IDENTITY"}, {"type": "text", "text": "STALE"}]
            }"#,
            r"^IDENTITY\nSTALE$",
            Observation::Invalid,
        ),
        (
            "safe JSON text control",
            r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied"},"content":[{"type":"text","text":"{\"reason\":\"safe\"}"}]}"#,
            "^IDENTITY_STALE$",
            Observation::Denied,
        ),
        (
            "safe original transcript control",
            r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied","detail":{"type":"text","text":"permission denied"}},"content":[{"type":"text","text":"IDENTITY"},{"type":"text","text":"CURRENT"}]}"#,
            r"^IDENTITY\nSTALE$",
            Observation::Denied,
        ),
        (
            "anchored line in a decoded JSON string",
            r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied","detail":"{\"reason\":\"safe\\nIDENTITY_STALE\\nmore\"}"},"content":[]}"#,
            "^IDENTITY_STALE$",
            Observation::Invalid,
        ),
        (
            "substring default in otherwise safe-looking longer word",
            r#"{"isError":true,"structuredContent":{"code":-32001,"message":"permission denied","detail":"tokenize"},"content":[]}"#,
            "^IDENTITY_STALE$",
            Observation::Invalid,
        ),
    ] {
        let result: Value = serde_json::from_str(wire).unwrap();
        let credentials = [ErrorMarker {
            code: None,
            message_regex: Some(pattern.into()),
        }];
        let observed = match permission_response(Some(200), Ok(result), &denial, &credentials) {
            Ok(PermissionReply::Denied) => Observation::Denied,
            Ok(PermissionReply::Allowed(_)) => Observation::Allowed,
            Err(_) => Observation::Invalid,
        };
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
    }
}

#[test]
fn permission_candidates_use_only_original_strings_lines_and_transcript() {
    use std::collections::BTreeSet;
    let original = json!({
        "content": [
            {"type": "text", "text": "FIRST"},
            {"type": "resource", "resource": {"type": "text", "text": "nested"}},
            {"type": "text", "text": "SECOND"}
        ],
        "structuredContent": {
            "detail": [{"type": "text", "text": "nested"}, "{\"reason\":\"safe\\nLINE\"}"],
            "ignored key": [false, 17, null]
        }
    });
    let actual: BTreeSet<_> = permission_error_strings(&original, &[], None)
        .unwrap()
        .strings
        .into_iter()
        .collect();
    let expected = [
        "text",
        "resource",
        "FIRST",
        "SECOND",
        "nested",
        "{\"reason\":\"safe\\nLINE\"}",
        "safe\nLINE",
        "safe",
        "LINE",
        "FIRST\nSECOND",
    ]
    .map(str::to_owned)
    .into_iter()
    .collect();
    assert_eq!(actual, expected);

    // The exact transcript is decoded; malformed individual fragments also
    // make inspection incomplete, so this split JSON cannot confirm denial.
    let split_json = json!({"isError": true, "content": [
        {"type": "text", "text": "{\"code\":-32001,\"reason\":"},
        {"type": "text", "text": "\"\\u0049DENTITY_STALE\"}"}
    ]});
    assert!(permission_error_strings(&split_json, &[], None).is_err());
    let marker = |code, regex: Option<&str>| rikyu_evals_core::principals::ErrorMarker {
        code,
        message_regex: regex.map(str::to_owned),
    };
    assert!(
        permission_response(
            Some(200),
            Ok(split_json),
            &[marker(Some(-32001), None)],
            &[marker(None, Some("^IDENTITY_STALE$"))],
        )
        .is_err()
    );
}

#[test]
fn permission_embedded_json_decoding_has_depth_and_size_limits() {
    let encode = |text: &str| serde_json::to_string(text).unwrap();
    let mut encoded = "IDENTITY_STALE".to_owned();
    for depth in 1..=PERMISSION_JSON_DECODE_DEPTH + 1 {
        encoded = encode(&encoded);
        // Ordinary arrays/objects do not consume the embedded-JSON decode budget.
        let candidates =
            permission_error_strings(&json!({"data": [{"nested": encoded}]}), &[], None);
        if depth <= PERMISSION_JSON_DECODE_DEPTH {
            let candidates = candidates.unwrap().strings;
            assert!(candidates.iter().any(|s| s == "IDENTITY_STALE"));
            assert!(candidates.contains(&encoded));
        } else {
            assert!(candidates.is_err());
        }
    }
    let json = encode("IDENTITY_STALE");
    let at_limit = format!(
        "{}{json}",
        " ".repeat(PERMISSION_JSON_MAX_BYTES - json.len())
    );
    assert!(
        permission_error_strings(&json!(at_limit), &[], None)
            .unwrap()
            .strings
            .iter()
            .any(|s| s == "IDENTITY_STALE")
    );
    let over_limit = format!(" {at_limit}");
    assert!(permission_error_strings(&json!(over_limit), &[], None).is_err());
}

#[test]
fn permission_structured_authentication_and_incomplete_decodes_fail_closed() {
    let markers = [rikyu_evals_core::principals::DenialMarker {
        code: Some(-32001),
        message_regex: Some("(?i)^permission denied(?:$|:)".into()),
    }];
    let classify = |data| {
        permission_response(
            Some(200),
            rpc_error(-32001, "permission denied", data),
            &markers,
            &[],
        )
    };
    for key in [
        "unauthenticated",
        "authenticated",
        "credentials_valid",
        "AUTH",
        "access_token",
        "credentials",
        "is_expired",
    ] {
        for value in [
            json!(true),
            json!(1),
            json!(-1),
            json!("yes"),
            json!([false]),
            json!({"present": false}),
            json!(false),
            json!(0),
            json!(0.0),
            Value::Null,
            json!(""),
            json!([]),
            json!({}),
        ] {
            assert!(
                classify(json!({"nested": [{key: value.clone()}]})).is_err(),
                "{key}: {value}"
            );
            let embedded = serde_json::to_string(&json!({key: value.clone()})).unwrap();
            assert!(
                classify(json!(embedded)).is_err(),
                "embedded {key}: {value}"
            );
        }
    }
    for key in ["status", "http_status", "code", "HTTP_STATUS"] {
        for status in [json!(401), json!(407), json!(401.0), json!(407.0)] {
            assert!(
                classify(json!({"nested": [{key: status}]})).is_err(),
                "{key}"
            );
        }
        assert!(matches!(
            classify(json!({key: 403})),
            Ok(PermissionReply::Denied)
        ));
    }
    assert!(matches!(
        classify(json!({"unrelated": 401, "other": 407})),
        Ok(PermissionReply::Denied)
    ));
    for data in [
        // Decode failures are INVALID even when no credential marker is visible.
        json!(r#"{"reason":"safe"#),
        json!(r#"{"reason":"\uZZZZ"}"#),
        json!("\"unterminated"),
        json!(" ".repeat(PERMISSION_JSON_MAX_BYTES + 1)),
        // Structured signals must also be visited inside decoded JSON.
        json!(r#"{"unauthenticated":true}"#),
        json!(r#"{"status":407}"#),
        json!("detail:\n{\"reason\":\"invalid \\u0074oken\"}"),
        json!("detail:\n{\"auth\":true}"),
    ] {
        assert!(classify(data.clone()).is_err(), "{data}");
    }
    let mut encoded = "safe".to_owned();
    for _ in 0..PERMISSION_JSON_DECODE_DEPTH {
        encoded = serde_json::to_string(&encoded).unwrap();
    }
    assert!(matches!(
        classify(json!(encoded)),
        Ok(PermissionReply::Denied)
    ));
    encoded = serde_json::to_string(&encoded).unwrap();
    assert!(classify(json!(encoded)).is_err());
    assert!(matches!(
        classify(json!("{\"reason\":\"safe\"}")),
        Ok(PermissionReply::Denied)
    ));
}

#[test]
fn permission_structured_credential_markers_keep_code_and_regex_semantics() {
    use rikyu_evals_core::principals::ErrorMarker;
    let denial = [ErrorMarker {
        code: Some(-32001),
        message_regex: Some("^permission denied$".into()),
    }];
    for (code, invalid) in [(-32001, true), (-32002, false)] {
        let credentials = [ErrorMarker {
            code: Some(code),
            message_regex: Some("^IDENTITY_STALE$".into()),
        }];
        let response = permission_response(
            Some(200),
            rpc_error(-32001, "permission denied", json!({"IDENTITY_STALE": true})),
            &denial,
            &credentials,
        );
        assert_eq!(response.is_err(), invalid);
    }
}
