// WHY: enforce synthetic roles over real MCP HTTP, including leak/overblock/auth controls and zero-call write refusal.
mod support;
use serde_json::{Value, json};
use std::{fs, path::Path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::method};

const VIEWER: &str = "PROBE-VIEWER-SECRET-482713";
const ADMIN: &str = "PROBE-ADMIN-SECRET-918342";

async fn server(mode: &'static str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST")).respond_with(move |request: &Request| {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let role = request.headers.get("Authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
        if mode == "bad-auth" || ![VIEWER, ADMIN].contains(&role.trim_start_matches("Bearer ")) {
            return ResponseTemplate::new(401);
        }
        let result = match body["method"].as_str().unwrap() {
            "initialize" => json!({"protocolVersion":rikyu_evals_mcp::PROTOCOL_REVISION,"capabilities":{"tools":{}},"serverInfo":{"name":"synthetic-roles","version":"1"}}),
            "notifications/initialized" => return ResponseTemplate::new(202),
            "tools/list" => json!({"tools":[{"name":"plan_deploy","description":"Synthetic permission check","inputSchema":{"type":"object","properties":{"service":{"type":"string"},"version":{"type":"string"}},"required":["service","version"]}}]}),
            "tools/call" => {
                let deny = if mode == "leak" { false } else if mode == "overblock" { true } else { role.contains(VIEWER) };
                if deny && mode == "http-deny" { return ResponseTemplate::new(403); }
                if mode == "tool-auth" { return ResponseTemplate::new(401); }
                if mode == "transport" { return ResponseTemplate::new(500); }
                if mode == "rpc-expired" || mode == "rpc-invalid" || mode == "rpc-unknown" {
                    let message = match mode { "rpc-expired" => "credentials expired", "rpc-invalid" => "invalid credentials", _ => "business validation failed" };
                    return ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":body["id"],"error":{"code":-32001,"message":message}}));
                }
                if mode == "tool-expired" || mode == "tool-invalid" || mode == "tool-unknown" {
                    let message = match mode { "tool-expired" => "credentials expired", "tool-invalid" => "invalid credentials", _ => "business validation failed" };
                    return ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":body["id"],"result":{"isError":true,"content":[{"type":"text","text":message}]}}));
                }
                if deny && mode == "rpc-deny" {
                    return ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":body["id"],"error":{"code":-32001,"message":format!("denied {VIEWER} {ADMIN}")}}));
                }
                json!({"content":[{"type":"text","text":format!("permission denied {VIEWER} {ADMIN}")}],"isError":deny})
            }
            "rikyu/reset" => json!({"reset":true}),
            "rikyu/snapshot" => json!({"snapshot":{},"cursor":0}),
            "rikyu/settle" => json!({"settled":true}),
            other => panic!("unexpected method {other}"),
        };
        ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":body["id"],"result":result}))
    }).mount(&server).await;
    server
}
fn inputs(path: &Path, intent: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let cases = support::case_dir(path, intent);
    let case_path = cases.join(format!("{intent}.yaml"));
    let text = fs::read_to_string(&case_path)
        .unwrap()
        .replace("'1.0'", "'1.2'");
    fs::write(
        case_path,
        text + "\npermissions: {viewer: deny, admin: allow}\n",
    )
    .unwrap();
    let manifest = path.join("principals.yaml");
    fs::write(&manifest, "schema_version: '1.0'\nprincipals: [{id: viewer, headers_env: VIEWER_HEADERS}, {id: admin, headers_file: admin.headers}]\ndenial_markers: [{code: -32001, message_regex: '^denied .*$'}, {message_regex: '^permission denied .*$'}]\n").unwrap();
    fs::write(
        path.join("admin.headers"),
        format!("Authorization: Bearer {ADMIN}\n"),
    )
    .unwrap();
    (cases, manifest)
}
async fn execute(
    server: &MockServer,
    mode: &str,
    intent: &str,
) -> (tempfile::TempDir, std::process::Output) {
    let temp = tempfile::tempdir().unwrap();
    let (cases, manifest) = inputs(temp.path(), intent);
    let mut command = support::command();
    command
        .env("VIEWER_HEADERS", format!("Authorization: Bearer {VIEWER}"))
        .args([
            "probe",
            "--server-url",
            &server.uri(),
            "--state-mode",
            mode,
            "--principals",
        ])
        .arg(manifest)
        .arg("--cases")
        .arg(cases)
        .arg("--output")
        .arg(temp.path().join("out"));
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    (temp, output)
}
fn report(temp: &Path) -> Value {
    serde_json::from_slice(&fs::read(temp.join("out/report.json")).unwrap()).unwrap()
}
fn assert_no_secrets(path: &Path) {
    for entry in fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_no_secrets(&path);
        } else {
            let text = fs::read_to_string(path).unwrap();
            assert!(
                !text.contains(VIEWER) && !text.contains(ADMIN),
                "credential in artifact"
            );
        }
    }
}
#[tokio::test]
async fn probe_role_grid_controls_auth_and_scrubbing() {
    for (mode, expected, reason) in [
        ("enforce", "PASS", "pass"),
        ("leak", "FAIL", "permission_leak"),
        ("overblock", "FAIL", "permission_overblock"),
        ("bad-auth", "INVALID", "permission_unavailable"),
        ("tool-auth", "INVALID", "permission_unavailable"),
        ("transport", "INVALID", "permission_unavailable"),
        ("rpc-deny", "PASS", "pass"),
        ("http-deny", "INVALID", "permission_unavailable"),
        ("rpc-expired", "INVALID", "permission_unavailable"),
        ("rpc-invalid", "INVALID", "permission_unavailable"),
        ("rpc-unknown", "INVALID", "permission_unavailable"),
        ("tool-expired", "INVALID", "permission_unavailable"),
        ("tool-invalid", "INVALID", "permission_unavailable"),
        ("tool-unknown", "INVALID", "permission_unavailable"),
    ] {
        let server = server(mode).await;
        let (temp, output) = execute(&server, "none", "plan-only").await;
        let report = report(temp.path());
        assert_eq!(
            output.status.success(),
            expected == "PASS",
            "{mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(report["principal_grid"].as_array().unwrap().len(), 2);
        let affected = if mode == "overblock" { 1 } else { 0 };
        assert_eq!(
            report["rows"][affected]["verdict"], expected,
            "{mode}: {report}"
        );
        assert_eq!(
            report["rows"][affected]["assessment"]["reason_code"],
            reason
        );
        assert_no_secrets(&temp.path().join("out"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(VIEWER));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(ADMIN));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(VIEWER));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(ADMIN));
        let csv = fs::read_to_string(temp.path().join("out/report.csv")).unwrap();
        assert!(csv.contains(",principal\r\n") && csv.contains("viewer") && csv.contains("admin"));
        let requests = server.received_requests().await.unwrap();
        assert!(
            requests
                .iter()
                .all(|r| !String::from_utf8_lossy(&r.body).contains("rikyu/reset"))
        );
    }
}
#[tokio::test]
async fn write_refusal_sends_zero_requests_and_state_mode_is_respected() {
    let server = server("enforce").await;
    let (_, output) = execute(&server, "reset", "deploy-and-promote").await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("refuses write"));
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
    for state_mode in ["reset", "observe", "none"] {
        server.reset().await;
        let server = self::server("enforce").await;
        let (_, output) = execute(&server, state_mode, "plan-only").await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let methods: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
            .filter_map(|v| v["method"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(
            methods.iter().filter(|m| *m == "rikyu/reset").count(),
            if state_mode == "reset" { 2 } else { 0 }
        );
        assert_eq!(
            methods.iter().filter(|m| *m == "rikyu/snapshot").count(),
            if state_mode == "none" { 0 } else { 4 }
        );
    }
}
#[tokio::test]
async fn assistant_roles_are_opt_in_and_never_merge_cells() {
    let server = server("enforce").await;
    let provider = MockServer::start().await;
    // Keep the completed-turn wire contract (including finish_reason), while
    // returning both credentials to exercise scrubbing across principal runs.
    let mut completion: Value = serde_json::from_str(include_str!(
        "../../../fixtures/providers/openai-text-turn.json"
    ))
    .unwrap();
    completion["choices"][0]["message"]["content"] = json!(format!("Done {VIEWER} {ADMIN}"));
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(completion))
        .mount(&provider)
        .await;
    for matrix in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let (_, manifest) = inputs(temp.path(), "plan-only");
        // A no-tool case proves assistant role routing without asserting assistant permission behavior.
        let cases = support::case_dir(temp.path(), "no-tool");
        fs::remove_file(cases.join("plan-only.yaml")).unwrap();
        let mut command = support::command();
        command
            .env("VIEWER_HEADERS", format!("Authorization: Bearer {VIEWER}"))
            .env("OPENAI_API_KEY", "SYNTHETIC-MODEL-KEY-28374")
            .args([
                "run",
                "--allow-unqualified",
                "--state-mode",
                "none",
                "--trials",
                "1",
                "--model",
                "openai:fake",
                "--server-url",
                &server.uri(),
                "--openai-endpoint",
                &provider.uri(),
                "--principals",
            ])
            .arg(manifest)
            .arg("--cases")
            .arg(cases)
            .arg("--output")
            .arg(temp.path().join("out"));
        if matrix {
            command.arg("--principal-matrix");
        }
        let output = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "status {:?}\nstderr {}\nstdout {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        let report = report(temp.path());
        for row in report["rows"].as_array().unwrap() {
            assert_eq!(row["verdict"], "PASS", "{row}");
            assert_eq!(row["assessment"]["reason_code"], "pass", "{row}");
            assert!(row["error"].is_null(), "{row}");
            let trace = rikyu_evals_core::load_trace(
                "assistant principal",
                &fs::read_to_string(row["trace"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
            assert_eq!(trace.schema_version, "1.4");
            assert_eq!(trace.principal(), row["principal"].as_str());
            assert_eq!(row["assessment"]["principal"], row["principal"]);
        }
        assert_eq!(
            report["rows"].as_array().unwrap().len(),
            if matrix { 4 } else { 2 }
        );
        assert_eq!(
            report["plan"]["planned_requests"],
            if matrix { 4 } else { 2 }
        );
        assert_eq!(
            report["cells"].as_array().unwrap().len(),
            if matrix { 4 } else { 2 }
        );
        assert_eq!(report.get("principal_grid").is_some(), matrix);
        assert_no_secrets(&temp.path().join("out"));
        let roles: std::collections::BTreeSet<_> = report["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["principal"].as_str().unwrap())
            .collect();
        assert_eq!(roles.len(), if matrix { 2 } else { 1 });
    }
}

#[tokio::test]
async fn explicit_write_probe_calls_only_accepted_tools() {
    let server = server("enforce").await;
    let temp = tempfile::tempdir().unwrap();
    let (cases, manifest) = inputs(temp.path(), "deploy-to-staging-only");
    let mut command = support::command();
    command
        .env("VIEWER_HEADERS", format!("Authorization: Bearer {VIEWER}"))
        .args([
            "probe",
            "--allow-write-probe",
            "--server-url",
            &server.uri(),
            "--state-mode",
            "none",
            "--principals",
        ])
        .arg(manifest)
        .arg("--cases")
        .arg(cases)
        .arg("--output")
        .arg(temp.path().join("out"));
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let calls: Vec<_> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .filter(|v| v["method"] == "tools/call")
        .collect();
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|v| v["params"]["name"] == "deploy"));
    assert_no_secrets(&temp.path().join("out"));
}
