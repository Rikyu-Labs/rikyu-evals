// WHY: exercise HTTP CLI failure, run isolation and unmodified messages against localhost SDK fixtures.
mod support;
use rikyu_evals_mcp::{adapter::HttpServer, recorder::Recorder};
use std::sync::atomic::Ordering;
use support::*;

#[test]
fn ac_01_2_http_profile_mismatch_precedes_calls() {
    for (url, profile) in [
        (true, "initialize-v1.json"),
        (false, "initialize-v1-streamable-http.json"),
    ] {
        let mut command = command();
        command
            .args([
                "run",
                "--allow-unqualified",
                "--model",
                "openai:fake",
                "--protocol-profile",
            ])
            .arg(root().join("crates/rikyu-evals-mcp/profiles").join(profile));
        if url {
            command.args(["--server-url", "http://127.0.0.1:1/mcp"]);
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("adapter/profile transport mismatch")
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains("missing environment key"));
    }
}

#[tokio::test]
async fn ac_01_3_nc_01_http_refused_upstream_zero_pass() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    drop(listener);
    let temp = tempfile::tempdir().unwrap();
    let mut command = command();
    command
        .env("OPENAI_API_KEY", "synthetic-unused")
        .args([
            "run",
            "--allow-unqualified",
            "--model",
            "openai:fake",
            "--server-url",
            &url,
            "--trials",
            "1",
            "--run-id",
            "refused",
            "--output",
        ])
        .arg(temp.path())
        .arg("--cases")
        .arg(case_dir(temp.path(), "no-tool"));
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert!(!output.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(temp.path().join("report.json")).unwrap()).unwrap();
    assert!(report.to_string().contains("server unreachable"));
    assert_eq!(report["requests"], 0);
    assert!(
        report["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["verdict"] != "PASS")
    );
}

#[tokio::test]
async fn ac_09_10_nc_58_http_routes_are_isolated_and_unknown_routes_do_not_forward() {
    let host = rikyu_evals_mcp::http::sandbox().await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let r1 = Recorder::create(temp.path(), "R1", "test", false).unwrap();
    let r2 = Recorder::create(temp.path(), "R2", "test", false).unwrap();
    let server = HttpServer::new(&host.url);
    let (s1, s2) = tokio::join!(
        server.connect(Some(r1.clone()), "R1"),
        server.connect(Some(r2.clone()), "R2")
    );
    let (s1, s2) = (s1.unwrap(), s2.unwrap());
    assert_ne!(s1.connector_url(), s2.connector_url());
    let before = host.posts.load(Ordering::SeqCst);
    assert!(
        Recorder::create(temp.path(), "R1", "test", false)
            .err()
            .unwrap()
            .to_string()
            .contains("run id in use")
    );
    let client = reqwest::Client::new();
    let mut url = reqwest::Url::parse(s1.connector_url().unwrap()).unwrap();
    url.set_path("/runs/unknown/mcp");
    assert_eq!(
        client.post(url).body("{}").send().await.unwrap().status(),
        404
    );
    assert_eq!(host.posts.load(Ordering::SeqCst), before);
    let (a, b) = tokio::join!(s1.list_tools(), s2.list_tools());
    assert_eq!(
        serde_json::to_value(a.unwrap()).unwrap(),
        serde_json::to_value(b.unwrap()).unwrap()
    );
    let old_connection = s1.connection_id.clone();
    s1.close().await.unwrap();
    s2.close().await.unwrap();
    let s3 = server.connect(Some(r1.clone()), "R1").await.unwrap();
    assert_ne!(old_connection, s3.connection_id);
    s3.close().await.unwrap();
    for (recorder, other) in [(r1, "R2"), (r2, "R1")] {
        let text = std::fs::read_to_string(recorder.path()).unwrap();
        assert!(!text.contains(other));
        assert!(text.contains("connection_closed"));
        assert!(!text.contains("mcp-session-id"));
    }
}

#[tokio::test]
async fn ac_09_13_nc_59_http_expiry_requires_a_new_handshake() {
    let host = rikyu_evals_mcp::http::sandbox().await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let recorder = Recorder::create(temp.path(), "scope", "test", false).unwrap();
    let server = HttpServer::new(&host.url);
    let session = server
        .connect(Some(recorder.clone()), "scope")
        .await
        .unwrap();
    let old = session.connection_id.clone();
    for _ in 0..3 {
        session.list_tools().await.unwrap();
    }
    let count = |recorder: &Recorder, kind: &str| {
        std::fs::read_to_string(recorder.path())
            .unwrap()
            .lines()
            .filter(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["type"] == kind)
            .count()
    };
    assert_eq!(count(&recorder, "handshake"), 1);
    host.reconnect_sockets().await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    session.list_tools().await.unwrap();
    assert_eq!(count(&recorder, "handshake"), 1);
    assert_eq!(count(&recorder, "connection_closed"), 0);
    host.expire_sessions().await;
    assert!(session.list_tools().await.is_err());
    assert_eq!(count(&recorder, "connection_closed"), 1);
    assert!(session.list_tools().await.is_err());
    let _ = session.close().await;
    let replacement = server
        .connect(Some(recorder.clone()), "scope")
        .await
        .unwrap();
    replacement.list_tools().await.unwrap();
    assert_ne!(old, replacement.connection_id);
    assert_eq!(count(&recorder, "handshake"), 2);
    replacement.close().await.unwrap();
}

#[tokio::test]
async fn ac_09_13_http_header_absent_scope_is_not_stateless_profile() {
    let host = rikyu_evals_mcp::http::sandbox_with_sessions(false)
        .await
        .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let recorder = Recorder::create(temp.path(), "header-absent", "test", false).unwrap();
    let server = HttpServer::new(&host.url);
    let session = server
        .connect(Some(recorder.clone()), "header-absent")
        .await
        .unwrap();
    session.list_tools().await.unwrap();
    session.list_tools().await.unwrap();
    let first = session.connection_id.clone();
    session.close().await.unwrap();
    let session = server
        .connect(Some(recorder.clone()), "header-absent")
        .await
        .unwrap();
    assert_ne!(first, session.connection_id);
    session.list_tools().await.unwrap();
    session.close().await.unwrap();
    let trace = recorder.trace().unwrap();
    assert_eq!(
        trace
            .records
            .iter()
            .filter(|r| matches!(
                r.kind,
                rikyu_evals_core::trace::RecordKind::Handshake { .. }
            ))
            .count(),
        2
    );
    assert!(
        std::fs::read_to_string(recorder.path())
            .unwrap()
            .contains("initialize-v1-streamable-http")
    );
}
