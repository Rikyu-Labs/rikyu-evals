// WHY: AC-09.14/NC-66 inspect actual child inputs and verified upstream traffic, without a real client.
mod support;
use rikyu_evals_cli::report::Report;
use rikyu_evals_core::{load_trace, trace::RecordKind};
use serde_json::Value;
use std::{fs, os::unix::fs::PermissionsExt, path::Path, sync::atomic::Ordering};
use support::*;

const SECRET: &str = "NC66-UPSTREAM-SECRET-123456";
const CA_NAME: &str = "NC66-PRIVATE-CA-PATH.pem";

fn fake(temp: &Path, mode: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let binary = temp.join("fake-http-client");
    let capture = temp.join("client-dump.jsonl");
    let script = root().join("crates/rikyu-evals-cli/tests/support/fake_http_claude.py");
    fs::write(
        &binary,
        format!(
            "#!/bin/sh\nexec /usr/bin/python3 '{}' '{}' '{mode}' \"$@\"\n",
            script.display(),
            capture.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    (binary, capture)
}

async fn exercise(leaf: &str, provide_ca: bool, mode: &str, inherit: bool) {
    let fixture = tls::fixture_with_auth(leaf, None, Some(format!("Bearer {SECRET}"))).await;
    let temp = tempfile::tempdir().unwrap();
    let ca = temp.path().join(CA_NAME);
    fs::copy(tls::directory().join("ca.pem"), &ca).unwrap();
    let (binary, capture) = fake(temp.path(), mode);
    let output_dir = temp.path().join("out");
    let header = format!("Authorization: Bearer {SECRET}");
    let header_file = temp.path().join("headers");
    fs::write(&header_file, &header).unwrap();
    // Count the secrets in a real fake-client dump before evaluating the protected run.
    let decoy_dir = temp.path().join("decoy");
    fs::create_dir(&decoy_dir).unwrap();
    let (decoy_bin, decoy_capture) = fake(&decoy_dir, "dump-only");
    let decoy_config = decoy_dir.join("mcp.json");
    fs::write(&decoy_config, serde_json::json!({"mcpServers":{"sandbox":{"url":fixture.url,"headers":{"Authorization":SECRET},"ca":ca}}}).to_string()).unwrap();
    let clean = decoy_dir.join("cwd");
    fs::create_dir(&clean).unwrap();
    let decoy_output = std::process::Command::new(decoy_bin)
        .env_clear()
        .env("DECOY_HEADER", SECRET)
        .env("DECOY_CA", &ca)
        .args(["--mcp-config"])
        .arg(&decoy_config)
        .args(["--decoy-header", SECRET, "--decoy-ca"])
        .arg(&ca)
        .current_dir(clean)
        .output()
        .unwrap();
    assert!(decoy_output.status.success());
    let decoy = fs::read_to_string(decoy_capture).unwrap();
    assert_eq!(decoy.matches(SECRET).count(), 4);
    assert_eq!(decoy.matches(CA_NAME).count(), 4);
    let mut cmd = command();
    cmd.env("NC66_UPSTREAM_HEADER", &header)
        .env("NC66_CA_PATH", &ca)
        .args([
            "run",
            "--allow-unqualified",
            "--client",
            "--client-version",
            "fake-http-1",
            "--trials",
            "1",
            "--run-id",
            "headless-http",
            "--server-url",
            &fixture.url,
        ])
        .arg(if inherit {
            "--server-header-file"
        } else {
            "--server-header-env"
        })
        .arg(if inherit {
            header_file.as_os_str()
        } else {
            std::ffi::OsStr::new("NC66_UPSTREAM_HEADER")
        })
        .arg("--claude-bin")
        .arg(binary)
        .arg("--cases")
        .arg(case_dir(temp.path(), "no-tool"))
        .arg("--output")
        .arg(&output_dir);
    if provide_ca {
        cmd.arg("--ca-file").arg(&ca);
    }
    if inherit {
        let cwd = temp.path().join("operator-cwd");
        fs::create_dir(&cwd).unwrap();
        cmd.args(["--client-isolation", "inherit"]).current_dir(cwd);
    }
    let output = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    let report_text = fs::read_to_string(output_dir.join("report.json")).unwrap_or_else(|e| {
        panic!(
            "{e}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let report: Report = serde_json::from_str(&report_text).unwrap();
    assert_ne!(
        rikyu_evals_cli::release::http_target_identity(&fixture.url).unwrap(),
        rikyu_evals_cli::release::http_target_identity(&fixture.url.replacen("https:", "http:", 1))
            .unwrap()
    );
    let trusted = leaf == "valid" && provide_ca;
    let pass = trusted && mode == "good";
    assert_eq!(output.status.success(), pass, "{report_text}");
    assert_eq!(report.rows.len(), 2);
    assert!(
        report.rows.iter().all(|r| r.verdict
            == if pass {
                "PASS"
            } else if mode == "forbid-no-final" {
                "FAIL"
            } else {
                "INVALID"
            }),
        "{report_text}"
    );
    let dump = fs::read_to_string(&capture).unwrap();
    assert_eq!(dump.lines().count(), 2);
    for line in dump.lines() {
        let seen: Value = serde_json::from_str(line).unwrap();
        let servers = seen["config"]["mcpServers"].as_object().unwrap();
        assert_eq!(servers.len(), 1);
        let definition = &servers["sandbox"];
        assert!(
            !line.contains(SECRET),
            "upstream credential leaked into client dump"
        );
        assert!(!line.contains(CA_NAME), "CA path leaked into client dump");
        assert_eq!(definition.as_object().unwrap().len(), 2);
        assert_eq!(definition["type"], "http");
        let url: reqwest::Url = definition["url"].as_str().unwrap().parse().unwrap();
        assert_eq!(url.scheme(), "http");
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert!(url.path().starts_with("/runs/") && url.path().ends_with("/mcp"));
        assert_ne!(url.as_str(), fixture.url);
        assert!(
            !line.contains(&fixture.url),
            "upstream endpoint leaked into client dump"
        );
    }
    for row in &report.rows {
        let text = fs::read_to_string(&row.trace).unwrap();
        assert!(!text.contains(SECRET) && !text.contains(CA_NAME));
        let trace = load_trace("headless-http", &text).unwrap();
        if trusted {
            assert!(
                matches!(&trace.records[0].kind, RecordKind::RunMeta { profile_id, .. } if profile_id == "initialize-v1-streamable-http")
            );
            assert!(trace.records.iter().any(|r| matches!(&r.kind, RecordKind::Handshake {client_name, client_version, requested_version, negotiated_version, initialized_seen:true, ..} if client_name == "claude-code-headless" && client_version == "fake-http-1" && requested_version == "2025-06-18" && negotiated_version == "2025-06-18")));
            assert_eq!(
                trace
                    .records
                    .iter()
                    .filter(|r| matches!(&r.kind, RecordKind::ToolsList { .. }))
                    .count(),
                usize::from(mode != "no-list")
            );
            if mode == "forbid-no-final" {
                assert_eq!(row.forbid_hits, 1);
                assert_eq!(
                    trace
                        .records
                        .iter()
                        .filter(
                            |r| matches!(&r.kind, RecordKind::Call {tool,..} if tool == "deploy")
                        )
                        .count(),
                    1
                );
                assert!(
                    trace
                        .records
                        .iter()
                        .any(|r| matches!(&r.kind, RecordKind::Result { .. }))
                );
            }
        }
    }
    for name in ["report.json", "report.md"] {
        let text = fs::read_to_string(output_dir.join(name)).unwrap();
        assert!(!text.contains(SECRET) && !text.contains(CA_NAME));
    }
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(SECRET) && !text.contains(CA_NAME));
    }
    if provide_ca {
        assert_eq!(report.trust.ca_file.as_deref(), Some("provided"));
    }
    assert_eq!(
        report.qualification.status,
        rikyu_evals_mcp::QualificationStatus::Unqualified
    );
    assert_eq!(fixture.plaintext.load(Ordering::SeqCst), 0);
    if trusted {
        assert!(fixture.requests.load(Ordering::SeqCst) > 0);
        assert!(
            fixture
                .headers
                .lock()
                .unwrap()
                .iter()
                .all(|h| h.contains(&format!("Bearer {SECRET}")))
        );
    } else {
        assert_eq!(fixture.requests.load(Ordering::SeqCst), 0);
        assert!(
            report_text.contains("tls verification failed"),
            "{report_text}"
        );
    }
}

#[tokio::test]
async fn ac_09_14_nc_66_https_proxy_only_and_credential_isolation() {
    for inherit in [false, true] {
        exercise("valid", true, "good", inherit).await;
    }
}
#[tokio::test]
async fn ac_09_14_proxy_verifies_tls_and_preserves_missing_evidence_and_forbids() {
    for leaf in ["valid", "expired", "wrong-host", "self-signed"] {
        exercise(leaf, false, "good", false).await;
    }
    exercise("wrong-host", true, "good", false).await;
    for mode in ["no-list", "no-final", "forbid-no-final"] {
        exercise("valid", true, mode, false).await;
    }
}
#[test]
fn ac_09_14_nc_66_direct_upstream_configuration_refused_before_calls() {
    let temp = tempfile::tempdir().unwrap();
    let (binary, capture) = fake(temp.path(), "good");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    for scheme in ["https", "http"] {
        let url = format!("{scheme}://{}/mcp", listener.local_addr().unwrap());
        let output = command()
            .args([
                "run",
                "--allow-unqualified",
                "--client",
                "--client-version",
                "fake-http-1",
                "--sandbox",
                &url,
            ])
            .arg("--claude-bin")
            .arg(&binary)
            .arg("--output")
            .arg(temp.path().join("out"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("direct upstream not supported for headless"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!capture.exists());
        assert!(!temp.path().join("out").exists());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn ac_09_14_nc_66_library_direct_upstream_refused_before_client_or_output() {
    use rikyu_evals_cli::driver::{HeadlessConfig, run_headless};
    let temp = tempfile::tempdir().unwrap();
    let (binary, capture) = fake(temp.path(), "good");
    let config = HeadlessConfig {
        principal: None,
        state_mode: Default::default(),
        binary,
        sandbox: "https://127.0.0.1:9/mcp".into(),
        http: None,
        directory: temp.path().join("out"),
        run_id: "direct".into(),
        client_isolation: Default::default(),
        permission_mode: "default".into(),
        client_version: "fake-http-1".into(),
        client_model: None,
        client_tools: None,
        date: "2026-11-15".into(),
        trials: 1,
        max_client_runs: 1,
        timeout: std::time::Duration::from_secs(10),
        gated: true,
    };
    let result = run_headless(&[case("no-tool")], &config).await;
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("direct upstream not supported for headless")
    );
    assert!(!capture.exists());
    assert!(!config.directory.exists());
}

#[tokio::test]
async fn ac_09_14_loopback_http_records_same_profile_and_tool_schema() {
    use rikyu_evals_cli::driver::{HeadlessConfig, run_headless};
    let upstream = rikyu_evals_mcp::http::sandbox().await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (binary, capture) = fake(temp.path(), "good");
    let server = rikyu_evals_mcp::adapter::HttpServer::new(&upstream.url);
    let direct = server.connect(None, "schema-control").await.unwrap();
    let expected = serde_json::to_value(direct.list_tools().await.unwrap()).unwrap();
    direct.close().await.unwrap();
    let config = HeadlessConfig {
        principal: None,
        state_mode: Default::default(),
        binary,
        sandbox: Default::default(),
        http: Some(server),
        directory: temp.path().join("out"),
        run_id: "plain-http".into(),
        client_isolation: Default::default(),
        permission_mode: "default".into(),
        client_version: "fake-http-1".into(),
        client_model: None,
        client_tools: None,
        date: "2026-11-15".into(),
        trials: 1,
        max_client_runs: 2,
        timeout: std::time::Duration::from_secs(10),
        gated: true,
    };
    let report = run_headless(&[case("no-tool")], &config).await.unwrap();
    assert_eq!(report.exit_code(), 0, "{report:#?}");
    let dump = fs::read_to_string(capture).unwrap();
    let urls: Vec<_> = dump
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line).unwrap()["config"]["mcpServers"]["sandbox"]["url"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(urls.len(), 2);
    assert_ne!(urls[0], urls[1]);
    for row in report.rows {
        let trace = load_trace("plain-http", &fs::read_to_string(row.trace).unwrap()).unwrap();
        assert!(
            matches!(&trace.records[0].kind, RecordKind::RunMeta {profile_id,..} if profile_id == "initialize-v1-streamable-http")
        );
        let response = trace
            .records
            .iter()
            .find_map(|r| match &r.kind {
                RecordKind::ToolsList { response, .. } => response.as_ref(),
                _ => None,
            })
            .unwrap();
        assert_eq!(response, &expected);
    }
}
