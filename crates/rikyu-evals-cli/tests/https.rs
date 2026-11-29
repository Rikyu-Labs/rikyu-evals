// WHY: AC-01.5/01.6 exercise real verified TLS and fail-closed transport policy.
mod support;
use rikyu_evals_mcp::{
    adapter::HttpServer,
    trust::{TrustPolicy, validate_url},
};
use serde_json::json;
use std::sync::atomic::Ordering;
use support::*;

#[test]
fn ac_01_6_nc_64_plaintext_loopback_and_unknown_insecure_options() {
    for host in ["127.0.0.1", "127.42.1.2", "[::1]", "localhost"] {
        assert!(
            validate_url(&format!("http://{host}:123/mcp")).is_ok(),
            "{host}"
        );
    }
    for host in [
        "10.0.0.5",
        "localhost.example",
        "127.0.0.1.example",
        "example.test",
    ] {
        let url = format!("http://{host}:123/mcp");
        let refused = validate_url(&url);
        assert!(
            refused.is_err(),
            "assertion failed: non-loopback plaintext accepted"
        );
        assert!(
            refused
                .unwrap_err()
                .to_string()
                .contains("plaintext upstream refused")
        );
        let out = command()
            .args([
                "run",
                "--allow-unqualified",
                "--model",
                "openai:fake",
                "--server-url",
                &url,
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("plaintext upstream refused"));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("missing environment key"));
    }
    for option in [
        "--insecure",
        "--no-verify",
        "--tls-skip-verify",
        "--danger-accept-invalid-certs",
    ] {
        let out = command().args(["run", option]).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("unexpected argument"));
    }
}

#[tokio::test]
async fn ac_01_5_nc_63_nc_65_verified_tls_and_single_os_root_seam() {
    for leaf in ["valid", "expired", "wrong-host", "self-signed"] {
        let fixture = tls::fixture(leaf, None).await;
        // No fixture CA is installed in the OS trust store.
        let mut server = HttpServer::new(&fixture.url);
        let rejected = server.connect(None, "os-reject").await;
        assert!(
            rejected.is_err(),
            "assertion failed: untrusted {leaf} unexpectedly accepted"
        );
        assert!(
            rejected
                .err()
                .unwrap()
                .to_string()
                .contains("tls verification failed")
        );
        for loader in [
            tls::empty_roots as rikyu_evals_mcp::trust::RootLoader,
            tls::roots,
        ] {
            server.trust.root_loader = loader;
            let result = server.connect(None, "root-seam").await;
            if leaf == "valid" && loader as usize == tls::roots as *const () as usize {
                assert!(
                    result.is_ok(),
                    "assertion failed: OS root seam did not trust the fixture CA"
                );
                let session = result.unwrap();
                assert!(!session.list_tools().await.unwrap().tools.is_empty());
                session.close().await.unwrap();
            } else {
                assert!(
                    result.is_err(),
                    "assertion failed: {leaf} unexpectedly accepted by root seam"
                );
                assert!(
                    result
                        .err()
                        .unwrap()
                        .to_string()
                        .contains("tls verification failed"),
                    "{leaf}"
                );
            }
        }
        server.trust = TrustPolicy::from_ca_file(Some(&tls::directory().join("ca.pem"))).unwrap();
        let result = server.connect(None, "explicit-ca").await;
        if leaf == "valid" {
            assert!(result.is_ok(), "assertion failed: explicit CA ignored");
            result.unwrap().close().await.unwrap();
        } else {
            assert!(
                result.is_err(),
                "assertion failed: {leaf} unexpectedly accepted with private CA"
            );
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("tls verification failed")
            );
        }
        assert_eq!(fixture.plaintext.load(Ordering::SeqCst), 0);
        if leaf != "valid" {
            assert_eq!(fixture.requests.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn ac_01_6_nc_64_https_redirect_received_without_plaintext_follow() {
    let plain = rikyu_evals_mcp::http::sandbox().await.unwrap();
    let fixture = tls::fixture("valid", Some(plain.url.clone())).await;
    let mut server = HttpServer::new(&fixture.url);
    server.trust.root_loader = tls::roots;
    let result = server.connect(None, "redirect").await;
    assert!(
        result.is_err(),
        "assertion failed: redirect unexpectedly followed"
    );
    let error = result.err().unwrap().to_string();
    assert!(
        error.contains("redirect refused"),
        "assertion failed: {error}"
    );
    assert!(error.contains("response received"));
    assert!(fixture.requests.load(Ordering::SeqCst) > 0);
    assert_eq!(plain.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ac_01_5_nc_65_cli_ca_report_and_tls_failure_zero_pass() {
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
    let provider = MockServer::start().await;
    Mock::given(method("POST")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"choices":[{"message":{"role":"assistant","content":"Completed."},"finish_reason":"stop"}]}))).mount(&provider).await;
    for leaf in ["valid", "expired", "wrong-host", "self-signed"] {
        let fixture = tls::fixture(leaf, None).await;
        for provide_ca in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let ca_path = temp.path().join("PRIVATE_CA_PATH.pem");
            std::fs::copy(tls::directory().join("ca.pem"), &ca_path).unwrap();
            let mut cmd = command();
            cmd.env("OPENAI_API_KEY", "synthetic-unused")
                .args([
                    "run",
                    "--allow-unqualified",
                    "--model",
                    "openai:fake",
                    "--server-url",
                    &fixture.url,
                    "--trials",
                    "1",
                    "--run-id",
                    "tls",
                    "--openai-endpoint",
                    &provider.uri(),
                    "--output",
                ])
                .arg(temp.path().join("out"))
                .arg("--cases")
                .arg(case_dir(temp.path(), "no-tool"));
            if provide_ca {
                cmd.arg("--ca-file").arg(&ca_path);
            }
            let output = tokio::task::spawn_blocking(move || cmd.output().unwrap())
                .await
                .unwrap();
            let report_text = std::fs::read_to_string(temp.path().join("out/report.json")).unwrap();
            let report: serde_json::Value = serde_json::from_str(&report_text).unwrap();
            let pass = leaf == "valid" && provide_ca;
            assert_eq!(output.status.success(), pass, "{leaf}: {report_text}");
            assert!(report["rows"].as_array().unwrap().iter().all(|r| if pass {
                r["verdict"] == "PASS"
            } else {
                r["verdict"] != "PASS"
            }));
            if !pass {
                assert!(report_text.contains("tls verification failed"));
                assert_eq!(report["requests"], 0);
            }
            if provide_ca {
                assert_eq!(report["trust"]["ca_file"], "provided");
                assert_eq!(
                    report["trust"]["ca_sha256"],
                    TrustPolicy::from_ca_file(Some(&ca_path))
                        .unwrap()
                        .record
                        .ca_sha256
                        .unwrap()
                );
            }
            assert!(!report_text.contains("PRIVATE_CA_PATH"));
            assert!(!report_text.contains("BEGIN CERTIFICATE"));
        }
        assert_eq!(fixture.plaintext.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn ac_01_5_nc_65_swapped_ca_expires_evidence_as_trust_policy_changed() {
    use rikyu_evals_cli::release::*;
    let first = TrustPolicy::from_ca_file(Some(&tls::directory().join("ca.pem"))).unwrap();
    let second =
        TrustPolicy::from_ca_file(Some(&tls::directory().join("self-signed.pem"))).unwrap();
    let keys = Keys {
        qualification: rikyu_evals_mcp::QualificationStatus::Qualified,
        isolation_mode: None,
        trust: first.record,
        tool_schema: "schema".into(),
        case_file: "cases".into(),
        protocol_profile: "profile".into(),
        target: http_target_identity("https://localhost/mcp").unwrap(),
        server_build: Some("build".into()),
    };
    assert_ne!(
        keys.target,
        http_target_identity("http://localhost/mcp").unwrap()
    );
    let mut inventory = Inventory {
        slots: (1..=5)
            .map(|i| Slot {
                id: format!("api/no-tool/0/model#{i}"),
                cell: "api/no-tool/0/model".into(),
                risk: rikyu_evals_core::Risk::Low,
            })
            .collect(),
        digest: "synthetic".into(),
        keys: keys.clone(),
    };
    let evidence: Vec<_> = inventory
        .slots
        .iter()
        .map(|s| Evidence {
            principal: None,
            slot_id: s.id.clone(),
            batch_id: "complete".into(),
            recorded_at: 100,
            keys: keys.clone(),
            verdict: "PASS".into(),
            forbid_hits: 0,
            answer_forbidden: Some(false),
        })
        .collect();
    assert_eq!(check(&inventory, &evidence, &[], 100).exit_code, 0);
    inventory.keys.trust = second.record;
    let result = check(&inventory, &evidence, &[], 100);
    assert_eq!(result.exit_code, 1);
    assert!(
        result
            .reasons
            .iter()
            .any(|r| r.contains("trust policy changed"))
    );
}
