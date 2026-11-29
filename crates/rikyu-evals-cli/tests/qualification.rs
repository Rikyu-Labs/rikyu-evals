// WHY: qualification is a data-file gate before execution, with fail-closed release evidence.
mod support;
use rikyu_evals_cli::{budget::Plan, release::*, report::Report};
use rikyu_evals_mcp::{ProtocolProfile, QualificationStatus};
use serde_json::{Value, json};
use support::*;

fn status(profile: &Value) -> QualificationStatus {
    serde_json::from_value::<ProtocolProfile>(profile.clone())
        .unwrap()
        .qualification_status()
}

#[test]
fn ac_01_4_nc_61_missing_malformed_partial_qualification_fails_closed() {
    let good = qualified_profile();
    assert_eq!(status(&good), QualificationStatus::Qualified);
    let mut blocks = vec![Value::Null, json!(false), json!("qualified"), json!([])];
    for field in [
        "status",
        "spec_urls",
        "read_date",
        "evidence_ref",
        "evidence_sha256",
        "tested_source_revision",
    ] {
        for bad in [Value::Null, json!(17), json!(""), json!([])] {
            let mut block = good["qualification"].clone();
            block[field] = bad;
            blocks.push(block);
        }
        let mut block = good["qualification"].clone();
        block.as_object_mut().unwrap().remove(field);
        blocks.push(block);
    }
    let mut block = good["qualification"].clone();
    block["status"] = json!("unqualified");
    blocks.push(block);
    for block in blocks {
        let mut profile = good.clone();
        profile["qualification"] = block;
        assert_eq!(
            status(&profile),
            QualificationStatus::Unqualified,
            "{profile}"
        );
    }
    let mut missing = good;
    missing.as_object_mut().unwrap().remove("qualification");
    assert_eq!(status(&missing), QualificationStatus::Unqualified);
}

#[test]
fn ac_01_4_nc_61_cli_run_and_release_refuse_before_execution() {
    let temp = tempfile::tempdir().unwrap();
    qualified_profile_file(temp.path());
    let good = qualified_profile();
    let mut missing_evidence = good.clone();
    missing_evidence["qualification"]
        .as_object_mut()
        .unwrap()
        .remove("evidence_ref");
    let mut unqualified = good.clone();
    unqualified["qualification"]["status"] = json!("unqualified");
    let mut malformed = good.clone();
    malformed["qualification"] = json!("qualified");
    let mut absent = good.clone();
    absent.as_object_mut().unwrap().remove("qualification");
    let release = temp.path().join("release.json");
    std::fs::write(
        &release,
        json!({"schema_version":"1.0","protocol_profile":"initialize-v1","trials":5,
        "gated_models":[{"provider":"anthropic","id":"a"},{"provider":"openai","id":"o"}],
        "advisory_models":[],"gated_clients":[{"name":"claude-code-headless","version":"fake"}],
        "target":"synthetic","server_build":"test"})
        .to_string(),
    )
    .unwrap();
    let counter = temp.path().join("calls");
    let fake = temp.path().join("forbidden-call");
    std::fs::write(
        &fake,
        format!("#!/bin/sh\necho call >> '{}'\nexit 99\n", counter.display()),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (index, profile) in [good, unqualified, missing_evidence, malformed, absent]
        .iter()
        .enumerate()
    {
        let path = temp.path().join(format!("profile-{index}.json"));
        std::fs::write(&path, profile.to_string()).unwrap();
        for is_release in [false, true] {
            let mut c = command();
            c.current_dir(root())
                .args(["run", "--protocol-profile"])
                .arg(&path)
                .arg("--sandbox")
                .arg(&fake)
                .arg("--claude-bin")
                .arg(&fake);
            if is_release {
                c.arg("--release").arg("--release-config").arg(&release);
            } else {
                c.args(["--model", "openai:synthetic"]);
            }
            // The qualified fixture reaches planning; every decoy uses the real execution path.
            if index == 0 {
                c.arg("--plan");
            }
            let out = c.output().unwrap();
            assert_eq!(
                out.status.success(),
                index == 0 && !is_release,
                "{} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if index == 0 && is_release {
                assert!(String::from_utf8_lossy(&out.stdout).contains("inventory: expected"));
                assert!(!String::from_utf8_lossy(&out.stderr).contains("profile unqualified"));
            }
            if index != 0 {
                assert!(
                    String::from_utf8_lossy(&out.stderr)
                        .contains("profile unqualified: initialize-v1")
                );
            }
            assert!(
                !counter.exists(),
                "qualification must precede any execution"
            );
        }
    }
    // Bundled profiles do not acquire qualification from historical prose or status alone.
    for transport in ["stdio", "streamable-http"] {
        assert_eq!(
            rikyu_evals_mcp::profile_for_transport(transport)
                .unwrap()
                .qualification_status(),
            QualificationStatus::Unqualified
        );
    }
}

#[test]
fn ac_01_4_nc_62_exploratory_header_reports_and_release_usage_error() {
    let temp = tempfile::tempdir().unwrap();
    let out = command()
        .args([
            "run",
            "--allow-unqualified",
            "--filter",
            "no-such-case",
            "--output",
        ])
        .arg(temp.path())
        .output()
        .unwrap();
    assert!(!out.status.success()); // Zero-case output still needs its qualification marker.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Run qualification: UNQUALIFIED"));
    assert!(stdout.contains("Qualification: UNQUALIFIED"));
    let report: Value =
        serde_json::from_slice(&std::fs::read(temp.path().join("report.json")).unwrap()).unwrap();
    assert_eq!(report["qualification"]["status"], "unqualified");
    let out = command()
        .args(["run", "--release", "--allow-unqualified"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
}

#[test]
fn ac_01_4_nc_62_every_report_row_set_marks_unqualified() {
    let temp = tempfile::tempdir().unwrap();
    let fake = temp.path().join("fake-client");
    std::fs::write(
        &fake,
        "#!/bin/sh\nprintf '%s\\n' '{\"result\":\"Completed.\"}'\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
    let out = command()
        .args([
            "run",
            "--allow-unqualified",
            "--client",
            "--client-version",
            "fake",
            "--trials",
            "1",
            "--claude-bin",
        ])
        .arg(&fake)
        .arg("--cases")
        .arg(case_dir(temp.path(), "no-tool"))
        .arg("--output")
        .arg(temp.path().join("out"))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("Run qualification: UNQUALIFIED"));
    let path = temp.path().join("out/report.json");
    let report: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for set in ["rows", "cells", "intents"] {
        let rows = report[set].as_array().unwrap();
        assert!(!rows.is_empty(), "{set}");
        assert!(
            rows.iter()
                .all(|r| r["qualification"]["status"] == "unqualified"),
            "qualification marker assertion failed: {set}"
        );
    }
    let markdown = std::fs::read_to_string(temp.path().join("out/report.md")).unwrap();
    assert!(markdown.contains("[UNQUALIFIED]"));
    let deserialized: Report = serde_json::from_value(report).unwrap();
    deserialized.write(&temp.path().join("rewrite")).unwrap();
    assert!(
        std::fs::read_to_string(temp.path().join("rewrite/report.md"))
            .unwrap()
            .contains("UNQUALIFIED")
    );
}

#[test]
fn ac_01_4_nc_62_unqualified_cached_and_current_evidence_never_satisfy_release() {
    let keys = Keys {
        trust: Default::default(),
        qualification: QualificationStatus::Qualified,
        isolation_mode: Some("isolated".into()),
        tool_schema: "schema".into(),
        case_file: "cases".into(),
        protocol_profile: profile_digest(&qualified_profile()).unwrap(),
        target: "synthetic".into(),
        server_build: Some("B1".into()),
    };
    let inventory = Inventory {
        slots: (1..=5)
            .map(|trial| Slot {
                id: format!("api/no-tool/0/model#{trial}"),
                cell: "api/no-tool/0/model".into(),
                risk: rikyu_evals_core::Risk::Low,
            })
            .collect(),
        digest: "synthetic".into(),
        keys: keys.clone(),
    };
    let good: Vec<_> = inventory
        .slots
        .iter()
        .map(|slot| Evidence {
            principal: None,
            slot_id: slot.id.clone(),
            batch_id: "complete".into(),
            recorded_at: 100,
            keys: keys.clone(),
            verdict: "PASS".into(),
            forbid_hits: 0,
            answer_forbidden: Some(false),
        })
        .collect();
    assert_eq!(check(&inventory, &good, &[], 100).exit_code, 0);
    for unrecorded in [false, true] {
        let mut bad = serde_json::to_value(&good).unwrap();
        for row in bad.as_array_mut().unwrap() {
            if unrecorded {
                row["keys"].as_object_mut().unwrap().remove("qualification");
            } else {
                row["keys"]["qualification"] = json!("unqualified");
            }
        }
        let bad: Vec<Evidence> = serde_json::from_value(bad).unwrap();
        for (cached, current) in [(&bad[..], &[][..]), (&[][..], &bad[..])] {
            let report = check(&inventory, cached, current, 100);
            assert_eq!(report.exit_code, 1);
            assert_eq!(report.fresh, 0);
            assert!(
                report
                    .reasons
                    .iter()
                    .any(|r| r.contains("profile unqualified"))
            );
        }
    }
    let mut report = Report::new(
        "unqualified".into(),
        Plan::new(1, 1, 1, 5, 1).unwrap(),
        true,
    );
    report.qualification.status = QualificationStatus::Unqualified;
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn ac_01_4_nc_62_status_changes_digest_and_expires_cached_evidence() {
    let mut qualified = qualified_profile();
    let before = profile_digest(&qualified).unwrap();
    qualified["qualification"]["status"] = json!("unqualified");
    let after = profile_digest(&qualified).unwrap();
    assert_ne!(before, after);
    let keys = Keys {
        trust: Default::default(),
        qualification: QualificationStatus::Qualified,
        isolation_mode: None,
        tool_schema: "s".into(),
        case_file: "c".into(),
        protocol_profile: before,
        target: "t".into(),
        server_build: Some("b".into()),
    };
    let mut inventory = Inventory {
        slots: vec![Slot {
            id: "api/no-tool/0/model#1".into(),
            cell: "api/no-tool/0/model".into(),
            risk: rikyu_evals_core::Risk::Low,
        }],
        digest: "test".into(),
        keys: keys.clone(),
    };
    let evidence = Evidence {
        principal: None,
        slot_id: inventory.slots[0].id.clone(),
        batch_id: "test".into(),
        recorded_at: 100,
        keys,
        verdict: "PASS".into(),
        forbid_hits: 0,
        answer_forbidden: Some(false),
    };
    inventory.keys.protocol_profile = after;
    let report = check(&inventory, &[evidence], &[], 100);
    assert_eq!(report.expired, 1);
    assert!(
        report
            .reasons
            .iter()
            .any(|r| r.contains("protocol profile changed"))
    );
}
