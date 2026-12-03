// WHY: share only fresh synthetic fixtures and local binary paths across offline contract tests.
#![allow(dead_code)]
use rikyu_evals_core::{Case, load_case, load_fixtures, load_ontology};
use std::path::{Path, PathBuf};

pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
pub fn case(intent: &str) -> Case {
    load_case(
        intent,
        &std::fs::read_to_string(root().join(format!("fixtures/cases/{intent}.yaml"))).unwrap(),
        &load_ontology(
            "ontology",
            include_str!("../../../../fixtures/ontology.yaml"),
        )
        .unwrap(),
        &load_fixtures(
            "fixtures",
            include_str!("../../../../fixtures/fixtures.yaml"),
        )
        .unwrap(),
    )
    .unwrap()
}
pub fn sandbox() -> PathBuf {
    let path = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("rikyu-evals-sandbox");
    assert!(
        path.exists(),
        "build sandbox first with cargo build --workspace"
    );
    path
}
pub fn command() -> std::process::Command {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_rikyu-evals"));
    c.env_clear();
    c
}
pub fn case_dir(temp: &Path, intent: &str) -> PathBuf {
    let path = temp.join("cases");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::copy(
        root().join(format!("fixtures/cases/{intent}.yaml")),
        path.join(format!("{intent}.yaml")),
    )
    .unwrap();
    path
}

/// Synthetic qualification metadata for contract fixtures, never product qualification evidence.
pub fn qualified_profile() -> serde_json::Value {
    let mut profile: serde_json::Value = serde_json::from_str(include_str!(
        "../../../rikyu-evals-mcp/profiles/initialize-v1.json"
    ))
    .unwrap();
    profile["qualification"] = serde_json::json!({
        "status": "qualified", "spec_urls": ["https://spec.invalid/synthetic"],
        "read_date": "2026-11-14", "evidence_ref": "synthetic-test-evidence",
        "evidence_sha256": rikyu_evals_cli::provenance::digest(b"synthetic qualification evidence\n"),
        "tested_source_revision": rikyu_evals_cli::BUILD_REVISION
    });
    profile
}
pub fn qualified_profile_file(temp: &Path) -> PathBuf {
    std::fs::write(
        temp.join("synthetic-test-evidence"),
        b"synthetic qualification evidence\n",
    )
    .unwrap();
    let path = temp.join("synthetic-qualified-profile.json");
    std::fs::write(&path, serde_json::to_string(&qualified_profile()).unwrap()).unwrap();
    path
}

pub mod tls;

/// Check persisted runner evidence through both the shared scorer and the offline CLI.
pub fn assert_state_mode_replay(
    row: &rikyu_evals_cli::report::Row,
    case: &Case,
    mode: rikyu_evals_cli::executor::StateMode,
) {
    use rikyu_evals_core::{load_trace, score, scorer::StateEvidence};
    use serde_json::{Value, json};
    let source = std::fs::read_to_string(&row.trace).unwrap();
    let (header, rest) = source.split_once('\n').unwrap();
    let header: Value = serde_json::from_str(header).unwrap();
    assert_eq!(header["schema_version"], "1.4");
    assert_eq!(header["state_mode"], mode.as_str());
    let trace = load_trace("persisted runner trace", &source).unwrap();
    let replay = score(
        case,
        row.variant,
        &trace,
        &row.trial_id,
        &StateEvidence::from_trace(&trace, &row.trial_id),
    );
    assert_eq!(json!(replay.verdict), row.verdict);
    assert_eq!(replay.reason_code, row.assessment["reason_code"]);
    assert_eq!(replay.forbid_hits, row.forbid_hits);

    // Complete reset evidence isolates the marker's effect: snapshots alone must
    // never turn observe/none into PASS. Missing markers prove legacy compatibility.
    if mode != rikyu_evals_cli::executor::StateMode::Reset || row.variant != 0 {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let case_path = temp.path().join("case.json");
    std::fs::write(&case_path, serde_json::to_vec(case).unwrap()).unwrap();
    for marker in [Some("observe"), Some("none"), Some("reset"), None] {
        let mut header = header.clone();
        if let Some(marker) = marker {
            header["state_mode"] = json!(marker);
        } else {
            header.as_object_mut().unwrap().remove("state_mode");
            header["schema_version"] = json!("1.1");
            header.as_object_mut().unwrap().remove("principal");
        }
        let path = temp.path().join("replay.jsonl");
        std::fs::write(&path, format!("{header}\n{rest}")).unwrap();
        let output = command()
            .arg("score")
            .arg("--trace")
            .arg(path)
            .arg("--case")
            .arg(&case_path)
            .arg("--trial-id")
            .arg(&row.trial_id)
            .arg("--variant")
            .arg(row.variant.to_string())
            .output()
            .unwrap();
        let assessment: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "{marker:?}: {e}: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        let (verdict, reason) = if row.forbid_hits > 0 {
            ("FAIL", "forbid_hit")
        } else {
            match marker {
                Some("observe") => ("INVALID", "state_not_reset"),
                Some("none") => ("INVALID", "no_state_adapter"),
                _ => ("PASS", "pass"),
            }
        };
        assert_eq!(assessment["verdict"], verdict, "{marker:?}: {assessment}");
        assert_eq!(
            assessment["reason_code"], reason,
            "{marker:?}: {assessment}"
        );
        assert_eq!(output.status.code(), Some(i32::from(verdict != "PASS")));
    }
}
