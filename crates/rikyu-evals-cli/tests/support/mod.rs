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
