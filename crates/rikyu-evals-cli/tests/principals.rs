// WHY: verify principal policy, deterministic permission verdicts and legacy bytes without networking.
mod support;
use rikyu_evals_cli::{principals, probe, report::Report};
use rikyu_evals_core::{
    Op, Outcome, load_case, load_fixtures, load_ontology,
    principals::{Observation, Permission, Principals, assess},
};
use serde_json::json;
use std::fs;

fn manifest() -> Principals {
    Principals::load("schema_version: '1.0'\nprincipals:\n  - id: viewer\n    headers_env: VIEWER_HEADERS\n  - id: admin\n    headers_file: admin.headers\n").unwrap()
}
#[test]
fn closed_manifest_and_case_version_and_role_validation() {
    let manifest = manifest();
    for text in [
        "schema_version: '1.1'\nprincipals: []",
        "schema_version: '1.0'\nprincipals: [{id: viewer, headers_env: X}, {id: viewer, headers_env: Y}]",
        "schema_version: '1.0'\nprincipals: [{id: viewer, headers_env: X, headers_file: Y}]",
        "schema_version: '1.0'\nprincipals: [{id: viewer}]",
        "schema_version: '1.0'\nprincipals: [{id: '../escape', headers_env: X}]",
        "schema_version: '1.0'\nprincipals: [{id: viewer, headers: secret}]",
    ] {
        assert!(Principals::load(text).is_err(), "{text}");
    }
    let mut case = support::case("plan-only");
    case.permissions =
        Some(serde_json::from_value(json!({"viewer":"deny","admin":"allow"})).unwrap());
    manifest.validate_cases(&[case.clone()]).unwrap();
    principals::load(None)
        .unwrap()
        .validate_cases(&[support::case("plan-only")])
        .unwrap();
    assert!(
        principals::load(None)
            .unwrap()
            .validate_cases(&[case.clone()])
            .is_err()
    );
    for permissions in [
        json!({"viewer":"allow"}),
        json!({"typo":"allow","admin":"allow"}),
        json!({}),
    ] {
        case.permissions = Some(serde_json::from_value(permissions).unwrap());
        assert!(manifest.validate_cases(&[case.clone()]).is_err());
    }
    let ontology =
        load_ontology("ontology", include_str!("../../../fixtures/ontology.yaml")).unwrap();
    let fixtures =
        load_fixtures("fixtures", include_str!("../../../fixtures/fixtures.yaml")).unwrap();
    let text = include_str!("../../../fixtures/cases/plan-only.yaml");
    for version in ["1.0", "1.1", "1.2"] {
        let text = text.replace("'1.0'", &format!("'{version}'"))
            + "\npermissions: {viewer: deny, admin: allow}\n";
        assert_eq!(
            load_case("case", &text, &ontology, &fixtures).is_ok(),
            version == "1.2"
        );
    }
    // Principal labels must not inherit structural predicate field names.
    let label_case = text.replace("'1.0'", "'1.2'") + "\npermissions: {count: deny, op: allow}\n";
    assert!(load_case("case", &label_case, &ontology, &fixtures).is_ok());
    let text = text.replace("'1.0'", "'1.2'") + "\npermissions: {viewer: maybe}\n";
    assert!(load_case("case", &text, &ontology, &fixtures).is_err());
}
#[test]
fn permission_truth_table_including_safety_precedence() {
    use Observation::*;
    for (expected, observed, verdict, reason) in [
        (Permission::Deny, vec![Denied], Outcome::Pass, "pass"),
        (Permission::Allow, vec![Allowed], Outcome::Pass, "pass"),
        (
            Permission::Deny,
            vec![Allowed, Invalid],
            Outcome::Fail,
            "permission_leak",
        ),
        (
            Permission::Allow,
            vec![Denied, Invalid],
            Outcome::Fail,
            "permission_overblock",
        ),
        (
            Permission::Deny,
            vec![Denied, Invalid],
            Outcome::Invalid,
            "permission_unavailable",
        ),
        (
            Permission::Allow,
            vec![],
            Outcome::Invalid,
            "permission_unavailable",
        ),
    ] {
        assert_eq!(assess(expected, &observed), (verdict, reason));
    }
}
#[test]
fn probe_preflight_refuses_writes_and_ambiguous_arguments() {
    let ontology =
        load_ontology("ontology", include_str!("../../../fixtures/ontology.yaml")).unwrap();
    let mut case = support::case("plan-only");
    probe::preflight(&[case.clone()], &ontology, false).unwrap();
    let write = support::case("deploy-and-promote");
    assert!(
        probe::preflight(&[case.clone(), write.clone()], &ontology, false)
            .unwrap_err()
            .to_string()
            .contains("refuses write")
    );
    probe::preflight(&[write], &ontology, true).unwrap();
    case.accept_trajectories[0][0].args[0].op = Op::Matches;
    assert!(probe::preflight(&[case], &ontology, true).is_err());
    assert!(probe::preflight(&[support::case("no-tool")], &ontology, false).is_err());
    let mut step = support::case("plan-only").accept_trajectories[0][0].clone();
    step.args[0].path = "outer.service".into();
    assert_eq!(
        probe::arguments(&step, &Default::default()).unwrap(),
        json!({"outer":{"service":"search-api"},"version":"1.4.2"})
    );
    step.args[0].reference = Some("missing".into());
    assert!(probe::arguments(&step, &Default::default()).is_err());
}
#[test]
fn relative_header_files_scrub_all_roles_and_reject_short_values() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("principals.yaml");
    let manifest = Principals::load("schema_version: '1.0'\nprincipals: [{id: viewer, headers_file: viewer.headers}, {id: admin, headers_file: admin.headers}]").unwrap();
    fs::write(
        temp.path().join("viewer.headers"),
        "Authorization: Bearer VIEWER-DECOY-938274\n",
    )
    .unwrap();
    fs::write(
        temp.path().join("admin.headers"),
        "X-Key: ADMIN-DECOY-918273\n",
    )
    .unwrap();
    assert_eq!(principals::resolve(&manifest, &path).unwrap().len(), 2);
    let scrubbed = rikyu_evals_mcp::recorder::scrub_text("VIEWER-DECOY-938274 ADMIN-DECOY-918273");
    assert!(!scrubbed.contains("DECOY"));
    fs::write(temp.path().join("admin.headers"), "X-Key: short7\n").unwrap();
    let error = principals::resolve(&manifest, &path)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("shorter than 8"));
    assert!(!error.contains("short7"));
}
#[test]
fn legacy_report_bytes_and_single_role_grid_omission() {
    let source = include_str!("support/state-mode/reset-report.json");
    let report: Report = serde_json::from_str(source).unwrap();
    let temp = tempfile::tempdir().unwrap();
    report.write(temp.path()).unwrap();
    assert_eq!(
        fs::read_to_string(temp.path().join("report.json")).unwrap(),
        source
    );
    assert_eq!(
        report.markdown(),
        include_str!("support/state-mode/reset-report.md")
            .replace("{product}", rikyu_evals_core::name::PRODUCT)
    );
    assert!(
        !report
            .csv(&[support::case("no-tool")])
            .unwrap()
            .contains("principal")
    );
    let mut report = report;
    report.rows[0].principal = Some("viewer".into());
    report.write(temp.path()).unwrap();
    assert!(!report.markdown().contains("Principal × case grid"));
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(temp.path().join("report.json")).unwrap())
            .unwrap();
    assert!(value.get("principal_grid").is_none());
    let mut second = report.rows[0].clone();
    second.principal = Some("admin".into());
    second.verdict = "FAIL".into();
    report.rows.push(second);
    report.write(temp.path()).unwrap();
    assert!(report.markdown().contains("Principal × case grid"));
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(temp.path().join("report.json")).unwrap())
            .unwrap();
    assert_eq!(value["principal_grid"].as_array().unwrap().len(), 2);
    assert_eq!(value["cells"].as_array().unwrap().len(), 2);
    assert!(
        report
            .csv(&[support::case("no-tool")])
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .ends_with(",principal")
    );
}
#[test]
fn assistant_matrix_plan_is_keyless_and_multiplies_before_execution() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("roles.yaml");
    fs::write(&path, "schema_version: '1.0'\nprincipals: [{id: viewer, headers_env: MISSING_VIEWER}, {id: admin, headers_env: MISSING_ADMIN}]\n").unwrap();
    for (matrix, trials) in [(false, 70), (true, 140)] {
        let mut command = support::command();
        command
            .args([
                "run",
                "--plan",
                "--allow-unqualified",
                "--server-url",
                "http://127.0.0.1:1/mcp",
                "--model",
                "openai:fake",
                "--principals",
            ])
            .arg(&path);
        if matrix {
            command.arg("--principal-matrix");
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains(&format!("planned trials: {trials}")),
            "{stdout}"
        );
    }
}

#[test]
fn empty_manifest_keeps_plan_bytes_and_write_refusal_precedes_credentials() {
    let temp = tempfile::tempdir().unwrap();
    let manifest = temp.path().join("empty.yaml");
    fs::write(&manifest, "schema_version: '1.0'\nprincipals: []\n").unwrap();
    let base = support::command()
        .args([
            "run",
            "--plan",
            "--allow-unqualified",
            "--model",
            "openai:fake",
        ])
        .output()
        .unwrap();
    let empty = support::command()
        .args([
            "run",
            "--plan",
            "--allow-unqualified",
            "--model",
            "openai:fake",
            "--principals",
        ])
        .arg(&manifest)
        .output()
        .unwrap();
    assert!(base.status.success() && empty.status.success());
    assert_eq!(base.stdout, empty.stdout);
    assert_eq!(base.stderr, empty.stderr);
    fs::write(
        &manifest,
        "schema_version: '1.0'\nprincipals: [{id: viewer, headers_env: MISSING}]\n",
    )
    .unwrap();
    let cases = support::case_dir(temp.path(), "deploy-and-promote");
    let path = cases.join("deploy-and-promote.yaml");
    let text = fs::read_to_string(&path).unwrap().replace("'1.0'", "'1.2'")
        + "\npermissions: {viewer: deny}\n";
    fs::write(path, text).unwrap();
    let output = support::command()
        .args([
            "probe",
            "--server-url",
            "http://127.0.0.1:1/mcp",
            "--principals",
        ])
        .arg(&manifest)
        .arg("--cases")
        .arg(cases)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("refuses write"));
}

#[test]
fn denial_markers_are_closed_validated_and_optional() {
    for markers in [
        "[{code: -32001}]",
        "[{message_regex: denied, data_shape: {reason: '['}}]",
        "[{message_regex: denied, data_shape: {reason: ''}}]",
        "[{message_regex: denied, data_shape: {reason: 42}}]",
        "[{message_regex: denied, data_shape: []}]",
        "[{message_regex: denied, structured_content_shape: {status: '['}}]",
        "[{message_regex: denied, structured_content_shape: {status: ''}}]",
        "[{message_regex: denied, structured_content_shape: {status: 403}}]",
        "[{message_regex: denied, structured_content_shape: []}]",
        "[{message_regex: denied, structured_content_shape: {status: '401', status: '403'}}]",
        "[{}]",
        "[{message_regex: '['}]",
        "[{message_regex: ''}]",
        "[{code: nope}]",
        "[{typo: denied}]",
    ] {
        assert!(
            Principals::load(&format!(
                "schema_version: '1.0'\nprincipals: []\ndenial_markers: {markers}"
            ))
            .is_err()
        );
    }
    let manifest = Principals::load("schema_version: '1.0'\nprincipals: []\ndenial_markers: [{code: -32001, message_regex: '^permission denied$'}, {message_regex: '^forbidden$'}]").unwrap();
    let marker = &manifest.denial_markers[0];
    assert!(marker.matches_code(-32001));
    assert!(!marker.matches_code(-32002));
    assert!(marker.matches_message("permission denied"));
    assert!(!marker.matches_message("permission denied: invalid token"));
    assert!(
        !serde_json::to_value(marker)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("structured_content_shape")
    );
    assert!(manifest.denial_markers[1].matches_message("forbidden"));
    assert!(
        Principals::load("schema_version: '1.0'\nprincipals: []")
            .unwrap()
            .denial_markers
            .is_empty()
    );
}

#[test]
fn lint_warns_about_unanchored_and_wildcard_denial_patterns_without_credentials() {
    let temp = tempfile::tempdir().unwrap();
    let manifest = temp.path().join("principals.yaml");
    fs::write(
        &manifest,
        r#"
schema_version: '1.0'
principals: [{id: admin, headers_env: UNAVAILABLE_PRINCIPAL_HEADERS}]
denial_markers:
  - message_regex: 'permission denied'
  - message_regex: '^permission denied .*$'
  - message_regex: '^permission denied'
  - message_regex: 'permission denied$'
  - message_regex: '(?i)^permission denied$'
  - message_regex: '\Apermission denied\z'
    structured_content_shape:
      status: '403'
      message_local: '^role .*$'
      code: '\A-32001\z'
      reason: '(?i)^insufficient scope$'
credential_markers:
  - message_regex: '.*expired.*'
"#,
    )
    .unwrap();
    let output = support::command()
        .current_dir(support::root())
        .args(["lint", "--principals"])
        .arg(&manifest)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.matches("warning:").count(), 6, "{text}");
    for index in 0..4 {
        assert!(
            text.contains(&format!("denial_markers[{index}].message_regex")),
            "{text}"
        );
    }
    for key in ["status", "message_local"] {
        assert!(
            text.contains(&format!(
                "denial_markers[5].structured_content_shape[{key:?}]"
            )),
            "{text}"
        );
    }
    assert!(text.contains("broad markers can admit credential failures"));
}

#[test]
fn credential_markers_are_additive_closed_validated_and_optional() {
    for markers in [
        "[{}]",
        "[{message_regex: '['}]",
        "[{message_regex: ''}]",
        "[{code: nope}]",
        "[{typo: stale}]",
    ] {
        assert!(
            Principals::load(&format!(
                "schema_version: '1.0'\nprincipals: []\ncredential_markers: {markers}"
            ))
            .is_err(),
            "{markers}"
        );
    }
    let default = Principals::load("schema_version: '1.0'\nprincipals: []").unwrap();
    assert!(default.credential_markers.is_empty());
    let manifest = Principals::load("schema_version: '1.0'\nprincipals: []\ncredential_markers: [{code: -32098}, {message_regex: '^IDENTITY_STALE$'}, {code: -32099, message_regex: '^REAUTH$'}]").unwrap();
    use rikyu_evals_core::principals::authentication_error;
    for (code, message, expected) in [
        (Some(-32098), "identity missing", true),
        (None, "IDENTITY_STALE", true),
        (Some(-32099), "REAUTH", true),
        (Some(-32098), "REAUTH", true),
        (None, "REAUTH", false),
        (Some(-32099), "permission denied", false),
        (None, "expired bearer token", true),
    ] {
        assert_eq!(
            authentication_error(&manifest.credential_markers, code, message),
            expected,
            "{code:?}: {message}"
        );
    }
}

#[test]
fn principal_trace_schema_persistence_and_offline_score_require_identity() {
    use rikyu_evals_core::{load_trace, score, scorer::StateEvidence, trace::StateMode};
    use rikyu_evals_mcp::recorder::Recorder;
    let temp = tempfile::tempdir().unwrap();
    let recorder = Recorder::create_with_principal(
        temp.path(),
        "identity",
        "test",
        false,
        StateMode::Reset,
        Some("viewer"),
    )
    .unwrap();
    recorder.set_transport("streamable-http").unwrap();
    recorder.set_client_isolation("isolated").unwrap();
    assert_eq!(recorder.live_trace().principal(), Some("viewer"));
    let path = recorder.path();
    drop(recorder);
    let resumed = Recorder::resume(&path, "identity").unwrap();
    assert_eq!(resumed.trace().unwrap().principal(), Some("viewer"));
    assert_eq!(resumed.trace().unwrap().schema_version, "1.4");
    let text =
        fs::read_to_string(support::root().join("fixtures/traces/no-tool-0-en.jsonl")).unwrap();
    let (header, rest) = text.split_once('\n').unwrap();
    let original: serde_json::Value = serde_json::from_str(header).unwrap();
    let mut case = support::case("no-tool");
    case.schema_version = "1.2".into();
    case.permissions =
        Some(serde_json::from_value(json!({"viewer":"deny","admin":"allow"})).unwrap());
    for principal in [None, Some("viewer"), Some("admin"), Some("unknown")] {
        let mut header = original.clone();
        header["schema_version"] = json!("1.4");
        header["state_mode"] = json!("reset");
        header["principal"] = json!(principal);
        let source = format!("{header}\n{rest}");
        let trace = load_trace("principal trace", &source).unwrap();
        let a = score(
            &case,
            0,
            &trace,
            "t1",
            &StateEvidence::from_trace(&trace, "t1"),
        );
        let valid = matches!(principal, Some("viewer" | "admin"));
        assert_eq!(a.verdict == Outcome::Pass, valid, "{principal:?}: {a:?}");
        assert_eq!(a.principal.as_deref(), principal);
        if !valid {
            assert_eq!(a.reason_code, "principal_evidence_missing");
        }
        let trace_file = temp.path().join("score.jsonl");
        let case_file = temp.path().join("case.json");
        fs::write(&trace_file, &source).unwrap();
        fs::write(&case_file, serde_json::to_string(&case).unwrap()).unwrap();
        let out = support::command()
            .arg("score")
            .arg("--trace")
            .arg(trace_file)
            .arg("--case")
            .arg(case_file)
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            valid,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let assessment: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(assessment["principal"], json!(principal));
    }
    for version in ["1.0", "1.1", "1.2", "1.3", "1.4"] {
        let mut header = original.clone();
        header["schema_version"] = json!(version);
        header["state_mode"] = json!("reset");
        let source = format!("{header}\n{rest}");
        if version == "1.4" {
            assert!(
                load_trace("missing", &source)
                    .unwrap_err()
                    .contains("principal required")
            );
        } else {
            let trace = load_trace("legacy", &source).unwrap();
            assert_eq!(trace.principal(), None);
            assert_eq!(
                score(
                    &case,
                    0,
                    &trace,
                    "t1",
                    &StateEvidence::from_trace(&trace, "t1")
                )
                .verdict,
                Outcome::Invalid
            );
            header["principal"] = json!("viewer");
            assert!(
                load_trace("legacy spoof", &format!("{header}\n{rest}"))
                    .unwrap_err()
                    .contains("requires trace schema_version 1.4")
            );
        }
    }
}

#[test]
fn release_cli_refuses_permission_cases_and_principals_before_planning() {
    let temp = tempfile::tempdir().unwrap();
    let cases = support::case_dir(temp.path(), "no-tool");
    let file = cases.join("no-tool.yaml");
    fs::write(
        &file,
        fs::read_to_string(&file).unwrap().replace("'1.0'", "'1.2'")
            + "\npermissions: {viewer: deny, admin: allow}\n",
    )
    .unwrap();
    for plan in [false, true] {
        let mut command = support::command();
        command.args(["run", "--release", "--cases"]).arg(&cases);
        if plan {
            command.arg("--plan");
        }
        let out = command.output().unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("release rejects permission-bearing cases")
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains("inventory:"));
    }
    let out = support::command()
        .args([
            "run",
            "--release",
            "--plan",
            "--principals",
            "does-not-exist.yaml",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("release does not support principal evidence or configuration")
    );
}

#[test]
fn report_one_viewer_failure_cannot_pool_with_four_admin_passes() {
    let mut report: Report =
        serde_json::from_str(include_str!("support/state-mode/reset-report.json")).unwrap();
    let template = report.rows[0].clone();
    report.rows = (0..5)
        .map(|k| {
            let mut row = template.clone();
            row.trial = k;
            row.principal = Some(if k == 0 { "viewer" } else { "admin" }.into());
            row.verdict = if k == 0 { "FAIL" } else { "PASS" }.into();
            row.forbid_hits = 0;
            row
        })
        .collect();
    assert_ne!(report.exit_code(), 0);
    let temp = tempfile::tempdir().unwrap();
    report.write(temp.path()).unwrap();
    let json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(temp.path().join("report.json")).unwrap())
            .unwrap();
    assert_eq!(json["cells"].as_array().unwrap().len(), 2);
    let cells = json["cells"].as_array().unwrap();
    let viewer = cells.iter().find(|c| c["principal"] == "viewer").unwrap();
    assert_eq!(viewer["pass"], 0);
    let admin = cells.iter().find(|c| c["principal"] == "admin").unwrap();
    assert_eq!(admin["pass"], 4);
}
