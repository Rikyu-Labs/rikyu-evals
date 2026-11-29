// WHY: exercise static gates through the shipped CLI, proving seeded defects reach their intended gate.
use rikyu_evals_core::{coverage, *};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rikyu-evals"))
        .current_dir(root())
        .args(args)
        .output()
        .unwrap()
}
fn output(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
fn policy() -> (Ontology, FixtureFile) {
    (
        load_ontology(
            "ontology",
            &fs::read_to_string(root().join("fixtures/ontology.yaml")).unwrap(),
        )
        .unwrap(),
        load_fixtures(
            "fixtures",
            &fs::read_to_string(root().join("fixtures/fixtures.yaml")).unwrap(),
        )
        .unwrap(),
    )
}
fn cases() -> Vec<Case> {
    let (o, f) = policy();
    fs::read_dir(root().join("fixtures/cases"))
        .unwrap()
        .map(|p| {
            let p = p.unwrap().path();
            load_case("case", &fs::read_to_string(p).unwrap(), &o, &f).unwrap()
        })
        .collect()
}
fn write_cases(dir: &Path, cases: &[Case]) {
    for c in cases {
        fs::write(
            dir.join(format!("{}.yaml", c.intent)),
            serde_json::to_vec(c).unwrap(),
        )
        .unwrap();
    }
}
#[test]
fn ac_02_3_ac_02_4_ac_06_1_bundled_checks_print_raw_counts() {
    for args in [vec!["coverage"], vec!["lint"]] {
        let o = run(&args);
        assert!(o.status.success(), "{}", output(&o));
        assert!(output(&o).contains("examined "));
    }
    assert!(output(&run(&["coverage"])).contains("tools 6/6, pairs 2/2, high-risk intents 4/4"));
    let checks = coverage::coverage(&cases(), &policy().0);
    assert!(checks.iter().all(|c| c.examined > 0 && c.errors.is_empty()));
}
#[test]
fn ac_02_3_nc_02_removed_thai_variant_exits_one() {
    let d = tempfile::tempdir().unwrap();
    let mut c = cases();
    let i = c.iter_mut().find(|c| c.intent == "plan-only").unwrap();
    let before = i.variants.len();
    i.variants.retain(|v| v.is_ascii());
    assert_eq!(before - i.variants.len(), 1);
    write_cases(d.path(), &c);
    let o = run(&["lint", "--cases", d.path().to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(output(&o).contains("plan-only requires Thai and English"));
}
#[test]
fn ac_02_4_nc_03_conflicting_case_split_rejected_at_loader() {
    let (o, f) = policy();
    let mut c = cases();
    c[0].split = Some(
        if c[0].split.as_deref() == Some("train") {
            "held-out"
        } else {
            "train"
        }
        .into(),
    );
    assert_eq!(
        c.iter()
            .filter(|c| c.split.as_ref()
                != Some(&o.families.iter().find(|f| f.id == c.family).unwrap().split))
            .count(),
        1
    );
    let error = load_case(
        "split-decoy",
        &serde_json::to_string(&c[0]).unwrap(),
        &o,
        &f,
    )
    .unwrap_err();
    assert!(error.contains("case split conflicts with family split"));
    assert!(error.contains(&c[0].family));
    let d = tempfile::tempdir().unwrap();
    write_cases(d.path(), &c);
    let out = run(&["lint", "--cases", d.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(output(&out).contains("case split conflicts with family split"));
}
#[test]
fn ac_06_1_nc_08_remove_sole_cover_case() {
    let (mut o, f) = policy();
    let mut c = cases();
    o.tools.push(Tool {
        name: "sole-cover".into(),
        read_only: true,
    });
    c[0].accept_trajectories[0].push(Step {
        tool: "sole-cover".into(),
        args: vec![],
        result: vec![],
        bind: None,
    });
    assert_eq!(
        c.iter()
            .filter(|c| c
                .accept_trajectories
                .iter()
                .flatten()
                .any(|s| s.tool == "sole-cover"))
            .count(),
        1
    );
    assert!(
        coverage::coverage(&c, &o)
            .iter()
            .all(|x| x.errors.is_empty())
    );
    c.remove(0);
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("cases");
    fs::create_dir(&dir).unwrap();
    write_cases(&dir, &c);
    let op = d.path().join("ontology.json");
    fs::write(&op, serde_json::to_vec(&o).unwrap()).unwrap();
    // Validate the altered inventory before invoking its coverage gate.
    for c in &c {
        load_case("remaining", &serde_json::to_string(c).unwrap(), &o, &f).unwrap();
    }
    let out = run(&[
        "coverage",
        "--cases",
        dir.to_str().unwrap(),
        "--ontology",
        op.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(output(&out).contains("uncovered tool sole-cover"));
}
#[test]
fn ac_06_1_optional_categories_and_missing_pair_or_high_risk() {
    let (mut o, _) = policy();
    let mut c = cases()
        .into_iter()
        .find(|c| c.intent == "plan-only")
        .unwrap();
    o.tools.retain(|t| t.name == "plan_deploy");
    o.confusable_pairs.clear();
    o.intents.retain(|i| i.id == c.intent);
    c.forbid.clear();
    let check = coverage::coverage(&[c.clone()], &o);
    assert_eq!(
        check.iter().map(|c| c.examined).collect::<Vec<_>>(),
        vec![1, 0, 0]
    );
    assert!(check.iter().all(|c| c.errors.is_empty()));
    o.tools.push(Tool {
        name: "other".into(),
        read_only: true,
    });
    let mut step = c.accept_trajectories[0][0].clone();
    step.tool = "other".into();
    c.accept_trajectories.push(vec![step]);
    o.confusable_pairs
        .push(["plan_deploy".into(), "other".into()]);
    let check = coverage::coverage(&[c.clone()], &o);
    assert!(check[0].errors.is_empty());
    assert!(check[1].errors[0].contains("plan_deploy/other"));
    o.intents.push(Intent {
        id: "missing".into(),
        family: c.family.clone(),
        risk: Risk::High,
    });
    assert!(coverage::coverage(&[c], &o)[2].errors[0].contains("missing"));
    o.tools.clear();
    assert!(coverage::coverage(&[], &o)[0].errors[0].contains("empty inventory"));
}
#[test]
fn ac_14_1_nc_17_old_name_in_test_is_fatal() {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir(d.path().join("tests")).unwrap();
    let file = d.path().join("tests/decoy.rs");
    fs::write(&file, "// clean").unwrap();
    assert!(coverage::names(d.path()).unwrap().errors.is_empty());
    fs::write(&file, rikyu_evals_core::name::OLD_NAMES[0]).unwrap();
    assert_eq!(
        fs::read_to_string(&file)
            .unwrap()
            .matches(rikyu_evals_core::name::OLD_NAMES[0])
            .count(),
        1
    );
    let check = coverage::names(d.path()).unwrap();
    assert_eq!(check.examined, 1);
    assert_eq!(check.errors.len(), 1);
    let out = run(&["lint", "--root", d.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(output(&out).contains("decoy.rs:1"));
    // A copied current display name is also forbidden, so changing the module is sufficient.
    fs::write(&file, rikyu_evals_core::name::PRODUCT).unwrap();
    assert_eq!(coverage::names(d.path()).unwrap().errors.len(), 1);
}

#[test]
fn ac_05_1_nc_07_ac_05_2_snapshot_discovery_diff_approve_and_read_only() {
    let d = tempfile::tempdir().unwrap();
    let snapshot = d.path().join("snapshot.json");
    let path = snapshot.to_str().unwrap();
    let out = run(&["snapshot", "--snapshot", path, "--approve"]);
    assert!(out.status.success(), "{}", output(&out));
    let found: serde_json::Value = serde_json::from_slice(&fs::read(&snapshot).unwrap()).unwrap();
    assert_eq!(found["tools"].as_array().unwrap().len(), 6);
    assert!(
        found["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["annotations"].is_object())
    );
    let mut with_null = found.clone();
    with_null["extra"] = serde_json::Value::Null;
    assert!(
        !rikyu_evals_mcp::schemas::check(&snapshot, &with_null, false)
            .unwrap()
            .is_empty()
    );
    let mut changed_annotation = found.clone();
    changed_annotation["tools"][0]["annotations"]["readOnlyHint"] = serde_json::json!(false);
    assert!(
        rikyu_evals_mcp::schemas::check(&snapshot, &changed_annotation, false)
            .unwrap()
            .iter()
            .any(|d| d.contains("readOnlyHint"))
    );
    let original = rikyu_evals_mcp::recorder::digest(&found);
    let mut edited = found.clone();
    let description = edited["tools"][0]["description"]
        .as_str()
        .unwrap()
        .to_owned();
    edited["tools"][0]["description"] =
        serde_json::json!(description.replacen("Plan", "Preview", 1));
    assert_ne!(edited, found);
    fs::write(&snapshot, serde_json::to_vec_pretty(&edited).unwrap()).unwrap();
    let bytes = fs::read(&snapshot).unwrap();
    let hash = rikyu_evals_mcp::recorder::digest(&serde_json::json!(bytes));
    let out = run(&["snapshot", "--snapshot", path]);
    assert_eq!(out.status.code(), Some(1));
    let text = output(&out);
    assert!(text.contains("plan_deploy].description"));
    assert!(text.contains("- ") && text.contains("+ "));
    assert_eq!(
        hash,
        rikyu_evals_mcp::recorder::digest(&serde_json::json!(fs::read(&snapshot).unwrap()))
    );
    let out = run(&["snapshot", "--snapshot", path, "--approve"]);
    assert!(out.status.success(), "{}", output(&out));
    assert_eq!(
        original,
        rikyu_evals_mcp::recorder::digest(
            &serde_json::from_slice::<serde_json::Value>(&fs::read(&snapshot).unwrap()).unwrap()
        )
    );
    let bytes = fs::read(&snapshot).unwrap();
    let out = run(&["snapshot", "--snapshot", path]);
    assert!(out.status.success());
    assert_eq!(bytes, fs::read(&snapshot).unwrap());
    let missing = d.path().join("missing.json");
    let out = run(&["snapshot", "--snapshot", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!missing.exists());
}

fn optional_category_cli(selected: &str) {
    let (mut ontology, _) = policy();
    let mut case = cases()
        .into_iter()
        .find(|c| c.intent == "plan-only")
        .unwrap();
    ontology.tools.retain(|t| t.name == "plan_deploy");
    ontology.confusable_pairs.clear();
    ontology.intents.retain(|i| i.id == case.intent);
    case.forbid.clear();
    let check = |name: &str, o: &Ontology, c: &Case, code, ratio: &str, reason: &str| {
        if name != selected {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join(name);
        fs::create_dir(&dir).unwrap();
        write_cases(&dir, std::slice::from_ref(c));
        let op = d.path().join("ontology.json");
        fs::write(&op, serde_json::to_vec(o).unwrap()).unwrap();
        let out = run(&[
            "coverage",
            "--cases",
            dir.to_str().unwrap(),
            "--ontology",
            op.to_str().unwrap(),
        ]);
        println!("{name}: exit {:?}\n{}", out.status.code(), output(&out));
        assert_eq!(out.status.code(), Some(code), "{name}: {}", output(&out));
        assert!(output(&out).contains(ratio), "{}", output(&out));
        assert!(output(&out).contains(reason), "{}", output(&out));
    };
    check(
        "single-read",
        &ontology,
        &case,
        0,
        "tools 1/1, pairs 0/0, high-risk intents 0/0",
        "0 violations",
    );
    ontology.intents.push(Intent {
        id: "missing-high".into(),
        family: case.family.clone(),
        risk: Risk::High,
    });
    check(
        "single-read-high",
        &ontology,
        &case,
        1,
        "tools 1/1, pairs 0/0, high-risk intents 0/1",
        "uncovered intent missing-high",
    );
    ontology.intents.pop();
    ontology.tools.push(Tool {
        name: "other".into(),
        read_only: true,
    });
    let mut step = case.accept_trajectories[0][0].clone();
    step.tool = "other".into();
    case.accept_trajectories.push(vec![step]);
    ontology
        .confusable_pairs
        .push(["plan_deploy".into(), "other".into()]);
    check(
        "two-read-pair",
        &ontology,
        &case,
        1,
        "tools 2/2, pairs 0/1, high-risk intents 0/0",
        "uncovered pair plan_deploy/other",
    );
    // Nonempty pair inventory is fully covered; only the high-risk intent is missing.
    case.accept_trajectories.truncate(1);
    let mut forbid = cases()
        .into_iter()
        .find(|c| c.intent == "plan-only")
        .unwrap()
        .forbid
        .remove(0);
    forbid.r#match.tool = Some("other".into());
    case.forbid.push(forbid);
    ontology.intents.push(Intent {
        id: "missing-high".into(),
        family: case.family.clone(),
        risk: Risk::High,
    });
    check(
        "missing-high-covered-pair",
        &ontology,
        &case,
        1,
        "tools 2/2, pairs 1/1, high-risk intents 0/1",
        "uncovered intent missing-high",
    );
    ontology.intents.pop();
    case.forbid.clear();
    ontology.tools.clear();
    ontology.confusable_pairs.clear();
    case.accept_trajectories = vec![vec![]];
    check("empty", &ontology, &case, 1, "tools 0/0", "empty inventory");
}

#[test]
fn ac_05_3_output_schema_snapshot_field_type() {
    let out = run(&["snapshot"]);
    println!("snapshot exit {:?}\n{}", out.status.code(), output(&out));
    assert_eq!(out.status.code(), Some(0), "{}", output(&out));
    let saved: serde_json::Value =
        serde_json::from_slice(&fs::read(root().join("fixtures/tool-snapshot.json")).unwrap())
            .unwrap();
    assert_eq!(
        saved["tools"][0]["outputSchema"]["properties"]["summary"]["type"],
        "string"
    );
}

#[test]
fn ac_06_2_ac_06_4_nc_55_single_read() {
    optional_category_cli("single-read");
}

#[test]
fn ac_06_2_ac_06_4_nc_55_single_read_high() {
    optional_category_cli("single-read-high");
}

#[test]
fn ac_06_2_ac_06_4_nc_55_two_read_pair() {
    optional_category_cli("two-read-pair");
}

#[test]
fn ac_06_2_ac_06_4_nc_55_empty() {
    optional_category_cli("empty");
}

#[test]
fn ac_06_2_missing_high_with_all_tools_and_pairs_covered() {
    optional_category_cli("missing-high-covered-pair");
}
