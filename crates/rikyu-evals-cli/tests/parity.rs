// WHY: prove the operator gate detects landed oracle and coverage mutations and protects its pin.
mod support;
use serde_json::{Value, json};
use std::{fs, path::Path};
use support::*;
fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &to.join(entry.file_name()));
        } else {
            fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}
fn setup() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    copy_tree(&root().join("corpus"), &d.path().join("corpus"));
    fs::copy(
        root().join("fixtures/parity-floor.json"),
        d.path().join("floor.json"),
    )
    .unwrap();
    d
}
fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn write(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}
fn run(d: &Path, approve: bool) -> (i32, String) {
    let mut c = command();
    c.current_dir(root())
        .args(["parity", "--corpus"])
        .arg(d.join("corpus"))
        .arg("--floor")
        .arg(d.join("floor.json"));
    if approve {
        c.arg("--approve");
    }
    let out = c.output().unwrap();
    (
        out.status.code().unwrap(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}
fn hash(path: &Path) -> String {
    rikyu_evals_mcp::recorder::digest(&json!(fs::read(path).unwrap()))
}
#[test]
fn nc_47_independent_expectation() {
    let d = setup();
    let path = "accepted/plan-only-0-en";
    let file = d.path().join(format!("corpus/{path}.expected.json"));
    let mut e = read(&file);
    assert_eq!(e["verdict"], "PASS");
    e["verdict"] = json!("FAIL");
    write(&file, &e);
    assert_eq!(read(&file)["verdict"], "FAIL");
    let (exit, out) = run(d.path(), false);
    assert_eq!(exit, 1, "{out}");
    assert!(out.contains(path), "{out}");
    assert!(
        out.contains("expected verdict FAIL") && out.contains("actual verdict PASS"),
        "{out}"
    );
}
#[test]
fn nc_48_reason_coverage() {
    let d = setup();
    let index = read(&d.path().join("corpus/index.json"));
    let mut by_code = std::collections::BTreeMap::<String, Vec<String>>::new();
    for e in index["fixtures"].as_array().unwrap() {
        let path = e["path"].as_str().unwrap();
        let expected = read(&d.path().join(format!("corpus/{path}.expected.json")));
        by_code
            .entry(expected["reason_code"].as_str().unwrap().into())
            .or_default()
            .push(path.into());
    }
    let (code, paths) = by_code.iter().find(|(_, paths)| paths.len() == 1).unwrap();
    assert_eq!(paths.len(), 1);
    for suffix in ["expected.json", "case.yaml", "trace.jsonl"] {
        let path = d.path().join(format!("corpus/{}.{suffix}", paths[0]));
        fs::remove_file(&path).unwrap();
        assert!(!path.exists());
    }
    let (exit, out) = run(d.path(), false);
    assert_eq!(exit, 1, "{out}");
    assert!(
        out.contains(&format!("uncovered reason code {code}")),
        "{out}"
    );
}
#[test]
fn ac_03_8_nc_18_floor_approve_and_read_only() {
    let d = setup();
    let pin = d.path().join("floor.json");
    assert_eq!(read(&pin)["floor"], 124);
    let before = hash(&pin);
    let (exit, out) = run(d.path(), false);
    assert_eq!(exit, 0, "{out}");
    assert!(out.contains(
        "fixtures replayed 124, reason codes covered 26 of 26, categories covered 15 of 15"
    ));
    assert_eq!(hash(&pin), before);
    let index_path = d.path().join("corpus/index.json");
    let mut index = read(&index_path);
    let mut extra = index["fixtures"][0].clone();
    let source = extra["path"].as_str().unwrap().to_owned();
    extra["path"] = json!("accepted/extra");
    for suffix in ["expected.json", "case.yaml", "trace.jsonl"] {
        fs::copy(
            d.path().join(format!("corpus/{source}.{suffix}")),
            d.path().join(format!("corpus/accepted/extra.{suffix}")),
        )
        .unwrap();
    }
    index["fixtures"].as_array_mut().unwrap().push(extra);
    write(&index_path, &index);
    assert_eq!(run(d.path(), false).0, 0);
    assert_eq!(hash(&pin), before);
    assert_eq!(run(d.path(), true).0, 0);
    assert_eq!(read(&pin)["floor"], 125);
    assert_ne!(hash(&pin), before);
    let approved = hash(&pin);
    index["fixtures"].as_array_mut().unwrap().pop();
    write(&index_path, &index);
    for approve in [false, true] {
        let (exit, out) = run(d.path(), approve);
        assert_eq!(exit, 1, "{out}");
        assert!(out.contains("124 below pinned 125"), "{out}");
        assert_eq!(hash(&pin), approved);
    }
}
#[test]
fn ac_03_8_empty_category() {
    let d = setup();
    let path = d.path().join("corpus/index.json");
    let mut index = read(&path);
    index["fixtures"]
        .as_array_mut()
        .unwrap()
        .retain(|e| e["category"] != "accepted");
    write(&path, &index);
    let (exit, out) = run(d.path(), false);
    assert_eq!(exit, 1, "{out}");
    assert!(out.contains("empty category accepted"), "{out}");
}
