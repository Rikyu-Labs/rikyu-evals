// WHY: each control uses an isolated synthetic git index, never external source material.
use rikyu_evals_cli::provenance::{DENYLIST, MANIFEST, digest};
use serde_json::{Value, json};
use std::{
    fs,
    process::{Command, Output},
};
use tempfile::TempDir;
struct Repo {
    dir: TempDir,
    manifest: Value,
    pin: String,
    deny_pin: String,
}
impl Repo {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            Command::new("git")
                .arg("init")
                .arg("-q")
                .current_dir(dir.path())
                .status()
                .unwrap()
                .success()
        );
        fs::create_dir(dir.path().join("docs")).unwrap();
        fs::write(dir.path().join(DENYLIST), "forbidden_marker\n").unwrap();
        fs::write(dir.path().join("clean.txt"), "synthetic deployment\n").unwrap();
        let deny_pin = digest(b"forbidden_marker\n");
        let mut r = Self {
            dir,
            manifest: json!({"schema_version":"1.0", "files":[], "exemptions": {DENYLIST: deny_pin}}),
            pin: String::new(),
            deny_pin,
        };
        r.entry("clean.txt", "FRESH");
        r.save();
        r.track();
        r
    }
    fn entry(&mut self, path: &str, class: &str) {
        let hash = digest(&fs::read(self.dir.path().join(path)).unwrap());
        self.manifest["files"].as_array_mut().unwrap().push(json!({"path":path, "classification":class,
            "origin":"synthetic test", "origin_commit":"0123456789012345678901234567890123456789", "reviewer":"Synthetic Reviewer", "review_date":"2026-11-13", "sha256":hash}));
    }
    fn save(&mut self) {
        // JSON is also accepted data-only YAML; the repository manifest exercises block YAML.
        let bytes = serde_json::to_vec_pretty(&self.manifest).unwrap();
        fs::write(self.dir.path().join(MANIFEST), &bytes).unwrap();
        self.pin = digest(&bytes);
        assert!(
            Command::new("git")
                .args(["add", MANIFEST])
                .current_dir(self.dir.path())
                .status()
                .unwrap()
                .success()
        );
    }
    fn track(&self) {
        assert!(
            Command::new("git")
                .args(["add", "."])
                .current_dir(self.dir.path())
                .status()
                .unwrap()
                .success()
        );
    }
    fn run(&self, pin: Option<&str>, import: Option<&str>) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rikyu-evals"));
        c.arg("provenance")
            .arg("--root")
            .arg(self.dir.path())
            .arg("--denylist-pin")
            .arg(&self.deny_pin)
            .env_remove("RIKYU_PROVENANCE_PIN")
            .env_remove("RIKYU_DENYLIST_PIN")
            .env_remove("RIKYU_RELEASE_PIN");
        if let Some(p) = pin {
            c.args(["--pin", p]);
        }
        if let Some(f) = import {
            c.args(["import", f]);
        }
        c.output().unwrap()
    }
    fn release(&self, approval: Option<&str>, env: bool) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rikyu-evals"));
        c.arg("provenance")
            .arg("--root")
            .arg(self.dir.path())
            .args(["--pin", &self.pin, "--denylist-pin", &self.deny_pin])
            .env_remove("RIKYU_RELEASE_PIN")
            .env_remove("RIKYU_PROVENANCE_PIN")
            .env_remove("RIKYU_DENYLIST_PIN");
        if env {
            c.env("RIKYU_RELEASE_PIN", approval.unwrap_or(""));
        } else {
            c.arg("--release-pin");
            if let Some(p) = approval {
                c.arg(p);
            }
        }
        c.output().unwrap()
    }
    fn refresh(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rikyu-evals"))
            .args(["provenance", "refresh", "--root"])
            .arg(self.dir.path())
            .output()
            .unwrap()
    }
    fn green(&self) {
        let o = self.run(Some(&self.pin), None);
        assert!(o.status.success(), "{}", text(&o));
        assert!(text(&o).contains("examined 3 files, manifest matched 1 files, manifest pinned"));
    }
}
fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
fn red(o: Output, reason: &str) {
    println!("{}", text(&o));
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains(reason), "{}", text(&o));
}
#[test]
fn ac_13_1_nc_15_manifest_layer() {
    let mut r = Repo::new();
    r.green();
    fs::write(r.dir.path().join("decoy.txt"), "synthetic\n").unwrap();
    r.track();
    red(
        r.run(Some(&r.pin), None),
        "decoy.txt: manifest: unlisted file",
    );
    r.entry("decoy.txt", "FA-DERIVED");
    r.save();
    red(
        r.run(Some(&r.pin), None),
        "decoy.txt: manifest: classification FA-DERIVED",
    );
    r.manifest["files"][1]["classification"] = json!("UNVERIFIED");
    r.save();
    red(
        r.run(Some(&r.pin), None),
        "decoy.txt: manifest: classification UNVERIFIED",
    );
}
#[test]
fn ac_13_2_nc_16_denylist_only() {
    let mut r = Repo::new();
    r.green();
    fs::write(r.dir.path().join("decoy.txt"), "FORBIDDEN_MARKER\n").unwrap();
    r.entry("decoy.txt", "FRESH");
    r.save();
    r.track();
    let o = r.run(Some(&r.pin), None);
    assert!(text(&o).contains("manifest matched 2 files"));
    assert!(!text(&o).contains(": manifest:") && !text(&o).contains(": content-hash:"));
    red(o, "decoy.txt: denylist: identifier forbidden_marker");
}
#[test]
fn ac_13_3_import_requires_review() {
    let mut r = Repo::new();
    r.green();
    fs::write(r.dir.path().join("new.txt"), "synthetic").unwrap();
    red(
        r.run(Some(&r.pin), Some("new.txt")),
        "new.txt: manifest: unlisted file",
    );
    r.entry("new.txt", "FRESH");
    r.manifest["files"][1]["reviewer"] = json!("pending");
    r.save();
    red(
        r.run(Some(&r.pin), Some("new.txt")),
        "new.txt: manifest: unreviewed file",
    );
    r.manifest["files"][1]["reviewer"] = json!("Synthetic Reviewer");
    r.save();
    assert!(r.run(Some(&r.pin), Some("new.txt")).status.success());
}
#[test]
fn ac_13_4_nc_28_content_bound_review() {
    let r = Repo::new();
    r.green();
    fs::write(r.dir.path().join("clean.txt"), "Synthetic deployment\n").unwrap();
    r.track();
    for import in [None, Some("clean.txt")] {
        red(
            r.run(Some(&r.pin), import),
            "clean.txt: content-hash: content changed since review",
        );
    }
}
#[test]
fn ac_13_5_nc_45_detached_pin() {
    let mut r = Repo::new();
    r.green();
    let old = r.pin.clone();
    r.manifest["files"][0]["origin"] = json!("changed synthetic origin");
    r.save();
    red(
        r.run(Some(&old), None),
        "docs/provenance.yaml: pin: manifest digest does not match pin",
    );
    red(
        r.run(None, None),
        "docs/provenance.yaml: pin: manifest not pinned",
    );
    r.entry(MANIFEST, "FRESH");
    r.save();
    red(r.run(Some(&r.pin), None), "self-entry not allowed");
    r.manifest["files"].as_array_mut().unwrap().pop();
    r.manifest["exemptions"]["clean.txt"] = json!(digest(b"synthetic deployment\n"));
    r.save();
    red(
        r.run(Some(&r.pin), None),
        "clean.txt: exemptions: extra exempt path",
    );
    r.manifest["exemptions"]
        .as_object_mut()
        .unwrap()
        .remove("clean.txt");
    r.save();
    red(r.release(None, false), "release pin not approved");
    assert!(r.release(Some(&r.pin), false).status.success());
    let approved = r.pin.clone();
    r.manifest["files"][0]["origin"] = json!("later synthetic origin");
    r.save();
    red(
        r.release(Some(&approved), false),
        "manifest digest does not match release pin",
    );
    println!("cases examined 8");
}
#[test]
fn ac_13_5_denylist_pin_and_exempt_scope() {
    let mut r = Repo::new();
    r.green();
    fs::write(r.dir.path().join(DENYLIST), "changed\n").unwrap();
    r.track();
    red(
        r.run(Some(&r.pin), None),
        "denylist digest does not match pin",
    );
    fs::write(r.dir.path().join(DENYLIST), "forbidden_marker\n").unwrap();
    fs::write(r.dir.path().join("docs/stray.txt"), "synthetic").unwrap();
    r.track();
    red(
        r.run(Some(&r.pin), None),
        "docs/stray.txt: manifest: unlisted file",
    );
    r.manifest["exemptions"][DENYLIST] = json!("bad");
    r.save();
    red(r.run(Some(&r.pin), None), "exemption digest mismatch");
}
#[test]
fn ac_13_path_and_duplicate_guards() {
    let mut r = Repo::new();
    let entry = r.manifest["files"][0].clone();
    r.manifest["files"].as_array_mut().unwrap().push(entry);
    r.save();
    red(r.run(Some(&r.pin), None), "invalid or duplicate path");
    red(
        r.run(Some(&r.pin), Some("../outside")),
        "not an exact relative path",
    );
}

#[test]
fn ac_13_5_nc_45_release_requires_separate_approval() {
    let r = Repo::new();
    r.green();
    for env in [false, true] {
        red(r.release(None, env), "release pin not approved");
        assert!(r.release(Some(&r.pin), env).status.success());
        red(
            r.release(Some("obsolete"), env),
            "manifest digest does not match release pin",
        );
    }
}

#[test]
fn ac_13_4_refresh_only_changed_new_and_removed_entries() {
    let mut r = Repo::new();
    fs::write(r.dir.path().join("keep.txt"), "keep").unwrap();
    fs::write(r.dir.path().join("removed.txt"), "remove").unwrap();
    r.entry("keep.txt", "UNVERIFIED");
    r.entry("removed.txt", "FRESH");
    r.manifest["files"][1]["custom"] = json!({"history": [1, 2]});
    let keep = r.manifest["files"][1].clone();
    r.save();
    r.track();
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Synthetic",
                "-c",
                "user.email=synthetic@example.invalid",
                "commit",
                "-qm",
                "synthetic"
            ])
            .current_dir(r.dir.path())
            .status()
            .unwrap()
            .success()
    );
    fs::write(r.dir.path().join("clean.txt"), "changed").unwrap();
    fs::write(r.dir.path().join("new.txt"), "new").unwrap();
    fs::write(r.dir.path().join("untracked.txt"), "untracked").unwrap();
    assert!(
        Command::new("git")
            .args(["rm", "-q", "removed.txt"])
            .current_dir(r.dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["add", "new.txt"])
            .current_dir(r.dir.path())
            .status()
            .unwrap()
            .success()
    );
    let before = digest(&fs::read(r.dir.path().join(MANIFEST)).unwrap());
    red(
        r.run(Some(&r.pin), None),
        "working-tree: diverges from index",
    );
    assert_eq!(
        before,
        digest(&fs::read(r.dir.path().join(MANIFEST)).unwrap())
    );
    let o = r.refresh();
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(text(&o), "clean.txt\nnew.txt\nremoved.txt\n");
    let bytes = fs::read(r.dir.path().join(MANIFEST)).unwrap();
    let m: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(m["files"][1], keep);
    assert_eq!(m["exemptions"], r.manifest["exemptions"]);
    for i in [0, 2] {
        assert_eq!(m["files"][i]["reviewer"], "pending");
        assert!(m["files"][i]["review_date"].is_null());
    }
    assert_eq!(m["files"][0]["sha256"], digest(b"changed"));
    assert_eq!(
        m["files"][0]["origin_commit"],
        r.manifest["files"][0]["origin_commit"]
    );
    assert_eq!(m["files"][2]["classification"], "FRESH");
    assert!(m["files"][2]["origin_commit"].is_null());
    assert_eq!(m["files"][2]["sha256"], digest(b"new"));
    assert_eq!(m["files"].as_array().unwrap().len(), 3);
    assert_eq!(text(&r.refresh()), "");
    assert_eq!(fs::read(r.dir.path().join(MANIFEST)).unwrap(), bytes);
    assert!(
        Command::new("git")
            .args(["add", MANIFEST, "clean.txt"])
            .current_dir(r.dir.path())
            .status()
            .unwrap()
            .success()
    );
    red(r.run(Some(&digest(&bytes)), None), "unreviewed file");
    assert_eq!(fs::read(r.dir.path().join(MANIFEST)).unwrap(), bytes);
}

#[test]
fn ac_13_4_refresh_preserves_yaml_records_and_git_origin() {
    let r = Repo::new();
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Synthetic",
                "-c",
                "user.email=synthetic@example.invalid",
                "commit",
                "-qm",
                "synthetic"
            ])
            .current_dir(r.dir.path())
            .status()
            .unwrap()
            .success()
    );
    let keep = format!(
        "- path: keep.txt\n  sha256: {}\n  reviewer: independent\n  review_date: '2026-11-13'\n  custom: retained\n",
        digest(b"keep")
    );
    fs::write(r.dir.path().join("keep.txt"), "keep").unwrap();
    fs::write(r.dir.path().join(MANIFEST), format!("# WHY: synthetic preservation check.\nschema_version: '1.0'\nfiles:\n{keep}exemptions: {{}}\n")).unwrap();
    r.track();
    let o = r.refresh();
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(text(&o), "clean.txt\n");
    let bytes = fs::read_to_string(r.dir.path().join(MANIFEST)).unwrap();
    assert!(bytes.contains(&keep));
    assert!(bytes.starts_with("# WHY: synthetic preservation check.\n"));
    let m = rikyu_evals_core::yaml::parse(&bytes).unwrap();
    assert_eq!(m["files"][1]["origin_commit"].as_str().unwrap().len(), 40);
    assert_eq!(text(&r.refresh()), "");
    assert_eq!(
        fs::read_to_string(r.dir.path().join(MANIFEST)).unwrap(),
        bytes
    );
}

#[test]
fn index_bytes_cannot_be_hidden_by_worktree() {
    let r = Repo::new();
    fs::write(
        r.dir.path().join("clean.txt"),
        "unreviewed forbidden_marker",
    )
    .unwrap();
    r.track();
    fs::write(r.dir.path().join("clean.txt"), "synthetic deployment\n").unwrap();
    let out = r.run(Some(&r.pin), None);
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("content-hash") && text.contains("denylist") && text.contains("working-tree"),
        "{text}"
    );
}

#[test]
fn public_export_refresh_replaces_history_without_approving_and_is_idempotent() {
    let r = Repo::new();
    let args = [
        "provenance",
        "refresh",
        "--public-export",
        "initial-public-export-v1",
        "--root",
    ];
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_rikyu-evals"))
            .args(args)
            .arg(r.dir.path())
            .output()
            .unwrap()
    };
    let first = run();
    assert!(first.status.success(), "{}", text(&first));
    let bytes = fs::read_to_string(r.dir.path().join(MANIFEST)).unwrap();
    let m = rikyu_evals_core::yaml::parse(&bytes).unwrap();
    for entry in m["files"].as_array().unwrap() {
        assert_eq!(
            entry["origin_commit"],
            "public-export:initial-public-export-v1"
        );
        assert_eq!(
            entry["origin"],
            "Public source export initial-public-export-v1"
        );
        assert_eq!(entry["reviewer"], "pending");
        assert!(entry["review_date"].is_null());
    }
    assert_eq!(text(&run()), "");
    assert_eq!(
        fs::read_to_string(r.dir.path().join(MANIFEST)).unwrap(),
        bytes
    );
    assert_eq!(text(&r.refresh()), "");
    let bad = Command::new(env!("CARGO_BIN_EXE_rikyu-evals"))
        .args([
            "provenance",
            "refresh",
            "--public-export",
            "bad/label",
            "--root",
        ])
        .arg(r.dir.path())
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert_eq!(
        fs::read_to_string(r.dir.path().join(MANIFEST)).unwrap(),
        bytes
    );
}
