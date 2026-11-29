// WHY: fail closed on unreviewed bytes, with an external trust root and independent identifier scan.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path},
    process::Command,
};

pub const MANIFEST: &str = "docs/provenance.yaml";
pub const DENYLIST: &str = "docs/provenance-denylist.txt";
// No checked-in gate fixtures: tests create synthetic repositories in temporary directories.
const FIXTURES: &[&str] = &[];

#[derive(Deserialize)]
struct Manifest {
    schema_version: String,
    files: Vec<Entry>,
    #[serde(default)]
    exemptions: BTreeMap<String, String>,
}
#[derive(Deserialize)]
struct Entry {
    path: String,
    classification: String,
    origin: Option<String>,
    origin_commit: Option<String>,
    reviewer: Option<String>,
    review_date: Option<String>,
    sha256: String,
}
#[derive(Default, Debug)]
pub struct Report {
    pub examined: usize,
    pub matched: usize,
    pub errors: Vec<String>,
}
impl Report {
    fn red(&mut self, path: &str, layer: &str, reason: impl std::fmt::Display) {
        self.errors.push(format!("{path}: {layer}: {reason}"));
    }
    pub fn output(&self) -> String {
        format!(
            "examined {} files, manifest matched {} files{}\n{}",
            self.examined,
            self.matched,
            if self.errors.is_empty() {
                ", manifest pinned"
            } else {
                ""
            },
            self.errors.join("\n")
        )
    }
}
pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn safe(path: &str) -> bool {
    !path.is_empty()
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        && !path.contains('\\')
        && path.split('/').all(|p| !p.is_empty() && p != ".")
}
fn read(root: &Path, path: &str) -> Result<Vec<u8>, String> {
    if !safe(path) {
        return Err("not an exact relative path".into());
    }
    let mut current = root.to_path_buf();
    for part in Path::new(path).components() {
        current.push(part);
        if fs::symlink_metadata(&current)
            .map_err(|e| e.to_string())?
            .file_type()
            .is_symlink()
        {
            return Err("symlink is not a reviewed regular file".into());
        }
    }
    fs::read(current).map_err(|e| e.to_string())
}
fn valid(value: &Option<String>) -> bool {
    value.as_ref().is_some_and(|s| {
        !s.trim().is_empty()
            && !["pending", "unknown", "unverified"].contains(&s.to_ascii_lowercase().as_str())
    })
}
/// `pin` and `denylist_pin` are supplied by an external review record, never read from this tree.
/// Import validates the requested relative path (including untracked files); it never copies bytes.
pub fn check(
    root: &Path,
    pin: Option<&str>,
    denylist_pin: Option<&str>,
    import: Option<&str>,
    release_pin: Option<&str>,
) -> Report {
    let mut r = Report::default();
    let git = Command::new("git")
        .args(["ls-files", "-z", "--cached", "--full-name"])
        .current_dir(root)
        .output();
    let tracked = match git {
        Ok(o) if o.status.success() => match String::from_utf8(o.stdout) {
            Ok(s) => s
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<BTreeSet<_>>(),
            Err(e) => {
                r.red(".", "inventory", e);
                return r;
            }
        },
        _ => {
            r.red(".", "inventory", "git inventory failed");
            return r;
        }
    };
    if tracked.is_empty() {
        r.red(".", "inventory", "empty tracked scope");
    }
    let mut scope = tracked.clone();
    if let Some(path) = import {
        scope.insert(path.to_owned());
    }
    r.examined = scope.len();
    let mut bytes = BTreeMap::new();
    for path in scope
        .iter()
        .chain([MANIFEST.to_owned(), DENYLIST.to_owned()].iter())
    {
        let content = if tracked.contains(path) {
            let blob = Command::new("git")
                .args(["show", &format!(":{path}")])
                .current_dir(root)
                .output();
            match blob {
                Ok(o) if o.status.success() => {
                    match read(root, path) {
                        Ok(worktree) if worktree == o.stdout => (),
                        _ => r.red(path, "working-tree", "diverges from index"),
                    }
                    Ok(o.stdout)
                }
                _ => Err("index blob unavailable".to_owned()),
            }
        } else {
            read(root, path)
        };
        match content {
            Ok(b) => {
                bytes.insert(path.clone(), b);
            }
            Err(e) => r.red(path, "content", e),
        }
    }
    if let Some(release_pin) = release_pin {
        if release_pin.is_empty() {
            r.red(MANIFEST, "pin", "release pin not approved");
        } else if bytes.get(MANIFEST).is_none_or(|b| digest(b) != release_pin) {
            r.red(
                MANIFEST,
                "pin",
                "manifest digest does not match release pin",
            );
        }
    }
    // A supplied release approval can attest the manifest without a working pin.
    let manifest_pin = release_pin.filter(|p| !p.is_empty()).or(pin);
    for (path, pin) in [(MANIFEST, manifest_pin), (DENYLIST, denylist_pin)] {
        if !tracked.contains(path) {
            r.red(path, "exemptions", "trust file is not tracked");
        }
        match pin {
            None => r.red(
                path,
                "pin",
                if path == MANIFEST {
                    "manifest not pinned"
                } else {
                    "denylist not pinned"
                },
            ),
            Some(p) if bytes.get(path).is_none_or(|b| digest(b) != p) => r.red(
                path,
                "pin",
                if path == MANIFEST {
                    "manifest digest does not match pin"
                } else {
                    "denylist digest does not match pin"
                },
            ),
            Some(_) => {}
        }
    }
    if r.errors.iter().any(|e| e.contains(": pin:")) {
        return r;
    }
    let parsed = bytes
        .get(MANIFEST)
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or_else(|| "manifest unavailable".to_owned())
        .and_then(rikyu_evals_core::yaml::parse)
        .and_then(|v| serde_json::from_value::<Manifest>(v).map_err(|e| e.to_string()));
    let m = match parsed {
        Ok(m) => m,
        Err(e) => {
            r.red(MANIFEST, "manifest", e);
            return r;
        }
    };
    if m.schema_version != "1.0" {
        r.red(MANIFEST, "manifest", "unsupported schema version");
    }
    for (path, hash) in &m.exemptions {
        if !FIXTURES.contains(&path.as_str()) && path != DENYLIST {
            r.red(path, "exemptions", "extra exempt path");
        }
        if !tracked.contains(path) || bytes.get(path).is_none_or(|b| digest(b) != *hash) {
            r.red(
                path,
                "exemptions",
                "exemption digest mismatch or absent path",
            );
        }
    }
    if !m.exemptions.contains_key(DENYLIST) {
        r.red(DENYLIST, "exemptions", "missing exact pinned exemption");
    }
    let mut entries = BTreeMap::new();
    for e in &m.files {
        if e.path == MANIFEST {
            r.red(MANIFEST, "manifest", "self-entry not allowed");
        }
        if !safe(&e.path) || entries.insert(e.path.as_str(), e).is_some() {
            r.red(&e.path, "manifest", "invalid or duplicate path");
        }
    }
    let terms = bytes
        .get(DENYLIST)
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    if terms.is_empty() {
        r.red(DENYLIST, "denylist", "empty identifier list");
    }
    for path in &scope {
        if path == MANIFEST || path == DENYLIST || FIXTURES.contains(&path.as_str()) {
            continue;
        }
        let Some(b) = bytes.get(path) else {
            continue;
        };
        let before = r.errors.len();
        match entries.get(path.as_str()) {
            None => r.red(path, "manifest", "unlisted file"),
            Some(e) => {
                if e.classification != "FRESH" {
                    r.red(
                        path,
                        "manifest",
                        format!("classification {} is not FRESH", e.classification),
                    );
                }
                if !valid(&e.origin)
                    || !valid(&e.origin_commit)
                    || !valid(&e.reviewer)
                    || !valid(&e.review_date)
                {
                    r.red(
                        path,
                        "manifest",
                        "unreviewed file: origin, commit, reviewer and date required",
                    );
                }
                if digest(b) != e.sha256 {
                    r.red(path, "content-hash", "content changed since review");
                }
            }
        }
        if r.errors.len() == before {
            r.matched += 1;
        }
        let lower = b.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
        for term in &terms {
            if lower.windows(term.len()).any(|w| w == term.as_bytes()) {
                r.red(path, "denylist", format!("identifier {term}"));
            }
        }
    }
    if let Some(path) = import
        && (path == MANIFEST || path == DENYLIST || FIXTURES.contains(&path))
    {
        r.red(path, "manifest", "exemption cannot authorize import");
    }
    r
}

/// Refresh records, never approval. Unchanged YAML entries retain their exact bytes.
pub fn refresh(root: &Path) -> Result<Vec<String>, String> {
    refresh_with_export(root, None)
}

/// An explicit initial-export label replaces unavailable history, never review.
pub fn refresh_with_export(
    root: &Path,
    public_export: Option<&str>,
) -> Result<Vec<String>, String> {
    use serde_json::{Value, json};
    if public_export.is_some_and(|label| {
        label.is_empty()
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    }) {
        return Err(
            "public export label must contain only ASCII letters, digits, '.', '_' or '-'".into(),
        );
    }
    let export_origin = public_export.map(|label| format!("Public source export {label}"));
    let export_commit = public_export.map(|label| format!("public-export:{label}"));
    let original = String::from_utf8(read(root, MANIFEST)?).map_err(|e| e.to_string())?;
    let mut manifest = rikyu_evals_core::yaml::parse(&original)?;
    let entries = manifest["files"]
        .as_array()
        .ok_or("manifest files must be an array")?
        .clone();
    let git = Command::new("git")
        .args(["ls-files", "-z", "--cached", "--full-name"])
        .current_dir(root)
        .output()
        .map_err(|e| e.to_string())?;
    if !git.status.success() {
        return Err("git inventory failed".into());
    }
    let inventory = String::from_utf8(git.stdout).map_err(|e| e.to_string())?;
    let tracked: BTreeSet<_> = inventory
        .split('\0')
        .filter(|p| !p.is_empty() && *p != MANIFEST && *p != DENYLIST && !FIXTURES.contains(p))
        .collect();
    let mut seen = BTreeSet::new();
    let mut changed = BTreeSet::new();
    let mut updated = Vec::new();
    for entry in &entries {
        let path = entry["path"]
            .as_str()
            .ok_or("entry path must be a string")?;
        if !safe(path) || !seen.insert(path.to_owned()) {
            return Err("invalid or duplicate path".into());
        }
        if !tracked.contains(path) {
            changed.insert(path.to_owned());
            continue;
        }
        let hash = digest(&read(root, path)?);
        let mut entry = entry.clone();
        let export_changed = public_export.is_some()
            && (entry["origin"] != json!(export_origin)
                || entry["origin_commit"] != json!(export_commit));
        if export_changed {
            entry["origin"] = json!(export_origin);
            entry["origin_commit"] = json!(export_commit);
        }
        if entry["sha256"].as_str() != Some(&hash) || export_changed {
            entry["sha256"] = json!(hash);
            entry["reviewer"] = json!("pending");
            entry["review_date"] = Value::Null;
            changed.insert(path.to_owned());
        }
        updated.push(entry);
    }
    for path in tracked.iter().filter(|p| !seen.contains(**p)) {
        let hash = digest(&read(root, path)?);
        let history = Command::new("git")
            .args(["log", "-1", "--format=%H", "--", path])
            .current_dir(root)
            .output()
            .map_err(|e| e.to_string())?;
        let commit = String::from_utf8(history.stdout).map_err(|e| e.to_string())?;
        let commit = commit.trim();
        updated.push(json!({"path":path, "classification":"FRESH", "origin":export_origin,
            "origin_commit": export_commit.as_deref().or_else(|| if history.status.success() && !commit.is_empty() { Some(commit) } else { None }),
            "sha256":hash, "reviewer":"pending", "review_date":null}));
        changed.insert((*path).to_owned());
    }
    if changed.is_empty() {
        return Ok(Vec::new());
    }
    manifest["files"] = json!(updated);
    let output = if original.trim_start().starts_with('{') {
        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())? + "\n"
    } else {
        // Splice the files sequence only; retain every untouched record and all top-level metadata.
        let lines: Vec<_> = original.split_inclusive('\n').collect();
        let start = lines
            .iter()
            .position(|l| matches!(l.trim_end(), "files:" | "files: []"))
            .ok_or("refresh requires a block files sequence or JSON manifest")?;
        let end = (start + 1..lines.len())
            .find(|&i| {
                let l = lines[i];
                !l.starts_with([' ', '\t', '-', '#', '\n', '\r']) && !l.trim().is_empty()
            })
            .unwrap_or(lines.len());
        let starts: Vec<_> = (start + 1..end)
            .filter(|&i| lines[i].starts_with("- ") || lines[i].starts_with("  - "))
            .collect();
        if starts.len() != entries.len() {
            return Err("unsupported files sequence layout".into());
        }
        let indent = starts
            .first()
            .map(|&i| &lines[i][..lines[i].len() - lines[i].trim_start().len()])
            .unwrap_or("");
        let mut output = lines[..start].concat() + "files:\n";
        for entry in &updated {
            let path = entry["path"].as_str().ok_or("entry path missing")?;
            if !changed.contains(path) {
                let index = entries
                    .iter()
                    .position(|e| e["path"] == path)
                    .ok_or("entry missing")?;
                output.push_str(
                    &lines[starts[index]..starts.get(index + 1).copied().unwrap_or(end)].concat(),
                );
            } else {
                output.push_str(&format!(
                    "{indent}- {}\n",
                    serde_json::to_string(entry).map_err(|e| e.to_string())?
                ));
            }
        }
        if updated.is_empty() {
            output = lines[..start].concat() + "files: []\n";
        }
        output.push_str(&lines[end..].concat());
        output
    };
    if rikyu_evals_core::yaml::parse(&output)? != manifest {
        return Err("refresh would alter unrelated manifest fields".into());
    }
    fs::write(root.join(MANIFEST), output).map_err(|e| e.to_string())?;
    Ok(changed.into_iter().collect())
}
