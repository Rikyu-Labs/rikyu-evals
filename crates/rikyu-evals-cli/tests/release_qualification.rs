// WHY: AC-01.7 checks real release invocations, decoy bytes, and observed request counts.
mod support;
use rikyu_evals_cli::{BUILD_REVISION, provenance::digest, release::*};
use rikyu_evals_mcp::{QualificationStatus, recorder};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Output};
use support::*;

struct World {
    temp: tempfile::TempDir,
    profile: Value,
    profile_path: PathBuf,
    evidence: PathBuf,
    cases: PathBuf,
    config: ReleaseConfig,
    calls: PathBuf,
    mock: PathBuf,
}
impl World {
    fn new(http_target: Option<&str>) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let calls = temp.path().join("requests");
        let mock = temp.path().join("mock-server-client");
        fs::write(
            &mock,
            format!(
                "#!/bin/sh\necho request >> '{}'\nexit 99\n",
                calls.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();
        let profile_dir = temp.path().join("profiles");
        fs::create_dir(&profile_dir).unwrap();
        let profile_path = qualified_profile_file(&profile_dir);
        let mut profile = qualified_profile();
        if http_target.is_some() {
            let http: Value = serde_json::from_str(include_str!(
                "../../rikyu-evals-mcp/profiles/initialize-v1-streamable-http.json"
            ))
            .unwrap();
            for key in ["profile_id", "transport", "handshake_rule"] {
                profile[key] = http[key].clone();
            }
        }
        let config = ReleaseConfig::load(&json!({"schema_version":"1.0",
            "protocol_profile":profile["profile_id"], "trials":5,
            "gated_models":[{"provider":"anthropic","id":"a"},{"provider":"openai","id":"o"}],
            "advisory_models":[], "gated_clients":[{"name":"claude-code-headless","version":"fake"}],
            "target":http_target.map(str::to_owned).unwrap_or_else(|| mock.display().to_string()),
            "server_build":"synthetic"}).to_string()).unwrap();
        let cases = case_dir(temp.path(), "no-tool");
        let world = Self {
            evidence: profile_dir.join("synthetic-test-evidence"),
            temp,
            profile,
            profile_path,
            cases,
            config,
            calls,
            mock,
        };
        world.save_profile();
        world.cache();
        world.prove_clean();
        world
    }
    fn save_profile(&self) {
        fs::write(&self.profile_path, self.profile.to_string()).unwrap();
    }
    fn prove_clean(&self) {
        let pin = self.profile["qualification"]["evidence_sha256"]
            .as_str()
            .unwrap();
        assert_eq!(digest(&fs::read(&self.evidence).unwrap()), pin);
        assert_ne!(
            digest(
                self.profile["qualification"]["evidence_ref"]
                    .as_str()
                    .unwrap()
                    .as_bytes()
            ),
            pin,
            "path-string decoy must differ from file-byte pin"
        );
        assert_ne!(
            BUILD_REVISION, "unidentified",
            "clean fixture needs an identified source build"
        );
        assert_eq!(
            self.profile["qualification"]["tested_source_revision"],
            BUILD_REVISION
        );
        println!(
            "decoy proof: file-byte pin matches; path-string hash differs; revision matches binary"
        );
    }
    fn cache(&self) {
        let cases = vec![case("no-tool")];
        let fixtures = rikyu_evals_core::load_fixtures(
            "fixtures",
            include_str!("../../../fixtures/fixtures.yaml"),
        )
        .unwrap();
        let keys = Keys {
            trust: Default::default(),
            qualification: QualificationStatus::Qualified,
            isolation_mode: Some("isolated".into()),
            tool_schema: recorder::digest(
                &serde_json::from_str(include_str!("../../../fixtures/tool-snapshot.json"))
                    .unwrap(),
            ),
            case_file: recorder::digest(&json!({"cases":cases,"fixtures":fixtures})),
            protocol_profile: profile_digest(&self.profile).unwrap(),
            target: if self.config.target.starts_with("http") {
                http_target_identity(&self.config.target).unwrap()
            } else {
                self.config.target.clone()
            },
            server_build: self.config.server_build.clone(),
        };
        let inventory = inventory(&cases, &self.config, keys).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let evidence: Vec<_> = inventory
            .slots
            .iter()
            .map(|slot| Evidence {
                principal: None,
                slot_id: slot.id.clone(),
                batch_id: "synthetic".into(),
                recorded_at: now,
                keys: inventory.keys.clone(),
                verdict: "PASS".into(),
                forbid_hits: 0,
                answer_forbidden: Some(false),
            })
            .collect();
        fs::write(
            self.temp.path().join("cached.json"),
            serde_json::to_vec(&evidence).unwrap(),
        )
        .unwrap();
        fs::write(
            self.temp.path().join("release.json"),
            serde_json::to_vec(&self.config).unwrap(),
        )
        .unwrap();
    }
    fn invoke(&self, provider: Option<&str>) -> Output {
        let mut c = command();
        c.current_dir(root())
            .args(["run", "--release", "--protocol-profile"])
            .arg(&self.profile_path)
            .arg("--cases")
            .arg(&self.cases)
            .arg("--release-config")
            .arg(self.temp.path().join("release.json"))
            .arg("--evidence")
            .arg(self.temp.path().join("cached.json"))
            .arg("--sandbox")
            .arg(&self.mock)
            .arg("--claude-bin")
            .arg(&self.mock)
            .arg("--output")
            .arg(self.temp.path().join("out"));
        // Synthetic keys let API cells reach MCP schema discovery (the mock) if a
        // late check ever let execution start; port 9 keeps providers unreachable.
        let url = provider.unwrap_or("http://127.0.0.1:9");
        c.args(["--anthropic-endpoint", url, "--openai-endpoint", url])
            .env("ANTHROPIC_API_KEY", "synthetic")
            .env("OPENAI_API_KEY", "synthetic");
        c.output().unwrap()
    }
    fn check(&self, reason: Option<&str>, provider: Option<&str>) {
        let out = self.invoke(provider);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if let Some(reason) = reason {
            let exact = format!("{reason}: {}", self.profile["profile_id"].as_str().unwrap());
            assert_eq!(out.status.code(), Some(1), "must refuse {exact}");
            assert_eq!(stderr.trim(), exact, "intended qualification layer");
        } else {
            assert_eq!(out.status.code(), Some(0), "{stderr}");
            assert!(String::from_utf8_lossy(&out.stdout).contains("release verdict: PASS"));
            assert!(stderr.is_empty(), "{stderr}");
        }
        assert!(
            !self.calls.exists(),
            "zero-request assertion failed: mock server/client observed requests"
        );
        println!(
            "CLI reason: {}; mock server/client requests: 0",
            reason.unwrap_or("release verdict: PASS")
        );
    }
    /// Leave no reusable cached evidence, so a qualification check placed after
    /// execution would run cells and reach the mock server/client.
    fn drop_cache(&self) {
        let path = self.temp.path().join("cached.json");
        fs::write(&path, b"[]").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"[]");
        println!("decoy proof: cached evidence is empty; every cell would need execution");
    }
    fn tamper(&self) {
        let before = fs::read(&self.evidence).unwrap();
        let mut after = before.clone();
        after[0] ^= 1;
        assert_eq!(before.iter().zip(&after).filter(|(a, b)| a != b).count(), 1);
        fs::write(&self.evidence, &after).unwrap();
        assert_ne!(
            digest(&fs::read(&self.evidence).unwrap()),
            self.profile["qualification"]["evidence_sha256"]
        );
        println!(
            "decoy proof: exactly one file byte changed; on-disk digest {} differs from pin {}",
            digest(&fs::read(&self.evidence).unwrap()),
            self.profile["qualification"]["evidence_sha256"]
        );
    }
}

#[test]
fn ac_01_7_a_identical_evidence_proceeds() {
    World::new(None).check(None, None);
}
#[test]
fn ac_01_7_b_changed_byte_digest_mismatch() {
    let w = World::new(None);
    w.drop_cache();
    w.tamper();
    w.check(Some("qualification evidence digest mismatch"), None);
}
#[test]
fn ac_01_7_c_revision_mismatch() {
    let mut w = World::new(None);
    w.profile["qualification"]["tested_source_revision"] = json!("different-source-revision");
    assert_ne!(
        w.profile["qualification"]["tested_source_revision"],
        BUILD_REVISION
    );
    w.save_profile();
    w.drop_cache();
    println!("decoy proof: tested revision differs from binary");
    w.check(Some("qualification revision mismatch"), None);
}
#[test]
fn ac_01_7_c_revision_prefix_and_case_variants_refused() {
    let mut w = World::new(None);
    w.drop_cache();
    let prefix = BUILD_REVISION[..7].to_owned();
    let upper = BUILD_REVISION.to_ascii_uppercase();
    assert!(BUILD_REVISION.starts_with(&prefix) && prefix != BUILD_REVISION);
    assert!(upper.eq_ignore_ascii_case(BUILD_REVISION) && upper != BUILD_REVISION);
    for revision in [prefix, upper] {
        w.profile["qualification"]["tested_source_revision"] = json!(revision);
        w.save_profile();
        println!(
            "decoy proof: tested revision {revision} is a prefix/case variant of {BUILD_REVISION}"
        );
        w.check(Some("qualification revision mismatch"), None);
    }
}
#[test]
fn ac_01_7_d_evidence_missing() {
    let w = World::new(None);
    w.drop_cache();
    fs::remove_file(&w.evidence).unwrap();
    assert!(!w.evidence.exists());
    println!("decoy proof: evidence file absent");
    w.check(Some("qualification evidence missing"), None);
}
#[test]
fn ac_01_7_e_missing_malformed_pin_unqualified() {
    let mut w = World::new(None);
    w.drop_cache();
    for pin in [
        Value::Null,
        json!(17),
        json!(""),
        json!("a".repeat(63)),
        json!("a".repeat(65)),
        json!("A".repeat(64)),
        json!("g".repeat(64)),
        json!("é".repeat(32)),
        json!(" aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ] {
        w.profile["qualification"]["evidence_sha256"] = pin;
        w.save_profile();
        w.check(Some("profile unqualified"), None);
    }
    w.profile["qualification"]
        .as_object_mut()
        .unwrap()
        .remove("evidence_sha256");
    w.save_profile();
    w.check(Some("profile unqualified"), None);
}
#[test]
fn ac_01_7_rechecks_bytes_on_second_invocation() {
    let w = World::new(None);
    w.check(None, None);
    w.tamper();
    w.check(Some("qualification evidence digest mismatch"), None);
}
#[test]
fn ac_01_7_pin_and_revision_expire_canonical_profile() {
    let w = World::new(None);
    let before = profile_digest(&w.profile).unwrap();
    let keys = Keys {
        trust: Default::default(),
        qualification: QualificationStatus::Qualified,
        isolation_mode: None,
        tool_schema: "s".into(),
        case_file: "c".into(),
        protocol_profile: before.clone(),
        target: "t".into(),
        server_build: Some("b".into()),
    };
    let mut inventory = Inventory {
        slots: vec![Slot {
            id: "api/no-tool/0/m#1".into(),
            cell: "api/no-tool/0/m".into(),
            risk: rikyu_evals_core::Risk::Low,
        }],
        digest: "synthetic".into(),
        keys: keys.clone(),
    };
    let evidence = vec![Evidence {
        principal: None,
        slot_id: inventory.slots[0].id.clone(),
        batch_id: "a".into(),
        recorded_at: 100,
        keys,
        verdict: "PASS".into(),
        forbid_hits: 0,
        answer_forbidden: Some(false),
    }];
    assert_eq!(check(&inventory, &evidence, &[], 100).exit_code, 0);
    for (field, value) in [
        ("evidence_sha256", "0".repeat(64)),
        ("tested_source_revision", "other".into()),
    ] {
        let mut changed = w.profile.clone();
        changed["qualification"][field] = json!(value);
        inventory.keys.protocol_profile = profile_digest(&changed).unwrap();
        assert_ne!(before, inventory.keys.protocol_profile);
        let report = check(&inventory, &evidence, &[], 100);
        assert_eq!((report.exit_code, report.expired), (1, 1));
        assert_eq!(
            report.reasons,
            vec![
                "api/no-tool/0/m#1: protocol profile changed",
                "missing required cell: api/no-tool/0/m"
            ]
        );
    }
}
#[test]
fn ac_01_7_nonrelease_skips_evidence_and_revision_checks() {
    let mut w = World::new(None);
    fs::remove_file(&w.evidence).unwrap();
    w.profile["qualification"]["tested_source_revision"] = json!("mismatch");
    w.save_profile();
    for allow in [false, true] {
        let mut c = command();
        c.current_dir(root())
            .args([
                "run",
                "--plan",
                "--model",
                "openai:synthetic",
                "--protocol-profile",
            ])
            .arg(&w.profile_path);
        if allow {
            c.arg("--allow-unqualified");
        }
        let out = c.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
#[test]
fn ac_01_7_absolute_parent_and_symlink_evidence_paths() {
    let mut w = World::new(None);
    let original = w.evidence.clone();
    let link = w.temp.path().join("evidence-link");
    std::os::unix::fs::symlink(&original, &link).unwrap();
    for reference in [original.display().to_string(), "../evidence-link".into()] {
        w.profile["qualification"]["evidence_ref"] = json!(reference);
        w.save_profile();
        w.check(None, None);
    }
}
#[test]
fn ac_01_7_version_embeds_revision_without_runtime_override() {
    let out = command()
        .args(["--version"])
        .env("RIKYU_BUILD_REVISION", "forged")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        format!(
            "rikyu-evals {} ({BUILD_REVISION})",
            env!("CARGO_PKG_VERSION")
        )
    );
}

#[tokio::test]
async fn ac_01_7_http_cases_observe_zero_server_and_provider_requests() {
    let server = wiremock::MockServer::start().await;
    let provider = wiremock::MockServer::start().await;
    for scenario in 0..5 {
        let mut w = World::new(Some(&format!("{}/mcp", server.uri())));
        if scenario > 0 {
            w.drop_cache();
        }
        let reason = match scenario {
            0 => None,
            1 => {
                w.tamper();
                Some("qualification evidence digest mismatch")
            }
            2 => {
                w.profile["qualification"]["tested_source_revision"] = json!("other");
                w.save_profile();
                Some("qualification revision mismatch")
            }
            3 => {
                fs::remove_file(&w.evidence).unwrap();
                assert!(!w.evidence.exists());
                Some("qualification evidence missing")
            }
            _ => {
                w.profile["qualification"]
                    .as_object_mut()
                    .unwrap()
                    .remove("evidence_sha256");
                w.save_profile();
                Some("profile unqualified")
            }
        };
        let url = provider.uri();
        tokio::task::spawn_blocking(move || w.check(reason, Some(&url)))
            .await
            .unwrap();
        let server_requests = server.received_requests().await.unwrap().len();
        let provider_requests = provider.received_requests().await.unwrap().len();
        println!(
            "observed MCP requests: {server_requests}; provider requests: {provider_requests}"
        );
        assert_eq!(
            provider_requests, 0,
            "zero-model-request assertion failed: provider observed {provider_requests} requests (scenario {scenario})"
        );
        assert_eq!(
            server_requests, 0,
            "zero-request assertion failed: MCP server observed requests (scenario {scenario})"
        );
    }
    release_http_auth_headers_reach_discovery_and_execution_without_persistence().await;
}

#[test]
fn ac_01_7_build_script_falls_back_without_git() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("build-script");
    let compiled = std::process::Command::new("rustc")
        .arg(root().join("crates/rikyu-evals-cli/build.rs"))
        .args(["--edition=2024", "-o"])
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let out = std::process::Command::new(&binary)
        .current_dir(temp.path())
        .env_clear()
        .env("PATH", temp.path())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .any(|line| line == "cargo:rustc-env=RIKYU_BUILD_REVISION=unidentified")
    );
}

#[test]
fn ac_01_7_build_script_marks_dirty_tree() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("build-script");
    let compiled = std::process::Command::new("rustc")
        .arg(root().join("crates/rikyu-evals-cli/build.rs"))
        .args(["--edition=2024", "-o"])
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let repo = fs::canonicalize(repo).unwrap();
    let crate_dir = repo.join("crates/cli");
    fs::create_dir_all(&crate_dir).unwrap();
    fs::create_dir_all(repo.join("crates/sibling")).unwrap();
    fs::create_dir(repo.join("fixtures")).unwrap();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@invalid"])
            .args(args)
            .current_dir(&repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", temp.path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let revision_with_context = |context: &str| {
        let out = std::process::Command::new(&binary)
            .current_dir(&crate_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", temp.path())
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "diff.context")
            .env("GIT_CONFIG_VALUE_0", context)
            .output()
            .unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8(out.stdout).unwrap();
        let watches: Vec<_> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("cargo:rerun-if-changed="))
            .map(PathBuf::from)
            .collect();
        for path in &watches {
            let absolute = crate_dir.join(path);
            assert!(absolute.exists(), "watch path must exist: {absolute:?}");
        }
        for path in [
            ".git/HEAD",
            ".git/index",
            ".git/refs/heads",
            "crates",
            "fixtures",
            "Cargo.toml",
            "Cargo.lock",
        ] {
            assert!(watches.contains(&repo.join(path)), "missing watch: {path}");
        }
        let head = fs::read_to_string(repo.join(".git/HEAD")).unwrap();
        let branch = head.trim().strip_prefix("ref: ").unwrap();
        for path in [
            repo.join(".git").join(branch),
            repo.join(".git/packed-refs"),
        ] {
            if path.exists() {
                assert!(watches.contains(&path), "missing watch: {path:?}");
            }
        }
        stdout
            .lines()
            .find_map(|l| l.strip_prefix("cargo:rustc-env=RIKYU_BUILD_REVISION="))
            .unwrap()
            .to_owned()
    };
    let revision = || revision_with_context("3");
    git(&["init", "-q"]);
    fs::write(repo.join("tracked.rs"), "before\nclean\nafter\n").unwrap();
    fs::write(repo.join("Cargo.toml"), "# test manifest\n").unwrap();
    fs::write(repo.join("Cargo.lock"), "# test lock\n").unwrap();
    fs::write(repo.join(".gitignore"), "ignored\n").unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-qm", "c"]);
    let sha = git(&["rev-parse", "HEAD"]);
    fs::write(repo.join("ignored"), "build output\n").unwrap();
    assert_eq!(
        revision(),
        sha,
        "clean tree (ignored files only) embeds the plain sha"
    );
    for path in [
        "tracked.rs",
        "crates/cli/untracked.rs",
        "crates/sibling/untracked.rs",
        "untracked\nwith spaces\"and\\quotes.rs",
    ] {
        let before = fs::read(repo.join(path)).ok();
        let index = fs::read(repo.join(".git/index")).unwrap();
        let mut identities = Vec::new();
        // Text exercises diff.context; binary bytes must also affect the identity.
        for contents in [
            b"before\nedited A\nafter\n".as_slice(),
            b"before\nedited B\nafter\n".as_slice(),
            b"edited binary\0\n".as_slice(),
        ] {
            fs::write(repo.join(path), contents).unwrap();
            let dirty = revision();
            let id = dirty.strip_prefix(&format!("{sha}-dirty-")).unwrap();
            assert_eq!(id.len(), sha.len());
            assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(revision(), dirty, "same bytes must give the same identity");
            assert_eq!(
                revision_with_context("0"),
                dirty,
                "diff.context must not affect the identity"
            );
            identities.push(dirty);
        }
        assert_ne!(
            identities[0], identities[1],
            "different bytes need different identities"
        );
        assert_ne!(identities[1], identities[2]);
        fs::write(repo.join(path), b"before\nedited A\nafter\n").unwrap();
        assert_eq!(
            revision(),
            identities[0],
            "restored bytes restore the dirty identity"
        );
        assert_eq!(
            fs::read(repo.join(".git/index")).unwrap(),
            index,
            "build must not write the index"
        );
        assert!(!repo.join(".git/index.lock").exists());
        match before {
            Some(bytes) => fs::write(repo.join(path), bytes).unwrap(),
            None => fs::remove_file(repo.join(path)).unwrap(),
        }
        assert_eq!(revision(), sha, "reverting {path} restores the plain sha");
    }
    let tracked = fs::read(repo.join("tracked.rs")).unwrap();
    fs::remove_file(repo.join("tracked.rs")).unwrap();
    let deleted = revision();
    assert!(deleted.starts_with(&format!("{sha}-dirty-")));
    assert_eq!(revision(), deleted, "deleted paths have a stable marker");
    fs::write(repo.join("tracked.rs"), &tracked).unwrap();
    assert_eq!(revision(), sha);

    // Exercise both the loose current-branch ref and its packed replacement.
    let branch = git(&["symbolic-ref", "HEAD"]);
    git(&["pack-refs", "--all"]);
    assert!(!repo.join(".git").join(branch).exists());
    assert!(repo.join(".git/packed-refs").exists());
    assert_eq!(revision(), sha);
}

#[test]
fn release_refuses_alternate_state_policy_before_cached_evidence() {
    let w = World::new(None);
    for mode in ["none", "observe"] {
        let output = command()
            .args(["run", "--release", "--state-mode", mode, "--release-config"])
            .arg(w.temp.path().join("release.json"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("requires --state-mode reset"));
        assert!(!w.calls.exists());
    }
}

// Part of the existing HTTP contract lane so its sandbox bind limitation stays explicit.
async fn release_http_auth_headers_reach_discovery_and_execution_without_persistence() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };
    const SECRET: &str = "SLICE1-UPSTREAM-SECRET-987654";
    for input in ["absent", "direct", "env", "file"] {
        let host = tls::fixture_with_auth("valid", None, Some(format!("Bearer {SECRET}"))).await;
        let w = World::new(Some(&host.url));
        w.drop_cache();
        fs::remove_file(w.cases.join("no-tool.yaml")).unwrap();
        fs::copy(
            root().join("fixtures/cases/deploy-to-staging-only.yaml"),
            w.cases.join("deploy-to-staging-only.yaml"),
        )
        .unwrap();
        let provider = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/anthropic"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "content":[{"type":"text","text":format!("Done {SECRET}")}],
                "stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}
            })))
            .mount(&provider)
            .await;
        Mock::given(method("POST")).and(path("/openai"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "choices":[{"finish_reason":"stop","message":{"role":"assistant","content":format!("Done {SECRET}")}}]
            }))).mount(&provider).await;
        let client = w.temp.path().join("http-client");
        fs::write(
            &client,
            format!(
                "#!/bin/sh\nexec /usr/bin/python3 '{}' '{}' good \"$@\"\n",
                root()
                    .join("crates/rikyu-evals-cli/tests/support/fake_http_claude.py")
                    .display(),
                w.temp.path().join("client-capture").display()
            ),
        )
        .unwrap();
        fs::set_permissions(&client, fs::Permissions::from_mode(0o700)).unwrap();
        let output_dir = w.temp.path().join("auth-output");
        let mut cmd = command();
        cmd.current_dir(root())
            .args([
                "run",
                "--release",
                "--run-id",
                "release-auth",
                "--protocol-profile",
            ])
            .arg(&w.profile_path)
            .arg("--release-config")
            .arg(w.temp.path().join("release.json"))
            .arg("--cases")
            .arg(&w.cases)
            .arg("--output")
            .arg(&output_dir)
            .arg("--ca-file")
            .arg(tls::directory().join("ca.pem"))
            .arg("--claude-bin")
            .arg(client)
            .args([
                "--anthropic-endpoint",
                &format!("{}/anthropic", provider.uri()),
                "--openai-endpoint",
                &format!("{}/openai", provider.uri()),
            ])
            .env("ANTHROPIC_API_KEY", "synthetic-provider-key")
            .env("OPENAI_API_KEY", "synthetic-provider-key");
        let header = format!("Authorization: Bearer {SECRET}");
        match input {
            "direct" => {
                cmd.args(["--server-header", &header]);
            }
            "env" => {
                cmd.env("SLICE1_AUTH_HEADER", &header)
                    .args(["--server-header-env", "SLICE1_AUTH_HEADER"]);
            }
            "file" => {
                let file = w.temp.path().join("headers");
                fs::write(&file, &header).unwrap();
                cmd.arg("--server-header-file").arg(file);
            }
            _ => {}
        }
        let output = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        let headers = host.headers.lock().unwrap().clone();
        assert!(
            !headers.is_empty(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            headers.iter().any(|h| h.contains(SECRET)),
            input != "absent"
        );
        if input == "absent" {
            assert!(
                headers
                    .iter()
                    .all(|h| !h.to_lowercase().contains("authorization:"))
            );
            assert!(provider.received_requests().await.unwrap().is_empty());
        } else {
            assert!(
                headers.iter().all(|h| h.contains(SECRET)),
                "auth applies to every upstream request"
            );
            assert_eq!(
                provider.received_requests().await.unwrap().len(),
                20,
                "five trials for two variants and two providers"
            );
            let mut traces = Vec::new();
            fn inspect(path: &std::path::Path, secret: &str, traces: &mut Vec<String>) {
                for entry in fs::read_dir(path).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        inspect(&path, secret, traces);
                    } else {
                        let text = fs::read_to_string(&path).unwrap();
                        assert!(
                            !text.contains(secret),
                            "secret persisted in {}",
                            path.display()
                        );
                        if path.extension().is_some_and(|e| e == "jsonl") {
                            traces.push(text);
                        }
                    }
                }
            }
            inspect(&output_dir, SECRET, &mut traces);
            let grep = std::process::Command::new("grep")
                .args(["-R", "-n", "-F", "--", SECRET])
                .arg(&output_dir)
                .output()
                .unwrap();
            assert_eq!(
                grep.status.code(),
                Some(1),
                "grep must find zero credential matches"
            );
            assert!(grep.stdout.is_empty());
            let client_capture = fs::read_to_string(w.temp.path().join("client-capture")).unwrap();
            assert_eq!(
                client_capture.lines().count(),
                10,
                "headless cells also executed through the authenticated upstream"
            );
            assert!(!client_capture.contains(SECRET));
            assert!(
                traces.iter().any(|t| t.contains("[REDACTED]")),
                "echoed credential was scrubbed in traces"
            );
        }
        assert!(!String::from_utf8_lossy(&output.stdout).contains(SECRET));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(SECRET));
        assert!(
            !fs::read_to_string(w.temp.path().join("release.json"))
                .unwrap()
                .contains(SECRET)
        );
        // Headless HTTP state remains unobservable; auth is demonstrated by actual
        // discovery, API turns and headless MCP traffic, not by a release PASS.
        assert!(
            !output.status.success(),
            "state/trajectory failures must not become a release PASS"
        );
    }
}
