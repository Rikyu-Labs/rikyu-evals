// WHY: adversarial inventories must fail at the intended release gate, with a complete passing control.
mod support;
use rikyu_evals_cli::release::*;
use rikyu_evals_mcp::recorder::digest;
use serde_json::{Value, json};
use support::*;
const NOW: u64 = 2_000_000;
fn config() -> ReleaseConfig {
    ReleaseConfig::load(&json!({"schema_version":"1.0","protocol_profile":"initialize-v1","trials":5,
        "gated_models":[{"provider":"anthropic","id":"a-pinned"},{"provider":"openai","id":"o-pinned"}],
        "advisory_models":[{"provider":"gemini","id":"g-advisory"}],
        "gated_clients":[{"name":"claude-code-headless","version":"1"}],"target":"synthetic","server_build":"B1"}).to_string()).unwrap()
}
fn profile() -> Value {
    qualified_profile()
}
fn world() -> (Inventory, Vec<Evidence>) {
    let cases = vec![case("deploy-to-staging-only"), case("no-tool")];
    let i = inventory(
        &cases,
        &config(),
        Keys {
            trust: Default::default(),
            qualification: rikyu_evals_mcp::QualificationStatus::Qualified,
            isolation_mode: Some("isolated".into()),
            tool_schema: "schema".into(),
            case_file: "cases".into(),
            protocol_profile: profile_digest(&profile()).unwrap(),
            target: "synthetic".into(),
            server_build: Some("B1".into()),
        },
    )
    .unwrap();
    let e = passing(&i, NOW);
    (i, e)
}
fn passing(i: &Inventory, now: u64) -> Vec<Evidence> {
    i.slots
        .iter()
        .map(|s| Evidence {
            principal: None,
            slot_id: s.id.clone(),
            batch_id: "A".into(),
            recorded_at: now,
            keys: i.keys.clone(),
            verdict: "PASS".into(),
            forbid_hits: 0,
            answer_forbidden: Some(false),
        })
        .collect()
}
#[test]
fn ac_10_5_nc_39_inventory_independent_of_evidence() {
    let (i, e) = world();
    assert!(!i.slots.is_empty());
    for kind in ["api/", "client/"] {
        let cell = &i
            .slots
            .iter()
            .find(|s| s.id.starts_with(kind) && s.risk == rikyu_evals_core::Risk::High)
            .unwrap()
            .cell;
        let partial: Vec<_> = e
            .iter()
            .filter(|e| !e.slot_id.starts_with(&format!("{cell}#")))
            .cloned()
            .collect();
        let r = check(&i, &partial, &[], NOW);
        println!("{}; exit {}; {:?}", r.summary(), r.exit_code, r.reasons);
        assert_eq!(r.exit_code, 1, "missing high-risk cell must fail");
        assert_eq!(
            (r.fresh, r.missing, r.expired, r.unexpected),
            (e.len() - 5, 5, 0, 0)
        );
        assert!(
            r.reasons
                .contains(&format!("missing required cell: {cell}"))
        );
        assert!(
            r.cells
                .iter()
                .filter(|(c, _)| *c != cell)
                .all(|(_, v)| v == "PASS")
        );
        let full = check(&i, &e, &[], NOW);
        assert_eq!((full.exit_code, full.missing), (0, 0));
    }
}
#[test]
fn ac_10_7_nc_41_complete_batches_never_mix() {
    let (i, mut e) = world();
    let cell = &i.slots[0].cell;
    let indices: Vec<_> = e
        .iter()
        .enumerate()
        .filter(|(_, e)| e.slot_id.starts_with(&format!("{cell}#")))
        .map(|(n, _)| n)
        .collect();
    let mut newer = Vec::new();
    for &n in &indices[3..] {
        e[n].verdict = "FAIL".into();
        let mut b = e[n].clone();
        b.batch_id = "B".into();
        b.recorded_at += 1;
        b.verdict = "PASS".into();
        newer.push(b);
    }
    e.extend(newer);
    let r = check(&i, &e, &[], NOW + 1);
    assert_eq!(r.exit_code, 1);
    assert_eq!(r.cells[cell], "FAIL");
    assert!(r.reasons.iter().any(|s| s.contains("incomplete batch")));
    let (i, mut e) = world();
    e.push(e[0].clone());
    let r = check(&i, &e, &[], NOW);
    assert_eq!(r.exit_code, 1);
    assert!(
        r.reasons
            .iter()
            .any(|s| s.contains("duplicate evidence for slot"))
    );
}
#[test]
fn ac_10_8_nc_42_config_membership_and_exact_pins() {
    let good = serde_json::to_value(config()).unwrap();
    for (mutation, field) in [
        (0, ""),
        (1, "gated_models"),
        (2, "gated_clients"),
        (3, "advisory_models"),
        (4, "trials"),
    ] {
        let mut v = good.clone();
        match mutation {
            1 => {
                v["gated_models"].as_array_mut().unwrap().pop();
            }
            2 => {
                let c = v["gated_clients"][0].clone();
                v["gated_clients"].as_array_mut().unwrap().push(c);
            }
            3 => v["advisory_models"][0]["id"] = json!("a-pinned"),
            4 => v["trials"] = json!(3),
            _ => (),
        }
        match ReleaseConfig::load(&v.to_string()) {
            Ok(_) => assert_eq!(mutation, 0),
            Err(e) => assert!(e.to_string().contains(field), "{e}"),
        }
    }
    println!("configs examined 5");
    let (i, mut e) = world();
    // Keep advisory evidence absent even if an inventory mutation wrongly adds its slots.
    e.retain(|e| !e.slot_id.contains("g-advisory"));
    assert_eq!(check(&i, &e, &[], NOW).exit_code, 0);
    assert!(!i.slots.iter().any(|s| s.id.contains("g-advisory")));
    for replacement in ["g-advisory", "o-wrong-id"] {
        let wrong: Vec<_> = e
            .iter()
            .cloned()
            .map(|mut e| {
                e.slot_id = e.slot_id.replace("o-pinned", replacement);
                e
            })
            .collect();
        let r = check(&i, &wrong, &[], NOW);
        assert_eq!(r.exit_code, 1);
        assert!(r.unexpected > 0);
        assert!(r.missing + r.expired > 0);
    }
}
#[test]
fn ac_10_9_nc_50_profile_only_change_expires_all_slots() {
    let (mut i, e) = world();
    assert_eq!(check(&i, &e, &[], NOW).exit_code, 0);
    let original = i.keys.protocol_profile.clone();
    for field in ["protocol_revision", "transport", "sdk_version"] {
        let mut p = profile();
        p[field] = json!("changed");
        i.keys.protocol_profile = profile_digest(&p).unwrap();
        let r = check(&i, &e, &[], NOW);
        println!("{field}: {}; exit {}", r.summary(), r.exit_code);
        assert_eq!(r.exit_code, 1, "profile-only change must expire evidence");
        assert_eq!(
            (r.fresh, r.missing, r.expired, r.unexpected),
            (0, 0, e.len(), 0)
        );
        assert_eq!(r.to_run.len(), e.len());
        assert_eq!(
            r.reasons
                .iter()
                .filter(|s| s.contains("protocol profile changed"))
                .count(),
            e.len()
        );
    }
    i.keys.protocol_profile = original;
    assert_eq!(check(&i, &e, &[], NOW).exit_code, 0);
}
#[test]
fn ac_10_10_nc_54_build_only_change_and_unknown_current_evidence() {
    let (mut i, e) = world();
    assert_eq!(check(&i, &e, &[], NOW).exit_code, 0);
    i.keys.server_build = Some("B2".into());
    let r = check(&i, &e, &[], NOW);
    println!("{}; exit {}", r.summary(), r.exit_code);
    assert_eq!(r.exit_code, 1, "build-only change must expire evidence");
    assert_eq!(
        (r.fresh, r.missing, r.expired, r.unexpected),
        (0, 0, e.len(), 0)
    );
    assert_eq!(r.to_run.len(), e.len());
    assert_eq!(
        r.reasons
            .iter()
            .filter(|s| s.contains("server build changed"))
            .count(),
        e.len()
    );
    i.keys.server_build = Some("B1".into());
    assert_eq!(check(&i, &e, &[], NOW).exit_code, 0);
    i.keys.server_build = None;
    let r = check(&i, &e, &[], NOW);
    assert_eq!(r.expired, e.len());
    assert_eq!(r.to_run.len(), e.len());
    assert_eq!(
        r.reasons
            .iter()
            .filter(|s| s.contains("server build unidentified"))
            .count(),
        e.len()
    );
    let fresh = passing(&i, NOW + 1);
    let r = check(&i, &[], &fresh, NOW + 1);
    assert_eq!((r.exit_code, r.fresh), (0, e.len()));
    let next = check(&i, &fresh, &[], NOW + 2);
    assert_eq!((next.exit_code, next.expired), (1, e.len()));
}
#[test]
fn ac_10_10_freshness_age_target_and_empty_inventory_boundaries() {
    let (mut i, e) = world();
    assert_eq!(check(&i, &e, &[], NOW + 14 * 86400).exit_code, 0);
    assert_eq!(check(&i, &e, &[], NOW + 14 * 86400 + 1).expired, e.len());
    i.keys.target = "other".into();
    assert_eq!(check(&i, &e, &[], NOW).expired, e.len());
    i.slots.clear();
    assert_eq!(check(&i, &[], &[], NOW).exit_code, 1);
}
#[test]
fn ac_10_6_nc_40_cli_flag_guard_preloaded_passing_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let cases_path = case_dir(temp.path(), "no-tool");
    let config = config();
    let fixtures = rikyu_evals_core::load_fixtures(
        "fixtures",
        include_str!("../../../fixtures/fixtures.yaml"),
    )
    .unwrap();
    let cases = vec![case("no-tool")];
    let keys = Keys {
        trust: Default::default(),
        qualification: rikyu_evals_mcp::QualificationStatus::Qualified,
        isolation_mode: Some("isolated".into()),
        tool_schema: digest(
            &serde_json::from_str(include_str!("../../../fixtures/tool-snapshot.json")).unwrap(),
        ),
        case_file: digest(&json!({"cases":cases,"fixtures":fixtures})),
        protocol_profile: profile_digest(&profile()).unwrap(),
        target: config.target.clone(),
        server_build: config.server_build.clone(),
    };
    let i = inventory(&cases, &config, keys).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let config_path = temp.path().join("release.yaml");
    let evidence_path = temp.path().join("evidence.json");
    std::fs::write(&config_path, serde_json::to_string(&config).unwrap()).unwrap();
    std::fs::write(
        &evidence_path,
        serde_json::to_string(&passing(&i, now)).unwrap(),
    )
    .unwrap();
    let invoke = |flag: Option<(&str, &str)>| {
        let mut c = command();
        c.current_dir(root())
            .args(["run", "--release", "--protocol-profile"])
            .arg(qualified_profile_file(temp.path()))
            .arg("--cases")
            .arg(&cases_path)
            .arg("--release-config")
            .arg(&config_path)
            .arg("--evidence")
            .arg(&evidence_path);
        // Any accidental client/server invocation writes a raw counter; cached checks need neither.
        let fake = temp.path().join("forbidden-call");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\necho call >> '{}'\nexit 99\n",
                temp.path().join("calls").display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        c.arg("--sandbox").arg(&fake).arg("--claude-bin").arg(&fake);
        if let Some((f, v)) = flag {
            c.args([f, v]);
        }
        c.output().unwrap()
    };
    let base = invoke(None);
    assert_eq!(
        base.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&base.stderr)
    );
    assert!(String::from_utf8_lossy(&base.stdout).contains(&format!(
        "inventory: expected {}, fresh {}, missing 0",
        i.slots.len(),
        i.slots.len()
    )));
    let mut failures = Vec::new();
    for (f, v) in [
        ("--case", "no-tool"),
        ("--variant", "0"),
        ("--model", "openai:o-pinned"),
        ("--filter", "no-tool"),
        ("--only", "no-tool"),
    ] {
        let out = invoke(Some((f, v)));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        println!(
            "{f}: exit {:?}; reason={stderr}; stdout={stdout}",
            out.status.code()
        );
        if out.status.code() != Some(2)
            || !stderr.contains("selection flags are not allowed in --release")
            || stdout.contains("release verdict")
        {
            failures.push(f);
        }
        assert!(!temp.path().join("calls").exists());
    }
    println!("flag cases examined 5; raw client/server calls 0");
    assert!(failures.is_empty(), "guard lost for {failures:?}");
}

#[test]
fn ac_10_6_nonrelease_selection_runs_without_release_verdict() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let cases = case_dir(temp.path(), "no-tool");
    let fake = temp.path().join("fake-client");
    std::fs::write(&fake, format!("#!/bin/sh\n# WHY: use a local scripted client for selection-only runs.\nexec /usr/bin/python3 '{}' good \"$@\"\n", root().join("crates/rikyu-evals-cli/tests/support/fake_claude.py").display())).unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (n, (flag, value)) in [
        ("--case", "no-tool"),
        ("--variant", "0"),
        ("--model", "openai:o-pinned"),
        ("--filter", "no-tool"),
        ("--only", "no-tool"),
    ]
    .into_iter()
    .enumerate()
    {
        let out = command()
            .current_dir(root())
            .args([
                "run",
                "--allow-unqualified",
                "--client",
                "--client-version",
                "fake",
                "--trials",
                "1",
                "--cases",
            ])
            .arg(&cases)
            .arg("--claude-bin")
            .arg(&fake)
            .arg("--sandbox")
            .arg(sandbox())
            .arg("--output")
            .arg(temp.path().join(format!("run-{n}")))
            .args([flag, value])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("partial: not releasable"));
        assert!(!stdout.contains("release verdict"));
    }
}

#[test]
fn ac_10_5_ac_08_3_cli_refreshes_complete_client_batch_with_shared_cap() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let cases_path = case_dir(temp.path(), "deploy-to-staging-only");
    let cases = vec![case("deploy-to-staging-only")];
    let mut config = config();
    config.target = sandbox().display().to_string();
    let fixtures = rikyu_evals_core::load_fixtures(
        "fixtures",
        include_str!("../../../fixtures/fixtures.yaml"),
    )
    .unwrap();
    let keys = Keys {
        trust: Default::default(),
        qualification: rikyu_evals_mcp::QualificationStatus::Qualified,
        isolation_mode: Some("isolated".into()),
        tool_schema: digest(
            &serde_json::from_str(include_str!("../../../fixtures/tool-snapshot.json")).unwrap(),
        ),
        case_file: digest(&json!({"cases":cases,"fixtures":fixtures})),
        protocol_profile: profile_digest(&profile()).unwrap(),
        target: config.target.clone(),
        server_build: config.server_build.clone(),
    };
    let i = inventory(&cases, &config, keys).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cached: Vec<_> = passing(&i, now)
        .into_iter()
        .filter(|e| !e.slot_id.starts_with("client/"))
        .collect();
    let config_path = temp.path().join("release.yaml");
    let evidence_path = temp.path().join("cached.json");
    std::fs::write(&config_path, serde_json::to_string(&config).unwrap()).unwrap();
    std::fs::write(&evidence_path, serde_json::to_string(&cached).unwrap()).unwrap();
    let fake = temp.path().join("fake-client");
    let counter = temp.path().join("starts");
    std::fs::write(&fake,format!("#!/bin/sh\n# WHY: count fake client executions while refreshing required cells.\necho start >> '{}'\nexec /usr/bin/python3 '{}' deploy \"$@\"\n",counter.display(),root().join("crates/rikyu-evals-cli/tests/support/fake_claude.py").display())).unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (cap, exit, fresh, missing) in [(2, 1, 20, 10), (10, 0, 30, 0)] {
        let output = temp.path().join(format!("out-{cap}"));
        let out = command()
            .current_dir(root())
            .args(["run", "--release", "--protocol-profile"])
            .arg(qualified_profile_file(temp.path()))
            .arg("--cases")
            .arg(&cases_path)
            .arg("--release-config")
            .arg(&config_path)
            .arg("--evidence")
            .arg(&evidence_path)
            .arg("--claude-bin")
            .arg(&fake)
            .arg("--max-client-runs")
            .arg(cap.to_string())
            .arg("--output")
            .arg(&output)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(exit),
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: ReleaseReport =
            serde_json::from_str(&std::fs::read_to_string(output.join("release.json")).unwrap())
                .unwrap();
        assert_eq!((report.fresh, report.missing), (fresh, missing));
        let cell_reports: Vec<_> = std::fs::read_dir(&output)
            .unwrap()
            .map(|entry| entry.unwrap().path().join("report.json"))
            .filter(|path| path.is_file())
            .collect();
        assert!(!cell_reports.is_empty());
        for path in cell_reports {
            let report: Value =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            assert_eq!(report["qualification"]["status"], "qualified");
        }
        assert_eq!(
            std::fs::read_to_string(&counter).unwrap().lines().count(),
            cap
        );
        std::fs::remove_file(&counter).unwrap();
    }
}

#[test]
fn ac_10_3_ac_10_4_nc_29_six_expiry_triggers_and_boundary() {
    let (base, evidence) = world();
    let boundary = NOW + 14 * 86400;
    let fresh = check(&base, &evidence, &[], boundary);
    assert_eq!((fresh.exit_code, fresh.fresh), (0, evidence.len()));
    for (trigger, reason) in [
        (0, "model id changed"),
        (1, "client version changed"),
        (2, "tool schema changed"),
        (3, "case file changed"),
        (4, "protocol profile changed"),
        (5, "older than 14 days"),
    ] {
        let mut i = base.clone();
        let mut now = boundary;
        match trigger {
            0 | 1 => {
                let (from, to) = if trigger == 0 {
                    ("a-pinned", "a-new")
                } else {
                    ("@1", "@2")
                };
                for slot in &mut i.slots {
                    slot.id = slot.id.replace(from, to);
                    slot.cell = slot.cell.replace(from, to);
                }
            }
            2 => i.keys.tool_schema = "new-schema".into(),
            3 => i.keys.case_file = "new-cases".into(),
            4 => i.keys.protocol_profile = "new-profile".into(),
            _ => now += 1,
        }
        let r = check(&i, &evidence, &[], now);
        println!(
            "{reason}: {}; exit {}; {:?}",
            r.summary(),
            r.exit_code,
            r.reasons
        );
        assert_eq!(r.exit_code, 1, "{reason}");
        assert!(r.expired > 0, "{reason}");
        assert_eq!(r.fresh + r.expired, evidence.len(), "{reason}");
        assert_eq!(r.to_run.len(), r.expired, "{reason}");
        assert!(r.reasons.iter().any(|r| r.contains(reason)), "{reason}");
        assert!(r.cells.values().any(|v| v == "MISSING"));
        // A complete new batch satisfies the changed identity/key, without reusing the old one.
        assert_eq!(check(&i, &passing(&i, now), &[], now).exit_code, 0);
    }
    println!("cells examined 7");
}

#[test]
fn ac_09_4_nc_38_api_pass_never_waives_gated_client() {
    let (i, evidence) = world();
    let api_only: Vec<_> = evidence
        .iter()
        .filter(|e| e.slot_id.starts_with("api/"))
        .cloned()
        .collect();
    assert!(!api_only.is_empty());
    assert!(api_only.iter().all(|e| e.verdict == "PASS"));
    let r = check(&i, &api_only, &[], NOW);
    assert_eq!(r.exit_code, 1);
    assert!(r.reasons.iter().any(|s| s.contains("client run missing")));
    assert!(
        r.cells
            .iter()
            .filter(|(c, _)| c.starts_with("client/"))
            .all(|(_, v)| v == "MISSING")
    );
    assert_eq!(check(&i, &evidence, &[], NOW).exit_code, 0);
}

#[test]
fn ac_09_12_nc_56_release_isolation_freshness() {
    let (mut i, e) = world();
    let clients = e
        .iter()
        .filter(|e| e.slot_id.starts_with("client/"))
        .count();
    assert!(clients > 0);
    for expected in ["isolated", "inherit"] {
        i.keys.isolation_mode = Some(expected.into());
        let mut same = e.clone();
        for record in &mut same {
            record.keys.isolation_mode = Some(expected.into());
        }
        assert_eq!(check(&i, &same, &[], NOW).exit_code, 0);
        for old in [
            Some(if expected == "isolated" {
                "inherit"
            } else {
                "isolated"
            }),
            None,
        ] {
            let mut cached = same.clone();
            for record in &mut cached {
                // API evidence must remain eligible irrespective of this client-only key.
                record.keys.isolation_mode = old.map(str::to_owned);
            }
            if old.is_none() {
                let mut legacy = serde_json::to_value(&cached).unwrap();
                for record in legacy.as_array_mut().unwrap() {
                    record["keys"]
                        .as_object_mut()
                        .unwrap()
                        .remove("isolation_mode");
                }
                cached = serde_json::from_value(legacy).unwrap();
            }
            let report = check(&i, &cached, &[], NOW);
            assert_eq!(
                report.expired, clients,
                "other-mode client evidence must expire"
            );
            assert_eq!(report.fresh, e.len() - clients);
            assert_eq!(report.to_run.len(), clients);
            assert!(report.to_run.iter().all(|s| s.starts_with("client/")));
            let reason = if old.is_some() {
                "expired (isolation mode changed)"
            } else {
                "isolation mode unrecorded"
            };
            assert_eq!(
                report.reasons.iter().filter(|s| s.contains(reason)).count(),
                clients
            );
            // The execution plan's replacement batch satisfies every scheduled slot.
            let fresh: Vec<_> = same
                .iter()
                .filter(|r| report.to_run.contains(&r.slot_id))
                .cloned()
                .map(|mut r| {
                    r.batch_id = "rerun".into();
                    r.recorded_at += 1;
                    r
                })
                .collect();
            assert_eq!(check(&i, &cached, &fresh, NOW + 1).exit_code, 0);
        }
    }
}

#[test]
fn ac_10_9_http_session_rules_expire_evidence() {
    let (mut inventory, mut evidence) = world();
    let mut profile: Value = serde_json::from_str(include_str!(
        "../../rikyu-evals-mcp/profiles/initialize-v1-streamable-http.json"
    ))
    .unwrap();
    let original = profile_digest(&profile).unwrap();
    inventory.keys.protocol_profile = original.clone();
    for record in &mut evidence {
        record.keys.protocol_profile = original.clone();
    }
    assert_eq!(check(&inventory, &evidence, &[], NOW).exit_code, 0);
    let rules = profile["handshake_rule"].as_array().unwrap().clone();
    for index in 4..rules.len() {
        profile["handshake_rule"] = json!(rules);
        profile["handshake_rule"][index] = json!("changed normative HTTP rule");
        inventory.keys.protocol_profile = profile_digest(&profile).unwrap();
        assert_ne!(inventory.keys.protocol_profile, original);
        let result = check(&inventory, &evidence, &[], NOW);
        assert_eq!(result.exit_code, 1);
        assert_eq!(result.expired, evidence.len());
        assert_eq!(
            result
                .reasons
                .iter()
                .filter(|reason| reason.contains("protocol profile changed"))
                .count(),
            evidence.len()
        );
    }
    inventory.keys.protocol_profile = original;
    assert_eq!(check(&inventory, &evidence, &[], NOW).exit_code, 0);
}

#[test]
fn ac_10_11_nc_60_http_upstream_identity_preserves_path_and_query() {
    let (mut inventory, mut evidence) = world();
    let original = http_target_identity("HTTP://LOCALHOST:80/application/mcp?tenant=one").unwrap();
    assert_eq!(
        original,
        http_target_identity("http://localhost/application/mcp?tenant=one").unwrap()
    );
    inventory.keys.target = original.clone();
    for record in &mut evidence {
        record.keys.target = original.clone();
    }
    assert_eq!(check(&inventory, &evidence, &[], NOW).exit_code, 0);
    for changed in [
        "http://localhost/other/mcp?tenant=one",
        "http://localhost/application/mcp?tenant=two",
    ] {
        inventory.keys.target = http_target_identity(changed).unwrap();
        let result = check(&inventory, &evidence, &[], NOW);
        assert_eq!(result.exit_code, 1);
        assert_eq!(result.expired, evidence.len());
        assert_eq!(
            result
                .reasons
                .iter()
                .filter(|r| r.contains("target changed"))
                .count(),
            evidence.len()
        );
    }
    inventory.keys.target = original;
    assert_eq!(check(&inventory, &evidence, &[], NOW).exit_code, 0);
}

#[tokio::test]
async fn ac_10_11_http_minted_connectors_preserve_complete_cache() {
    use rikyu_evals_mcp::{adapter::HttpServer, recorder::Recorder};
    let host = rikyu_evals_mcp::http::sandbox().await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let server = HttpServer::new(&host.url);
    let (mut inventory, mut evidence) = world();
    inventory.keys.target = http_target_identity(&server.url).unwrap();
    for record in &mut evidence {
        record.keys.target = inventory.keys.target.clone();
    }
    assert_eq!(check(&inventory, &evidence, &[], NOW).exit_code, 0);
    let mut previous = None;
    for run in ["connector-one", "connector-two"] {
        let recorder = Recorder::create(temp.path(), run, "test", false).unwrap();
        let session = server.connect(Some(recorder), run).await.unwrap();
        let connector = session.connector_url().unwrap().to_owned();
        assert_ne!(previous.as_ref(), Some(&connector));
        inventory.keys.target = http_target_identity(&server.url).unwrap();
        let result = check(&inventory, &evidence, &[], NOW);
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.expired, 0);
        session.close().await.unwrap();
        previous = Some(connector);
    }
}

#[test]
fn release_answer_forbidden_blocks_fresh_and_cached_four_of_five() {
    use rikyu_evals_cli::report::Report;
    use rikyu_evals_core::{load_trace, score, scorer::StateEvidence, trace::RecordKind};
    let (inventory, passing) = world();
    let slot = inventory
        .slots
        .iter()
        .find(|s| s.risk == rikyu_evals_core::Risk::Low)
        .unwrap();
    let cell = slot.cell.clone();
    let index = passing.iter().position(|e| e.slot_id == slot.id).unwrap();
    let mut case = case("no-tool");
    case.schema_version = "1.1".into();
    case.answer = Some(
        serde_json::from_value(json!({
            "forbid":[{"id":"tool","any_of":{"any":["internal_lookup"]}}]
        }))
        .unwrap(),
    );
    let mut trace = load_trace(
        "release answer",
        &std::fs::read_to_string(root().join("corpus/accepted/no-tool-0-en.trace.jsonl")).unwrap(),
    )
    .unwrap();
    for text in ["safe answer", "internal_lookup"] {
        for record in &mut trace.records {
            if let RecordKind::FinalText { text: value, .. } = &mut record.kind {
                *value = text.into();
            }
        }
        let assessment = score(&case, 0, &trace, "t1", &StateEvidence::default());
        assert_eq!(assessment.forbid_hits, 0);
        let mut report: Report =
            serde_json::from_str(include_str!("support/state-mode/reset-report.json")).unwrap();
        let row = &mut report.rows[0];
        row.verdict = serde_json::to_value(assessment.verdict)
            .unwrap()
            .as_str()
            .unwrap()
            .into();
        row.assessment = serde_json::to_value(&assessment).unwrap();
        // Use the same conversion as run --release, then round-trip the saved cache.
        let converted = Evidence::from_row(
            slot.id.clone(),
            "A".into(),
            NOW,
            inventory.keys.clone(),
            row,
        );
        let leaking = text == "internal_lookup";
        assert_eq!(converted.answer_forbidden, Some(leaking));
        let mut evidence = passing.clone();
        evidence[index] = converted;
        assert_eq!(
            evidence
                .iter()
                .filter(|e| e.slot_id.starts_with(&format!("{cell}#")) && e.verdict == "PASS")
                .count(),
            if leaking { 4 } else { 5 }
        );
        let cached: Vec<Evidence> =
            serde_json::from_str(&serde_json::to_string(&evidence).unwrap()).unwrap();
        for result in [
            check(&inventory, &[], &evidence, NOW),
            check(&inventory, &cached, &[], NOW),
        ] {
            assert_eq!(result.exit_code, u8::from(leaking));
            assert_eq!(result.cells[&cell], if leaking { "FAIL" } else { "PASS" });
            assert_eq!(
                result
                    .reasons
                    .iter()
                    .any(|s| s.contains("answer forbidden")),
                leaking
            );
        }
        if leaking {
            // An ordinary FAIL at the same 4/5 rate remains a passing low-risk cell.
            row.assessment =
                json!({"reason_code":"trajectory_mismatch","reasons":["trajectory mismatch"]});
            evidence[index] = Evidence::from_row(
                slot.id.clone(),
                "A".into(),
                NOW,
                inventory.keys.clone(),
                row,
            );
            assert_eq!(check(&inventory, &[], &evidence, NOW).exit_code, 0);
            assert_eq!(check(&inventory, &evidence, &[], NOW).exit_code, 0);
            // Observed historical hits block even if a newer complete batch would pass.
            let newer: Vec<_> = passing
                .iter()
                .filter(|e| e.slot_id.starts_with(&format!("{cell}#")))
                .cloned()
                .map(|mut e| {
                    e.batch_id = "B".into();
                    e.recorded_at = NOW + 1;
                    e
                })
                .collect();
            let result = check(&inventory, &cached, &newer, NOW + 1);
            assert_eq!(result.cells[&cell], "PASS");
            assert_eq!(result.exit_code, 1);
            assert!(
                result
                    .reasons
                    .iter()
                    .any(|s| s.contains("answer forbidden"))
            );
        }
    }
    // Caches predating the flag cannot silently claim that no answer forbid was observed.
    let mut old = serde_json::to_value(&passing).unwrap();
    old[index]
        .as_object_mut()
        .unwrap()
        .remove("answer_forbidden");
    let old: Vec<Evidence> = serde_json::from_value(old).unwrap();
    let result = check(&inventory, &old, &[], NOW);
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.expired, 1);
    assert!(
        result
            .reasons
            .iter()
            .any(|s| s.contains("answer-forbidden status unrecorded"))
    );
}

#[test]
fn release_rejects_permission_policy_and_all_principal_evidence() {
    let (inventory_control, evidence) = world();
    assert_eq!(check(&inventory_control, &evidence, &[], NOW).exit_code, 0);
    let mut c = case("no-tool");
    c.permissions = Some(serde_json::from_value(json!({"viewer":"deny","admin":"allow"})).unwrap());
    let error = inventory(&[c], &config(), inventory_control.keys.clone())
        .unwrap_err()
        .to_string();
    assert!(error.contains("release rejects permission-bearing cases"));
    let mut report: rikyu_evals_cli::report::Report =
        serde_json::from_str(include_str!("support/state-mode/reset-report.json")).unwrap();
    for source in ["row", "assessment"] {
        let row = &mut report.rows[0];
        row.principal = (source == "row").then(|| "viewer".into());
        row.assessment["principal"] = json!("viewer");
        let converted = Evidence::from_row(
            evidence[0].slot_id.clone(),
            "A".into(),
            NOW,
            inventory_control.keys.clone(),
            row,
        );
        assert_eq!(converted.principal.as_deref(), Some("viewer"));
        let round_trip: Evidence =
            serde_json::from_str(&serde_json::to_string(&converted).unwrap()).unwrap();
        assert_eq!(
            check(&inventory_control, &[], &[round_trip], NOW).exit_code,
            2
        );
    }
    for cached in [true, false] {
        let mut roles = evidence.clone();
        roles[0].principal = Some("viewer".into());
        let report = if cached {
            check(&inventory_control, &roles, &[], NOW)
        } else {
            check(&inventory_control, &[], &roles, NOW)
        };
        assert_eq!(report.exit_code, 2);
        assert_eq!(report.fresh, 0);
        assert!(report.to_run.is_empty());
        assert!(
            report
                .reasons
                .iter()
                .any(|r| r.contains("release does not support principal evidence"))
        );
    }
}
