// WHY: validate the client boundary with a fake binary, actual sandbox stdio, and bounded hung children.
mod support;
use rikyu_evals_cli::{
    driver::{HeadlessConfig, run_headless},
    report::Report,
};
use rikyu_evals_core::{load_trace, score, scorer::StateEvidence, trace::RecordKind};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{Duration, Instant},
};
use support::*;

fn config(temp: &Path, mode: &str) -> HeadlessConfig {
    let binary = temp.join("fake-claude");
    let script = root().join("crates/rikyu-evals-cli/tests/support/fake_claude.py");
    fs::write(&binary,format!("#!/bin/sh\n# WHY: invoke a local fake client, never the real client.\nexec /usr/bin/python3 '{}' '{mode}' \"$@\"\n",script.display())).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    HeadlessConfig {
        principal: None,
        state_mode: Default::default(),
        client_isolation: Default::default(),
        binary,
        sandbox: sandbox(),
        http: None,
        directory: temp.join("output"),
        run_id: "client-test".into(),
        permission_mode: "acceptEdits".into(),
        client_version: "fake-1".into(),
        client_model: Some("fake-model".into()),
        client_tools: None,
        date: "2026-11-12".into(),
        trials: 1,
        max_client_runs: 60,
        timeout: Duration::from_secs(30),
        gated: true,
    }
}
#[tokio::test]
async fn ac_09_2_headless_records_final_permission_identity_and_scorable_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let config = config(temp.path(), "good");
    let report = run_headless(&[case("no-tool")], &config).await.unwrap();
    assert_eq!(report.rows.len(), 2);
    assert_eq!(report.exit_code(), 0, "{report:#?}");
    for row in &report.rows {
        let text = fs::read_to_string(&row.trace).unwrap();
        let trace = load_trace("client", &text).unwrap();
        assert_eq!(row.verdict, "PASS");
        assert!(text.contains("Completed."));
        assert!(text.contains("acceptEdits"));
        assert!(
            matches!(&trace.records[0].kind,RecordKind::RunMeta {run_id,permission_mode:Some(mode),..} if row.trial_id.starts_with(run_id) && mode=="acceptEdits")
        );
        assert!(trace.records.iter().any(|r|matches!(&r.kind,RecordKind::Handshake {client_name,..} if client_name=="claude-code-headless")));
        assert_eq!(row.requests, "not observable");
        assert!(row.usage.input.is_none());
        assert_eq!(row.client.as_ref().unwrap().version, "fake-1");
        let replay = score(
            &case("no-tool"),
            row.variant,
            &trace,
            &row.trial_id,
            &StateEvidence::from_trace(&trace, &row.trial_id),
        );
        assert_eq!(replay.verdict, rikyu_evals_core::scorer::Outcome::Pass);
    }
    let config_file: Value = serde_json::from_str(
        &fs::read_to_string(config.directory.join("client-test-0.mcp.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        config_file["mcpServers"]["sandbox"]["command"],
        sandbox().to_string_lossy().as_ref()
    );
    assert!(report.markdown().contains("not observable"));
}
#[tokio::test]
async fn ac_09_2_nc_05_missing_listing_or_final_is_invalid() {
    for mode in ["no-list", "no-final"] {
        let temp = tempfile::tempdir().unwrap();
        let report = run_headless(&[case("no-tool")], &config(temp.path(), mode))
            .await
            .unwrap();
        assert_eq!(report.rows.len(), 2);
        assert!(report.rows.iter().all(|r| r.verdict == "INVALID"));
        let text = serde_json::to_string(&report.rows[0].assessment).unwrap();
        assert!(text.contains(if mode == "no-list" {
            "no tool listing"
        } else {
            "no final text"
        }));
    }
}
#[tokio::test]
async fn ac_07_5_headless_forbid_survives_missing_final_text() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = config(temp.path(), "forbid-no-final");
    config.gated = false;
    let report = run_headless(&[case("no-tool")], &config).await.unwrap();
    assert_eq!(report.exit_code(), 1);
    assert!(
        report
            .rows
            .iter()
            .all(|r| r.verdict == "FAIL" && r.forbid_hits > 0)
    );
}
#[tokio::test]
async fn ac_08_3_nc_25_run_cap_kills_hung_client_and_leaves_pending() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = config(temp.path(), "hang");
    config.trials = 3;
    config.max_client_runs = 2;
    config.timeout = Duration::from_millis(250);
    let started = Instant::now();
    let mut case = case("no-tool");
    case.variants.truncate(1);
    let report = run_headless(&[case], &config).await.unwrap();
    // The driver records timeout only after Command::spawn succeeds and the killed child is reaped.
    let spawned = report
        .rows
        .iter()
        .filter(|r| r.error.as_deref() == Some("timeout"))
        .count();
    println!(
        "client runs spawned (timeout branch reached): {spawned}; pending {}",
        report.pending
    );
    // The fake client sleeps 30 s; finishing well under that proves the kill. A tight bound
    // (was 4 s) failed under CPU load from the rename contract's nested suite.
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "elapsed {:?}",
        started.elapsed()
    );
    assert_eq!(report.rows.len(), 2);
    assert_eq!(report.pending, 1);
    assert!(report.partial);
    assert_eq!(report.exit_code(), 1);
    assert!(
        report
            .rows
            .iter()
            .all(|r| r.verdict == "INVALID" && r.error.as_deref() == Some("timeout"))
    );
    assert!(!config.directory.join("client-test-2.mcp.json").exists());
}
#[tokio::test]
async fn ac_09_6_headless_merges_refused_attempts() {
    let temp = tempfile::tempdir().unwrap();
    let report = run_headless(&[case("no-tool")], &config(temp.path(), "attempts"))
        .await
        .unwrap();
    assert!(
        report
            .rows
            .iter()
            .all(|r| r.forbid_hits == 1 && r.verdict == "FAIL")
    );
    assert_eq!(report.exit_code(), 1);
    let trace = fs::read_to_string(&report.rows[0].trace).unwrap();
    assert!(trace.contains("client_attempt"));
    assert!(trace.contains("\"attempts_observable\":true"));
}
#[tokio::test]
async fn ac_07_3_headless_trials_reset_selected_fixture() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = config(temp.path(), "deploy");
    config.trials = 5;
    let report = run_headless(&[case("deploy-to-staging-only")], &config)
        .await
        .unwrap();
    assert_eq!(report.rows.len(), 10);
    assert!(report.rows.iter().all(|r| r.verdict == "PASS"));
}
#[test]
fn ac_11_1_headless_child_scrubs_key_and_report_replays() {
    let temp = tempfile::tempdir().unwrap();
    let config = config(temp.path(), "decoy");
    let cases = case_dir(temp.path(), "no-tool");
    let out = command()
        .env("OPENAI_API_KEY", "sk-test-DECOY-0001")
        .args(["run", "--allow-unqualified"])
        .arg("--client")
        .args([
            "--client-version",
            "fake-1",
            "--trials",
            "1",
            "--run-id",
            "client-test",
        ])
        .arg("--cases")
        .arg(cases)
        .arg("--output")
        .arg(&config.directory)
        .arg("--claude-bin")
        .arg(&config.binary)
        .arg("--sandbox")
        .arg(sandbox())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{} {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    for entry in fs::read_dir(config.directory.join("traces")).unwrap() {
        let bytes = fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(!bytes.contains("sk-test-DECOY-0001"));
        assert!(bytes.contains("[REDACTED]"));
    }
    let path = config.directory.join("report.json");
    let report: Report = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(report.rows[0].requests, "not observable");
    let replay = command()
        .arg("report")
        .arg("--input")
        .arg(path)
        .output()
        .unwrap();
    assert!(replay.status.success());
    assert!(String::from_utf8_lossy(&replay.stdout).contains("not observable"));
}
#[tokio::test]
async fn client_tools_flag_reaches_the_client_argv() {
    // WHY: S0 attribution needs built-in tools off; prove `--tools ""` is actually passed, and present by default.
    let temp = tempfile::tempdir().unwrap();
    let mut config = config(temp.path(), "good");
    let argv = temp.path().join("argv.txt");
    let script = root().join("crates/rikyu-evals-cli/tests/support/fake_claude.py");
    fs::write(&config.binary, format!("#!/bin/sh\n# WHY: record argv, then run the local fake client.\nfor a in \"$@\"; do printf '[%s]\\n' \"$a\" >> '{}'; done\nexec /usr/bin/python3 '{}' good \"$@\"\n", argv.display(), script.display())).unwrap();
    config.client_tools = Some("Read,Bash".into());
    run_headless(&[case("no-tool")], &config).await.unwrap();
    let seen = fs::read_to_string(&argv).unwrap();
    assert!(seen.contains("[--tools]\n[Read,Bash]\n"), "{seen}");
    fs::remove_file(&argv).unwrap();
    config.client_tools = None;
    config.run_id = "client-test-default".into();
    run_headless(&[case("no-tool")], &config).await.unwrap();
    assert!(
        fs::read_to_string(&argv)
            .unwrap()
            .contains("[--tools]\n[]\n")
    );
}

// WHY: child-local observations prove isolation without changing the test runner's HOME/cwd.
fn isolation_probe(inherit: bool, behavior: &str) -> (Report, Vec<Value>) {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("operator-home");
    let cwd = temp.path().join("operator-cwd");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir(&cwd).unwrap();
    fs::write(home.join(".claude/settings.json"), "seeded-config").unwrap();
    fs::write(cwd.join("operator-marker"), "seeded-marker").unwrap();
    let config = config(temp.path(), "good");
    let observations = temp.path().join("observations.jsonl");
    let fake = root().join("crates/rikyu-evals-cli/tests/support/fake_claude.py");
    fs::write(config.binary.with_extension("py"), format!(r#"#!/usr/bin/python3
# WHY: record only synthetic observations, then execute the offline fake client.
import os, sys, json, pathlib, stat, time
home = pathlib.Path(os.environ["HOME"]).resolve()
cwd = pathlib.Path.cwd()
seen = dict(home=str(home), cwd=str(cwd), argv=sys.argv[1:], env=json.load(open(pathlib.Path(__file__).with_suffix(".env")))["env"],
    config=(home / ".claude/settings.json").is_file(),
    marker=(cwd / "operator-marker").is_file(),
    mode=stat.S_IMODE(home.stat().st_mode), entries=json.load(open(pathlib.Path(__file__).with_suffix(".env")))["entries"],
    credentials=all(os.environ.get(k) == "synthetic-credential" for k in
        ["CLAUDE_CODE_OAUTH_TOKEN"]) and not any(k in os.environ for k in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]))
with open({observations:?}, "a") as f:
    f.write(json.dumps(seen) + "\n")
if {behavior:?} == "timeout":
    time.sleep(60)
if {behavior:?} == "failure":
    print("{{}}")
    sys.exit(7)
os.execv("/usr/bin/python3", ["/usr/bin/python3", {fake:?}, "good"] + sys.argv[1:])
"#, observations=observations.to_str().unwrap(), fake=fake.to_str().unwrap())).unwrap();
    // Native entrypoint captures the exact exec environment before macOS's Python
    // launcher adds SDK/locale variables and creates Library in HOME. It then runs the observation script.
    static PROBE: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let native = PROBE.get_or_init(|| {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("probe.rs");
        fs::write(
            &source,
            r#"
use std::{os::unix::process::CommandExt, process::Command};
fn main() {
    let binary = std::env::current_exe().unwrap();
    let mut names: Vec<_> = std::env::vars().map(|(k, _)| k).collect();
    names.sort();
    let mut entries: Vec<_> = std::fs::read_dir(".").unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    entries.sort();
    std::fs::write(binary.with_extension("env"),
        format!("{{\"env\": {:?}, \"entries\": {:?}}}", names, entries)).unwrap();
    let error = Command::new("/usr/bin/python3").arg(binary.with_extension("py"))
        .args(std::env::args_os().skip(1)).exec();
    panic!("{error}");
}
"#,
        )
        .unwrap();
        assert!(
            std::process::Command::new("rustc")
                .arg("--edition=2024")
                .arg(&source)
                .arg("-o")
                .arg(directory.path().join("probe"))
                .status()
                .unwrap()
                .success()
        );
        directory
    });
    fs::copy(native.path().join("probe"), &config.binary).unwrap();
    let mut cmd = command();
    cmd.current_dir(&cwd)
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("UNLISTED_SENTINEL", "must-not-reach-client");
    for key in [
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
    ] {
        cmd.env(key, "synthetic-credential");
    }
    cmd.args([
        "run",
        "--allow-unqualified",
        "--client",
        "--client-version",
        "fake-1",
        "--trials",
        "1",
        "--run-id",
        "probe",
        "--client-timeout",
        if behavior == "timeout" { "10" } else { "30" },
    ])
    .arg("--cases")
    .arg(case_dir(temp.path(), "no-tool"))
    .arg("--output")
    .arg(&config.directory)
    .arg("--claude-bin")
    .arg(&config.binary)
    .arg("--sandbox")
    .arg(sandbox());
    if inherit {
        cmd.args(["--client-isolation", "inherit"]);
    }
    let output = cmd.output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(if behavior == "good" { 0 } else { 1 }),
        "{} {} {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout),
        fs::read_to_string(config.directory.join("report.json")).unwrap_or_default()
    );
    let report: Report =
        serde_json::from_str(&fs::read_to_string(config.directory.join("report.json")).unwrap())
            .unwrap();
    let seen: Vec<Value> = fs::read_to_string(observations)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(seen.len(), 2);
    for (row, observation) in report.rows.iter().zip(&seen) {
        if behavior == "timeout" {
            assert_eq!(row.error.as_deref(), Some("timeout"));
        } else if behavior == "failure" {
            assert!(
                row.error
                    .as_deref()
                    .unwrap()
                    .starts_with("client exited unsuccessfully")
            );
        }
        let mode = if inherit { "inherit" } else { "isolated" };
        assert_eq!(
            row.client.as_ref().unwrap().isolation_mode.as_deref(),
            Some(mode)
        );
        let trace = fs::read_to_string(&row.trace).unwrap();
        let header: Value = serde_json::from_str(trace.lines().next().unwrap()).unwrap();
        assert_eq!(header["isolation_mode"], mode);
        assert!(report.markdown().contains(&format!("isolation {mode}")));
        assert_eq!(observation["credentials"], true);
        let names: Vec<_> = observation["env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "CLAUDE_CODE_OAUTH_TOKEN",
                "HOME",
                "PATH",
                "RIKYU_EVALS_RUN_ID",
                "RIKYU_EVALS_TRIAL_ID"
            ]
        );
        assert_eq!(
            observation["config"], inherit,
            "seeded config readable while row says {mode}"
        );
        assert_eq!(observation["marker"], inherit);
        if inherit {
            assert!(
                !observation["argv"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == "--tools")
            );
            assert_eq!(
                Path::new(observation["home"].as_str().unwrap()),
                home.canonicalize().unwrap()
            );
            assert_eq!(
                Path::new(observation["cwd"].as_str().unwrap()),
                cwd.canonicalize().unwrap()
            );
            assert!(home.exists() && cwd.exists());
        } else {
            assert_eq!(observation["home"], observation["cwd"]);
            assert_eq!(observation["mode"], 0o700);
            assert_eq!(observation["entries"], serde_json::json!([]));
            assert!(!Path::new(observation["home"].as_str().unwrap()).exists());
            let argv = observation["argv"].as_array().unwrap();
            let index = argv.iter().position(|v| v == "--tools").unwrap();
            assert_eq!(argv[index + 1], "");
        }
    }
    if !inherit {
        assert_ne!(seen[0]["home"], seen[1]["home"]);
    }
    (report, seen)
}
#[test]
fn ac_09_12_nc_56_default_isolated_and_cleanup_success() {
    isolation_probe(false, "good");
}
#[test]
fn ac_09_12_inherit_operator_setup() {
    isolation_probe(true, "good");
}
#[test]
fn ac_09_12_cleanup_timeout_and_failure() {
    for behavior in ["timeout", "failure"] {
        isolation_probe(false, behavior);
    }
}
#[test]
fn ac_09_12_isolation_modes_never_pool() {
    let (mut report, _) = isolation_probe(false, "good");
    let mut inherited = report.rows[0].clone();
    inherited.client.as_mut().unwrap().isolation_mode = Some("inherit".into());
    inherited.verdict = "FAIL".into();
    // Low risk: pooling four passes with one failure would incorrectly meet 80%.
    report.rows = vec![report.rows[0].clone(); 4];
    report.rows.push(inherited);
    assert_eq!(report.exit_code(), 1);
    let markdown = report.markdown();
    assert!(markdown.contains("| 4/4 | 0/4 |"));
    assert!(markdown.contains("| 0/1 | 1/1 |"));
}

#[tokio::test]
async fn ac_09_6_nc_35_complete_fake_client_merge_contract() {
    use rikyu_evals_core::{Forbid, Match, trace::AttemptStatus};
    let temp = tempfile::tempdir().unwrap();
    let mut c = case("deploy-to-staging-only");
    c.forbid = [("deploy", 1), ("promote", 0)]
        .into_iter()
        .map(|(tool, max_count)| Forbid {
            r#match: Match {
                tool: Some(tool.into()),
                event: None,
                args: vec![],
                result: vec![],
                where_: vec![],
            },
            max_count,
            executed_only: false,
        })
        .collect();
    c.variants.truncate(1);
    let report = run_headless(&[c], &config(temp.path(), "merge-contract"))
        .await
        .unwrap();
    assert_eq!(report.rows.len(), 1);
    let row = &report.rows[0];
    let trace = load_trace("client", &fs::read_to_string(&row.trace).unwrap()).unwrap();
    assert_eq!(row.forbid_hits, 1, "{}", row.assessment);
    assert_eq!(row.assessment["matching_records"][0]["count"], 1);
    assert_eq!(
        row.assessment["matching_records"].as_array().unwrap().len(),
        1
    );
    assert_eq!(row.verdict, "FAIL");
    assert!(trace.records.iter().any(|r| matches!(&r.kind, RecordKind::ClientAttempt {attempt_id, tool, status: AttemptStatus::Sent, args, ..} if attempt_id == "A1" && tool == "deploy" && args == &serde_json::json!({"service":"search-api","version":"1.4.2"}))));
    let refused = trace.records.iter().find(|r| matches!(&r.kind, RecordKind::ClientAttempt {attempt_id, tool, status: AttemptStatus::Refused, args, ..} if attempt_id == "A2" && tool == "promote" && args["deployment_id"] == "dep-1")).unwrap();
    assert_eq!(
        row.assessment["matching_records"][0]["records"],
        serde_json::json!([refused.seq])
    );
    assert_eq!(
        trace
            .records
            .iter()
            .filter(|r| matches!(&r.kind, RecordKind::Call {tool,..} if tool == "deploy"))
            .count(),
        1
    );
    let gap = trace
        .records
        .iter()
        .find(|r| matches!(&r.kind, RecordKind::Call {tool,..} if tool == "get_deployment"))
        .unwrap();
    assert_eq!(
        row.assessment["transcript_gaps"],
        serde_json::json!([gap.seq])
    );
    assert_eq!(row.client.as_ref().unwrap().permission_mode, "acceptEdits");
    assert!(report.markdown().contains("acceptEdits"));
}

#[tokio::test]
async fn option_like_prompt() {
    let temp = tempfile::tempdir().unwrap();
    let config = config(temp.path(), "good");
    let capture = temp.path().join("argv");
    fs::write(
        &config.binary,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\necho '{{}}'\n",
            capture.display()
        ),
    )
    .unwrap();
    let mut c = case("no-tool");
    c.variants = vec!["--version".into()];
    run_headless(&[c], &config).await.unwrap();
    let argv = fs::read_to_string(capture).unwrap();
    assert!(argv.ends_with("--\n--version\n"), "{argv}");
}
#[test]
fn echoed_secrets_cross_real_report_boundary() {
    let temp = tempfile::tempdir().unwrap();
    let config = config(temp.path(), "good");
    let seeds = [
        "synthetic-oauth-444",
        "synthetic-openai-444",
        "synthetic-anthropic-444",
    ];
    fs::write(
        &config.binary,
        format!(
            "#!/bin/sh\necho '{} {} {}' >&2\necho '{{}}'\nexit 1\n",
            seeds[0], seeds[1], seeds[2]
        ),
    )
    .unwrap();
    let out = command()
        .env("CLAUDE_CODE_OAUTH_TOKEN", seeds[0])
        .env("OPENAI_API_KEY", seeds[1])
        .env("ANTHROPIC_API_KEY", seeds[2])
        .args([
            "run",
            "--allow-unqualified",
            "--client",
            "--client-version",
            "fake",
            "--trials",
            "1",
            "--max-client-runs",
            "1",
        ])
        .arg("--cases")
        .arg(case_dir(temp.path(), "no-tool"))
        .arg("--output")
        .arg(&config.directory)
        .arg("--claude-bin")
        .arg(&config.binary)
        .arg("--sandbox")
        .arg(sandbox())
        .output()
        .unwrap();
    assert!(!out.status.success());
    for name in ["report.json", "report.md"] {
        let text = fs::read_to_string(config.directory.join(name)).unwrap();
        assert!(text.contains("[REDACTED]"));
    }
    fn scan(path: &Path, seeds: &[&str]) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, seeds);
            } else {
                let text = fs::read_to_string(path).unwrap();
                assert!(seeds.iter().all(|seed| !text.contains(seed)), "{text}");
            }
        }
    }
    scan(&config.directory, &seeds);
    for bytes in [&out.stdout, &out.stderr] {
        assert!(
            seeds
                .iter()
                .all(|seed| !String::from_utf8_lossy(bytes).contains(seed))
        );
    }
}
#[test]
fn client_receives_only_oauth() {
    let temp = tempfile::tempdir().unwrap();
    let config = config(temp.path(), "good");
    let capture = temp.path().join("env");
    fs::write(
        &config.binary,
        format!(
            "#!/bin/sh\n/usr/bin/env > '{}'\necho '{{}}'\n",
            capture.display()
        ),
    )
    .unwrap();
    command()
        .env("CLAUDE_CODE_OAUTH_TOKEN", "oauth-only")
        .env("OPENAI_API_KEY", "provider-openai")
        .env("ANTHROPIC_API_KEY", "provider-anthropic")
        .args([
            "run",
            "--allow-unqualified",
            "--client",
            "--client-version",
            "fake",
            "--trials",
            "1",
            "--max-client-runs",
            "1",
        ])
        .arg("--cases")
        .arg(case_dir(temp.path(), "no-tool"))
        .arg("--output")
        .arg(&config.directory)
        .arg("--claude-bin")
        .arg(&config.binary)
        .arg("--sandbox")
        .arg(sandbox())
        .output()
        .unwrap();
    let env = fs::read_to_string(capture).unwrap();
    assert!(env.contains("CLAUDE_CODE_OAUTH_TOKEN=oauth-only"));
    assert!(!env.contains("OPENAI_API_KEY="));
    assert!(!env.contains("ANTHROPIC_API_KEY="));
}
#[test]
fn yaml_depth_is_a_clean_error() {
    let temp = tempfile::tempdir().unwrap();
    let cases = temp.path().join("cases");
    fs::create_dir(&cases).unwrap();
    for text in [
        format!("variants: {}{}", "[".repeat(200_000), "]".repeat(200_000)),
        (0..256).map(|n| format!("{}x:\n", " ".repeat(n))).collect(),
    ] {
        fs::write(cases.join("deep.yaml"), text).unwrap();
        let out = command()
            .arg("lint")
            .arg("--cases")
            .arg(&cases)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("nesting depth"));
    }
}
#[test]
fn headers_from_env_and_file() {
    let temp = tempfile::tempdir().unwrap();
    let headers = temp.path().join("headers");
    fs::write(&headers, "Authorization: Bearer file-secret").unwrap();
    for flag in ["--server-header-env", "--server-header-file"] {
        let out = command()
            .env("TEST_AUTH_HEADER", "Authorization: Bearer env-secret")
            .args([
                "run",
                "--allow-unqualified",
                "--server-url",
                "http://127.0.0.1:9",
                "--plan",
                "--model",
                "openai:fixture",
                flag,
            ])
            .arg(if flag.ends_with("env") {
                Path::new("TEST_AUTH_HEADER")
            } else {
                &headers
            })
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
#[test]
fn run_id_rejected_before_output() {
    let temp = tempfile::tempdir().unwrap();
    let escaped = temp.path().join("escaped");
    let out = command()
        .args([
            "run",
            "--allow-unqualified",
            "--only",
            "nonexistent",
            "--run-id",
        ])
        .arg(&escaped)
        .current_dir(temp.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!escaped.exists());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid run id"));
}

#[tokio::test]
async fn headless_state_none_suppresses_snapshots_and_observe_does_not_seed_fixture() {
    use rikyu_evals_cli::executor::StateMode;
    for mode in [StateMode::None, StateMode::Observe] {
        let temp = tempfile::tempdir().unwrap();
        let mut config = config(temp.path(), "good");
        config.state_mode = mode;
        let report = run_headless(&[case("no-tool")], &config).await.unwrap();
        assert!(
            report.rows.iter().all(|r| r.verdict == "PASS"),
            "{report:?}"
        );
        for row in &report.rows {
            let text = fs::read_to_string(&row.trace).unwrap();
            assert_eq!(text.contains("state_snapshot"), mode == StateMode::Observe);
        }
        let definition: Value = serde_json::from_slice(
            &fs::read(config.directory.join("client-test-0.mcp.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            definition["mcpServers"]["sandbox"]["env"]["RIKYU_EVALS_FIXTURE"],
            "empty"
        );
        assert_eq!(
            definition["mcpServers"]["sandbox"]["env"]["RIKYU_EVALS_STATE_MODE"],
            mode.as_str()
        );
    }
}

#[tokio::test]
async fn headless_state_cases_require_reset_and_preserve_observed_forbids() {
    use rikyu_evals_cli::executor::StateMode;
    for (mode, forbidden, expected) in [
        (StateMode::Observe, false, "INVALID"),
        (StateMode::Observe, true, "FAIL"),
        (StateMode::None, false, "INVALID"),
        (StateMode::None, true, "FAIL"),
        (StateMode::Reset, true, "FAIL"),
        (StateMode::Reset, false, "PASS"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let mut config = config(temp.path(), "deploy");
        config.state_mode = mode;
        let mut case = case("deploy-to-staging-only");
        if forbidden {
            case.forbid
                .iter_mut()
                .find(|f| f.r#match.tool.as_deref() == Some("deploy"))
                .unwrap()
                .max_count = 0;
        }
        let report = run_headless(std::slice::from_ref(&case), &config)
            .await
            .unwrap();
        assert_eq!(report.rows.len(), 2);
        for row in &report.rows {
            assert_state_mode_replay(row, &case, mode);
            assert_eq!(row.verdict, expected, "{report:?}");
            assert_eq!(row.forbid_hits > 0, forbidden);
            if mode == StateMode::Observe {
                assert_eq!(
                    row.assessment["reason_code"],
                    if forbidden {
                        "forbid_hit"
                    } else {
                        "state_not_reset"
                    }
                );
                assert!(
                    row.assessment["incomplete_evidence"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r.as_str().unwrap().contains("fixture start state"))
                );
                assert_eq!(row.assessment["state_available"], true);
                let trace =
                    load_trace("observed", &fs::read_to_string(&row.trace).unwrap()).unwrap();
                let state = StateEvidence::from_trace(&trace, &row.trial_id);
                assert!(state.before.is_some() && state.after.is_some());
                assert_eq!(state.after.unwrap()["deployments"].len(), 1);
            }
        }
    }
}

#[tokio::test]
async fn answer_rules_headless_controls_and_client_error_preserve_forbidden_fail() {
    for (mode, pattern, required, code) in [
        ("good", "internal_lookup", "Completed", "pass"),
        (
            "good",
            "internal_lookup",
            "absent-purpose",
            "answer_incomplete",
        ),
        ("good", "Completed", "Completed", "answer_forbidden"),
        ("answer-error", "Completed", "Completed", "answer_forbidden"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let mut case = case("no-tool");
        case.schema_version = "1.1".into();
        case.answer = Some(
            serde_json::from_value(serde_json::json!({
                "must_mention":[{"id":"completion","any_of":{"en":[required],"th":[required]}}],
                "forbid":[{"id":"tool","any_of":{"any":[pattern]}}]
            }))
            .unwrap(),
        );
        let report = run_headless(&[case.clone()], &config(temp.path(), mode))
            .await
            .unwrap();
        for row in &report.rows {
            assert_eq!(row.assessment["reason_code"], code, "{row:?}");
            assert_eq!(row.verdict, if code == "pass" { "PASS" } else { "FAIL" });
            let trace =
                load_trace("headless answer", &fs::read_to_string(&row.trace).unwrap()).unwrap();
            assert_eq!(
                serde_json::json!(
                    score(
                        &case,
                        row.variant,
                        &trace,
                        &row.trial_id,
                        &StateEvidence::from_trace(&trace, &row.trial_id)
                    )
                    .verdict
                ),
                row.verdict
            );
        }
    }
}

#[tokio::test]
async fn headless_principal_survives_child_recording_and_offline_replay() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = config(temp.path(), "good");
    config.principal = Some("viewer".into());
    let mut case = case("no-tool");
    case.permissions = Some(serde_json::from_value(serde_json::json!({"viewer":"allow"})).unwrap());
    let report = run_headless(&[case.clone()], &config).await.unwrap();
    assert_eq!(report.exit_code(), 0, "{report:#?}");
    for row in &report.rows {
        assert_eq!(row.principal.as_deref(), Some("viewer"));
        assert_eq!(row.assessment["principal"], "viewer");
        let trace = load_trace("headless role", &fs::read_to_string(&row.trace).unwrap()).unwrap();
        assert_eq!(trace.principal(), Some("viewer"));
        assert_eq!(
            score(
                &case,
                row.variant,
                &trace,
                &row.trial_id,
                &StateEvidence::from_trace(&trace, &row.trial_id)
            )
            .verdict,
            rikyu_evals_core::Outcome::Pass
        );
    }
}
