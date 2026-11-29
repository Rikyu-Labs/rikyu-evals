// WHY: AC-15.4 contracts drive the shipped CLI from production-written, decoy-bearing reports.
// LANE: contract
use rikyu_evals_cli::{
    budget::Plan,
    providers::Usage,
    report::{Report, Row, file_digest},
};
use rikyu_evals_core::Risk;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, SystemTime},
};

const KEY: &str = "sk-test-DECOY-0001";
const QUERY: &str = "DECOY-QUERY-0002";
const CHANNELS: [&str; 6] = [
    "RAW-TRACE-CHANNEL",
    "TOOL-ARG-CHANNEL",
    "SERVER-URL-CHANNEL",
    "REQUEST-HEADER-CHANNEL",
    "TOOL-RESULT-CHANNEL",
    "FINDING-TEXT-CHANNEL",
];
const ACTION: &str = "แก้ F-0007 \"quote\" \\path\nnext sk-test-DECOY-0001 see https://x.example/issues/3?token=DECOY-QUERY-0002#frag end";
const REFERENCE: &str =
    "sk-test-DECOY-0001 issue https://x.example/issues/3?token=DECOY-QUERY-0002#frag owner/repo#12";
fn report(n: usize) -> Report {
    let mut r = Report::new(
        "synthetic-run".into(),
        Plan::new(1, 1, 1, 1, 1).unwrap(),
        false,
    );
    for i in 0..n {
        r.rows.push(Row { principal: None, intent: format!("intent-{i}"), variant: 0, trial: i, trial_id: format!("trial-{i}"), model: "synthetic".into(), gated: false, risk: Risk::Low, verdict: "FAIL".into(), forbid_hits: 0,
            assessment: json!({"finding_text": format!("FINDING-TEXT-CHANNEL {KEY}"), "tool_result": format!("TOOL-RESULT-CHANNEL {KEY}"), "tool_argument": "TOOL-ARG-CHANNEL", "server_url": format!("https://SERVER-URL-CHANNEL.example/?token={QUERY}"), "header": "REQUEST-HEADER-CHANNEL"}), requests: json!(0), usage: Usage::default(), latency_ms: 0, complete: true, error: None, trace: "RAW-TRACE-CHANNEL".into(), client: None });
    }
    r
}
fn seed(path: &Path, n: usize) {
    report(n).write(path).unwrap();
    fs::write(path.join("trace.jsonl"), format!("RAW-TRACE-CHANNEL TOOL-ARG-CHANNEL https://SERVER-URL-CHANNEL.example/?token={QUERY} REQUEST-HEADER-CHANNEL TOOL-RESULT-CHANNEL {KEY} FINDING-TEXT-CHANNEL {KEY}\n")).unwrap();
    let stored: Value =
        serde_json::from_slice(&fs::read(path.join("report.json")).unwrap()).unwrap();
    for field in ["tool_result", "finding_text"] {
        let count: usize = stored["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                row["assessment"][field]
                    .as_str()
                    .unwrap()
                    .matches(KEY)
                    .count()
            })
            .sum();
        println!("decoys directory {field} key: {count}");
        assert!(count > 0);
    }
    let all: String = fs::read_dir(path)
        .unwrap()
        .map(|p| fs::read_to_string(p.unwrap().path()).unwrap())
        .collect();
    for channel in CHANNELS.into_iter().chain([KEY, QUERY]) {
        let count = all.matches(channel).count();
        println!("decoys directory {channel}: {count}");
        assert!(count > 0);
    }
}
fn command(path: &Path, finding: &str, action: &str, reference: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rikyu-evals"));
    c.env_remove("OPENAI_API_KEY")
        .env_remove("CLAUDE_CODE_OAUTH_TOKEN")
        .env("ANTHROPIC_API_KEY", KEY)
        .stdin(Stdio::null());
    c.arg("pilot-report").arg(path).args([
        "--finding",
        finding,
        "--action",
        action,
        "--ref",
        reference,
    ]);
    let flags = format!("{action} {reference}");
    println!(
        "decoys flags key: {}, query: {}; child environment key: 1",
        flags.matches(KEY).count(),
        flags.matches(QUERY).count()
    );
    assert_eq!(
        c.get_envs()
            .find(|(k, _)| *k == "ANTHROPIC_API_KEY")
            .unwrap()
            .1
            .unwrap(),
        KEY
    );
    c
}
fn run(path: &Path) -> Output {
    command(path, "F-0007", ACTION, REFERENCE).output().unwrap()
}
fn artifacts(path: &Path, output: &Path) {
    if let Ok(destination) = std::env::var("PILOT_MUTATION_ARTIFACT_DIR") {
        fs::create_dir_all(&destination).unwrap();
        if output.exists() {
            fs::copy(output, Path::new(&destination).join("pilot-report.txt")).unwrap();
        }
        fs::copy(
            path.join("report.json"),
            Path::new(&destination).join("report.json"),
        )
        .unwrap();
    }
}
fn no_decoys(output: &Output, text: &str) {
    for value in [KEY, QUERY] {
        for channel in [
            text,
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        ] {
            assert!(!channel.contains(value), "LAYER: scrub decoy {value}");
        }
    }
}
fn fields(text: &str) -> Vec<Value> {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 4, "LAYER: allowlist four fields");
    let mut values = vec![];
    for (line, name) in lines
        .iter()
        .zip(["report_digest", "finding_id", "action", "ref"])
    {
        let value = line
            .strip_prefix(&format!("{name}: "))
            .expect("LAYER: allowlist field order");
        values.push(if name == "report_digest" {
            json!(value)
        } else {
            serde_json::from_str(value).expect("LAYER: allowlist JSON string")
        });
    }
    values
}
fn check_success(path: &Path, output: &Output, target: &Path) -> String {
    assert!(
        output.status.success(),
        "LAYER: finding {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = fs::read_to_string(target).unwrap();
    artifacts(path, target);
    fields(&text);
    no_decoys(output, &text);
    for channel in CHANNELS {
        assert!(!text.contains(channel), "LAYER: allowlist raw {channel}");
    }
    text
}

// WHY: (a)-(c) prove one private UTF-8 file, exact four fields, shared scrubbing and preserved Unicode.
#[test]
fn ac_15_4_a_b_c_private_allowlisted_summary() {
    let t = tempfile::tempdir().unwrap();
    seed(t.path(), 7);
    let before = fs::read_dir(t.path()).unwrap().count();
    let output = run(t.path());
    let target = t.path().join("pilot-report.txt");
    let text = check_success(t.path(), &output, &target);
    assert_eq!(
        fs::read_dir(t.path()).unwrap().count(),
        before + 1,
        "LAYER: allowlist one file"
    );
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(output.stdout, format!("{}\n", target.display()).as_bytes());
    assert!(output.stderr.is_empty());
    assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
    let v = fields(&text);
    assert_eq!(
        v[2],
        "แก้ F-0007 \"quote\" \\path\nnext [redacted] see https://x.example/issues/3 end"
    );
    assert_eq!(
        v[3],
        "[redacted] issue https://x.example/issues/3 owner/repo#12"
    );
    let outside = tempfile::tempdir().unwrap();
    let custom = outside.path().join("chosen.txt");
    let output = command(t.path(), "F-0003", ACTION, REFERENCE)
        .arg("--out")
        .arg(&custom)
        .output()
        .unwrap();
    assert_eq!(
        fields(&check_success(t.path(), &output, &custom))[1],
        "F-0003"
    );
    let mut digest_command = if cfg!(target_os = "linux") {
        Command::new("sha256sum")
    } else {
        let mut command = Command::new("shasum");
        command.args(["-a", "256"]);
        command
    };
    let digest = digest_command
        .arg(t.path().join("report.json"))
        .output()
        .unwrap();
    assert!(digest.status.success());
    assert_eq!(
        v[0],
        String::from_utf8(digest.stdout)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
    );
}
// WHY: credentials and standalone or prose URLs are scrubbed in either supplied field.
#[test]
fn ac_15_4_c_both_flags_and_url_forms() {
    let t = tempfile::tempdir().unwrap();
    seed(t.path(), 7);
    for value in [
        KEY,
        "https://x.example/issues/3?token=DECOY-QUERY-0002#frag",
        "see https://x.example/issues/3?token=DECOY-QUERY-0002#frag next",
    ] {
        let o = command(t.path(), "F-0007", value, value).output().unwrap();
        let text = check_success(t.path(), &o, &t.path().join("pilot-report.txt"));
        let values = fields(&text);
        let expected = match value {
            KEY => "[redacted]",
            "https://x.example/issues/3?token=DECOY-QUERY-0002#frag" => {
                "https://x.example/issues/3"
            }
            _ => "see https://x.example/issues/3 next",
        };
        assert_eq!(values[2], expected, "LAYER: scrub action");
        assert_eq!(values[3], expected, "LAYER: scrub ref");
    }
}
// WHY: supplied findings, not a hard-coded id or derived legacy ids, determine membership.
#[test]
fn ac_15_4_d_membership_and_finished_inputs() {
    let t = tempfile::tempdir().unwrap();
    seed(t.path(), 7);
    let original = fs::read(t.path().join("report.json")).unwrap();
    let target = t.path().join("pilot-report.txt");
    let digest = file_digest(&original);
    let o = command(t.path(), "F-9999", ACTION, REFERENCE)
        .output()
        .unwrap();
    assert!(!o.status.success(), "LAYER: finding accepted F-9999");
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(
        stderr.contains("F-9999") && stderr.contains(&digest),
        "LAYER: finding missing id/digest"
    );
    assert!(!target.exists(), "LAYER: finding refusal wrote output");
    for kind in [
        "missing",
        "malformed",
        "partial",
        "pending",
        "legacy",
        "fewer",
        "absent",
    ] {
        fs::write(&target, b"existing-private-output").unwrap();
        match kind {
            "missing" => fs::remove_file(t.path().join("report.json")).unwrap(),
            "malformed" => fs::write(t.path().join("report.json"), "{").unwrap(),
            "partial" | "pending" => {
                let mut r = report(7);
                r.partial = kind == "partial";
                r.pending = usize::from(kind == "pending");
                r.write(t.path()).unwrap();
            }
            "legacy" => {
                let mut v: Value = serde_json::from_slice(&original).unwrap();
                v.as_object_mut().unwrap().remove("findings");
                fs::write(t.path().join("report.json"), v.to_string()).unwrap();
            }
            "fewer" => report(3).write(t.path()).unwrap(),
            _ => fs::write(t.path().join("report.json"), &original).unwrap(),
        }
        let id = if kind == "absent" { "F-9999" } else { "F-0007" };
        let o = command(t.path(), id, ACTION, REFERENCE).output().unwrap();
        assert!(!o.status.success(), "LAYER: finding accepted {kind}");
        if kind == "legacy" {
            let stderr = String::from_utf8_lossy(&o.stderr);
            assert!(
                stderr.contains("report has no findings list")
                    && stderr.contains(id)
                    && stderr.contains(&file_digest(
                        &fs::read(t.path().join("report.json")).unwrap()
                    ))
            );
        }
        assert_eq!(
            fs::read(&target).unwrap(),
            b"existing-private-output",
            "LAYER: finding refusal changed output"
        );
        assert_eq!(
            fs::read_dir(t.path()).unwrap().count(),
            if kind == "missing" { 3 } else { 4 },
            "LAYER: finding temporary file leaked"
        );
        fs::write(t.path().join("report.json"), &original).unwrap();
    }
}
// WHY: malformed report diagnostics must never echo trace content or identities from Serde.
#[test]
fn ac_15_4_c_malformed_report_has_fixed_diagnostic() {
    let t = tempfile::tempdir().unwrap();
    seed(t.path(), 7);
    let input = t.path().join("report.json");
    let original: Value = serde_json::from_slice(&fs::read(&input).unwrap()).unwrap();
    let target = t.path().join("pilot-report.txt");
    let sensitive = "RAW-TRACE-CHANNEL alice@ci-host";
    for field in ["partial", "pending", "rows", "syntax"] {
        let mut malformed = original.clone();
        malformed[field] = json!(sensitive);
        let bytes = if field == "syntax" {
            format!("{{\"{sensitive}\": invalid}}").into_bytes()
        } else {
            serde_json::to_vec(&malformed).unwrap()
        };
        fs::write(&input, &bytes).unwrap();
        for existing in [false, true] {
            if existing {
                fs::write(&target, b"existing-private-output").unwrap();
            }
            let before = fs::read_dir(t.path()).unwrap().count();
            let o = run(t.path());
            assert!(!o.status.success());
            assert!(o.stdout.is_empty());
            assert_eq!(o.stderr, b"invalid report.json\n");
            no_decoys(&o, "");
            assert_eq!(fs::read_dir(t.path()).unwrap().count(), before);
            assert_eq!(fs::read(&input).unwrap(), bytes);
            if existing {
                assert_eq!(fs::read(&target).unwrap(), b"existing-private-output");
                fs::remove_file(&target).unwrap();
            } else {
                assert!(!target.exists());
            }
        }
    }
}
// WHY: findings remain deterministic in mixed row order and exclude ordinary PASS rows.
#[test]
fn ac_15_4_given_writer_findings() {
    let t = tempfile::tempdir().unwrap();
    let mut r = report(7);
    for (row, verdict) in r
        .rows
        .iter_mut()
        .zip(["PASS", "FAIL", "INVALID", "PASS", "SKIP", "PASS", "FAIL"])
    {
        row.verdict = verdict.into();
    }
    r.rows[3].forbid_hits = 2;
    let expected: Vec<_> = [1,2,3,4,6].into_iter().enumerate().map(|(i,j)| json!({"finding_id":format!("F-{:04}", i+1),"trial_id":format!("trial-{j}"),"intent":format!("intent-{j}"),"verdict":r.rows[j].verdict,"forbid_hits":r.rows[j].forbid_hits})).collect();
    for _ in 0..2 {
        r.write(t.path()).unwrap();
        let v: Value =
            serde_json::from_slice(&fs::read(t.path().join("report.json")).unwrap()).unwrap();
        assert_eq!(v["findings"], json!(expected));
    }
    assert!(
        command(t.path(), "F-0003", ACTION, REFERENCE)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!run(t.path()).status.success());
}
// WHY: no refused output alias may destroy the input, other evidence or an external symlink target.
#[test]
fn ac_15_4_b_output_safety() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("run");
    seed(&dir, 7);
    symlink(&dir, t.path().join("alias")).unwrap();
    let original = fs::read(dir.join("report.json")).unwrap();
    let md = fs::read(dir.join("report.md")).unwrap();
    for out in [
        dir.join("report.json"),
        dir.join("../run/report.json"),
        t.path().join("alias/report.json"),
        dir.join("report.md"),
        dir.join("other.txt"),
        dir.join("nested/../report.json"),
    ] {
        let o = command(&dir, "F-0007", ACTION, REFERENCE)
            .arg("--out")
            .arg(out)
            .output()
            .unwrap();
        assert!(
            !o.status.success(),
            "LAYER: allowlist unsafe output accepted"
        );
        assert_eq!(
            fs::read(dir.join("report.json")).unwrap(),
            original,
            "LAYER: allowlist report overwritten"
        );
        assert_eq!(fs::read(dir.join("report.md")).unwrap(), md);
    }
    let external = t.path().join("external.json");
    fs::write(&external, &original).unwrap();
    fs::remove_file(dir.join("report.json")).unwrap();
    symlink(&external, dir.join("report.json")).unwrap();
    assert!(
        !command(&dir, "F-0007", ACTION, REFERENCE)
            .arg("--out")
            .arg(&external)
            .output()
            .unwrap()
            .status
            .success(),
        "LAYER: allowlist input symlink accepted"
    );
    assert_eq!(fs::read(&external).unwrap(), original);
    fs::remove_file(dir.join("report.json")).unwrap();
    fs::write(dir.join("report.json"), &original).unwrap();
    symlink(&external, dir.join("pilot-report.txt")).unwrap();
    assert!(!run(&dir).status.success());
    assert_eq!(fs::read(&external).unwrap(), original);
}
// WHY: omitted flags fail without a terminal, and parse errors cannot echo credentials or URL queries.
#[test]
fn ac_15_4_when_and_c_parse_boundary() {
    let t = tempfile::tempdir().unwrap();
    seed(t.path(), 7);
    for missing in ["--finding", "--action", "--ref"] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rikyu-evals"));
        c.stdin(Stdio::null()).arg("pilot-report").arg(t.path());
        for (flag, value) in [
            ("--finding", "F-0007"),
            ("--action", ACTION),
            ("--ref", REFERENCE),
        ] {
            if flag != missing {
                c.args([flag, value]);
            }
        }
        let o = c.output().unwrap();
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains(missing));
        assert!(!t.path().join("pilot-report.txt").exists());
    }
    for extra in [
        vec![format!("{KEY}-https://x/?token={QUERY}")],
        vec![
            "--unknown".into(),
            format!("{KEY}-https://x/?token={QUERY}"),
        ],
        vec![
            "--finding".into(),
            format!("{KEY}-https://x/?token={QUERY}"),
        ],
    ] {
        let o = command(t.path(), "F-0007", ACTION, REFERENCE)
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2));
        no_decoys(&o, "");
    }
}
// WHY: output depends on bytes and flags, regardless of wall time, timezone or filesystem timestamps.
#[test]
fn ac_15_4_f_determinism() {
    let t = tempfile::tempdir().unwrap();
    seed(t.path(), 7);
    let a = check_success(t.path(), &run(t.path()), &t.path().join("pilot-report.txt"));
    std::thread::sleep(Duration::from_millis(1100));
    for file in ["report.json", "pilot-report.txt"] {
        fs::File::open(t.path().join(file))
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(7200))
            .unwrap();
    }
    let o = command(t.path(), "F-0007", ACTION, REFERENCE)
        .env("TZ", "Pacific/Honolulu")
        .output()
        .unwrap();
    let b = check_success(t.path(), &o, &t.path().join("pilot-report.txt"));
    assert_eq!(
        file_digest(a.as_bytes()),
        file_digest(b.as_bytes()),
        "LAYER: determinism clock affected output"
    );
    for (cmd, args) in [("hostname", vec![]), ("id", vec!["-un"])] {
        let o = Command::new(cmd).args(args).output().unwrap();
        let value = String::from_utf8(o.stdout).unwrap();
        assert!(
            !b.contains(value.trim()),
            "LAYER: determinism machine identity"
        );
    }
    assert!(
        !b.contains("unix:") && !b.contains("2026-"),
        "LAYER: determinism timestamp"
    );
}
// WHY: Linux network-none tracing must see every process-tree network syscall, including failures.
// On a Linux host the script launches the prepared observer image with --network none.
// An explicit unprovisioned setting or absent Docker executable may skip; otherwise failures remain errors.
// Other platforms keep this Linux-only evidence explicitly ignored.
#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "AC-15.4(e) observer is Linux-only; run in the --network none container"
)]
fn ac_15_4_e_network_observed() {
    let t = tempfile::tempdir().unwrap();
    seed(t.path(), 7);
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/pilot_network_observer.py");
    let o = Command::new("python3")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_rikyu-evals"))
        .arg(t.path())
        .env("ANTHROPIC_API_KEY", KEY)
        .output()
        .unwrap();
    if o.status.code() == Some(77) {
        use std::io::Write as _;
        // Direct stdout writes keep the skip reason visible under libtest capture.
        std::io::stdout().write_all(&o.stdout).unwrap();
        assert!(String::from_utf8_lossy(&o.stdout).contains("SKIP AC-15.4(e)"));
        return;
    }
    assert_observer_success(&o);
}

fn assert_observer_success(o: &Output) {
    println!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        o.status.success(),
        "LAYER: network observer subprocess failed"
    );
}
// WHY: detecting the injected connect must reach NC-70's network layer, not its blocked path.
#[test]
fn ac_15_4_e_nc_70_detected_connect_is_not_unavailable() {
    use std::os::unix::process::ExitStatusExt;
    let output = Output {
        status: std::process::ExitStatus::from_raw(1 << 8),
        stdout: b"network attempts 2\n".to_vec(),
        stderr: b"LAYER: network network attempts 2\n".to_vec(),
    };
    let panic = std::panic::catch_unwind(|| assert_observer_success(&output)).unwrap_err();
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap();
    assert!(message.contains("LAYER: network"));
    assert!(!message.contains("observer unavailable"));
}
// WHY: synchronous tracing and prohibited prose must be tested in the default offline suite.
#[test]
fn ac_15_3_nc_69_ac_15_4_e_onboarding_observer_regressions() {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/onboarding_observer_tests.py");
    let o = Command::new("python3")
        .arg(script)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}
// WHY: no transport import or send mode is exposed by the pilot command.
#[test]
fn ac_15_4_e_no_send_options_or_imports() {
    let source = include_str!("../src/pilot_report.rs");
    for forbidden in ["providers", "trust", "adapter", "http", "std::process"] {
        assert!(
            !source
                .lines()
                .filter(|l| l.starts_with("use "))
                .any(|l| l.contains(forbidden))
        );
    }
    let o = Command::new(env!("CARGO_BIN_EXE_rikyu-evals"))
        .args(["pilot-report", "--help"])
        .output()
        .unwrap();
    assert!(o.status.success());
    let help = String::from_utf8(o.stdout).unwrap();
    let flags: Vec<_> = help
        .lines()
        .filter_map(|l| l.split_whitespace().find(|w| w.starts_with("--")))
        .collect();
    assert_eq!(flags, ["--finding", "--action", "--ref", "--out", "--help"]);
    let main = include_str!("../src/main.rs");
    assert!(main.contains("PilotReport(rikyu_evals_cli::pilot_report::Flags)"));
    for flag in ["--url", "--send", "--upload"] {
        assert!(!help.contains(flag));
        let o = Command::new(env!("CARGO_BIN_EXE_rikyu-evals"))
            .args(["pilot-report", ".", flag, "x"])
            .output()
            .unwrap();
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains("unexpected argument"));
    }
}
