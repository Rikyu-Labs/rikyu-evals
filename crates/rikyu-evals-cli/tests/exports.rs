// WHY: prove cell-only CSV export, RFC 4180 escaping and credential/formula boundaries without networking.
mod support;
use rikyu_evals_cli::{
    report::{ClientInfo, Report},
    executor::StateMode,
};
use serde_json::json;
use std::fs;

fn report() -> Report {
    serde_json::from_str(include_str!("support/state-mode/reset-report.json")).unwrap()
}
// An independent reader checks actual field values, embedded quotes/newlines, and CRLF records.
fn records(csv: &str) -> Vec<Vec<String>> {
    let mut input = csv.chars().peekable();
    let (mut rows, mut row, mut field) = (Vec::new(), Vec::new(), String::new());
    let mut quoted = false;
    while let Some(ch) = input.next() {
        match ch {
            '"' if quoted && input.peek() == Some(&'"') => {
                field.push('"');
                input.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                row.push(std::mem::take(&mut field));
            }
            '\r' if !quoted => {
                assert_eq!(input.next(), Some('\n'));
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            '\n' if !quoted => panic!("record lacks CRLF"),
            ch => field.push(ch),
        }
    }
    assert!(!quoted && field.is_empty() && row.is_empty());
    rows
}
#[test]
fn csv_cells_quote_guard_language_and_allowlist_secrets() {
    let mut report = report();
    report.run_id = "@run,\"quoted\"\r\nไทย".into();
    report.set_state_mode(StateMode::None);
    let secret = "CSV-DECOY-HEADER-0987654321";
    rikyu_evals_mcp::recorder::protect_credentials(vec![secret.into()]);
    let mut row = report.rows[0].clone();
    row.model = "=SUM(1,2)".into();
    row.requests = json!({"headers":{"Authorization":secret}});
    row.error = Some(secret.into());
    row.assessment = json!({"reasons":["-reason,\"quoted\"\r\nไทย", "+another", secret], "headers":{"X-Secret":secret}});
    report.rows = vec![row.clone(), row.clone()];
    // Different variant, arm, and isolation each create a cell; trials do not.
    row.variant = 1;
    row.verdict = "INVALID".into();
    report.rows.push(row.clone());
    row.variant = 0;
    row.verdict = "FAIL".into();
    row.assessment = json!({"reason_code":"answer_forbidden","reasons":["answer_forbidden:tool"]});
    row.client = Some(ClientInfo {
        isolation_mode: Some("isolated".into()),
        name: "fake".into(),
        version: "1".into(),
        date: "synthetic".into(),
        permission_mode: "test".into(),
        model: secret.into(),
    });
    report.rows.push(row.clone());
    row.client.as_mut().unwrap().isolation_mode = Some("inherit".into());
    report.rows.push(row.clone());
    row.client.as_mut().unwrap().model = "different-client-model".into();
    report.rows.push(row);
    let csv = report.csv(&[support::case("no-tool")]).unwrap();
    assert!(!csv.contains(secret));
    assert!(!csv.contains("Authorization") && !csv.contains("X-Secret"));
    let rows = records(&csv);
    assert_eq!(rows.len(), 6); // header + five cells, despite six trials.
    assert!(rows.iter().all(|r| r.len() == 9));
    assert!(
        rows[1..].iter().all(|r| r[3].starts_with("'=SUM")
            && r[8] == "'@run,\"quoted\"\r\nไทย"
            && r[7] == "none")
    );
    assert_eq!(
        rows[1..]
            .iter()
            .filter(|r| r[4] == "headless" && r[5] == "FAIL")
            .count(),
        3
    );
    let api = rows[1..]
        .iter()
        .find(|r| r[4] == "api" && r[2] == "en")
        .unwrap();
    assert_eq!(api[5], "PASS");
    assert!(api[6].starts_with("'+another;") && api[6].contains("-reason,\"quoted\"\r\nไทย"));
    assert!(rows[1..].iter().any(|r| r[2] == "th" && r[5] == "INVALID"));
    for prefix in ["=", "+", "-", "@", "\t", "\r", "\n"] {
        report.run_id = format!("{prefix}formula");
        assert!(records(&report.csv(&[support::case("no-tool")]).unwrap())[1][8].starts_with('\''));
    }
}
#[test]
fn csv_cli_writes_one_row_per_cell_without_running_a_provider() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("report.json");
    let mut report = report();
    report.rows.push(report.rows[0].clone());
    fs::write(&input, serde_json::to_vec(&report).unwrap()).unwrap();
    let output = dir.path().join("export");
    let out = support::command()
        .args(["report", "--format", "csv", "--input"])
        .arg(input)
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let csv = fs::read_to_string(output.join("report.csv")).unwrap();
    assert_eq!(out.stdout, csv.as_bytes());
    let rows = records(&csv);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[1],
        [
            "no-tool",
            "0",
            "en",
            "script",
            "api",
            "PASS",
            "",
            "reset",
            "slice1-golden"
        ]
    );
    assert!(!output.join("report.json").exists());
}
