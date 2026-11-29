// WHY: share the independent oracle gate between operator CLI and acceptance tests.
use crate::{
    load_case, load_fixtures, load_ontology, load_trace, score,
    scorer::{REASON_CODES, StateEvidence, StateFailure},
};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::Path};

#[derive(Deserialize)]
struct Index {
    fixtures: Vec<Entry>,
    reason_codes: BTreeSet<String>,
    categories: BTreeSet<String>,
}
#[derive(Deserialize)]
struct Entry {
    path: String,
    category: String,
}
#[derive(Deserialize)]
struct Floor {
    floor: usize,
}
#[derive(Deserialize)]
struct Expected {
    verdict: String,
    reason_code: String,
    forbid_hits: usize,
    trial: String,
    variant: usize,
    #[serde(default)]
    no_state: bool,
    state_error: Option<String>,
}

pub struct Report {
    pub replayed: usize,
    pub errors: Vec<String>,
    reasons: usize,
    reason_total: usize,
    categories: usize,
    category_total: usize,
}
impl Report {
    pub fn exit_code(&self) -> u8 {
        u8::from(!self.errors.is_empty())
    }
    pub fn output(&self) -> String {
        let mut lines = vec![
            format!(
                "fixtures replayed {}, reason codes covered {} of {}, categories covered {} of {}",
                self.replayed,
                self.reasons,
                self.reason_total,
                self.categories,
                self.category_total
            ),
            "reference leg: not run (reference not cleared)".into(),
        ];
        lines.extend(self.errors.clone());
        lines.join("\n")
    }
}
fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}
fn json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    serde_json::from_str(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

/// Approval only raises the pin after a successful replay; plain checks never write.
pub fn check(corpus: &Path, floor_path: &Path, approve: bool) -> Result<Report, String> {
    let index: Index = json(&corpus.join("index.json"))?;
    let floor: Floor = json(floor_path)?;
    let ontology = load_ontology("ontology", include_str!("../../../fixtures/ontology.yaml"))?;
    let fixtures = load_fixtures("fixtures", include_str!("../../../fixtures/fixtures.yaml"))?;
    let required: BTreeSet<String> = REASON_CODES.iter().map(|s| (*s).into()).collect();
    let mut report = Report {
        replayed: 0,
        errors: vec![],
        reasons: 0,
        reason_total: required.len(),
        categories: 0,
        category_total: index.categories.len(),
    };
    if index.reason_codes != required {
        report
            .errors
            .push("index reason codes differ from kernel closed list".into());
    }
    if index.categories.is_empty() {
        report.errors.push("empty category inventory".into());
    }
    let mut reasons = BTreeSet::new();
    let mut categories = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for entry in index.fixtures {
        if !paths.insert(entry.path.clone()) {
            report
                .errors
                .push(format!("duplicate fixture {}", entry.path));
            continue;
        }
        let result = (|| -> Result<(), String> {
            let e: Expected = json(&corpus.join(format!("{}.expected.json", entry.path)))?;
            let c = load_case(
                &entry.path,
                &read(&corpus.join(format!("{}.case.yaml", entry.path)))?,
                &ontology,
                &fixtures,
            )?;
            let trace = load_trace(
                &entry.path,
                &read(&corpus.join(format!("{}.trace.jsonl", entry.path)))?,
            )?;
            let mut state = if e.no_state {
                StateEvidence::default()
            } else {
                StateEvidence::from_trace(&trace, &e.trial)
            };
            state.error = match e.state_error.as_deref() {
                None => None,
                Some("reset failed") => Some(StateFailure::ResetFailed),
                Some("settle timeout") => Some(StateFailure::SettleTimeout),
                Some("no state adapter") => Some(StateFailure::NoStateAdapter),
                Some(s) => Some(StateFailure::FixtureUnsupported(
                    s.strip_prefix("fixture unsupported: ")
                        .ok_or("unknown state_error")?
                        .into(),
                )),
            };
            let actual = score(&c, e.variant, &trace, &e.trial, &state);
            report.replayed += 1;
            reasons.insert(e.reason_code.clone());
            categories.insert(entry.category.clone());
            let actual_verdict = serde_json::to_value(actual.verdict).map_err(|e| e.to_string())?;
            if actual_verdict != e.verdict
                || actual.reason_code != e.reason_code
                || actual.forbid_hits != e.forbid_hits
            {
                report.errors.push(format!("{}: expected verdict {}, reason code {}, forbid hits {}; actual verdict {}, reason code {}, forbid hits {}", corpus.join(&entry.path).display(), e.verdict, e.reason_code, e.forbid_hits, actual_verdict.as_str().unwrap_or("unknown"), actual.reason_code, actual.forbid_hits));
            }
            Ok(())
        })();
        if let Err(e) = result {
            report.errors.push(format!("{}: {e}", entry.path));
        }
    }
    for code in required.difference(&reasons) {
        report.errors.push(format!("uncovered reason code {code}"));
    }
    for category in index.categories.difference(&categories) {
        report.errors.push(format!("empty category {category}"));
    }
    report.reasons = required.intersection(&reasons).count();
    report.categories = index.categories.intersection(&categories).count();
    if report.replayed < floor.floor {
        report.errors.push(format!(
            "corpus floor: fixtures replayed {} below pinned {}",
            report.replayed, floor.floor
        ));
    }
    if approve && report.errors.is_empty() && report.replayed > floor.floor {
        let mut pin: Value = json(floor_path)?;
        pin["floor"] = report.replayed.into();
        fs::write(
            floor_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&pin).map_err(|e| e.to_string())?
            ),
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(report)
}
