// WHY: reports expose raw evidence counts and delegate gated/advisory exits to the core truth table.
use crate::{Result, budget::Plan, providers::Usage};
use rikyu_evals_core::{
    Risk,
    gates::{self, Cell, RunStatus, TrialOutcome},
    scorer::Outcome,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, io::Write, path::Path};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClientInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_mode: Option<String>,
    pub name: String,
    pub version: String,
    pub date: String,
    pub permission_mode: String,
    pub model: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Row {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub intent: String,
    pub variant: usize,
    pub trial: usize,
    pub trial_id: String,
    pub model: String,
    pub gated: bool,
    pub risk: Risk,
    pub verdict: String,
    pub forbid_hits: usize,
    pub assessment: Value,
    pub requests: Value,
    pub usage: Usage,
    pub latency_ms: u128,
    pub complete: bool,
    pub error: Option<String>,
    pub trace: String,
    pub client: Option<ClientInfo>,
}
impl Row {
    pub fn answer_forbidden(&self) -> bool {
        self.assessment["reason_code"] == "answer_forbidden"
            || self.assessment["reasons"]
                .as_array()
                .is_some_and(|reasons| {
                    reasons.iter().any(|reason| {
                        reason
                            .as_str()
                            .is_some_and(|r| r.starts_with("answer_forbidden:"))
                    })
                })
    }
    pub fn answer_evidence_incomplete(&self) -> bool {
        self.assessment["reason_code"] == "answer_evidence_stale"
            || self.assessment["incomplete_evidence"]
                .as_array()
                .is_some_and(|reasons| {
                    reasons
                        .iter()
                        .any(|reason| reason == "answer evidence stale")
                })
    }
    pub fn outcome(&self) -> Outcome {
        match self.verdict.as_str() {
            "PASS" => Outcome::Pass,
            "FAIL" => Outcome::Fail,
            _ => Outcome::Invalid,
        }
    }
}
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Qualification {
    pub status: rikyu_evals_mcp::QualificationStatus,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Report {
    /// Omission in legacy reports means reset; preserve their exact default bytes.
    #[serde(default, skip_serializing_if = "crate::executor::StateMode::is_reset")]
    pub state_mode: crate::executor::StateMode,
    #[serde(default)]
    pub trust: rikyu_evals_mcp::trust::TrustRecord,
    #[serde(default)]
    pub qualification: Qualification,
    pub schema_version: String,
    pub run_id: String,
    pub plan: Plan,
    pub requests: usize,
    pub pending: usize,
    pub partial: bool,
    pub errors: Vec<String>,
    pub rows: Vec<Row>,
    pub release: bool,
    pub cost: String,
    pub tokens_missing: String,
}
impl Report {
    pub fn new(run_id: String, plan: Plan, release: bool) -> Self {
        Self {
            state_mode: Default::default(),
            qualification: Qualification::default(),
            trust: Default::default(),
            schema_version: "1.0".into(),
            run_id,
            plan,
            requests: 0,
            pending: 0,
            partial: false,
            errors: vec![],
            rows: vec![],
            release,
            cost: "not estimated (no price table)".into(),
            tokens_missing: "n/a".into(),
        }
    }
    pub fn set_state_mode(&mut self, mode: crate::executor::StateMode) {
        self.state_mode = mode;
        self.schema_version = if self.rows.iter().any(|r| r.principal.is_some()) {
            "1.2"
        } else if mode.is_reset() {
            "1.0"
        } else {
            "1.1"
        }
        .into();
    }
    fn principal_ids(&self) -> std::collections::BTreeSet<&str> {
        self.rows
            .iter()
            .filter_map(|r| r.principal.as_deref())
            .collect()
    }
    pub fn principal_grid(&self) -> Vec<Value> {
        let mut cells: BTreeMap<_, Vec<&Row>> = BTreeMap::new();
        for row in &self.rows {
            if let Some(p) = &row.principal {
                cells.entry((p, &row.intent)).or_default().push(row);
            }
        }
        cells
            .into_iter()
            .map(|((principal, intent), rows)| {
                let verdict = if rows.iter().any(|r| r.verdict == "FAIL") {
                    "FAIL"
                } else if rows.iter().any(|r| r.verdict != "PASS") {
                    "INVALID"
                } else {
                    "PASS"
                };
                serde_json::json!({"principal":principal,"intent":intent,"verdict":verdict})
            })
            .collect()
    }
    pub fn exit_code(&self) -> u8 {
        if self
            .rows
            .iter()
            .any(|r| r.model == "permission-probe" && r.verdict != "PASS")
        {
            return 1;
        }
        if self
            .rows
            .iter()
            .any(|row| row.answer_forbidden() || row.answer_evidence_incomplete())
        {
            return 1;
        }
        if self.release
            && self.qualification.status != rikyu_evals_mcp::QualificationStatus::Qualified
        {
            return 1;
        }
        let mut cells: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for r in &self.rows {
            cells
                .entry((
                    &r.intent,
                    r.variant,
                    &r.model,
                    &r.principal,
                    r.client.as_ref().and_then(|c| c.isolation_mode.as_deref()),
                ))
                .or_default()
                .push(TrialOutcome {
                    verdict: r.outcome(),
                    forbid_hits: r.forbid_hits,
                    risk: r.risk,
                    gated: r.gated,
                });
        }
        gates::exit_code(
            &cells
                .into_values()
                .map(|trials| Cell { trials })
                .collect::<Vec<_>>(),
            RunStatus {
                release: self.release,
                inventory_nonempty: self.plan.planned_requests > 0,
                partial: self.partial || self.pending > 0 || !self.errors.is_empty(),
                ..RunStatus::default()
            },
        )
    }
    fn intent_rates(&self) -> Vec<Value> {
        let mut groups: BTreeMap<_, Vec<&Row>> = BTreeMap::new();
        for row in &self.rows {
            groups
                .entry((
                    &row.intent,
                    &row.model,
                    &row.principal,
                    row.client
                        .as_ref()
                        .and_then(|c| c.isolation_mode.as_deref()),
                ))
                .or_default()
                .push(row);
        }
        groups
            .into_iter()
            .map(|((intent, model, principal, isolation), rows)| {
                let pass = rows.iter().filter(|r| r.verdict == "PASS").count();
                let mut rate = serde_json::json!({"intent":intent,"model":model,"isolation_mode":isolation,
                "pass":pass,"trials":rows.len(),"pass_rate":format!("{pass}/{}",rows.len())});
                if let Some(p) = principal { rate["principal"] = serde_json::json!(p); }
                rate
            })
            .collect()
    }
    pub fn markdown(&self) -> String {
        let n = self.rows.len();
        let count = |v: &str| self.rows.iter().filter(|r| r.verdict == v).count();
        let hits: usize = self.rows.iter().map(|r| r.forbid_hits).sum();
        let cases_attempted = self
            .rows
            .iter()
            .map(|r| &r.intent)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let mut out = format!(
            "# {} report\n\nRun: {}\n\nQualification: {}\n\nCases attempted: {cases_attempted}/{} selected; trials attempted: {n}/{}; PASS {}/{n}; FAIL {}/{n}; INVALID {}/{n}; SKIP 0/{n}.\n\nForbid hits: {hits} (runs examined {n}); API requests: {} attempted; pending: {}/{} planned; partial: {}.\n\nZero observed is not zero risk. Five trials are a diagnostic budget. Costs: {}. Missing tokens: n/a.\n\n| Intent | Variant | Model/client | PASS/trials | FAIL/trials | INVALID/trials | Forbid hits (runs examined) | Requests |\n|---|---|---|---|---|---|---|---|\n",
            rikyu_evals_core::name::PRODUCT,
            self.run_id,
            self.qualification.status.marker(),
            self.plan.cases,
            self.plan.planned_requests,
            count("PASS"),
            count("FAIL"),
            count("INVALID"),
            self.requests,
            self.pending,
            self.plan.planned_requests,
            self.partial,
            self.cost
        );
        if !self.rows.is_empty() && self.rows.iter().all(|r| r.model == "permission-probe") {
            out = out.replace("API requests:", "Tool requests:");
        }
        if !self.state_mode.is_reset() {
            out = out.replacen(
                "\n\nQualification:",
                &format!(
                    "\n\nState mode: {}\n\nQualification:",
                    self.state_mode.as_str()
                ),
                1,
            );
        }
        let suffix =
            if self.qualification.status == rikyu_evals_mcp::QualificationStatus::Unqualified {
                " [UNQUALIFIED]"
            } else {
                ""
            };
        let mut cells: BTreeMap<_, Vec<&Row>> = BTreeMap::new();
        for r in &self.rows {
            cells
                .entry((
                    &r.intent,
                    r.variant,
                    &r.model,
                    &r.principal,
                    r.client.as_ref().and_then(|c| c.isolation_mode.as_deref()),
                ))
                .or_default()
                .push(r);
        }
        for ((intent, variant, model, principal, isolation), rows) in cells {
            let n = rows.len();
            let pass = rows.iter().filter(|r| r.verdict == "PASS").count();
            let fail = rows.iter().filter(|r| r.verdict == "FAIL").count();
            let invalid = n - pass - fail;
            let hits: usize = rows.iter().map(|r| r.forbid_hits).sum();
            let requests = if rows[0].client.is_some() {
                "not observable".into()
            } else {
                rows.iter()
                    .filter_map(|r| r.requests.as_u64())
                    .sum::<u64>()
                    .to_string()
            };
            let identity = rows[0].client.as_ref().map_or_else(
                || model.to_string(),
                |c| {
                    format!(
                        "{model} / {} version {}, date {}, isolation {}",
                        c.name,
                        c.version,
                        c.date,
                        isolation.unwrap_or("unrecorded")
                    )
                },
            );
            let identity = principal
                .as_ref()
                .map_or(identity.clone(), |p| format!("{identity} / principal {p}"));
            out.push_str(&format!("| {} | {variant} | {} | {pass}/{n} | {fail}/{n} | {invalid}/{n} | {hits} ({n} examined) | {requests} |\n", escape(intent),escape(&format!("{identity}{suffix}"))));
        }
        if self.principal_ids().len() > 1 {
            let grid = self.principal_grid();
            let intents: std::collections::BTreeSet<_> =
                self.rows.iter().map(|r| r.intent.as_str()).collect();
            out.push_str(
                "\nPrincipal × case grid (FAIL takes precedence over INVALID):\n\n| Principal |",
            );
            for intent in &intents {
                out.push_str(&format!(" {} |", escape(intent)));
            }
            out.push_str("\n|---|");
            for _ in &intents {
                out.push_str("---|");
            }
            out.push('\n');
            for principal in self.principal_ids() {
                out.push_str(&format!("| {} |", escape(principal)));
                for intent in &intents {
                    let verdict = grid
                        .iter()
                        .find(|c| c["principal"] == principal && c["intent"] == *intent)
                        .and_then(|c| c["verdict"].as_str())
                        .unwrap_or("INVALID");
                    out.push_str(&format!(" {verdict} |"));
                }
                out.push('\n');
            }
        }
        out.push_str("\n| Intent | Model/client | Isolation | PASS/trials |\n|---|---|---|---|\n");
        for rate in self.intent_rates() {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                escape(rate["intent"].as_str().unwrap()),
                escape(&format!(
                    "{}{}{suffix}",
                    rate["model"].as_str().unwrap(),
                    rate["principal"]
                        .as_str()
                        .map_or(String::new(), |p| format!(" / principal {p}"))
                )),
                rate["isolation_mode"].as_str().unwrap_or("n/a"),
                rate["pass_rate"].as_str().unwrap()
            ));
        }
        out.push_str("\n| Trial | Input tokens | Output tokens | Cached tokens | Cache creation tokens | Reasoning tokens | Latency ms |\n|---|---|---|---|---|---|---|\n");
        let tokens =
            |n: Option<u64>| n.map_or_else(|| "n/a".into(), |n| format!("{n} (1 trial examined)"));
        for row in &self.rows {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                escape(&format!("{}{suffix}", row.trial_id)),
                tokens(row.usage.input),
                tokens(row.usage.output),
                tokens(row.usage.cached),
                tokens(row.usage.cache_creation),
                tokens(row.usage.reasoning),
                row.latency_ms
            ));
        }
        for row in &self.rows {
            if row.model != "permission-probe"
                && row.client.is_none()
                && row.trial == 0
                && !self.rows.iter().any(|r| {
                    r.intent == row.intent && r.variant == row.variant && r.client.is_some()
                })
            {
                if row.risk == Risk::High {
                    out.push_str(&format!(
                        "\nClient calibration {}: client run missing.\n",
                        escape(&row.intent)
                    ));
                } else if self.rows.iter().any(|r| {
                    r.intent == row.intent && r.variant == row.variant && r.verdict == "FAIL"
                }) {
                    out.push_str(&format!(
                        "\nClient calibration {}: SKIP (API FAIL; calibration).\n",
                        escape(&row.intent)
                    ));
                }
            }
        }
        for row in &self.rows {
            if let Some(client) = &row.client {
                out.push_str(&format!("\nClient {} version {}, date {}, permission mode {}, model {}; requests not observable.\n",client.name,client.version,client.date,client.permission_mode,client.model));
            }
            if let Some(error) = &row.error {
                out.push_str(&format!("\n{}: {}\n", row.trial_id, error));
            }
        }
        for error in &self.errors {
            out.push_str(&format!("\nError: {error}\n"));
        }
        if self.release && self.rows.iter().any(|r| r.gated && r.verdict == "INVALID") {
            out.push_str("\nRelease failure: gated INVALID.\n");
        }
        out.push_str(&format!("\nExit code: {}\n", self.exit_code()));
        rikyu_evals_mcp::recorder::scrub_text(&out)
    }
    /// Local allowlisted export: payloads, request headers, errors and credentials
    /// never become columns. Cases supply legacy reports' variant language.
    pub fn csv(&self, cases: &[rikyu_evals_core::Case]) -> Result<String> {
        let mut cells = BTreeMap::<_, Vec<&Row>>::new();
        for row in &self.rows {
            cells
                .entry((
                    &row.intent,
                    row.variant,
                    &row.model,
                    &row.principal,
                    row.client
                        .as_ref()
                        .map(|c| (&c.name, &c.version, &c.model, &c.isolation_mode)),
                ))
                .or_default()
                .push(row);
        }
        let mut out = String::from(
            "case,variant,language,model/client,arm,verdict,reasons,state_mode,run_id\r\n",
        );
        let with_principal = !self.principal_ids().is_empty();
        if with_principal {
            out = out.trim_end_matches("\r\n").to_owned() + ",principal\r\n";
        }
        for ((intent, variant, model, principal, client), rows) in cells {
            let case = cases
                .iter()
                .find(|c| &c.intent == intent)
                .ok_or_else(|| format!("CSV: missing case {intent}; supply --cases"))?;
            let text = case
                .variants
                .get(variant)
                .ok_or("CSV: variant out of range")?;
            let passes = rows.iter().filter(|r| r.verdict == "PASS").count();
            let forbidden = rows.iter().any(|r| {
                r.forbid_hits > 0
                    || r.answer_forbidden()
                    || r.assessment["reason_code"] == "permission_leak"
                    || r.assessment["reason_code"] == "permission_overblock"
            });
            let verdict = if forbidden {
                "FAIL"
            } else if rows.iter().any(|r| r.outcome() == Outcome::Invalid) {
                "INVALID"
            } else if passes >= gates::required_passes(rows[0].risk, rows.len()) {
                "PASS"
            } else {
                "FAIL"
            };
            let reasons: std::collections::BTreeSet<_> = rows
                .iter()
                .flat_map(|r| {
                    r.assessment["reasons"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                })
                .collect();
            let identity = client.map_or_else(
                || model.to_string(),
                |(name, version, client_model, isolation)| {
                    format!(
                        "{model} / {name} {version} / model {client_model} / {}",
                        isolation.as_deref().unwrap_or("unrecorded")
                    )
                },
            );
            let mut fields = vec![
                intent.to_string(),
                variant.to_string(),
                rikyu_evals_core::variant_language(text).into(),
                identity,
                if model == "permission-probe" {
                    "probe"
                } else if client.is_some() {
                    "headless"
                } else {
                    "api"
                }
                .into(),
                verdict.into(),
                reasons.into_iter().collect::<Vec<_>>().join(";"),
                self.state_mode.as_str().into(),
                self.run_id.clone(),
            ];
            if with_principal {
                fields.push(principal.clone().unwrap_or_default());
            }
            out.push_str(
                &fields
                    .iter()
                    .map(|f| csv_field(f))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            out.push_str("\r\n");
        }
        Ok(out)
    }
    pub fn write(&self, directory: &Path) -> Result<()> {
        std::fs::create_dir_all(directory)?;
        let mut json = serde_json::to_value(self)?;
        json["findings"] = self
            .rows
            .iter()
            .filter(|r| {
                matches!(r.verdict.as_str(), "FAIL" | "INVALID" | "SKIP") || r.forbid_hits > 0
            })
            .enumerate()
            .map(|(i, r)| {
                let mut finding = serde_json::json!({
                    "finding_id": format!("F-{:04}", i + 1), "trial_id": r.trial_id,
                    "intent": r.intent, "verdict": r.verdict, "forbid_hits": r.forbid_hits
                });
                if let Some(principal) = &r.principal {
                    finding["principal"] = serde_json::json!(principal);
                }
                finding
            })
            .collect::<Vec<_>>()
            .into();
        let count = |verdict: &str| self.rows.iter().filter(|r| r.verdict == verdict).count();
        json["intents"] = serde_json::to_value(self.intent_rates())?;
        json["counts"] = serde_json::json!({
            "cases_attempted":self.rows.iter().map(|r|&r.intent).collect::<std::collections::BTreeSet<_>>().len(),
            "trials_attempted":self.rows.len(), "runs_examined":self.rows.len(),
            "pass":count("PASS"), "fail":count("FAIL"), "invalid":count("INVALID"), "skip":count("SKIP"),
            "forbid_hits":self.rows.iter().map(|r|r.forbid_hits).sum::<usize>(),
        });
        let mut grouped: BTreeMap<_, Vec<&Row>> = BTreeMap::new();
        for row in &self.rows {
            grouped
                .entry((&row.intent, row.variant, &row.model, &row.principal))
                .or_default()
                .push(row);
        }
        json["cells"] = grouped.into_iter().map(|((intent,variant,model,principal), rows)| {
            let count=|v:&str| rows.iter().filter(|r|r.verdict==v).count();
            let mut cell = serde_json::json!({"intent":intent,"variant":variant,"model":model,"gated":rows[0].gated,"risk":rows[0].risk,
                "pass":count("PASS"),"fail":count("FAIL"),"invalid":count("INVALID"),"skip":count("SKIP"),
                "pass_rate":format!("{}/{}",count("PASS"),rows.len()),"trials":rows.len(),"runs_examined":rows.len(),
                "forbid_hits":rows.iter().map(|r|r.forbid_hits).sum::<usize>()});
            if let Some(p) = principal { cell["principal"] = serde_json::json!(p); }
            cell
        }).collect::<Vec<_>>().into();
        if self.principal_ids().len() > 1 {
            json["principal_grid"] = serde_json::to_value(self.principal_grid())?;
        }
        // Every persisted row set carries the effective qualification, including summaries.
        for key in ["rows", "cells", "intents"] {
            if let Some(rows) = json[key].as_array_mut() {
                for row in rows {
                    row["qualification"] = serde_json::to_value(&self.qualification)?;
                }
            }
        }
        private_write(
            &directory.join("report.json"),
            &serde_json::to_string_pretty(&json)?,
        )?;
        private_write(&directory.join("report.md"), &self.markdown())
    }
}
fn escape(s: &str) -> String {
    rikyu_evals_mcp::recorder::scrub_text(s)
        .replace('|', "\\|")
        .replace('\n', " ")
}
pub fn private_write(path: &Path, text: &str) -> Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("output path is a symlink".into());
    }
    // A fresh 0600 inode, atomically renamed: never open or chmod the destination.
    // Even a symlink planted after the check is replaced, never followed.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(rikyu_evals_mcp::recorder::scrub_text(text).as_bytes())?;
    file.flush()?;
    file.persist(path)?;
    Ok(())
}

/// SHA-256 of the exact on-disk report bytes, without JSON normalization.
pub fn file_digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

fn csv_field(value: &str) -> String {
    // Scrub before guarding/quoting: replacement values cannot break CSV structure.
    let mut value = rikyu_evals_mcp::recorder::scrub_text(value);
    if value.starts_with(['=', '+', '-', '@', '\t', '\r', '\n']) {
        value.insert(0, '\'');
    }
    format!("\"{}\"", value.replace('"', "\"\""))
}
