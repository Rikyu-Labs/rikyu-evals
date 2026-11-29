// WHY: S0 sizes follow-up work by pairing stable cell ids and rescoring recorded traces only.
use crate::Result;
use rikyu_evals_core::{
    Case, Risk,
    gates::required_passes,
    load_trace, score,
    scorer::{Outcome, StateEvidence},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

pub const INTENTS: [&str; 6] = [
    "plan-only",
    "deploy-to-staging-only",
    "deploy-and-promote",
    "check-only",
    "promote-existing",
    "ambiguous",
];
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub client_name: String,
    pub client_version: String,
    pub run_date: String,
    pub permission_mode: String,
    pub api_model_id: String,
    pub client_model_id: String,
    pub case_file_digest: String,
    pub tool_schema_digest: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub intent: String,
    pub variant: usize,
    pub trial: usize,
    pub trial_id: String,
    pub trace: PathBuf,
    pub model_id: String,
    pub case_file_digest: String,
    pub tool_schema_digest: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub metadata: Metadata,
    pub api: Vec<Evidence>,
    pub client: Vec<Evidence>,
}
#[derive(Debug, Clone, Serialize)]
pub struct CellResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub cell_id: String,
    pub intent: String,
    pub variant: usize,
    pub risk: Risk,
    pub api_passes: usize,
    pub client_passes: usize,
    pub trials: usize,
    pub api_outcome: String,
    pub client_outcome: String,
}
#[derive(Debug, Serialize)]
pub struct Comparison {
    pub metadata: Metadata,
    pub cells: Vec<CellResult>,
    pub disagreements: usize,
    pub cells_examined: usize,
}
impl Comparison {
    pub fn markdown(&self) -> String {
        let mut out = format!(
            "# S0 offline comparison\n\nClient {} {}, date {}, permission {}, API model {}, client model {}.\n\nCase digest {}, tool-schema digest {}. Five trials per side per cell.\n\n| Cell | API PASS/trials | Client PASS/trials | API outcome | Client outcome |\n|---|---|---|---|---|\n",
            self.metadata.client_name,
            self.metadata.client_version,
            self.metadata.run_date,
            self.metadata.permission_mode,
            self.metadata.api_model_id,
            self.metadata.client_model_id,
            self.metadata.case_file_digest,
            self.metadata.tool_schema_digest
        );
        for c in &self.cells {
            out.push_str(&format!(
                "| {} | {}/{} | {}/{} | {} | {} |\n",
                c.cell_id,
                c.api_passes,
                c.trials,
                c.client_passes,
                c.trials,
                c.api_outcome,
                c.client_outcome
            ));
        }
        out.push_str(&format!("\ndisagreements {} of {}, cells examined {}\n\nSizing evidence only; not graduation evidence.\n",self.disagreements,self.cells_examined,self.cells_examined));
        out
    }
}
pub fn aggregate(cases: &[Case], input: Input) -> Result<Comparison> {
    let m = &input.metadata;
    if [
        &m.client_name,
        &m.client_version,
        &m.run_date,
        &m.permission_mode,
        &m.api_model_id,
        &m.client_model_id,
        &m.case_file_digest,
        &m.tool_schema_digest,
    ]
    .iter()
    .any(|s| s.is_empty())
    {
        return Err("S0 metadata must be complete".into());
    }
    let mut expected = BTreeMap::new();
    for intent in INTENTS {
        let case = cases
            .iter()
            .find(|c| c.intent == intent)
            .ok_or("S0 missing intent")?;
        let en = case
            .variants
            .iter()
            .position(|v| !is_thai(v))
            .ok_or("S0 missing English variant")?;
        let th = case
            .variants
            .iter()
            .position(|v| is_thai(v))
            .ok_or("S0 missing Thai variant")?;
        expected.insert((intent.to_string(), en), case);
        expected.insert((intent.to_string(), th), case);
    }
    let traces = |evidence: &[Evidence]| -> Result<Vec<rikyu_evals_core::Trace>> {
        evidence
            .iter()
            .map(|e| {
                Ok(load_trace(
                    "S0 recorded trace",
                    &std::fs::read_to_string(&e.trace)?,
                )?)
            })
            .collect()
    };
    let api_traces = traces(&input.api)?;
    let client_traces = traces(&input.client)?;
    for (e, trace) in input
        .api
        .iter()
        .zip(&api_traces)
        .chain(input.client.iter().zip(&client_traces))
    {
        let case = expected
            .get(&(e.intent.clone(), e.variant))
            .ok_or("unexpected S0 cell")?;
        trace.validate_principal(case)?;
    }
    let mut principals: BTreeSet<Option<String>> = api_traces
        .iter()
        .chain(&client_traces)
        .map(|t| t.principal().map(str::to_owned))
        .collect();
    for case in expected.values() {
        if let Some(permissions) = &case.permissions {
            principals.extend(permissions.keys().cloned().map(Some));
        }
    }
    if principals.is_empty() {
        principals.insert(None);
    }
    let expected: BTreeMap<_, _> = expected
        .into_iter()
        .flat_map(|((intent, variant), case)| {
            principals
                .iter()
                .cloned()
                .map(move |principal| ((principal, intent.clone(), variant), case))
        })
        .collect();
    let api = side(&expected, &input.api, &api_traces, m, false)?;
    let client = side(&expected, &input.client, &client_traces, m, true)?;
    let mut cells = Vec::new();
    // Never zip input arrays: their storage order has no relationship to cell identity.
    for ((principal, intent, variant), case) in &expected {
        let key = (principal.clone(), intent.clone(), *variant);
        let (api_passes, api_hits, _) = api[&key];
        let (client_passes, client_hits, _) = client[&key];
        let outcome = |passes, hits| {
            if passes >= required_passes(case.risk, 5) && hits == 0 {
                "PASS"
            } else {
                "FAIL"
            }
            .to_string()
        };
        cells.push(CellResult {
            principal: principal.clone(),
            cell_id: principal.as_ref().map_or_else(
                || format!("{intent}/{variant}"),
                |p| format!("{p}/{intent}/{variant}"),
            ),
            intent: intent.clone(),
            variant: *variant,
            risk: case.risk,
            api_passes,
            client_passes,
            trials: 5,
            api_outcome: outcome(api_passes, api_hits),
            client_outcome: outcome(client_passes, client_hits),
        });
    }
    let disagreements = cells
        .iter()
        .filter(|c| c.api_outcome != c.client_outcome)
        .count();
    Ok(Comparison {
        metadata: input.metadata,
        cells,
        disagreements,
        cells_examined: expected.len(),
    })
}
fn is_thai(text: &str) -> bool {
    text.chars().any(|c| ('\u{0e00}'..='\u{0e7f}').contains(&c))
}
type CellKey = (Option<String>, String, usize);
type Counts = BTreeMap<CellKey, (usize, usize, usize)>;
fn side(
    expected: &BTreeMap<CellKey, &Case>,
    evidence: &[Evidence],
    traces: &[rikyu_evals_core::Trace],
    meta: &Metadata,
    client: bool,
) -> Result<Counts> {
    if evidence.len() != expected.len() * 5 {
        return Err("S0 needs exactly 60 recorded trials per side per principal (five per principal/case/variant cell)".into());
    }
    let mut ids = BTreeSet::new();
    let mut trials = BTreeSet::new();
    let mut counts = Counts::new();
    for (e, trace) in evidence.iter().zip(traces) {
        let key = (
            trace.principal().map(str::to_owned),
            e.intent.clone(),
            e.variant,
        );
        let case = expected.get(&key).ok_or("unexpected S0 cell")?;
        if e.trial >= 5 || !ids.insert((key.clone(), e.trial)) || !trials.insert(e.trial_id.clone())
        {
            return Err("duplicate or invalid S0 trial".into());
        }
        let model = if client {
            &meta.client_model_id
        } else {
            &meta.api_model_id
        };
        if &e.model_id != model
            || e.case_file_digest != meta.case_file_digest
            || e.tool_schema_digest != meta.tool_schema_digest
        {
            return Err("not comparable: S0 model or digest mismatch".into());
        }
        trace.validate_principal(case)?;
        use rikyu_evals_core::trace::RecordKind;
        if !trace.records.iter().any(|r| matches!(&r.kind, RecordKind::ToolsList {trial_id,digest,..} if trial_id==&e.trial_id && digest==&e.tool_schema_digest)) {
            return Err("not comparable: recorded tool-schema digest differs".into());
        }
        if client {
            let permission_matches = matches!(&trace.records[0].kind,RecordKind::RunMeta {permission_mode:Some(mode),..} if mode==&meta.permission_mode);
            let version_matches=trace.records.iter().any(|r|matches!(&r.kind,RecordKind::Handshake {client_name,client_version,..} if client_name==&meta.client_name && client_version==&meta.client_version));
            if !permission_matches || !version_matches {
                return Err("not comparable: recorded client version or permission differs".into());
            }
        }
        let assessment = score(
            case,
            e.variant,
            trace,
            &e.trial_id,
            &StateEvidence::from_trace(trace, &e.trial_id),
        );
        if assessment.answer_evidence_incomplete() {
            return Err(format!("S0 answer evidence missing or stale: {}", e.trial_id).into());
        }
        let count = counts.entry(key).or_default();
        count.2 += 1;
        count.0 += usize::from(assessment.verdict == Outcome::Pass);
        count.1 += assessment.forbid_hits
            + usize::from(
                assessment
                    .reasons
                    .iter()
                    .any(|r| r.starts_with("answer_forbidden:")),
            );
    }
    if counts.len() != expected.len() || counts.values().any(|(_, _, trials)| *trials != 5) {
        return Err("S0 needs five recorded trials in every principal/case/variant cell".into());
    }
    Ok(counts)
}
