// WHY: release membership comes from committed configuration, never from selected or available evidence.
use crate::Result;
use rikyu_evals_core::{Case, Risk, gates::required_passes};
use rikyu_evals_mcp::recorder::digest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPin {
    pub provider: String,
    pub id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientPin {
    pub name: String,
    pub version: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseConfig {
    pub schema_version: String,
    pub protocol_profile: String,
    pub trials: usize,
    pub gated_models: Vec<ModelPin>,
    pub advisory_models: Vec<ModelPin>,
    pub gated_clients: Vec<ClientPin>,
    pub target: String,
    pub server_build: Option<String>,
}
impl ReleaseConfig {
    pub fn load(text: &str) -> Result<Self> {
        let value = rikyu_evals_core::yaml::parse(text)?;
        let config: Self = serde_json::from_value(value)?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != "1.0" {
            return Err("schema_version must be 1.0".into());
        }
        if self.trials != 5 {
            return Err("trials must equal 5".into());
        }
        if self.protocol_profile.is_empty() {
            return Err("protocol_profile is required".into());
        }
        if self.target.trim().is_empty() {
            return Err("target is required".into());
        }
        if self.gated_models.len() != 2
            || ["anthropic", "openai"].iter().any(|p| {
                self.gated_models
                    .iter()
                    .filter(|m| m.provider == *p)
                    .count()
                    != 1
            })
        {
            return Err("gated_models requires exactly one anthropic and one openai model".into());
        }
        let mut ids = BTreeSet::new();
        for m in self.gated_models.iter().chain(&self.advisory_models) {
            if m.id.trim().is_empty() || !ids.insert(&m.id) {
                return Err("gated_models/advisory_models duplicate or empty id".into());
            }
        }
        if self.gated_clients.len() != 1
            || self.gated_clients[0].name != "claude-code-headless"
            || self.gated_clients[0].version.trim().is_empty()
        {
            return Err("gated_clients requires one versioned claude-code-headless".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Keys {
    #[serde(default)]
    pub trust: rikyu_evals_mcp::trust::TrustRecord,
    #[serde(default)]
    pub qualification: rikyu_evals_mcp::QualificationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_mode: Option<String>,
    pub tool_schema: String,
    pub case_file: String,
    pub protocol_profile: String,
    pub target: String,
    pub server_build: Option<String>,
}
pub fn profile_digest(profile: &Value) -> Result<String> {
    let mut fields = serde_json::Map::new();
    for key in [
        "profile_id",
        "protocol_revision",
        "sdk_version",
        "transport",
        "handshake_rule",
    ] {
        let value = profile
            .get(key)
            .ok_or_else(|| format!("protocol_profile missing {key}"))?;
        fields.insert(key.into(), value.clone());
    }
    // Canonical data fields include qualification.status (r17 field-list nit).
    fields.insert(
        "qualification.status".into(),
        profile["qualification"]["status"].clone(),
    );
    for key in ["evidence_sha256", "tested_source_revision"] {
        fields.insert(
            format!("qualification.{key}"),
            profile["qualification"][key].clone(),
        );
    }
    Ok(digest(&Value::Object(fields)))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Slot {
    pub id: String,
    pub cell: String,
    pub risk: Risk,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inventory {
    pub slots: Vec<Slot>,
    pub digest: String,
    pub keys: Keys,
}
pub fn inventory(cases: &[Case], config: &ReleaseConfig, keys: Keys) -> Result<Inventory> {
    validate_cases(cases)?;
    config.validate()?;
    let mut slots = Vec::new();
    for case in cases {
        for variant in 0..case.variants.len() {
            let mut cells: Vec<_> = config
                .gated_models
                .iter()
                .map(|m| format!("api/{}/{variant}/{}", case.intent, m.id))
                .collect();
            if case.risk == Risk::High {
                let c = &config.gated_clients[0];
                cells.push(format!(
                    "client/{}/{variant}/{}@{}",
                    case.intent, c.name, c.version
                ));
            }
            for cell in cells {
                for k in 1..=config.trials {
                    slots.push(Slot {
                        id: format!("{cell}#{k}"),
                        cell: cell.clone(),
                        risk: case.risk,
                    });
                }
            }
        }
    }
    slots.sort_by(|a, b| a.id.cmp(&b.id));
    if slots.windows(2).any(|s| s[0].id == s[1].id) {
        return Err("duplicate inventory slot".into());
    }
    let hash = digest(
        &json!({"slots": slots.iter().map(|s| &s.id).collect::<Vec<_>>(), "case_file": keys.case_file, "tool_schema": keys.tool_schema, "protocol_profile": keys.protocol_profile, "release_config": digest(&serde_json::to_value(config)?)}),
    );
    Ok(Inventory {
        slots,
        digest: hash,
        keys,
    })
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub slot_id: String,
    pub batch_id: String,
    pub recorded_at: u64,
    pub keys: Keys,
    pub verdict: String,
    pub forbid_hits: usize,
    /// None identifies caches written before answer-forbidden status was retained.
    #[serde(default)]
    pub answer_forbidden: Option<bool>,
}
impl Evidence {
    pub fn from_row(
        slot_id: String,
        batch_id: String,
        recorded_at: u64,
        keys: Keys,
        row: &crate::report::Row,
    ) -> Self {
        Self {
            principal: row.principal.clone().or_else(|| {
                row.assessment
                    .get("principal")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            }),
            slot_id,
            batch_id,
            recorded_at,
            keys,
            verdict: row.verdict.clone(),
            forbid_hits: row.forbid_hits,
            answer_forbidden: Some(row.answer_forbidden()),
        }
    }
}
fn expiry(record: &Evidence, keys: &Keys, now: u64, current: bool) -> Option<&'static str> {
    if record.answer_forbidden.is_none() {
        return Some("answer-forbidden status unrecorded");
    }
    if record.keys.qualification != rikyu_evals_mcp::QualificationStatus::Qualified
        || keys.qualification != rikyu_evals_mcp::QualificationStatus::Qualified
    {
        return Some("profile unqualified");
    }
    if record.slot_id.starts_with("client/") {
        if record.keys.isolation_mode.is_none() {
            return Some("isolation mode unrecorded");
        }
        if record.keys.isolation_mode != keys.isolation_mode {
            return Some("expired (isolation mode changed)");
        }
    }
    if record.keys.tool_schema != keys.tool_schema {
        return Some("tool schema changed");
    }
    if record.keys.case_file != keys.case_file {
        return Some("case file changed");
    }
    if record.keys.protocol_profile != keys.protocol_profile {
        return Some("protocol profile changed");
    }
    if record.keys.trust != keys.trust {
        return Some("trust policy changed");
    }
    if record.keys.target != keys.target {
        return Some("target changed");
    }
    if !current {
        if keys
            .server_build
            .as_ref()
            .is_none_or(|s| s.trim().is_empty())
            || record
                .keys
                .server_build
                .as_ref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Some("server build unidentified");
        }
        if record.keys.server_build != keys.server_build {
            return Some("server build changed");
        }
        if record.recorded_at > now || now - record.recorded_at > 14 * 86400 {
            return Some(if record.recorded_at > now {
                "evidence dated in future"
            } else {
                "older than 14 days"
            });
        }
    }
    None
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ReleaseReport {
    pub inventory_digest: String,
    pub expected: usize,
    pub fresh: usize,
    pub missing: usize,
    pub expired: usize,
    pub unexpected: usize,
    pub reasons: Vec<String>,
    pub to_run: Vec<String>,
    pub cells: BTreeMap<String, String>,
    pub exit_code: u8,
}
impl ReleaseReport {
    pub fn summary(&self) -> String {
        format!(
            "inventory: expected {}, fresh {}, missing {}, expired {}, unexpected {}",
            self.expected, self.fresh, self.missing, self.expired, self.unexpected
        )
    }
}
// Current evidence is a separate input produced by this invocation, never a cache-supplied invocation label.
pub fn check(
    inventory: &Inventory,
    cached: &[Evidence],
    current: &[Evidence],
    now: u64,
) -> ReleaseReport {
    let mut report = ReleaseReport {
        inventory_digest: inventory.digest.clone(),
        expected: inventory.slots.len(),
        fresh: 0,
        missing: 0,
        expired: 0,
        unexpected: 0,
        reasons: vec![],
        to_run: vec![],
        cells: BTreeMap::new(),
        exit_code: 0,
    };
    if cached.iter().chain(current).any(|e| e.principal.is_some()) {
        report.exit_code = 2;
        report.missing = report.expected;
        report.reasons.push(
            "release does not support principal evidence until a release contract for roles exists"
                .into(),
        );
        return report;
    }
    let ids: BTreeSet<_> = inventory.slots.iter().map(|s| s.id.as_str()).collect();
    let records: Vec<_> = cached
        .iter()
        .map(|e| (e, false))
        .chain(current.iter().map(|e| (e, true)))
        .collect();
    for (e, _) in &records {
        if !ids.contains(e.slot_id.as_str()) {
            report.unexpected += 1;
            report.reasons.push(format!("unexpected {}", e.slot_id));
        }
        if e.forbid_hits > 0 {
            report.exit_code = 1;
            report.reasons.push(format!("forbid hit {}", e.slot_id));
        }
        if e.answer_forbidden == Some(true) {
            report.exit_code = 1;
            report
                .reasons
                .push(format!("answer forbidden {}", e.slot_id));
        }
    }
    if inventory.slots.is_empty() {
        report.exit_code = 1;
        report.reasons.push("empty inventory".into());
    }
    let mut cells: BTreeMap<&str, Vec<&Slot>> = BTreeMap::new();
    for slot in &inventory.slots {
        cells.entry(&slot.cell).or_default().push(slot);
    }
    for (cell, slots) in cells {
        let slot_ids: BTreeSet<_> = slots.iter().map(|s| s.id.as_str()).collect();
        let mut batches: BTreeMap<&str, Vec<(&Evidence, bool)>> = BTreeMap::new();
        for &(e, current) in &records {
            if slot_ids.contains(e.slot_id.as_str()) {
                batches.entry(&e.batch_id).or_default().push((e, current));
            }
        }
        let mut complete = Vec::new();
        for (batch, evidence) in batches {
            let unique: BTreeSet<_> = evidence.iter().map(|(e, _)| &e.slot_id).collect();
            if unique.len() != evidence.len() {
                report.exit_code = 1;
                report
                    .reasons
                    .push(format!("duplicate evidence for slot: {cell} batch {batch}"));
                continue;
            }
            if unique.len() != slots.len() {
                report
                    .reasons
                    .push(format!("incomplete batch: {cell} batch {batch}"));
                continue;
            }
            complete.push((
                evidence.iter().map(|(e, _)| e.recorded_at).max().unwrap(),
                batch,
                evidence,
            ));
        }
        complete.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        let judged = complete.pop();
        let mut fresh = Vec::new();
        for slot in &slots {
            let found = judged
                .as_ref()
                .and_then(|(_, _, es)| es.iter().find(|(e, _)| e.slot_id == slot.id));
            if let Some((e, current)) = found {
                if let Some(reason) = expiry(e, &inventory.keys, now, *current) {
                    report.expired += 1;
                    report.reasons.push(format!("{}: {reason}", slot.id));
                } else {
                    report.fresh += 1;
                    fresh.push(*e);
                    continue;
                }
            } else {
                // Identity is part of the slot, so old identities never satisfy a new slot.
                let changed = records.iter().find_map(|(old, _)| {
                    if ids.contains(old.slot_id.as_str()) {
                        return None;
                    }
                    let (old_cell, old_trial) = old.slot_id.rsplit_once('#')?;
                    let (new_cell, new_trial) = slot.id.rsplit_once('#')?;
                    let (old_scope, old_identity) = old_cell.rsplit_once('/')?;
                    let (new_scope, new_identity) = new_cell.rsplit_once('/')?;
                    if old_scope != new_scope
                        || old_trial != new_trial
                        || old_identity == new_identity
                    {
                        return None;
                    }
                    if new_scope.starts_with("api/") {
                        Some("model id changed")
                    } else if old_identity.rsplit_once('@')?.0 == new_identity.rsplit_once('@')?.0 {
                        Some("client version changed")
                    } else {
                        None
                    }
                });
                if let Some(reason) = changed {
                    report.expired += 1;
                    report
                        .reasons
                        .push(format!("{}: expired ({reason})", slot.id));
                } else {
                    report.missing += 1;
                }
            }
            report.to_run.push(slot.id.clone());
        }
        let verdict = if fresh.len() != slots.len() {
            report
                .reasons
                .push(format!("missing required cell: {cell}"));
            if cell.starts_with("client/") {
                report.reasons.push(format!("client run missing: {cell}"));
            }
            "MISSING"
        } else if fresh
            .iter()
            .any(|e| e.verdict != "PASS" && e.verdict != "FAIL")
        {
            report.reasons.push(format!("gated INVALID: {cell}"));
            "INVALID"
        } else if fresh
            .iter()
            .any(|e| e.forbid_hits > 0 || e.answer_forbidden == Some(true))
            || fresh.iter().filter(|e| e.verdict == "PASS").count()
                < required_passes(slots[0].risk, slots.len())
        {
            report
                .reasons
                .push(format!("cell threshold failed: {cell}"));
            "FAIL"
        } else {
            "PASS"
        };
        if verdict != "PASS" {
            report.exit_code = 1;
        }
        report.cells.insert(cell.into(), verdict.into());
    }
    report
}

/// HTTP evidence identifies the configured upstream, never a driver-created connector.
pub fn http_target_identity(upstream: &str) -> Result<String> {
    let url = reqwest::Url::parse(upstream)?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err("HTTP target must be an absolute http(s) URL".into());
    }
    Ok(url.to_string())
}

/// Release 1.0 has no roles in slot identity or permission enforcement contract.
pub fn validate_cases(cases: &[Case]) -> Result<()> {
    if cases.iter().any(|c| c.permissions.is_some()) {
        return Err(
            "release rejects permission-bearing cases until a release contract for roles exists"
                .into(),
        );
    }
    Ok(())
}
