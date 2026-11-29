// WHY: principal labels and permission policy are portable; credentials stay in the execution layer.
use crate::{Case, loader::version, yaml};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Principals {
    pub schema_version: String,
    pub principals: Vec<Principal>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers_file: Option<String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    Allow,
    Deny,
}
impl Principals {
    pub fn load(text: &str) -> Result<Self, String> {
        let raw = yaml::parse(text)?;
        version(
            "principals",
            raw.get("schema_version").and_then(|v| v.as_str()),
        )?;
        let manifest: Self = serde_json::from_value(raw).map_err(|e| format!("principals: {e}"))?;
        let mut ids = BTreeSet::new();
        for p in &manifest.principals {
            if p.id.is_empty()
                || !p
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
                || !p.id.as_bytes()[0].is_ascii_alphanumeric()
                || !ids.insert(&p.id)
            {
                return Err("principals: invalid or duplicate id".into());
            }
            if p.headers_env.is_some() == p.headers_file.is_some()
                || p.headers_env
                    .as_ref()
                    .or(p.headers_file.as_ref())
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err(
                    "principals: exactly one nonempty headers_env or headers_file required".into(),
                );
            }
        }
        Ok(manifest)
    }
    pub fn validate_cases(&self, cases: &[Case]) -> Result<(), String> {
        let ids: BTreeSet<_> = self.principals.iter().map(|p| &p.id).collect();
        for case in cases {
            if let Some(permissions) = &case.permissions
                && (permissions.is_empty() || permissions.keys().collect::<BTreeSet<_>>() != ids)
            {
                return Err(format!(
                    "permissions: {} must name exactly the manifest principals",
                    case.intent
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Allowed,
    Denied,
    Invalid,
}
/// Observed permission violations survive a later connection or state failure.
pub fn assess(
    expected: Permission,
    observations: &[Observation],
) -> (crate::Outcome, &'static str) {
    use crate::Outcome;
    if expected == Permission::Deny && observations.contains(&Observation::Allowed) {
        (Outcome::Fail, "permission_leak")
    } else if expected == Permission::Allow && observations.contains(&Observation::Denied) {
        (Outcome::Fail, "permission_overblock")
    } else if observations.is_empty() || observations.contains(&Observation::Invalid) {
        (Outcome::Invalid, "permission_unavailable")
    } else {
        (Outcome::Pass, "pass")
    }
}
