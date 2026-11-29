// WHY: principal labels and permission policy are portable; credentials stay in the execution layer.
use crate::{Case, loader::version, yaml};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Principals {
    pub schema_version: String,
    pub principals: Vec<Principal>,
    #[serde(default)]
    pub denial_markers: Vec<DenialMarker>,
    #[serde(default)]
    pub credential_markers: Vec<CredentialMarker>,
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
        for marker in &manifest.denial_markers {
            marker.validate("denial")?;
        }
        for marker in &manifest.credential_markers {
            marker.validate("credential")?;
        }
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

/// Both fields, when present, must match an MCP/tool error.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorMarker {
    #[serde(default)]
    pub code: Option<i64>,
    #[serde(default)]
    pub message_regex: Option<String>,
}
pub type DenialMarker = ErrorMarker;
pub type CredentialMarker = ErrorMarker;

impl ErrorMarker {
    fn validate(&self, kind: &str) -> Result<(), String> {
        if self.code.is_none() && self.message_regex.is_none() {
            return Err(format!("{kind} marker requires code and/or message_regex"));
        }
        if let Some(pattern) = &self.message_regex {
            if pattern.trim().is_empty() {
                return Err(format!("{kind} marker message_regex must be nonempty"));
            }
            regex::Regex::new(pattern)
                .map_err(|_| format!("invalid {kind} marker message_regex"))?;
        }
        Ok(())
    }
    fn matches(&self, code: Option<i64>, message: &str) -> bool {
        self.validate("error").is_ok()
            && self.code.is_none_or(|c| Some(c) == code)
            && self
                .message_regex
                .as_ref()
                .is_none_or(|p| regex::Regex::new(p).unwrap().is_match(message))
    }
}
/// Authentication markers override configured denials. Unknown failures remain invalid.
pub fn confirmed_denial(
    markers: &[DenialMarker],
    credential_markers: &[CredentialMarker],
    code: Option<i64>,
    message: &str,
) -> bool {
    if authentication_error(credential_markers, code, message) {
        return false;
    }
    markers.iter().any(|m| m.matches(code, message))
}

/// Substring-style defaults are deliberately conservative, including inside longer words.
/// The adapter checks every candidate with this guard before accepting any denial.
pub fn authentication_error(
    markers: &[CredentialMarker],
    code: Option<i64>,
    message: &str,
) -> bool {
    let auth = regex::Regex::new(concat!(
        r"(?i)(?:tokens?|bearer|credentials?|authenticat\w*|unauthenticated|not[ _-]+authenticated|",
        r"unauthori[sz]ed|expired|(?:invalid|api)[ _-]+keys?|",
        r"sessions?[ _-]+expired|login[ _-]+required|401)|",
        r"(?:expired|invalid|missing|revoked)[ _-]*(?:credentials?|tokens?|sessions?|jwt|api[ _-]*keys?|auth(?:entication|orization)?)|",
        r"(?:credentials?|tokens?|sessions?|jwt|api[ _-]*keys?|auth(?:entication|orization)?).{0,32}(?:expired|invalid|missing|revoked)",
    )).unwrap();
    code == Some(401) || auth.is_match(message) || markers.iter().any(|m| m.matches(code, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_credential_terms_are_case_insensitive_substrings() {
        for message in [
            "token",
            "tokens",
            "bearer",
            "credential",
            "credentials",
            "authenticate",
            "authenticating",
            "authentication",
            "authenticated",
            "unauthenticated",
            "unauthorized",
            "unauthorised",
            "expired",
            "invalid key",
            "api key",
            "session expired",
            "login required",
            "invalid_token",
            "not_authenticated",
            "missing session",
            "revoked JWT",
            "permission denied: invalid access token",
            "permission denied: expired bearer token",
            "tokenize",
            "bearers",
            "credentialing",
            "reauthenticate",
            "unexpired",
            "api keyboard",
            "invalid keyboard",
            "1401",
            "4010",
        ] {
            assert!(authentication_error(&[], None, message), "{message}");
            assert!(
                authentication_error(&[], None, &message.to_uppercase()),
                "{message}"
            );
        }
        for message in [
            "permission denied",
            "login requirement",
            "business validation failed",
            "identity stale",
        ] {
            assert!(!authentication_error(&[], None, message), "{message}");
        }
    }
}
