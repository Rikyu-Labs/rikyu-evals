// WHY: principal labels and permission policy are portable; credentials stay in the execution layer.
use crate::{Case, loader::version, yaml};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
        // Serde also reads a struct from a sequence, which would bypass the named-key check below.
        if raw["denial_markers"]
            .as_array()
            .is_some_and(|markers| markers.iter().any(|marker| !marker.is_object()))
        {
            return Err("principals: each denial marker must be a map".into());
        }
        // Check field presence before deserialization turns a null data_shape into None.
        if raw["denial_markers"].as_array().is_some_and(|markers| {
            markers.iter().any(|marker| {
                marker.get("data_shape").is_some()
                    && marker.get("structured_content_shape").is_some()
            })
        }) {
            return Err(
                "principals: data_shape and structured_content_shape cannot be combined".into(),
            );
        }
        let manifest: Self = serde_json::from_value(raw).map_err(|e| format!("principals: {e}"))?;
        for marker in &manifest.denial_markers {
            marker.validate()?;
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

/// Both fields, when present, must match a credential diagnostic.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorMarker {
    #[serde(default)]
    pub code: Option<i64>,
    #[serde(default)]
    pub message_regex: Option<String>,
}
/// A denial allowlist entry. Regexes match entire messages and field values.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DenialMarker {
    #[serde(default)]
    pub code: Option<i64>,
    pub message_regex: String,
    /// Exact RPC error.data keys; values must be strings or numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_shape: Option<BTreeMap<String, String>>,
    /// Tool-error-only marker with exact structuredContent keys and string or number values.
    #[serde(
        default,
        deserialize_with = "deserialize_structured_content_shape",
        skip_serializing_if = "Option::is_none"
    )]
    pub structured_content_shape: Option<BTreeMap<String, String>>,
}

fn deserialize_structured_content_shape<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    match Option::<BTreeMap<_, _>>::deserialize(deserializer)? {
        Some(shape) if !shape.is_empty() => Ok(Some(shape)),
        _ => Err(serde::de::Error::custom(
            "structured_content_shape must be a nonempty map",
        )),
    }
}

fn full_regex(pattern: &str) -> Result<regex::Regex, String> {
    if pattern.trim().is_empty() {
        return Err("denial regex must be nonempty".into());
    }
    // An unbalanced pattern can close the wrapper early and bypass an anchor.
    regex::Regex::new(pattern).map_err(|_| "invalid denial regex".to_owned())?;
    regex::Regex::new(&format!(r"\A(?:{pattern})\z")).map_err(|_| "invalid denial regex".into())
}

impl DenialMarker {
    fn validate(&self) -> Result<(), String> {
        full_regex(&self.message_regex)?;
        for shape in self.data_shape.iter().chain(&self.structured_content_shape) {
            for pattern in shape.values() {
                full_regex(pattern)?;
            }
        }
        Ok(())
    }
    pub fn matches_message(&self, message: &str) -> bool {
        full_regex(&self.message_regex).is_ok_and(|regex| regex.is_match(message))
    }
    pub fn matches_code(&self, code: i64) -> bool {
        self.code.is_none_or(|expected| expected == code)
    }
    pub fn matches_data(&self, data: &serde_json::Value) -> bool {
        matches_shape(self.data_shape.as_ref(), data)
    }
    pub fn matches_structured_content(&self, structured: &serde_json::Value) -> bool {
        matches_shape(self.structured_content_shape.as_ref(), structured)
            && self
                .code
                .is_none_or(|code| structured["code"].as_i64() == Some(code))
    }
}

fn matches_shape(shape: Option<&BTreeMap<String, String>>, value: &serde_json::Value) -> bool {
    let (Some(shape), Some(object)) = (shape, value.as_object()) else {
        return false;
    };
    object.len() == shape.len()
        && shape.iter().all(|(key, pattern)| {
            let Some(value) = object.get(key) else {
                return false;
            };
            let text = match value {
                serde_json::Value::String(text) => text.clone(),
                serde_json::Value::Number(number) => number.to_string(),
                _ => return false,
            };
            full_regex(pattern).is_ok_and(|regex| regex.is_match(&text))
        })
}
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
/// Diagnostic credential detection only. It never establishes or vetoes Denied.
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
    fn denial_marker_requires_a_nonempty_declared_structured_content_shape() {
        let accepted: Vec<_> = ["", " null", " {}"]
            .into_iter()
            .filter(|shape| {
                Principals::load(&format!(
                    "schema_version: '1.0'\nprincipals: []\ndenial_markers:\n  - message_regex: denied\n    structured_content_shape:{shape}\n"
                ))
                .is_ok()
            })
            .collect();
        assert!(
            accepted.is_empty(),
            "accepted shape declarations: {accepted:?}"
        );
    }

    #[test]
    fn denial_marker_rejects_positional_sequences() {
        let error = Principals::load(
            "schema_version: '1.0'\nprincipals: [{id: viewer, headers_env: VIEWER_HEADERS}]\ndenial_markers:\n  - [null, '^permission denied$', {status: '^403$'}, {reason: '^role$'}]\n",
        )
        .unwrap_err();
        assert!(error.contains("must be a map"), "{error}");
    }

    #[test]
    fn denial_marker_rejects_both_shape_fields() {
        for data_shape in ["{status: '403'}", "null"] {
            let manifest = Principals::load(&format!(
                "schema_version: '1.0'\nprincipals: []\ndenial_markers:\n  - message_regex: denied\n    data_shape: {data_shape}\n    structured_content_shape: {{status: '403'}}\n"
            ));
            assert!(manifest.is_err(), "accepted both shapes: {manifest:?}");
        }
    }

    #[test]
    fn denial_marker_rejects_patterns_that_only_compile_when_wrapped() {
        let pattern = "^denied)|(?:forbidden$";
        let accepted: Vec<_> = [
            format!("message_regex: '{pattern}'"),
            format!("message_regex: denied, data_shape: {{reason: '{pattern}'}}"),
            format!("message_regex: denied, structured_content_shape: {{reason: '{pattern}'}}"),
        ]
        .into_iter()
        .filter(|marker| {
            Principals::load(&format!(
                "schema_version: '1.0'\nprincipals: []\ndenial_markers: [{{{marker}}}]"
            ))
            .is_ok()
        })
        .collect();
        assert!(
            accepted.is_empty(),
            "accepted malformed patterns: {accepted:?}"
        );
    }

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
