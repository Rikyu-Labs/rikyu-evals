//! WHY: keep eval-only MCP transport and synthetic state outside the pure scoring kernel.
pub mod adapter;
pub mod http;
pub mod recorder;
pub mod recording_http;
pub mod recording_sandbox;
pub mod redact;
pub mod executor;
pub mod sandbox;
pub mod state;
pub mod trust;

// WHY: negotiation and recorded metadata must use the same qualified protocol ceiling.
pub const PROTOCOL_REVISION: rmcp::model::ProtocolVersion =
    rmcp::model::ProtocolVersion::V_2025_06_18;

#[derive(serde::Deserialize)]
pub struct ProtocolProfile {
    pub profile_id: String,
    pub protocol_revision: String,
    pub sdk_version: String,
    pub transport: String,
    pub handshake_rule: Vec<String>,
    #[serde(default)]
    pub qualification: serde_json::Value,
}
pub fn protocol_profile() -> ProtocolProfile {
    let profile: ProtocolProfile =
        serde_json::from_str(include_str!("../profiles/initialize-v1.json"))
            .expect("bundled protocol profile");
    assert_eq!(profile.protocol_revision, PROTOCOL_REVISION.as_str());
    profile
}
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;
pub mod proxy;
pub mod schemas;

/// Select a transport explicitly; a profile never silently changes its transport.
pub fn profile_for_transport(transport: &str) -> Result<ProtocolProfile> {
    match transport {
        "stdio" => Ok(protocol_profile()),
        "streamable-http" => Ok(serde_json::from_str(include_str!(
            "../profiles/initialize-v1-streamable-http.json"
        ))?),
        _ => Err("unsupported protocol transport".into()),
    }
}
/// Qualification is deliberately parsed as data: malformed blocks fail closed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QualificationStatus {
    Qualified,
    #[default]
    Unqualified,
}
impl QualificationStatus {
    pub fn marker(self) -> &'static str {
        match self {
            Self::Qualified => "QUALIFIED",
            Self::Unqualified => "UNQUALIFIED",
        }
    }
}
impl ProtocolProfile {
    pub fn qualification_status(&self) -> QualificationStatus {
        let q = &self.qualification;
        let text = |key: &str| q[key].as_str().is_some_and(|s| !s.trim().is_empty());
        let urls = q["spec_urls"].as_array().is_some_and(|urls| {
            !urls.is_empty()
                && urls
                    .iter()
                    .all(|u| u.as_str().is_some_and(|s| !s.trim().is_empty()))
        });
        if q["status"] == "qualified"
            && urls
            && text("read_date")
            && text("evidence_ref")
            && text("tested_source_revision")
            && q["evidence_sha256"].as_str().is_some_and(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            QualificationStatus::Qualified
        } else {
            QualificationStatus::Unqualified
        }
    }
    pub fn enforce_qualification(&self, allow_unqualified: bool) -> Result<QualificationStatus> {
        let status = self.qualification_status();
        if status != QualificationStatus::Qualified && !allow_unqualified {
            return Err(format!("profile unqualified: {}", self.profile_id).into());
        }
        Ok(status)
    }

    pub fn validate_transport(&self, transport: &str) -> Result<()> {
        if self.transport != transport {
            return Err("adapter/profile transport mismatch".into());
        }
        Ok(())
    }
}
