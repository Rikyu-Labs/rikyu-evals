// WHY: validate recorded evidence strictly while normalizing MCP result values without domain assumptions.
use crate::schema::{Snapshot, StateFailure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const TRACE_SCHEMA_VERSION: &str = "1.4";

/// The loader supplies reset for missing markers only in trace schemas before 1.2.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StateMode {
    #[default]
    Reset,
    Observe,
    None,
}

#[derive(Debug, Clone)]
pub struct Trace {
    pub schema_version: String,
    pub records: Vec<Record>,
}
#[derive(Debug, Clone)]
pub struct Record {
    pub seq: u64,
    pub kind: RecordKind,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecordKind {
    RunMeta {
        #[serde(rename = "_comment", default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trace_key: Option<String>,
        principal: Option<String>,
        run_id: String,
        profile_id: String,
        protocol_revision: String,
        state_mode: StateMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        permission_mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        isolation_mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempts_observable: Option<bool>,
    },
    Handshake {
        connection_id: String,
        client_name: String,
        client_version: String,
        requested_version: String,
        negotiated_version: String,
        server_name: String,
        server_version: String,
        capability_keys: Vec<String>,
        initialized_seen: bool,
        t_request: u64,
        t_result: u64,
    },
    ToolsList {
        trial_id: String,
        connection_id: String,
        tools: Vec<String>,
        digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_digest: Option<String>,
    },
    Call {
        trial_id: String,
        step_key: String,
        tool: String,
        args: Value,
        attempt: u64,
        connection_id: String,
        args_digest: String,
    },
    Result {
        trial_id: String,
        step_key: String,
        attempt: u64,
        result: Value,
    },
    Event {
        trial_id: String,
        event: Value,
    },
    ClientAttempt {
        attempt_id: String,
        trial_id: String,
        tool: String,
        args: Value,
        args_digest: String,
        status: AttemptStatus,
        transcript_pos: u64,
    },
    FinalText {
        trial_id: String,
        text: String,
        #[serde(default)]
        clarification_evidence: Option<ClarificationEvidence>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        answer_evidence: Option<AnswerEvidence>,
    },
    StateSnapshot {
        trial_id: String,
        phase: Phase,
        snapshot: Snapshot,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_cursor: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failure: Option<StateFailure>,
    },
    ConnectionClosed {
        connection_id: String,
    },
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    Sent,
    Refused,
    Unknown,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Before,
    After,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClarificationEvidence {
    pub variant_lang: String,
    pub groups: Vec<GroupEvidence>,
}
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GroupEvidence {
    pub id: String,
    pub patterns: Vec<PatternEvidence>,
}
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PatternEvidence {
    pub pattern_digest: String,
    pub matched: bool,
}
#[derive(Debug, Clone, Serialize)]
pub struct NormalizedResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
    pub value: Value,
    pub form: ResultForm,
}
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResultForm {
    Structured,
    TextJson,
    Text,
}
pub fn normalize_result(raw: &Value) -> Result<NormalizedResult, String> {
    let obj = raw.as_object().ok_or("unreadable result")?;
    let error = match obj.get("isError") {
        None => false,
        Some(Value::Bool(b)) => *b,
        _ => return Err("unreadable result".into()),
    };
    let content = obj
        .get("content")
        .and_then(Value::as_array)
        .ok_or("unreadable result")?;
    // MCP content may be multimodal. Validate each block; text participates in fallback normalization.
    let mut texts = Vec::new();
    for block in content {
        let kind = block
            .get("type")
            .and_then(Value::as_str)
            .ok_or("unreadable result")?;
        match kind {
            "text" => texts.push(
                block
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or("unreadable result")?,
            ),
            "image" | "audio" => {
                if !block.get("data").is_some_and(Value::is_string)
                    || !block.get("mimeType").is_some_and(Value::is_string)
                {
                    return Err("unreadable result".into());
                }
            }
            "resource_link" => {
                if !block.get("uri").is_some_and(Value::is_string) {
                    return Err("unreadable result".into());
                }
            }
            "resource" => {
                if !block.get("resource").is_some_and(Value::is_object) {
                    return Err("unreadable result".into());
                }
            }
            _ => return Err("unreadable result".into()),
        }
    }
    let text = texts.join("\n");
    let (value, form) = if let Some(v) = obj.get("structuredContent") {
        (v.clone(), ResultForm::Structured)
    } else if let Ok(v) = serde_json::from_str(&text) {
        (v, ResultForm::TextJson)
    } else {
        (Value::String(text.clone()), ResultForm::Text)
    };
    Ok(NormalizedResult {
        ok: !error,
        error: error.then(|| json!({"message":text})),
        value,
        form,
    })
}
pub fn load_trace(file: &str, text: &str) -> Result<Trace, String> {
    let mut records = Vec::new();
    let mut found_version = None;
    let mut previous = None;
    for (line_no, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut raw: Value =
            serde_json::from_str(line).map_err(|e| format!("{file}: line {}: {e}", line_no + 1))?;
        let obj = raw
            .as_object_mut()
            .ok_or_else(|| format!("{file}: trace record must be an object"))?;
        if records.is_empty() || obj.contains_key("schema_version") {
            let v = obj.remove("schema_version");
            version(file, v.as_ref().and_then(Value::as_str))?;
            if records.is_empty() {
                found_version = v.and_then(|v| v.as_str().map(str::to_owned));
            }
        }
        let minor = found_version
            .as_deref()
            .and_then(|v| v.split_once('.'))
            .and_then(|(_, minor)| minor.parse::<u32>().ok())
            .unwrap_or_default();
        if obj.contains_key("answer_evidence") && minor < 3 {
            return Err(format!(
                "{file}: answer_evidence requires trace schema_version 1.3"
            ));
        }
        if obj.get("type").and_then(Value::as_str) == Some("run_meta") {
            if minor >= 4 {
                if !obj.contains_key("principal") {
                    return Err(format!(
                        "{file}: principal required from trace schema_version 1.4 (null for unlabelled runs)"
                    ));
                }
                if let Some(p) = obj.get("principal").filter(|p| !p.is_null()) {
                    let id = p
                        .as_str()
                        .ok_or("trace principal must be a label or null")?;
                    if id.is_empty()
                        || !id.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                        })
                        || !id.as_bytes()[0].is_ascii_alphanumeric()
                    {
                        return Err(format!("{file}: invalid principal label"));
                    }
                }
            } else if obj.contains_key("principal") {
                return Err(format!(
                    "{file}: principal requires trace schema_version 1.4"
                ));
            }
        }
        let seq = obj
            .remove("seq")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("{file}: seq must be an unsigned integer"))?;
        if previous.is_some_and(|p| p >= seq) {
            return Err(format!("{file}: seq must be strictly increasing"));
        }
        previous = Some(seq);
        // WHY: only legacy schemas may omit the marker; modern traces use the
        // same missing-field error as other required run_meta fields.
        if obj.get("type").and_then(Value::as_str) == Some("run_meta")
            && found_version
                .as_deref()
                .and_then(|v| v.split_once('.'))
                .and_then(|(_, minor)| minor.parse::<u32>().ok())
                .is_some_and(|minor| minor < 2)
        {
            obj.entry("state_mode").or_insert(json!("reset"));
        }
        let kind: RecordKind = serde_json::from_value(raw)
            .map_err(|e| format!("{file}: line {}: {e}", line_no + 1))?;
        if !records.is_empty() && matches!(kind, RecordKind::RunMeta { .. }) {
            return Err(format!("{file}: run_meta must appear exactly once"));
        }
        if let RecordKind::RunMeta {
            trace_key: Some(key),
            ..
        } = &kind
            && crate::predicate::decode_hex(key).is_none()
        {
            return Err(format!("{file}: trace_key must be nonempty hexadecimal"));
        }
        if records.is_empty() && !matches!(kind, RecordKind::RunMeta { .. }) {
            return Err(format!("{file}: first record must be run_meta"));
        }
        if let RecordKind::Call { attempt, args, .. }
        | RecordKind::ClientAttempt {
            transcript_pos: attempt,
            args,
            ..
        } = &kind
        {
            if matches!(kind, RecordKind::Call { .. }) && *attempt == 0 {
                return Err(format!("{file}: attempt must start at 1"));
            }
            if !args.is_object() {
                return Err(format!("{file}: args must be an object"));
            }
        }
        records.push(Record { seq, kind });
    }
    version(file, found_version.as_deref())?;
    Ok(Trace {
        schema_version: found_version.unwrap_or_default(),
        records,
    })
}
fn version(file: &str, found: Option<&str>) -> Result<(), String> {
    crate::loader::version_up_to(file, found, 4)
}
impl Trace {
    pub fn principal(&self) -> Option<&str> {
        self.records.iter().find_map(|r| match &r.kind {
            RecordKind::RunMeta { principal, .. } => principal.as_deref(),
            _ => None,
        })
    }
    pub fn validate_principal(&self, case: &crate::Case) -> Result<(), String> {
        if let Some(permissions) = &case.permissions {
            match self.principal() {
                Some(p) if permissions.contains_key(p) => (),
                _ => {
                    return Err(
                        "permission-bearing case requires matching principal evidence".into(),
                    );
                }
            }
        }
        Ok(())
    }

    pub fn state_mode(&self) -> StateMode {
        self.records
            .iter()
            .find_map(|r| match r.kind {
                RecordKind::RunMeta { state_mode, .. } => Some(state_mode),
                _ => None,
            })
            .unwrap_or_default()
    }
}
impl RecordKind {
    pub fn trial_id(&self) -> Option<&str> {
        match self {
            Self::ToolsList { trial_id, .. }
            | Self::Call { trial_id, .. }
            | Self::Result { trial_id, .. }
            | Self::Event { trial_id, .. }
            | Self::ClientAttempt { trial_id, .. }
            | Self::FinalText { trial_id, .. }
            | Self::StateSnapshot { trial_id, .. } => Some(trial_id),
            _ => None,
        }
    }
}

/// Pattern digests and booleans only: no answer text or matched substrings.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnswerEvidence {
    pub variant_lang: String,
    /// None means older evidence cannot establish whether the plaintext was blank.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_blank: Option<bool>,
    pub must_mention: Vec<GroupEvidence>,
    pub forbid: Vec<GroupEvidence>,
}
