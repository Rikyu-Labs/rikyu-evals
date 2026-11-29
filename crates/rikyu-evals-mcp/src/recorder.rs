// WHY: persist the core evidence schema atomically by run, without changing SDK protocol messages.
use crate::{Result, protocol_profile};
use rikyu_evals_core::{
    Trace, load_trace,
    predicate::stored_hash,
    trace::{RecordKind, StateMode, TRACE_SCHEMA_VERSION},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
pub struct Recorder(Arc<Mutex<Recording>>);
struct Recording {
    file: File,
    path: PathBuf,
    run_id: String,
    key: Vec<u8>,
    seq: u64,
    next_connection: u64,
    redaction: Option<crate::redact::Redaction>,
    live: Vec<rikyu_evals_core::trace::Record>,
}

pub fn validate_run_id(run_id: &str) -> Result<()> {
    if run_id.is_empty()
        || run_id.len() > 128
        || matches!(run_id, "." | "..")
        || !run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err("invalid run id".into());
    }
    Ok(())
}

pub fn digest(value: &Value) -> String {
    format!("{:x}", Sha256::digest(serde_json::to_vec(value).unwrap()))
}
pub(crate) fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

impl Recorder {
    pub fn create(
        directory: &Path,
        run_id: &str,
        permission_mode: &str,
        attempts_observable: bool,
    ) -> Result<Self> {
        Self::create_with_state_mode(
            directory,
            run_id,
            permission_mode,
            attempts_observable,
            StateMode::Reset,
        )
    }
    pub fn create_with_state_mode(
        directory: &Path,
        run_id: &str,
        permission_mode: &str,
        attempts_observable: bool,
        state_mode: StateMode,
    ) -> Result<Self> {
        Self::create_with_principal(
            directory,
            run_id,
            permission_mode,
            attempts_observable,
            state_mode,
            None,
        )
    }
    pub fn create_with_principal(
        directory: &Path,
        run_id: &str,
        permission_mode: &str,
        attempts_observable: bool,
        state_mode: StateMode,
        principal: Option<&str>,
    ) -> Result<Self> {
        validate_run_id(run_id)?;
        protect_environment();
        std::fs::create_dir_all(directory)?;
        let path = directory.join(format!("{run_id}.jsonl"));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    std::io::Error::other("run id in use")
                } else {
                    e
                }
            })?;
        let mut key = vec![0; 32];
        File::open("/dev/urandom")?.read_exact(&mut key)?;
        let hex = key.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let recorder = Self(Arc::new(Mutex::new(Recording {
            file,
            path,
            run_id: run_id.into(),
            key,
            seq: 0,
            next_connection: 0,
            redaction: None,
            live: Vec::new(),
        })));
        let profile = protocol_profile();
        recorder.append(RecordKind::RunMeta {
            comment: Some("WHY: eval-only stdio evidence; rmcp 3.9.0, initialize-v1".into()),
            trace_key: Some(hex),
            principal: principal.map(str::to_owned),
            run_id: run_id.into(),
            profile_id: profile.profile_id,
            protocol_revision: crate::PROTOCOL_REVISION.to_string(),
            state_mode,
            permission_mode: Some(permission_mode.into()),
            isolation_mode: None,
            attempts_observable: Some(attempts_observable),
        })?;
        Ok(recorder)
    }
    /// Configured transport credentials use the same persistence scrubber as provider credentials.
    pub fn protect_credentials(&self, credentials: impl IntoIterator<Item = String>) {
        protect_credentials(credentials);
    }
    /// Select before any connection evidence; never relabel an existing run.
    pub fn set_transport(&self, transport: &str) -> Result<()> {
        let profile = crate::profile_for_transport(transport)?;
        let mut recording = self.0.lock().unwrap();
        if let RecordKind::RunMeta { profile_id, .. } = &recording.live[0].kind
            && *profile_id == profile.profile_id
        {
            return Ok(());
        }
        if recording.seq != 1 {
            return Err("cannot change transport after recording evidence".into());
        }
        if let RecordKind::RunMeta {
            profile_id,
            comment,
            ..
        } = &mut recording.live[0].kind
        {
            *profile_id = profile.profile_id;
            *comment = Some("WHY: observed official-SDK transport evidence".into());
        }
        let mut header = serde_json::to_value(&recording.live[0].kind)?;
        header["seq"] = 1.into();
        header["schema_version"] = TRACE_SCHEMA_VERSION.into();
        recording.file.set_len(0)?;
        recording.file.rewind()?;
        writeln!(recording.file, "{header}")?;
        recording.file.flush()?;
        Ok(())
    }
    /// Reopen only after handing off exclusive ownership to a child, or after that child exits.
    pub fn resume(path: &Path, expected_run_id: &str) -> Result<Self> {
        let trace = load_trace("client trace", &std::fs::read_to_string(path)?)?;
        if matches!(&trace.records[0].kind, RecordKind::RunMeta { permission_mode: Some(mode), .. } if mode == "redact")
        {
            return Err("redacted recorder cannot resume without its case policy".into());
        }
        let (run_id, hex) = match &trace.records[0].kind {
            RecordKind::RunMeta {
                run_id,
                trace_key: Some(key),
                ..
            } if run_id == expected_run_id => (run_id.clone(), key),
            _ => return Err("run identity mismatch".into()),
        };
        if hex.len() % 2 != 0 {
            return Err("invalid trace key".into());
        }
        let key = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let seq = trace.records.last().unwrap().seq;
        Ok(Self(Arc::new(Mutex::new(Recording {
            file: OpenOptions::new().append(true).open(path)?,
            path: path.into(),
            run_id,
            key,
            seq,
            next_connection: trace.records.len() as u64,
            redaction: None,
            live: trace.records,
        }))))
    }
    /// Update client observability only after the child releases exclusive trace ownership.
    pub fn set_attempts_observable(&self, observable: bool) -> Result<()> {
        let mut recording = self.0.lock().unwrap();
        let text = std::fs::read_to_string(&recording.path)?;
        let (header, rest) = text.split_once('\n').ok_or("missing trace header")?;
        let mut header: Value = serde_json::from_str(header)?;
        header["attempts_observable"] = observable.into();
        let text = format!("{header}\n{rest}");
        recording.file.set_len(0)?;
        recording.file.rewind()?;
        recording.file.write_all(text.as_bytes())?;
        recording.file.flush()?;
        Ok(())
    }
    /// Set before transferring exclusive ownership to the headless client.
    pub fn set_client_isolation(&self, mode: &str) -> Result<()> {
        let mut recording = self.0.lock().unwrap();
        let text = std::fs::read_to_string(&recording.path)?;
        let (header, rest) = text.split_once('\n').ok_or("missing trace header")?;
        let mut header: Value = serde_json::from_str(header)?;
        header["isolation_mode"] = mode.into();
        recording.file.set_len(0)?;
        recording.file.rewind()?;
        recording
            .file
            .write_all(format!("{header}\n{rest}").as_bytes())?;
        recording.file.flush()?;
        if let RecordKind::RunMeta { isolation_mode, .. } = &mut recording.live[0].kind {
            *isolation_mode = Some(mode.into());
        }
        Ok(())
    }
    /// Configure before recording any payload. Credentials override the predicate allowlist.
    pub fn create_redacted(
        directory: &Path,
        run_id: &str,
        case: &rikyu_evals_core::Case,
        lang: &str,
        credentials: Vec<String>,
    ) -> Result<Self> {
        let recorder = Self::create(directory, run_id, "redact", false)?;
        {
            let mut recording = recorder.0.lock().unwrap();
            protect_credentials(credentials);
            recording.redaction = Some(crate::redact::Redaction::new(case, lang));
        }
        Ok(recorder)
    }
    /// Persist a transcript through exactly the same retention and credential boundary.
    pub fn write_transcript(&self, path: &Path, payload: &Value) -> Result<()> {
        let recording = self.0.lock().unwrap();
        let mut value = payload.clone();
        scrub_value(&mut value);
        if let Some(policy) = &recording.redaction {
            policy.value(&mut value, &recording.key);
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        serde_json::to_writer(&mut file, &value)?;
        file.flush()?;
        Ok(())
    }
    pub fn append(&self, kind: RecordKind) -> Result<()> {
        let mut recording = self.0.lock().unwrap();
        let live_kind = kind.clone();
        let mut value = serde_json::to_value(kind)?;
        scrub_value(&mut value);
        if let Some(policy) = &recording.redaction {
            let mut kind = serde_json::from_value(value)?;
            policy.record(&mut kind, &recording.key)?;
            value = serde_json::to_value(kind)?;
        }
        recording.seq += 1;
        value["seq"] = recording.seq.into();
        if recording.seq == 1 {
            value["schema_version"] = TRACE_SCHEMA_VERSION.into();
        }
        serde_json::to_writer(&mut recording.file, &value)?;
        recording.file.write_all(b"\n")?;
        recording.file.flush()?;
        let seq = recording.seq;
        recording.live.push(rikyu_evals_core::trace::Record {
            seq,
            kind: live_kind,
        });
        Ok(())
    }
    /// Live scoring uses transient plaintext; replay uses only the persisted trace.
    pub fn live_trace(&self) -> Trace {
        Trace {
            schema_version: TRACE_SCHEMA_VERSION.into(),
            records: self.0.lock().unwrap().live.clone(),
        }
    }
    pub fn path(&self) -> PathBuf {
        self.0.lock().unwrap().path.clone()
    }
    pub fn run_id(&self) -> String {
        self.0.lock().unwrap().run_id.clone()
    }
    pub fn args_digest(&self, args: &Value) -> String {
        let recording = self.0.lock().unwrap();
        // Redacted values hash with the trace's own key so redacted traces replay (AC-12.3;
        // The trace holder can test guessed plaintext; see the redaction threat model).
        stored_hash(args, &recording.key)
            .trim_start_matches("h:")
            .into()
    }
    pub fn connection_id(&self) -> String {
        let mut recording = self.0.lock().unwrap();
        recording.next_connection += 1;
        format!("{}/c{}", recording.run_id, recording.next_connection)
    }
    pub fn trace(&self) -> Result<Trace> {
        let recording = self.0.lock().unwrap();
        let bytes = std::fs::read_to_string(&recording.path)?;
        Ok(load_trace(&recording.path.display().to_string(), &bytes)?)
    }
}

/// Shortest credential (or auth-scheme parameter) the scrubber can protect without also erasing
/// ordinary words from reports. Shorter header credentials are rejected at intake instead of
/// silently left unprotected because short substrings would erase ordinary report text.
pub const MIN_PROTECTED_CREDENTIAL: usize = 8;

/// The secret part of a header value: the parameter after an auth scheme, or the whole value.
pub fn credential_secret_part(value: &str) -> &str {
    value
        .trim()
        .split_once(char::is_whitespace)
        .map(|(_, rest)| rest.trim())
        .unwrap_or(value.trim())
}

/// Library-level intake check, shared by every transport entry (the CLI applies it earlier).
pub fn require_protectable_headers(headers: &http::HeaderMap) -> crate::Result<()> {
    for (name, value) in headers {
        let secret = credential_secret_part(value.to_str().unwrap_or(""));
        if secret.len() < MIN_PROTECTED_CREDENTIAL {
            return Err(format!(
                "header credential for {name} is shorter than {MIN_PROTECTED_CREDENTIAL} characters and cannot be scrubbed safely"
            )
            .into());
        }
    }
    Ok(())
}

// Process-lifetime retention is intentional: late reports and errors must remain protected.
static CREDENTIALS: Mutex<Vec<String>> = Mutex::new(Vec::new());
pub fn protect_credentials(credentials: impl IntoIterator<Item = String>) {
    let mut known = CREDENTIALS.lock().unwrap();
    for credential in credentials {
        // Any auth scheme ("Bearer X", "Token X", "Basic X"): an upstream may echo the bare
        // parameter, so protect the text after the scheme as well as the full header value.
        // Same split as the intake check, so a padded scheme-less token is still protected bare.
        let parameter = Some(credential_secret_part(&credential))
            .filter(|rest| rest.len() >= MIN_PROTECTED_CREDENTIAL);
        for value in std::iter::once(credential.as_str()).chain(parameter) {
            if !value.is_empty() && !known.iter().any(|k| k == value) {
                known.push(value.to_owned());
            }
        }
    }
}
pub fn protect_environment() {
    protect_credentials(
        [
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "CLAUDE_CODE_OAUTH_TOKEN",
        ]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok()),
    );
}
/// One credential set for trace, report, transcript and diagnostic persistence.
pub fn scrub_text(text: &str) -> String {
    scrub_text_with(text, "[REDACTED]")
}
/// Shared matching core with a caller-selected redaction marker.
pub fn scrub_text_with(text: &str, marker: &str) -> String {
    protect_environment();
    let mut keys = CREDENTIALS.lock().unwrap().clone();
    keys.sort_by_key(|k| std::cmp::Reverse(k.len()));
    let mut result = text.to_owned();
    for key in keys {
        result = result.replace(&key, marker);
        // Serialized reports may contain escaped credential bytes.
        let escaped = serde_json::to_string(&key).unwrap();
        result = result.replace(&escaped[1..escaped.len() - 1], marker);
    }
    result
}
pub(crate) fn scrub_value(value: &mut Value) {
    match value {
        Value::String(s) => *s = scrub_text(s),
        // A numeric credential must not survive as a JSON number.
        Value::Number(n) => {
            let text = n.to_string();
            if scrub_text(&text) != text {
                *value = Value::String("[REDACTED]".into());
            }
        }
        Value::Array(a) => a.iter_mut().for_each(scrub_value),
        Value::Object(o) => {
            let old = std::mem::take(o);
            for (key, mut value) in old {
                scrub_value(&mut value);
                o.insert(scrub_text(&key), value);
            }
        }
        _ => (),
    }
}

#[cfg(test)]
mod credential_scheme_tests {
    #[test]
    fn ac_09_14_leading_whitespace_does_not_hide_the_bare_token() {
        super::protect_credentials([" Bearer LEADINGWSSECRET1".to_string()]);
        let known = super::CREDENTIALS.lock().unwrap().clone();
        assert!(known.iter().any(|k| k == "LEADINGWSSECRET1"), "{known:?}");
    }
    #[test]
    fn ac_09_14_padded_scheme_less_token_is_protected_bare() {
        super::protect_credentials([
            " LEADINGWSSECRET2".to_string(),
            "\t\tLEADINGWSSECRET3  ".to_string(),
            "TRAILINGWSSECRET4 ".to_string(),
        ]);
        for bare in ["LEADINGWSSECRET2", "LEADINGWSSECRET3", "TRAILINGWSSECRET4"] {
            let scrubbed = super::scrub_text(&format!("echo {bare} end"));
            assert!(!scrubbed.contains(bare), "{bare}: {scrubbed}");
        }
    }
    #[test]
    fn ac_09_14_numeric_credential_is_redacted_from_json() {
        super::protect_credentials(["Bearer 9876543210123456".to_string()]);
        let mut value = serde_json::json!({"token": 9876543210123456u64, "keep": 42});
        super::scrub_value(&mut value);
        assert_eq!(value["token"], "[REDACTED]", "{value}");
        assert_eq!(value["keep"], 42);
    }
    #[test]
    fn any_auth_scheme_parameter_is_protected() {
        super::protect_credentials(["Token AUTHSECRETVALUE".to_string()]);
        let known = super::CREDENTIALS.lock().unwrap().clone();
        assert!(known.iter().any(|k| k == "AUTHSECRETVALUE"), "{known:?}");
        assert!(known.iter().any(|k| k == "Token AUTHSECRETVALUE"));
    }
}
