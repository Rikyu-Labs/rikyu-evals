// WHY: expose a deliberately small offline authoring surface, never evaluation execution.
use crate::{
    Result,
    budget::Plan,
    operations::{self, Cases, Matrix},
    report::Report,
};
use rikyu_evals_core::{
    Case, FixtureFile, Ontology, coverage, load_case, load_fixtures, load_ontology,
};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt, model::*, service::RequestContext};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

pub const MAX_INPUT: usize = 256 * 1024;
pub const MAX_FRAME: usize = 512 * 1024;
pub const MAX_OUTPUT: usize = 128 * 1024;
const MAX_FILES: usize = 128;
const MAX_TOTAL: usize = 2 * 1024 * 1024;
const MAX_CELLS: usize = 256;
type SafeResult<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateArgs {
    yaml: String,
    ontology: Option<PathBuf>,
    fixtures: Option<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanArgs {
    cases: Option<PathBuf>,
    ontology: Option<PathBuf>,
    fixtures: Option<PathBuf>,
    #[serde(default)]
    model: Vec<String>,
    #[serde(default)]
    advisory_model: Vec<String>,
    #[serde(default = "default_trials")]
    trials: usize,
    #[serde(default = "default_turns")]
    max_turns: usize,
}
fn default_trials() -> usize {
    5
}
fn default_turns() -> usize {
    8
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LintArgs {
    path: PathBuf,
    ontology: Option<PathBuf>,
    fixtures: Option<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportArgs {
    path: PathBuf,
}

/// The root is a dedicated, operator-selected case/report workspace.
pub struct ReadOnlyServer {
    root: PathBuf,
    #[cfg(unix)]
    root_dir: std::fs::File,
}
impl ReadOnlyServer {
    pub fn new(root: &Path) -> Result<Self> {
        let root = root.canonicalize()?;
        let metadata = std::fs::symlink_metadata(&root)?;
        if !metadata.is_dir() {
            return Err("MCP root must be a directory".into());
        }
        Ok(Self {
            #[cfg(unix)]
            root_dir: open_root(&root, &metadata)?,
            root,
        })
    }
    fn resolve(&self, path: &Path) -> SafeResult<PathBuf> {
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("path traversal rejected");
        }
        let candidate = if path.is_absolute() {
            path.to_owned()
        } else {
            self.root.join(path)
        };
        if !candidate.starts_with(&self.root) {
            return Err("path outside root");
        }
        let relative = candidate
            .strip_prefix(&self.root)
            .map_err(|_| "path outside root")?;
        // Reject hidden/credential locations before touching file contents. Reject all symlinks,
        // including in-root aliases, to keep the policy simple and avoid credential aliases.
        let mut walk = self.root.clone();
        for part in relative.components() {
            if let Component::Normal(name) = part {
                let name = name.to_str().ok_or("non-UTF8 path rejected")?;
                check_component(name)?;
                walk.push(name);
                let metadata = std::fs::symlink_metadata(&walk).map_err(|_| "path unavailable")?;
                if metadata.file_type().is_symlink() {
                    return Err("symlink rejected");
                }
            }
        }
        let resolved = candidate.canonicalize().map_err(|_| "path unavailable")?;
        if !resolved.starts_with(&self.root) {
            return Err("path outside root");
        }
        // Filesystems can resolve Unicode/case aliases to different component spellings.
        check_resolved_components(&self.root, &resolved)?;
        Ok(resolved)
    }
    #[cfg(unix)]
    fn open_confined(&self, path: &Path) -> SafeResult<std::fs::File> {
        use rustix::fs::{Mode, OFlags, openat};
        let relative = path
            .strip_prefix(&self.root)
            .map_err(|_| "path outside root")?;
        let parts: Vec<_> = relative
            .components()
            .filter_map(|p| match p {
                Component::Normal(n) => Some(n),
                _ => None,
            })
            .collect();
        let mut dir = self.root_dir.try_clone().map_err(|_| "root unavailable")?;
        for (i, part) in parts.iter().enumerate() {
            let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
            if i + 1 < parts.len() {
                flags |= OFlags::DIRECTORY;
            }
            dir = openat(&dir, *part, flags, Mode::empty())
                .map(std::fs::File::from)
                .map_err(|_| "confined file unavailable")?;
        }
        Ok(dir)
    }
    #[cfg(not(unix))]
    fn open_confined(&self, _: &Path) -> SafeResult<std::fs::File> {
        // Fail closed until a handle-relative, reparse-point-safe implementation exists.
        Err("MCP file reads require Unix confinement")
    }
    fn read(&self, path: &Path, extension: &str, limit: usize) -> SafeResult<String> {
        let path = self.resolve(path)?;
        if path.extension().and_then(|s| s.to_str()) != Some(extension) {
            return Err("unsupported file type");
        }
        let file = self.open_confined(&path)?;
        let metadata = file.metadata().map_err(|_| "file unavailable")?;
        if !metadata.is_file() {
            return Err("regular file required");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() != 1 {
                return Err("hard-linked files rejected");
            }
        }
        if metadata.len() > limit as u64 {
            return Err("input size limit exceeded");
        }
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "file unreadable")?;
        if bytes.len() > limit {
            return Err("input size limit exceeded");
        }
        String::from_utf8(bytes).map_err(|_| "UTF8 required")
    }
    fn policy(
        &self,
        ontology: &Option<PathBuf>,
        fixtures: &Option<PathBuf>,
    ) -> SafeResult<(Ontology, FixtureFile)> {
        let o = match ontology {
            Some(p) => self.read(p, "yaml", MAX_INPUT)?,
            None => include_str!("../../../fixtures/ontology.yaml").into(),
        };
        let f = match fixtures {
            Some(p) => self.read(p, "yaml", MAX_INPUT)?,
            None => include_str!("../../../fixtures/fixtures.yaml").into(),
        };
        Ok((
            load_ontology("ontology", &o).map_err(|_| "invalid ontology")?,
            load_fixtures("fixtures", &f).map_err(|_| "invalid fixtures")?,
        ))
    }
    fn sources(&self, path: &Path) -> SafeResult<Vec<(String, String)>> {
        let path = self.resolve(path)?;
        if !path.is_dir() {
            return Err("case directory required");
        }
        let mut entries = Vec::new();
        // Bound directory enumeration too, rather than collecting an unbounded directory.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let directory = self.open_confined(&path)?;
            for entry in
                rustix::fs::Dir::read_from(&directory).map_err(|_| "directory unreadable")?
            {
                let entry = entry.map_err(|_| "directory unreadable")?;
                let name = entry.file_name().to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                if entries.len() >= MAX_FILES {
                    return Err("file count limit exceeded");
                }
                entries.push(path.join(std::ffi::OsStr::from_bytes(name)));
            }
        }
        #[cfg(not(unix))]
        return Err("MCP file reads require Unix confinement");
        entries.sort();
        let mut total = 0;
        let mut result = Vec::new();
        for path in entries {
            self.resolve(&path)?;
            if path.extension().and_then(|s| s.to_str()) != Some("yaml") {
                continue;
            }
            let text = self.read(&path, "yaml", MAX_INPUT)?;
            total += text.len();
            if total > MAX_TOTAL {
                return Err("total input size limit exceeded");
            }
            result.push((
                path.file_name().unwrap().to_string_lossy().into_owned(),
                text,
            ));
        }
        Ok(result)
    }
    fn cases(
        &self,
        path: &Option<PathBuf>,
        ontology: &Ontology,
        fixtures: &FixtureFile,
    ) -> SafeResult<Vec<Case>> {
        let source = if let Some(path) = path {
            self.sources(path)?
        } else {
            operations::bundled_sources()
        };
        operations::parse_cases(source, ontology, fixtures).map_err(|_| "invalid cases")
    }
    pub fn execute(&self, name: &str, args: Value) -> SafeResult<Value> {
        if serde_json::to_vec(&args)
            .map_err(|_| "invalid arguments")?
            .len()
            > MAX_FRAME / 2
        {
            return Err("input size limit exceeded");
        }
        let value = match name {
            "validate_case" => {
                let args: ValidateArgs = decode(args)?;
                if args.yaml.len() > MAX_INPUT {
                    return Err("input size limit exceeded");
                }
                let (ontology, fixtures) = self.policy(&args.ontology, &args.fixtures)?;
                match load_case("draft", &args.yaml, &ontology, &fixtures) {
                    Ok(case) => {
                        json!({"valid":true,"variants":case.variants.len(),"diagnostics":[]})
                    }
                    // Loader errors can contain arbitrary input. Never relay their prose.
                    Err(_) => json!({"valid":false,"diagnostics":[{"code":"invalid_case"}]}),
                }
            }
            "lint_cases" => {
                let args: LintArgs = decode(args)?;
                let (ontology, fixtures) = self.policy(&args.ontology, &args.fixtures)?;
                let source = self.sources(&args.path)?;
                let names = coverage::names_in_sources(
                    source
                        .iter()
                        .map(|(name, text)| (name.as_str(), text.as_str())),
                );
                let cases = operations::parse_cases(source, &ontology, &fixtures)
                    .map_err(|_| "invalid cases")?;
                let mut checks = coverage::lint(&cases, &ontology);
                checks.push(names);
                json!({"checks":checks.iter().map(|c| json!({"label":c.label,"examined":c.examined,"violations":c.errors.len()})).collect::<Vec<_>>()})
            }
            "plan_run" => {
                let args: PlanArgs = decode(args)?;
                let (ontology, fixtures) = self.policy(&args.ontology, &args.fixtures)?;
                let cases = self.cases(&args.cases, &ontology, &fixtures)?;
                if args.model.len() + args.advisory_model.len() > 32
                    || args
                        .model
                        .iter()
                        .chain(&args.advisory_model)
                        .any(|m| !safe_label(m))
                {
                    return Err("invalid model identifiers");
                }
                let matrix = Matrix {
                    cases: Cases {
                        cases: None,
                        ontology: None,
                        fixtures: None,
                    },
                    model: args.model,
                    advisory_model: args.advisory_model,
                    trials: args.trials,
                    max_turns: args.max_turns,
                };
                let models = operations::models(&matrix).map_err(|_| "invalid models")?;
                let plan = Plan::new(
                    cases.len(),
                    cases.iter().map(|c| c.variants.len()).sum(),
                    models.len(),
                    matrix.trials,
                    matrix.max_turns,
                )
                .map_err(|_| "invalid plan dimensions or overflow")?;
                let cells: usize = cases
                    .iter()
                    .map(|c| c.variants.len())
                    .sum::<usize>()
                    .checked_mul(models.len())
                    .ok_or("matrix size limit exceeded")?;
                if cells > MAX_CELLS {
                    return Err("matrix size limit exceeded");
                }
                let mut rows = Vec::new();
                for case in cases {
                    if !safe_label(&case.intent) {
                        return Err("invalid case identifier");
                    }
                    for variant in 0..case.variants.len() {
                        for model in &models {
                            rows.push(json!({"case":case.intent,"variant":variant,"model":model.name(),"gated":model.gated,"trials":matrix.trials}));
                        }
                    }
                }
                json!({"plan":plan,"trial_count":plan.planned_requests,"matrix":rows})
            }
            "read_report" => {
                let args: ReportArgs = decode(args)?;
                let report: Report =
                    serde_json::from_str(&self.read(&args.path, "json", MAX_TOTAL)?)
                        .map_err(|_| "invalid report")?;
                if !matches!(report.schema_version.as_str(), "1.0" | "1.1") {
                    return Err("unsupported report schema");
                }
                if report.rows.len() > MAX_CELLS {
                    return Err("report cell limit exceeded");
                }
                let mut cells = Vec::new();
                let mut cases = BTreeMap::new();
                let mut models = BTreeMap::new();
                for row in report.rows {
                    // Report strings are untrusted, even when they resemble identifiers.
                    // Response-local ordinals preserve grouping without disclosing any bytes.
                    let case = opaque_id(&mut cases, row.intent, "case");
                    let model = opaque_id(&mut models, row.model, "model");
                    let verdict = match row.verdict.as_str() {
                        "PASS" => "PASS",
                        "FAIL" => "FAIL",
                        "INVALID" => "INVALID",
                        "SKIP" => "SKIP",
                        _ => "INVALID",
                    };
                    let code = row.assessment["reason_code"].as_str();
                    let reasons = match code {
                        Some("pass") if verdict == "PASS" => vec![],
                        Some("pass") => vec!["unknown"],
                        None if verdict == "PASS"
                            && row.assessment["reasons"]
                                .as_array()
                                .is_none_or(Vec::is_empty) =>
                        {
                            vec![]
                        }
                        _ => vec![safe_reason(code.unwrap_or("unknown"))],
                    };
                    cells.push(json!({"case":case,"model":model,"variant":row.variant,"trial":row.trial,"verdict":verdict,"reasons":reasons}));
                }
                json!({"cells":cells})
            }
            _ => return Err("unknown read-only tool"),
        };
        if serde_json::to_vec(&value)
            .map_err(|_| "invalid output")?
            .len()
            > MAX_OUTPUT
        {
            return Err("output size limit exceeded");
        }
        Ok(value)
    }
}
#[cfg(unix)]
fn open_root(root: &Path, expected: &std::fs::Metadata) -> Result<std::fs::File> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    use std::os::unix::fs::MetadataExt;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC;
    // Start at the filesystem root and never follow a replaced ancestor or leaf symlink.
    let mut dir = std::fs::File::from(openat(CWD, "/", flags, Mode::empty())?);
    for part in root.components() {
        match part {
            Component::RootDir => (),
            Component::Normal(name) => {
                dir = openat(&dir, name, flags, Mode::empty())?.into();
            }
            _ => return Err("MCP root must be canonical".into()),
        }
    }
    let actual = dir.metadata()?;
    if !expected.is_dir() || (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
        return Err("MCP root changed during acquisition".into());
    }
    Ok(dir)
}
fn check_resolved_components(root: &Path, resolved: &Path) -> SafeResult<()> {
    for part in resolved
        .strip_prefix(root)
        .map_err(|_| "path outside root")?
        .components()
    {
        if let Component::Normal(name) = part {
            check_component(name.to_str().ok_or("non-UTF8 path rejected")?)?;
        }
    }
    Ok(())
}
fn check_component(name: &str) -> SafeResult<()> {
    // Unicode default case folding for ASCII keyword matching. These are the Unicode 16
    // folds that introduce ASCII and differ from lowercase; all other non-ASCII folds
    // remain separators for the ASCII policy words (so lowercase suffices for those).
    let mut folded = String::new();
    for c in name.chars() {
        match c {
            'ß' | 'ẞ' => folded.push_str("ss"),
            'ŉ' => folded.push_str("ʼn"),
            'ſ' => folded.push('s'),
            'ǰ' => folded.push_str("j\u{30c}"),
            'ẖ' => folded.push_str("h\u{331}"),
            'ẗ' => folded.push_str("t\u{308}"),
            'ẘ' => folded.push_str("w\u{30a}"),
            'ẙ' => folded.push_str("y\u{30a}"),
            'ẚ' => folded.push_str("aʾ"),
            'ﬀ' => folded.push_str("ff"),
            'ﬁ' => folded.push_str("fi"),
            'ﬂ' => folded.push_str("fl"),
            'ﬃ' => folded.push_str("ffi"),
            'ﬄ' => folded.push_str("ffl"),
            'ﬅ' | 'ﬆ' => folded.push_str("st"),
            _ => folded.extend(c.to_lowercase()),
        }
    }
    if name.starts_with('.')
        || ["credential", "secret", "token", "private", "password"]
            .iter()
            .any(|s| folded.contains(s))
    {
        return Err("credential or hidden path rejected");
    }
    Ok(())
}
fn opaque_id(ids: &mut BTreeMap<String, usize>, value: String, kind: &str) -> String {
    let next = ids.len() + 1;
    format!("{kind}-{}", ids.entry(value).or_insert(next))
}
fn decode<T: serde::de::DeserializeOwned>(value: Value) -> SafeResult<T> {
    serde_json::from_value(value).map_err(|_| "invalid arguments")
}
fn safe_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:/".contains(&c))
}
fn safe_reason(code: &str) -> &'static str {
    // Only fixed scorer codes cross the boundary; reasons, errors and answers never do.
    match code {
        "pass" => "pass",
        "variant_out_of_range" => "variant_out_of_range",
        "trajectory_mismatch" => "trajectory_mismatch",
        "forbid_hit" => "forbid_hit",
        "answer_forbidden" => "answer_forbidden",
        "answer_incomplete" => "answer_incomplete",
        "answer_evidence_stale" => "answer_evidence_stale",
        "incomplete_handshake" => "incomplete_handshake",
        "protocol_revision_mismatch" => "protocol_revision_mismatch",
        "state_collection_missing" => "state_collection_missing",
        "state_not_reset" => "state_not_reset",
        "fixture_unsupported" => "fixture_unsupported",
        "bind_path_missing" => "bind_path_missing",
        "ref_mismatch" => "ref_mismatch",
        "state_assertion" => "state_assertion",
        "clarification_missing" => "clarification_missing",
        "no_tool_listing" => "no_tool_listing",
        "no_final_text" => "no_final_text",
        "unreadable_result" => "unreadable_result",
        "tool_error_retries_exceeded" => "tool_error_retries_exceeded",
        "tool_error_unrecovered" => "tool_error_unrecovered",
        "tool_error" => "tool_error",
        "no_state_adapter" => "no_state_adapter",
        "reset_failed" => "reset_failed",
        "settle_timeout" => "settle_timeout",
        "clarification_evidence_stale" => "clarification_evidence_stale",
        _ => "unknown",
    }
}

pub fn tools() -> Vec<Tool> {
    let path = json!({"type":"string","maxLength":4096});
    [
        ("validate_case", "Validate draft case YAML without saving it.", json!({"yaml":{"type":"string","maxLength":MAX_INPUT},"ontology":path,"fixtures":path}), vec!["yaml"]),
        ("lint_cases", "Lint a confined directory of YAML cases; return counts, never file prose.", json!({"path":path,"ontology":path,"fixtures":path}), vec!["path"]),
        ("plan_run", "Compute a bounded evaluation matrix and request counts without executing it.", json!({"cases":path,"ontology":path,"fixtures":path,"model":{"type":"array","items":{"type":"string"},"maxItems":32},"advisory_model":{"type":"array","items":{"type":"string"},"maxItems":32},"trials":{"type":"integer","minimum":1,"default":5},"max_turns":{"type":"integer","minimum":1,"default":8}}), vec![]),
        ("read_report", "Read bounded report cells with fixed reason codes; omit answers and trace content.", json!({"path":path}), vec!["path"]),
    ].into_iter().map(|(name,description,properties,required)| {
        let mut tool = Tool::default();
        tool.name = name.into();
        tool.description = Some(description.into());
        tool.input_schema = Arc::new(json!({"type":"object","properties":properties,"required":required,"additionalProperties":false}).as_object().unwrap().clone());
        tool.annotations = Some(ToolAnnotations::new().read_only(true).destructive(false).idempotent(true).open_world(false));
        tool
    }).collect()
}
impl ServerHandler for ReadOnlyServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            Implementation::new("rikyu-evals-readonly", env!("CARGO_PKG_VERSION")),
        )
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tools()))
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<CallToolResponse, ErrorData> {
        let result = match self.execute(
            &request.name,
            Value::Object(request.arguments.unwrap_or_default()),
        ) {
            Ok(value) => CallToolResult::structured(value),
            Err(code) => {
                let mut result = CallToolResult::structured(json!({"error":code}));
                result.is_error = Some(true);
                result
            }
        };
        Ok(result.into())
    }
}

pub async fn serve(root: &Path) -> Result<()> {
    let server = ReadOnlyServer::new(root)?;
    let (stdin, stdout) = rmcp::transport::stdio();
    let (reader, mut writer) = tokio::io::duplex(MAX_FRAME);
    // Bound each newline-delimited JSON-RPC frame before the SDK allocates/decodes it.
    let pump = tokio::spawn(async move {
        let mut input = tokio::io::BufReader::new(stdin);
        loop {
            let mut frame = Vec::new();
            let read = (&mut input)
                .take(MAX_FRAME as u64 + 1)
                .read_until(b'\n', &mut frame)
                .await;
            match read {
                Ok(0) => break,
                Ok(n) if n <= MAX_FRAME => {
                    if writer.write_all(&frame).await.is_err() {
                        break;
                    }
                }
                _ => {
                    eprintln!("MCP input frame rejected (size limit or read error)");
                    break;
                }
            }
        }
    });
    let result = async {
        server.serve((reader, stdout)).await?.waiting().await?;
        Ok(())
    }
    .await;
    pump.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn root_swap_between_canonicalization_and_acquisition_is_rejected() {
        use std::{fs, os::unix::fs::symlink};
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = workspace.path().join("root");
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let expected = fs::symlink_metadata(&root).unwrap();
        let saved = root.with_file_name("saved");
        // Deterministically swap in the vulnerable window, without timing sleeps.
        fs::rename(&root, &saved).unwrap();
        symlink(outside.path(), &root).unwrap();
        let acquired = open_root(&root, &expected);
        fs::remove_file(&root).unwrap();
        fs::rename(&saved, &root).unwrap();
        assert!(
            acquired.is_err(),
            "must not retain an outside handle after restoration"
        );

        // O_NOFOLLOW alone does not catch replacement with a real directory.
        fs::rename(&root, &saved).unwrap();
        fs::create_dir(&root).unwrap();
        assert!(open_root(&root, &expected).is_err());
        fs::remove_dir(&root).unwrap();
        fs::rename(&saved, &root).unwrap();
        assert!(open_root(&root, &expected).is_ok());

        // Ancestors must also be walked through no-follow handles.
        let ancestor = root.parent().unwrap();
        let moved = ancestor.with_extension("saved");
        fs::create_dir(outside.path().join("root")).unwrap();
        fs::rename(ancestor, &moved).unwrap();
        symlink(outside.path(), ancestor).unwrap();
        let acquired = open_root(&root, &expected);
        fs::remove_file(ancestor).unwrap();
        fs::rename(&moved, ancestor).unwrap();
        assert!(acquired.is_err());
    }

    #[test]
    fn resolved_components_use_the_credential_policy_too() {
        let root = Path::new("/workspace");
        assert!(check_resolved_components(root, Path::new("/workspace/data/report.json")).is_ok());
        for path in [
            "/workspace/ſecrets.json",
            "/workspace/SeCrEtS/report.json",
            "/workspace/paßword.json",
            "/workspace/.config/report.json",
        ] {
            assert_eq!(
                check_resolved_components(root, Path::new(path)),
                Err("credential or hidden path rejected")
            );
        }
    }
}
