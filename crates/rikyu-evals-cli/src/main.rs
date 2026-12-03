// WHY: keep CLI parsing thin; planning is keyless and all execution uses the shared drivers and scorer.
use clap::{Args, Parser, Subcommand};
use rikyu_evals_cli::{
    Result,
    budget::Plan,
    driver::{ClientIsolation, HeadlessConfig, run_headless},
    operations::{Cases, Matrix, cases, models, policy, read_or},
    providers::{HttpProvider, Model, Provider},
    report::Report,
    executor::{RunConfig, run_matrix},
    s0,
};
use rikyu_evals_core::{load_case, load_trace, score, scorer::StateEvidence};
use rikyu_evals_mcp::{adapter::StdioServer, recorder::scrub_text};
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(
    name = "rikyu-evals",
    version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("RIKYU_BUILD_REVISION"), ")"),
    about = "Evaluate MCP tool behavior through APIs and recorded clients"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}
#[derive(Subcommand)]
enum Commands {
    /// Serve four bounded, read-only MCP tools over stdio.
    Mcp {
        #[arg(long)]
        root: PathBuf,
    },
    Provenance(ProvenanceArgs),
    Parity(ParityArgs),
    Snapshot(SnapshotArgs),
    Coverage(Cases),
    Lint(LintArgs),
    Plan(Matrix),
    Run(Box<Run>),
    Probe(Probe),
    Score(Score),
    Report(ReportArgs),
    PilotReport(rikyu_evals_cli::pilot_report::Flags),
}
#[derive(Args)]
struct ProvenanceArgs {
    #[arg(long, default_value = ".", global = true)]
    root: PathBuf,
    #[arg(long, global = true)]
    pin: Option<String>,
    #[arg(long, global = true)]
    denylist_pin: Option<String>,
    /// Require a separately approved release digest; a bare flag fails closed.
    #[arg(long, global = true, num_args = 0..=1, default_missing_value = "")]
    release_pin: Option<String>,
    #[command(subcommand)]
    action: Option<ProvenanceAction>,
}
#[derive(Subcommand)]
enum ProvenanceAction {
    Import {
        file: String,
    },
    Refresh {
        /// Mark an initial public export without citing unavailable Git history.
        #[arg(long)]
        public_export: Option<String>,
    },
}
#[derive(Args)]
struct ParityArgs {
    #[arg(long, default_value = "corpus")]
    corpus: PathBuf,
    #[arg(long, default_value = "fixtures/parity-floor.json")]
    floor: PathBuf,
    #[arg(long)]
    approve: bool,
}
#[derive(Args)]
struct SnapshotArgs {
    #[arg(long, default_value = "fixtures/tool-snapshot.json")]
    snapshot: PathBuf,
    #[arg(long)]
    approve: bool,
    #[arg(long)]
    sandbox: Option<PathBuf>,
}
#[derive(Args)]
struct LintArgs {
    #[arg(long)]
    principals: Option<PathBuf>,
    #[command(flatten)]
    cases: Cases,
    #[arg(long, default_value = ".")]
    root: PathBuf,
}
#[derive(Args)]
struct Run {
    #[arg(long)]
    principals: Option<PathBuf>,
    #[arg(long, requires = "principals")]
    principal_matrix: bool,
    #[arg(long)]
    release: bool,
    /// State evidence policy for trials (release requires reset).
    #[arg(long, value_enum, default_value = "reset")]
    state_mode: rikyu_evals_cli::executor::StateMode,
    #[arg(long, conflicts_with = "release")]
    allow_unqualified: bool,
    #[arg(long, default_value = "release.yaml")]
    release_config: PathBuf,
    #[arg(long)]
    evidence: Option<PathBuf>,
    #[arg(long)]
    protocol_profile: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["sandbox", "release"])]
    server_url: Option<String>,
    /// Upstream authentication header (NAME: VALUE); repeat for multiple headers.
    #[arg(long)]
    server_header: Vec<String>,
    /// Read NAME: VALUE header lines from this environment variable.
    #[arg(long)]
    server_header_env: Vec<String>,
    /// Read NAME: VALUE header lines from a file.
    #[arg(long)]
    server_header_file: Vec<PathBuf>,
    #[arg(long, default_value = "fixtures/tool-snapshot.json")]
    tool_snapshot: PathBuf,
    /// Add PEM private CA certificates to the verified upstream trust roots.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    #[arg(long)]
    case: Option<String>,
    #[arg(long)]
    variant: Option<usize>,
    #[arg(long)]
    filter: Option<String>,
    #[arg(long)]
    only: Option<String>,
    #[command(flatten)]
    matrix: Matrix,
    #[arg(long)]
    plan: bool,
    #[arg(long)]
    anthropic_endpoint: Option<String>,
    #[arg(long)]
    openai_endpoint: Option<String>,
    /// JSON object merged into every OpenAI-path request body (e.g. OpenRouter max_tokens and provider pins).
    #[arg(long)]
    openai_extra_body: Option<String>,
    #[arg(long, default_value_t = 1000)]
    max_calls: usize,
    #[arg(long, default_value_t = 32)]
    max_tool_calls: usize,
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long, value_parser = parse_run_id)]
    run_id: Option<String>,
    #[arg(long)]
    sandbox: Option<PathBuf>,
    #[arg(long)]
    client: bool,
    #[arg(long, default_value = "claude")]
    claude_bin: PathBuf,
    #[arg(long, default_value = "default")]
    permission_mode: String,
    #[arg(long, requires = "client")]
    client_version: Option<String>,
    #[arg(long)]
    client_model: Option<String>,
    /// Built-in tool set for the headless client (`--tools`); pass "" to allow MCP tools only.
    #[arg(long, allow_hyphen_values = true)]
    client_tools: Option<String>,
    /// Client HOME/cwd isolation; inherit explicitly opts into the operator setup.
    #[arg(long, value_enum, default_value = "isolated")]
    client_isolation: ClientIsolation,
    #[arg(long, default_value_t = 60)]
    max_client_runs: usize,
    #[arg(long, default_value_t = 120)]
    client_timeout: u64,
}
#[derive(Args)]
struct Probe {
    #[command(flatten)]
    cases: Cases,
    #[arg(long)]
    principals: PathBuf,
    #[arg(long)]
    server_url: String,
    #[arg(long)]
    ca_file: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "reset")]
    state_mode: rikyu_evals_cli::executor::StateMode,
    #[arg(long)]
    allow_write_probe: bool,
    #[arg(long, default_value = "evals/reports/probe")]
    output: PathBuf,
    #[arg(long, default_value = "permission-probe", value_parser = parse_run_id)]
    run_id: String,
    /// Validate and show matrix dimensions without resolving credentials or connecting.
    #[arg(long)]
    plan: bool,
}
#[derive(Args)]
struct Score {
    #[arg(long)]
    trace: PathBuf,
    #[arg(long)]
    case: PathBuf,
    #[arg(long, default_value_t = 0)]
    variant: usize,
    #[arg(long)]
    trial_id: Option<String>,
    #[command(flatten)]
    cases: Cases,
}
#[derive(Clone, Copy, clap::ValueEnum)]
enum ReportFormat {
    Markdown,
    Csv,
}
#[derive(Args)]
struct ReportArgs {
    #[arg(long, value_enum, default_value_t = ReportFormat::Markdown)]
    format: ReportFormat,
    #[arg(long, required_unless_present = "s0", conflicts_with = "s0")]
    input: Option<PathBuf>,
    #[arg(long)]
    s0: Option<PathBuf>,
    #[arg(long)]
    output: Option<PathBuf>,
    #[command(flatten)]
    cases: Cases,
}
fn print_plan(matrix: &Matrix, client: bool) -> Result<Plan> {
    let cases = cases(&matrix.cases)?;
    let models = models(matrix)?;
    let count = if client { 1 } else { models.len() };
    let plan = Plan::new(
        cases.len(),
        cases.iter().map(|c| c.variants.len()).sum(),
        count,
        matrix.trials,
        matrix.max_turns,
    )?;
    println!("{}", serde_json::to_string_pretty(&plan)?);
    if client {
        println!(
            "client runs planned: {}; client-internal requests: not observable",
            plan.planned_requests
        );
    }
    Ok(plan)
}
fn sandbox(path: Option<PathBuf>) -> Result<PathBuf> {
    Ok(match path {
        Some(p) => p,
        None => std::env::current_exe()?
            .parent()
            .ok_or("binary directory unavailable")?
            .join("rikyu-evals-sandbox"),
    })
}
fn parse_run_id(value: &str) -> std::result::Result<String, String> {
    rikyu_evals_mcp::recorder::validate_run_id(value).map_err(|e| e.to_string())?;
    Ok(value.to_owned())
}
#[tokio::main(worker_threads = 2)]
async fn main() -> std::process::ExitCode {
    let mcp_requested = std::env::args_os().nth(1).is_some_and(|arg| arg == "mcp");
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                print!("{error}");
                return std::process::ExitCode::SUCCESS;
            }
            if mcp_requested {
                eprintln!("invalid MCP arguments; use rikyu-evals mcp --help");
            } else {
                eprintln!(
                    "{}",
                    rikyu_evals_cli::pilot_report::sanitize(&error.to_string())
                );
            }
            return std::process::ExitCode::from(2);
        }
    };
    let result = execute(cli).await;
    match result {
        Ok(code) => std::process::ExitCode::from(code),
        Err(error) => {
            eprintln!(
                "{}",
                rikyu_evals_cli::pilot_report::sanitize(&error.to_string())
            );
            std::process::ExitCode::from(1)
        }
    }
}
async fn execute(cli: Cli) -> Result<u8> {
    match cli.command {
        Commands::PilotReport(flags) => {
            use std::io::IsTerminal;
            let stdin = std::io::stdin();
            let flags = rikyu_evals_cli::pilot_report::resolve_flags(
                stdin.is_terminal(),
                stdin.lock(),
                flags,
            )?;
            let path = rikyu_evals_cli::pilot_report::write(&flags)?;
            println!(
                "{}",
                rikyu_evals_cli::pilot_report::sanitize(&path.display().to_string())
            );
            Ok(0)
        }
        Commands::Mcp { root } => {
            match rikyu_evals_cli::mcp::serve(&root).await {
                Ok(()) => Ok(0),
                Err(_) => {
                    // The ordinary diagnostic scrubber reads credential environment variables.
                    // MCP must never enter that path, including on startup/transport failures.
                    eprintln!("MCP server failed: check root directory and stdio transport");
                    Ok(2)
                }
            }
        }
        Commands::Provenance(args) => {
            if let Some(ProvenanceAction::Refresh { public_export }) = &args.action {
                for path in rikyu_evals_cli::provenance::refresh_with_export(
                    &args.root,
                    public_export.as_deref(),
                )? {
                    println!("{path}");
                }
                return Ok(0);
            }
            let release_pin = args
                .release_pin
                .or_else(|| std::env::var("RIKYU_RELEASE_PIN").ok());
            let pin = args
                .pin
                .or_else(|| std::env::var("RIKYU_PROVENANCE_PIN").ok());
            let denylist_pin = args
                .denylist_pin
                .or_else(|| std::env::var("RIKYU_DENYLIST_PIN").ok());
            let file = match args.action {
                Some(ProvenanceAction::Import { file }) => Some(file),
                _ => None,
            };
            let report = rikyu_evals_cli::provenance::check(
                &args.root,
                pin.as_deref(),
                denylist_pin.as_deref(),
                file.as_deref(),
                release_pin.as_deref(),
            );
            println!("{}", report.output());
            Ok(u8::from(!report.errors.is_empty()))
        }
        Commands::Parity(args) => {
            let report = rikyu_evals_core::parity::check(&args.corpus, &args.floor, args.approve)?;
            println!("{}", report.output());
            Ok(report.exit_code())
        }
        Commands::Snapshot(args) => {
            let found =
                rikyu_evals_mcp::schemas::discover(&StdioServer::new(sandbox(args.sandbox)?))
                    .await?;
            let diff = rikyu_evals_mcp::schemas::check(&args.snapshot, &found, args.approve)?;
            println!(
                "schema snapshot: examined {} tools",
                found["tools"].as_array().ok_or("missing tools")?.len()
            );
            for line in &diff {
                println!("{line}");
            }
            Ok(u8::from(!diff.is_empty()))
        }
        Commands::Coverage(paths) => {
            let (ontology, _) = policy(&paths)?;
            let checks = rikyu_evals_core::coverage::coverage(&cases(&paths)?, &ontology);
            println!(
                "{}",
                checks
                    .iter()
                    .map(|c| format!(
                        "{} {}/{}",
                        c.label,
                        c.examined.saturating_sub(c.errors.len()),
                        c.examined
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            for c in &checks {
                println!("{}", c.line());
            }
            Ok(u8::from(checks.iter().any(|c| !c.errors.is_empty())))
        }
        Commands::Lint(args) => {
            let (ontology, _) = policy(&args.cases)?;
            let cases = cases(&args.cases)?;
            let manifest = rikyu_evals_cli::principals::load(args.principals.as_deref())?;
            manifest.validate_cases(&cases)?;
            for warning in rikyu_evals_cli::principals::lint(&manifest) {
                println!("{warning}");
            }
            let mut checks = rikyu_evals_core::coverage::lint(&cases, &ontology);
            checks.push(rikyu_evals_core::coverage::names(&args.root)?);
            for c in &checks {
                println!("{}", c.line());
            }
            Ok(u8::from(checks.iter().any(|c| !c.errors.is_empty())))
        }
        Commands::Plan(matrix) => {
            print_plan(&matrix, false)?;
            Ok(0)
        }
        Commands::Probe(args) => {
            let manifest = rikyu_evals_cli::principals::load(Some(&args.principals))?;
            if manifest.principals.is_empty() {
                return Err("probe requires declared principals".into());
            }
            let mut selected = cases(&args.cases)?;
            manifest.validate_cases(&selected)?;
            selected.retain(|c| c.permissions.is_some());
            let (ontology, _) = policy(&args.cases)?;
            rikyu_evals_cli::probe::preflight(&selected, &ontology, args.allow_write_probe)?;
            let count = selected
                .len()
                .checked_mul(manifest.principals.len())
                .ok_or("plan overflow")?;
            println!(
                "permission probe: {} principals × {} cases = {count} cells; model requests: 0",
                manifest.principals.len(),
                selected.len()
            );
            if args.plan {
                return Ok(0);
            }
            let trust = rikyu_evals_mcp::trust::TrustPolicy::from_ca_file(args.ca_file.as_deref())?;
            rikyu_evals_mcp::trust::validate_url(&args.server_url)?;
            let servers = rikyu_evals_cli::principals::resolve(&manifest, &args.principals)?
                .into_iter()
                .map(|(id, headers)| {
                    Ok((
                        id,
                        rikyu_evals_cli::principals::server(&args.server_url, &headers, &trust)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut report = rikyu_evals_cli::probe::run(
                &selected,
                &ontology,
                &servers,
                &rikyu_evals_cli::probe::Config {
                    run_id: args.run_id,
                    directory: args.output.clone(),
                    state_mode: args.state_mode,
                    allow_write: args.allow_write_probe,
                    denial_markers: manifest.denial_markers.clone(),
                    credential_markers: manifest.credential_markers.clone(),
                },
            )
            .await?;
            report.trust = trust.record;
            report.write(&args.output)?;
            println!("{}", report.markdown());
            Ok(report.exit_code())
        }
        Commands::Run(mut run) => {
            if run.release {
                rikyu_evals_cli::release::validate_cases(&cases(&run.matrix.cases)?)?;
                if run.principals.is_some() {
                    return Err("release does not support principal evidence or configuration until a release contract for roles exists".into());
                }
            }
            let manifest = rikyu_evals_cli::principals::load(run.principals.as_deref())?;
            if !manifest.principals.is_empty()
                && (run.server_url.is_none()
                    || !run.server_header.is_empty()
                    || !run.server_header_env.is_empty()
                    || !run.server_header_file.is_empty())
            {
                return Err("principals require --server-url and cannot be combined with --server-header inputs".into());
            }
            if run.principal_matrix && manifest.principals.is_empty() {
                return Err("--principal-matrix requires nonempty principals".into());
            }
            if run.release && !run.state_mode.is_reset() {
                return Err("--release requires --state-mode reset: release evidence 1.0 cannot bind alternate state policies or prove fixture isolation".into());
            }
            if run.client
                && run.sandbox.as_ref().is_some_and(|p| {
                    let text = p.to_string_lossy();
                    text.starts_with("http://") || text.starts_with("https://")
                })
            {
                return Err("direct upstream not supported for headless".into());
            }
            if !run.release
                && run.server_url.is_none()
                && (!run.server_header.is_empty()
                    || !run.server_header_env.is_empty()
                    || !run.server_header_file.is_empty())
            {
                return Err(
                    "server headers require --server-url or an HTTP --release target".into(),
                );
            }
            for name in &run.server_header_env {
                let value =
                    std::env::var(name).map_err(|_| "header environment variable unavailable")?;
                run.server_header.extend(value.lines().map(str::to_owned));
            }
            for path in &run.server_header_file {
                run.server_header
                    .extend(std::fs::read_to_string(path)?.lines().map(str::to_owned));
            }
            for header in &run.server_header {
                if let Some((name, value)) = header.split_once(':') {
                    let secret = rikyu_evals_mcp::recorder::credential_secret_part(value);
                    if secret.len() < rikyu_evals_mcp::recorder::MIN_PROTECTED_CREDENTIAL {
                        eprintln!(
                            "header credential for {} is shorter than {} characters and cannot be scrubbed from reports safely",
                            name.trim(),
                            rikyu_evals_mcp::recorder::MIN_PROTECTED_CREDENTIAL
                        );
                        return Ok(2);
                    }
                }
            }
            rikyu_evals_mcp::recorder::protect_credentials(
                run.server_header
                    .iter()
                    .filter_map(|h| h.split_once(':').map(|(_, v)| v.trim().to_owned())),
            );

            let qualification = if !run.release {
                let transport = if run.server_url.is_some() {
                    "streamable-http"
                } else {
                    "stdio"
                };
                let profile = if let Some(path) = &run.protocol_profile {
                    serde_json::from_str::<rikyu_evals_mcp::ProtocolProfile>(
                        &std::fs::read_to_string(path)?,
                    )?
                } else {
                    rikyu_evals_mcp::profile_for_transport(transport)?
                };
                profile.validate_transport(transport)?;
                let qualification = profile.enforce_qualification(run.allow_unqualified)?;
                let supported = rikyu_evals_mcp::profile_for_transport(transport)?;
                if profile.profile_id != supported.profile_id
                    || profile.protocol_revision != supported.protocol_revision
                    || profile.sdk_version != supported.sdk_version
                    || profile.handshake_rule != supported.handshake_rule
                {
                    return Err("protocol profile not supported for execution".into());
                }
                println!("Run qualification: {}", qualification.marker());
                qualification
            } else {
                rikyu_evals_mcp::QualificationStatus::Unqualified
            };

            let trust = rikyu_evals_mcp::trust::TrustPolicy::from_ca_file(run.ca_file.as_deref())?;
            if let Some(url) = &run.server_url {
                rikyu_evals_mcp::trust::validate_url(url)?;
            }
            let run = *run;
            let selected = run.case.is_some()
                || run.variant.is_some()
                || run.filter.is_some()
                || run.only.is_some()
                || !run.matrix.model.is_empty();
            if run.release && selected {
                eprintln!("selection flags are not allowed in --release");
                return Ok(2);
            }
            if run.release {
                return release_check(&run).await;
            }
            if selected {
                println!("partial: not releasable");
            }
            let mut cases = cases(&run.matrix.cases)?;
            manifest.validate_cases(&cases)?;
            cases.retain(|c| {
                run.case.as_ref().is_none_or(|id| &c.intent == id)
                    && run.only.as_ref().is_none_or(|id| &c.intent == id)
                    && run
                        .filter
                        .as_ref()
                        .is_none_or(|text| c.intent.contains(text))
            });
            if let Some(variant) = run.variant {
                for case in &mut cases {
                    case.variants = vec![
                        case.variants
                            .get(variant)
                            .ok_or("variant out of range")?
                            .clone(),
                    ];
                }
            }
            let mut plan = if cases.is_empty() {
                Plan {
                    cases: 0,
                    variants: 0,
                    models: 0,
                    trials: run.matrix.trials,
                    max_turns: run.matrix.max_turns,
                    planned_requests: 0,
                    upper_bound_requests: 0,
                }
            } else {
                Plan::new(
                    cases.len(),
                    cases.iter().map(|c| c.variants.len()).sum(),
                    if run.client {
                        1
                    } else {
                        models(&run.matrix)?.len()
                    },
                    run.matrix.trials,
                    run.matrix.max_turns,
                )?
            };
            let principal_count = if run.principal_matrix {
                manifest.principals.len()
            } else {
                1
            };
            plan.planned_requests = plan
                .planned_requests
                .checked_mul(principal_count)
                .ok_or("plan overflow")?;
            plan.upper_bound_requests = plan
                .upper_bound_requests
                .checked_mul(principal_count)
                .ok_or("plan overflow")?;
            println!("{}", serde_json::to_string_pretty(&plan)?);
            if !manifest.principals.is_empty() {
                println!(
                    "principals selected: {principal_count}; planned trials: {}",
                    plan.planned_requests
                );
            }
            if run.plan {
                return Ok(0);
            }
            let run_id = run.run_id.clone().unwrap_or_else(|| {
                format!(
                    "run-{}-{}",
                    std::process::id(),
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_nanos()
                )
            });
            let directory = run
                .output
                .clone()
                .unwrap_or_else(|| Path::new("evals/reports").join(&run_id));
            if cases.is_empty() {
                let mut report = Report::new(run_id, plan, false);
                report.set_state_mode(run.state_mode);
                report.qualification.status = qualification;
                report.errors.push("0 run: no cases selected".into());
                report.write(&directory)?;
                println!("{}", report.markdown());
                return Ok(report.exit_code());
            }
            let mut principals: Vec<(Option<String>, Vec<String>)> = if manifest
                .principals
                .is_empty()
            {
                vec![(None, run.server_header.clone())]
            } else {
                rikyu_evals_cli::principals::resolve(&manifest, run.principals.as_ref().unwrap())?
                    .into_iter()
                    .map(|(id, headers)| (Some(id), headers))
                    .collect()
            };
            if !run.principal_matrix {
                principals.truncate(1);
            }
            let mut report = Report::new(run_id.clone(), plan.clone(), false);
            for (principal, headers) in principals {
                let child_directory = principal.as_ref().map_or_else(
                    || directory.clone(),
                    |p| directory.join("principals").join(p),
                );
                let child_id = principal
                    .as_ref()
                    .map_or_else(|| run_id.clone(), |p| format!("{run_id}-{p}"));
                let child_plan = Plan::new(
                    cases.len(),
                    cases.iter().map(|c| c.variants.len()).sum(),
                    if run.client {
                        1
                    } else {
                        models(&run.matrix)?.len()
                    },
                    run.matrix.trials,
                    run.matrix.max_turns,
                )?;
                let mut child = assistant_run(
                    &run,
                    &cases,
                    child_id,
                    child_directory.clone(),
                    child_plan,
                    &headers,
                    principal.clone(),
                    &trust,
                    qualification,
                    run.max_calls.saturating_sub(report.requests),
                    run.max_client_runs.saturating_sub(report.rows.len()),
                )
                .await?;
                if principal.is_some() {
                    child.schema_version = "1.2".into();
                }
                child.qualification.status = qualification;
                child.trust = trust.record.clone();
                if principal.is_none() {
                    report = child;
                    break;
                }
                child.write(&child_directory)?;
                report.requests += child.requests;
                report.pending += child.pending;
                report.partial |= child.partial;
                report.errors.extend(child.errors);
                report.rows.extend(child.rows);
            }
            report.set_state_mode(run.state_mode);
            report.qualification.status = qualification;
            report.trust = trust.record;
            if !manifest.principals.is_empty() {
                report.schema_version = "1.2".into();
            }
            report.write(&directory)?;
            println!("{}", report.markdown());
            Ok(report.exit_code())
        }
        Commands::Score(args) => {
            let (ontology, fixtures) = policy(&args.cases)?;
            let case = load_case(
                "score case",
                &std::fs::read_to_string(&args.case)?,
                &ontology,
                &fixtures,
            )?;
            let trace = load_trace("score trace", &std::fs::read_to_string(&args.trace)?)?;
            let ids = trace
                .records
                .iter()
                .filter_map(|r| r.kind.trial_id())
                .collect::<std::collections::BTreeSet<_>>();
            let trial = match args.trial_id {
                Some(s) => s,
                None if ids.len() == 1 => ids.into_iter().next().unwrap().to_owned(),
                _ => {
                    return Err("--trial-id required for a trace with multiple or no trials".into());
                }
            };
            let assessment = score(
                &case,
                args.variant,
                &trace,
                &trial,
                &StateEvidence::from_trace(&trace, &trial),
            );
            println!(
                "{}",
                scrub_text(&serde_json::to_string_pretty(&assessment)?)
            );
            Ok(u8::from(
                assessment.verdict != rikyu_evals_core::scorer::Outcome::Pass,
            ))
        }
        Commands::Report(args) => {
            if let Some(input) = args.s0 {
                if matches!(args.format, ReportFormat::Csv) {
                    return Err(
                        "--format csv requires --input report.json; S0 is a comparison report"
                            .into(),
                    );
                }
                let mut data: s0::Input = serde_json::from_str(&std::fs::read_to_string(&input)?)?;
                for e in data.api.iter_mut().chain(&mut data.client) {
                    if e.trace.is_relative() {
                        e.trace = input.parent().unwrap_or(Path::new(".")).join(&e.trace);
                    }
                }
                let comparison = s0::aggregate(&cases(&args.cases)?, data)?;
                if let Some(directory) = args.output {
                    std::fs::create_dir_all(&directory)?;
                    rikyu_evals_cli::report::private_write(
                        &directory.join("s0.json"),
                        &serde_json::to_string_pretty(&comparison)?,
                    )?;
                    rikyu_evals_cli::report::private_write(
                        &directory.join("s0.md"),
                        &comparison.markdown(),
                    )?;
                }
                println!("{}", scrub_text(&comparison.markdown()));
                Ok(0)
            } else {
                let report: Report =
                    serde_json::from_str(&std::fs::read_to_string(args.input.unwrap())?)?;
                match args.format {
                    ReportFormat::Markdown => {
                        if let Some(directory) = args.output {
                            report.write(&directory)?;
                        }
                        println!("{}", report.markdown());
                    }
                    ReportFormat::Csv => {
                        let csv = report.csv(&cases(&args.cases)?)?;
                        if let Some(directory) = args.output {
                            std::fs::create_dir_all(&directory)?;
                            rikyu_evals_cli::report::private_write(
                                &directory.join("report.csv"),
                                &csv,
                            )?;
                        }
                        print!("{csv}");
                    }
                }
                Ok(report.exit_code())
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn assistant_run(
    run: &Run,
    cases: &[rikyu_evals_core::Case],
    run_id: String,
    directory: PathBuf,
    plan: Plan,
    headers: &[String],
    principal: Option<String>,
    trust: &rikyu_evals_mcp::trust::TrustPolicy,
    qualification: rikyu_evals_mcp::QualificationStatus,
    max_calls: usize,
    max_client_runs: usize,
) -> Result<Report> {
    let report = if run.client {
        let version = run
            .client_version
            .clone()
            .ok_or("--client-version is required for client evidence")?;
        run_headless(
            cases,
            &HeadlessConfig {
                principal: principal.clone(),
                state_mode: run.state_mode,
                client_isolation: run.client_isolation,
                binary: run.claude_bin.clone(),
                sandbox: if run.server_url.is_some() {
                    PathBuf::new()
                } else {
                    sandbox(run.sandbox.clone())?
                },
                http: run
                    .server_url
                    .as_ref()
                    .map(|url| -> Result<_> { http_server(headers, url, trust) })
                    .transpose()?,
                directory: directory.clone(),
                run_id,
                permission_mode: run.permission_mode.clone(),
                client_version: version,
                client_model: run.client_model.clone(),
                client_tools: run.client_tools.clone(),
                date: format!(
                    "unix:{}",
                    SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
                ),
                trials: run.matrix.trials,
                max_client_runs,
                timeout: Duration::from_secs(run.client_timeout),
                gated: true,
            },
        )
        .await?
    } else {
        let providers = models(&run.matrix)?
            .into_iter()
            .map(|m| Ok(Box::new(http_provider(run, m)?) as Box<dyn Provider>))
            .collect::<Result<Vec<_>>>();
        let providers = match providers {
            Ok(p) => p,
            Err(error) => {
                let mut report = Report::new(run_id, plan, false);
                report.set_state_mode(run.state_mode);
                report.qualification.status = qualification;
                report.pending = report.plan.planned_requests;
                report.partial = true;
                report.errors.push(scrub_text(&error.to_string()));
                return Ok(report);
            }
        };
        run_matrix(
            cases,
            &providers,
            &RunConfig {
                principal: principal.clone(),
                run_id,
                directory: directory.clone(),
                server: match &run.server_url {
                    Some(url) => {
                        let mut server = StdioServer::from_url(url);
                        server.http = Some(http_server(headers, url, trust)?);
                        server
                    }
                    None => StdioServer::new(sandbox(run.sandbox.clone())?),
                },
                trials: run.matrix.trials,
                max_turns: run.matrix.max_turns,
                max_tool_calls: run.max_tool_calls,
                max_calls,
                release: false,
                state_mode: run.state_mode,
            },
        )
        .await?
    };

    Ok(report)
}

// Both execution paths use the same HTTPS-or-loopback endpoint validation.
fn http_provider(run: &Run, model: Model) -> Result<HttpProvider> {
    let is_openai = model.kind == rikyu_evals_cli::providers::Kind::OpenAi;
    let endpoint = if is_openai {
        &run.openai_endpoint
    } else {
        &run.anthropic_endpoint
    };
    let provider = match endpoint {
        Some(endpoint) => HttpProvider::from_env_at(model, endpoint)?,
        None => HttpProvider::from_env(model)?,
    };
    match (&run.openai_extra_body, is_openai) {
        (Some(raw), true) => provider.with_extra_body(
            serde_json::from_str(raw).map_err(|_| "--openai-extra-body is not valid JSON")?,
        ),
        _ => Ok(provider),
    }
}

fn http_server(
    headers: &[String],
    url: &str,
    trust: &rikyu_evals_mcp::trust::TrustPolicy,
) -> Result<rikyu_evals_mcp::adapter::HttpServer> {
    rikyu_evals_cli::principals::server(url, headers, trust)
}

async fn release_check(run: &Run) -> Result<u8> {
    use rikyu_evals_cli::release::{self, Keys, ReleaseConfig};
    use rikyu_evals_mcp::recorder::digest;
    let cases = cases(&run.matrix.cases)?;
    release::validate_cases(&cases)?;
    let config = ReleaseConfig::load(&std::fs::read_to_string(&run.release_config)?)?;
    let transport = if config.target.starts_with("http://") || config.target.starts_with("https://")
    {
        "streamable-http"
    } else {
        "stdio"
    };
    if transport != "streamable-http" && !run.server_header.is_empty() {
        return Err("server headers require an HTTP --release target".into());
    }
    let bundled = if transport == "streamable-http" {
        include_str!("../../rikyu-evals-mcp/profiles/initialize-v1-streamable-http.json")
    } else {
        include_str!("../../rikyu-evals-mcp/profiles/initialize-v1.json")
    };
    let profile: serde_json::Value =
        serde_json::from_str(&read_or(&run.protocol_profile, bundled)?)?;
    if profile["profile_id"].as_str() != Some(&config.protocol_profile) {
        return Err("protocol_profile id mismatch".into());
    }
    let typed_profile: rikyu_evals_mcp::ProtocolProfile = serde_json::from_value(profile.clone())?;
    typed_profile.validate_transport(transport)?;
    let qualification = typed_profile.enforce_qualification(false)?;
    rikyu_evals_cli::qualification::check_release_evidence(
        &typed_profile,
        run.protocol_profile.as_deref(),
    )?;
    let (_, fixtures) = policy(&run.matrix.cases)?;
    let trust = rikyu_evals_mcp::trust::TrustPolicy::from_ca_file(run.ca_file.as_deref())?;
    if transport == "streamable-http" {
        rikyu_evals_mcp::trust::validate_url(&config.target)?;
    }
    let keys = Keys {
        trust: trust.record.clone(),
        qualification,
        tool_schema: digest(&serde_json::from_str(&std::fs::read_to_string(
            &run.tool_snapshot,
        )?)?),
        case_file: digest(&serde_json::json!({"cases": cases, "fixtures": fixtures})),
        protocol_profile: release::profile_digest(&profile)?,
        target: if profile["transport"] == "streamable-http" {
            release::http_target_identity(&config.target)?
        } else {
            config.target.clone()
        },
        server_build: config.server_build.clone(),
        isolation_mode: Some(run.client_isolation.as_str().into()),
    };
    let inventory = release::inventory(&cases, &config, keys)?;
    if config
        .server_build
        .as_ref()
        .is_none_or(|s| s.trim().is_empty())
    {
        println!("server build unidentified; cached evidence is never reused");
    }
    let evidence = match &run.evidence {
        Some(p) => serde_json::from_str(&std::fs::read_to_string(p)?)?,
        None => Vec::new(),
    };
    let mut report = release::check(
        &inventory,
        &evidence,
        &[],
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    );
    let mut current = Vec::new();
    let mut execution_errors = Vec::new();
    if !run.plan && !report.to_run.is_empty() {
        // Refresh whole cells: a partial batch can never replace selected failed trials.
        let run_id = run.run_id.clone().unwrap_or_else(|| {
            format!(
                "release-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            )
        });
        let directory = run
            .output
            .clone()
            .unwrap_or_else(|| Path::new("evals/reports").join(&run_id));
        let pending: std::collections::BTreeSet<_> = report
            .to_run
            .iter()
            .filter_map(|s| s.rsplit_once('#').map(|(cell, _)| cell.to_owned()))
            .collect();
        let mut requests = 0;
        let mut clients = 0;
        for cell in pending {
            let attempt: Result<Report> = async {
                let mut supported: serde_json::Value =
                    serde_json::from_str(if profile["transport"] == "streamable-http" {
                        include_str!(
                            "../../rikyu-evals-mcp/profiles/initialize-v1-streamable-http.json"
                        )
                    } else {
                        include_str!("../../rikyu-evals-mcp/profiles/initialize-v1.json")
                    })?;
                // Qualification was enforced on the selected data file above; capability
                // matching compares its normative fields without inventing bundled evidence.
                supported["qualification"] = profile["qualification"].clone();
                if inventory.keys.protocol_profile != release::profile_digest(&supported)? {
                    return Err("protocol profile not supported for execution".into());
                }
                let parts: Vec<_> = cell.splitn(4, '/').collect();
                let original = cases
                    .iter()
                    .find(|c| c.intent == parts[1])
                    .ok_or("unknown release case")?;
                let variant: usize = parts[2].parse()?;
                let mut selected = original.clone();
                selected.variants = vec![original.variants[variant].clone()];
                let cell_dir = directory.join(digest(&serde_json::json!(cell)));
                if parts[0] == "api" {
                    let pin = config
                        .gated_models
                        .iter()
                        .find(|m| m.id == parts[3])
                        .ok_or("unknown release model")?;
                    let model = Model::parse(&format!("{}:{}", pin.provider, pin.id), true)?;
                    let provider = http_provider(run, model)?;
                    // Verify the schema being attributed before making any paid request.
                    let server = if profile["transport"] == "streamable-http" {
                        let mut server = StdioServer::from_url(&config.target);
                        server.http =
                            Some(http_server(&run.server_header, &config.target, &trust)?);
                        server
                    } else {
                        StdioServer::new(&config.target)
                    };
                    let found = rikyu_evals_mcp::schemas::discover(&server).await?;
                    if digest(&found) != inventory.keys.tool_schema {
                        return Err("tool schema changed before execution".into());
                    }
                    run_matrix(
                        &[selected],
                        &[Box::new(provider)],
                        &RunConfig {
                            principal: None,
                            run_id: run_id.clone(),
                            directory: cell_dir,
                            server,
                            trials: 5,
                            max_turns: run.matrix.max_turns,
                            max_tool_calls: run.max_tool_calls,
                            max_calls: run.max_calls.saturating_sub(requests),
                            release: false,
                            state_mode: run.state_mode,
                        },
                    )
                    .await
                } else {
                    let server = if profile["transport"] == "streamable-http" {
                        let mut server = StdioServer::from_url(&config.target);
                        server.http =
                            Some(http_server(&run.server_header, &config.target, &trust)?);
                        server
                    } else {
                        StdioServer::new(&config.target)
                    };
                    let found = rikyu_evals_mcp::schemas::discover(&server).await?;
                    if digest(&found) != inventory.keys.tool_schema {
                        return Err("tool schema changed before execution".into());
                    }
                    run_headless(
                        &[selected],
                        &HeadlessConfig {
                            principal: None,
                            state_mode: run.state_mode,
                            client_isolation: run.client_isolation,
                            binary: run.claude_bin.clone(),
                            sandbox: if server.http.is_some() {
                                PathBuf::new()
                            } else {
                                PathBuf::from(&config.target)
                            },
                            http: server.http,
                            directory: cell_dir,
                            run_id: run_id.clone(),
                            permission_mode: run.permission_mode.clone(),
                            client_version: config.gated_clients[0].version.clone(),
                            client_model: run.client_model.clone(),
                            client_tools: run.client_tools.clone(),
                            date: format!(
                                "unix:{}",
                                SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
                            ),
                            trials: 5,
                            max_client_runs: run.max_client_runs.saturating_sub(clients),
                            timeout: Duration::from_secs(run.client_timeout),
                            gated: true,
                        },
                    )
                    .await
                }
            }
            .await;
            match attempt {
                Ok(mut result) => {
                    result.trust = trust.record.clone();
                    result.qualification.status = qualification;
                    result.write(&directory.join(digest(&serde_json::json!(cell))))?;
                    requests += result.requests;
                    clients += result.rows.iter().filter(|r| r.client.is_some()).count();
                    for row in result.rows {
                        if row.complete {
                            current.push(release::Evidence::from_row(
                                format!("{cell}#{}", row.trial + 1),
                                run_id.clone(),
                                SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
                                inventory.keys.clone(),
                                &row,
                            ));
                        }
                    }
                }
                Err(e) => execution_errors.push(format!("{cell}: {}", scrub_text(&e.to_string()))),
            }
        }
        report = release::check(
            &inventory,
            &evidence,
            &current,
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        );
        if !execution_errors.is_empty() {
            report.exit_code = 1;
            report.reasons.extend(execution_errors);
        }
        std::fs::create_dir_all(&directory)?;
        let saved: Vec<_> = evidence.iter().chain(&current).collect();
        rikyu_evals_cli::report::private_write(
            &directory.join("evidence.json"),
            &serde_json::to_string_pretty(&saved)?,
        )?;
        rikyu_evals_cli::report::private_write(
            &directory.join("release.json"),
            &serde_json::to_string_pretty(&report)?,
        )?;
    }
    println!("{}", report.summary());
    println!("inventory digest: {}", report.inventory_digest);
    for reason in &report.reasons {
        println!("{reason}");
    }
    println!("plan: {} slots to run", report.to_run.len());
    for slot in &report.to_run {
        println!("pending slot: {slot}");
    }
    if let Some(output) = &run.output {
        std::fs::create_dir_all(output)?;
        rikyu_evals_cli::report::private_write(
            &output.join("release.json"),
            &serde_json::to_string_pretty(&report)?,
        )?;
    }
    if !run.plan {
        println!(
            "release verdict: {}",
            if report.exit_code == 0 {
                "PASS"
            } else {
                "FAIL"
            }
        );
    }
    Ok(report.exit_code)
}
