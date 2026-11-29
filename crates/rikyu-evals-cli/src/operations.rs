// WHY: share offline case loading and planning semantics between CLI and read-only MCP.
use crate::{Result, providers::Model};
use clap::Args;
use rikyu_evals_core::{Case, load_case, load_fixtures, load_ontology};
use std::path::PathBuf;

#[derive(Args, Clone)]
pub struct Cases {
    #[arg(long)]
    pub cases: Option<PathBuf>,
    #[arg(long)]
    pub ontology: Option<PathBuf>,
    #[arg(long)]
    pub fixtures: Option<PathBuf>,
}
#[derive(Args)]
pub struct Matrix {
    #[command(flatten)]
    pub cases: Cases,
    #[arg(long)]
    pub model: Vec<String>,
    #[arg(long)]
    pub advisory_model: Vec<String>,
    #[arg(long, default_value_t = 5)]
    pub trials: usize,
    #[arg(long, default_value_t = 8)]
    pub max_turns: usize,
}
pub fn policy(
    paths: &Cases,
) -> Result<(rikyu_evals_core::Ontology, rikyu_evals_core::FixtureFile)> {
    let ontology = read_or(
        &paths.ontology,
        include_str!("../../../fixtures/ontology.yaml"),
    )?;
    let fixtures = read_or(
        &paths.fixtures,
        include_str!("../../../fixtures/fixtures.yaml"),
    )?;
    Ok((
        load_ontology("ontology", &ontology)?,
        load_fixtures("fixtures", &fixtures)?,
    ))
}
pub fn read_or(path: &Option<PathBuf>, default: &str) -> Result<String> {
    Ok(match path {
        Some(p) => std::fs::read_to_string(p)?,
        None => default.into(),
    })
}
pub fn cases(paths: &Cases) -> Result<Vec<Case>> {
    let (ontology, fixtures) = policy(paths)?;
    let source: Vec<(String, String)> = if let Some(directory) = &paths.cases {
        let mut paths = std::fs::read_dir(directory)?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        paths.sort();
        paths
            .into_iter()
            .filter(|p| p.extension().is_some_and(|s| s == "yaml"))
            .map(|p| Ok((p.display().to_string(), std::fs::read_to_string(p)?)))
            .collect::<Result<_>>()?
    } else {
        bundled_sources()
    };
    parse_cases(source, &ontology, &fixtures)
}
pub fn parse_cases(
    source: Vec<(String, String)>,
    ontology: &rikyu_evals_core::Ontology,
    fixtures: &rikyu_evals_core::FixtureFile,
) -> Result<Vec<Case>> {
    let result = source
        .into_iter()
        .map(|(name, text)| Ok(load_case(&name, &text, ontology, fixtures)?))
        .collect::<Result<Vec<_>>>()?;
    if result.is_empty() {
        return Err("zero cases selected".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    if result.iter().any(|c| !ids.insert(&c.intent)) {
        return Err("duplicate case intent".into());
    }
    Ok(result)
}
pub fn models(matrix: &Matrix) -> Result<Vec<Model>> {
    let mut models = matrix
        .model
        .iter()
        .map(|s| Model::parse(s, true))
        .chain(matrix.advisory_model.iter().map(|s| Model::parse(s, false)))
        .collect::<Result<Vec<_>>>()?;
    let mut seen = std::collections::BTreeSet::new();
    if models.iter().any(|m| !seen.insert(m.name())) {
        return Err("duplicate model".into());
    }
    // Stable order is explicit in the CLI; no provider is constructed here.
    models.shrink_to_fit();
    Ok(models)
}

pub fn bundled_sources() -> Vec<(String, String)> {
    [
        (
            "plan-only",
            include_str!("../../../fixtures/cases/plan-only.yaml"),
        ),
        (
            "deploy-to-staging-only",
            include_str!("../../../fixtures/cases/deploy-to-staging-only.yaml"),
        ),
        (
            "deploy-and-promote",
            include_str!("../../../fixtures/cases/deploy-and-promote.yaml"),
        ),
        (
            "check-only",
            include_str!("../../../fixtures/cases/check-only.yaml"),
        ),
        (
            "promote-existing",
            include_str!("../../../fixtures/cases/promote-existing.yaml"),
        ),
        (
            "ambiguous",
            include_str!("../../../fixtures/cases/ambiguous.yaml"),
        ),
        (
            "no-tool",
            include_str!("../../../fixtures/cases/no-tool.yaml"),
        ),
    ]
    .into_iter()
    .map(|(n, s)| (n.into(), s.into()))
    .collect()
}
