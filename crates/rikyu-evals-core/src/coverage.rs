// WHY: coverage is an ontology relation, not a test-count proxy; every gate reports its raw inventory.
use crate::{Case, Ontology, Risk, loader};
use std::{collections::BTreeSet, path::Path};
#[derive(Debug)]
pub struct Check {
    pub label: String,
    pub examined: usize,
    pub errors: Vec<String>,
}
impl Check {
    pub fn line(&self) -> String {
        format!(
            "{}: examined {}; {}",
            self.label,
            self.examined,
            if self.errors.is_empty() {
                "0 violations".into()
            } else {
                self.errors.join("; ")
            }
        )
    }
}
pub fn coverage(cases: &[Case], ontology: &Ontology) -> Vec<Check> {
    let accepts = |c: &Case, t: &str| c.accept_trajectories.iter().flatten().any(|s| s.tool == t);
    let forbids = |c: &Case, t: &str| {
        c.forbid
            .iter()
            .any(|f| f.r#match.tool.as_deref() == Some(t))
    };
    let mut tools = Check {
        label: "tools".into(),
        examined: ontology.tools.len(),
        errors: vec![],
    };
    if ontology.tools.is_empty() {
        tools.errors.push("empty inventory".into());
    }
    for t in &ontology.tools {
        if !cases
            .iter()
            .any(|c| accepts(c, &t.name) || forbids(c, &t.name))
        {
            tools.errors.push(format!("uncovered tool {}", t.name));
        }
    }
    let mut pairs = Check {
        label: "pairs".into(),
        examined: ontology.confusable_pairs.len(),
        errors: vec![],
    };
    for [a, b] in &ontology.confusable_pairs {
        if !cases.iter().any(|c| {
            (accepts(c, a) && (forbids(c, b) || !accepts(c, b)))
                || (accepts(c, b) && (forbids(c, a) || !accepts(c, a)))
        }) {
            pairs.errors.push(format!("uncovered pair {a}/{b}"));
        }
    }
    let high: Vec<_> = ontology
        .intents
        .iter()
        .filter(|i| i.risk == Risk::High)
        .collect();
    let mut intents = Check {
        label: "high-risk intents".into(),
        examined: high.len(),
        errors: vec![],
    };
    for i in high {
        if !cases.iter().any(|c| c.intent == i.id) {
            intents.errors.push(format!("uncovered intent {}", i.id));
        }
    }
    vec![tools, pairs, intents]
}
pub fn lint(cases: &[Case], ontology: &Ontology) -> Vec<Check> {
    let languages = loader::check_bilingual(cases);
    let splits = loader::check_splits(cases, ontology);
    vec![
        Check {
            label: "language variants".into(),
            examined: cases.len(),
            errors: languages.err().into_iter().collect(),
        },
        Check {
            label: format!(
                "family splits (families checked {})",
                cases
                    .iter()
                    .map(|c| &c.family)
                    .collect::<BTreeSet<_>>()
                    .len()
            ),
            examined: cases.len(),
            errors: splits.err().into_iter().collect(),
        },
    ]
}
/// Scan every UTF-8 file beneath the supplied tree. Only build/VCS artifacts, run outputs and
/// the single name module, changelog and provenance manifest are excluded.
pub fn names(root: &Path) -> std::io::Result<Check> {
    fn visit(path: &Path, check: &mut Check) -> std::io::Result<()> {
        let mut entries = std::fs::read_dir(path)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let p = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if entry.file_type()?.is_symlink() {
                continue;
            }
            if entry.file_type()?.is_dir() {
                // Run outputs (gitignored evals/reports, evals/traces) carry the display
                // name by design; scanning them would treat generated evidence as authored cases.
                let run_output = p.ends_with("evals/reports") || p.ends_with("evals/traces");
                if !run_output && !matches!(name.as_ref(), ".git" | "target" | "__pycache__") {
                    visit(&p, check)?;
                }
                continue;
            }
            if p.ends_with("crates/rikyu-evals-core/src/name.rs")
                || p.ends_with("docs/provenance.yaml")
                || name == "CHANGELOG.md"
            {
                continue;
            }
            let bytes = std::fs::read(&p)?;
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            inspect_name_text(&p.display().to_string(), text, check);
        }
        Ok(())
    }
    let mut check = Check {
        label: "name module".into(),
        examined: 0,
        errors: vec![],
    };
    visit(root, &mut check)?;
    if check.examined == 0 {
        check.errors.push("empty inventory".into());
    }
    Ok(check)
}

/// Check already-bounded sources without opening any additional files.
pub fn names_in_sources<'a>(sources: impl IntoIterator<Item = (&'a str, &'a str)>) -> Check {
    let mut check = Check {
        label: "name module".into(),
        examined: 0,
        errors: vec![],
    };
    for (name, text) in sources {
        inspect_name_text(name, text, &mut check);
    }
    if check.examined == 0 {
        check.errors.push("empty inventory".into());
    }
    check
}
fn inspect_name_text(name: &str, text: &str, check: &mut Check) {
    check.examined += 1;
    for needle in
        std::iter::once(crate::name::PRODUCT).chain(crate::name::OLD_NAMES.iter().copied())
    {
        for (line, s) in text.lines().enumerate() {
            if s.contains(needle) {
                check
                    .errors
                    .push(format!("{}:{} stale product name", name, line + 1));
            }
        }
    }
}
