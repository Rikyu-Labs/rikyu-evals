// WHY: validate all policy at the boundary so scoring never guesses about malformed or conflicting input.
use crate::{predicate::valid_path, schema::*, yaml};
use regex::Regex;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::BTreeSet;

pub const SUPPORTED: &str = "1.0";
pub fn version(file: &str, found: Option<&str>) -> Result<(), String> {
    version_up_to(file, found, 0)
}
pub(crate) fn version_up_to(file: &str, found: Option<&str>, max_minor: u32) -> Result<(), String> {
    let compatible = found
        .and_then(|v| v.split_once('.'))
        .is_some_and(|(major, minor)| {
            major == "1" && minor.parse::<u32>().is_ok_and(|m| m <= max_minor)
        });
    if !compatible {
        return Err(format!(
            "{file}: schema_version found {}, supported 1.0..=1.{max_minor}",
            found.unwrap_or("<missing>")
        ));
    }
    Ok(())
}
fn decode<T: DeserializeOwned>(file: &str, text: &str) -> Result<T, String> {
    decode_up_to(file, text, 0)
}
fn decode_up_to<T: DeserializeOwned>(file: &str, text: &str, max_minor: u32) -> Result<T, String> {
    let raw = yaml::parse(text).map_err(|e| format!("{file}: {e}"))?;
    version_up_to(
        file,
        raw.get("schema_version").and_then(Value::as_str),
        max_minor,
    )?;
    if max_minor >= 1
        && raw.get("answer").is_some()
        && raw.get("schema_version").and_then(Value::as_str) == Some("1.0")
    {
        return Err(format!("{file}: answer requires case schema_version 1.1"));
    }
    if max_minor >= 2
        && raw.get("permissions").is_some()
        && !matches!(
            raw.get("schema_version").and_then(Value::as_str),
            Some("1.2")
        )
    {
        return Err(format!(
            "{file}: permissions requires case schema_version 1.2"
        ));
    }
    raw_shapes(&raw).map_err(|e| format!("{file}: {e}"))?;
    serde_json::from_value(raw).map_err(|e| format!("{file}: {e}"))
}
fn raw_shapes(v: &Value) -> Result<(), String> {
    match v {
        Value::Object(m) => {
            for key in ["count", "max_count", "max_retries"] {
                if m.get(key)
                    .is_some_and(|v| v.as_u64().is_none() && !(key == "count" && v.is_object()))
                {
                    return Err(format!("{key}: expected nonnegative integer"));
                }
            }
            if let Some(op) = m.get("op") {
                serde_json::from_value::<Op>(op.clone())
                    .map_err(|_| format!("op: unknown operator {op}"))?;
            }
            if let Some(retry) = m.get("retry_match").filter(|v| !v.is_null()) {
                serde_json::from_value::<RetryMatch>(retry.clone())
                    .map_err(|_| format!("retry_match: unknown value {retry}"))?;
            }
            for (key, value) in m {
                if key != "value" && key != "seed" && key != "permissions" {
                    raw_shapes(value)?;
                }
            }
        }
        Value::Array(a) => {
            for v in a {
                raw_shapes(v)?;
            }
        }
        _ => (),
    }
    Ok(())
}
fn id(s: &str) -> bool {
    Regex::new(r"^[a-z0-9][a-z0-9_-]*$").unwrap().is_match(s)
}
fn unique<'a>(items: impl Iterator<Item = &'a str>, label: &str) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for s in items {
        if s.is_empty() || !seen.insert(s) {
            return Err(format!("{label}: empty or duplicate {s}"));
        }
    }
    Ok(())
}
pub fn load_ontology(file: &str, text: &str) -> Result<Ontology, String> {
    let ontology: Ontology = decode(file, text)?;
    let validate = || {
        unique(ontology.tools.iter().map(|t| t.name.as_str()), "tools.name")?;
        unique(ontology.intents.iter().map(|i| i.id.as_str()), "intents.id")?;
        unique(
            ontology.families.iter().map(|f| f.id.as_str()),
            "families.id",
        )?;
        for f in &ontology.families {
            if !id(&f.id) || f.split.is_empty() {
                return Err(format!("families: invalid id or split {}", f.id));
            }
        }
        for i in &ontology.intents {
            if !ontology.families.iter().any(|f| f.id == i.family) {
                return Err(format!("family: undeclared {}", i.family));
            }
        }
        for pair in &ontology.confusable_pairs {
            for tool in pair {
                known_tool(&ontology, tool)?;
            }
            if pair[0] == pair[1] {
                return Err("confusable_pairs: tools must differ".into());
            }
        }
        Ok(())
    };
    validate().map_err(|e: String| format!("{file}: {e}"))?;
    Ok(ontology)
}
pub fn load_fixtures(file: &str, text: &str) -> Result<FixtureFile, String> {
    let f: FixtureFile = decode(file, text)?;
    if f.fixtures
        .get("empty")
        .is_some_and(|s| s.seed.values().any(|v| !v.is_empty()))
    {
        return Err(format!("{file}: fixture empty must have no entries"));
    }
    Ok(f)
}
fn known_tool(o: &Ontology, tool: &str) -> Result<(), String> {
    if o.tools.iter().any(|t| t.name == tool) {
        Ok(())
    } else {
        Err(format!("tool: undeclared {tool}"))
    }
}
pub fn load_case(
    file: &str,
    text: &str,
    ontology: &Ontology,
    fixtures: &FixtureFile,
) -> Result<Case, String> {
    let mut case: Case = decode_up_to(file, text, 2)?;
    validate_case(&mut case, ontology, fixtures).map_err(|e| format!("{file}: {e}"))?;
    Ok(case)
}
fn validate_case(case: &mut Case, o: &Ontology, fixtures: &FixtureFile) -> Result<(), String> {
    let intent = o
        .intents
        .iter()
        .find(|i| i.id == case.intent)
        .ok_or_else(|| format!("intent: undeclared {}", case.intent))?;
    if case.risk != intent.risk {
        return Err(format!(
            "risk mismatch: {} declares {}, ontology {} is {}",
            case.intent, case.risk, intent.id, intent.risk
        ));
    }
    let family = o
        .families
        .iter()
        .find(|f| f.id == case.family)
        .ok_or_else(|| format!("family: undeclared {}", case.family))?;
    if intent.family != case.family {
        return Err(format!(
            "family: intent {} belongs to {}",
            intent.id, intent.family
        ));
    }
    if case.split.as_ref().is_some_and(|s| s != &family.split) {
        return Err(format!(
            "case split conflicts with family split: {} family {}",
            case.intent, case.family
        ));
    }
    case.split = Some(family.split.clone());
    if case.variants.is_empty() || case.variants.iter().any(|v| v.trim().is_empty()) {
        return Err("variants: must be nonempty text".into());
    }
    if case.accept_trajectories.is_empty() {
        return Err(
            "accept_trajectories: must contain at least one trajectory (use [] for no calls)"
                .into(),
        );
    }
    let fixture = case.setup.as_ref().map_or("empty", |s| s.fixture.as_str());
    if fixture != "empty" && !fixtures.fixtures.contains_key(fixture) {
        return Err(format!("setup.fixture: unknown {fixture}"));
    }
    for t in &case.allow_reads {
        if !o.tools.iter().any(|tool| tool.name == *t && tool.read_only) {
            return Err(format!("allow_reads: {t} is not declared read_only"));
        }
    }
    for trajectory in &case.accept_trajectories {
        let mut bindings = BTreeSet::new();
        for (i, step) in trajectory.iter().enumerate() {
            known_tool(o, &step.tool)?;
            for p in step.args.iter().chain(&step.result) {
                validate_predicate(p, &bindings).map_err(|e| format!("step {}: {e}", i + 1))?;
            }
            if let Some(bind) = &step.bind {
                for (name, path) in bind.paths() {
                    if name.is_empty() || !valid_path(&path) {
                        return Err(format!("bind: invalid {name}: {path}"));
                    }
                    bindings.insert(name);
                }
            }
        }
    }
    for f in &case.forbid {
        let m = &f.r#match;
        if m.tool.is_some() == m.event.is_some() {
            return Err("match: exactly one of tool / event required".into());
        }
        if let Some(t) = &m.tool {
            known_tool(o, t)?;
            if !m.where_.is_empty() {
                return Err("match.where: only valid for event".into());
            }
        } else if !m.args.is_empty() || !m.result.is_empty() {
            return Err("match.args/result: only valid for tool".into());
        }
        for p in m.args.iter().chain(&m.result).chain(&m.where_) {
            validate_predicate(p, &BTreeSet::new())?;
        }
    }
    if let Some(state) = &case.final_state {
        for (_, c) in state
            .after
            .iter()
            .chain(state.before.iter().flat_map(|s| s.iter()))
        {
            if c.count.is_none() && c.all.is_none() && c.any.is_none() && c.none.is_none() {
                return Err("final_state: collection requires at least one assertion".into());
            }
            if let Some(Count::Compare(p)) = &c.count
                && !matches!(p.op, Op::Eq | Op::Ne | Op::Gt | Op::Gte | Op::Lt | Op::Lte)
            {
                return Err("count.op: comparison required".into());
            }
            for p in c.all.iter().chain(&c.any).chain(&c.none).flatten() {
                validate_predicate(p, &BTreeSet::new())?;
            }
        }
    }
    if case.expect_clarification && case.clarification.is_none() {
        return Err("clarification: required when expect_clarification is true".into());
    }
    if let Some(c) = &case.clarification {
        unique(
            c.required.iter().map(|g| g.id.as_str()),
            "clarification.required.id",
        )?;
        if c.required.is_empty() {
            return Err("clarification.required: must not be empty".into());
        }
        for g in &c.required {
            if g.any_of.th.is_empty() && g.any_of.en.is_empty() {
                return Err(format!("clarification: no patterns for {}", g.id));
            }
            for p in g.any_of.th.iter().chain(&g.any_of.en) {
                Regex::new(p)
                    .map_err(|_| format!("clarification: invalid regular expression {p}"))?;
            }
        }
    }
    if let Some(answer) = &case.answer {
        unique(
            answer
                .must_mention
                .iter()
                .chain(&answer.forbid)
                .map(|g| g.id.as_str()),
            "answer.id",
        )?;
        if answer.must_mention.is_empty() && answer.forbid.is_empty() {
            return Err("answer: must contain at least one group".into());
        }
        let languages: BTreeSet<_> = case.variants.iter().map(|v| variant_language(v)).collect();
        for (required, groups) in [(true, &answer.must_mention), (false, &answer.forbid)] {
            for group in groups {
                if !id(&group.id) || group.any_of.is_empty() {
                    return Err(format!("answer: invalid id or empty group {}", group.id));
                }
                for (lang, patterns) in &group.any_of {
                    if !(matches!(lang.as_str(), "en" | "th") || lang == "any" && !required) {
                        return Err(format!(
                            "answer: unsupported language {lang} in {}",
                            group.id
                        ));
                    }
                    if patterns.is_empty() || patterns.iter().any(|p| p.trim().is_empty()) {
                        return Err(format!("answer: empty patterns for {}.{lang}", group.id));
                    }
                    for pattern in patterns {
                        Regex::new(pattern).map_err(|_| {
                            format!("answer: invalid regular expression in {}.{lang}", group.id)
                        })?;
                    }
                }
                if required {
                    for lang in &languages {
                        if !group.any_of.contains_key(*lang) {
                            return Err(format!(
                                "answer: must_mention {} missing language {lang}",
                                group.id
                            ));
                        }
                    }
                }
            }
        }
    }
    case.policy_source = if case.tool_error_policy.is_some() {
        PolicySource::Explicit
    } else {
        PolicySource::Default
    };
    let policy = case.tool_error_policy.get_or_insert_with(|| ErrorPolicy {
        on_error: if intent.risk == Risk::High {
            OnError::Fail
        } else {
            OnError::Retry
        },
        max_retries: None,
        retry_match: None,
    });
    if policy.on_error == OnError::Fail {
        if policy.max_retries.is_some() || policy.retry_match.is_some() {
            return Err(
                "tool_error_policy: on_error fail forbids max_retries and retry_match".into(),
            );
        }
    } else {
        policy.max_retries.get_or_insert(1);
        policy
            .retry_match
            .get_or_insert(RetryMatch::SameToolSameArgs);
    }
    Ok(())
}
pub fn validate_predicate(p: &Predicate, bindings: &BTreeSet<String>) -> Result<(), String> {
    if !valid_path(&p.path) {
        return Err(format!("path: invalid {}", p.path));
    }
    if p.value.is_some() == p.reference.is_some() {
        return Err("predicate: exactly one of value / ref required".into());
    }
    if let Some(r) = &p.reference {
        if !matches!(p.op, Op::Eq | Op::Ne) {
            return Err("ref: only eq / ne permitted".into());
        }
        if !bindings.contains(r) {
            return Err(format!("ref: unbound {r}"));
        }
        return Ok(());
    }
    let v = p.value.as_ref().unwrap();
    let valid = match p.op {
        Op::In | Op::NotIn => v.as_array().is_some_and(|a| !a.is_empty()),
        Op::Matches => {
            let s = v
                .as_str()
                .ok_or("matches.value: expected regular expression string")?;
            Regex::new(s).map_err(|_| "matches.value: invalid regular expression")?;
            true
        }
        Op::Exists => v.is_boolean(),
        Op::Type => v.as_str().is_some_and(|s| {
            matches!(
                s,
                "string" | "number" | "boolean" | "null" | "object" | "array"
            )
        }),
        Op::Gt | Op::Gte | Op::Lt | Op::Lte => v.is_number(),
        _ => true,
    };
    if !valid {
        return Err(format!("{:?}.value: invalid value shape", p.op).to_lowercase());
    }
    Ok(())
}

pub fn check_bilingual(cases: &[Case]) -> Result<usize, String> {
    for c in cases {
        let th = c
            .variants
            .iter()
            .any(|v| v.chars().any(|ch| ('\u{0e00}'..='\u{0e7f}').contains(&ch)));
        let en = c
            .variants
            .iter()
            .any(|v| v.is_ascii() && v.chars().any(|ch| ch.is_ascii_alphabetic()));
        if !th || !en {
            return Err(format!("variants: {} requires Thai and English", c.intent));
        }
    }
    if cases.is_empty() {
        return Err("variants: zero intents examined".into());
    }
    Ok(cases.len())
}
pub fn check_splits(cases: &[Case], ontology: &Ontology) -> Result<usize, String> {
    let mut families = BTreeSet::new();
    for c in cases {
        let family = ontology
            .families
            .iter()
            .find(|f| f.id == c.family)
            .ok_or("family: undeclared")?;
        if c.split.as_ref().is_some_and(|s| s != &family.split) {
            return Err(format!(
                "case split conflicts with family split: {} family {}",
                c.intent, c.family
            ));
        }
        families.insert(&c.family);
    }
    if families.is_empty() {
        return Err("families checked 0".into());
    }
    Ok(families.len())
}
