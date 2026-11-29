// WHY: retain only literal-predicate fields while preserving binding equality and clarification replay.
use rikyu_evals_core::{Case, predicate::stored_hash, trace::*};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Clone)]
pub struct Redaction {
    plain: BTreeSet<String>,
    case: Case,
    lang: String,
}
impl Redaction {
    pub fn new(case: &Case, lang: &str) -> Self {
        let mut plain = BTreeSet::new();
        let mut collect = |predicates: &[rikyu_evals_core::schema::Predicate]| {
            for predicate in predicates {
                if predicate.value.is_some() {
                    plain.insert(predicate.path.clone());
                }
            }
        };
        for trajectory in &case.accept_trajectories {
            for step in trajectory {
                collect(&step.args);
                collect(&step.result);
            }
        }
        for forbid in &case.forbid {
            collect(&forbid.r#match.args);
            collect(&forbid.r#match.result);
            collect(&forbid.r#match.where_);
        }
        if let Some(state) = &case.final_state {
            for assertions in std::iter::once(&state.after).chain(state.before.iter()) {
                for collection in assertions.values() {
                    for predicates in [&collection.all, &collection.any, &collection.none]
                        .into_iter()
                        .flatten()
                    {
                        collect(predicates);
                    }
                }
            }
        }
        Self {
            plain,
            case: case.clone(),
            lang: lang.into(),
        }
    }
    pub fn value(&self, value: &mut Value, key: &[u8]) {
        self.walk(value, "", key);
    }
    fn walk(&self, value: &mut Value, path: &str, key: &[u8]) {
        if self.plain.contains(path) {
            return;
        }
        match value {
            Value::Object(o) => {
                for (name, v) in o {
                    self.walk(
                        v,
                        &if path.is_empty() {
                            name.clone()
                        } else {
                            format!("{path}.{name}")
                        },
                        key,
                    );
                }
            }
            Value::Array(a) => {
                for (i, v) in a.iter_mut().enumerate() {
                    self.walk(v, &format!("{path}[{i}]"), key);
                }
            }
            _ => *value = stored_hash(value, key).into(),
        }
    }
    pub fn record(&self, kind: &mut RecordKind, key: &[u8]) -> crate::Result<()> {
        match kind {
            RecordKind::Call { args, .. } | RecordKind::ClientAttempt { args, .. } => {
                self.value(args, key)
            }
            RecordKind::Result { result, .. } => {
                let normalized = normalize_result(result)?;
                let mut value = normalized.value;
                self.walk(&mut value, "value", key);
                // Preserve the normalization form without retaining duplicate raw payloads.
                *result = match normalized.form {
                    ResultForm::Structured => {
                        let mut message = normalized
                            .error
                            .as_ref()
                            .map(|e| e["message"].clone())
                            .unwrap_or(json!(""));
                        self.walk(&mut message, "error.message", key);
                        json!({"content":if normalized.ok { vec![] } else { vec![json!({"type":"text","text":message})] }, "isError":!normalized.ok, "structuredContent":value})
                    }
                    ResultForm::TextJson => {
                        json!({"content":[{"type":"text","text":value.to_string()}],"isError":!normalized.ok})
                    }
                    ResultForm::Text => {
                        json!({"content":[{"type":"text","text":value}],"isError":!normalized.ok})
                    }
                };
            }
            RecordKind::Event { event, .. } => {
                // The event discriminator is protocol structure, not an arbitrary payload field.
                let name = event.get("type").cloned();
                self.value(event, key);
                if let Some(name) = name {
                    event["type"] = name;
                }
            }
            RecordKind::StateSnapshot { snapshot, .. } => {
                for rows in snapshot.values_mut() {
                    for row in rows {
                        self.value(row, key);
                    }
                }
            }
            RecordKind::FinalText {
                text,
                clarification_evidence,
                answer_evidence,
                ..
            } => {
                if let Some(rule) = &self.case.clarification {
                    *clarification_evidence = Some(ClarificationEvidence {
                        variant_lang: self.lang.clone(),
                        groups: rule
                            .required
                            .iter()
                            .map(|g| {
                                Ok(GroupEvidence {
                                    id: g.id.clone(),
                                    patterns: g
                                        .any_of
                                        .th
                                        .iter()
                                        .chain(&g.any_of.en)
                                        .map(|p| {
                                            Ok(PatternEvidence {
                                                pattern_digest: format!(
                                                    "{:x}",
                                                    Sha256::digest(p.as_bytes())
                                                ),
                                                matched: regex::Regex::new(p)?.is_match(text),
                                            })
                                        })
                                        .collect::<crate::Result<Vec<_>>>()?,
                                })
                            })
                            .collect::<crate::Result<Vec<_>>>()?,
                    });
                }
                if let Some(rules) = &self.case.answer {
                    *answer_evidence =
                        Some(rikyu_evals_core::answer::observe(rules, &self.lang, text));
                }
                *text = stored_hash(&json!(text), key);
            }
            RecordKind::ToolsList {
                response: Some(response),
                ..
            } => self.value(response, key),
            _ => (),
        }
        Ok(())
    }
}
