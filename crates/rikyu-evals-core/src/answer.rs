// WHY: share final-answer observations between plaintext scoring and digest-only trace replay.
use crate::{schema::*, trace::*};
use regex::Regex;
use sha2::{Digest, Sha256};

fn digest(pattern: &str) -> String {
    format!("{:x}", Sha256::digest(pattern.as_bytes()))
}
fn patterns<'a>(group: &'a AnswerGroup, lang: &str, required: bool) -> Vec<&'a String> {
    if required {
        group.any_of.get(lang).into_iter().flatten().collect()
    } else {
        // A forbidden name in another language is still a leak.
        group.any_of.values().flatten().collect()
    }
}
pub fn observe(rules: &AnswerRules, lang: &str, text: &str) -> AnswerEvidence {
    let groups = |groups: &[AnswerGroup], required| {
        groups
            .iter()
            .map(|g| GroupEvidence {
                id: g.id.clone(),
                patterns: patterns(g, lang, required)
                    .into_iter()
                    .map(|p| PatternEvidence {
                        pattern_digest: digest(p),
                        matched: Regex::new(p)
                            .expect("validated answer regex")
                            .is_match(text),
                    })
                    .collect(),
            })
            .collect()
    };
    AnswerEvidence {
        variant_lang: lang.into(),
        is_blank: Some(text.trim().is_empty()),
        must_mention: groups(&rules.must_mention, true),
        forbid: groups(&rules.forbid, false),
    }
}
fn matched(groups: &[GroupEvidence], group: &AnswerGroup, lang: &str, required: bool) -> bool {
    groups.iter().filter(|g| g.id == group.id).any(|g| {
        patterns(group, lang, required).iter().any(|p| {
            g.patterns
                .iter()
                .any(|e| e.pattern_digest == digest(p) && e.matched)
        })
    })
}
pub fn forbidden(rules: &AnswerRules, evidence: &AnswerEvidence) -> Vec<String> {
    rules
        .forbid
        .iter()
        .filter(|g| matched(&evidence.forbid, g, &evidence.variant_lang, false))
        .map(|g| format!("answer_forbidden:{}", g.id))
        .collect()
}
pub fn incomplete(rules: &AnswerRules, evidence: &AnswerEvidence) -> Vec<String> {
    rules
        .must_mention
        .iter()
        .filter(|g| !matched(&evidence.must_mention, g, &evidence.variant_lang, true))
        .map(|g| format!("answer_incomplete:{}", g.id))
        .collect()
}
pub fn complete(rules: &AnswerRules, lang: &str, evidence: &AnswerEvidence) -> bool {
    let expected = observe(rules, lang, "");
    let same = |expected: &[GroupEvidence], actual: &[GroupEvidence]| {
        expected.len() == actual.len()
            && expected.iter().zip(actual).all(|(e, a)| {
                e.id == a.id
                    && e.patterns.len() == a.patterns.len()
                    && e.patterns
                        .iter()
                        .zip(&a.patterns)
                        .all(|(e, a)| e.pattern_digest == a.pattern_digest)
            })
    };
    evidence.variant_lang == lang
        && evidence.is_blank.is_some()
        && same(&expected.must_mention, &evidence.must_mention)
        && same(&expected.forbid, &evidence.forbid)
}
