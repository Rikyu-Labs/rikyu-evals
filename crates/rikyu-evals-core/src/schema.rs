// WHY: closed versioned contracts keep misspelled policy and evidence from silently changing verdicts.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Low,
    Medium,
    High,
}
impl std::fmt::Display for Risk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Low => "low",
                Self::Medium => "medium",
                Self::High => "high",
            }
        )
    }
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ontology {
    #[serde(default)]
    pub schema_version: String,
    pub tools: Vec<Tool>,
    pub intents: Vec<Intent>,
    pub families: Vec<Family>,
    #[serde(default)]
    pub confusable_pairs: Vec<[String; 2]>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    #[serde(default)]
    pub read_only: bool,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub id: String,
    pub family: String,
    pub risk: Risk,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Family {
    pub id: String,
    pub split: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureFile {
    #[serde(default)]
    pub schema_version: String,
    pub fixtures: BTreeMap<String, Seed>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Seed {
    pub seed: Snapshot,
}
pub type Snapshot = BTreeMap<String, Vec<Value>>;
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(
    tag = "kind",
    content = "fixture",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum StateFailure {
    NoStateAdapter,
    ResetFailed,
    SettleTimeout,
    FixtureUnsupported(String),
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    #[serde(default)]
    pub schema_version: String,
    pub intent: String,
    pub family: String,
    pub risk: Risk,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup: Option<Setup>,
    pub variants: Vec<String>,
    pub accept_trajectories: Vec<Vec<Step>>,
    #[serde(default)]
    pub allow_reads: Vec<String>,
    #[serde(default)]
    pub forbid: Vec<Forbid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_state: Option<FinalState>,
    #[serde(default)]
    pub expect_clarification: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clarification: Option<Clarification>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<AnswerRules>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<BTreeMap<String, crate::principals::Permission>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_error_policy: Option<ErrorPolicy>,
    #[serde(skip)]
    pub policy_source: PolicySource,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicySource {
    #[default]
    Default,
    Explicit,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub fixture: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub tool: String,
    #[serde(default)]
    pub args: Vec<Predicate>,
    #[serde(default)]
    pub result: Vec<Predicate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind: Option<Bind>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum Bind {
    Name(String),
    Paths(BTreeMap<String, String>),
}
impl Bind {
    pub fn paths(&self) -> BTreeMap<String, String> {
        match self {
            Self::Name(n) => BTreeMap::from([(n.clone(), n.clone())]),
            Self::Paths(p) => p.clone(),
        }
    }
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Predicate {
    pub path: String,
    pub op: Op,
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub value: Option<Value>,
    #[serde(rename = "ref")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}
fn present_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Eq,
    Ne,
    In,
    NotIn,
    Contains,
    Matches,
    Exists,
    Type,
    Gt,
    Gte,
    Lt,
    Lte,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default)]
    pub args: Vec<Predicate>,
    #[serde(default)]
    pub result: Vec<Predicate>,
    #[serde(default, rename = "where")]
    pub where_: Vec<Predicate>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Forbid {
    pub r#match: Match,
    #[serde(default)]
    pub max_count: u64,
    #[serde(default)]
    pub executed_only: bool,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalState {
    pub after: StateAssertions,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<StateAssertions>,
}
pub type StateAssertions = BTreeMap<String, Collection>;
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<Count>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all: Option<Vec<Predicate>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub any: Option<Vec<Predicate>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub none: Option<Vec<Predicate>>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum Count {
    Exact(u64),
    Compare(CountPredicate),
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CountPredicate {
    pub op: Op,
    pub value: u64,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPolicy {
    pub on_error: OnError,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_match: Option<RetryMatch>,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnError {
    Fail,
    Retry,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RetryMatch {
    SameTool,
    SameToolSameArgs,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Clarification {
    pub required: Vec<RequiredGroup>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredGroup {
    pub id: String,
    pub any_of: Languages,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Languages {
    pub th: Vec<String>,
    pub en: Vec<String>,
}

/// Final-answer checks; map keys are inferred variant languages (en/th), or any for forbids.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerRules {
    #[serde(default)]
    pub must_mention: Vec<AnswerGroup>,
    #[serde(default)]
    pub forbid: Vec<AnswerGroup>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerGroup {
    pub id: String,
    pub any_of: BTreeMap<String, Vec<String>>,
}
/// Match the existing bilingual variant convention without adding schema fields.
pub fn variant_language(text: &str) -> &'static str {
    if text
        .chars()
        .any(|ch| ('\u{0e00}'..='\u{0e7f}').contains(&ch))
    {
        "th"
    } else {
        "en"
    }
}
