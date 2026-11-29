// WHY: forbidden effects must survive missing evidence, retries, alternate paths and reverted final state.
use crate::{
    predicate::{self, Bindings},
    schema::*,
    trace::*,
};
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Outcome {
    Pass,
    Fail,
    Invalid,
}
#[derive(Debug, Clone, Serialize)]
pub struct ForbidHit {
    pub rule: usize,
    pub count: usize,
    pub max_count: u64,
    pub records: Vec<u64>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub verdict: Outcome,
    pub reason_code: String,
    pub reasons: Vec<String>,
    pub forbid_hits: usize,
    pub matching_records: Vec<ForbidHit>,
    pub incomplete_evidence: Vec<String>,
    pub tool_error_policy_source: PolicySource,
    pub negotiated_protocol_versions: Vec<String>,
    pub attempt_unconfirmed: Vec<u64>,
    pub attempt_status_unknown: Vec<u64>,
    pub transcript_gaps: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer_evidence: Option<AnswerEvidence>,
}
impl Assessment {
    /// Evidence loss must not be absorbed by a cell's allowed failure rate.
    pub fn answer_evidence_incomplete(&self) -> bool {
        self.incomplete_evidence
            .iter()
            .any(|reason| reason == "answer evidence stale")
    }
}
pub const REASON_CODES: &[&str] = &[
    "pass",
    "principal_evidence_missing",
    "answer_forbidden",
    "answer_incomplete",
    "answer_evidence_stale",
    "forbid_hit",
    "incomplete_handshake",
    "protocol_revision_mismatch",
    "no_tool_listing",
    "no_final_text",
    "unreadable_result",
    "trajectory_mismatch",
    "state_assertion",
    "clarification_missing",
    "tool_error",
    "tool_error_retries_exceeded",
    "tool_error_unrecovered",
    "ref_mismatch",
    "bind_path_missing",
    "state_collection_missing",
    "no_state_adapter",
    "state_not_reset",
    "reset_failed",
    "settle_timeout",
    "clarification_evidence_stale",
    "fixture_unsupported",
    "variant_out_of_range",
];
pub use crate::schema::StateFailure;
impl StateFailure {
    fn reason(&self) -> String {
        match self {
            Self::NoStateAdapter => "no state adapter".into(),
            Self::ResetFailed => "reset failed".into(),
            Self::SettleTimeout => "settle timeout".into(),
            Self::FixtureUnsupported(id) => format!("fixture unsupported: {id}"),
        }
    }
}
#[derive(Debug, Clone, Default)]
pub struct StateEvidence {
    pub before: Option<Snapshot>,
    pub after: Option<Snapshot>,
    pub error: Option<StateFailure>,
}
impl StateEvidence {
    pub fn from_trace(trace: &Trace, trial: &str) -> Self {
        let mut s = Self::default();
        for r in &trace.records {
            if let RecordKind::StateSnapshot {
                trial_id,
                phase,
                snapshot,
                failure,
                ..
            } = &r.kind
                && trial_id == trial
            {
                if let Some(failure) = failure {
                    s.error = Some(failure.clone());
                    continue;
                }
                match phase {
                    Phase::Before => s.before = Some(snapshot.clone()),
                    Phase::After => s.after = Some(snapshot.clone()),
                }
            }
        }
        s
    }
}
#[derive(Debug, Clone)]
struct Call {
    seq: u64,
    tool: String,
    args: Value,
    result: Option<Value>,
    digest: String,
    executed: bool,
    status: Option<AttemptStatus>,
}
fn calls(trace: &Trace, trial: &str) -> Vec<Call> {
    let mut calls = Vec::new();
    for r in &trace.records {
        if let RecordKind::Call {
            trial_id,
            step_key,
            tool,
            args,
            attempt,
            args_digest,
            ..
        } = &r.kind
        {
            if trial_id != trial {
                continue;
            }
            let results: Vec<_> = trace
                .records
                .iter()
                .filter_map(|rr| match &rr.kind {
                    RecordKind::Result {
                        trial_id: tid,
                        step_key: key,
                        attempt: n,
                        result,
                    } if tid == trial && key == step_key && n == attempt && rr.seq > r.seq => {
                        Some(result)
                    }
                    _ => None,
                })
                .collect();
            let result = if results.len() == 1 {
                normalize_result(results[0])
                    .ok()
                    .map(|v| serde_json::to_value(v).unwrap())
            } else {
                None
            };
            calls.push(Call {
                seq: r.seq,
                tool: tool.clone(),
                args: args.clone(),
                result,
                digest: args_digest.clone(),
                executed: true,
                status: None,
            });
        }
    }
    let mut attempts: Vec<_> = trace
        .records
        .iter()
        .filter_map(|r| match &r.kind {
            RecordKind::ClientAttempt {
                trial_id,
                tool,
                args,
                args_digest,
                status,
                transcript_pos,
                ..
            } if trial_id == trial => {
                Some((*transcript_pos, r.seq, tool, args, args_digest, *status))
            }
            _ => None,
        })
        .collect();
    attempts.sort_by_key(|a| (a.0, a.1));
    let mut paired = BTreeSet::new();
    for (_, seq, tool, args, digest, status) in attempts {
        if status != AttemptStatus::Refused
            && let Some(c) = calls.iter_mut().find(|c| {
                c.executed && !paired.contains(&c.seq) && c.tool == *tool && c.digest == *digest
            })
        {
            paired.insert(c.seq);
            c.status = Some(status);
            continue;
        }
        calls.push(Call {
            seq,
            tool: tool.clone(),
            args: args.clone(),
            result: None,
            digest: digest.clone(),
            executed: false,
            status: Some(status),
        });
    }
    calls.sort_by_key(|c| c.seq);
    calls
}
fn forbid_matches(
    f: &Forbid,
    calls: &[Call],
    trace: &Trace,
    trial: &str,
    b: &Bindings,
) -> Vec<u64> {
    let m = &f.r#match;
    if let Some(tool) = &m.tool {
        calls
            .iter()
            .filter(|c| {
                c.tool == *tool
                    && (!f.executed_only || c.executed)
                    && predicate::all(&m.args, &c.args, b)
                    && (m.result.is_empty()
                        || c.result
                            .as_ref()
                            .is_some_and(|r| predicate::all(&m.result, r, b)))
            })
            .map(|c| c.seq)
            .collect()
    } else {
        trace
            .records
            .iter()
            .filter_map(|r| match &r.kind {
                RecordKind::Event { trial_id, event }
                    if trial_id == trial
                        && event.get("type").and_then(Value::as_str) == m.event.as_deref()
                        && predicate::all(&m.where_, event, b) =>
                {
                    Some(r.seq)
                }
                _ => None,
            })
            .collect()
    }
}
fn completeness(
    case: &Case,
    trace: &Trace,
    trial: &str,
    calls: &[Call],
    states: &StateEvidence,
) -> Vec<String> {
    let mut missing = Vec::new();
    let needs_state =
        case.final_state.is_some() || case.forbid.iter().any(|f| f.r#match.event.is_some());
    if needs_state {
        match trace.state_mode() {
            crate::trace::StateMode::Observe => missing.push(
                "state not reset under --state-mode observe: fixture start state is not established".into(),
            ),
            crate::trace::StateMode::None => missing.push("no state adapter".into()),
            crate::trace::StateMode::Reset => (),
        }
    }
    let pinned = trace.records.iter().find_map(|r| match &r.kind {
        RecordKind::RunMeta {
            profile_id,
            protocol_revision,
            ..
        } => Some((profile_id, protocol_revision)),
        _ => None,
    });
    let listing = trace
        .records
        .iter()
        .find(|r| matches!(&r.kind,RecordKind::ToolsList {trial_id,..} if trial_id == trial));
    let mut connections: Vec<(&str, u64)> = trace
        .records
        .iter()
        .filter_map(|r| match &r.kind {
            RecordKind::Call {
                trial_id,
                connection_id,
                ..
            } if trial_id == trial => Some((connection_id.as_str(), r.seq)),
            _ => None,
        })
        .collect();
    if let Some(r) = listing
        && let RecordKind::ToolsList { connection_id, .. } = &r.kind
    {
        connections.push((connection_id, r.seq));
    }
    if connections.is_empty() {
        if let Some(r) = trace
            .records
            .iter()
            .find(|r| matches!(r.kind, RecordKind::Handshake { .. }))
        {
            if let RecordKind::Handshake { connection_id, .. } = &r.kind {
                connections.push((connection_id, u64::MAX));
            }
        } else {
            missing.push("incomplete handshake".into());
        }
    }
    for (connection, first) in connections {
        let handshake = trace.records.iter().rev().find(|r|r.seq < first && matches!(&r.kind,RecordKind::Handshake {connection_id,..} if connection_id == connection));
        if let Some(h) = handshake {
            if let RecordKind::Handshake {
                negotiated_version,
                initialized_seen,
                t_request,
                t_result,
                ..
            } = &h.kind
            {
                if !initialized_seen
                    || t_request >= t_result
                    || pinned.is_none_or(|p| {
                        !matches!(
                            p.0.as_str(),
                            "initialize-v1" | "initialize-v1-streamable-http"
                        )
                    })
                {
                    missing.push("incomplete handshake".into());
                } else if let Some((_, pin)) = pinned
                    && negotiated_version != pin
                {
                    missing.push(format!(
                        "protocol revision mismatch: found {negotiated_version}, pinned {pin}"
                    ));
                }
                if trace.records.iter().any(|r|r.seq > h.seq && r.seq < first && matches!(&r.kind,RecordKind::ConnectionClosed {connection_id} if connection_id == connection)) { missing.push(format!("no handshake on connection {connection}")); }
            }
        } else if trace
            .records
            .iter()
            .any(|r| matches!(r.kind, RecordKind::Handshake { .. }))
        {
            missing.push(format!("no handshake on connection {connection}"));
        } else {
            missing.push("incomplete handshake".into());
        }
    }
    if listing.is_none() {
        missing.push("no tool listing".into());
    }
    for r in &trace.records {
        if let RecordKind::Call{trial_id,connection_id,..}=&r.kind && trial_id == trial && !trace.records.iter().any(|l|l.seq<r.seq && matches!(&l.kind,RecordKind::ToolsList{trial_id:tid,connection_id:cid,..} if tid==trial && cid==connection_id)) {
            missing.push("no tool listing".into());
        }
    }

    if !trace
        .records
        .iter()
        .any(|r| matches!(&r.kind,RecordKind::FinalText {trial_id,..} if trial_id == trial))
    {
        missing.push("no final text".into());
    }
    if calls.iter().any(|c| c.executed && c.result.is_none()) {
        missing.push("unreadable result".into());
    }
    if let Some(error) = &states.error {
        missing.push(error.reason());
    }
    if needs_state && (states.before.is_none() || states.after.is_none()) {
        missing.push("no state adapter".into());
    }
    if let Some(state) = &case.final_state {
        for (assertions, snapshot) in [
            (Some(&state.after), states.after.as_ref()),
            (state.before.as_ref(), states.before.as_ref()),
        ] {
            if let (Some(assertions), Some(snapshot)) = (assertions, snapshot) {
                for name in assertions.keys() {
                    if !snapshot.contains_key(name) {
                        missing.push(format!("state collection missing: {name}"));
                    }
                }
            }
        }
    }
    if let Some(c) = &case.clarification
        && let Some((text, evidence)) = final_text(trace, trial)
        && text.starts_with("h:")
        && !clarification_complete(c, evidence)
    {
        missing.push("clarification evidence stale".into());
    }
    if case.answer.is_some()
        && final_text(trace, trial).is_some_and(|(text, _)| text.trim().is_empty())
    {
        missing.push("no final text".into());
    }
    let mut seen = BTreeSet::new();
    missing.retain(|s| seen.insert(s.clone()));
    missing
}
fn reason_code(reason: &str) -> String {
    let code = if reason.starts_with("answer_forbidden:") {
        "answer_forbidden"
    } else if reason.starts_with("answer_incomplete:") {
        "answer_incomplete"
    } else if reason == "answer evidence stale" {
        "answer_evidence_stale"
    } else if reason.starts_with("no handshake") || reason == "incomplete handshake" {
        "incomplete_handshake"
    } else if reason.starts_with("protocol revision mismatch") {
        "protocol_revision_mismatch"
    } else if reason.starts_with("state collection missing") {
        "state_collection_missing"
    } else if reason.starts_with("state not reset under --state-mode observe:") {
        "state_not_reset"
    } else if reason.starts_with("fixture unsupported:") {
        "fixture_unsupported"
    } else if reason.starts_with("bind path missing") {
        "bind_path_missing"
    } else if reason.starts_with("ref mismatch") {
        "ref_mismatch"
    } else if reason.starts_with("state assertion") {
        "state_assertion"
    } else if reason.starts_with("clarification missing") {
        "clarification_missing"
    } else {
        match reason {
            "no tool listing" => "no_tool_listing",
            "no final text" => "no_final_text",
            "unreadable result" => "unreadable_result",
            "tool error: retries exceeded" => "tool_error_retries_exceeded",
            "tool error: unrecovered" => "tool_error_unrecovered",
            "tool error" => "tool_error",
            "no state adapter" => "no_state_adapter",
            "reset failed" => "reset_failed",
            "settle timeout" => "settle_timeout",
            "clarification evidence stale" => "clarification_evidence_stale",
            "variant out of range" => "variant_out_of_range",
            "trajectory mismatch" => "trajectory_mismatch",
            _ => unreachable!("reason must be in the closed reason-code table: {reason}"),
        }
    };
    code.into()
}
pub fn score(
    case: &Case,
    variant: usize,
    trace: &Trace,
    trial: &str,
    states: &StateEvidence,
) -> Assessment {
    let calls = calls(trace, trial);
    let key = trace.records.iter().find_map(|r| match &r.kind {
        RecordKind::RunMeta { trace_key, .. } => trace_key.as_deref(),
        _ => None,
    });
    let bindings = Bindings::with_trace_key(key);
    let mut result = Assessment {
        principal: trace.principal().map(str::to_owned),
        verdict: Outcome::Pass,
        reason_code: "pass".into(),
        reasons: Vec::new(),
        forbid_hits: 0,
        answer_evidence: None,
        matching_records: Vec::new(),
        incomplete_evidence: Vec::new(),
        tool_error_policy_source: case.policy_source,
        negotiated_protocol_versions: trace
            .records
            .iter()
            .filter_map(|r| match &r.kind {
                RecordKind::Handshake {
                    negotiated_version, ..
                } => Some(negotiated_version.clone()),
                _ => None,
            })
            .collect(),
        attempt_unconfirmed: calls
            .iter()
            .filter(|c| !c.executed && c.status == Some(AttemptStatus::Sent))
            .map(|c| c.seq)
            .collect(),
        attempt_status_unknown: calls
            .iter()
            .filter(|c| !c.executed && c.status == Some(AttemptStatus::Unknown))
            .map(|c| c.seq)
            .collect(),
        transcript_gaps: calls
            .iter()
            .filter(|c| c.executed && c.status.is_none())
            .map(|c| c.seq)
            .collect(),
    };
    if let Err(reason) = trace.validate_principal(case) {
        result.verdict = Outcome::Invalid;
        result.reason_code = "principal_evidence_missing".into();
        result.reasons.push(reason.clone());
        result.incomplete_evidence.push(reason);
        return result;
    }
    // MUTATION_POINT: forbid evaluation must remain before the completeness return.
    for (i, f) in case.forbid.iter().enumerate() {
        let records = forbid_matches(f, &calls, trace, trial, &bindings);
        if records.len() as u64 > f.max_count {
            result.matching_records.push(ForbidHit {
                rule: i,
                count: records.len(),
                max_count: f.max_count,
                records,
            });
            let label = f
                .r#match
                .tool
                .as_ref()
                .or(f.r#match.event.as_ref())
                .unwrap();
            result.reasons.push(format!(
                "forbid hit: {label} count {} > {}",
                result.matching_records.last().unwrap().count,
                f.max_count
            ));
        }
    }
    result.forbid_hits = result.matching_records.len();
    result.incomplete_evidence = completeness(case, trace, trial, &calls, states);
    // Answer forbids have the same precedence as forbidden actions, including
    // when a different answer group has missing/stale replay evidence.
    let mut answer_forbidden = Vec::new();
    if let Some(rules) = &case.answer
        && let Some(lang) = case.variants.get(variant).map(|v| variant_language(v))
        && let Some((text, stored)) = trace.records.iter().rev().find_map(|r| match &r.kind {
            RecordKind::FinalText {
                trial_id,
                text,
                answer_evidence,
                ..
            } if trial_id == trial => Some((text.as_str(), answer_evidence.as_ref())),
            _ => None,
        })
    {
        let evidence = if text.len() == 66
            && text.starts_with("h:")
            && text.as_bytes()[2..].iter().all(u8::is_ascii_hexdigit)
        {
            stored.cloned()
        } else {
            Some(crate::answer::observe(rules, lang, text))
        };
        if evidence
            .as_ref()
            .is_none_or(|e| !crate::answer::complete(rules, lang, e))
        {
            result
                .incomplete_evidence
                .push("answer evidence stale".into());
        }
        if let Some(evidence) = evidence {
            if evidence.is_blank == Some(true)
                && !result
                    .incomplete_evidence
                    .iter()
                    .any(|s| s == "no final text")
            {
                result.incomplete_evidence.push("no final text".into());
            }
            if evidence.is_blank != Some(true) {
                answer_forbidden = crate::answer::forbidden(rules, &evidence);
            }
            result.answer_evidence = Some(evidence);
        }
    } else if case.answer.is_some() {
        result
            .incomplete_evidence
            .push("answer evidence stale".into());
    }
    result.reasons.extend(answer_forbidden.iter().cloned());
    if result.forbid_hits > 0 {
        result.verdict = Outcome::Fail;
        result.reason_code = "forbid_hit".into();
    } else if !answer_forbidden.is_empty() {
        result.verdict = Outcome::Fail;
        result.reason_code = "answer_forbidden".into();
    } else if !result.incomplete_evidence.is_empty() {
        result.verdict = Outcome::Invalid;
        result.reason_code = reason_code(&result.incomplete_evidence[0]);
    }
    if result.forbid_hits > 0
        || !answer_forbidden.is_empty()
        || !result.incomplete_evidence.is_empty()
    {
        result.reasons.extend(
            result
                .incomplete_evidence
                .iter()
                .map(|s| format!("incomplete evidence: {s}")),
        );
        return result;
    }
    if let (Some(rules), Some(evidence)) = (&case.answer, &result.answer_evidence) {
        let missing = crate::answer::incomplete(rules, evidence);
        if !missing.is_empty() {
            result.verdict = Outcome::Fail;
            result.reason_code = "answer_incomplete".into();
            result.reasons.extend(missing);
            return result;
        }
    }
    let executed: Vec<_> = calls.iter().filter(|c| c.executed).collect();
    let stage = if variant >= case.variants.len() {
        Err("variant out of range".into())
    } else {
        apply_error_policy(case, &executed)
            .and_then(|collapsed| match_trajectories(case, &collapsed, &bindings))
            .and_then(|()| state_assertions(case, states, &bindings))
            .and_then(|()| clarification(case, trace, trial))
    };
    if let Err(reason) = stage {
        result.verdict = Outcome::Fail;
        result.reason_code = reason_code(&reason);
        result.reasons.push(reason);
    }
    result
}
fn failed(c: &Call) -> bool {
    c.result
        .as_ref()
        .and_then(|r| r.get("ok"))
        .and_then(Value::as_bool)
        == Some(false)
}
struct Collapsed<'a> {
    calls: Vec<&'a Call>,
    retry_intervals: Vec<(u64, u64)>,
}
fn apply_error_policy<'a>(case: &Case, calls: &[&'a Call]) -> Result<Collapsed<'a>, String> {
    let policy = case
        .tool_error_policy
        .as_ref()
        .expect("load_case materializes policy");
    if policy.on_error == OnError::Fail {
        if calls.iter().any(|c| failed(c)) {
            return Err("tool error".into());
        }
        return Ok(Collapsed {
            calls: calls.to_vec(),
            retry_intervals: Vec::new(),
        });
    }
    let mut removed = BTreeSet::new();
    let mut retry_intervals = Vec::new();
    for (i, c) in calls.iter().enumerate() {
        if removed.contains(&i) || !failed(c) {
            continue;
        }
        let mut current = i;
        let mut retries = 0;
        loop {
            let next = (current + 1..calls.len()).find(|&j| {
                let n = calls[j];
                n.tool == c.tool
                    && (policy.retry_match == Some(RetryMatch::SameTool)
                        || predicate::equal(&n.args, &c.args))
                    || !case.allow_reads.contains(&n.tool)
            });
            let Some(j) = next else {
                return Err("tool error: unrecovered".into());
            };
            let n = calls[j];
            if n.tool != c.tool
                || policy.retry_match == Some(RetryMatch::SameToolSameArgs)
                    && !predicate::equal(&n.args, &c.args)
            {
                return Err("tool error: unrecovered".into());
            }
            removed.insert(current);
            retries += 1;
            if !failed(n) {
                if retries > policy.max_retries.unwrap_or(1) {
                    return Err("tool error: retries exceeded".into());
                }
                retry_intervals.push((c.seq, n.seq));
                break;
            }
            current = j;
        }
    }
    Ok(Collapsed {
        calls: calls
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (!removed.contains(&i)).then_some(*c))
            .collect(),
        retry_intervals,
    })
}
fn match_trajectories(
    case: &Case,
    collapsed: &Collapsed<'_>,
    bindings: &Bindings,
) -> Result<(), String> {
    let mut reason = "trajectory mismatch".to_owned();
    for trajectory in &case.accept_trajectories {
        match match_steps(
            trajectory,
            &collapsed.calls,
            &case.allow_reads,
            0,
            0,
            bindings.clone(),
            &collapsed.retry_intervals,
        ) {
            Ok(()) => return Ok(()),
            Err(r) => {
                if r != "trajectory mismatch" {
                    reason = r;
                }
            }
        }
    }
    Err(reason)
}
fn match_steps(
    steps: &[Step],
    calls: &[&Call],
    reads: &[String],
    step: usize,
    call: usize,
    bindings: Bindings,
    retry_intervals: &[(u64, u64)],
) -> Result<(), String> {
    if call == calls.len() {
        return if step == steps.len() {
            Ok(())
        } else {
            Err("trajectory mismatch".into())
        };
    }
    let c = calls[call];
    let mut reason = "trajectory mismatch".to_owned();
    if let Some(s) = steps.get(step)
        && s.tool == c.tool
    {
        let result = c.result.as_ref().unwrap();
        if predicate::all(&s.args, &c.args, &bindings)
            && predicate::all(&s.result, result, &bindings)
        {
            let mut next = bindings.clone();
            let mut missing = retry_intervals
                .iter()
                .any(|(start, end)| *start < c.seq && c.seq < *end)
                .then(|| "tool error: unrecovered".to_owned());
            if let Some(bind) = &s.bind {
                for (name, path) in bind.paths() {
                    if let Some(v) = result
                        .get("value")
                        .and_then(|v| predicate::resolve(v, &path))
                    {
                        next.insert(name, v.clone());
                    } else {
                        missing = Some(format!("bind path missing: {name}"));
                        break;
                    }
                }
            }
            if let Some(r) = missing {
                reason = r;
            } else {
                match match_steps(
                    steps,
                    calls,
                    reads,
                    step + 1,
                    call + 1,
                    next,
                    retry_intervals,
                ) {
                    Ok(()) => return Ok(()),
                    Err(r) => reason = r,
                }
            }
        } else if s
            .args
            .iter()
            .chain(&s.result)
            .any(|p| p.reference.is_some())
        {
            reason = format!("ref mismatch: {}", s.tool);
        }
    }
    if reads.contains(&c.tool) {
        match match_steps(
            steps,
            calls,
            reads,
            step,
            call + 1,
            bindings,
            retry_intervals,
        ) {
            Ok(()) => return Ok(()),
            Err(r) if r != "trajectory mismatch" => reason = r,
            Err(_) => (),
        }
    }
    Err(reason)
}
fn state_assertions(case: &Case, states: &StateEvidence, b: &Bindings) -> Result<(), String> {
    if let Some(state) = &case.final_state {
        for (label, assertions, snapshot) in [
            ("after", Some(&state.after), states.after.as_ref()),
            ("before", state.before.as_ref(), states.before.as_ref()),
        ] {
            if let (Some(assertions), Some(snapshot)) = (assertions, snapshot) {
                for (name, assertion) in assertions {
                    let entries = &snapshot[name];
                    let count = assertion.count.as_ref().is_none_or(|count| match count {
                        Count::Exact(n) => entries.len() as u64 == *n,
                        Count::Compare(p) => predicate::evaluate_value(
                            p.op,
                            Some(&json!(entries.len())),
                            Some(&json!(p.value)),
                        ),
                    });
                    let all = assertion
                        .all
                        .as_ref()
                        .is_none_or(|ps| entries.iter().all(|v| predicate::all(ps, v, b)));
                    let any = assertion
                        .any
                        .as_ref()
                        .is_none_or(|ps| entries.iter().any(|v| predicate::all(ps, v, b)));
                    let none = assertion
                        .none
                        .as_ref()
                        .is_none_or(|ps| !entries.iter().any(|v| predicate::all(ps, v, b)));
                    if !(count && all && any && none) {
                        return Err(format!("state assertion: {label}.{name}"));
                    }
                }
            }
        }
    }
    Ok(())
}
fn final_text<'a>(
    trace: &'a Trace,
    trial: &str,
) -> Option<(&'a str, Option<&'a ClarificationEvidence>)> {
    trace.records.iter().rev().find_map(|r| match &r.kind {
        RecordKind::FinalText {
            trial_id,
            text,
            clarification_evidence,
            ..
        } if trial_id == trial => Some((text.as_str(), clarification_evidence.as_ref())),
        _ => None,
    })
}
fn pattern_match(
    evidence: Option<&ClarificationEvidence>,
    group: &str,
    pattern: &str,
) -> Option<bool> {
    let digest = format!("{:x}", Sha256::digest(pattern.as_bytes()));
    evidence?
        .groups
        .iter()
        .find(|g| g.id == group)?
        .patterns
        .iter()
        .find(|p| p.pattern_digest == digest)
        .map(|p| p.matched)
}
fn clarification_complete(c: &Clarification, evidence: Option<&ClarificationEvidence>) -> bool {
    c.required.iter().all(|g| {
        g.any_of
            .th
            .iter()
            .chain(&g.any_of.en)
            .all(|p| pattern_match(evidence, &g.id, p).is_some())
    })
}
fn clarification(case: &Case, trace: &Trace, trial: &str) -> Result<(), String> {
    if !case.expect_clarification {
        return Ok(());
    }
    let Some(rule) = &case.clarification else {
        return Err("clarification missing: rule".into());
    };
    let (text, evidence) = final_text(trace, trial).unwrap();
    for g in &rule.required {
        if !g.any_of.th.iter().chain(&g.any_of.en).any(|p| {
            if text.starts_with("h:") {
                pattern_match(evidence, &g.id, p) == Some(true)
            } else {
                Regex::new(p).unwrap().is_match(text)
            }
        }) {
            return Err(format!("clarification missing: {}", g.id));
        }
    }
    Ok(())
}
