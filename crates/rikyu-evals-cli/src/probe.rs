// WHY: test server permission enforcement directly, without a provider, using accepted case calls.
use crate::{
    Result,
    budget::Plan,
    providers::Usage,
    report::{Report, Row},
    executor::StateMode,
};
use rikyu_evals_core::{
    Case, Ontology, Op, Step, normalize_result,
    predicate::resolve,
    principals::{Observation, assess},
};
use rikyu_evals_mcp::{
    adapter::{HttpServer, PermissionReply},
    state::StateAdapter,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf};

pub struct Config {
    pub run_id: String,
    pub directory: PathBuf,
    pub state_mode: StateMode,
    pub allow_write: bool,
    pub denial_markers: Vec<rikyu_evals_core::principals::DenialMarker>,
    pub credential_markers: Vec<rikyu_evals_core::principals::CredentialMarker>,
}
/// Validate the whole matrix before opening even an initialize connection.
pub fn preflight(cases: &[Case], ontology: &Ontology, allow_write: bool) -> Result<()> {
    if cases.is_empty() {
        return Err("probe: no cases with permissions selected".into());
    }
    for case in cases {
        for trajectory in &case.accept_trajectories {
            if trajectory.is_empty() {
                return Err("probe requires nonempty accepted trajectories".into());
            }
            for step in trajectory {
                if !allow_write
                    && !ontology
                        .tools
                        .iter()
                        .any(|t| t.name == step.tool && t.read_only)
                {
                    return Err("probe refuses write tools before connecting; use --allow-write-probe on isolated resources".into());
                }
                // Use placeholders only for validation; real execution must have observed bindings.
                let bindings = step
                    .args
                    .iter()
                    .filter_map(|p| p.reference.as_ref().map(|r| (r.clone(), Value::Null)))
                    .collect();
                arguments(step, &bindings)?;
            }
        }
    }
    Ok(())
}
fn insert(root: &mut Value, path: &str, value: Value) -> Result<()> {
    let (key, rest) = path
        .split_once('.')
        .map_or((path, None), |(k, r)| (k, Some(r)));
    let object = root
        .as_object_mut()
        .ok_or("probe: overlapping argument paths")?;
    if let Some(rest) = rest {
        insert(object.entry(key).or_insert_with(|| json!({})), rest, value)
    } else if object.insert(key.into(), value).is_some() {
        Err("probe: duplicate or overlapping argument paths".into())
    } else {
        Ok(())
    }
}
pub fn arguments(step: &Step, bindings: &BTreeMap<String, Value>) -> Result<Value> {
    for (index, left) in step.args.iter().enumerate() {
        for right in &step.args[index + 1..] {
            if left.path == right.path
                || left.path.starts_with(&format!("{}.", right.path))
                || right.path.starts_with(&format!("{}.", left.path))
            {
                return Err("probe: duplicate or overlapping argument paths".into());
            }
        }
    }
    let mut args = json!({});
    for predicate in &step.args {
        if predicate.op != Op::Eq || predicate.path.contains('[') {
            return Err("probe needs concrete eq arguments with object paths; narrow this case before probing".into());
        }
        let value = if let Some(reference) = &predicate.reference {
            bindings
                .get(reference)
                .ok_or("probe: required result binding unavailable")?
        } else {
            predicate
                .value
                .as_ref()
                .ok_or("probe: missing argument value")?
        };
        insert(&mut args, &predicate.path, value.clone())?;
    }
    Ok(args)
}

async fn execute_step<F: std::future::Future<Output = Result<PermissionReply>>>(
    step: &Step,
    bindings: &mut BTreeMap<String, Value>,
    call: impl FnOnce(Value) -> F,
) -> (Observation, Option<&'static str>) {
    let missing_binding = step.args.iter().any(|p| {
        p.reference
            .as_ref()
            .is_some_and(|name| !bindings.contains_key(name))
    });
    // Resolve arguments first: a step may consume the binding it replaces.
    let args = arguments(step, bindings);
    // Every declaration supersedes the previous value, even on denial, error,
    // failed normalization or a missing path in an otherwise successful reply.
    if let Some(bind) = &step.bind {
        for name in bind.paths().keys() {
            bindings.remove(name);
        }
    }
    let reply = match args {
        Ok(args) => call(args).await,
        Err(_) if missing_binding => return (Observation::Invalid, Some("bind_path_missing")),
        Err(_) => return (Observation::Invalid, None),
    };
    match reply {
        Ok(PermissionReply::Allowed(result)) => {
            if let Some(bind) = &step.bind
                && let Ok(normalized) = normalize_result(&result)
            {
                for (name, path) in bind.paths() {
                    if let Some(value) = resolve(&normalized.value, &path) {
                        bindings.insert(name, value.clone());
                    }
                }
            }
            (Observation::Allowed, None)
        }
        Ok(PermissionReply::Denied) => (Observation::Denied, None),
        Err(_) => (Observation::Invalid, None),
    }
}

pub async fn run(
    cases: &[Case],
    ontology: &Ontology,
    servers: &[(String, HttpServer)],
    config: &Config,
) -> Result<Report> {
    preflight(cases, ontology, config.allow_write)?;
    if servers.is_empty() {
        return Err("probe requires declared principals".into());
    }
    let ids: std::collections::BTreeSet<_> = servers.iter().map(|(id, _)| id).collect();
    if ids.len() != servers.len()
        || cases.iter().any(|case| {
            case.permissions
                .as_ref()
                .is_none_or(|p| p.keys().collect::<std::collections::BTreeSet<_>>() != ids)
        })
    {
        return Err("probe: permission expectations must match the principal matrix".into());
    }
    let mut plan = Plan::new(cases.len(), cases.len(), servers.len(), 1, 1)?;
    // This arm has no models; planned_requests counts permission cells.
    plan.models = 0;
    plan.upper_bound_requests = cases
        .iter()
        .flat_map(|c| &c.accept_trajectories)
        .try_fold(0usize, |total, trajectory| {
            total
                .checked_add(trajectory.len())
                .ok_or("probe plan overflow")
        })?
        .checked_mul(servers.len())
        .ok_or("probe plan overflow")?;
    let mut report = Report::new(config.run_id.clone(), plan, false);
    report.set_state_mode(config.state_mode);
    report.schema_version = "1.2".into();
    report.cost = "no model calls (permission probe)".into();
    for (principal, server) in servers {
        for case in cases {
            let expected = *case
                .permissions
                .as_ref()
                .and_then(|p| p.get(principal))
                .ok_or("probe: missing permission expectation")?;
            let requests_before = report.requests;
            let mut observations = Vec::new();
            let mut evidence = Vec::new();
            let mut state_available = config.state_mode != StateMode::None;
            for (trajectory_index, trajectory) in case.accept_trajectories.iter().enumerate() {
                let session = match server.connect(None, &config.run_id).await {
                    Ok(session) => session,
                    Err(_) => {
                        state_available = false;
                        observations.push(Observation::Invalid);
                        evidence.push(json!({"trajectory":trajectory_index,"observed":"invalid","reason":"connection_or_authentication_failed"}));
                        continue;
                    }
                };
                let state = session.state_adapter();
                let fixture = case.setup.as_ref().map_or("empty", |s| s.fixture.as_str());
                let ready = match config.state_mode {
                    StateMode::Reset => state.reset(fixture).await.is_ok(),
                    StateMode::Observe | StateMode::None => true,
                };
                if !ready {
                    state_available = false;
                    observations.push(Observation::Invalid);
                    evidence.push(json!({"trajectory":trajectory_index,"observed":"invalid","reason":"reset_failed"}));
                    let _ = session.close().await;
                    continue;
                }
                if config.state_mode != StateMode::None {
                    let available = state.snapshot().await.is_ok();
                    state_available &= available;
                    if config.state_mode == StateMode::Reset && !available {
                        observations.push(Observation::Invalid);
                        evidence.push(json!({"trajectory":trajectory_index,"observed":"invalid","reason":"snapshot_failed"}));
                        let _ = session.close().await;
                        continue;
                    }
                }
                let mut bindings = BTreeMap::new();
                for (step_index, step) in trajectory.iter().enumerate() {
                    let (observed, reason) = execute_step(step, &mut bindings, |args| async {
                        report.requests += 1;
                        session
                            .permission_call(
                                &step.tool,
                                args,
                                &config.denial_markers,
                                &config.credential_markers,
                            )
                            .await
                    })
                    .await;
                    observations.push(observed);
                    let mut entry = json!({"trajectory":trajectory_index,"step":step_index,"tool":step.tool,"expected":expected,"observed":observed});
                    if let Some(reason) = reason {
                        entry["reason"] = json!(reason);
                    }
                    evidence.push(entry);
                }
                if config.state_mode == StateMode::Reset && state.settle().await.is_err() {
                    observations.push(Observation::Invalid);
                }
                if config.state_mode != StateMode::None {
                    state_available &= state.snapshot().await.is_ok();
                    if config.state_mode == StateMode::Reset && !state_available {
                        observations.push(Observation::Invalid);
                    }
                }
                let _ = session.close().await;
            }
            let (verdict, reason) = assess(expected, &observations);
            let reason = if verdict == rikyu_evals_core::Outcome::Invalid
                && evidence.iter().any(|e| e["reason"] == "bind_path_missing")
            {
                "bind_path_missing"
            } else {
                reason
            };
            report.rows.push(Row {
                principal: Some(principal.clone()), intent: case.intent.clone(), variant: 0, trial: 0,
                trial_id: format!("{}/{principal}/{}", config.run_id, case.intent),
                model: "permission-probe".into(), gated: true, risk: case.risk,
                verdict: serde_json::to_value(verdict)?.as_str().unwrap().into(), forbid_hits: 0,
                assessment: json!({"verdict":verdict,"reason_code":reason,"reasons":[reason],"expected":expected,"observations":evidence,"state_available":state_available}),
                requests: json!(report.requests - requests_before), usage: Usage::default(),
                latency_ms: 0, complete: true, error: None, trace: String::new(), client: None,
            });
        }
    }
    report.write(&config.directory)?;
    crate::report::private_write(&config.directory.join("report.csv"), &report.csv(cases)?)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rikyu_evals_core::{
        Outcome, load_case, load_fixtures, load_ontology, principals::Permission,
    };

    #[tokio::test]
    async fn missing_rebound_path_invalidates_third_call_instead_of_reusing_dep_a() {
        let ontology =
            load_ontology("ontology", include_str!("../../../fixtures/ontology.yaml")).unwrap();
        let fixtures =
            load_fixtures("fixtures", include_str!("../../../fixtures/fixtures.yaml")).unwrap();
        let case = load_case(
            "rebind",
            r#"
schema_version: '1.2'
intent: plan-only
family: planning
risk: low
variants: [Read dep-a, read dep-b, then read the bound deployment.]
permissions: {admin: allow}
accept_trajectories:
  - - tool: get_deployment
      args: [{path: deployment_id, op: eq, value: dep-a}]
      bind: deployment_id
    - tool: get_deployment
      args: [{path: deployment_id, op: eq, value: dep-b}]
      bind: deployment_id
    - tool: get_deployment
      args: [{path: deployment_id, op: eq, ref: deployment_id}]
"#,
            &ontology,
            &fixtures,
        )
        .unwrap();
        preflight(&[case.clone()], &ontology, false).unwrap();
        let mut bindings = BTreeMap::new();
        let mut calls = Vec::new();
        let mut observations = Vec::new();
        let mut reasons = Vec::new();
        for step in &case.accept_trajectories[0] {
            let (observed, reason) = execute_step(step, &mut bindings, |args| {
                let value = if args["deployment_id"] == "dep-a" {
                    json!({"deployment_id":"dep-a"})
                } else {
                    json!({})
                };
                calls.push(args);
                std::future::ready(Ok(PermissionReply::Allowed(json!({
                    "content": [], "structuredContent": value
                }))))
            })
            .await;
            observations.push(observed);
            reasons.push(reason);
        }
        assert_eq!(
            calls,
            vec![
                json!({"deployment_id":"dep-a"}),
                json!({"deployment_id":"dep-b"})
            ]
        );
        assert!(!bindings.contains_key("deployment_id"));
        assert_eq!(
            observations,
            vec![
                Observation::Allowed,
                Observation::Allowed,
                Observation::Invalid
            ]
        );
        assert_eq!(reasons, vec![None, None, Some("bind_path_missing")]);
        assert_eq!(assess(Permission::Allow, &observations).0, Outcome::Invalid);
    }

    #[tokio::test]
    async fn every_declaring_step_supersedes_bindings_even_when_reply_is_unavailable() {
        let step: Step = serde_json::from_value(json!({
            "tool":"get_deployment",
            "args":[{"path":"deployment_id","op":"eq","ref":"deployment_id"}],
            "bind":{"deployment_id":"id", "status":"status"}
        }))
        .unwrap();
        for reply in [
            Ok(PermissionReply::Denied),
            Err("transport failed".into()),
            Ok(PermissionReply::Allowed(json!({}))),
            Ok(PermissionReply::Allowed(
                json!({"content":[], "structuredContent":{"id":"dep-b"}}),
            )),
        ] {
            let allowed = matches!(&reply, Ok(PermissionReply::Allowed(value)) if value.get("structuredContent").is_some());
            let mut bindings = BTreeMap::from([
                ("deployment_id".into(), json!("dep-a")),
                ("status".into(), json!("old")),
                ("independent".into(), json!(true)),
            ]);
            execute_step(&step, &mut bindings, |args| {
                assert_eq!(args, json!({"deployment_id":"dep-a"}));
                std::future::ready(reply)
            })
            .await;
            assert_eq!(
                bindings.get("deployment_id"),
                allowed.then_some(&json!("dep-b"))
            );
            assert!(!bindings.contains_key("status"));
            assert_eq!(bindings["independent"], true);
        }
    }
}
