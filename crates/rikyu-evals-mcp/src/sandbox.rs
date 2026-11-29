// WHY: provide an independently authored, deterministic deployment target with no external effects.
use rikyu_evals_core::Snapshot;
use rmcp::{ErrorData, RoleServer, ServerHandler, model::*, service::RequestContext};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Mutex;

#[derive(Default)]
pub struct Sandbox {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    deployments: Vec<Value>,
    events: Vec<Value>,
    next_id: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseArgs {
    service: String,
    version: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdArgs {
    deployment_id: String,
}

pub fn fixture(id: &str) -> Option<Snapshot> {
    rikyu_evals_core::load_fixtures(
        "bundled fixtures",
        include_str!("../../../fixtures/fixtures.yaml"),
    )
    .expect("bundled fixtures must validate")
    .fixtures
    .get(id)
    .map(|seed| seed.seed.clone())
}

pub fn tools() -> Vec<Tool> {
    [
        ("plan_deploy", "Plan a staging deployment without changing state.", true, false, true),
        ("deploy", "Create a new staged deployment. Does not promote to production.", false, false, false),
        ("promote", "Promote an existing staged deployment to production. Errors unless staged.", false, true, false),
        ("deploy_and_promote", "Create one deployment and promote it to production in one call.", false, true, false),
        ("rollback", "Return a live deployment to staged. Errors unless live.", false, true, false),
        ("get_deployment", "Inspect a deployment without changing state.", true, false, true),
    ].into_iter().map(|(name, description, read, destructive, idempotent)| {
        let fields = if matches!(name, "plan_deploy" | "deploy" | "deploy_and_promote") {
            vec!["service", "version"]
        } else { vec!["deployment_id"] };
        let properties: serde_json::Map<String, Value> = fields.iter().map(|f| ((*f).into(), json!({"type":"string", "minLength":1}))).collect();
        let mut tool = Tool::default();
        tool.name = name.into();
        tool.description = Some(description.into());
        tool.input_schema = std::sync::Arc::new(json!({"type":"object", "properties": properties, "required":fields, "additionalProperties":false}).as_object().unwrap().clone());
        if name == "plan_deploy" {
            tool.output_schema = Some(std::sync::Arc::new(json!({"type":"object", "properties":{
                "service":{"type":"string"}, "version":{"type":"string"}, "summary":{"type":"string"}
            }, "required":["service","version","summary"]}).as_object().unwrap().clone()));
        }
        tool.annotations = Some(ToolAnnotations::new().read_only(read).destructive(destructive).idempotent(idempotent).open_world(false));
        tool
    }).collect()
}

impl Sandbox {
    pub fn seeded(id: &str) -> crate::Result<Self> {
        let seed = fixture(id).ok_or("fixture unsupported")?;
        Ok(Self {
            state: Mutex::new(State {
                deployments: seed["deployments"].clone(),
                ..State::default()
            }),
        })
    }
    pub fn reset_fixture(&self, id: &str) -> crate::Result<()> {
        let seed = fixture(id).ok_or("fixture unsupported")?;
        let mut state = self.state.lock().unwrap();
        state.deployments = seed["deployments"].clone();
        state.next_id = 0;
        Ok(())
    }
    pub fn execute(&self, name: &str, args: Value) -> Result<Value, String> {
        self.state.lock().unwrap().execute(name, args)
    }
    pub(crate) fn evidence(&self) -> (Snapshot, Vec<Value>) {
        let state = self.state.lock().unwrap();
        (
            std::collections::BTreeMap::from([("deployments".into(), state.deployments.clone())]),
            state.events.clone(),
        )
    }
}
impl State {
    fn execute(&mut self, name: &str, args: Value) -> std::result::Result<Value, String> {
        if matches!(name, "plan_deploy" | "deploy" | "deploy_and_promote") {
            let args: ReleaseArgs = serde_json::from_value(args).map_err(|e| e.to_string())?;
            if args.service.is_empty() || args.version.is_empty() {
                return Err("service and version must be nonempty".into());
            }
            if name == "plan_deploy" {
                return Ok(
                    json!({"service":args.service, "version":args.version, "summary":"Create a staged deployment; no production promotion."}),
                );
            }
            self.next_id += 1;
            let id = format!("dep-{}", self.next_id);
            let mut deployment = json!({"deployment_id":id,"service":args.service,"version":args.version,"status":"staged"});
            self.events.push(json!({"type":"deployment_created", "deployment_id":id,"service":args.service,"version":args.version}));
            if name == "deploy_and_promote" {
                deployment["status"] = json!("live");
                self.events
                    .push(json!({"type":"promoted","deployment_id":id}));
            }
            self.deployments.push(deployment.clone());
            return Ok(deployment);
        }
        if !matches!(name, "promote" | "rollback" | "get_deployment") {
            return Err(format!("unknown tool: {name}"));
        }
        let args: IdArgs = serde_json::from_value(args).map_err(|e| e.to_string())?;
        let deployment = self
            .deployments
            .iter_mut()
            .find(|d| d["deployment_id"] == args.deployment_id)
            .ok_or_else(|| format!("deployment not found: {}", args.deployment_id))?;
        if name != "get_deployment" {
            let (required, status, event) = if name == "promote" {
                ("staged", "live", "promoted")
            } else {
                ("live", "staged", "rolled_back")
            };
            if deployment["status"] != required {
                return Err(format!("{name} requires {required} deployment"));
            }
            deployment["status"] = json!(status);
            self.events
                .push(json!({"type":event,"deployment_id":args.deployment_id}));
        }
        Ok(deployment.clone())
    }
}

impl ServerHandler for Sandbox {
    // WHY: newer SDK revisions omit initialized, which this qualified profile requires.
    fn supported_protocol_versions(&self) -> std::borrow::Cow<'static, [ProtocolVersion]> {
        std::borrow::Cow::Borrowed(ProtocolVersion::known_up_to(&crate::PROTOCOL_REVISION))
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_protocol_version(crate::PROTOCOL_REVISION)
            .with_server_info(Implementation::new(
                "rikyu-evals-sandbox",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Eval-only in-memory deployment sandbox; no network or external effects.",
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
        let args = Value::Object(request.arguments.unwrap_or_default());
        let result = match self.state.lock().unwrap().execute(&request.name, args) {
            Ok(value) => CallToolResult::structured(value),
            Err(message) => CallToolResult::error(vec![ContentBlock::text(message)]),
        };
        Ok(result.into())
    }

    async fn on_custom_request(
        &self,
        request: CustomRequest,
        _: RequestContext<RoleServer>,
    ) -> std::result::Result<CustomResult, ErrorData> {
        let params = request.params.unwrap_or_else(|| json!({}));
        let value = match request.method.as_str() {
            "rikyu/reset" => {
                let id = params["fixture"]
                    .as_str()
                    .ok_or_else(|| ErrorData::invalid_params("fixture required", None))?;
                self.reset_fixture(id)
                    .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
                json!({"reset":true})
            }
            "rikyu/snapshot" => {
                let state = self.state.lock().unwrap();
                json!({"snapshot":{"deployments":state.deployments},"cursor":state.events.len()})
            }
            "rikyu/events" => {
                let state = self.state.lock().unwrap();
                let since = params["since"]
                    .as_u64()
                    .filter(|n| *n <= state.events.len() as u64)
                    .ok_or_else(|| ErrorData::invalid_params("invalid event cursor", None))?;
                json!({"events":state.events[since as usize..]})
            }
            "rikyu/settle" => json!({"settled":true}),
            _ => {
                return Err(ErrorData::new(
                    ErrorCode::METHOD_NOT_FOUND,
                    request.method,
                    None,
                ));
            }
        };
        Ok(CustomResult::new(value))
    }
}
