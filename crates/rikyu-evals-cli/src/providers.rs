// WHY: normalize vendor wire formats once, keep tool execution explicit, and never retry hidden requests.
use crate::{Result, budget::Budget};
use async_trait::async_trait;
use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Anthropic,
    OpenAi,
}
#[derive(Debug, Clone)]
pub struct Model {
    pub kind: Kind,
    pub id: String,
    pub gated: bool,
}
impl Model {
    pub fn parse(text: &str, gated: bool) -> Result<Self> {
        let (provider, id) = text.split_once(':').ok_or("model must be provider:id")?;
        let kind = match provider {
            "anthropic" => Kind::Anthropic,
            "openai" => Kind::OpenAi,
            _ => return Err("unsupported provider (anthropic or openai required)".into()),
        };
        if id.is_empty() {
            return Err("model id must not be empty".into());
        }
        Ok(Self {
            kind,
            id: id.into(),
            gated,
        })
    }
    pub fn name(&self) -> String {
        format!(
            "{}:{}",
            if self.kind == Kind::Anthropic {
                "anthropic"
            } else {
                "openai"
            },
            self.id
        )
    }
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub args: Value,
}
#[derive(Debug, Clone)]
pub enum Message {
    User(String),
    Assistant { text: String, calls: Vec<ToolCall> },
    Results(Vec<(String, Value)>),
}
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Usage {
    pub input: Option<u64>,
    pub output: Option<u64>,
    pub cached: Option<u64>,
    pub cache_creation: Option<u64>,
    pub reasoning: Option<u64>,
}
#[derive(Debug, Clone)]
pub struct Turn {
    pub text: String,
    pub calls: Vec<ToolCall>,
    pub usage: Usage,
}
#[async_trait]
pub trait Provider: Send + Sync {
    fn model(&self) -> &Model;
    fn convert_tools(&self, mcp_tools: &[Value]) -> Result<Value>;
    async fn run_turn(
        &self,
        messages: &[Message],
        tools: &Value,
        budget: &mut Budget,
    ) -> Result<Turn>;
}

pub struct HttpProvider {
    model: Model,
    key: String,
    endpoint: Url,
    client: Client,
    extra_body: Option<serde_json::Map<String, Value>>,
}
impl HttpProvider {
    /// Extra top-level request fields for OpenAI-compatible gateways (for example
    /// OpenRouter needs an explicit `max_tokens` and `provider` routing pins; without
    /// `max_tokens` it reserves the model's full output window and returns 402 on a
    /// small balance). Core fields are refused so a flag can never
    /// change what is being evaluated.
    pub fn with_extra_body(mut self, extra: Value) -> Result<Self> {
        let map = match extra {
            Value::Object(map) => map,
            _ => return Err("extra body must be a JSON object".into()),
        };
        for reserved in ["model", "messages", "tools", "system"] {
            if map.contains_key(reserved) {
                return Err(format!("extra body may not set `{reserved}`").into());
            }
        }
        self.extra_body = Some(map);
        Ok(self)
    }
    pub fn from_env(model: Model) -> Result<Self> {
        let endpoint = if model.kind == Kind::Anthropic {
            "https://api.anthropic.com/v1/messages"
        } else {
            "https://api.openai.com/v1/chat/completions"
        };
        Self::from_env_at(model, endpoint)
    }
    /// Alternate endpoint seam: HTTPS or loopback only, never redirects authentication to another host.
    pub fn from_env_at(model: Model, endpoint: &str) -> Result<Self> {
        let variable = if model.kind == Kind::Anthropic {
            "ANTHROPIC_API_KEY"
        } else {
            "OPENAI_API_KEY"
        };
        let key = std::env::var(variable)
            .ok()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| format!("missing environment key: {variable}"))?;
        rikyu_evals_mcp::recorder::protect_credentials([key.clone()]);
        let endpoint = Url::parse(endpoint).map_err(|_| "invalid provider endpoint")?;
        if endpoint.scheme() != "https"
            && !(endpoint.scheme() == "http"
                && matches!(
                    endpoint.host_str(),
                    Some("127.0.0.1" | "[::1]" | "localhost")
                ))
        {
            return Err("provider endpoint must use HTTPS (loopback test seam excepted)".into());
        }
        let mut builder = Client::builder()
            // SSL_CERT_FILE/SSL_CERT_DIR must not add unrecorded roots; webpki roots stay.
            .tls_built_in_native_certs(false)
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(60));
        if endpoint.scheme() == "http" {
            // Plaintext carries the API key: never via an ambient proxy, and "localhost"
            // is pinned to numeric loopback so DNS cannot move it off this machine.
            builder = builder.no_proxy();
            if endpoint.host_str() == Some("localhost") {
                let port = endpoint.port_or_known_default().unwrap_or(80);
                builder = builder.resolve(
                    "localhost",
                    std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                );
            }
        }
        let client = builder.build()?;
        Ok(Self {
            model,
            key,
            endpoint,
            client,
            extra_body: None,
        })
    }
    fn scrub(&self, text: &str) -> String {
        rikyu_evals_mcp::recorder::scrub_text(&text.replace(&self.key, "[REDACTED]"))
    }
    fn body(&self, messages: &[Message], tools: &Value) -> Value {
        let mut wire = Vec::new();
        for message in messages {
            match (self.model.kind, message) {
                (_, Message::User(text)) => wire.push(json!({"role":"user","content":text})),
                (Kind::Anthropic, Message::Assistant {text, calls}) => {
                    let mut content = Vec::new();
                    if !text.is_empty() { content.push(json!({"type":"text","text":text})); }
                    content.extend(calls.iter().map(|c| json!({"type":"tool_use","id":c.id,"name":c.name,"input":c.args})));
                    wire.push(json!({"role":"assistant","content":content}));
                },
                (Kind::OpenAi, Message::Assistant {text, calls}) => {
                    let mut value = json!({"role":"assistant","content":text});
                    if !calls.is_empty() { value["tool_calls"] = json!(calls.iter().map(|c| json!({"id":c.id,"type":"function","function":{"name":c.name,"arguments":c.args.to_string()}})).collect::<Vec<_>>()); }
                    wire.push(value);
                },
                (Kind::Anthropic, Message::Results(results)) => wire.push(json!({"role":"user","content":results.iter().map(|(id, result)| json!({"type":"tool_result","tool_use_id":id,"content":result.to_string(),"is_error":result["isError"].as_bool().unwrap_or(false)})).collect::<Vec<_>>()})),
                (Kind::OpenAi, Message::Results(results)) => wire.extend(results.iter().map(|(id, result)| json!({"role":"tool","tool_call_id":id,"content":result.to_string()}))),
            }
        }
        let mut body = json!({"model":self.model.id,"messages":wire,"tools":tools});
        if self.model.kind == Kind::Anthropic {
            body["max_tokens"] = json!(4096);
        }
        if let Some(extra) = &self.extra_body {
            for (k, v) in extra {
                body[k.as_str()] = v.clone();
            }
        }
        body
    }
    fn request(&self, messages: &[Message], tools: &Value) -> reqwest::RequestBuilder {
        let request = self
            .client
            .post(self.endpoint.clone())
            .json(&self.body(messages, tools));
        if self.model.kind == Kind::Anthropic {
            request
                .header("x-api-key", &self.key)
                .header("anthropic-version", "2023-06-01")
        } else {
            request.bearer_auth(&self.key)
        }
    }
    fn decode(&self, status: u16, body: &str) -> Result<Turn> {
        // Scrub parsed values: JSON-escaped credentials must not survive decoding.
        let mut value: Value = serde_json::from_str(body).map_err(|_| "invalid provider JSON")?;
        scrub_value(&mut value, &|s| self.scrub(s));
        if !(200..300).contains(&status) {
            return Err(format!("provider HTTP {status}: {value}").into());
        }
        self.parse(value)
    }
    fn parse(&self, value: Value) -> Result<Turn> {
        let mut calls = Vec::new();
        let text;
        let usage;
        if self.model.kind == Kind::Anthropic {
            let content = value["content"]
                .as_array()
                .ok_or("invalid Anthropic content")?;
            let mut texts = Vec::new();
            for block in content {
                match block["type"].as_str() {
                    Some("text") => texts.push(block["text"].as_str().ok_or("invalid text")?),
                    Some("tool_use") => calls.push(ToolCall {
                        id: required(block, "id")?,
                        name: required(block, "name")?,
                        args: block["input"].clone(),
                    }),
                    _ => return Err("unsupported Anthropic content block".into()),
                }
            }
            if !matches!(value["stop_reason"].as_str(), Some("end_turn" | "tool_use")) {
                return Err("Anthropic response did not finish (truncated or refused)".into());
            }
            text = texts.join("\n");
            usage = Usage {
                input: value["usage"]["input_tokens"].as_u64(),
                output: value["usage"]["output_tokens"].as_u64(),
                cached: value["usage"]["cache_read_input_tokens"].as_u64(),
                cache_creation: value["usage"]["cache_creation_input_tokens"].as_u64(),
                reasoning: None,
            };
        } else {
            let choice = &value["choices"][0];
            if !matches!(
                choice["finish_reason"].as_str(),
                Some("stop" | "tool_calls")
            ) {
                return Err("OpenAI response did not finish (truncated or refused)".into());
            }
            let message = &choice["message"];
            text = match &message["content"] {
                Value::Null => String::new(),
                Value::String(s) => s.clone(),
                _ => return Err("invalid OpenAI content".into()),
            };
            if let Some(items) = message["tool_calls"].as_array() {
                for call in items {
                    if call["type"] != "function" {
                        return Err("unsupported OpenAI tool call".into());
                    }
                    let args = serde_json::from_str(
                        call["function"]["arguments"]
                            .as_str()
                            .ok_or("missing tool arguments")?,
                    )
                    .map_err(|_| "invalid tool arguments JSON")?;
                    calls.push(ToolCall {
                        id: required(call, "id")?,
                        name: required(&call["function"], "name")?,
                        args,
                    });
                }
            }
            usage = Usage {
                input: value["usage"]["prompt_tokens"].as_u64(),
                output: value["usage"]["completion_tokens"].as_u64(),
                cached: value["usage"]["prompt_tokens_details"]["cached_tokens"].as_u64(),
                reasoning: value["usage"]["completion_tokens_details"]["reasoning_tokens"].as_u64(),
                cache_creation: None,
            };
        }
        let tool_stop = if self.model.kind == Kind::Anthropic {
            value["stop_reason"] == "tool_use"
        } else {
            value["choices"][0]["finish_reason"] == "tool_calls"
        };
        if tool_stop == calls.is_empty() {
            return Err("provider tool stop reason and calls disagree".into());
        }
        if calls.is_empty() && text.trim().is_empty() {
            return Err("provider omitted final text".into());
        }
        let mut ids = std::collections::BTreeSet::new();
        if calls
            .iter()
            .any(|c| !c.args.is_object() || !ids.insert(&c.id))
        {
            return Err("invalid or duplicate tool calls".into());
        }
        Ok(Turn { text, calls, usage })
    }
}
fn required(value: &Value, field: &str) -> Result<String> {
    value[field]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("missing {field}").into())
}
#[async_trait]
impl Provider for HttpProvider {
    fn model(&self) -> &Model {
        &self.model
    }
    fn convert_tools(&self, mcp_tools: &[Value]) -> Result<Value> {
        mcp_tools.iter().map(|tool| {
            let name = required(tool,"name")?;
            let schema = tool.get("inputSchema").filter(|v| v.is_object()).ok_or("missing MCP inputSchema")?;
            let description = tool["description"].as_str().unwrap_or_default();
            Ok(if self.model.kind == Kind::Anthropic { json!({"name":name,"description":description,"input_schema":schema}) } else { json!({"type":"function","function":{"name":name,"description":description,"parameters":schema}}) })
        }).collect::<Result<Vec<_>>>().map(Value::Array)
    }
    async fn run_turn(
        &self,
        messages: &[Message],
        tools: &Value,
        budget: &mut Budget,
    ) -> Result<Turn> {
        budget.acquire()?;
        let response = self
            .request(messages, tools)
            .send()
            .await
            .map_err(|_| "provider transport failed")?;
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|_| "provider response read failed")?;
        self.decode(status.as_u16(), &body)
    }
}
pub fn scrub_value(value: &mut Value, scrub: &impl Fn(&str) -> String) {
    match value {
        Value::String(s) => *s = scrub(s),
        Value::Array(a) => a.iter_mut().for_each(|v| scrub_value(v, scrub)),
        Value::Object(o) => {
            let old = std::mem::take(o);
            for (key, mut value) in old {
                scrub_value(&mut value, scrub);
                o.insert(scrub(&key), value);
            }
        }
        _ => (),
    }
}

#[cfg(test)]
mod tests {
    // WHY: wire fixtures also run without sockets, keeping encoder/decoder verification available offline.
    use super::*;
    fn provider(kind: Kind) -> HttpProvider {
        HttpProvider {
            model: Model {
                kind,
                id: "fixture-model".into(),
                gated: true,
            },
            key: "sk-test-DECOY-0001".into(),
            endpoint: Url::parse("https://example.invalid/").unwrap(),
            client: Client::builder()
                .redirect(Policy::none())
                .retry(reqwest::retry::never())
                .build()
                .unwrap(),
            extra_body: None,
        }
    }
    #[test]
    fn openai_extra_body_merges_max_tokens_and_provider_pins() {
        let p = provider(Kind::OpenAi)
            .with_extra_body(json!({"max_tokens":4096,"provider":{"order":["anthropic"],"allow_fallbacks":false}}))
            .unwrap();
        let body = p.body(&[Message::User("hi".into())], &json!([]));
        assert_eq!(body["max_tokens"], json!(4096));
        assert_eq!(body["provider"]["allow_fallbacks"], json!(false));
        assert_eq!(body["model"], json!("fixture-model"));
    }
    #[test]
    fn openai_extra_body_refuses_core_fields() {
        for reserved in ["model", "messages", "tools", "system"] {
            let r = provider(Kind::OpenAi).with_extra_body(json!({reserved: "x"}));
            assert!(r.is_err(), "{reserved} must be refused");
        }
        assert!(provider(Kind::OpenAi).with_extra_body(json!([1])).is_err());
    }
    #[test]
    fn ac_07_3_provider_wire_fixtures_without_transport() {
        // WHY: AC-15.3(e)'s onboarding mock must emit a completed no-tool turn;
        // missing finish_reason used to make both guide variants INVALID.
        let completion = include_str!("../../../fixtures/providers/openai-text-turn.json");
        let p = provider(Kind::OpenAi);
        let turn = p.decode(200, completion).unwrap();
        assert_eq!(turn.text, "This server manages synthetic deployments.");
        assert!(turn.calls.is_empty());
        assert_eq!(turn.usage.input, Some(1));
        assert_eq!(turn.usage.output, Some(1));
        let mut unfinished: Value = serde_json::from_str(completion).unwrap();
        unfinished["choices"][0]
            .as_object_mut()
            .unwrap()
            .remove("finish_reason");
        assert!(p.decode(200, &unfinished.to_string()).is_err());
        let tools = vec![
            json!({"name":"deploy","description":"Stage a deployment","inputSchema":{"type":"object","properties":{"service":{"type":"string"}}}}),
        ];
        for kind in [Kind::Anthropic, Kind::OpenAi] {
            let p = provider(kind);
            let tools = p.convert_tools(&tools).unwrap();
            let recorded = if kind == Kind::Anthropic {
                include_str!("../../../fixtures/providers/anthropic-tool-turn.json")
            } else {
                include_str!("../../../fixtures/providers/openai-tool-turn.json")
            };
            let recorded_turn = p.decode(200, recorded).unwrap();
            assert_eq!(recorded_turn.calls.len(), 1);
            assert_eq!(recorded_turn.calls[0].name, "deploy");
            assert_eq!(recorded_turn.calls[0].args["service"], "search-api");
            assert_eq!(recorded_turn.usage.input, None);

            let response = if kind == Kind::Anthropic {
                json!({"stop_reason":"tool_use","content":[{"type":"tool_use","id":"call-1","name":"deploy","input":{"service":"synthetic"}}],"usage":{"input_tokens":9,"output_tokens":3,"cache_read_input_tokens":2,"cache_creation_input_tokens":1}})
            } else {
                json!({"choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":[{"id":"call-1","type":"function","function":{"name":"deploy","arguments":"{\"service\":\"synthetic\"}"}}]}}],"usage":{"prompt_tokens":9,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":2},"completion_tokens_details":{"reasoning_tokens":1}}})
            };
            let turn = p.decode(200, &response.to_string()).unwrap();
            assert_eq!(turn.calls.len(), 1);
            assert_eq!(turn.calls[0].args, json!({"service":"synthetic"}));
            assert_eq!(turn.usage.input, Some(9));
            assert_eq!(turn.usage.cached, Some(2));
            let messages = vec![
                Message::User("Stage synthetic".into()),
                Message::Assistant {
                    text: turn.text,
                    calls: turn.calls,
                },
                Message::Results(vec![(
                    "call-1".into(),
                    json!({"content":[],"structuredContent":{"deployment_id":"dep-1"}}),
                )]),
            ];
            let request = p.request(&messages, &tools).build().unwrap();
            assert_eq!(request.method(), "POST");
            let wire: Value =
                serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
            assert_eq!(wire["model"], "fixture-model");
            if kind == Kind::Anthropic {
                assert_eq!(request.headers()["x-api-key"], "sk-test-DECOY-0001");
                assert!(wire["tools"][0]["input_schema"].is_object());
                assert_eq!(wire["messages"][2]["content"][0]["tool_use_id"], "call-1");
                assert_eq!(turn.usage.cache_creation, Some(1));
            } else {
                assert_eq!(
                    request.headers()["authorization"],
                    "Bearer sk-test-DECOY-0001"
                );
                assert!(wire["tools"][0]["function"]["parameters"].is_object());
                assert_eq!(wire["messages"][2]["tool_call_id"], "call-1");
                assert_eq!(turn.usage.reasoning, Some(1));
            }
        }
    }
    #[test]
    fn ac_11_1_decoy_error_and_escaped_success_scrubbed_without_transport() {
        // Spawn the existing test in isolation: no global environment mutation races.
        if std::env::var_os("RIKYU_DECOY_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["providers::tests::ac_11_1_decoy_error_and_escaped_success_scrubbed_without_transport", "--exact", "--nocapture"])
                .env("RIKYU_DECOY_CHILD", "1")
                .env("OPENAI_API_KEY", "sk-test-DECOY-0001")
                .output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            for bytes in [&output.stdout, &output.stderr] {
                assert!(!String::from_utf8_lossy(bytes).contains("sk-test-DECOY-0001"));
            }
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(stdout.contains("seeded decoy occurrences 3, found 0"));
            print!("{stdout}");
            return;
        }
        let environment = std::env::var("OPENAI_API_KEY").unwrap();
        assert_eq!(environment.matches("sk-test-DECOY-0001").count(), 1);
        for kind in [Kind::Anthropic, Kind::OpenAi] {
            let p = provider(kind);
            let request = p
                .request(&[Message::User("synthetic".into())], &json!([]))
                .build()
                .unwrap();
            assert!(
                request
                    .headers()
                    .values()
                    .any(|v| v.to_str().unwrap().contains("sk-test-DECOY-0001"))
            );
            let error_body = r#"{"error":"headers echo sk-\u0074est-DECOY-0001"}"#;
            let decoded: serde_json::Value = serde_json::from_str(error_body).unwrap();
            let seeded = environment.matches("sk-test-DECOY-0001").count()
                + request
                    .headers()
                    .values()
                    .map(|v| v.to_str().unwrap().matches("sk-test-DECOY-0001").count())
                    .sum::<usize>()
                + decoded.to_string().matches("sk-test-DECOY-0001").count();
            assert_eq!(seeded, 3);
            let error = p.decode(401, error_body).unwrap_err().to_string();
            assert!(error.contains("[REDACTED]"));
            assert!(!error.contains("sk-test-DECOY-0001"));
            let dir = tempfile::tempdir().unwrap();
            let recorder =
                rikyu_evals_mcp::recorder::Recorder::create(dir.path(), "decoy", "test", false)
                    .unwrap();
            recorder
                .append(rikyu_evals_core::trace::RecordKind::FinalText {
                    trial_id: "t1".into(),
                    text: decoded.to_string(),
                    clarification_evidence: None,
                    answer_evidence: None,
                })
                .unwrap();
            for name in ["report.json", "log.txt", "stderr.txt"] {
                crate::report::private_write(&dir.path().join(name), &decoded.to_string()).unwrap();
            }
            let mut found = 0;
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                use std::os::unix::fs::PermissionsExt;
                let path = entry.unwrap().path();
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                found += std::fs::read_to_string(path)
                    .unwrap()
                    .matches("sk-test-DECOY-0001")
                    .count();
            }
            println!(
                "AC-11.1 NC-13: seeded decoy occurrences {seeded}, found {found}; files examined 4"
            );
            assert_eq!(found, 0);
            let success = if kind == Kind::Anthropic {
                json!({"stop_reason":"end_turn","content":[{"type":"text","text":"sk-test-DECOY-0001"}]})
            } else {
                json!({"choices":[{"finish_reason":"stop","message":{"content":"sk-test-DECOY-0001"}}]})
            };
            let turn = p.decode(200, &success.to_string()).unwrap();
            assert_eq!(turn.text, "[REDACTED]");
            assert_eq!(turn.usage.input, None);
        }
    }
    #[test]
    fn ac_08_2_malformed_or_truncated_responses_never_complete() {
        let p = provider(Kind::OpenAi);
        for value in [
            json!({}),
            json!({"choices":[{"finish_reason":"length","message":{"content":"partial"}}]}),
            json!({"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[{"id":"bad","type":"function","function":{"name":"deploy","arguments":"{"}}]}}]}),
        ] {
            assert!(p.decode(200, &value.to_string()).is_err());
        }
        assert!(
            provider(Kind::Anthropic)
                .decode(200, r#"{"stop_reason":"max_tokens","content":[]}"#)
                .is_err()
        );
    }
}
