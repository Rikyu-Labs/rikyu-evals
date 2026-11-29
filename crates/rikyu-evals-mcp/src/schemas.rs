// WHY: detect all discovered wire schema drift, including descriptions and annotations, without implicit approval.
use crate::{Result, adapter::StdioServer};
use serde_json::Value;
use std::path::Path;
pub async fn discover(server: &StdioServer) -> Result<Value> {
    let session = server.connect(None, "schema-snapshot").await?;
    let result = session.list_tools().await;
    session.close().await?;
    Ok(serde_json::to_value(result?)?)
}
pub fn check(path: &Path, discovered: &Value, approve: bool) -> Result<Vec<String>> {
    if approve {
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(discovered)?),
        )?;
        return Ok(vec![]);
    }
    let saved: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let mut diff = vec![];
    compare("tools/list", &saved, discovered, &mut diff);
    Ok(diff)
}
fn compare(path: &str, a: &Value, b: &Value, diff: &mut Vec<String>) {
    if a == b {
        return;
    }
    let previous = diff.len();
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
            for k in keys {
                compare(
                    &format!("{path}.{k}"),
                    a.get(k).unwrap_or(&Value::Null),
                    b.get(k).unwrap_or(&Value::Null),
                    diff,
                );
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for i in 0..a.len().max(b.len()) {
                let left = a.get(i).unwrap_or(&Value::Null);
                let right = b.get(i).unwrap_or(&Value::Null);
                let name = right
                    .get("name")
                    .or_else(|| left.get("name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| i.to_string());
                compare(&format!("{path}[{name}]"), left, right, diff);
            }
        }
        _ => diff.push(format!("{path}: - {a}\n+ {b}")),
    }
    // Missing and explicit null are different wire schemas too.
    if diff.len() == previous {
        diff.push(format!("{path}: - {a}\n+ {b}"));
    }
}
