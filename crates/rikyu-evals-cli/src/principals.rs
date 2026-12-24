// WHY: resolve private header sources once and protect every role before processing server output.
use crate::Result;
use rikyu_evals_core::principals::Principals;
use rikyu_evals_mcp::{adapter::HttpServer, recorder};
use std::path::Path;

pub fn load(path: Option<&Path>) -> Result<Principals> {
    match path {
        Some(path) => Ok(Principals::load(&std::fs::read_to_string(path)?)?),
        None => Ok(Principals {
            schema_version: "1.0".into(),
            principals: vec![],
            denial_markers: vec![],
            credential_markers: vec![],
        }),
    }
}
/// Advisory only: the manifest remains the authority for denial recognition.
pub fn lint(manifest: &Principals) -> Vec<String> {
    let mut warnings = Vec::new();
    for (index, marker) in manifest.denial_markers.iter().enumerate() {
        if broad_denial_regex(&marker.message_regex) {
            warnings.push(format!(
                "warning: denial_markers[{index}].message_regex is unanchored or contains '.*'; use narrow, anchored permission messages because broad markers can admit credential failures"
            ));
        }
        if let Some(shape) = &marker.structured_content_shape {
            for (key, pattern) in shape {
                if broad_denial_regex(pattern) {
                    warnings.push(format!(
                        "warning: denial_markers[{index}].structured_content_shape[{key:?}] is unanchored or contains '.*'. Use narrow, anchored permission patterns because broad markers can admit credential failures"
                    ));
                }
            }
        }
    }
    warnings
}

fn broad_denial_regex(mut pattern: &str) -> bool {
    // Permit leading global flags, e.g. (?i)^permission denied$.
    while let Some(rest) = pattern.strip_prefix("(?") {
        let Some((flags, rest)) = rest.split_once(')') else {
            break;
        };
        if flags.is_empty() || !flags.chars().all(|c| "imsUxRu-".contains(c)) {
            break;
        }
        pattern = rest;
    }
    let anchored = (pattern.starts_with('^') || pattern.starts_with(r"\A"))
        && (pattern.ends_with('$') || pattern.ends_with(r"\z"));
    !anchored || pattern.contains(".*")
}
/// Header values never enter a serializable principal or report record.
pub fn resolve(manifest: &Principals, path: &Path) -> Result<Vec<(String, Vec<String>)>> {
    let mut resolved = Vec::new();
    for principal in &manifest.principals {
        let text = if let Some(name) = &principal.headers_env {
            std::env::var(name).map_err(|_| "principal header environment variable unavailable")?
        } else {
            let file = path
                .parent()
                .unwrap_or(Path::new("."))
                .join(principal.headers_file.as_ref().unwrap());
            std::fs::read_to_string(file).map_err(|_| "principal header file unavailable")?
        };
        let headers: Vec<String> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_owned)
            .collect();
        // Register all parseable values before validation can return any diagnostics.
        recorder::protect_credentials(
            headers
                .iter()
                .filter_map(|h| h.split_once(':').map(|(_, v)| v.trim().to_owned())),
        );
        resolved.push((principal.id.clone(), headers));
    }
    for (_, headers) in &resolved {
        if headers.is_empty() {
            return Err("principal headers must not be empty".into());
        }
        server("http://127.0.0.1:1/mcp", headers, &Default::default())?;
    }
    Ok(resolved)
}
pub fn server(
    url: &str,
    headers: &[String],
    trust: &rikyu_evals_mcp::trust::TrustPolicy,
) -> Result<HttpServer> {
    let mut server = HttpServer::new(url);
    for header in headers {
        let (name, value) = header
            .split_once(':')
            .ok_or("server header must be NAME: VALUE")?;
        // Parse failures must never quote attacker-controlled header bytes.
        let name: reqwest::header::HeaderName =
            name.trim().parse().map_err(|_| "invalid header name")?;
        if server.headers.contains_key(&name) {
            return Err("duplicate server header name".into());
        }
        let value = value.trim().parse().map_err(|_| "invalid header value")?;
        server.headers.insert(name, value);
    }
    recorder::require_protectable_headers(&server.headers)?;
    for name in server.headers.keys() {
        if name.as_str().starts_with("mcp-")
            || matches!(
                name.as_str(),
                "host"
                    | "last-event-id"
                    | "content-type"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "accept"
            )
        {
            return Err("configured headers may not replace MCP transport headers".into());
        }
    }
    server.trust = trust.clone();
    Ok(server)
}
