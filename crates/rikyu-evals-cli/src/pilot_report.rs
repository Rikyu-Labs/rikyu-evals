// WHY: a pilot summary copies only four explicit fields and never sends evidence.
use crate::{Result, report};
use clap::Args;
use rikyu_evals_mcp::recorder::scrub_text_with;
use std::{
    io::BufRead,
    path::{Path, PathBuf},
};

#[derive(Args, Debug)]
pub struct Flags {
    pub report_dir: PathBuf,
    #[arg(long)]
    pub finding: Option<String>,
    #[arg(long)]
    pub action: Option<String>,
    #[arg(long = "ref")]
    pub reference: Option<String>,
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// Preserve whitespace and non-URL issue references; remove URL suffixes in prose.
pub fn clean_urls(text: &str) -> String {
    text.split_inclusive(char::is_whitespace)
        .map(|part| {
            let end = part.trim_end_matches(char::is_whitespace).len();
            let token = &part[..end];
            if token.contains("://")
                && let Some(cut) = token.find(['?', '#'])
            {
                return format!("{}{}", &token[..cut], &part[end..]);
            }
            part.to_owned()
        })
        .collect()
}
pub fn sanitize(text: &str) -> String {
    clean_urls(&scrub_text_with(text, "[redacted]"))
}

pub fn resolve_flags(
    interactive: bool,
    mut reader: impl BufRead,
    mut flags: Flags,
) -> Result<Flags> {
    for (name, value) in [
        ("--finding", &mut flags.finding),
        ("--action", &mut flags.action),
        ("--ref", &mut flags.reference),
    ] {
        if value.is_none() {
            if !interactive {
                return Err(format!("missing {name}").into());
            }
            eprintln!("{name}: ");
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Err(format!("missing {name}").into());
            }
            let line = line.trim_end_matches(['\r', '\n']).to_owned();
            if line.is_empty() {
                return Err(format!("missing {name}").into());
            }
            *value = Some(line);
        }
    }
    Ok(flags)
}

fn check_output(directory: &Path, output: &Path) -> Result<()> {
    if std::fs::symlink_metadata(output).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("output path is a symlink".into());
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let resolved = parent
        .canonicalize()?
        .join(output.file_name().ok_or("output requires a file name")?);
    let directory = directory.canonicalize()?;
    if resolved.starts_with(&directory) && resolved != directory.join("pilot-report.txt") {
        return Err("output path would overwrite report evidence".into());
    }
    Ok(())
}

pub fn write(flags: &Flags) -> Result<PathBuf> {
    let input = flags.report_dir.join("report.json");
    if std::fs::symlink_metadata(&input)?.file_type().is_symlink() {
        return Err("report.json is a symlink".into());
    }
    let bytes = std::fs::read(&input)?;
    let parsed: report::Report =
        serde_json::from_slice(&bytes).map_err(|_| "invalid report.json")?;
    if parsed.partial || parsed.pending > 0 {
        return Err("report run is unfinished".into());
    }
    let digest = report::file_digest(&bytes);
    let json: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid report.json")?;
    let finding = flags.finding.as_deref().ok_or("missing --finding")?;
    let findings = json["findings"].as_array().ok_or_else(|| {
        format!("finding {finding} absent from report {digest}: report has no findings list")
    })?;
    if !findings
        .iter()
        .any(|f| f["finding_id"].as_str() == Some(finding))
    {
        return Err(format!("finding {finding} absent from report {digest}").into());
    }
    let output = flags
        .out
        .clone()
        .unwrap_or_else(|| flags.report_dir.join("pilot-report.txt"));
    check_output(&flags.report_dir, &output)?;
    let action = sanitize(flags.action.as_deref().ok_or("missing --action")?);
    let reference = sanitize(flags.reference.as_deref().ok_or("missing --ref")?);
    let finding = sanitize(finding);
    let text = format!(
        "report_digest: {digest}\nfinding_id: {}\naction: {}\nref: {}\n",
        serde_json::to_string(&finding)?,
        serde_json::to_string(&action)?,
        serde_json::to_string(&reference)?
    );
    report::private_write(&output, &text)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    // WHY: prompt behavior is tested with an injected reader instead of a terminal dependency.
    #[test]
    fn ac_15_4_when_terminal_prompts() {
        let flags = Flags {
            report_dir: ".".into(),
            finding: None,
            action: None,
            reference: None,
            out: None,
        };
        let flags = resolve_flags(true, "F-0007\nแก้ไข\nowner/repo#12\n".as_bytes(), flags).unwrap();
        assert_eq!(flags.finding.as_deref(), Some("F-0007"));
        assert_eq!(flags.action.as_deref(), Some("แก้ไข"));
        assert_eq!(flags.reference.as_deref(), Some("owner/repo#12"));
    }
    // WHY: URL cleanup must cover embedded URLs without modifying whitespace or issue references.
    #[test]
    fn ac_15_4_c_url_tokens() {
        assert_eq!(
            clean_urls("a\thttps://x/a?q=1#f\nowner/repo#12 https://x/b#f end"),
            "a\thttps://x/a\nowner/repo#12 https://x/b end"
        );
    }
}
