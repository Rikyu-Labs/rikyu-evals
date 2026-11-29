// WHY: read qualification evidence on every release invocation before any execution.
use crate::{BUILD_REVISION, Result, provenance::digest};
use rikyu_evals_mcp::ProtocolProfile;
use std::path::Path;

/// Verify runtime evidence after the caller has enforced profile qualification.
pub fn check_release_evidence(
    profile: &ProtocolProfile,
    profile_file: Option<&Path>,
) -> Result<()> {
    // Relative refs resolve against the profile file's directory; absolute refs stay absolute.
    // Allow .. and symlinks: this is a local evidence reader, not a confinement boundary.
    // The digest authenticates the bytes regardless of their filesystem location.
    let directory = profile_file
        .and_then(Path::parent)
        .unwrap_or(Path::new("."));
    let reference = profile.qualification["evidence_ref"]
        .as_str()
        .ok_or_else(|| format!("profile unqualified: {}", profile.profile_id))?;
    let evidence = directory.join(reference);
    let bytes = std::fs::read(&evidence)
        .map_err(|_| format!("qualification evidence missing: {}", profile.profile_id))?;
    let pin = profile.qualification["evidence_sha256"]
        .as_str()
        .unwrap_or_default();
    if digest(&bytes) != pin {
        return Err(format!(
            "qualification evidence digest mismatch: {}",
            profile.profile_id
        )
        .into());
    }
    if BUILD_REVISION == "unidentified"
        || profile.qualification["tested_source_revision"].as_str() != Some(BUILD_REVISION)
    {
        return Err(format!("qualification revision mismatch: {}", profile.profile_id).into());
    }
    Ok(())
}
