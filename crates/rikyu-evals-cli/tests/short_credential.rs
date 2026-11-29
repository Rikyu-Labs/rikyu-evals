// WHY: a header credential too short to scrub safely must be refused before any run, not leak
// into reports when an upstream echoes the bare parameter of any auth scheme.
mod support;
use support::*;

#[test]
fn short_header_credential_is_refused_before_any_run() {
    for header in [
        "Authorization: Bearer DECOY77",
        "Authorization: Token DECOY77",
        "Authorization: Basic DECOY77",
        "Authorization: bearer DECOY77",
        "X-Api-Key: DECOY77",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let out = command()
            .current_dir(root())
            .args([
                "run",
                "--allow-unqualified",
                "--server-url",
                "http://127.0.0.1:9/mcp",
                "--server-header",
                header,
                "--output",
            ])
            .arg(temp.path())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{header}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("cannot be scrubbed"), "{header}: {stderr}");
        assert!(
            !stderr.contains("DECOY77"),
            "{header}: the refusal must not echo the value"
        );
        assert!(
            !temp.path().join("report.json").exists(),
            "{header}: nothing may run"
        );
    }
}

#[test]
fn release_short_header_is_refused_before_loading_configuration() {
    let output = command()
        .args([
            "run",
            "--release",
            "--server-header",
            "Authorization: Bearer DECOY77",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be scrubbed"));
    assert!(!stderr.contains("DECOY77"));
}
