// WHY: NC-18/NC-19 make the collection gates part of the default offline test suite.
// LANE: static
use std::{path::Path, process::Command};

#[test]
fn nc_18_nc_19_default_collection_floor_and_lane_guard() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = Command::new("python3")
        .arg(root.join("scripts/suite_guard.py"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
