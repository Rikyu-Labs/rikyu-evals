// WHY: make the real scratch rename/build/suite contract part of ordinary offline acceptance.
#[test]
fn ac_14_1_nc_17_single_file_rename() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let check = rikyu_evals_core::coverage::names(&root).unwrap();
    assert!(check.errors.is_empty(), "{:?}", check.errors);
    // The renamed scratch suite executes this same scan, without recursively copying itself.
    if std::env::var_os("RIKYU_RENAME_INNER").is_some() {
        return;
    }
    let output = std::process::Command::new("python3")
        .arg(root.join("scripts/rename_contract.py"))
        .output()
        .unwrap();
    print!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
