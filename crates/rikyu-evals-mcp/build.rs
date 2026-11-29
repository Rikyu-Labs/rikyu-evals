// WHY: Cargo reports custom release-derived profiles as release; OUT_DIR identifies the actual artifact profile.
fn main() {
    println!("cargo:rustc-check-cfg=cfg(production)");
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let profile = out.ancestors().nth(3).unwrap().file_name().unwrap();
    if profile == "production" {
        println!("cargo:rustc-cfg=production");
    }
}
