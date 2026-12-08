fn main() {
    println!("cargo:rerun-if-env-changed=CITADEL_HQC_BUILD");
    if std::env::var_os("CARGO_FEATURE_HQC_RECORDS").is_none() {
        return;
    }
    assert_eq!(std::env::var("TARGET").unwrap(), "x86_64-unknown-linux-gnu");
    assert!(
        std::env::var_os("CARGO_FEATURE_FIPS").is_none(),
        "experimental HQC has no FIPS profile"
    );
    let dir = std::fs::canonicalize(
        std::env::var_os("CITADEL_HQC_BUILD")
            .expect("set CITADEL_HQC_BUILD to the pinned hqc/build.sh output"),
    )
    .unwrap();
    for (path, name) in [
        ("", "citadel_hqc"),
        ("build/src", "hqc_1_ref"),
        ("build/lib", "fips202"),
    ] {
        let path = dir.join(path);
        println!(
            "cargo:rerun-if-changed={}",
            path.join(format!("lib{name}.a")).display()
        );
        println!("cargo:rustc-link-search=native={}", path.display());
        println!("cargo:rustc-link-lib=static={name}");
    }
}
