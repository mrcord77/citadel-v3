fn main() {
    println!("cargo:rerun-if-changed=upstream/mlkem");
    for level in ["768", "1024"] {
        cc::Build::new()
            .file("upstream/mlkem/mlkem_native.c")
            .include("upstream/mlkem")
            .define("MLK_CONFIG_PARAMETER_SET", level)
            .define("MLK_CONFIG_NO_RANDOMIZED_API", None)
            .compile(&format!("citadel_mlkem{level}"));
    }
}
