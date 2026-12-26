fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rerun-if-changed=src/warped_jni.c");
        cc::Build::new()
            .file("src/warped_jni.c")
            .compile("warped_jni");
    }
}
