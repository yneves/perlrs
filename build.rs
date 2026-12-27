fn main() {
    println!("cargo:rerun-if-changed=scripts/macos.order");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64")
        && std::env::var("PROFILE").as_deref() == Ok("release")
    {
        let order = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/macos.order");
        if order.exists() {
            println!(
                "cargo:rustc-link-arg-bin=perlrs=-Wl,-order_file,{}",
                order.display()
            );
        }
    }
}
