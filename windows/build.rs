fn main() {
    // Built for another platform, the crate is a stub: no resources.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Icon and application manifest (visual styles, per-monitor DPI, long paths).
    println!("cargo:rerun-if-changed=res");
    embed_resource::compile_for("res/app.rc", ["ChecksumTool"], embed_resource::NONE)
        .manifest_required()
        .unwrap();
}
