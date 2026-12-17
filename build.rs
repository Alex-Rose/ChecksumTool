fn main() {
    // Icon and application manifest (visual styles, per-monitor DPI, long paths).
    println!("cargo:rerun-if-changed=res");
    embed_resource::compile_for(
        "res/app.rc",
        ["ChecksumContextWindow"],
        embed_resource::NONE,
    )
    .manifest_required()
    .unwrap();
}
