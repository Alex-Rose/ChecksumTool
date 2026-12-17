//! Embeds the app's release build, so the setup is a single file.
//!
//! Build the app first (`build-setup.cmd` does both steps). The app's path can
//! be overridden with the `CHECKSUM_TOOL_EXE` environment variable.

use std::path::PathBuf;

fn main() {
    // Built for another platform, the setup is a stub with nothing to embed.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    println!("cargo:rerun-if-env-changed=CHECKSUM_TOOL_EXE");
    let app = std::env::var_os("CHECKSUM_TOOL_EXE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/release/ChecksumTool.exe")
        });
    let app = app.canonicalize().unwrap_or_else(|_| {
        panic!(
            "{} not found: run `cargo build --release` first",
            app.display()
        )
    });
    println!("cargo:rerun-if-changed={}", app.display());
    println!("cargo:rustc-env=CHECKSUM_TOOL_EXE={}", app.display());

    println!("cargo:rerun-if-changed=res");
    // Only the real binary: the test harness must not ask for admin rights.
    embed_resource::compile_for("res/setup.rc", ["ChecksumToolSetup"], embed_resource::NONE)
        .manifest_required()
        .unwrap();
}
