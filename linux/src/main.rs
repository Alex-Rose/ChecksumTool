//! checksum-tool: the Linux front end. The Nautilus extension
//! (`nautilus/checksum_tool.py`) starts it with the selected files and
//! folders; it shows the window that `checksum_core`'s session describes,
//! drawn with GTK 4 and libadwaita.
//!
//! * `window`: the window itself.
//! * `locale`: the user's digit grouping, for file sizes.
//!
//! Unlike Explorer, Nautilus passes a whole selection to one process, so
//! there is nothing to gather (Windows' `collect`).
//!
//! Built for another platform, this is a stub that says so.

#[cfg(target_os = "linux")]
mod locale;
#[cfg(target_os = "linux")]
mod window;

#[cfg(target_os = "linux")]
fn main() -> impl std::process::Termination {
    window::run()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("checksum-tool is the Linux build; on Windows, run ChecksumTool.exe.");
    std::process::exit(1);
}
