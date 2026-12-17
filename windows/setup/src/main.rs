//! ChecksumToolSetup.exe: installs and uninstalls Checksum Tool. The logic is
//! in the library (lib.rs); this binary carries the app and reads the command
//! line.
//!
//! Command line: no arguments installs, `/uninstall` uninstalls (implied when
//! run from the install folder), `/quiet` skips every message box.

#![cfg_attr(windows, windows_subsystem = "windows")]
#![allow(non_snake_case)]

#[cfg(not(windows))]
fn main() {
    eprintln!("ChecksumToolSetup is the Windows installer; on Linux, see linux/install.sh.");
    std::process::exit(1);
}

#[cfg(windows)]
use checksum_tool_setup::{Layout, run_install, run_uninstall, same_path};

/// The app's release build, embedded by build.rs.
#[cfg(windows)]
static APP: &[u8] = include_bytes!(env!("CHECKSUM_TOOL_EXE"));

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .map(|a| a.to_ascii_lowercase())
        .collect();
    let flag = |f: &str| {
        args.iter()
            .any(|a| a == &format!("/{f}") || a == &format!("--{f}"))
    };
    let quiet = flag("quiet") || flag("silent") || flag("s");
    let layout = Layout::machine();
    let me = std::env::current_exe().unwrap_or_default();
    let from_install_dir = me.parent().is_some_and(|p| same_path(p, &layout.dir));

    let code = if flag("uninstall") || from_install_dir {
        run_uninstall(&layout, &me, quiet)
    } else {
        run_install(&layout, APP, &me, quiet)
    };
    std::process::exit(code);
}
