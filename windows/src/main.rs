//! ChecksumTool.exe: the Windows front end. Explorer's context menu starts it
//! with a file or folder path; it shows the window that `checksum_core`'s
//! session describes, drawn with plain Win32.
//!
//! * `window`: the window itself.
//! * `listview`: the several-files list (a Win32 list-view control).
//! * `collect`: gathers an Explorer multi-select, which arrives as one
//!   process per file, into one window.
//!
//! Built for another platform, this is a stub that says so.

#![cfg_attr(windows, windows_subsystem = "windows")]
// The executable is named ChecksumTool, which isn't snake case.
#![allow(non_snake_case)]

#[cfg(windows)]
mod collect;
#[cfg(windows)]
mod listview;
#[cfg(windows)]
mod window;

#[cfg(windows)]
fn main() {
    window::run();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("ChecksumTool is the Windows build; on Linux, run checksum-tool.");
    std::process::exit(1);
}
