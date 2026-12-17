//! The user's number format, from the C library (which GTK set up from the
//! environment, `LC_NUMERIC`/`LANG`, when it started).

use std::ffi::CStr;

use checksum_core::format::Grouping;

/// Digit grouping for file sizes, e.g. "1,234,567 bytes" in en_US.
/// Call on the main thread, after GTK has started.
pub fn grouping() -> Grouping {
    // SAFETY: localeconv returns a pointer to static data that stays valid
    // until the next localeconv or setlocale call; nothing else calls them
    // while this runs (main thread, after GTK's setlocale).
    unsafe {
        let lc = libc::localeconv();
        if lc.is_null() || (*lc).thousands_sep.is_null() || (*lc).grouping.is_null() {
            return Grouping::invariant();
        }
        let separator = CStr::from_ptr((*lc).thousands_sep).to_string_lossy();
        let grouping = CStr::from_ptr((*lc).grouping).to_bytes();
        Grouping::from_c_grouping(&separator, grouping)
    }
}
