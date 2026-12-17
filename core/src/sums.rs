//! `SHA256SUMS` export, in the format GNU `sha256sum` writes and checks
//! (`sha256sum -c SHA256SUMS`): one line per file, lowercase hex, two spaces,
//! the file's path relative to the folder holding `SHA256SUMS`, with `/`
//! separators, UTF-8, LF line ends. A name holding a `\` or a line break is
//! escaped as `sha256sum` does it: the line starts with `\`, and the name has
//! `\\`, `\n` and `\r` in their place.

use std::path::{Path, PathBuf};

pub const SUMS_FILE: &str = "SHA256SUMS";

/// The files to hash for one command-line path: a file stands for itself; a
/// folder for the files directly inside it (not subfolders), sorted by name,
/// leaving out an existing `SHA256SUMS`.
pub fn expand(path: &Path) -> Vec<PathBuf> {
    if !path.is_dir() {
        return vec![path.to_path_buf()];
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            e.file_type()
                .is_ok_and(|t| t.is_file() || (t.is_symlink() && e.path().is_file()))
        })
        .map(|e| e.path())
        .filter(|p| {
            !p.file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case(SUMS_FILE))
        })
        .collect();
    files.sort_by_key(|p| sort_key(p));
    files
}

/// Case-insensitive name order, as Explorer lists files.
pub fn sort_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// The folder `SHA256SUMS` goes in: the folder that was opened, if one was,
/// otherwise the first file's folder (Explorer's multi-select is always
/// within one folder).
pub fn export_dir(opened: &[PathBuf]) -> Option<PathBuf> {
    let first = opened.first()?;
    if first.is_dir() {
        return Some(first.clone());
    }
    first.parent().map(Path::to_path_buf)
}

/// How a file is named in `SHA256SUMS`: relative to `dir` with `/`
/// separators, or the full path if it isn't inside `dir`. (On Windows `\` is
/// a separator and turns into `/`; elsewhere it's part of a file name.)
pub fn entry_name(file: &Path, dir: &Path) -> String {
    let relative = file
        .strip_prefix(dir)
        .ok()
        .filter(|r| !r.as_os_str().is_empty());
    let name = relative.unwrap_or(file).to_string_lossy();
    if cfg!(windows) && relative.is_some() {
        name.replace('\\', "/")
    } else {
        name.into_owned()
    }
}

/// One `SHA256SUMS` line, escaped as `sha256sum` does when the name needs it.
fn sums_line(hex: &str, name: &str) -> String {
    if !name.contains(['\\', '\n', '\r']) {
        return format!("{hex}  {name}\n");
    }
    let escaped = name
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r");
    format!("\\{hex}  {escaped}\n")
}

/// The text of `SHA256SUMS` for `(file, sha256)` pairs, sorted by name.
pub fn format_sums<'a>(
    dir: &Path,
    files: impl IntoIterator<Item = (&'a Path, &'a [u8])>,
) -> String {
    let mut lines: Vec<(String, String)> = files
        .into_iter()
        .map(|(path, digest)| {
            let name = entry_name(path, dir);
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            (name, hex)
        })
        .collect();
    lines.sort_by_key(|(name, _)| name.to_lowercase());
    lines
        .iter()
        .map(|(name, hex)| sums_line(hex, name))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder path in the platform's form.
    fn root(name: &str) -> PathBuf {
        PathBuf::from(if cfg!(windows) { r"C:\" } else { "/" }).join(name)
    }

    #[test]
    fn lines_follow_sha256sum() {
        let dir = root("release");
        let dir = dir.as_path();
        let a = dir.join("b.zip");
        let b = dir.join("A.iso");
        let c = dir.join("sub dir").join("c.txt");
        let out = format_sums(
            dir,
            [
                (a.as_path(), &[0xAB, 0x01][..]),
                (b.as_path(), &[0xFF][..]),
                (c.as_path(), &[0x00][..]),
            ],
        );
        assert_eq!(out, "ff  A.iso\nab01  b.zip\n00  sub dir/c.txt\n");
    }

    #[test]
    fn files_outside_the_folder_keep_their_full_path() {
        let other = root("other").join("x.bin");
        assert_eq!(
            entry_name(&other, &root("release")),
            other.to_string_lossy()
        );
        assert_eq!(
            entry_name(&root("release").join("x.bin"), &root("release")),
            "x.bin"
        );
    }

    #[test]
    fn names_with_line_breaks_are_escaped() {
        let dir = root("release");
        let a = dir.join("two\nlines");
        let out = format_sums(&dir, [(a.as_path(), &[0xAB][..])]);
        assert_eq!(out, "\\ab  two\\nlines\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_backslash_is_part_of_the_name_on_unix() {
        let dir = root("release");
        let a = dir.join(r"a\b.txt");
        assert_eq!(entry_name(&a, &dir), r"a\b.txt");
        let digest = [0xAB; 32];
        let out = format_sums(&dir, [(a.as_path(), &digest[..])]);
        assert_eq!(out, format!("\\{}  a\\\\b.txt\n", "ab".repeat(32)));
        // It reads back as the same file.
        let list = crate::verify::parse(&out, &dir, None);
        assert_eq!(list.entries[0].path, a);
        assert_eq!(list.entries[0].digest, digest);
    }

    #[test]
    fn folder_expands_to_its_own_files_sorted_without_sha256sums() {
        let dir = std::env::temp_dir().join(format!("cs-expand-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for name in ["b.txt", "A.txt", "SHA256SUMS", "sub/deep.txt"] {
            std::fs::write(dir.join(name), name).unwrap();
        }
        let names: Vec<String> = expand(&dir)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["A.txt", "b.txt"]);
        assert_eq!(expand(&dir.join("b.txt")), vec![dir.join("b.txt")]);
        assert_eq!(export_dir(std::slice::from_ref(&dir)), Some(dir.clone()));
        assert_eq!(export_dir(&[dir.join("b.txt")]), Some(dir.clone()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_path_stays_as_given() {
        let p = root("definitely").join("not").join("here.bin");
        assert_eq!(expand(&p), vec![p]);
    }
}
