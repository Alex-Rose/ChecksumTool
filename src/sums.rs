//! `SHA256SUMS` export, in the format GNU `sha256sum` writes and checks
//! (`sha256sum -c SHA256SUMS`): one line per file, lowercase hex, two spaces,
//! the file's path relative to the folder holding `SHA256SUMS`, with `/`
//! separators, UTF-8, LF line ends.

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
/// separators, or the full path if it isn't inside `dir`.
pub fn entry_name(file: &Path, dir: &Path) -> String {
    let relative = file
        .strip_prefix(dir)
        .ok()
        .filter(|r| !r.as_os_str().is_empty());
    match relative {
        Some(r) => r.to_string_lossy().replace('\\', "/"),
        None => file.to_string_lossy().into_owned(),
    }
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
        .map(|(name, hex)| format!("{hex}  {name}\n"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_follow_sha256sum() {
        let dir = Path::new(r"C:\release");
        let a = PathBuf::from(r"C:\release\b.zip");
        let b = PathBuf::from(r"C:\release\A.iso");
        let c = PathBuf::from(r"C:\release\sub dir\c.txt");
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
        assert_eq!(
            entry_name(Path::new(r"D:\other\x.bin"), Path::new(r"C:\release")),
            r"D:\other\x.bin"
        );
        assert_eq!(
            entry_name(Path::new(r"C:\release\x.bin"), Path::new(r"C:\release")),
            "x.bin"
        );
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
        let p = PathBuf::from(r"C:\definitely\not\here.bin");
        assert_eq!(expand(&p), vec![p]);
    }
}
