//! Reading checksum lists (`SHA256SUMS` and the like) to verify the files
//! they name, as `sha256sum -c` does.
//!
//! Understood line formats:
//! * GNU: `<hex>  <name>` or `<hex> *<name>` (binary mode). A leading `\`
//!   means the name is escaped: `\\` is a backslash and `\n` a line break.
//! * BSD (`shasum --tag`, `openssl dgst`): `SHA256 (<name>) = <hex>`.
//!
//! The algorithm comes from the list's name when it names one (`SHA256SUMS`,
//! `x.md5`), else from each digest's length (32, 40, 64 or 128 hex digits), or
//! from the tag in BSD lines. Lists of other algorithms (`B2SUMS`,
//! `SHA384SUMS`...) aren't verified. Blank lines and `#` comments are
//! skipped; any other line that doesn't parse is counted, not fatal. Names are
//! relative to the list's own folder, with `/` separators (on Windows, `\`
//! too).

use std::path::{Path, PathBuf};

use crate::hashing::Algo;

/// Lists bigger than this are not treated as checksum lists.
const MAX_LIST_BYTES: u64 = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    /// The name as written in the list.
    pub name: String,
    /// Where that file is: the name resolved against the list's folder.
    pub path: PathBuf,
    pub algo: Algo,
    pub digest: Vec<u8>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChecksumList {
    pub entries: Vec<Expected>,
    /// Lines that weren't blank, a comment or a checksum line.
    pub bad_lines: usize,
}

/// What a file's name says about it as a checksum list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameHint {
    /// Not named like a checksum list.
    NotAList,
    /// A list that doesn't say which algorithm (`SHA2SUMS`, `CHECKSUMS`...):
    /// each digest's length decides.
    Any,
    /// A list of this algorithm only (`SHA256SUMS`, `x.md5`...).
    Only(Algo),
    /// A list of digests this tool doesn't compute (`B2SUMS`, `SHA384SUMS`...).
    Unsupported,
}

/// Checksum lists are named `<tag>SUMS` (`SHA256SUMS`, `MD5SUMS`...),
/// optionally with `.txt`, or `<file>.<tag>` / `<file>.<tag>sum`
/// (`x.iso.sha256`). The tag names the algorithm, which matters where lengths
/// collide: BLAKE2b (`b2sum`) digests are as long as SHA-512's.
pub fn name_hint(path: &Path) -> NameHint {
    let Some(name) = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
    else {
        return NameHint::NotAList;
    };
    let stem = name.strip_suffix(".txt").unwrap_or(&name);
    let tag = if let Some(tag) = stem.strip_suffix("sums") {
        tag.trim_end_matches(['-', '_', '.'])
    } else if let Some((_, ext)) = name.rsplit_once('.') {
        let ext = ext.strip_suffix("sum").unwrap_or(ext);
        const EXTS: [&str; 10] = [
            "md5", "sha1", "sha256", "sha512", "sha224", "sha384", "sha3", "b2", "blake2", "b3",
        ];
        if !EXTS.contains(&ext) {
            return NameHint::NotAList;
        }
        ext
    } else {
        return NameHint::NotAList;
    };
    let tag = tag.replace(['-', '_'], "");
    let has = |t: &str| tag.ends_with(t);
    if [
        "sha224", "sha384", "sha3", "b2", "blake2", "blake2b", "b3", "blake3", "crc", "xxh",
    ]
    .iter()
    .any(|t| tag.contains(t))
        && !has("sha256")
        && !has("sha512")
    {
        NameHint::Unsupported
    } else if has("sha512") {
        NameHint::Only(Algo::Sha512)
    } else if has("sha256") {
        NameHint::Only(Algo::Sha256)
    } else if has("sha1") {
        NameHint::Only(Algo::Sha1)
    } else if has("md5") {
        NameHint::Only(Algo::Md5)
    } else {
        NameHint::Any
    }
}

pub fn is_list_name(path: &Path) -> bool {
    name_hint(path) != NameHint::NotAList
}

/// Reads `path` as a checksum list, if it is named like one (of digests this
/// tool computes), is a reasonable size and holds at least one checksum line.
/// `None` means: hash it like any other file.
pub fn load(path: &Path) -> Option<ChecksumList> {
    let only = match name_hint(path) {
        NameHint::NotAList | NameHint::Unsupported => return None,
        NameHint::Any => None,
        NameHint::Only(algo) => Some(algo),
    };
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_LIST_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let list = parse(&text, path.parent().unwrap_or(Path::new("")), only);
    (!list.entries.is_empty()).then_some(list)
}

/// Reads checksum lines; with `only`, lines of another algorithm count as not
/// understood.
pub fn parse(text: &str, base: &Path, only: Option<Algo>) -> ChecksumList {
    let mut list = ChecksumList::default();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        match parse_gnu(line)
            .or_else(|| parse_bsd(line))
            .filter(|(_, algo, _)| only.is_none_or(|o| o == *algo))
        {
            Some((name, algo, digest)) => {
                let path = resolve(base, &name);
                list.entries.push(Expected {
                    name,
                    path,
                    algo,
                    digest,
                });
            }
            None => list.bad_lines += 1,
        }
    }
    list
}

/// Where the file a list names is: `name` relative to the list's folder.
/// Lists are written with `/`; on Windows, where `\` is the separator, `/` is
/// turned into it. Elsewhere `\` is an ordinary character in a file name.
fn resolve(base: &Path, name: &str) -> PathBuf {
    if cfg!(windows) {
        base.join(name.replace('/', "\\"))
    } else {
        base.join(name)
    }
}

fn algo_for_len(hex_len: usize) -> Option<Algo> {
    match hex_len {
        32 => Some(Algo::Md5),
        40 => Some(Algo::Sha1),
        64 => Some(Algo::Sha256),
        128 => Some(Algo::Sha512),
        _ => None,
    }
}

fn hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

/// `<hex>  <name>` / `<hex> *<name>`, optionally escaped with a leading `\`.
fn parse_gnu(line: &str) -> Option<(String, Algo, Vec<u8>)> {
    let (escaped, line) = match line.strip_prefix('\\') {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let hex_len = line.find(' ')?;
    let algo = algo_for_len(hex_len)?;
    let digest = hex_bytes(&line[..hex_len])?;
    let rest = &line[hex_len + 1..];
    let name = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('*'))?;
    if name.is_empty() {
        return None;
    }
    let name = if escaped {
        unescape(name)?
    } else {
        name.to_owned()
    };
    Some((name, algo, digest))
}

fn unescape(name: &str) -> Option<String> {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// `SHA256 (<name>) = <hex>`.
fn parse_bsd(line: &str) -> Option<(String, Algo, Vec<u8>)> {
    let (tag, rest) = line.split_once(" (")?;
    let (name, hex) = rest.rsplit_once(") = ")?;
    let algo = match tag.trim().to_ascii_uppercase().replace('-', "").as_str() {
        "MD5" => Algo::Md5,
        "SHA1" => Algo::Sha1,
        "SHA256" => Algo::Sha256,
        "SHA512" => Algo::Sha512,
        _ => return None,
    };
    let hex = hex.trim();
    if algo_for_len(hex.len()) != Some(algo) || name.is_empty() {
        return None;
    }
    Some((name.to_owned(), algo, hex_bytes(hex)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A256: &str = "b6a98d9ce9a2d9149288fa3df42d377c3e42737afdcdaf714e33c0a100b51060";

    #[test]
    fn names_say_what_a_list_holds() {
        use NameHint::*;
        for (name, hint) in [
            ("SHA256SUMS", Only(Algo::Sha256)),
            ("sha512sums", Only(Algo::Sha512)),
            ("MD5SUMS.txt", Only(Algo::Md5)),
            ("SHA1SUMS", Only(Algo::Sha1)),
            ("SHA2SUMS", Any),
            ("SUMS", Any),
            ("CHECKSUMS", Any),
            ("app-1.2-SHA256SUMS", Only(Algo::Sha256)),
            ("release.iso.sha256", Only(Algo::Sha256)),
            ("x.md5", Only(Algo::Md5)),
            ("file.sha512sum", Only(Algo::Sha512)),
            ("B2SUMS", Unsupported),
            ("BLAKE2SUMS", Unsupported),
            ("SHA384SUMS", Unsupported),
            ("SHA224SUMS", Unsupported),
            ("SHA3-256SUMS", Unsupported),
            ("x.b2", Unsupported),
            ("SHA256SUMS.gpg", NotAList),
            ("SHA256SUMS.sig", NotAList),
            ("notes.txt", NotAList),
            ("sums.iso", NotAList),
            ("no-extension", NotAList),
        ] {
            assert_eq!(name_hint(Path::new(name)), hint, "{name}");
        }
    }

    #[test]
    fn a_named_algorithm_rules_out_other_lengths() {
        let text = format!("{A256}  a\n{}  b\n", "c".repeat(128));
        let list = parse(&text, Path::new(""), Some(Algo::Sha512));
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].name, "b");
        assert_eq!(list.bad_lines, 1);
    }

    #[test]
    fn parses_gnu_lines() {
        let text = format!(
            "{A256}  a.txt\r\n{} *bin/b.exe\n\n# comment\n{}  name with  two spaces\n",
            "0".repeat(32),
            "F".repeat(128)
        );
        let base = Path::new(if cfg!(windows) { r"C:\rel" } else { "/rel" });
        let list = parse(&text, base, None);
        assert_eq!(list.bad_lines, 0);
        let got: Vec<(&str, Algo, PathBuf)> = list
            .entries
            .iter()
            .map(|e| (e.name.as_str(), e.algo, e.path.clone()))
            .collect();
        assert_eq!(
            got,
            [
                ("a.txt", Algo::Sha256, base.join("a.txt")),
                ("bin/b.exe", Algo::Md5, base.join("bin").join("b.exe")),
                (
                    "name with  two spaces",
                    Algo::Sha512,
                    base.join("name with  two spaces")
                ),
            ]
        );
        assert_eq!(list.entries[0].digest[..3], [0xb6, 0xa9, 0x8d]);
        assert_eq!(list.entries[2].digest, vec![0xFF; 64]);
    }

    #[test]
    fn parses_escaped_and_bsd_lines() {
        let text = format!(
            "\\{A256}  dir\\\\file\\nname\nSHA256 (a (1).txt) = {A256}\nSHA1 (b) = {}\nMD5 (c) = {}\n",
            "a".repeat(40),
            "b".repeat(32)
        );
        let list = parse(&text, Path::new(""), None);
        assert_eq!(list.bad_lines, 0);
        let names: Vec<&str> = list.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["dir\\file\nname", "a (1).txt", "b", "c"]);
        assert_eq!(list.entries[2].algo, Algo::Sha1);
        assert_eq!(list.entries[3].algo, Algo::Md5);
    }

    #[test]
    fn counts_lines_it_does_not_understand() {
        let text = format!(
            "{A256}  ok\nnot a checksum\n{}  odd\n{A256} missing-separator\nzz{}  nothex\nSHA256 (x) = {}\n",
            "a".repeat(63),
            &A256[2..],
            "a".repeat(40)
        );
        let list = parse(&text, Path::new(""), None);
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.bad_lines, 5);
    }

    #[test]
    fn load_needs_a_list_name_and_a_checksum_line() {
        let dir = std::env::temp_dir().join(format!("cs-verify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("SHA256SUMS");
        std::fs::write(&good, format!("{A256}  a.txt\n")).unwrap();
        let prose = dir.join("MD5SUMS");
        std::fs::write(&prose, "just some text\n").unwrap();
        let other = dir.join("list.txt");
        std::fs::write(&other, format!("{A256}  a.txt\n")).unwrap();
        let blake = dir.join("B2SUMS");
        std::fs::write(&blake, format!("{}  a.txt\n", "a".repeat(128))).unwrap();

        let list = load(&good).unwrap();
        assert_eq!(list.entries[0].path, dir.join("a.txt"));
        assert_eq!(load(&prose), None);
        assert_eq!(load(&other), None);
        assert_eq!(load(&blake), None, "BLAKE2b isn't SHA-512");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
