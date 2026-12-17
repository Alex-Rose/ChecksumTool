//! Text rules carried over from the C# app, kept free of Win32 so they can be
//! unit-tested. Strings are UTF-16 (`&[u16]`), as Win32 and .NET hold them, so
//! odd lengths and unpaired surrogates behave exactly as before.

/// Uppercase hex with no separators: what
/// `BitConverter.ToString(hash).Replace("-", "")` gave.
pub fn hex_upper(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// Clipboard text to bytes. Leading and trailing whitespace (spaces, tabs,
/// line breaks, as copied from a web page or a terminal) is ignored; what's
/// left must be pairs of hex digits (either case). Anything else (an odd
/// length, a space inside, a `0x` prefix) gives an empty array, which never
/// equals a digest.
pub fn parse_hex(text: &[u16]) -> Vec<u8> {
    let is_space = |c: &u16| char::from_u32(*c as u32).is_some_and(char::is_whitespace);
    let start = text.iter().position(|c| !is_space(c)).unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|c| !is_space(c))
        .map_or(start, |i| i + 1);
    let text = &text[start..end];

    fn nibble(c: u16) -> Option<u8> {
        match c {
            0x30..=0x39 => Some((c - 0x30) as u8),
            0x41..=0x46 => Some((c - 0x41 + 10) as u8),
            0x61..=0x66 => Some((c - 0x61 + 10) as u8),
            _ => None,
        }
    }
    if !text.len().is_multiple_of(2) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for &[hi, lo] in text.as_chunks::<2>().0 {
        match (nibble(hi), nibble(lo)) {
            (Some(hi), Some(lo)) => out.push(hi << 4 | lo),
            _ => return Vec::new(),
        }
    }
    out
}

/// `Path.GetFileName`: everything after the last `\`, `/` or `:`.
pub fn file_name(path: &[u16]) -> &[u16] {
    let is_sep = |c: &u16| matches!(*c, 0x5C | 0x2F | 0x3A);
    match path.iter().rposition(is_sep) {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Digit grouping as Windows describes it in `LOCALE_SGROUPING`, e.g. `"3;0"`
/// (groups of 3 throughout) or `"3;2;0"` (Indian: 3, then 2s). A trailing 0
/// repeats the last size; without one, digits past the listed groups are
/// left ungrouped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grouping {
    pub separator: String,
    sizes: Vec<usize>,
    repeat_last: bool,
}

impl Grouping {
    pub fn new(separator: &str, sgrouping: &str) -> Self {
        let mut sizes: Vec<usize> = sgrouping
            .split(';')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        let repeat_last = sizes.last() == Some(&0);
        if repeat_last {
            sizes.pop();
        }
        let repeat_last = repeat_last && !sizes.is_empty();
        Self {
            separator: separator.to_owned(),
            sizes,
            repeat_last,
        }
    }

    /// en-US style, the fallback when the locale can't be read.
    pub fn invariant() -> Self {
        Self::new(",", "3;0")
    }
}

/// File size as `"{0:N0} bytes"` would show it in the user's locale.
///
/// The original used the custom format `"{0:0,0} bytes"`: same grouping, but
/// the two `0` placeholders also pad to two digits, so 0 to 9 byte files
/// showed as "00 bytes" to "09 bytes". That padding is not kept here.
pub fn format_size(len: u64, g: &Grouping) -> String {
    let digits = len.to_string();
    let mut groups: Vec<&str> = Vec::new();
    let mut end = digits.len();
    let mut i = 0;
    while end > 0 {
        let size = match g.sizes.get(i) {
            Some(&s) => s,
            None if g.repeat_last => *g.sizes.last().unwrap(),
            None => end,
        };
        let size = if size == 0 { end } else { size.min(end) };
        groups.push(&digits[end - size..end]);
        end -= size;
        i += 1;
    }
    groups.reverse();
    format!("{} bytes", groups.join(&g.separator))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn hex_is_uppercase_without_separators() {
        assert_eq!(hex_upper(&[0x00, 0xAB, 0x0f, 0xff]), "00AB0FFF");
        assert_eq!(hex_upper(&[]), "");
    }

    #[test]
    fn parse_hex_follows_string_to_byte_array() {
        assert_eq!(parse_hex(&w("00aBfF")), vec![0x00, 0xAB, 0xFF]);
        assert_eq!(parse_hex(&w("")), Vec::<u8>::new());
        // Odd length: Substring threw, so empty.
        assert_eq!(parse_hex(&w("abc")), Vec::<u8>::new());
        // Surrounding whitespace is ignored, whitespace inside is not.
        assert_eq!(parse_hex(&w("abcd\r\n")), vec![0xAB, 0xCD]);
        assert_eq!(parse_hex(&w(" \tabcd \u{a0}\u{3000}")), vec![0xAB, 0xCD]);
        assert_eq!(parse_hex(&w("ab cd")), Vec::<u8>::new());
        assert_eq!(parse_hex(&w(" abc")), Vec::<u8>::new());
        assert_eq!(parse_hex(&w(" \r\n ")), Vec::<u8>::new());
        assert_eq!(parse_hex(&w("0xab")), Vec::<u8>::new());
        assert_eq!(parse_hex(&w("zz")), Vec::<u8>::new());
        // Full-width digits are not hex to Convert.ToByte.
        assert_eq!(parse_hex(&w("\u{FF11}\u{FF12}")), Vec::<u8>::new());
    }

    #[test]
    fn file_name_follows_get_file_name() {
        assert_eq!(file_name(&w(r"C:\dir\file.iso")), &w("file.iso")[..]);
        assert_eq!(file_name(&w("C:/dir/file.iso")), &w("file.iso")[..]);
        assert_eq!(file_name(&w("C:file.iso")), &w("file.iso")[..]);
        assert_eq!(file_name(&w(r"\\server\share\a b.txt")), &w("a b.txt")[..]);
        assert_eq!(file_name(&w("plain")), &w("plain")[..]);
        assert_eq!(file_name(&w(r"C:\dir\")), &w("")[..]);
    }

    #[test]
    fn size_uses_locale_grouping() {
        let us = Grouping::invariant();
        assert_eq!(format_size(0, &us), "0 bytes");
        assert_eq!(format_size(5, &us), "5 bytes");
        assert_eq!(format_size(999, &us), "999 bytes");
        assert_eq!(format_size(1000, &us), "1,000 bytes");
        assert_eq!(format_size(4_700_372_992, &us), "4,700,372,992 bytes");
        assert_eq!(
            format_size(u64::MAX, &us),
            "18,446,744,073,709,551,615 bytes"
        );

        let fr = Grouping::new("\u{a0}", "3;0");
        assert_eq!(format_size(1_234_567, &fr), "1\u{a0}234\u{a0}567 bytes");

        let indian = Grouping::new(",", "3;2;0");
        assert_eq!(format_size(123_456_789, &indian), "12,34,56,789 bytes");

        let no_repeat = Grouping::new(",", "3");
        assert_eq!(format_size(123_456_789, &no_repeat), "123456,789 bytes");

        let none = Grouping::new("", "0");
        assert_eq!(format_size(123_456, &none), "123456 bytes");
    }
}
