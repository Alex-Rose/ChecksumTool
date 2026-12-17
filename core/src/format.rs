//! Text rules carried over from the C# app: hex digests, clipboard text and
//! file sizes.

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
pub fn parse_hex(text: &str) -> Vec<u8> {
    let text = text.trim().as_bytes();
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'A'..=b'F' => Some(c - b'A' + 10),
            b'a'..=b'f' => Some(c - b'a' + 10),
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

/// How the user's locale groups the digits of a number, e.g. groups of 3
/// throughout, or 3 then 2s (Indian). Each front end reads it from its
/// platform: `new` takes Windows' `LOCALE_SGROUPING`, `from_c_grouping` the
/// C library's `localeconv()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grouping {
    pub separator: String,
    sizes: Vec<usize>,
    repeat_last: bool,
}

impl Grouping {
    /// From Windows' `LOCALE_SGROUPING`: `"3;0"` (groups of 3 throughout) or
    /// `"3;2;0"` (3, then 2s). A trailing 0 repeats the last size; without
    /// one, digits past the listed groups are left ungrouped.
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

    /// From the C library's `localeconv()`: `grouping` lists the group sizes
    /// from the right; it ends either at its end (the last size repeats), at
    /// a 0 (likewise) or at `CHAR_MAX` (no more grouping). An empty
    /// `grouping` or separator means no grouping.
    pub fn from_c_grouping(separator: &str, grouping: &[u8]) -> Self {
        let mut sizes = Vec::new();
        let mut repeat_last = true;
        for &g in grouping {
            match g {
                0 => break,
                // CHAR_MAX, and negative values where char is signed.
                0x7F..=0xFF => {
                    repeat_last = false;
                    break;
                }
                n => sizes.push(n as usize),
            }
        }
        if separator.is_empty() {
            sizes.clear();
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

    #[test]
    fn hex_is_uppercase_without_separators() {
        assert_eq!(hex_upper(&[0x00, 0xAB, 0x0f, 0xff]), "00AB0FFF");
        assert_eq!(hex_upper(&[]), "");
    }

    #[test]
    fn parse_hex_follows_string_to_byte_array() {
        assert_eq!(parse_hex("00aBfF"), vec![0x00, 0xAB, 0xFF]);
        assert_eq!(parse_hex(""), Vec::<u8>::new());
        // Odd length: Substring threw, so empty.
        assert_eq!(parse_hex("abc"), Vec::<u8>::new());
        // Surrounding whitespace is ignored, whitespace inside is not.
        assert_eq!(parse_hex("abcd\r\n"), vec![0xAB, 0xCD]);
        assert_eq!(parse_hex(" \tabcd \u{a0}\u{3000}"), vec![0xAB, 0xCD]);
        assert_eq!(parse_hex("ab cd"), Vec::<u8>::new());
        assert_eq!(parse_hex(" abc"), Vec::<u8>::new());
        assert_eq!(parse_hex(" \r\n "), Vec::<u8>::new());
        assert_eq!(parse_hex("0xab"), Vec::<u8>::new());
        assert_eq!(parse_hex("zz"), Vec::<u8>::new());
        // Full-width digits are not hex to Convert.ToByte.
        assert_eq!(parse_hex("\u{FF11}\u{FF12}"), Vec::<u8>::new());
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

    #[test]
    fn c_grouping_follows_localeconv() {
        // en_US: "\3\3", the last size repeating.
        let us = Grouping::from_c_grouping(",", &[3, 3]);
        assert_eq!(format_size(1_234_567, &us), "1,234,567 bytes");
        // en_IN: 3, then 2s.
        let indian = Grouping::from_c_grouping(",", &[3, 2]);
        assert_eq!(format_size(123_456_789, &indian), "12,34,56,789 bytes");
        // CHAR_MAX: no grouping past the listed groups.
        let once = Grouping::from_c_grouping(".", &[3, 0x7F]);
        assert_eq!(format_size(123_456_789, &once), "123456.789 bytes");
        // The C locale: no separator, no grouping.
        let c = Grouping::from_c_grouping("", &[]);
        assert_eq!(format_size(1_234_567, &c), "1234567 bytes");
    }
}
