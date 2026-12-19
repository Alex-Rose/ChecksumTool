//! NIST SHAVS conformance tests, byte-oriented: the Short Messages, Selected
//! Long Messages and Pseudorandomly Generated Messages (Monte Carlo) tests.
//!
//! The vectors in `testdata/shavs` are NIST CAVP's response files from
//! <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>
//! (SHA-256 of the zip: `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`),
//! unmodified. Each `check_*` function runs one
//! SHAVS test against a one-shot hash function and panics on the first wrong
//! digest; `who` names the implementation in the panic message.

pub struct Vectors {
    pub name: &'static str,
    /// Block size in bytes (SHAVS's m/8).
    pub block: usize,
    pub short: &'static str,
    pub long: &'static str,
    pub monte: &'static str,
}

macro_rules! vectors {
    ($name:literal, $file:literal, $block:literal) => {
        Vectors {
            name: $name,
            block: $block,
            short: include_str!(concat!("../testdata/shavs/", $file, "ShortMsg.rsp")),
            long: include_str!(concat!("../testdata/shavs/", $file, "LongMsg.rsp")),
            monte: include_str!(concat!("../testdata/shavs/", $file, "Monte.rsp")),
        }
    };
}

pub const SHA1: Vectors = vectors!("SHA-1", "SHA1", 64);
pub const SHA256: Vectors = vectors!("SHA-256", "SHA256", 64);
pub const SHA512: Vectors = vectors!("SHA-512", "SHA512", 128);

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// `key = value` lines of a response file, with comments, blank lines and
/// `[L = n]` section headers skipped.
fn fields(rsp: &str) -> impl Iterator<Item = (&str, &str)> {
    rsp.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
        .map(|l| {
            let (k, v) = l.split_once('=').expect("`key = value` line");
            (k.trim(), v.trim())
        })
}

/// The digest length a response file declares in its `[L = n]` header.
fn digest_len(rsp: &str) -> usize {
    rsp.lines()
        .find_map(|l| l.trim().strip_prefix("[L =")?.strip_suffix(']'))
        .expect("`[L = n]` header")
        .trim()
        .parse()
        .expect("digest length")
}

/// The (message, digest) records of a ShortMsg or LongMsg file. `Len` is in
/// bits; a zero-length message is written as `Msg = 00`.
fn messages(rsp: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut it = fields(rsp);
    while let Some((k, len)) = it.next() {
        assert_eq!(k, "Len");
        let bits: usize = len.parse().expect("Len");
        assert!(bits.is_multiple_of(8), "byte-oriented vectors only");
        let (k, msg) = it.next().expect("Msg after Len");
        assert_eq!(k, "Msg");
        let (k, md) = it.next().expect("MD after Msg");
        assert_eq!(k, "MD");
        let mut msg = hex(msg);
        msg.truncate(bits / 8);
        assert_eq!(msg.len(), bits / 8, "Msg shorter than Len");
        out.push((msg, hex(md)));
    }
    out
}

/// Checks every record of `rsp`, which must hold `count` of them.
fn check_records(
    v: &Vectors,
    who: &str,
    test: &str,
    rsp: &str,
    count: usize,
    mut hash: impl FnMut(&[u8]) -> Vec<u8>,
) {
    let l = digest_len(rsp);
    let records = messages(rsp);
    assert_eq!(
        records.len(),
        count,
        "{who}: {} {test}: record count",
        v.name
    );
    for (msg, md) in &records {
        assert_eq!(md.len(), l, "{who}: {} {test}: digest length", v.name);
        assert_eq!(
            &hash(msg),
            md,
            "{who}: {} {test}: wrong digest for a {}-byte message",
            v.name,
            msg.len()
        );
    }
}

/// SHAVS 6.2.2: one message of each length 0, 1, ..., block bytes.
pub fn check_short(v: &Vectors, who: &str, hash: impl FnMut(&[u8]) -> Vec<u8>) {
    check_records(v, who, "Short Messages", v.short, v.block + 1, hash);
}

/// SHAVS 6.3.2: block-count messages of 8 * (m + 99 * i) bits, 1 <= i <= m/8.
pub fn check_long(v: &Vectors, who: &str, hash: impl FnMut(&[u8]) -> Vec<u8>) {
    let m = v.block * 8;
    let lens: Vec<usize> = messages(v.long)
        .iter()
        .map(|(msg, _)| msg.len() * 8)
        .collect();
    let want: Vec<usize> = (1..=v.block).map(|i| m + 8 * 99 * i).collect();
    assert_eq!(lens, want, "{who}: {} Long Messages: lengths", v.name);
    check_records(v, who, "Long Messages", v.long, v.block, hash);
}

/// SHAVS 6.4: 100 checkpoints, each the last of 1000 chained digests where
/// every message is the three digests before it.
pub fn check_monte(v: &Vectors, who: &str, mut hash: impl FnMut(&[u8]) -> Vec<u8>) {
    let mut it = fields(v.monte);
    let (k, seed) = it.next().expect("Seed");
    assert_eq!(k, "Seed");
    let mut seed = hex(seed);
    assert_eq!(
        seed.len(),
        digest_len(v.monte),
        "{who}: {} Monte: seed length",
        v.name
    );

    let mut checkpoints = 0;
    while let Some((k, count)) = it.next() {
        assert_eq!(k, "COUNT");
        assert_eq!(count.parse::<usize>().expect("COUNT"), checkpoints);
        let (k, want) = it.next().expect("MD after COUNT");
        assert_eq!(k, "MD");

        let mut md = [seed.clone(), seed.clone(), seed];
        let mut msg = Vec::with_capacity(3 * md[0].len());
        for _ in 3..1003 {
            msg.clear();
            md.iter().for_each(|d| msg.extend_from_slice(d));
            md.rotate_left(1);
            md[2] = hash(&msg);
        }
        let [_, _, last] = md;
        assert_eq!(
            last,
            hex(want),
            "{who}: {} Monte: checkpoint {checkpoints}",
            v.name
        );
        seed = last;
        checkpoints += 1;
    }
    assert_eq!(
        checkpoints, 100,
        "{who}: {} Monte: checkpoint count",
        v.name
    );
}
