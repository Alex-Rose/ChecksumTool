//! Streaming SHA-256 with a runtime-selected compression function.
//!
//! The compression function is picked once per hasher:
//!
//! * SHA-NI present: `sha2`'s hardware path.
//! * BMI1+BMI2 present: the round function below, built with BMI1/BMI2
//!   enabled (`rorx`, `andn`); about 35% faster than the portable build.
//! * otherwise: `sha2`'s portable path.
//!
//! The round function follows RustCrypto `sha2`'s unrolled software backend
//! (MIT/Apache-2.0). A dependency cannot be built per CPU feature, so it lives
//! here. Every variant is checked against `sha2::Sha256` in the tests below.

type Compress = fn(&mut [u32; 8], &[[u8; 64]]);

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[inline(always)]
fn sig0(w: u32) -> u32 {
    w.rotate_right(7) ^ w.rotate_right(18) ^ (w >> 3)
}
#[inline(always)]
fn sig1(w: u32) -> u32 {
    w.rotate_right(17) ^ w.rotate_right(19) ^ (w >> 10)
}
#[inline(always)]
fn sum0(w: u32) -> u32 {
    w.rotate_right(2) ^ w.rotate_right(13) ^ w.rotate_right(22)
}
#[inline(always)]
fn sum1(w: u32) -> u32 {
    w.rotate_right(6) ^ w.rotate_right(11) ^ w.rotate_right(25)
}
#[inline(always)]
fn ch(e: u32, f: u32, g: u32) -> u32 {
    (e & f) ^ (!e & g)
}
#[inline(always)]
fn maj(a: u32, b: u32, c: u32) -> u32 {
    (a & b) ^ (a & c) ^ (b & c)
}

// The last rounds' schedule writes are never read; that's inherent to the unrolling.
#[allow(unused_assignments)]
#[inline(always)]
fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    // `$i` is a literal, so every index folds at compile time.
    macro_rules! round {
        ($i:expr, $wi:expr) => {{
            let wi: u32 = $wi;
            w[$i % 16] = wi;
            let t1 = h
                .wrapping_add(sum1(e))
                .wrapping_add(ch(e, f, g))
                .wrapping_add(K[$i])
                .wrapping_add(wi);
            let t2 = sum0(a).wrapping_add(maj(a, b, c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }};
    }
    // Rounds 0-15 take the message words; later rounds extend the schedule.
    macro_rules! load {
        ($i:expr) => {
            round!(
                $i,
                u32::from_be_bytes([
                    block[$i * 4],
                    block[$i * 4 + 1],
                    block[$i * 4 + 2],
                    block[$i * 4 + 3]
                ])
            )
        };
    }
    macro_rules! sched {
        ($i:expr) => {
            round!(
                $i,
                w[$i % 16]
                    .wrapping_add(sig1(w[($i + 14) % 16]))
                    .wrapping_add(w[($i + 9) % 16])
                    .wrapping_add(sig0(w[($i + 1) % 16]))
            )
        };
    }
    macro_rules! x8 {
        ($m:ident, $b:expr) => {
            $m!($b);
            $m!($b + 1);
            $m!($b + 2);
            $m!($b + 3);
            $m!($b + 4);
            $m!($b + 5);
            $m!($b + 6);
            $m!($b + 7);
        };
    }
    x8!(load, 0);
    x8!(load, 8);
    x8!(sched, 16);
    x8!(sched, 24);
    x8!(sched, 32);
    x8!(sched, 40);
    x8!(sched, 48);
    x8!(sched, 56);

    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi1,bmi2")]
fn compress_bmi2(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    for block in blocks {
        compress_block(state, block);
    }
}

#[cfg(target_arch = "x86_64")]
fn compress_bmi2_entry(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    // SAFETY: only selected after `bmi1` and `bmi2` were detected at runtime.
    unsafe { compress_bmi2(state, blocks) }
}

/// Our own portable build of the round function (tests only: at runtime the
/// portable fallback is `sha2`'s).
#[cfg(test)]
fn compress_portable(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    for block in blocks {
        compress_block(state, block);
    }
}

fn select_compress() -> Compress {
    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("sha") && is_x86_feature_detected!("sse4.1") {
            return sha2::block_api::compress256;
        }
        if is_x86_feature_detected!("bmi1") && is_x86_feature_detected!("bmi2") {
            return compress_bmi2_entry;
        }
    }
    sha2::block_api::compress256
}

/// Incremental SHA-256.
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
    compress: Compress,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::with_compress(select_compress())
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self::default()
    }

    fn with_compress(compress: Compress) -> Self {
        Self {
            state: H0,
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
            compress,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < 64 {
                return;
            }
            (self.compress)(&mut self.state, std::slice::from_ref(&self.buf));
            self.buf_len = 0;
        }
        let (blocks, rest) = data.as_chunks::<64>();
        if !blocks.is_empty() {
            (self.compress)(&mut self.state, blocks);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut tail = [0u8; 128];
        tail[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        tail[self.buf_len] = 0x80;
        let n = if self.buf_len < 56 { 64 } else { 128 };
        tail[n - 8..n].copy_from_slice(&bit_len.to_be_bytes());
        (self.compress)(&mut self.state, tail[..n].as_chunks::<64>().0);

        let mut out = [0u8; 32];
        for (o, s) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *o = s.to_be_bytes();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    fn variants() -> Vec<(&'static str, Compress)> {
        let mut v: Vec<(&str, Compress)> = vec![
            ("sha2", sha2::block_api::compress256),
            ("portable", compress_portable),
        ];
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("bmi1") && is_x86_feature_detected!("bmi2") {
            v.push(("bmi2", compress_bmi2_entry));
        }
        v
    }

    fn data(n: usize) -> Vec<u8> {
        let mut x = 0x9e3779b97f4a7c15u64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn known_vectors() {
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let mut h = Sha256::new();
        h.update(b"");
        assert_eq!(
            hex(h.finalize()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            hex(h.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn every_length_and_split_matches_sha2() {
        let buf = data(1200);
        for (name, c) in variants() {
            for len in 0..=buf.len() {
                let msg = &buf[..len];
                let want = sha2::Sha256::digest(msg);
                for split in [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, len / 2, len] {
                    let split = split.min(len);
                    let mut h = Sha256::with_compress(c);
                    h.update(&msg[..split]);
                    h.update(&msg[split..]);
                    assert_eq!(h.finalize()[..], want[..], "{name} len={len} split={split}");
                }
            }
        }
    }

    fn one_shot(c: Compress) -> impl FnMut(&[u8]) -> Vec<u8> {
        move |msg| {
            let mut h = Sha256::with_compress(c);
            h.update(msg);
            h.finalize().to_vec()
        }
    }

    #[test]
    fn shavs_short_messages() {
        for (name, c) in variants() {
            crate::shavs::check_short(&crate::shavs::SHA256, name, one_shot(c));
        }
    }

    #[test]
    fn shavs_long_messages() {
        for (name, c) in variants() {
            crate::shavs::check_long(&crate::shavs::SHA256, name, one_shot(c));
        }
    }

    #[test]
    fn shavs_monte_carlo() {
        for (name, c) in variants() {
            crate::shavs::check_monte(&crate::shavs::SHA256, name, one_shot(c));
        }
    }

    #[test]
    fn many_small_updates_match_sha2() {
        let buf = data(100_000);
        let want = sha2::Sha256::digest(&buf);
        for (name, c) in variants() {
            let mut h = Sha256::with_compress(c);
            let mut i = 0;
            let mut step = 1;
            while i < buf.len() {
                let end = (i + step).min(buf.len());
                h.update(&buf[i..end]);
                i = end;
                step = step * 7 % 997 + 1;
            }
            assert_eq!(h.finalize()[..], want[..], "{name}");
        }
    }
}
