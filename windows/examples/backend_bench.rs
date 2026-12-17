//! Throughput of RustCrypto vs Windows CNG for each algorithm, in memory.
//! `cargo run --release --example backend_bench`
//! Windows only: CNG is the Windows crypto API.

#[cfg(windows)]
fn main() {
    bench::main();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("backend_bench compares against Windows CNG: run it on Windows.");
}

#[cfg(windows)]
mod bench {
    use std::time::Instant;

    use windows_sys::Win32::Security::Cryptography::*;

    const SIZE: usize = 512 << 20;
    const CHUNK: usize = 1 << 20;

    fn rc<D: sha2::Digest>(buf: &[u8]) -> Vec<u8> {
        let mut d = D::new();
        for c in buf.chunks(CHUNK) {
            d.update(c);
        }
        d.finalize().to_vec()
    }

    fn cng(alg: &str, buf: &[u8]) -> Vec<u8> {
        let w: Vec<u16> = alg.encode_utf16().chain([0]).collect();
        unsafe {
            let mut h = std::ptr::null_mut();
            assert_eq!(
                BCryptOpenAlgorithmProvider(&mut h, w.as_ptr(), std::ptr::null(), 0),
                0
            );
            let mut hh = std::ptr::null_mut();
            assert_eq!(
                BCryptCreateHash(h, &mut hh, std::ptr::null_mut(), 0, std::ptr::null(), 0, 0),
                0
            );
            for c in buf.chunks(CHUNK) {
                assert_eq!(BCryptHashData(hh, c.as_ptr(), c.len() as u32, 0), 0);
            }
            let mut out = vec![0u8; 64];
            let mut len = 0u32;
            let mut got = 0u32;
            BCryptGetProperty(
                hh,
                BCRYPT_HASH_LENGTH,
                &mut len as *mut u32 as *mut u8,
                4,
                &mut got,
                0,
            );
            out.truncate(len as usize);
            assert_eq!(BCryptFinishHash(hh, out.as_mut_ptr(), len, 0), 0);
            BCryptDestroyHash(hh);
            BCryptCloseAlgorithmProvider(h, 0);
            out
        }
    }

    fn time(name: &str, f: impl Fn() -> Vec<u8>) -> Vec<u8> {
        f(); // warm
        let t = Instant::now();
        let r = f();
        let s = t.elapsed().as_secs_f64();
        println!("{name:<16} {:>7.0} MB/s", SIZE as f64 / s / 1e6);
        r
    }

    pub fn main() {
        let buf: Vec<u8> = (0..SIZE)
            .map(|i| ((i * 2654435761usize) >> 13) as u8)
            .collect();
        println!(
            "avx2={} sha={}",
            is_x86_feature_detected!("avx2"),
            is_x86_feature_detected!("sha")
        );
        for (n, a, b) in [
            (
                "MD5",
                time("rust md5", || rc::<md5::Md5>(&buf)),
                time("cng  md5", || cng("MD5", &buf)),
            ),
            (
                "SHA1",
                time("rust sha1", || rc::<sha1::Sha1>(&buf)),
                time("cng  sha1", || cng("SHA1", &buf)),
            ),
            (
                "SHA256",
                time("rust sha256", || rc::<sha2::Sha256>(&buf)),
                time("cng  sha256", || cng("SHA256", &buf)),
            ),
            (
                "SHA256 local",
                time("local sha256", || local_sha256(&buf)),
                time("rust sha256", || rc::<sha2::Sha256>(&buf)),
            ),
            (
                "SHA512",
                time("rust sha512", || rc::<sha2::Sha512>(&buf)),
                time("cng  sha512", || cng("SHA512", &buf)),
            ),
        ] {
            assert_eq!(a, b, "{n} mismatch");
        }
        println!("all backends agree");
    }

    #[allow(dead_code)]
    fn local_sha256(buf: &[u8]) -> Vec<u8> {
        let mut h = checksum_core::sha256_fast::Sha256::new();
        for c in buf.chunks(CHUNK) {
            h.update(c);
        }
        h.finalize().to_vec()
    }
}
