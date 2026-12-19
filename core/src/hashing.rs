//! One-pass, multi-digest file hashing.
//!
//! A single reader streams the file once and hands each chunk to one thread
//! per digest, so a run takes as long as the slowest digest (or the disk).
//! Chunks are shared (`Arc`), never copied, and recycled through a small pool,
//! so memory stays at `CHUNK * POOL` bytes whatever the file size.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

use md5::Digest as _;

pub const CHUNK: usize = 1 << 20;
const POOL: usize = 8;

/// The digests, in the order the window lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl Algo {
    pub const ALL: [Algo; 4] = [Algo::Md5, Algo::Sha1, Algo::Sha256, Algo::Sha512];

    pub fn index(self) -> usize {
        self as usize
    }

    fn hasher(self) -> Box<dyn StreamHasher> {
        match self {
            Algo::Md5 => Box::new(md5::Md5::new()),
            Algo::Sha1 => Box::new(sha1::Sha1::new()),
            Algo::Sha256 => Box::new(crate::sha256_fast::Sha256::new()),
            Algo::Sha512 => Box::new(sha2::Sha512::new()),
        }
    }
}

trait StreamHasher: Send {
    fn update(&mut self, data: &[u8]);
    fn finish(self: Box<Self>) -> Vec<u8>;
}

macro_rules! digest_hasher {
    ($($t:ty),*) => {$(
        impl StreamHasher for $t {
            fn update(&mut self, data: &[u8]) {
                md5::Digest::update(self, data)
            }
            fn finish(self: Box<Self>) -> Vec<u8> {
                md5::Digest::finalize(*self).to_vec()
            }
        }
    )*};
}
digest_hasher!(md5::Md5, sha1::Sha1, sha2::Sha512);

impl StreamHasher for crate::sha256_fast::Sha256 {
    fn update(&mut self, data: &[u8]) {
        crate::sha256_fast::Sha256::update(self, data)
    }
    fn finish(self: Box<Self>) -> Vec<u8> {
        self.finalize().to_vec()
    }
}

enum Msg {
    Data(Arc<Vec<u8>>),
    /// The whole file was read: the digest may be published.
    End,
}

/// Opens `path` for reading only, letting other programs keep reading,
/// writing or deleting it. Works on read-only files and on files another
/// program has open for writing.
pub fn open_shared(path: &Path) -> io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
        const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
        opts.share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN);
    }
    opts.open(path)
}

/// Hashes everything `reader` yields with every digest in [`Algo::ALL`].
///
/// `on_done` runs on a worker thread as soon as each digest is ready, so the
/// fastest digests are reported before the slowest one finishes. If reading
/// fails, the error is returned and `on_done` is never called.
pub fn hash_all<R: Read>(reader: R, on_done: impl Fn(Algo, Vec<u8>) + Sync) -> io::Result<()> {
    hash_with(reader, &Algo::ALL, on_done)
}

/// [`hash_all`] for just the digests in `algos` (verifying a `SHA512SUMS`
/// needs only SHA-512, which runs well over twice as fast alone).
pub fn hash_with<R: Read>(
    mut reader: R,
    algos: &[Algo],
    on_done: impl Fn(Algo, Vec<u8>) + Sync,
) -> io::Result<()> {
    let (pool_tx, pool_rx) = sync_channel::<Vec<u8>>(POOL);
    for _ in 0..POOL {
        pool_tx.send(vec![0; CHUNK]).expect("pool has room");
    }
    let on_done = &on_done;

    std::thread::scope(|s| {
        let workers: Vec<SyncSender<Msg>> = algos
            .iter()
            .map(|&algo| {
                let (tx, rx) = sync_channel::<Msg>(POOL);
                let pool_tx = pool_tx.clone();
                s.spawn(move || worker(algo, rx, pool_tx, on_done));
                tx
            })
            .collect();
        drop(pool_tx);

        let result = read_into(&mut reader, &pool_rx, &workers);
        if result.is_ok() {
            for w in &workers {
                let _ = w.send(Msg::End);
            }
        }
        // Dropping the senders ends the workers; without `End` they publish nothing.
        drop(workers);
        result
    })
}

fn read_into<R: Read>(
    reader: &mut R,
    pool: &Receiver<Vec<u8>>,
    workers: &[SyncSender<Msg>],
) -> io::Result<()> {
    loop {
        let mut buf = pool.recv().expect("workers return every buffer");
        buf.resize(CHUNK, 0);
        let n = loop {
            match reader.read(&mut buf) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        if n == 0 {
            return Ok(());
        }
        buf.truncate(n);
        let chunk = Arc::new(buf);
        for w in workers {
            w.send(Msg::Data(Arc::clone(&chunk)))
                .expect("worker alive until senders drop");
        }
    }
}

fn worker(
    algo: Algo,
    rx: Receiver<Msg>,
    pool: SyncSender<Vec<u8>>,
    on_done: &(impl Fn(Algo, Vec<u8>) + Sync),
) {
    let mut hasher = algo.hasher();
    for msg in rx {
        match msg {
            Msg::Data(chunk) => {
                hasher.update(&chunk);
                // The last worker done with a chunk sends its buffer back.
                if let Some(buf) = Arc::into_inner(chunk) {
                    let _ = pool.send(buf);
                }
            }
            Msg::End => {
                on_done(algo, hasher.finish());
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn data(n: usize) -> Vec<u8> {
        let mut x = 0x2545f4914f6cdd1du64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    fn expected(buf: &[u8]) -> [Vec<u8>; 4] {
        [
            md5::Md5::digest(buf).to_vec(),
            sha1::Sha1::digest(buf).to_vec(),
            sha2::Sha256::digest(buf).to_vec(),
            sha2::Sha512::digest(buf).to_vec(),
        ]
    }

    fn run<R: Read>(r: R) -> io::Result<[Option<Vec<u8>>; 4]> {
        let got = Mutex::new([None, None, None, None]);
        hash_all(r, |a, h| got.lock().unwrap()[a.index()] = Some(h))?;
        Ok(got.into_inner().unwrap())
    }

    /// Returns at most `step` bytes per read, to exercise short reads.
    struct Trickle<'a>(&'a [u8], usize);
    impl Read for Trickle<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = self.1.min(out.len()).min(self.0.len());
            out[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn matches_reference_across_chunk_boundaries() {
        for len in [
            0,
            1,
            63,
            64,
            65,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            3 * CHUNK + 12345,
            20 * CHUNK + 7,
        ] {
            let buf = data(len);
            let want = expected(&buf);
            let got = run(&buf[..]).unwrap();
            for a in Algo::ALL {
                assert_eq!(
                    got[a.index()].as_deref(),
                    Some(&want[a.index()][..]),
                    "{a:?} len={len}"
                );
            }
        }
    }

    #[test]
    fn hash_with_computes_only_the_digests_asked_for() {
        let buf = data(CHUNK + 5);
        let want = expected(&buf);
        let got = Mutex::new(Vec::new());
        hash_with(&buf[..], &[Algo::Sha512], |a, h| {
            got.lock().unwrap().push((a, h))
        })
        .unwrap();
        assert_eq!(
            got.into_inner().unwrap(),
            vec![(Algo::Sha512, want[3].clone())]
        );
    }

    #[test]
    fn short_reads_give_same_digests() {
        let buf = data(2 * CHUNK + 999);
        let want = expected(&buf);
        let got = run(Trickle(&buf, 4097)).unwrap();
        for a in Algo::ALL {
            assert_eq!(got[a.index()].as_deref(), Some(&want[a.index()][..]));
        }
    }

    const SHAVS: [(Algo, &crate::shavs::Vectors); 3] = [
        (Algo::Sha1, &crate::shavs::SHA1),
        (Algo::Sha256, &crate::shavs::SHA256),
        (Algo::Sha512, &crate::shavs::SHA512),
    ];

    /// `algo`'s digest of `msg` through [`hash_with`].
    fn pipeline(algo: Algo) -> impl FnMut(&[u8]) -> Vec<u8> {
        move |msg| {
            let got = Mutex::new(None);
            hash_with(msg, &[algo], |_, h| *got.lock().unwrap() = Some(h)).unwrap();
            got.into_inner().unwrap().expect("digest published")
        }
    }

    #[test]
    fn shavs_short_messages() {
        for (algo, v) in SHAVS {
            crate::shavs::check_short(v, "hash_with", pipeline(algo));
        }
    }

    #[test]
    fn shavs_long_messages() {
        for (algo, v) in SHAVS {
            crate::shavs::check_long(v, "hash_with", pipeline(algo));
        }
    }

    #[test]
    fn shavs_monte_carlo() {
        for (algo, v) in SHAVS {
            crate::shavs::check_monte(v, "Algo::hasher", |msg| {
                let mut h = algo.hasher();
                h.update(msg);
                h.finish()
            });
        }
    }

    #[test]
    fn read_error_publishes_nothing() {
        struct Fails(usize);
        impl Read for Fails {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::other("disk gone"));
                }
                self.0 -= 1;
                out.fill(7);
                Ok(out.len())
            }
        }
        let called = Mutex::new(0);
        let r = hash_all(Fails(POOL * 3), |_, _| *called.lock().unwrap() += 1);
        assert!(r.is_err());
        assert_eq!(*called.lock().unwrap(), 0);
    }

    #[test]
    fn open_shared_reads_a_file_another_handle_is_writing() {
        let path = std::env::temp_dir().join(format!("cs-share-{}.bin", std::process::id()));
        let mut writer = std::fs::File::create(&path).unwrap();
        std::io::Write::write_all(&mut writer, b"abc").unwrap();
        let got = run(open_shared(&path).unwrap()).unwrap();
        drop(writer);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            got[Algo::Sha256.index()].as_deref(),
            Some(&expected(b"abc")[2][..])
        );
    }
}
