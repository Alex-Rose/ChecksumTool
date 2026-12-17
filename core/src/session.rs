//! The Checksum window's model, shared by the Windows and Linux front ends.
//!
//! A [`Session`] knows which files the window shows, in which order, how far
//! each one got, its digests, and whether each digest matches the clipboard.
//! It also decides every text the window shows and which tone (match,
//! mismatch, neutral) to draw it in. A front end only:
//!
//! * builds a session from the command line ([`Opening::from_args`]),
//! * hands it the events the hashing thread sends ([`Session::apply`]) and
//!   the clipboard's text ([`Session::set_clipboard`]),
//! * draws what [`Session::field`], [`Session::cell`] and
//!   [`Session::summary`] say, in its own toolkit and colours.
//!
//! Files are hashed one at a time on a background thread, each one read once
//! for all its digests ([`hashing::hash_with`]). Events reach the front end
//! through the `notify` callback, on that thread: the front end forwards them
//! to its UI thread (a posted message on Windows, a channel on Linux).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Sender, channel};

use crate::format::{self, Grouping};
use crate::hashing::{self, Algo};
use crate::sums;
use crate::verify::{self, ChecksumList, Expected};

pub const TITLE: &str = "Checksum";
pub const CANT_READ: &str = "Can't read file";
pub const SAVE_LABEL: &str = "Save SHA256SUMS";
pub const SAVED_LABEL: &str = "Saved";
const WAITING: &str = "Waiting...";
const LOADING: &str = "Loading...";

/// The list's digest columns: SHA-256 first, since it's the one exported and
/// the one most often published.
pub const COLUMN_ALGOS: [Algo; 4] = [Algo::Sha256, Algo::Sha1, Algo::Sha512, Algo::Md5];

pub fn algo_name(a: Algo) -> &'static str {
    match a {
        Algo::Md5 => "MD5",
        Algo::Sha1 => "SHA-1",
        Algo::Sha256 => "SHA-256",
        Algo::Sha512 => "SHA-512",
    }
}

pub fn hex_digits(a: Algo) -> usize {
    match a {
        Algo::Md5 => 32,
        Algo::Sha1 => 40,
        Algo::Sha256 => 64,
        Algo::Sha512 => 128,
    }
}

fn hex_lower(digest: &[u8]) -> String {
    format::hex_upper(digest).to_ascii_lowercase()
}

/// How a value is drawn. `None` where a tone is optional means the
/// toolkit's default text colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// Plain black: progress ("Loading...").
    Neutral,
    /// Green: equals the clipboard, or verified OK.
    Match,
    /// Red: differs from the clipboard, or failed verification.
    Mismatch,
}

/// A value to show and its tone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cell {
    pub text: String,
    pub tone: Option<Tone>,
}

impl Cell {
    fn plain(text: impl Into<String>) -> Self {
        Cell {
            text: text.into(),
            tone: None,
        }
    }

    fn toned(text: impl Into<String>, tone: Tone) -> Self {
        Cell {
            text: text.into(),
            tone: Some(tone),
        }
    }
}

/// What the command line asks for.
#[derive(Debug)]
pub enum Opening {
    /// A checksum list on its own: verify the files it names.
    Verify { list: PathBuf, checks: ChecksumList },
    /// Files and folders to hash. No argument behaves like an unreadable
    /// file, as the original did.
    Hash(Vec<PathBuf>),
}

impl Opening {
    pub fn from_args(args: &[OsString]) -> Self {
        if let [one] = args
            && let Some(checks) = verify::load(Path::new(one))
        {
            return Opening::Verify {
                list: PathBuf::from(one),
                checks,
            };
        }
        if args.is_empty() {
            Opening::Hash(vec![PathBuf::new()])
        } else {
            Opening::Hash(args.iter().map(PathBuf::from).collect())
        }
    }
}

/// What the hashing thread found out about entry `id`.
#[derive(Debug)]
pub struct Event {
    pub id: usize,
    pub progress: Progress,
}

#[derive(Debug)]
pub enum Progress {
    /// The file is there; hashing starts.
    Size(u64),
    /// It isn't there.
    Missing,
    /// Its size couldn't be read (a folder, no argument, no access...).
    Unreadable,
    /// One digest is ready (the fastest come first).
    Digest(Algo, Vec<u8>),
    /// Reading failed part-way.
    ReadFailed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Waiting for its turn.
    Queued,
    MetaFailed,
    Missing,
    Loading,
    Done,
    ReadFailed,
}

struct Entry {
    path: PathBuf,
    /// Shown in the first column: the file name, or the name as a checksum
    /// list wrote it.
    name: String,
    size: Option<String>,
    stage: Stage,
    /// The digests to compute.
    algos: Vec<Algo>,
    hashes: [Option<Vec<u8>>; 4],
    /// When verifying: the digest the checksum list gives.
    expected: Option<(Algo, Vec<u8>)>,
}

impl Entry {
    fn finished(&self) -> bool {
        matches!(
            self.stage,
            Stage::Done | Stage::MetaFailed | Stage::Missing | Stage::ReadFailed
        )
    }

    fn hash(&self, a: Algo) -> Option<&[u8]> {
        self.hashes[a.index()].as_deref()
    }

    /// When verifying: whether the file matches the checksum list.
    fn verdict(&self) -> Verdict {
        let Some((algo, want)) = &self.expected else {
            return Verdict::Pending;
        };
        match self.stage {
            Stage::Missing => Verdict::Missing,
            Stage::MetaFailed | Stage::ReadFailed => Verdict::Unreadable,
            Stage::Done if self.hash(*algo) == Some(want) => Verdict::Ok,
            Stage::Done => Verdict::Failed,
            Stage::Queued | Stage::Loading => Verdict::Pending,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Pending,
    Ok,
    Failed,
    Missing,
    Unreadable,
}

impl Verdict {
    fn text(self) -> &'static str {
        match self {
            Verdict::Pending => "",
            Verdict::Ok => "OK",
            Verdict::Failed => "FAILED",
            Verdict::Missing => "Missing",
            Verdict::Unreadable => CANT_READ,
        }
    }

    fn tone(self) -> Option<Tone> {
        match self {
            Verdict::Pending => None,
            Verdict::Ok => Some(Tone::Match),
            _ => Some(Tone::Mismatch),
        }
    }
}

/// Verifying a checksum list.
struct VerifyInfo {
    /// The list's file name, for messages.
    list_name: String,
    bad_lines: usize,
    /// The algorithm of every line, if they all use the same one.
    algo: Option<Algo>,
    /// Hex digits of the longest digest in the list.
    digits: usize,
}

/// A value of the single-file view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Name,
    Size,
    Digest(Algo),
}

impl Field {
    pub fn caption(self) -> &'static str {
        match self {
            Field::Name => "File name",
            Field::Size => "File size",
            Field::Digest(a) => algo_name(a),
        }
    }

    /// Shown until the file is read.
    pub fn placeholder(self) -> &'static str {
        match self {
            Field::Name | Field::Size => "[...]",
            Field::Digest(a) => algo_name(a),
        }
    }
}

/// What a list column holds, for sizing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnKind {
    Name,
    Size,
    /// The verdict when verifying.
    Result,
    /// Hex digests of up to this many digits.
    Digest(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    pub title: String,
    pub kind: ColumnKind,
}

const COL_NAME: usize = 0;
const COL_SIZE: usize = 1;
const COL_RESULT: usize = 2;
const COL_EXPECTED: usize = 3;
const COL_ACTUAL: usize = 4;

/// A new list row: entry `id` goes in at `row`. Applied in the order given,
/// the inserts leave the list in [`Session::rows`] order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insert {
    pub row: usize,
    pub id: usize,
}

struct Job {
    id: usize,
    path: PathBuf,
    algos: Vec<Algo>,
}

pub struct Session {
    entries: Vec<Entry>,
    /// Entry ids in list order: by name, or as the checksum list has them.
    rows: Vec<usize>,
    /// Paths as opened (before folders are expanded): decides the export folder.
    opened: Vec<PathBuf>,
    /// Shown as a list (several files, a folder or a checksum list), for good.
    list: bool,
    /// More paths may still arrive (a Windows multi-select being gathered).
    collecting: bool,
    jobs: Sender<Job>,
    grouping: Grouping,
    /// The clipboard's text as bytes (empty if it isn't a hex string).
    clipboard: Vec<u8>,
    verify: Option<VerifyInfo>,
}

impl Session {
    /// A session with no files yet. Its hashing thread calls `notify` with
    /// each [`Event`]; the front end passes them back to [`Session::apply`]
    /// on its UI thread. `grouping` formats file sizes.
    pub fn new(grouping: Grouping, notify: impl Fn(Event) + Send + Sync + 'static) -> Self {
        let (jobs, rx) = channel::<Job>();
        std::thread::spawn(move || {
            for job in rx {
                hash_file(job, &notify);
            }
        });
        Session {
            entries: Vec::new(),
            rows: Vec::new(),
            opened: Vec::new(),
            list: false,
            collecting: false,
            jobs,
            grouping,
            clipboard: Vec::new(),
            verify: None,
        }
    }

    /// Starts on what the command line asked for.
    pub fn open(&mut self, opening: Opening) -> Vec<Insert> {
        match opening {
            Opening::Verify { list, checks } => self.verify_list(&list, checks),
            Opening::Hash(paths) => self.add_paths(paths),
        }
    }

    /// Adds files (folders expand to the files directly inside) and queues
    /// them. Returns the rows to insert if the window shows a list.
    pub fn add_paths(&mut self, paths: Vec<PathBuf>) -> Vec<Insert> {
        let mut files = Vec::new();
        for p in paths {
            self.list |= !self.opened.is_empty() || p.is_dir();
            files.extend(sums::expand(&p));
            self.opened.push(p);
        }
        let mut inserts = Vec::new();
        for path in files {
            if self.entries.iter().any(|e| e.path == path) {
                continue; // the same file twice (a file and its folder, say)
            }
            let name = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let id = self.push(Entry {
                path,
                name,
                size: None,
                stage: Stage::Queued,
                algos: Algo::ALL.to_vec(),
                hashes: [None, None, None, None],
                expected: None,
            });
            let key = sums::sort_key(&self.entries[id].path);
            let row = self
                .rows
                .partition_point(|&other| sums::sort_key(&self.entries[other].path) <= key);
            self.rows.insert(row, id);
            inserts.push(Insert { row, id });
        }
        self.list |= self.entries.len() > 1;
        inserts
    }

    /// Verifies a checksum list: queues the files it names, in its order, each
    /// to be hashed with just the algorithm it gives.
    fn verify_list(&mut self, list: &Path, checks: ChecksumList) -> Vec<Insert> {
        let first = checks.entries.first().map(|e| e.algo);
        self.verify = Some(VerifyInfo {
            list_name: list
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            bad_lines: checks.bad_lines,
            algo: first.filter(|&f| checks.entries.iter().all(|e| e.algo == f)),
            digits: checks
                .entries
                .iter()
                .map(|e| hex_digits(e.algo))
                .max()
                .unwrap_or(64),
        });
        self.list = true;
        let mut inserts = Vec::new();
        for Expected {
            name,
            path,
            algo,
            digest,
        } in checks.entries
        {
            let id = self.push(Entry {
                path,
                name,
                size: None,
                stage: Stage::Queued,
                algos: vec![algo],
                hashes: [None, None, None, None],
                expected: Some((algo, digest)),
            });
            inserts.push(Insert {
                row: self.rows.len(),
                id,
            });
            self.rows.push(id);
        }
        inserts
    }

    fn push(&mut self, entry: Entry) -> usize {
        let id = self.entries.len();
        let _ = self.jobs.send(Job {
            id,
            path: entry.path.clone(),
            algos: entry.algos.clone(),
        });
        self.entries.push(entry);
        id
    }

    /// Whether more paths may arrive: "Save SHA256SUMS" waits for them.
    pub fn set_collecting(&mut self, collecting: bool) {
        self.collecting = collecting;
    }

    /// Records what the hashing thread found. Returns the entry to redraw.
    pub fn apply(&mut self, event: Event) -> Option<usize> {
        let e = self.entries.get_mut(event.id)?;
        match event.progress {
            Progress::Size(len) => {
                e.size = Some(format::format_size(len, &self.grouping));
                e.stage = Stage::Loading;
            }
            Progress::Missing => e.stage = Stage::Missing,
            Progress::Unreadable => e.stage = Stage::MetaFailed,
            Progress::Digest(algo, digest) => {
                e.hashes[algo.index()] = Some(digest);
                if e.algos.iter().all(|a| e.hashes[a.index()].is_some()) {
                    e.stage = Stage::Done;
                }
            }
            Progress::ReadFailed => e.stage = Stage::ReadFailed,
        }
        Some(event.id)
    }

    /// Takes the clipboard's text. Returns whether the digest it holds
    /// changed, i.e. whether the window needs recolouring.
    pub fn set_clipboard(&mut self, text: &str) -> bool {
        let bytes = format::parse_hex(text);
        let changed = bytes != self.clipboard;
        self.clipboard = bytes;
        changed
    }

    pub fn is_verifying(&self) -> bool {
        self.verify.is_some()
    }

    /// Whether the window shows a list rather than the single-file view. Once
    /// true, stays true.
    pub fn is_list(&self) -> bool {
        self.list
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entry ids in list order.
    pub fn rows(&self) -> &[usize] {
        &self.rows
    }

    pub fn row_of(&self, id: usize) -> Option<usize> {
        self.rows.iter().position(|&r| r == id)
    }

    fn match_tone(&self, digest: &[u8]) -> Tone {
        if digest == self.clipboard {
            Tone::Match
        } else {
            Tone::Mismatch
        }
    }

    /// A value of the single-file view (the first file). `None`: leave it as
    /// it is (the placeholder, until the file is read).
    pub fn field(&self, f: Field) -> Option<Cell> {
        let e = self.entries.first()?;
        match f {
            Field::Name | Field::Size => match e.stage {
                Stage::Queued => None,
                Stage::MetaFailed | Stage::Missing => Some(Cell::plain(CANT_READ)),
                _ if f == Field::Name => Some(Cell::plain(&e.name)),
                _ => Some(Cell::plain(e.size.clone().unwrap_or_default())),
            },
            Field::Digest(a) => match (e.hash(a), e.stage) {
                (Some(h), _) => Some(Cell::toned(format::hex_upper(h), self.match_tone(h))),
                (None, Stage::Loading) => Some(Cell::toned(LOADING, Tone::Neutral)),
                (None, Stage::ReadFailed) => Some(Cell::toned(CANT_READ, Tone::Neutral)),
                _ => None,
            },
        }
    }

    /// The list's columns.
    pub fn columns(&self) -> Vec<Column> {
        let col = |title: &str, kind| Column {
            title: title.to_owned(),
            kind,
        };
        let mut cols = vec![col("File", ColumnKind::Name), col("Size", ColumnKind::Size)];
        match &self.verify {
            Some(v) => {
                let suffix = v
                    .algo
                    .map_or(String::new(), |a| format!(" {}", algo_name(a)));
                let digest = ColumnKind::Digest(v.digits);
                cols.push(col("Result", ColumnKind::Result));
                cols.push(col(&format!("Expected{suffix}"), digest));
                cols.push(col(&format!("Actual{suffix}"), digest));
            }
            None => {
                for a in COLUMN_ALGOS {
                    cols.push(col(algo_name(a), ColumnKind::Digest(hex_digits(a))));
                }
            }
        }
        cols
    }

    /// The tone of list cell (`id`, `col`): green or red for a digest, else
    /// `None`. Cheaper than [`Session::cell`], for drawing.
    pub fn tone(&self, id: usize, col: usize) -> Option<Tone> {
        let e = self.entries.get(id)?;
        if let Some((algo, _)) = &e.expected {
            return match col {
                COL_RESULT => e.verdict().tone(),
                COL_ACTUAL if e.hash(*algo).is_some() => e.verdict().tone(),
                _ => None,
            };
        }
        let algo = *COLUMN_ALGOS.get(col.checked_sub(2)?)?;
        Some(self.match_tone(e.hash(algo)?))
    }

    /// List cell (`id`, `col`) as shown, progress included.
    pub fn cell(&self, id: usize, col: usize) -> Cell {
        let Some(e) = self.entries.get(id) else {
            return Cell::default();
        };
        let tone = self.tone(id, col);
        let text = match col {
            COL_NAME => e.name.clone(),
            COL_SIZE => match (&e.size, e.stage) {
                (Some(s), _) => s.clone(),
                (None, Stage::MetaFailed) => CANT_READ.to_owned(),
                (None, Stage::Missing) if e.expected.is_none() => CANT_READ.to_owned(),
                _ => String::new(),
            },
            _ => match &e.expected {
                Some((algo, want)) => match col {
                    COL_RESULT => match (e.verdict(), e.stage) {
                        (Verdict::Pending, Stage::Loading) => LOADING.to_owned(),
                        (Verdict::Pending, _) => WAITING.to_owned(),
                        (v, _) => v.text().to_owned(),
                    },
                    COL_EXPECTED => hex_lower(want),
                    COL_ACTUAL => e.hash(*algo).map_or_else(String::new, hex_lower),
                    _ => String::new(),
                },
                None => {
                    let Some(&a) = COLUMN_ALGOS.get(col - 2) else {
                        return Cell::default();
                    };
                    match (e.hash(a), e.stage) {
                        (Some(h), _) => format::hex_upper(h),
                        (None, Stage::Queued) => WAITING.to_owned(),
                        (None, Stage::Loading) => LOADING.to_owned(),
                        (None, Stage::MetaFailed | Stage::Missing | Stage::ReadFailed) => {
                            CANT_READ.to_owned()
                        }
                        (None, Stage::Done) => String::new(),
                    }
                }
            },
        };
        Cell { text, tone }
    }

    /// What double-clicking list cell (`id`, `col`) copies: the value, not
    /// progress texts. `None`: nothing to copy.
    pub fn copy_text(&self, id: usize, col: usize) -> Option<String> {
        let e = self.entries.get(id)?;
        match col {
            COL_NAME => Some(e.name.clone()),
            COL_SIZE => e.size.clone(),
            _ => match &e.expected {
                Some((algo, want)) => match col {
                    COL_RESULT => Some(e.verdict().text().to_owned()).filter(|t| !t.is_empty()),
                    COL_EXPECTED => Some(hex_lower(want)),
                    COL_ACTUAL => e.hash(*algo).map(hex_lower),
                    _ => None,
                },
                None => e.hash(*COLUMN_ALGOS.get(col - 2)?).map(format::hex_upper),
            },
        }
    }

    /// The line under the list when verifying: progress, then the outcome.
    pub fn summary(&self) -> Option<Cell> {
        let v = self.verify.as_ref()?;
        let total = self.entries.len();
        let count = |want: Verdict| self.entries.iter().filter(|e| e.verdict() == want).count();
        let pending = count(Verdict::Pending);
        let ok = count(Verdict::Ok);
        let (mut text, tone) = if pending > 0 {
            (
                format!("Checked {} of {total} files...", total - pending),
                Tone::Neutral,
            )
        } else if ok == total {
            let text = match total {
                1 => "The file is OK".to_owned(),
                2 => "Both files are OK".to_owned(),
                _ => format!("All {total} files are OK"),
            };
            (text, Tone::Match)
        } else {
            let parts: Vec<String> = [
                (ok, "OK"),
                (count(Verdict::Failed), "FAILED"),
                (count(Verdict::Missing), "missing"),
                (count(Verdict::Unreadable), "couldn't be read"),
            ]
            .iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, what)| format!("{n} {what}"))
            .collect();
            (
                format!(
                    "{total} {}: {}",
                    plural(total, "file", "files"),
                    parts.join(", ")
                ),
                Tone::Mismatch,
            )
        };
        if v.bad_lines > 0 {
            text += &format!(
                "  ({} in {} {} not a checksum)",
                plural(v.bad_lines, "1 line", &format!("{} lines", v.bad_lines)),
                v.list_name,
                if v.bad_lines == 1 { "is" } else { "are" },
            );
        }
        Some(Cell::toned(text, tone))
    }

    /// "Save SHA256SUMS" works once every file is finished, none can still
    /// arrive, and at least one has a SHA-256. Never when verifying.
    pub fn save_ready(&self) -> bool {
        self.verify.is_none()
            && !self.collecting
            && self.entries.iter().all(Entry::finished)
            && self.entries.iter().any(|e| e.hash(Algo::Sha256).is_some())
    }

    /// What "Save SHA256SUMS" will write.
    pub fn save_plan(&self) -> Option<SavePlan> {
        let dir = sums::export_dir(&self.opened)?;
        let done: Vec<(&Path, &[u8])> = self
            .entries
            .iter()
            .filter_map(|e| e.hash(Algo::Sha256).map(|h| (e.path.as_path(), h)))
            .collect();
        Some(SavePlan {
            target: dir.join(sums::SUMS_FILE),
            skipped: self.entries.len() - done.len(),
            text: sums::format_sums(&dir, done),
            dir,
        })
    }
}

/// A `SHA256SUMS` about to be written. The front end asks
/// [`SavePlan::replace_question`] first if [`SavePlan::exists`], then calls
/// [`SavePlan::write`] and shows what it returns.
#[derive(Debug)]
pub struct SavePlan {
    pub target: PathBuf,
    pub dir: PathBuf,
    pub text: String,
    /// Files left out because they couldn't be read.
    pub skipped: usize,
}

impl SavePlan {
    pub fn exists(&self) -> bool {
        self.target.exists()
    }

    pub fn replace_question(&self) -> String {
        format!(
            "{} already exists in {}.\n\nReplace it?",
            sums::SUMS_FILE,
            self.dir.display()
        )
    }

    /// Writes the file. `Ok(Some(warning))`: written, but some files were
    /// left out. `Err(message)`: not written.
    pub fn write(&self) -> Result<Option<String>, String> {
        std::fs::write(&self.target, &self.text)
            .map_err(|e| format!("Couldn't save {}:\n\n{e}", self.target.display()))?;
        Ok((self.skipped > 0).then(|| {
            format!(
                "Saved {}, without {} {} that couldn't be read.",
                self.target.display(),
                self.skipped,
                plural(self.skipped, "file", "files")
            )
        }))
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 { one } else { many }.to_owned()
}

/// Background thread, one file at a time: size, then digests.
fn hash_file(job: Job, notify: &(impl Fn(Event) + Sync)) {
    let send = |progress| {
        notify(Event {
            id: job.id,
            progress,
        })
    };
    let meta = if job.path.as_os_str().is_empty() {
        Err(Progress::Unreadable)
    } else {
        match std::fs::metadata(&job.path) {
            Ok(m) if m.is_file() => Ok(m),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Progress::Missing),
            _ => Err(Progress::Unreadable),
        }
    };
    let meta = match meta {
        Ok(m) => m,
        Err(failed) => return send(failed),
    };
    send(Progress::Size(meta.len()));
    let result = hashing::open_shared(&job.path).and_then(|f| {
        hashing::hash_with(f, &job.algos, |algo, digest| {
            send(Progress::Digest(algo, digest))
        })
    });
    if result.is_err() {
        send(Progress::ReadFailed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Receiver;

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const ABC_MD5: &str = "900150983cd24fb0d6963f7d28e17f72";

    struct Fixture {
        dir: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str, files: &[(&str, &str)]) -> Self {
            let dir = std::env::temp_dir().join(format!("cs-session-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            for (name, text) in files {
                std::fs::write(dir.join(name), text).unwrap();
            }
            Fixture { dir }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn session() -> (Session, Receiver<Event>) {
        let (tx, rx) = channel();
        let tx = std::sync::Mutex::new(tx);
        let s = Session::new(Grouping::invariant(), move |e| {
            let _ = tx.lock().unwrap().send(e);
        });
        (s, rx)
    }

    /// Applies events until every entry is finished.
    fn run(s: &mut Session, rx: &Receiver<Event>) {
        while !s.entries.iter().all(Entry::finished) {
            let e = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            s.apply(e);
        }
    }

    #[test]
    fn one_file_fills_the_single_view() {
        let f = Fixture::new("single", &[("a.txt", "abc")]);
        let (mut s, rx) = session();
        let inserts = s.open(Opening::Hash(vec![f.dir.join("a.txt")]));
        assert_eq!(inserts, [Insert { row: 0, id: 0 }]);
        assert!(!s.is_list());
        assert_eq!(s.field(Field::Name), None, "placeholder until read");
        run(&mut s, &rx);

        assert_eq!(s.field(Field::Name), Some(Cell::plain("a.txt")));
        assert_eq!(s.field(Field::Size), Some(Cell::plain("3 bytes")));
        let sha = s.field(Field::Digest(Algo::Sha256)).unwrap();
        assert_eq!(sha.text, ABC_SHA256.to_uppercase());
        assert_eq!(sha.tone, Some(Tone::Mismatch));

        assert!(s.set_clipboard(&format!("  {ABC_SHA256}\r\n")));
        assert!(
            !s.set_clipboard(ABC_SHA256),
            "same digest: nothing to redraw"
        );
        let tone = |a| s.field(Field::Digest(a)).unwrap().tone;
        assert_eq!(tone(Algo::Sha256), Some(Tone::Match));
        assert_eq!(tone(Algo::Md5), Some(Tone::Mismatch));
        assert!(s.save_ready());
    }

    #[test]
    fn a_folder_lists_its_files_by_name() {
        let f = Fixture::new("folder", &[("b.txt", "abc"), ("A.txt", "abc")]);
        let (mut s, rx) = session();
        let inserts = s.open(Opening::Hash(vec![f.dir.clone()]));
        assert!(s.is_list());
        assert_eq!(inserts.len(), 2);
        let names: Vec<String> = s.rows().iter().map(|&id| s.cell(id, 0).text).collect();
        assert_eq!(names, ["A.txt", "b.txt"]);
        assert_eq!(s.cell(0, 2).text, WAITING);
        run(&mut s, &rx);

        let id = s.rows()[0];
        assert_eq!(s.cell(id, 2).text, ABC_SHA256.to_uppercase());
        assert_eq!(s.copy_text(id, 1).as_deref(), Some("3 bytes"));
        s.set_clipboard(ABC_MD5);
        assert_eq!(s.tone(id, 5), Some(Tone::Match), "MD5 is the last column");
        assert_eq!(s.tone(id, 2), Some(Tone::Mismatch));
        assert_eq!(s.tone(id, 0), None);

        let plan = s.save_plan().unwrap();
        assert_eq!(plan.target, f.dir.join("SHA256SUMS"));
        assert_eq!(
            plan.text,
            format!("{ABC_SHA256}  A.txt\n{ABC_SHA256}  b.txt\n")
        );
        assert_eq!(plan.skipped, 0);
    }

    #[test]
    fn save_waits_for_collecting_and_skips_unreadable_files() {
        let f = Fixture::new("save", &[("a.txt", "abc")]);
        let (mut s, rx) = session();
        s.set_collecting(true);
        s.open(Opening::Hash(vec![f.dir.join("a.txt")]));
        run(&mut s, &rx);
        assert!(!s.save_ready(), "more paths may come");

        let inserts = s.add_paths(vec![f.dir.join("gone.txt")]);
        assert_eq!(inserts, [Insert { row: 1, id: 1 }]);
        assert!(s.is_list());
        s.set_collecting(false);
        run(&mut s, &rx);
        assert_eq!(s.cell(1, 2).text, CANT_READ);
        assert!(s.save_ready());
        let warning = s.save_plan().unwrap().write().unwrap();
        assert!(warning.unwrap().contains("without 1 file that"));
    }

    #[test]
    fn verifying_reports_each_file_and_a_summary() {
        let f = Fixture::new(
            "verify",
            &[
                ("ok.txt", "abc"),
                ("bad.txt", "abd"),
                (
                    "SHA256SUMS",
                    &format!(
                        "{ABC_SHA256}  ok.txt\n{ABC_SHA256}  bad.txt\n{ABC_SHA256}  gone.txt\njunk\n"
                    ),
                ),
            ],
        );
        let (mut s, rx) = session();
        let opening = Opening::from_args(&[f.dir.join("SHA256SUMS").into_os_string()]);
        let inserts = s.open(opening);
        assert!(s.is_verifying() && s.is_list());
        assert_eq!(inserts.iter().map(|i| i.row).collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(s.columns()[4].title, "Actual SHA-256");
        assert_eq!(s.summary().unwrap().tone, Some(Tone::Neutral));
        run(&mut s, &rx);

        let results: Vec<String> = (0..3).map(|id| s.cell(id, 2).text).collect();
        assert_eq!(results, ["OK", "FAILED", "Missing"]);
        assert_eq!(s.tone(0, 2), Some(Tone::Match));
        assert_eq!(s.tone(1, 4), Some(Tone::Mismatch));
        assert_eq!(s.tone(2, 4), None, "no actual digest to colour");
        assert_eq!(s.cell(2, 1).text, "", "a missing file has no size");
        assert_eq!(
            s.summary().unwrap(),
            Cell::toned(
                "3 files: 1 OK, 1 FAILED, 1 missing  (1 line in SHA256SUMS is not a checksum)",
                Tone::Mismatch
            )
        );
        assert!(!s.save_ready());
    }

    #[test]
    fn no_argument_reads_as_an_unreadable_file() {
        let (mut s, rx) = session();
        s.open(Opening::from_args(&[]));
        run(&mut s, &rx);
        assert_eq!(s.field(Field::Name), Some(Cell::plain(CANT_READ)));
        assert_eq!(s.field(Field::Digest(Algo::Md5)), None);
        assert!(!s.save_ready());
    }
}
