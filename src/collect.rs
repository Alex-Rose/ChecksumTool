//! Gathers an Explorer multi-select into one window.
//!
//! Explorer runs the menu command once per selected file, each in its own
//! process, all within a fraction of a second. The first process to start
//! creates a named pipe and becomes the primary: it opens the window. The
//! others find the pipe, send their paths, wait for an acknowledgement and
//! exit. The primary stops listening once no path has arrived for a short
//! while, so a file opened later gets its own window, as before.
//!
//! Anything unexpected (no acknowledgement, a pipe that can't be opened) makes
//! a process open its own window rather than lose its file.
//!
//! Message: a little-endian `u32` count of UTF-16 units, then the paths as
//! UTF-16, each followed by a NUL. Reply: one byte, 1.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

/// How long the primary keeps listening after its start and after each arrival.
pub const QUIET: Duration = Duration::from_millis(500);

/// One pipe per Windows session, so other users' windows are never joined.
pub fn pipe_name() -> String {
    let mut session = 0u32;
    unsafe { ProcessIdToSessionId(std::process::id(), &mut session) };
    format!(r"\\.\pipe\ChecksumTool.collect.{session}")
}

pub enum Role {
    /// Open the window. `Some` while other processes may still hand over paths.
    Primary(Option<Collector>),
    /// The paths went to another process's window: exit.
    Delivered,
}

/// Becomes the primary, or hands `paths` to the existing one.
pub fn join(name: &str, paths: &[OsString]) -> Role {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match Collector::create(name) {
            Ok(c) => return Role::Primary(Some(c)),
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {} // the pipe exists
            Err(_) => break,
        }
        match send(name, paths) {
            Ok(()) => return Role::Delivered,
            // The primary just closed, or is busy with another process: try again.
            Err(e) if is_retryable(&e) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => break,
        }
    }
    Role::Primary(None)
}

fn is_retryable(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error().map(|c| c as u32),
        Some(
            ERROR_FILE_NOT_FOUND
                | ERROR_PIPE_BUSY
                | ERROR_BROKEN_PIPE
                | ERROR_NO_DATA
                | ERROR_PIPE_NOT_CONNECTED
        )
    ) || e.kind() == io::ErrorKind::UnexpectedEof
}

fn send(name: &str, paths: &[OsString]) -> io::Result<()> {
    let mut pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name)?;
    let mut units: Vec<u16> = Vec::new();
    for p in paths {
        units.extend(p.encode_wide());
        units.push(0);
    }
    let mut msg = Vec::with_capacity(4 + units.len() * 2);
    msg.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for u in units {
        msg.extend_from_slice(&u.to_le_bytes());
    }
    pipe.write_all(&msg)?;
    let mut ack = [0u8; 1];
    pipe.read_exact(&mut ack)?;
    if ack[0] == 1 {
        Ok(())
    } else {
        Err(io::Error::other("bad acknowledgement"))
    }
}

struct Handle(HANDLE);
unsafe impl Send for Handle {}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// The primary's listening end.
pub struct Collector {
    name: String,
    pipe: Handle,
}

impl Collector {
    fn create(name: &str) -> io::Result<Self> {
        let pipe = create_instance(name, true)?;
        Ok(Collector {
            name: name.to_owned(),
            pipe,
        })
    }

    /// Listens on a background thread: `on_paths` gets each process's paths;
    /// `on_closed` runs once nothing has arrived for [`QUIET`].
    pub fn spawn(
        self,
        on_paths: impl Fn(Vec<OsString>) + Send + 'static,
        on_closed: impl FnOnce() + Send + 'static,
    ) {
        std::thread::spawn(move || {
            self.listen(QUIET, on_paths);
            on_closed();
        });
    }

    fn listen(self, quiet: Duration, on_paths: impl Fn(Vec<OsString>)) {
        let Ok(event) = new_event() else { return };
        let mut pipe = self.pipe;
        let mut last = Instant::now();
        loop {
            let left = quiet.saturating_sub(last.elapsed());
            if left.is_zero() || !wait_for_client(&pipe, &event, left) {
                return; // quiet long enough: dropping `pipe` closes it for good
            }
            if let Some(paths) = receive(&pipe, &event) {
                on_paths(paths);
                last = Instant::now();
            }
            // Next client gets a fresh instance; create it before closing this one
            // so the name never disappears while we're still listening.
            match create_instance(&self.name, false) {
                Ok(next) => pipe = next,
                Err(_) => return,
            }
        }
    }
}

fn create_instance(name: &str, first: bool) -> io::Result<Handle> {
    let wide: Vec<u16> = OsStr::new(name).encode_wide().chain([0]).collect();
    let open_mode = PIPE_ACCESS_DUPLEX
        | FILE_FLAG_OVERLAPPED
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    let h = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            64 * 1024,
            0,
            null(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(h))
}

fn new_event() -> io::Result<Handle> {
    let h = unsafe { CreateEventW(null(), 1, 0, null()) };
    if h.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(Handle(h))
    }
}

fn overlapped(event: &Handle) -> OVERLAPPED {
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event.0;
    ov
}

/// Waits up to `timeout` for a client. False on timeout or error.
fn wait_for_client(pipe: &Handle, event: &Handle, timeout: Duration) -> bool {
    let mut ov = overlapped(event);
    unsafe {
        if ConnectNamedPipe(pipe.0, &mut ov) != 0 {
            return true;
        }
        match GetLastError() {
            ERROR_PIPE_CONNECTED => true,
            ERROR_IO_PENDING => finish(pipe, &mut ov, timeout).is_some(),
            _ => false,
        }
    }
}

/// Waits for a pending overlapped operation; cancels it on timeout.
unsafe fn finish(pipe: &Handle, ov: &mut OVERLAPPED, timeout: Duration) -> Option<u32> {
    unsafe {
        let ms = timeout.as_millis().clamp(1, u32::MAX as u128 - 1) as u32;
        if WaitForSingleObject(ov.hEvent, ms) != WAIT_OBJECT_0 {
            CancelIoEx(pipe.0, ov);
            let mut n = 0;
            GetOverlappedResult(pipe.0, ov, &mut n, 1);
            return None;
        }
        let mut n = 0;
        (GetOverlappedResult(pipe.0, ov, &mut n, 0) != 0).then_some(n)
    }
}

fn io_exact(pipe: &Handle, event: &Handle, buf: &mut [u8], write: bool) -> bool {
    let mut done = 0;
    while done < buf.len() {
        let mut ov = overlapped(event);
        let rest = &mut buf[done..];
        let ok = unsafe {
            if write {
                WriteFile(
                    pipe.0,
                    rest.as_ptr(),
                    rest.len() as u32,
                    null_mut(),
                    &mut ov,
                )
            } else {
                ReadFile(
                    pipe.0,
                    rest.as_mut_ptr(),
                    rest.len() as u32,
                    null_mut(),
                    &mut ov,
                )
            }
        };
        if ok == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
            return false;
        }
        // A client sends its whole message at once; don't let a stuck one hold us.
        match unsafe { finish(pipe, &mut ov, Duration::from_secs(1)) } {
            Some(n) if n > 0 => done += n as usize,
            _ => return false,
        }
    }
    true
}

/// Reads one client's paths and acknowledges them.
fn receive(pipe: &Handle, event: &Handle) -> Option<Vec<OsString>> {
    let mut len = [0u8; 4];
    if !io_exact(pipe, event, &mut len, false) {
        return None;
    }
    let units = u32::from_le_bytes(len) as usize;
    if units > 1 << 20 {
        return None;
    }
    let mut bytes = vec![0u8; units * 2];
    if !io_exact(pipe, event, &mut bytes, false) {
        return None;
    }
    let wide: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let paths = wide
        .split(|&u| u == 0)
        .filter(|s| !s.is_empty())
        .map(OsString::from_wide)
        .collect();
    io_exact(pipe, event, &mut [1u8], true).then_some(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn name(tag: &str) -> String {
        format!(r"\\.\pipe\ChecksumTool.test.{tag}.{}", std::process::id())
    }

    fn os(s: &str) -> OsString {
        OsString::from(s)
    }

    #[test]
    fn first_is_primary_and_the_rest_deliver_to_it() {
        let name = name("gather");
        let Role::Primary(Some(c)) = join(&name, &[os("a")]) else {
            panic!("first should be primary")
        };
        let (tx, rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        c.spawn(
            move |p| tx.send(p).unwrap(),
            move || done_tx.send(()).unwrap(),
        );

        let senders: Vec<_> = (0..12)
            .map(|i| {
                let name = name.clone();
                std::thread::spawn(move || {
                    let paths = [os(&format!(r"C:\dir\file {i}.bin")), os("second ünïcode")];
                    matches!(join(&name, &paths), Role::Delivered)
                })
            })
            .collect();
        assert!(
            senders.into_iter().all(|t| t.join().unwrap()),
            "all delivered"
        );

        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("collector closes when quiet");
        let mut got: Vec<OsString> = rx.try_iter().flatten().collect();
        got.sort();
        assert_eq!(got.len(), 24);
        assert!(got.contains(&os(r"C:\dir\file 7.bin")));
        assert!(got.contains(&os("second ünïcode")));
    }

    #[test]
    fn after_the_quiet_period_a_new_process_is_primary_again() {
        let name = name("later");
        let Role::Primary(Some(c)) = join(&name, &[os("a")]) else {
            panic!()
        };
        let (done_tx, done_rx) = mpsc::channel();
        c.spawn(|_| {}, move || done_tx.send(()).unwrap());
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(join(&name, &[os("b")]), Role::Primary(Some(_))));
    }

    #[test]
    fn a_primary_that_never_listens_does_not_swallow_paths() {
        let name = name("deaf");
        let Role::Primary(Some(c)) = join(&name, &[os("a")]) else {
            panic!()
        };
        // Hold the pipe without serving it, then drop it while a sender waits.
        let sender = {
            let name = name.clone();
            std::thread::spawn(move || join(&name, &[os("b")]))
        };
        std::thread::sleep(Duration::from_millis(100));
        drop(c);
        assert!(
            matches!(sender.join().unwrap(), Role::Primary(_)),
            "sender opens its own window"
        );
    }
}
