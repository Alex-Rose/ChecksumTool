//! Installs and uninstalls Checksum Tool (the logic behind ChecksumToolSetup.exe).
//!
//! Install:
//! 1. copy the app (embedded in the setup exe) to `Program Files\ChecksumTool`,
//! 2. copy the setup exe next to it as `uninstall.exe`,
//! 3. add "Checksum" to Explorer's right-click menu for files and folders,
//! 4. add the uninstall entry that Settings > Apps lists.
//!
//! Uninstall undoes all four. It runs from `uninstall.exe` inside the folder it
//! removes; a running exe can't be deleted but can be moved, so it moves
//! itself to the temp folder (deleted at the next restart) and then removes
//! the folder.

// Windows only: on other platforms the library is empty.
#![cfg(windows)]

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const PRODUCT: &str = "Checksum Tool";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_EXE: &str = "ChecksumTool.exe";
const UNINSTALL_EXE: &str = "uninstall.exe";

// Exit codes, as Windows Installer uses them.
pub const EXIT_CANCELLED: i32 = 1602;
pub const EXIT_FAILED: i32 = 1603;

/// Where everything goes. Tests use a temporary folder and HKCU.
pub struct Layout {
    hive: HKEY,
    pub dir: PathBuf,
    /// Explorer "Checksum" entries: for every file (the key the C# version's
    /// install.txt used, so installing replaces that entry instead of adding a
    /// second one), and for folders.
    verb_keys: [String; 2],
    uninstall_key: String,
}

impl Layout {
    pub fn machine() -> Self {
        let program_files = std::env::var_os("ProgramFiles")
            .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
        Layout {
            hive: HKEY_LOCAL_MACHINE,
            dir: program_files.join("ChecksumTool"),
            verb_keys: [
                r"Software\Classes\*\shell\checksum".into(),
                r"Software\Classes\Directory\shell\checksum".into(),
            ],
            uninstall_key: r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ChecksumTool"
                .into(),
        }
    }

    pub fn app(&self) -> PathBuf {
        self.dir.join(APP_EXE)
    }

    pub fn uninstaller(&self) -> PathBuf {
        self.dir.join(UNINSTALL_EXE)
    }

    /// The installed version, if any.
    pub fn installed_version(&self) -> Option<String> {
        reg_get_str(self.hive, &self.uninstall_key, "DisplayVersion")
    }
}

pub fn run_install(l: &Layout, app: &[u8], me: &Path, quiet: bool) -> i32 {
    if !quiet {
        let question = match l.installed_version() {
            Some(v) if v == VERSION => {
                format!("{PRODUCT} {v} is already installed. Install it again?")
            }
            Some(v) => format!("{PRODUCT} {v} is installed. Replace it with version {VERSION}?"),
            None => format!(
                "Install {PRODUCT} {VERSION}?\n\nIt adds \"Checksum\" to the right-click menu of every file, \
                 and goes in:\n{}",
                l.dir.display()
            ),
        };
        if !confirm(&question) {
            return EXIT_CANCELLED;
        }
    }
    match install(l, app, me) {
        Ok(()) => {
            if !quiet {
                message(
                    &format!(
                        "{PRODUCT} {VERSION} is installed.\n\nRight-click any file and choose Checksum."
                    ),
                    MB_ICONINFORMATION,
                );
            }
            0
        }
        Err(e) => {
            if !quiet {
                message(
                    &format!("{PRODUCT} could not be installed:\n\n{e}"),
                    MB_ICONERROR,
                );
            }
            EXIT_FAILED
        }
    }
}

pub fn run_uninstall(l: &Layout, me: &Path, quiet: bool) -> i32 {
    if !quiet && !confirm(&format!("Remove {PRODUCT} from this computer?")) {
        return EXIT_CANCELLED;
    }
    match uninstall(l, me) {
        Ok(()) => {
            if !quiet {
                message(&format!("{PRODUCT} was removed."), MB_ICONINFORMATION);
            }
            0
        }
        Err(e) => {
            if !quiet {
                message(
                    &format!("{PRODUCT} could not be fully removed:\n\n{e}"),
                    MB_ICONERROR,
                );
            }
            EXIT_FAILED
        }
    }
}

pub fn install(l: &Layout, app_exe: &[u8], setup_exe: &Path) -> io::Result<()> {
    std::fs::create_dir_all(&l.dir).map_err(|e| context(e, &l.dir))?;
    let app = l.app();
    replace_file(&app, |p| std::fs::write(p, app_exe))?;
    replace_file(&l.uninstaller(), |p| std::fs::copy(setup_exe, p).map(drop))?;

    for key in &l.verb_keys {
        let verb = RegKey::create(l.hive, key)?;
        verb.set_str(None, "Checksum")?;
        verb.set_str(Some("Icon"), &format!("{},0", app.display()))?;
        RegKey::create(l.hive, &format!(r"{key}\command"))?
            .set_str(None, &format!("\"{}\" \"%1\"", app.display()))?;
    }

    let size_kb = (app_exe.len() as u64 + std::fs::metadata(l.uninstaller())?.len()).div_ceil(1024);
    let entry = RegKey::create(l.hive, &l.uninstall_key)?;
    entry.set_str(Some("DisplayName"), PRODUCT)?;
    entry.set_str(Some("DisplayVersion"), VERSION)?;
    entry.set_str(Some("Publisher"), "Alex Rose")?;
    entry.set_str(
        Some("URLInfoAbout"),
        "https://github.com/Alex-Rose/ChecksumTool",
    )?;
    entry.set_str(Some("DisplayIcon"), &format!("{},0", app.display()))?;
    entry.set_str(Some("InstallLocation"), &l.dir.display().to_string())?;
    let uninstall = format!("\"{}\" /uninstall", l.uninstaller().display());
    entry.set_str(Some("UninstallString"), &uninstall)?;
    entry.set_str(Some("QuietUninstallString"), &format!("{uninstall} /quiet"))?;
    entry.set_dword(Some("NoModify"), 1)?;
    entry.set_dword(Some("NoRepair"), 1)?;
    entry.set_dword(Some("EstimatedSize"), size_kb.min(u32::MAX as u64) as u32)?;
    Ok(())
}

/// Removes the menu entry, the Settings entry and the install folder.
/// `running_exe` is this program: if it lives in the folder, it is moved out
/// first (to be deleted at the next restart).
pub fn uninstall(l: &Layout, running_exe: &Path) -> io::Result<()> {
    for key in &l.verb_keys {
        reg_delete_tree(l.hive, key)?;
    }
    reg_delete_tree(l.hive, &l.uninstall_key)?;

    if running_exe.parent().is_some_and(|p| same_path(p, &l.dir)) {
        let parked =
            std::env::temp_dir().join(format!("ChecksumTool-uninstall-{}.exe", std::process::id()));
        match std::fs::rename(running_exe, &parked) {
            Ok(()) => delete_at_restart(&parked),
            Err(_) => delete_at_restart(running_exe),
        }
    }

    let entries = match std::fs::read_dir(&l.dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(context(e, &l.dir)),
    };
    for entry in entries.flatten() {
        if is_ours(&entry.file_name()) && std::fs::remove_file(entry.path()).is_err() {
            // In use (the app is open): goes at the next restart.
            delete_at_restart(&entry.path());
        }
    }
    if std::fs::remove_dir(&l.dir).is_err() {
        delete_at_restart(&l.dir);
    }
    Ok(())
}

/// Files the setup puts in the install folder, including set-aside copies.
fn is_ours(name: &OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_lowercase();
    [APP_EXE, UNINSTALL_EXE].iter().any(|ours| {
        let ours = ours.to_ascii_lowercase();
        name == ours || (name.starts_with(&format!("{ours}.")) && name.ends_with(".old"))
    })
}

/// Writes `path` with `write`. If the file is in use (an open Checksum window,
/// say), it is renamed aside, to be deleted at the next restart, and written
/// again: Windows lets a running exe be renamed but not overwritten.
fn replace_file(path: &Path, write: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    match write(path) {
        Ok(()) => Ok(()),
        Err(first) if path.exists() => {
            let aside = (1..)
                .map(|n| {
                    path.with_file_name(format!(
                        "{}.{n}.old",
                        path.file_name().unwrap().to_string_lossy()
                    ))
                })
                .find(|p| !p.exists())
                .unwrap();
            std::fs::rename(path, &aside).map_err(|_| context(first, path))?;
            delete_at_restart(&aside);
            write(path).map_err(|e| context(e, path))
        }
        Err(e) => Err(context(e, path)),
    }
}

/// Deletes now if possible, otherwise asks Windows to at the next restart
/// (needs admin rights; best effort).
fn delete_at_restart(path: &Path) {
    let ok = if path.is_dir() {
        std::fs::remove_dir(path).is_ok()
    } else {
        std::fs::remove_file(path).is_ok()
    };
    if !ok {
        let w = wide(path.as_os_str());
        unsafe { MoveFileExW(w.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    }
}

pub fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let p = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        p.to_string_lossy().trim_end_matches('\\').to_lowercase()
    };
    norm(a) == norm(b)
}

fn context(e: io::Error, path: &Path) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

// ---- registry ----------------------------------------------------------------

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

fn check(status: u32, what: &str) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        let e = io::Error::from_raw_os_error(status as i32);
        Err(io::Error::new(e.kind(), format!("registry {what}: {e}")))
    }
}

impl RegKey {
    fn create(hive: HKEY, path: &str) -> io::Result<RegKey> {
        let mut key = null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                hive,
                wide(path).as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                null(),
                &mut key,
                null_mut(),
            )
        };
        check(status, path)?;
        Ok(RegKey(key))
    }

    fn set_str(&self, name: Option<&str>, value: &str) -> io::Result<()> {
        let name = name.map(wide);
        let data = wide(value);
        let status = unsafe {
            RegSetValueExW(
                self.0,
                name.as_ref().map_or(null(), |n| n.as_ptr()),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        };
        check(status, value)
    }

    fn set_dword(&self, name: Option<&str>, value: u32) -> io::Result<()> {
        let name = name.map(wide);
        let status = unsafe {
            RegSetValueExW(
                self.0,
                name.as_ref().map_or(null(), |n| n.as_ptr()),
                0,
                REG_DWORD,
                (&value as *const u32).cast(),
                4,
            )
        };
        check(status, "dword")
    }
}

fn reg_get_str(hive: HKEY, path: &str, name: &str) -> Option<String> {
    let (path, name) = (wide(path), wide(name));
    let mut buf = vec![0u16; 256];
    let mut size = (buf.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            hive,
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    (status == ERROR_SUCCESS).then(|| {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    })
}

/// Deletes a key and everything under it; a missing key is not an error.
fn reg_delete_tree(hive: HKEY, path: &str) -> io::Result<()> {
    let status = unsafe { RegDeleteTreeW(hive, wide(path).as_ptr()) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    check(status, path)
}

// ---- UI ----------------------------------------------------------------------

fn message(text: &str, icon: MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT {
    let title = wide(format!("{PRODUCT} Setup"));
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(text).as_ptr(),
            title.as_ptr(),
            icon | MB_SETFOREGROUND,
        )
    }
}

fn confirm(question: &str) -> bool {
    message(question, MB_ICONQUESTION | MB_YESNO) == IDYES
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command};

    const APP: &[u8] = b"MZ stand-in for the app";

    /// A layout under a fresh temp folder and HKCU, removed when dropped.
    struct TestLayout(Layout);

    impl TestLayout {
        fn new(name: &str) -> Self {
            let tag = format!("{name}-{}", std::process::id());
            let dir = std::env::temp_dir()
                .join(format!("ChecksumToolSetupTest-{tag}"))
                .join("ChecksumTool");
            let _ = std::fs::remove_dir_all(dir.parent().unwrap());
            TestLayout(Layout {
                hive: HKEY_CURRENT_USER,
                dir,
                verb_keys: [
                    format!(r"Software\ChecksumToolSetupTest-{tag}\Classes\*\shell\checksum"),
                    format!(
                        r"Software\ChecksumToolSetupTest-{tag}\Classes\Directory\shell\checksum"
                    ),
                ],
                uninstall_key: format!(
                    r"Software\ChecksumToolSetupTest-{tag}\Uninstall\ChecksumTool"
                ),
            })
        }
    }

    impl Drop for TestLayout {
        fn drop(&mut self) {
            let root = self.0.verb_keys[0]
                .split('\\')
                .take(2)
                .collect::<Vec<_>>()
                .join("\\");
            let _ = reg_delete_tree(HKEY_CURRENT_USER, &root);
            let _ = std::fs::remove_dir_all(self.0.dir.parent().unwrap());
        }
    }

    /// Stands in for this setup exe: any file will do for the copy step.
    fn fake_setup(t: &TestLayout) -> PathBuf {
        let p = t.0.dir.parent().unwrap().join("ChecksumToolSetup.exe");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"MZ stand-in for the setup").unwrap();
        p
    }

    fn key_exists(path: &str) -> bool {
        let mut key = null_mut();
        let ok = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide(path).as_ptr(),
                0,
                KEY_READ,
                &mut key,
            )
        } == ERROR_SUCCESS;
        if ok {
            unsafe { RegCloseKey(key) };
        }
        ok
    }

    /// Runs a copy of ping.exe from `dir` for a while: a running exe there.
    fn running_exe_in(dir: &Path, name: &str) -> (PathBuf, Child) {
        let exe = dir.join(name);
        std::fs::copy(r"C:\Windows\System32\PING.EXE", &exe).unwrap();
        let child = Command::new(&exe)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        (exe, child)
    }

    #[test]
    fn install_writes_files_menu_entry_and_settings_entry() {
        let t = TestLayout::new("install");
        let l = &t.0;
        install(l, APP, &fake_setup(&t)).unwrap();

        assert_eq!(std::fs::read(l.app()).unwrap(), APP);
        assert_eq!(
            std::fs::read(l.uninstaller()).unwrap(),
            b"MZ stand-in for the setup"
        );

        let app = l.app().display().to_string();
        for key in &l.verb_keys {
            assert_eq!(reg_get_str(l.hive, key, "").as_deref(), Some("Checksum"));
            assert_eq!(reg_get_str(l.hive, key, "Icon"), Some(format!("{app},0")));
            assert_eq!(
                reg_get_str(l.hive, &format!(r"{key}\command"), ""),
                Some(format!("\"{app}\" \"%1\""))
            );
        }

        assert_eq!(l.installed_version().as_deref(), Some(VERSION));
        assert_eq!(
            reg_get_str(l.hive, &l.uninstall_key, "DisplayName").as_deref(),
            Some(PRODUCT)
        );
        assert_eq!(
            reg_get_str(l.hive, &l.uninstall_key, "UninstallString"),
            Some(format!("\"{}\" /uninstall", l.uninstaller().display()))
        );
        assert_eq!(
            reg_get_str(l.hive, &l.uninstall_key, "InstallLocation"),
            Some(l.dir.display().to_string())
        );
    }

    #[test]
    fn reinstall_replaces_a_running_app() {
        let t = TestLayout::new("reinstall");
        let l = &t.0;
        std::fs::create_dir_all(&l.dir).unwrap();
        let (_, mut child) = running_exe_in(&l.dir, APP_EXE);
        assert!(
            std::fs::write(l.app(), b"x").is_err(),
            "a running exe can't be overwritten"
        );

        install(l, APP, &fake_setup(&t)).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();

        assert_eq!(std::fs::read(l.app()).unwrap(), APP);
        // The old copy was set aside; it would go at restart (no admin rights here).
        assert!(l.dir.join(format!("{APP_EXE}.1.old")).exists());
    }

    #[test]
    fn uninstall_removes_everything_including_the_running_uninstaller() {
        let t = TestLayout::new("uninstall");
        let l = &t.0;
        install(l, APP, &fake_setup(&t)).unwrap();
        std::fs::write(l.dir.join(format!("{APP_EXE}.1.old")), b"left over").unwrap();
        // The real uninstaller runs from the folder it deletes.
        std::fs::remove_file(l.uninstaller()).unwrap();
        let (uninstaller, mut child) = running_exe_in(&l.dir, UNINSTALL_EXE);

        uninstall(l, &uninstaller).unwrap();
        let parked =
            std::env::temp_dir().join(format!("ChecksumTool-uninstall-{}.exe", std::process::id()));
        child.kill().unwrap();
        child.wait().unwrap();
        let _ = std::fs::remove_file(&parked);

        assert!(!l.dir.exists(), "install folder removed");
        for key in &l.verb_keys {
            assert!(!key_exists(key), "menu entry removed: {key}");
        }
        assert!(!key_exists(&l.uninstall_key), "Settings entry removed");
        assert_eq!(l.installed_version(), None);
    }

    #[test]
    fn uninstall_keeps_files_it_did_not_install() {
        let t = TestLayout::new("foreign");
        let l = &t.0;
        install(l, APP, &fake_setup(&t)).unwrap();
        std::fs::write(l.dir.join("notes.txt"), b"mine").unwrap();
        uninstall(l, &fake_setup(&t)).unwrap();
        assert!(l.dir.join("notes.txt").exists());
        assert!(!l.app().exists());
    }

    #[test]
    fn uninstall_of_nothing_succeeds() {
        let t = TestLayout::new("nothing");
        uninstall(&t.0, &fake_setup(&t)).unwrap();
    }

    #[test]
    fn recognises_its_own_files() {
        for (name, ours) in [
            ("ChecksumTool.exe", true),
            ("checksumtool.EXE", true),
            ("uninstall.exe", true),
            ("ChecksumTool.exe.1.old", true),
            ("ChecksumTool.exe.config", false),
            ("notes.txt", false),
        ] {
            assert_eq!(is_ours(OsStr::new(name)), ours, "{name}");
        }
    }
}
