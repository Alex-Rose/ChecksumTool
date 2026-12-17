//! "Checksum" window: launched from Explorer's context menu with a file path,
//! it shows the file's name, size, MD5, SHA-1, SHA-256 and SHA-512. Each digest
//! turns green when the clipboard holds the same hash (as hex) and red when it
//! doesn't, and is rechecked whenever the clipboard changes.
//!
//! Several files (an Explorer multi-select, gathered by `collect`) or a folder
//! switch the window to a list with the same colours. "Save SHA256SUMS" writes
//! the files' SHA-256 digests in `sha256sum` format next to them.
//!
//! A checksum list opened on its own (`SHA256SUMS`, `MD5SUMS`, `x.sha256`...)
//! is verified instead of hashed: each file it names is checked, as
//! `sha256sum -c` does.
//!
//! Plain Win32 (no UI framework), so the window is up as soon as the process
//! starts. The single-file layout, font, texts and colours follow the WinForms
//! original.

#![windows_subsystem = "windows"]
// The executable is named ChecksumTool, which isn't snake case.
#![allow(non_snake_case)]

mod listview;

use std::cell::RefCell;
use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{Sender, channel};

use checksum_tool::collect::{self, Role};
use checksum_tool::format::{self, Grouping};
use checksum_tool::hashing::{self, Algo};
use checksum_tool::sums;
use checksum_tool::verify::{self, Expected};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Globalization::{GetLocaleInfoEx, LOCALE_SGROUPING, LOCALE_STHOUSAND};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::DataExchange::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, VK_ESCAPE};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CF_UNICODETEXT: u32 = 13;
const SS_LEFTNOWORDWRAP: u32 = 0x0C;
const SS_NOPREFIX: u32 = 0x80;
const SS_NOTIFY: u32 = 0x100;
const SS_CENTERIMAGE: u32 = 0x200;

// Messages to the window. Payloads are boxed; `post` reclaims them if the
// window is gone.
const WM_APP_ADD: u32 = WM_APP + 1; // lParam: Box<Vec<OsString>>, paths from another process
const WM_APP_COLLECTED: u32 = WM_APP + 2; // no more paths will arrive
const WM_APP_META: u32 = WM_APP + 3; // wParam: id, lParam: Box<Meta>
const WM_APP_LOADING: u32 = WM_APP + 4; // wParam: id
const WM_APP_HASH: u32 = WM_APP + 5; // wParam: id, lParam: Box<(Algo, Vec<u8>)>
const WM_APP_READ_FAILED: u32 = WM_APP + 6; // wParam: id

const ID_SAVE: usize = 100;
const TIMER_SAVED: usize = 1;

// .NET's Color.Black, Color.Green and Color.Red, as COLORREF (0x00BBGGRR).
const BLACK: COLORREF = 0x000000;
const GREEN: COLORREF = 0x008000;
const RED: COLORREF = 0x0000FF;

const CANT_READ: &str = "Can't read file";
const SAVE_LABEL: &str = "Save SHA256SUMS";

/// WinForms client size and control positions, in 96-DPI pixels.
const CLIENT: (i32, i32) = (640, 151);
/// Space right of the longest digest, matching the captions' left margin.
const RIGHT_MARGIN: i32 = 12;
const VALUE_X: i32 = 121;
const ROW_H: i32 = 13;
const CAPTION_W: i32 = 105;
const VALUE_W: i32 = 1400;
const MARGIN: i32 = 12;
const BUTTON: (i32, i32) = (130, 23);
/// Height of the list window's client area when it opens.
const LIST_CLIENT_H: i32 = 360;

/// The single-file view's value labels: file name, file size, then one per
/// digest in `Algo::ALL` order.
const SLOT_NAME: usize = 0;
const SLOT_SIZE: usize = 1;
const fn hash_slot(a: Algo) -> usize {
    2 + a as usize
}
const SLOTS: usize = 6;

/// (caption, caption x, row y, value's initial text) for each slot.
const ROWS: [(&str, i32, i32, &str); SLOTS] = [
    ("File name", 12, 9, "[...]"),
    ("File size", 12, 22, "[...]"),
    ("MD5", 11, 74, "MD5"),
    ("SHA-1", 12, 35, "SHA-1"),
    ("SHA-256", 12, 48, "SHA-256"),
    ("SHA-512", 11, 61, "SHA-512"),
];

/// List view columns: name, size, then digests, SHA-256 first since it's the
/// one exported and the one most often published.
const COL_NAME: usize = 0;
const COL_SIZE: usize = 1;
const LIST_ALGOS: [Algo; 4] = [Algo::Sha256, Algo::Sha1, Algo::Sha512, Algo::Md5];
fn hash_col(a: Algo) -> usize {
    2 + LIST_ALGOS.iter().position(|&x| x == a).unwrap()
}
/// Columns when verifying a checksum list (after name and size).
const COL_RESULT: usize = 2;
const COL_EXPECTED: usize = 3;
const COL_ACTUAL: usize = 4;

fn algo_name(a: Algo) -> &'static str {
    match a {
        Algo::Md5 => "MD5",
        Algo::Sha1 => "SHA-1",
        Algo::Sha256 => "SHA-256",
        Algo::Sha512 => "SHA-512",
    }
}

fn hex_digits(a: Algo) -> usize {
    match a {
        Algo::Md5 => 32,
        Algo::Sha1 => 40,
        Algo::Sha256 => 64,
        Algo::Sha512 => 128,
    }
}

fn hex_lower(digest: &[u8]) -> Vec<u16> {
    utf16(&format::hex_upper(digest).to_ascii_lowercase())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Waiting for its turn.
    Queued,
    /// Its name and size couldn't be read (a folder, no argument, no access...).
    MetaFailed,
    /// It isn't there.
    Missing,
    Loading,
    Done,
    /// Reading failed part-way.
    ReadFailed,
}

/// What the worker found out about a file before hashing it.
enum Meta {
    Size(Vec<u16>),
    Missing,
    Unreadable,
}

struct Entry {
    path: PathBuf,
    /// Shown in the first column: the file name, or the name as a checksum
    /// list wrote it.
    name: Vec<u16>,
    size: Option<Vec<u16>>,
    stage: Stage,
    /// The digests to compute.
    algos: Vec<Algo>,
    hashes: [Option<Vec<u8>>; 4],
    /// When verifying: the digest the checksum list gives.
    expected: Option<(Algo, Vec<u8>)>,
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

    fn color(self) -> Option<COLORREF> {
        match self {
            Verdict::Pending => None,
            Verdict::Ok => Some(GREEN),
            _ => Some(RED),
        }
    }
}

impl Entry {
    fn finished(&self) -> bool {
        matches!(
            self.stage,
            Stage::Done | Stage::MetaFailed | Stage::Missing | Stage::ReadFailed
        )
    }

    /// When verifying: whether the file matches the checksum list.
    fn verdict(&self) -> Verdict {
        let Some((algo, want)) = &self.expected else {
            return Verdict::Pending;
        };
        match self.stage {
            Stage::Missing => Verdict::Missing,
            Stage::MetaFailed | Stage::ReadFailed => Verdict::Unreadable,
            Stage::Done if self.hashes[algo.index()].as_ref() == Some(want) => Verdict::Ok,
            Stage::Done => Verdict::Failed,
            Stage::Queued | Stage::Loading => Verdict::Pending,
        }
    }
}

/// Verifying a checksum list: a summary line takes the button's place.
struct Verify {
    summary: HWND,
    color: COLORREF,
    text: String,
    /// The list's file name, for messages.
    list_name: String,
    bad_lines: usize,
    /// The algorithm of every line, if they all use the same one.
    algo: Option<Algo>,
    /// Hex digits of the longest digest in the list.
    digits: usize,
}

enum View {
    Single {
        captions: [HWND; SLOTS],
        values: [HWND; SLOTS],
        colors: [Option<COLORREF>; SLOTS],
    },
    List {
        lv: HWND,
        order: Vec<usize>,
    },
}

struct Ui {
    hwnd: HWND,
    hinst: HINSTANCE,
    dpi: u32,
    font: HFONT,
    view: View,
    save: HWND,
    entries: Vec<Entry>,
    /// Paths as opened (before folders are expanded): decides the export folder.
    opened: Vec<PathBuf>,
    /// True once no more paths can arrive from other processes.
    collected: bool,
    jobs: Sender<(usize, PathBuf, Vec<Algo>)>,
    /// The clipboard's text as bytes (empty if it isn't a hex string).
    clipboard: Vec<u8>,
    verify: Option<Verify>,
}

/// What "Save SHA256SUMS" will write, worked out while the state is borrowed;
/// the questions and the writing happen after, since message boxes re-enter
/// the window procedure.
struct SavePlan {
    target: PathBuf,
    dir: PathBuf,
    text: String,
    skipped: usize,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn with_nul(s: &[u16]) -> Vec<u16> {
    s.iter().copied().chain([0]).collect()
}

fn scale(v: i32, dpi: u32) -> i32 {
    ((v as i64 * dpi as i64 + 48) / 96) as i32
}

/// Sizable, no minimize or maximize box, as the form was.
const STYLE: u32 = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_CLIPCHILDREN;

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    // A checksum list opened on its own is verified, in a window of its own.
    let checks = match args.as_slice() {
        [one] => verify::load(Path::new(one)),
        _ => None,
    };

    // Hand the paths to a window that's gathering a multi-select, if there is one.
    let collector = if args.is_empty() || checks.is_some() {
        None
    } else {
        match collect::join(&collect::pipe_name(), &args) {
            Role::Delivered => return,
            Role::Primary(c) => c,
        }
    };

    unsafe {
        listview::init_common_controls();
        let hinst = GetModuleHandleW(null());
        let class = wide("ChecksumTool");
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: LoadImageW(hinst, 1 as _, IMAGE_ICON, 0, 0, LR_DEFAULTSIZE) as HICON,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_BTNFACE + 1) as usize as HBRUSH,
            lpszMenuName: null(),
            lpszClassName: class.as_ptr(),
            hIconSm: LoadImageW(
                hinst,
                1 as _,
                IMAGE_ICON,
                GetSystemMetrics(SM_CXSMICON),
                GetSystemMetrics(SM_CYSMICON),
                0,
            ) as HICON,
        };
        RegisterClassExW(&wc);

        let title = wide("Checksum");
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            STYLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            return;
        }

        let (jobs, rx) = channel::<(usize, PathBuf, Vec<Algo>)>();
        let target = hwnd as usize;
        let grouping = user_grouping();
        std::thread::spawn(move || {
            for (id, path, algos) in rx {
                hash_file(target, id, &path, &algos, &grouping);
            }
        });

        let save = CreateWindowExW(
            0,
            wide("BUTTON").as_ptr(),
            wide(SAVE_LABEL).as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_DISABLED | BS_PUSHBUTTON as u32,
            0,
            0,
            0,
            0,
            hwnd,
            ID_SAVE as HMENU,
            hinst,
            null(),
        );
        let mut ui = Ui {
            hwnd,
            hinst,
            dpi: GetDpiForWindow(hwnd).max(96),
            font: null_mut(),
            view: View::Single {
                captions: [null_mut(); SLOTS],
                values: [null_mut(); SLOTS],
                colors: [None; SLOTS],
            },
            save,
            entries: Vec::new(),
            opened: Vec::new(),
            collected: collector.is_none(),
            jobs,
            clipboard: Vec::new(),
            verify: None,
        };
        if let Some(text) = read_clipboard(hwnd) {
            ui.clipboard = format::parse_hex(&text);
        }

        if let Some(list) = checks {
            let summary = CreateWindowExW(
                0,
                wide("STATIC").as_ptr(),
                wide("").as_ptr(),
                WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP | SS_NOPREFIX | SS_CENTERIMAGE,
                0,
                0,
                0,
                0,
                hwnd,
                null_mut(),
                hinst,
                null(),
            );
            ShowWindow(save, SW_HIDE);
            let first = list.entries[0].algo;
            ui.verify = Some(Verify {
                summary,
                color: BLACK,
                text: String::new(),
                list_name: Path::new(&args[0])
                    .file_name()
                    .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
                bad_lines: list.bad_lines,
                algo: list
                    .entries
                    .iter()
                    .all(|e| e.algo == first)
                    .then_some(first),
                digits: list
                    .entries
                    .iter()
                    .map(|e| hex_digits(e.algo))
                    .max()
                    .unwrap_or(64),
            });
            ui.view = View::List {
                lv: listview::create(hwnd, hinst),
                order: Vec::new(),
            };
            apply_dpi(&mut ui);
            resize_for_view(&ui);
            ui.add_checks(list.entries);
        } else {
            // No argument behaves like an unreadable file, as before.
            let initial: Vec<PathBuf> = if args.is_empty() {
                vec![PathBuf::new()]
            } else {
                args.iter().map(PathBuf::from).collect()
            };
            if initial.len() > 1 || initial[0].is_dir() {
                ui.view = View::List {
                    lv: listview::create(hwnd, hinst),
                    order: Vec::new(),
                };
            } else {
                create_single_view(&mut ui);
            }
            apply_dpi(&mut ui);
            resize_for_view(&ui);
            ui.add_paths(initial);
        }

        UI.with(|u| *u.borrow_mut() = Some(ui));
        AddClipboardFormatListener(hwnd);
        ShowWindow(hwnd, SW_SHOWDEFAULT);

        if let Some(c) = collector {
            c.spawn(
                move |paths| post(target, WM_APP_ADD, 0, Some(Box::new(paths))),
                move || post::<()>(target, WM_APP_COLLECTED, 0, None),
            );
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            // Escape closes the window. Keys only arrive while the window is active,
            // and checking here catches them whichever part of the window has focus.
            if msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE as WPARAM {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

unsafe fn create_single_view(ui: &mut Ui) {
    let stat = wide("STATIC");
    let mut captions = [null_mut(); SLOTS];
    let mut values = [null_mut(); SLOTS];
    for (i, (caption, _, _, initial)) in ROWS.iter().enumerate() {
        // SS_NOTIFY makes the labels take mouse clicks (otherwise they pass them to the
        // window), which turns on the static control's own copy-on-double-click: double-click
        // a digest to copy it, and the clipboard listener turns it green.
        let style = WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP | SS_NOTIFY;
        unsafe {
            captions[i] = CreateWindowExW(
                0,
                stat.as_ptr(),
                wide(caption).as_ptr(),
                style,
                0,
                0,
                0,
                0,
                ui.hwnd,
                null_mut(),
                ui.hinst,
                null(),
            );
            // SS_NOPREFIX: a file name with "&" shows the "&" (WinForms hid it as a mnemonic).
            values[i] = CreateWindowExW(
                0,
                stat.as_ptr(),
                wide(initial).as_ptr(),
                style | SS_NOPREFIX,
                0,
                0,
                0,
                0,
                ui.hwnd,
                null_mut(),
                ui.hinst,
                null(),
            );
        }
    }
    ui.view = View::Single {
        captions,
        values,
        colors: [None; SLOTS],
    };
}

/// Replaces the single-file labels with the list, keeping what's known.
unsafe fn switch_to_list(ui: &mut Ui) {
    let View::Single {
        captions, values, ..
    } = &ui.view
    else {
        return;
    };
    for h in captions.iter().chain(values) {
        unsafe { DestroyWindow(*h) };
    }
    ui.view = View::List {
        lv: listview::create(ui.hwnd, ui.hinst),
        order: Vec::new(),
    };
    unsafe {
        apply_dpi(ui);
        resize_for_view(ui);
    }
    for id in 0..ui.entries.len() {
        ui.insert_row(id);
    }
}

/// Sets the client size for the current view (the width fits a SHA-512) and
/// lays it out.
unsafe fn resize_for_view(ui: &Ui) {
    let dpi = ui.dpi;
    let height = match ui.view {
        View::Single { .. } => CLIENT.1,
        View::List { .. } => LIST_CLIENT_H,
    };
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: client_width(ui),
        bottom: scale(height, dpi),
    };
    unsafe {
        AdjustWindowRectExForDpi(&mut rc, STYLE, 0, 0, dpi);
        SetWindowPos(
            ui.hwnd,
            null_mut(),
            0,
            0,
            rc.right - rc.left,
            rc.bottom - rc.top,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
        // WM_SIZE can't lay out while the caller holds the state: do it here.
        layout(ui);
    }
}

/// Width of a digest of `digits` hex digits in `font`: `digits` digits using
/// each of the 16 equally often (a real digest lands within a few pixels of
/// that), plus two of the widest digit as slack.
fn digest_width(hwnd: HWND, font: HFONT, digits: usize) -> i32 {
    unsafe {
        let hdc = GetDC(hwnd);
        let old = SelectObject(hdc, font as HGDIOBJ);
        let extent = |text: &[u16]| {
            let mut size = SIZE { cx: 0, cy: 0 };
            GetTextExtentPoint32W(hdc, text.as_ptr(), text.len() as i32, &mut size);
            size.cx
        };
        let all: Vec<u16> = utf16("0123456789ABCDEF");
        let sample: Vec<u16> = all.iter().copied().cycle().take(digits).collect();
        let typical = extent(&sample);
        let widest = all
            .iter()
            .map(|c| extent(std::slice::from_ref(c)))
            .max()
            .unwrap_or(0);
        SelectObject(hdc, old);
        ReleaseDC(hwnd, hdc);
        typical + 2 * widest
    }
}

/// Client width that shows a whole SHA-512 (128 hex digits) in the
/// single-file view. Never narrower than the original 640 px.
fn client_width(ui: &Ui) -> i32 {
    let dpi = ui.dpi;
    (scale(VALUE_X, dpi) + digest_width(ui.hwnd, ui.font, 128) + scale(RIGHT_MARGIN, dpi))
        .max(scale(CLIENT.0, dpi))
}

/// Font, positions and column widths for the window's current DPI.
unsafe fn apply_dpi(ui: &mut Ui) {
    unsafe {
        let dpi = ui.dpi;
        // WinForms' default font: Microsoft Sans Serif 8.25pt.
        let font = CreateFontW(
            -((8.25 * dpi as f64 / 72.0).round() as i32),
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            DEFAULT_QUALITY as u32,
            (DEFAULT_PITCH | FF_DONTCARE) as u32,
            wide("Microsoft Sans Serif").as_ptr(),
        );
        SendMessageW(ui.save, WM_SETFONT, font as WPARAM, 0);
        if let Some(v) = &ui.verify {
            SendMessageW(v.summary, WM_SETFONT, font as WPARAM, 0);
        }
        match &ui.view {
            View::Single {
                captions, values, ..
            } => {
                for (i, &(_, cap_x, y, _)) in ROWS.iter().enumerate() {
                    let (y, h) = (scale(y, dpi), scale(ROW_H, dpi));
                    MoveWindow(
                        captions[i],
                        scale(cap_x, dpi),
                        y,
                        scale(CAPTION_W, dpi),
                        h,
                        0,
                    );
                    MoveWindow(values[i], scale(VALUE_X, dpi), y, scale(VALUE_W, dpi), h, 0);
                    SendMessageW(captions[i], WM_SETFONT, font as WPARAM, 0);
                    SendMessageW(values[i], WM_SETFONT, font as WPARAM, 0);
                }
            }
            View::List { lv, .. } => {
                let lv = *lv;
                SendMessageW(lv, WM_SETFONT, font as WPARAM, 1);
                let pad = scale(16, dpi);
                let header = SendMessageW(lv, LVM_GETHEADER, 0, 0) as HWND;
                let have_columns = SendMessageW(header, HDM_GETITEMCOUNT, 0, 0) > 0;
                let mut columns = vec![
                    ("File".to_owned(), scale(220, dpi)),
                    ("Size".to_owned(), scale(110, dpi)),
                ];
                match &ui.verify {
                    Some(v) => {
                        let width = digest_width(ui.hwnd, font, v.digits) + pad;
                        let suffix = v
                            .algo
                            .map_or(String::new(), |a| format!(" {}", algo_name(a)));
                        columns.push(("Result".to_owned(), scale(110, dpi)));
                        columns.push((format!("Expected{suffix}"), width));
                        columns.push((format!("Actual{suffix}"), width));
                    }
                    None => {
                        for a in LIST_ALGOS {
                            let width = digest_width(ui.hwnd, font, hex_digits(a)) + pad;
                            columns.push((algo_name(a).to_owned(), width));
                        }
                    }
                }
                for (col, (title, width)) in columns.iter().enumerate() {
                    if have_columns {
                        listview::set_column_width(lv, col, *width);
                    } else {
                        listview::add_column(lv, col, title, *width, col == COL_SIZE);
                    }
                }
            }
        }
        if !ui.font.is_null() {
            DeleteObject(ui.font as HGDIOBJ);
        }
        ui.font = font;
        layout(ui);
        InvalidateRect(ui.hwnd, null(), 1);
    }
}

/// Places the button (bottom left) and, in the list view, the list above it.
unsafe fn layout(ui: &Ui) {
    unsafe {
        let mut rc: RECT = std::mem::zeroed();
        GetClientRect(ui.hwnd, &mut rc);
        let dpi = ui.dpi;
        let (bw, bh, m) = (
            scale(BUTTON.0, dpi),
            scale(BUTTON.1, dpi),
            scale(MARGIN, dpi),
        );
        let by = rc.bottom - m - bh;
        MoveWindow(ui.save, m, by, bw, bh, 1);
        if let Some(v) = &ui.verify {
            MoveWindow(v.summary, m, by, (rc.right - 2 * m).max(0), bh, 1);
        }
        if let View::List { lv, .. } = ui.view {
            MoveWindow(lv, 0, 0, rc.right, (by - m).max(0), 1);
        }
    }
}

/// The user's digit grouping, as `{0:N0}` used it in .NET.
fn user_grouping() -> Grouping {
    fn info(kind: u32) -> Option<String> {
        let mut buf = [0u16; 16];
        let n = unsafe { GetLocaleInfoEx(null(), kind, buf.as_mut_ptr(), buf.len() as i32) };
        (n > 0).then(|| String::from_utf16_lossy(&buf[..n as usize - 1]))
    }
    match (info(LOCALE_STHOUSAND), info(LOCALE_SGROUPING)) {
        (Some(sep), Some(groups)) => Grouping::new(&sep, &groups),
        _ => Grouping::invariant(),
    }
}

unsafe fn open_clipboard(hwnd: HWND) -> bool {
    for _ in 0..10 {
        if unsafe { OpenClipboard(hwnd) } != 0 {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    false
}

/// Clipboard text, or `None` if the clipboard stayed locked by another program.
/// No text on the clipboard reads as an empty string, as `Clipboard.GetText()` did.
unsafe fn read_clipboard(hwnd: HWND) -> Option<Vec<u16>> {
    unsafe {
        if !open_clipboard(hwnd) {
            return None;
        }
        let mut text = Vec::new();
        let h = GetClipboardData(CF_UNICODETEXT);
        if !h.is_null() {
            let p = GlobalLock(h) as *const u16;
            if !p.is_null() {
                let max = GlobalSize(h) / 2;
                let all = std::slice::from_raw_parts(p, max);
                let len = all.iter().position(|&c| c == 0).unwrap_or(max);
                text.extend_from_slice(&all[..len]);
                GlobalUnlock(h);
            }
        }
        CloseClipboard();
        Some(text)
    }
}

/// Puts `text` on the clipboard (the list view's double-click; the labels of
/// the single-file view do this themselves).
unsafe fn write_clipboard(hwnd: HWND, text: &[u16]) {
    unsafe {
        if !open_clipboard(hwnd) {
            return;
        }
        EmptyClipboard();
        let data = with_nul(text);
        let mem = GlobalAlloc(GMEM_MOVEABLE, data.len() * 2);
        if !mem.is_null() {
            let p = GlobalLock(mem) as *mut u16;
            if p.is_null() {
                GlobalFree(mem);
            } else {
                std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len());
                GlobalUnlock(mem);
                if SetClipboardData(CF_UNICODETEXT, mem).is_null() {
                    GlobalFree(mem);
                }
            }
        }
        CloseClipboard();
    }
}

/// Posts a message with an optional boxed payload to the window, reclaiming the
/// payload if the window is gone.
fn post<T>(hwnd: usize, msg: u32, wparam: usize, payload: Option<Box<T>>) {
    let ptr = payload.map_or(null_mut(), Box::into_raw);
    let ok = unsafe { PostMessageW(hwnd as HWND, msg, wparam, ptr as LPARAM) } != 0;
    if !ok && !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr) });
    }
}

/// Background thread, one file at a time: size, then digests.
fn hash_file(hwnd: usize, id: usize, path: &Path, algos: &[Algo], grouping: &Grouping) {
    let meta = if path.as_os_str().is_empty() {
        Err(Meta::Unreadable)
    } else {
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() => Ok(m),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Meta::Missing),
            _ => Err(Meta::Unreadable),
        }
    };
    let meta = match meta {
        Ok(m) => m,
        Err(failed) => {
            post(hwnd, WM_APP_META, id, Some(Box::new(failed)));
            return;
        }
    };
    let size = utf16(&format::format_size(meta.len(), grouping));
    post(hwnd, WM_APP_META, id, Some(Box::new(Meta::Size(size))));
    post::<()>(hwnd, WM_APP_LOADING, id, None);

    let result = hashing::open_shared(path).and_then(|f| {
        hashing::hash_with(f, algos, |algo, digest| {
            post(hwnd, WM_APP_HASH, id, Some(Box::new((algo, digest))))
        })
    });
    if result.is_err() {
        post::<()>(hwnd, WM_APP_READ_FAILED, id, None);
    }
}

impl Ui {
    /// Adds files (folders expand to the files directly inside) and queues them.
    fn add_paths(&mut self, paths: Vec<PathBuf>) {
        let mut files = Vec::new();
        for p in paths {
            files.extend(sums::expand(&p));
            self.opened.push(p);
        }
        for path in files {
            if self.entries.iter().any(|e| e.path == path) {
                continue; // the same file twice (a file and its folder, say)
            }
            let wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
            let id = self.entries.len();
            self.entries.push(Entry {
                name: format::file_name(&wide_path).to_vec(),
                path: path.clone(),
                size: None,
                stage: Stage::Queued,
                algos: Algo::ALL.to_vec(),
                hashes: [None, None, None, None],
                expected: None,
            });
            let _ = self.jobs.send((id, path, Algo::ALL.to_vec()));
            if matches!(self.view, View::List { .. }) {
                self.insert_row(id);
            }
        }
        if self.entries.len() > 1 && matches!(self.view, View::Single { .. }) {
            unsafe { switch_to_list(self) };
        }
        self.update_save();
    }

    /// Adds the files a checksum list names, in its order, each to be hashed
    /// with just the algorithm it gives.
    fn add_checks(&mut self, checks: Vec<Expected>) {
        for check in checks {
            let id = self.entries.len();
            self.entries.push(Entry {
                name: utf16(&check.name),
                path: check.path.clone(),
                size: None,
                stage: Stage::Queued,
                algos: vec![check.algo],
                hashes: [None, None, None, None],
                expected: Some((check.algo, check.digest)),
            });
            let _ = self.jobs.send((id, check.path, vec![check.algo]));
            self.insert_row(id);
        }
        self.update_save();
    }

    /// Adds entry `id` to the list, keeping rows in name order (in list order
    /// when verifying, as `sha256sum -c` reports).
    fn insert_row(&mut self, id: usize) {
        let View::List { lv, order } = &mut self.view else {
            return;
        };
        let key = sums::sort_key(&self.entries[id].path);
        let row = if self.verify.is_some() {
            order.len()
        } else {
            order.partition_point(|&other| sums::sort_key(&self.entries[other].path) <= key)
        };
        order.insert(row, id);
        listview::insert_row(*lv, row, id, &self.entries[id].name);
        self.render(id);
    }

    /// Shows entry `id` in the current view.
    fn render(&mut self, id: usize) {
        let verifying = self.verify.is_some();
        let e = &self.entries[id];
        match &mut self.view {
            View::Single { values, colors, .. } => {
                if id != 0 {
                    return;
                }
                let cant = utf16(CANT_READ);
                let mut set = |slot: usize, text: &[u16], color: Option<COLORREF>| {
                    colors[slot] = color;
                    unsafe {
                        SetWindowTextW(values[slot], with_nul(text).as_ptr());
                        InvalidateRect(values[slot], null(), 1);
                    }
                };
                match e.stage {
                    Stage::Queued => {}
                    Stage::MetaFailed | Stage::Missing => {
                        set(SLOT_NAME, &cant, None);
                        set(SLOT_SIZE, &cant, None);
                    }
                    _ => {
                        set(SLOT_NAME, &e.name, None);
                        set(SLOT_SIZE, e.size.as_deref().unwrap_or(&[]), None);
                    }
                }
                for a in Algo::ALL {
                    match (&e.hashes[a.index()], e.stage) {
                        (Some(h), _) => {
                            let color = if *h == self.clipboard { GREEN } else { RED };
                            set(hash_slot(a), &utf16(&format::hex_upper(h)), Some(color));
                        }
                        (None, Stage::Loading) => {
                            set(hash_slot(a), &utf16("Loading..."), Some(BLACK))
                        }
                        (None, Stage::ReadFailed) => set(hash_slot(a), &cant, Some(BLACK)),
                        _ => {}
                    }
                }
            }
            View::List { lv, order } => {
                let Some(row) = order.iter().position(|&o| o == id) else {
                    return;
                };
                let lv = *lv;
                let size = match (&e.size, e.stage) {
                    (Some(s), _) => s.clone(),
                    (None, Stage::MetaFailed) => utf16(CANT_READ),
                    (None, Stage::Missing) if !verifying => utf16(CANT_READ),
                    _ => Vec::new(),
                };
                listview::set_text(lv, row, COL_SIZE, &size);
                if let Some((algo, want)) = &e.expected {
                    let result = match (e.verdict(), e.stage) {
                        (Verdict::Pending, Stage::Loading) => "Loading...",
                        (Verdict::Pending, _) => "Waiting...",
                        (v, _) => v.text(),
                    };
                    listview::set_text(lv, row, COL_RESULT, &utf16(result));
                    listview::set_text(lv, row, COL_EXPECTED, &hex_lower(want));
                    let actual = e.hashes[algo.index()]
                        .as_deref()
                        .map_or_else(Vec::new, hex_lower);
                    listview::set_text(lv, row, COL_ACTUAL, &actual);
                    return;
                }
                for a in Algo::ALL {
                    let text = match (&e.hashes[a.index()], e.stage) {
                        (Some(h), _) => utf16(&format::hex_upper(h)),
                        (None, Stage::Queued) => utf16("Waiting..."),
                        (None, Stage::Loading) => utf16("Loading..."),
                        (None, Stage::MetaFailed | Stage::Missing | Stage::ReadFailed) => {
                            utf16(CANT_READ)
                        }
                        (None, Stage::Done) => Vec::new(),
                    };
                    listview::set_text(lv, row, hash_col(a), &text);
                }
            }
        }
    }

    /// Recolours every digest for a new clipboard.
    fn rerender_all(&mut self) {
        match self.view {
            View::Single { .. } => {
                if !self.entries.is_empty() {
                    self.render(0);
                }
            }
            View::List { lv, .. } => listview::redraw(lv),
        }
    }

    /// The text colour of a list cell: green or red for a digest, else default.
    fn cell_color(&self, id: usize, col: usize) -> Option<COLORREF> {
        if self.verify.is_some() {
            let e = self.entries.get(id)?;
            let (algo, _) = e.expected.as_ref()?;
            return match col {
                COL_RESULT => e.verdict().color(),
                COL_ACTUAL if e.hashes[algo.index()].is_some() => e.verdict().color(),
                _ => None,
            };
        }
        let algo = *LIST_ALGOS.get(col.checked_sub(2)?)?;
        let h = self.entries.get(id)?.hashes[algo.index()].as_ref()?;
        Some(if *h == self.clipboard { GREEN } else { RED })
    }

    fn cell_text(&self, id: usize, col: usize) -> Option<Vec<u16>> {
        let e = self.entries.get(id)?;
        if let Some((algo, want)) = &e.expected {
            return match col {
                COL_NAME => Some(e.name.clone()),
                COL_SIZE => e.size.clone(),
                COL_RESULT => Some(utf16(e.verdict().text())).filter(|t| !t.is_empty()),
                COL_EXPECTED => Some(hex_lower(want)),
                COL_ACTUAL => e.hashes[algo.index()].as_deref().map(hex_lower),
                _ => None,
            };
        }
        match col {
            COL_NAME => Some(e.name.clone()),
            COL_SIZE => e.size.clone(),
            _ => {
                let algo = *LIST_ALGOS.get(col - 2)?;
                e.hashes[algo.index()]
                    .as_ref()
                    .map(|h| utf16(&format::hex_upper(h)))
            }
        }
    }

    /// The button works once every file is finished and none can still arrive.
    /// When verifying, updates the summary line instead.
    fn update_save(&mut self) {
        if self.verify.is_some() {
            self.update_summary();
            return;
        }
        let ready = self.collected
            && self.entries.iter().all(Entry::finished)
            && self
                .entries
                .iter()
                .any(|e| e.hashes[Algo::Sha256.index()].is_some());
        unsafe { EnableWindow(self.save, ready as i32) };
    }

    /// The line under the list when verifying: progress, then the outcome.
    fn update_summary(&mut self) {
        let Some(v) = &mut self.verify else {
            return;
        };
        let total = self.entries.len();
        let count = |want: Verdict| self.entries.iter().filter(|e| e.verdict() == want).count();
        let pending = count(Verdict::Pending);
        let ok = count(Verdict::Ok);
        let (mut text, color) = if pending > 0 {
            (
                format!("Checked {} of {total} files...", total - pending),
                BLACK,
            )
        } else if ok == total {
            let text = match total {
                1 => "The file is OK".to_owned(),
                2 => "Both files are OK".to_owned(),
                _ => format!("All {total} files are OK"),
            };
            (text, GREEN)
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
                RED,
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
        if text != v.text || color != v.color {
            unsafe {
                SetWindowTextW(v.summary, wide(&text).as_ptr());
                InvalidateRect(v.summary, null(), 1);
            }
            v.text = text;
            v.color = color;
        }
    }

    fn save_plan(&self) -> Option<SavePlan> {
        let dir = sums::export_dir(&self.opened)?;
        let done: Vec<(&Path, &[u8])> = self
            .entries
            .iter()
            .filter_map(|e| {
                e.hashes[Algo::Sha256.index()]
                    .as_deref()
                    .map(|h| (e.path.as_path(), h))
            })
            .collect();
        Some(SavePlan {
            target: dir.join(sums::SUMS_FILE),
            skipped: self.entries.len() - done.len(),
            text: sums::format_sums(&dir, done),
            dir,
        })
    }
}

/// "Save SHA256SUMS": asks before replacing, writes, reports. Runs with the
/// state not borrowed, since message boxes re-enter the window procedure.
fn save_sums(hwnd: HWND) {
    let Some((plan, button)) = with_ui(|ui| ui.save_plan().map(|p| (p, ui.save))).flatten() else {
        return;
    };
    let message = |text: &str, flags: MESSAGEBOX_STYLE| unsafe {
        MessageBoxW(hwnd, wide(text).as_ptr(), wide("Checksum").as_ptr(), flags)
    };
    if plan.target.exists() {
        let question = format!(
            "{} already exists in {}.\n\nReplace it?",
            sums::SUMS_FILE,
            plan.dir.display()
        );
        if message(&question, MB_YESNO | MB_ICONQUESTION) != IDYES {
            return;
        }
    }
    match std::fs::write(&plan.target, &plan.text) {
        Err(e) => {
            message(
                &format!("Couldn't save {}:\n\n{e}", plan.target.display()),
                MB_OK | MB_ICONERROR,
            );
        }
        Ok(()) => {
            unsafe {
                SetWindowTextW(button, wide("Saved").as_ptr());
                SetTimer(hwnd, TIMER_SAVED, 2000, None);
            }
            if plan.skipped > 0 {
                let files = if plan.skipped == 1 { "file" } else { "files" };
                let text = format!(
                    "Saved {}, without {} {files} that couldn't be read.",
                    plan.target.display(),
                    plan.skipped
                );
                message(&text, MB_OK | MB_ICONWARNING);
            }
        }
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 { one } else { many }.to_owned()
}

/// Runs `f` on the UI state. Returns `None` if there is none yet, or if it is
/// already borrowed (a message re-entered the window procedure).
fn with_ui<R>(f: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    UI.with(|u| u.try_borrow_mut().ok()?.as_mut().map(f))
}

/// Updates entry `id`, then refreshes it on screen and the button.
fn update_entry(id: usize, f: impl FnOnce(&mut Entry)) {
    with_ui(|ui| {
        if let Some(e) = ui.entries.get_mut(id) {
            f(e);
            ui.render(id);
            ui.update_save();
        }
    });
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_APP_ADD => {
                let paths = *Box::from_raw(lparam as *mut Vec<OsString>);
                with_ui(|ui| ui.add_paths(paths.into_iter().map(PathBuf::from).collect()));
                0
            }
            WM_APP_COLLECTED => {
                with_ui(|ui| {
                    ui.collected = true;
                    ui.update_save();
                });
                0
            }
            WM_APP_META => {
                let meta = *Box::from_raw(lparam as *mut Meta);
                update_entry(wparam, |e| match meta {
                    Meta::Size(s) => e.size = Some(s),
                    Meta::Missing => e.stage = Stage::Missing,
                    Meta::Unreadable => e.stage = Stage::MetaFailed,
                });
                0
            }
            WM_APP_LOADING => {
                update_entry(wparam, |e| e.stage = Stage::Loading);
                0
            }
            WM_APP_HASH => {
                let (algo, digest) = *Box::from_raw(lparam as *mut (Algo, Vec<u8>));
                update_entry(wparam, |e| {
                    e.hashes[algo.index()] = Some(digest);
                    if e.algos.iter().all(|a| e.hashes[a.index()].is_some()) {
                        e.stage = Stage::Done;
                    }
                });
                0
            }
            WM_APP_READ_FAILED => {
                update_entry(wparam, |e| e.stage = Stage::ReadFailed);
                0
            }
            WM_CLIPBOARDUPDATE => {
                if let Some(text) = read_clipboard(hwnd) {
                    with_ui(|ui| {
                        ui.clipboard = format::parse_hex(&text);
                        ui.rerender_all();
                    });
                }
                0
            }
            WM_COMMAND => {
                if wparam & 0xFFFF == ID_SAVE && (wparam >> 16) as u32 == BN_CLICKED {
                    save_sums(hwnd);
                }
                0
            }
            WM_TIMER if wparam == TIMER_SAVED => {
                KillTimer(hwnd, TIMER_SAVED);
                with_ui(|ui| SetWindowTextW(ui.save, wide(SAVE_LABEL).as_ptr()));
                0
            }
            WM_NOTIFY => {
                let hdr = &*(lparam as *const NMHDR);
                let from_list =
                    with_ui(|ui| matches!(ui.view, View::List { lv, .. } if lv == hdr.hwndFrom))
                        .unwrap_or(false);
                if !from_list {
                    return DefWindowProcW(hwnd, msg, wparam, lparam);
                }
                match hdr.code {
                    NM_CUSTOMDRAW => {
                        let cd = &mut *(lparam as *mut NMLVCUSTOMDRAW);
                        let stage = cd.nmcd.dwDrawStage;
                        if stage == CDDS_PREPAINT {
                            CDRF_NOTIFYITEMDRAW as LRESULT
                        } else if stage == CDDS_ITEMPREPAINT {
                            CDRF_NOTIFYSUBITEMDRAW as LRESULT
                        } else if stage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM) {
                            let id = cd.nmcd.lItemlParam as usize;
                            let col = cd.iSubItem as usize;
                            cd.clrText = with_ui(|ui| ui.cell_color(id, col))
                                .flatten()
                                .unwrap_or_else(|| GetSysColor(COLOR_WINDOWTEXT));
                            CDRF_NEWFONT as LRESULT
                        } else {
                            CDRF_DODEFAULT as LRESULT
                        }
                    }
                    NM_DBLCLK => {
                        let act = &*(lparam as *const NMITEMACTIVATE);
                        let text = with_ui(|ui| {
                            let View::List { order, .. } = &ui.view else {
                                return None;
                            };
                            let id = *order.get(usize::try_from(act.iItem).ok()?)?;
                            ui.cell_text(id, usize::try_from(act.iSubItem).ok()?)
                        })
                        .flatten();
                        if let Some(text) = text {
                            write_clipboard(hwnd, &text);
                        }
                        0
                    }
                    _ => DefWindowProcW(hwnd, msg, wparam, lparam),
                }
            }
            WM_CTLCOLORSTATIC => {
                let hdc = wparam as HDC;
                let color = with_ui(|ui| {
                    if let Some(v) = &ui.verify
                        && v.summary == lparam as HWND
                    {
                        return Some(v.color);
                    }
                    match &ui.view {
                        View::Single { values, colors, .. } => values
                            .iter()
                            .position(|&v| v == lparam as HWND)
                            .and_then(|i| colors[i]),
                        View::List { .. } => None,
                    }
                })
                .flatten();
                SetTextColor(hdc, color.unwrap_or_else(|| GetSysColor(COLOR_BTNTEXT)));
                SetBkColor(hdc, GetSysColor(COLOR_BTNFACE));
                GetSysColorBrush(COLOR_BTNFACE) as LRESULT
            }
            WM_SIZE => {
                with_ui(|ui| layout(ui));
                0
            }
            WM_DPICHANGED => {
                let suggested = &*(lparam as *const RECT);
                with_ui(|ui| {
                    ui.dpi = (wparam & 0xFFFF) as u32;
                    apply_dpi(ui);
                });
                SetWindowPos(
                    hwnd,
                    null_mut(),
                    suggested.left,
                    suggested.top,
                    suggested.right - suggested.left,
                    suggested.bottom - suggested.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                0
            }
            WM_DESTROY => {
                RemoveClipboardFormatListener(hwnd);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}
