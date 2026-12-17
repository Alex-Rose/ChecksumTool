//! "Checksum" window: launched from Explorer's context menu with a file path,
//! it shows the file's name, size, MD5, SHA-1, SHA-256 and SHA-512. Each digest
//! turns green when the clipboard holds the same hash (as hex) and red when it
//! doesn't, and is rechecked whenever the clipboard changes.
//!
//! Plain Win32 (no UI framework), so the window is up as soon as the process
//! starts. Layout, font, texts and colours follow the WinForms original.

#![windows_subsystem = "windows"]
// The executable is named ChecksumTool, which isn't snake case.
#![allow(non_snake_case)]

use std::cell::RefCell;
use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use checksum_tool::format::{self, Grouping};
use checksum_tool::hashing::{self, Algo};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Globalization::{GetLocaleInfoEx, LOCALE_SGROUPING, LOCALE_STHOUSAND};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::DataExchange::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CF_UNICODETEXT: u32 = 13;
const SS_LEFTNOWORDWRAP: u32 = 0x0C;
const SS_NOPREFIX: u32 = 0x80;
const SS_NOTIFY: u32 = 0x100;

// Messages from the background thread.
const WM_APP_INFO: u32 = WM_APP + 1; // lParam: Box<Info>
const WM_APP_LOADING: u32 = WM_APP + 2;
const WM_APP_HASH: u32 = WM_APP + 3; // wParam: Algo index, lParam: Box<Vec<u8>>
const WM_APP_READ_FAILED: u32 = WM_APP + 4;

// .NET's Color.Black, Color.Green and Color.Red, as COLORREF (0x00BBGGRR).
const BLACK: COLORREF = 0x000000;
const GREEN: COLORREF = 0x008000;
const RED: COLORREF = 0x0000FF;

const CANT_READ: &str = "Can't read file";

/// WinForms client size and control positions, in 96-DPI pixels.
const CLIENT: (i32, i32) = (640, 151);
/// Space right of the longest digest, matching the captions' left margin.
const RIGHT_MARGIN: i32 = 12;
const VALUE_X: i32 = 121;
const ROW_H: i32 = 13;
const CAPTION_W: i32 = 105;
const VALUE_W: i32 = 1400;

/// The value labels: file name, file size, then one per digest in `Algo::ALL` order.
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

struct Info {
    name: Vec<u16>,
    size: Vec<u16>,
}

struct Ui {
    hwnd: HWND,
    dpi: u32,
    font: HFONT,
    captions: [HWND; SLOTS],
    values: [HWND; SLOTS],
    /// Text colour per value label; `None` is the system's control text colour.
    colors: [Option<COLORREF>; SLOTS],
    hashes: [Option<Vec<u8>>; 4],
    /// The clipboard's text as bytes (empty if it isn't an even-length hex string).
    clipboard: Vec<u8>,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn with_nul(s: &[u16]) -> Vec<u16> {
    s.iter().copied().chain([0]).collect()
}

fn scale(v: i32, dpi: u32) -> i32 {
    ((v as i64 * dpi as i64 + 48) / 96) as i32
}

fn main() {
    // Like `args[0]` in the C# app: the first argument, if any.
    let file = std::env::args_os().nth(1);

    unsafe {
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

        // Sizable, no minimize or maximize box, as the form was.
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_CLIPCHILDREN;
        let title = wide("Checksum");
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            style,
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

        let dpi = GetDpiForWindow(hwnd).max(96);
        let mut ui = Ui {
            hwnd,
            dpi,
            font: null_mut(),
            captions: [null_mut(); SLOTS],
            values: [null_mut(); SLOTS],
            colors: [None; SLOTS],
            hashes: [None, None, None, None],
            clipboard: Vec::new(),
        };
        let stat = wide("STATIC");
        for (i, (caption, _, _, initial)) in ROWS.iter().enumerate() {
            // SS_NOTIFY makes the labels take mouse clicks (otherwise they pass them to the
            // window), which turns on the static control's own copy-on-double-click: double-click
            // a digest to copy it, and the clipboard listener turns it green.
            let child_style = WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP | SS_NOTIFY;
            ui.captions[i] = CreateWindowExW(
                0,
                stat.as_ptr(),
                wide(caption).as_ptr(),
                child_style,
                0,
                0,
                0,
                0,
                hwnd,
                null_mut(),
                hinst,
                null(),
            );
            // SS_NOPREFIX: a file name with "&" shows the "&" (WinForms hid it as a mnemonic).
            ui.values[i] = CreateWindowExW(
                0,
                stat.as_ptr(),
                wide(initial).as_ptr(),
                child_style | SS_NOPREFIX,
                0,
                0,
                0,
                0,
                hwnd,
                null_mut(),
                hinst,
                null(),
            );
        }
        apply_dpi(&mut ui);

        let mut rc = RECT {
            left: 0,
            top: 0,
            right: client_width(&ui),
            bottom: scale(CLIENT.1, dpi),
        };
        AdjustWindowRectExForDpi(&mut rc, style, 0, 0, dpi);
        SetWindowPos(
            hwnd,
            null_mut(),
            0,
            0,
            rc.right - rc.left,
            rc.bottom - rc.top,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );

        if let Some(text) = read_clipboard(hwnd) {
            ui.clipboard = format::parse_hex(&text);
        }
        UI.with(|u| *u.borrow_mut() = Some(ui));
        AddClipboardFormatListener(hwnd);

        ShowWindow(hwnd, SW_SHOWDEFAULT);

        let target = hwnd as usize;
        let grouping = user_grouping();
        std::thread::spawn(move || background(target, file, grouping));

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

/// Client width that shows a whole SHA-512 (128 hex digits) in the label font.
/// Digits differ in width, so this measures 128 digits using each of the 16
/// equally often (a real digest lands within a few pixels of that) and adds
/// two of the widest digit as slack. Never narrower than the original 640 px.
fn client_width(ui: &Ui) -> i32 {
    let (typical, widest) = unsafe {
        let hdc = GetDC(ui.hwnd);
        let old = SelectObject(hdc, ui.font as HGDIOBJ);
        let extent = |text: &[u16]| {
            let mut size = SIZE { cx: 0, cy: 0 };
            GetTextExtentPoint32W(hdc, text.as_ptr(), text.len() as i32, &mut size);
            size.cx
        };
        let digits: Vec<u16> = "0123456789ABCDEF".encode_utf16().collect();
        let typical = extent(&digits.repeat(8));
        let widest = digits.iter().map(|c| extent(std::slice::from_ref(c))).max().unwrap_or(0);
        SelectObject(hdc, old);
        ReleaseDC(ui.hwnd, hdc);
        (typical, widest)
    };
    let dpi = ui.dpi;
    (scale(VALUE_X, dpi) + typical + 2 * widest + scale(RIGHT_MARGIN, dpi)).max(scale(CLIENT.0, dpi))
}

/// Font and positions for the window's current DPI.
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
        for (i, &(_, cap_x, y, _)) in ROWS.iter().enumerate() {
            let (y, h) = (scale(y, dpi), scale(ROW_H, dpi));
            MoveWindow(
                ui.captions[i],
                scale(cap_x, dpi),
                y,
                scale(CAPTION_W, dpi),
                h,
                0,
            );
            MoveWindow(
                ui.values[i],
                scale(VALUE_X, dpi),
                y,
                scale(VALUE_W, dpi),
                h,
                0,
            );
            SendMessageW(ui.captions[i], WM_SETFONT, font as WPARAM, 0);
            SendMessageW(ui.values[i], WM_SETFONT, font as WPARAM, 0);
        }
        if !ui.font.is_null() {
            DeleteObject(ui.font as HGDIOBJ);
        }
        ui.font = font;
        InvalidateRect(ui.hwnd, null(), 1);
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

/// Clipboard text, or `None` if the clipboard stayed locked by another program.
/// No text on the clipboard reads as an empty string, as `Clipboard.GetText()` did.
unsafe fn read_clipboard(hwnd: HWND) -> Option<Vec<u16>> {
    unsafe {
        let mut opened = false;
        for _ in 0..10 {
            if OpenClipboard(hwnd) != 0 {
                opened = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if !opened {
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

/// Posts a message with an optional boxed payload to the window, reclaiming the
/// payload if the window is gone.
fn post<T>(hwnd: usize, msg: u32, wparam: usize, payload: Option<Box<T>>) {
    let ptr = payload.map_or(null_mut(), Box::into_raw);
    let ok = unsafe { PostMessageW(hwnd as HWND, msg, wparam, ptr as LPARAM) } != 0;
    if !ok && !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr) });
    }
}

/// Reads the file's name and size, then hashes it, reporting each step to the window.
fn background(hwnd: usize, file: Option<OsString>, grouping: Grouping) {
    let path = file.filter(|f| !f.is_empty()).map(PathBuf::from);
    let meta = path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .filter(|m| m.is_file());

    let (Some(path), Some(meta)) = (path, meta) else {
        let cant: Vec<u16> = CANT_READ.encode_utf16().collect();
        post(
            hwnd,
            WM_APP_INFO,
            0,
            Some(Box::new(Info {
                name: cant.clone(),
                size: cant,
            })),
        );
        return;
    };
    let full: Vec<u16> = path.as_os_str().encode_wide().collect();
    let info = Info {
        name: format::file_name(&full).to_vec(),
        size: format::format_size(meta.len(), &grouping)
            .encode_utf16()
            .collect(),
    };
    post(hwnd, WM_APP_INFO, 0, Some(Box::new(info)));
    post::<()>(hwnd, WM_APP_LOADING, 0, None);

    let result = hashing::open_shared(&path).and_then(|f| {
        hashing::hash_all(f, |algo, digest| {
            post(hwnd, WM_APP_HASH, algo.index(), Some(Box::new(digest)))
        })
    });
    if result.is_err() {
        post::<()>(hwnd, WM_APP_READ_FAILED, 0, None);
    }
}

impl Ui {
    fn set(&mut self, slot: usize, text: &[u16], color: Option<COLORREF>) {
        self.colors[slot] = color;
        unsafe {
            SetWindowTextW(self.values[slot], with_nul(text).as_ptr());
            InvalidateRect(self.values[slot], null(), 1);
        }
    }

    /// Shows a digest, green if the clipboard holds it, red otherwise.
    fn show_hash(&mut self, algo: Algo) {
        if let Some(h) = &self.hashes[algo.index()] {
            let color = if *h == self.clipboard { GREEN } else { RED };
            let text: Vec<u16> = format::hex_upper(h).encode_utf16().collect();
            self.set(hash_slot(algo), &text, Some(color));
        }
    }
}

/// Runs `f` on the UI state. Returns `None` if there is none yet, or if it is
/// already borrowed (a message re-entered the window procedure).
fn with_ui<R>(f: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    UI.with(|u| u.try_borrow_mut().ok()?.as_mut().map(f))
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_APP_INFO => {
                let info = Box::from_raw(lparam as *mut Info);
                with_ui(|ui| {
                    ui.set(SLOT_NAME, &info.name, None);
                    ui.set(SLOT_SIZE, &info.size, None);
                });
                0
            }
            WM_APP_LOADING => {
                let loading: Vec<u16> = "Loading...".encode_utf16().collect();
                with_ui(|ui| {
                    for a in Algo::ALL {
                        ui.set(hash_slot(a), &loading, Some(BLACK));
                    }
                });
                0
            }
            WM_APP_HASH => {
                let digest = *Box::from_raw(lparam as *mut Vec<u8>);
                let algo = Algo::ALL[wparam];
                with_ui(|ui| {
                    ui.hashes[algo.index()] = Some(digest);
                    ui.show_hash(algo);
                });
                0
            }
            WM_APP_READ_FAILED => {
                let cant: Vec<u16> = CANT_READ.encode_utf16().collect();
                with_ui(|ui| {
                    for a in Algo::ALL {
                        if ui.hashes[a.index()].is_none() {
                            ui.set(hash_slot(a), &cant, Some(BLACK));
                        }
                    }
                });
                0
            }
            WM_CLIPBOARDUPDATE => {
                if let Some(text) = read_clipboard(hwnd) {
                    with_ui(|ui| {
                        ui.clipboard = format::parse_hex(&text);
                        for a in Algo::ALL {
                            ui.show_hash(a);
                        }
                    });
                }
                0
            }
            WM_CTLCOLORSTATIC => {
                let hdc = wparam as HDC;
                let color = with_ui(|ui| {
                    ui.values
                        .iter()
                        .position(|&v| v == lparam as HWND)
                        .and_then(|i| ui.colors[i])
                })
                .flatten();
                SetTextColor(hdc, color.unwrap_or_else(|| GetSysColor(COLOR_BTNTEXT)));
                SetBkColor(hdc, GetSysColor(COLOR_BTNFACE));
                GetSysColorBrush(COLOR_BTNFACE) as LRESULT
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
