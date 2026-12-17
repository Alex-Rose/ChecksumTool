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
//! What to show comes from `checksum_core::session`; this module only draws
//! it. Plain Win32 (no UI framework), so the window is up as soon as the
//! process starts. The single-file layout, font, texts and colours follow the
//! WinForms original.

use std::cell::RefCell;
use std::ffi::OsString;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use checksum_core::format::Grouping;
use checksum_core::hashing::Algo;
use checksum_core::session::{
    self, Cell, ColumnKind, Event, Field, Insert, Opening, Session, Tone,
};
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

use crate::collect::{self, Role};
use crate::listview;

const CF_UNICODETEXT: u32 = 13;
const SS_LEFTNOWORDWRAP: u32 = 0x0C;
const SS_NOPREFIX: u32 = 0x80;
const SS_NOTIFY: u32 = 0x100;
const SS_CENTERIMAGE: u32 = 0x200;

// Messages to the window. Payloads are boxed; `post` reclaims them if the
// window is gone.
const WM_APP_ADD: u32 = WM_APP + 1; // lParam: Box<Vec<OsString>>, paths from another process
const WM_APP_COLLECTED: u32 = WM_APP + 2; // no more paths will arrive
const WM_APP_EVENT: u32 = WM_APP + 3; // lParam: Box<Event>, from the hashing thread

const ID_SAVE: usize = 100;
const TIMER_SAVED: usize = 1;

// .NET's Color.Black, Color.Green and Color.Red, as COLORREF (0x00BBGGRR).
const BLACK: COLORREF = 0x000000;
const GREEN: COLORREF = 0x008000;
const RED: COLORREF = 0x0000FF;

fn color(tone: Tone) -> COLORREF {
    match tone {
        Tone::Neutral => BLACK,
        Tone::Match => GREEN,
        Tone::Mismatch => RED,
    }
}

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

const SLOTS: usize = 6;

/// The single-file view's rows: (value, caption x, row y). MD5 sits at the
/// bottom, as on the form.
const ROWS: [(Field, i32, i32); SLOTS] = [
    (Field::Name, 12, 9),
    (Field::Size, 12, 22),
    (Field::Digest(Algo::Md5), 11, 74),
    (Field::Digest(Algo::Sha1), 12, 35),
    (Field::Digest(Algo::Sha256), 12, 48),
    (Field::Digest(Algo::Sha512), 11, 61),
];

enum View {
    Single {
        captions: [HWND; SLOTS],
        values: [HWND; SLOTS],
        colors: [Option<COLORREF>; SLOTS],
    },
    List {
        lv: HWND,
        columns: usize,
    },
}

/// Verifying a checksum list: a summary line takes the button's place.
struct Summary {
    hwnd: HWND,
    shown: Cell,
}

struct Ui {
    hwnd: HWND,
    hinst: HINSTANCE,
    dpi: u32,
    font: HFONT,
    view: View,
    save: HWND,
    summary: Option<Summary>,
    session: Session,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn scale(v: i32, dpi: u32) -> i32 {
    ((v as i64 * dpi as i64 + 48) / 96) as i32
}

/// Sizable, no minimize or maximize box, as the form was.
const STYLE: u32 = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_CLIPCHILDREN;

pub fn run() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let opening = Opening::from_args(&args);

    // Hand the paths to a window that's gathering a multi-select, if there is
    // one. A checksum list being verified gets a window of its own.
    let collector = match opening {
        Opening::Hash(_) if !args.is_empty() => match collect::join(&collect::pipe_name(), &args) {
            Role::Delivered => return,
            Role::Primary(c) => c,
        },
        _ => None,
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

        let title = wide(session::TITLE);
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

        let target = hwnd as usize;
        let mut session = Session::new(user_grouping(), move |event: Event| {
            post(target, WM_APP_EVENT, 0, Some(Box::new(event)))
        });
        session.set_collecting(collector.is_some());
        if let Some(text) = read_clipboard(hwnd) {
            session.set_clipboard(&text);
        }
        let inserts = session.open(opening);

        let save = CreateWindowExW(
            0,
            wide("BUTTON").as_ptr(),
            wide(session::SAVE_LABEL).as_ptr(),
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
        let summary = session.is_verifying().then(|| {
            ShowWindow(save, SW_HIDE);
            let hwnd = CreateWindowExW(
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
            Summary {
                hwnd,
                shown: Cell::default(),
            }
        });
        let mut ui = Ui {
            hwnd,
            hinst,
            dpi: GetDpiForWindow(hwnd).max(96),
            font: null_mut(),
            view: View::List {
                lv: null_mut(),
                columns: 0,
            },
            save,
            summary,
            session,
        };
        if ui.session.is_list() {
            ui.view = View::List {
                lv: listview::create(hwnd, hinst),
                columns: ui.session.columns().len(),
            };
        } else {
            create_single_view(&mut ui);
        }
        apply_dpi(&mut ui);
        resize_for_view(&ui);
        ui.insert_rows(&inserts);
        if !ui.session.is_list() {
            ui.render(0);
        }
        ui.update_status();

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
    for (i, (field, _, _)) in ROWS.iter().enumerate() {
        // SS_NOTIFY makes the labels take mouse clicks (otherwise they pass them to the
        // window), which turns on the static control's own copy-on-double-click: double-click
        // a digest to copy it, and the clipboard listener turns it green.
        let style = WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP | SS_NOTIFY;
        unsafe {
            captions[i] = CreateWindowExW(
                0,
                stat.as_ptr(),
                wide(field.caption()).as_ptr(),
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
                wide(field.placeholder()).as_ptr(),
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
        columns: ui.session.columns().len(),
    };
    unsafe {
        apply_dpi(ui);
        resize_for_view(ui);
    }
    let all: Vec<Insert> = (ui.session.rows().iter().enumerate())
        .map(|(row, &id)| Insert { row, id })
        .collect();
    ui.insert_rows(&all);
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
        let all: Vec<u16> = "0123456789ABCDEF".encode_utf16().collect();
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
        if let Some(s) = &ui.summary {
            SendMessageW(s.hwnd, WM_SETFONT, font as WPARAM, 0);
        }
        match &ui.view {
            View::Single {
                captions, values, ..
            } => {
                for (i, &(_, cap_x, y)) in ROWS.iter().enumerate() {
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
                for (i, col) in ui.session.columns().iter().enumerate() {
                    let width = match col.kind {
                        ColumnKind::Name => scale(220, dpi),
                        ColumnKind::Size | ColumnKind::Result => scale(110, dpi),
                        ColumnKind::Digest(digits) => digest_width(ui.hwnd, font, digits) + pad,
                    };
                    if have_columns {
                        listview::set_column_width(lv, i, width);
                    } else {
                        let right = col.kind == ColumnKind::Size;
                        listview::add_column(lv, i, &col.title, width, right);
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
        if let Some(s) = &ui.summary {
            MoveWindow(s.hwnd, m, by, (rc.right - 2 * m).max(0), bh, 1);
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
unsafe fn read_clipboard(hwnd: HWND) -> Option<String> {
    unsafe {
        if !open_clipboard(hwnd) {
            return None;
        }
        let mut text = String::new();
        let h = GetClipboardData(CF_UNICODETEXT);
        if !h.is_null() {
            let p = GlobalLock(h) as *const u16;
            if !p.is_null() {
                let max = GlobalSize(h) / 2;
                let all = std::slice::from_raw_parts(p, max);
                let len = all.iter().position(|&c| c == 0).unwrap_or(max);
                text = String::from_utf16_lossy(&all[..len]);
                GlobalUnlock(h);
            }
        }
        CloseClipboard();
        Some(text)
    }
}

/// Puts `text` on the clipboard (the list view's double-click; the labels of
/// the single-file view do this themselves).
unsafe fn write_clipboard(hwnd: HWND, text: &str) {
    unsafe {
        if !open_clipboard(hwnd) {
            return;
        }
        EmptyClipboard();
        let data = wide(text);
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

impl Ui {
    /// Adds rows to the list (no-op in the single-file view).
    fn insert_rows(&mut self, inserts: &[Insert]) {
        let View::List { lv, .. } = self.view else {
            return;
        };
        for &Insert { row, id } in inserts {
            listview::insert_row(lv, row, id, &self.session.cell(id, 0).text);
            self.render(id);
        }
    }

    /// Adds paths from another process, switching to the list if needed.
    fn add_paths(&mut self, paths: Vec<PathBuf>) {
        let inserts = self.session.add_paths(paths);
        if self.session.is_list() && matches!(self.view, View::Single { .. }) {
            unsafe { switch_to_list(self) };
        } else {
            self.insert_rows(&inserts);
        }
        self.update_status();
    }

    /// Shows entry `id` in the current view.
    fn render(&mut self, id: usize) {
        match &mut self.view {
            View::Single { values, colors, .. } => {
                if id != 0 {
                    return;
                }
                for (slot, (field, _, _)) in ROWS.iter().enumerate() {
                    let Some(cell) = self.session.field(*field) else {
                        continue;
                    };
                    colors[slot] = cell.tone.map(color);
                    unsafe {
                        SetWindowTextW(values[slot], wide(&cell.text).as_ptr());
                        InvalidateRect(values[slot], null(), 1);
                    }
                }
            }
            View::List { lv, columns } => {
                let Some(row) = self.session.row_of(id) else {
                    return;
                };
                for col in 1..*columns {
                    listview::set_text(*lv, row, col, &self.session.cell(id, col).text);
                }
            }
        }
    }

    /// Recolours every digest for a new clipboard.
    fn rerender_all(&mut self) {
        match self.view {
            View::Single { .. } => {
                if !self.session.is_empty() {
                    self.render(0);
                }
            }
            View::List { lv, .. } => listview::redraw(lv),
        }
    }

    /// The button works once every file is finished and none can still
    /// arrive. When verifying, updates the summary line instead.
    fn update_status(&mut self) {
        let Some(s) = &mut self.summary else {
            unsafe { EnableWindow(self.save, self.session.save_ready() as i32) };
            return;
        };
        let Some(cell) = self.session.summary() else {
            return;
        };
        if cell != s.shown {
            unsafe {
                SetWindowTextW(s.hwnd, wide(&cell.text).as_ptr());
                InvalidateRect(s.hwnd, null(), 1);
            }
            s.shown = cell;
        }
    }
}

/// "Save SHA256SUMS": asks before replacing, writes, reports. Runs with the
/// state not borrowed, since message boxes re-enter the window procedure.
fn save_sums(hwnd: HWND) {
    let Some((plan, button)) = with_ui(|ui| ui.session.save_plan().map(|p| (p, ui.save))).flatten()
    else {
        return;
    };
    let message = |text: &str, flags: MESSAGEBOX_STYLE| unsafe {
        MessageBoxW(
            hwnd,
            wide(text).as_ptr(),
            wide(session::TITLE).as_ptr(),
            flags,
        )
    };
    if plan.exists() && message(&plan.replace_question(), MB_YESNO | MB_ICONQUESTION) != IDYES {
        return;
    }
    match plan.write() {
        Err(error) => {
            message(&error, MB_OK | MB_ICONERROR);
        }
        Ok(warning) => {
            unsafe {
                SetWindowTextW(button, wide(session::SAVED_LABEL).as_ptr());
                SetTimer(hwnd, TIMER_SAVED, 2000, None);
            }
            if let Some(warning) = warning {
                message(&warning, MB_OK | MB_ICONWARNING);
            }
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
            WM_APP_ADD => {
                let paths = *Box::from_raw(lparam as *mut Vec<OsString>);
                with_ui(|ui| ui.add_paths(paths.into_iter().map(PathBuf::from).collect()));
                0
            }
            WM_APP_COLLECTED => {
                with_ui(|ui| {
                    ui.session.set_collecting(false);
                    ui.update_status();
                });
                0
            }
            WM_APP_EVENT => {
                let event = *Box::from_raw(lparam as *mut Event);
                with_ui(|ui| {
                    if let Some(id) = ui.session.apply(event) {
                        ui.render(id);
                        ui.update_status();
                    }
                });
                0
            }
            WM_CLIPBOARDUPDATE => {
                if let Some(text) = read_clipboard(hwnd) {
                    with_ui(|ui| {
                        if ui.session.set_clipboard(&text) {
                            ui.rerender_all();
                        }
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
                with_ui(|ui| SetWindowTextW(ui.save, wide(session::SAVE_LABEL).as_ptr()));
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
                            cd.clrText = with_ui(|ui| ui.session.tone(id, col))
                                .flatten()
                                .map_or_else(|| GetSysColor(COLOR_WINDOWTEXT), color);
                            CDRF_NEWFONT as LRESULT
                        } else {
                            CDRF_DODEFAULT as LRESULT
                        }
                    }
                    NM_DBLCLK => {
                        let act = &*(lparam as *const NMITEMACTIVATE);
                        let text = with_ui(|ui| {
                            let row = usize::try_from(act.iItem).ok()?;
                            let id = *ui.session.rows().get(row)?;
                            ui.session
                                .copy_text(id, usize::try_from(act.iSubItem).ok()?)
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
                    if let Some(s) = &ui.summary
                        && s.hwnd == lparam as HWND
                    {
                        return s.shown.tone.map(color);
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
