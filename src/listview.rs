//! Thin wrappers over the Win32 list-view control (report view) used by the
//! several-files window.

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn init_common_controls() {
    let icc = INITCOMMONCONTROLSEX {
        dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES,
    };
    unsafe { InitCommonControlsEx(&icc) };
}

pub fn create(parent: HWND, hinst: HINSTANCE) -> HWND {
    unsafe {
        let lv = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            WC_LISTVIEWW,
            null_mut(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER,
            0,
            0,
            0,
            0,
            parent,
            null_mut(),
            hinst,
            null_mut(),
        );
        let ex = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP;
        SendMessageW(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, ex as WPARAM, ex as LPARAM);
        lv
    }
}

pub fn add_column(lv: HWND, index: usize, title: &str, width: i32, right_aligned: bool) {
    let mut text = wide(title);
    let col = LVCOLUMNW {
        mask: LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM | LVCF_FMT,
        fmt: if right_aligned {
            LVCFMT_RIGHT
        } else {
            LVCFMT_LEFT
        },
        cx: width,
        pszText: text.as_mut_ptr(),
        cchTextMax: 0,
        iSubItem: index as i32,
        iImage: 0,
        iOrder: 0,
        cxMin: 0,
        cxDefault: 0,
        cxIdeal: 0,
    };
    unsafe { SendMessageW(lv, LVM_INSERTCOLUMNW, index, &col as *const _ as LPARAM) };
}

pub fn set_column_width(lv: HWND, index: usize, width: i32) {
    unsafe { SendMessageW(lv, LVM_SETCOLUMNWIDTH, index, width as LPARAM) };
}

fn item(row: usize, col: usize, text: &mut [u16]) -> LVITEMW {
    let mut it: LVITEMW = unsafe { std::mem::zeroed() };
    it.mask = LVIF_TEXT;
    it.iItem = row as i32;
    it.iSubItem = col as i32;
    it.pszText = text.as_mut_ptr();
    it
}

/// Inserts a row at `row` whose first column is `text`, tagged with `id`.
pub fn insert_row(lv: HWND, row: usize, id: usize, text: &[u16]) {
    let mut text: Vec<u16> = text.iter().copied().chain([0]).collect();
    let mut it = item(row, 0, &mut text);
    it.mask |= LVIF_PARAM;
    it.lParam = id as LPARAM;
    unsafe { SendMessageW(lv, LVM_INSERTITEMW, 0, &it as *const _ as LPARAM) };
}

pub fn set_text(lv: HWND, row: usize, col: usize, text: &[u16]) {
    let mut text: Vec<u16> = text.iter().copied().chain([0]).collect();
    let it = item(row, col, &mut text);
    unsafe { SendMessageW(lv, LVM_SETITEMTEXTW, row, &it as *const _ as LPARAM) };
}

pub fn redraw(lv: HWND) {
    unsafe { windows_sys::Win32::Graphics::Gdi::InvalidateRect(lv, std::ptr::null(), 0) };
}
