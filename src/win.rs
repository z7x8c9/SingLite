use crate::config::data_dir;
use crate::icon::{PadlockVariant, render_padlock_rgba};
use crate::parser::decode_qr_luma;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT,
    POINT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateBitmap, CreateCompatibleBitmap,
    CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SRCCOPY, SelectObject,
};
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, GetCurrentThreadId, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
    OFN_NODEREFERENCELINKS, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    MOD_NOREPEAT, RegisterHotKey, UnregisterHotKey,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DispatchMessageW, EnumThreadWindows, FindWindowW, GCLP_HICON,
    GCLP_HICONSM, GetCursorPos, GetMessageW, GetSystemMetrics, GetWindowTextLengthW, HICON,
    ICON_BIG, ICON_SMALL, ICONINFO, IsWindowVisible, IsZoomed, MF_CHECKED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SM_CXICON, SM_CXSMICON, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE, SendMessageW,
    SetClassLongPtrW, SetForegroundWindow, ShowWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP, WM_COMMAND,
    WM_DESTROY, WM_HOTKEY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WM_SETICON, WNDCLASSW,
};

const INTERNET_SETTINGS_KEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const PROXY_BACKUP_FILE: &str = "proxy_backup.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatus {
    Disconnected,
    Connecting,
    Connected,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ProxyBackup {
    enable: u32,
    server: String,
    override_list: String,
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub struct InstanceGuard(HANDLE);

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn acquire_single_instance() -> Option<InstanceGuard> {
    let name = to_wide("Local\\SingLiteDaemonMutex");
    unsafe {
        let handle = CreateMutexW(null(), 1, name.as_ptr());
        if handle.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            return None;
        }
        Some(InstanceGuard(handle))
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn focus_ui_window() -> bool {
    for title_str in ["SingLite — VPN клиент", "SingLite — Custom"] {
        let title = to_wide(title_str);
        unsafe {
            let hwnd = FindWindowW(null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
                return true;
            }
        }
    }
    false
}

unsafe extern "system" fn enum_thread_wnd_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
    if unsafe { IsWindowVisible(hwnd) != 0 && GetWindowTextLengthW(hwnd) > 0 } {
        let out = lparam as *mut HWND;
        if !out.is_null() {
            unsafe { *out = hwnd };
        }
        return 0;
    }
    1
}

fn find_ui_hwnd(title_fallback: &str) -> HWND {
    let mut found: HWND = null_mut();
    unsafe {
        EnumThreadWindows(
            GetCurrentThreadId(),
            Some(enum_thread_wnd_cb),
            &mut found as *mut HWND as LPARAM,
        );
    }
    if !found.is_null() {
        return found;
    }
    let title = to_wide(title_fallback);
    unsafe { FindWindowW(null(), title.as_ptr()) }
}

pub fn apply_padlock_window_icon_variant(title_str: &str, variant: PadlockVariant) {
    thread_local! {
        static HICONS: std::cell::RefCell<[Option<(isize, isize)>; 4]> = const { std::cell::RefCell::new([None; 4]) };
    }
    let idx = match variant {
        PadlockVariant::Open => 0,
        PadlockVariant::Connecting => 1,
        PadlockVariant::Closed => 2,
        PadlockVariant::Failed => 3,
    };
    let (hbig, hsmall) = HICONS.with(|cell| {
        let mut arr = cell.borrow_mut();
        if let Some((b, s)) = arr[idx] {
            (b as HICON, s as HICON)
        } else {
            let big_sz = unsafe { GetSystemMetrics(SM_CXICON) }.max(32);
            let small_sz = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
            let b = create_padlock_hicon_sized(variant, big_sz);
            let s = create_padlock_hicon_sized(variant, small_sz);
            arr[idx] = Some((b as isize, s as isize));
            (b, s)
        }
    });
    let hwnd = find_ui_hwnd(title_str);
    if !hwnd.is_null() && !hbig.is_null() && !hsmall.is_null() {
        unsafe {
            SetClassLongPtrW(hwnd, GCLP_HICON, hbig as isize);
            SetClassLongPtrW(hwnd, GCLP_HICONSM, hsmall as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, hbig as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, hsmall as isize);
        }
    }
}

pub fn apply_window_rounding(title_fallback: &str) {
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: HWND,
            dw_attribute: u32,
            pv_attribute: *const std::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    let hwnd = find_ui_hwnd(title_fallback);
    if !hwnd.is_null() {
        let pref: u32 = 2; // DWMWCP_ROUND
        unsafe {
            let _ = DwmSetWindowAttribute(hwnd, 33, &pref as *const u32 as *const _, 4);
        }
    }
}

pub fn minimize_window(title_fallback: &str) {
    let hwnd = find_ui_hwnd(title_fallback);
    if !hwnd.is_null() {
        unsafe {
            ShowWindow(hwnd, SW_MINIMIZE);
        }
    }
}

pub fn toggle_window_maximize(title_fallback: &str) -> bool {
    let hwnd = find_ui_hwnd(title_fallback);
    if hwnd.is_null() {
        return false;
    }
    unsafe {
        let zoomed = IsZoomed(hwnd) != 0;
        ShowWindow(hwnd, if zoomed { SW_RESTORE } else { SW_MAXIMIZE });
        !zoomed
    }
}

fn open_file_dialog(filter_str: &str, title_str: &str) -> Option<PathBuf> {
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    let mut file_buf = vec![0u16; 1024];
    let filter = to_wide(filter_str);
    let title = to_wide(title_str);
    unsafe {
        // Initialize STA cleanly so GetOpenFileNameW works off the Slint UI thread without spinning winit's loop.
        let hr = CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        let _com = ComGuard(hr >= 0);
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_NOCHANGEDIR
            | OFN_DONTADDTORECENT
            | OFN_NODEREFERENCELINKS;
        if GetOpenFileNameW(&mut ofn) != 0 {
            let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
            let path = String::from_utf16_lossy(&file_buf[..len]);
            if !path.is_empty() {
                return Some(PathBuf::from(path));
            }
        }
    }
    None
}

pub fn open_config_file_dialog() -> Option<PathBuf> {
    open_file_dialog(
        "Configs / WireGuard (*.json;*.txt;*.conf)\0*.json;*.txt;*.conf\0All Files (*.*)\0*.*\0",
        "Выберите файл конфигурации",
    )
}

pub fn open_exe_file_dialog() -> Option<PathBuf> {
    open_file_dialog(
        "Applications (*.exe)\0*.exe\0All Files (*.*)\0*.*\0",
        "Выберите программу (.exe)",
    )
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("exe path error: {e}"))?;
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = to_wide("--updated --show-ui");
    let res = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            null(),
            1,
        )
    };
    if (res as usize) <= 32 {
        Err("Не удалось запросить права администратора (UAC отменён)".to_string())
    } else {
        Ok(())
    }
}

pub fn process_memory_mb(pid: u32) -> Option<f64> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ok = GetProcessMemoryInfo(handle, &mut counters, counters.cb);
        CloseHandle(handle);
        if ok != 0 {
            Some(counters.WorkingSetSize as f64 / (1024.0 * 1024.0))
        } else {
            None
        }
    }
}

fn backup_path() -> PathBuf {
    data_dir().join(PROXY_BACKUP_FILE)
}

fn reg_read_dword(key: HKEY, name: &str) -> u32 {
    let wname = to_wide(name);
    let mut val = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let mut kind = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            &mut val as *mut u32 as *mut u8,
            &mut size,
        )
    };
    if rc == 0 && kind == REG_DWORD { val } else { 0 }
}

fn reg_read_string(key: HKEY, name: &str) -> String {
    let wname = to_wide(name);
    let mut size = 0u32;
    let mut kind = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            null_mut(),
            &mut size,
        )
    };
    if rc != 0 || size == 0 || kind != REG_SZ {
        return String::new();
    }
    let mut buf = vec![0u16; (size as usize / 2) + 1];
    let rc2 = unsafe {
        RegQueryValueExW(
            key,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        )
    };
    if rc2 != 0 {
        return String::new();
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn reg_write_dword(key: HKEY, name: &str, val: u32) -> Result<(), String> {
    let wname = to_wide(name);
    let rc = unsafe {
        RegSetValueExW(
            key,
            wname.as_ptr(),
            0,
            REG_DWORD,
            &val as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("RegSetValueExW({name}) failed: {rc}"))
    }
}

fn reg_write_string(key: HKEY, name: &str, val: &str) -> Result<(), String> {
    let wname = to_wide(name);
    let wval = to_wide(val);
    let bytes = (wval.len() * 2) as u32;
    let rc = unsafe {
        RegSetValueExW(
            key,
            wname.as_ptr(),
            0,
            REG_SZ,
            wval.as_ptr() as *const u8,
            bytes,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("RegSetValueExW({name}) failed: {rc}"))
    }
}

fn refresh_wininet() {
    unsafe {
        InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
        InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null(), 0);
    }
}

pub fn enable_system_proxy(port: u16) -> Result<(), String> {
    let wsub = to_wide(INTERNET_SETTINGS_KEY);
    let mut key: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wsub.as_ptr(), 0, KEY_READ | KEY_WRITE, &mut key) };
    if rc != 0 {
        return Err(format!("Не удалось открыть настройки прокси в реестре: {rc}"));
    }

    let backup_file = backup_path();
    if !backup_file.exists() {
        let backup = ProxyBackup {
            enable: reg_read_dword(key, "ProxyEnable"),
            server: reg_read_string(key, "ProxyServer"),
            override_list: reg_read_string(key, "ProxyOverride"),
        };
        if let Ok(json) = serde_json::to_string(&backup) {
            let _ = fs::create_dir_all(data_dir());
            let _ = fs::write(&backup_file, json);
        }
    }

    let server = format!("127.0.0.1:{port}");
    let bypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    let res = reg_write_dword(key, "ProxyEnable", 1)
        .and_then(|_| reg_write_string(key, "ProxyServer", &server))
        .and_then(|_| reg_write_string(key, "ProxyOverride", bypass));

    unsafe {
        RegCloseKey(key);
    }
    refresh_wininet();
    res
}

pub fn disable_system_proxy() {
    let backup_file = backup_path();
    let backup = fs::read_to_string(&backup_file)
        .ok()
        .and_then(|s| serde_json::from_str::<ProxyBackup>(&s).ok());

    let wsub = to_wide(INTERNET_SETTINGS_KEY);
    let mut key: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wsub.as_ptr(), 0, KEY_WRITE, &mut key) };
    if rc == 0 {
        if let Some(b) = backup {
            let _ = reg_write_dword(key, "ProxyEnable", b.enable);
            let _ = reg_write_string(key, "ProxyServer", &b.server);
            let _ = reg_write_string(key, "ProxyOverride", &b.override_list);
        } else {
            let _ = reg_write_dword(key, "ProxyEnable", 0);
        }
        unsafe {
            RegCloseKey(key);
        }
        refresh_wininet();
    }
    let _ = fs::remove_file(backup_file);
}

pub fn restore_stale_proxy_if_needed() {
    if backup_path().exists() {
        disable_system_proxy();
    }
}

pub fn set_autostart(enabled: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("exe path error: {e}"))?;
    let cmd_str = format!("\"{}\" --minimized", exe.to_string_lossy());
    let elevated = is_elevated();

    // Always clean/sync Run registry entry; if elevated, prefer Task Scheduler with HIGHEST so TUN autostart needs no UAC prompt.
    let wsub = to_wide(RUN_KEY);
    let mut key: HKEY = null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wsub.as_ptr(),
            0,
            null_mut(),
            0,
            KEY_WRITE,
            null(),
            &mut key,
            null_mut(),
        )
    };
    if rc != 0 {
        return Err(format!("Не удалось открыть ключ автозапуска: {rc}"));
    }
    let reg_res = if enabled && !elevated {
        reg_write_string(key, "SingLite", &cmd_str)
    } else {
        let wname = to_wide("SingLite");
        unsafe {
            RegDeleteValueW(key, wname.as_ptr());
        }
        Ok(())
    };
    unsafe {
        RegCloseKey(key);
    }
    reg_res?;

    if enabled && elevated {
        let mut c = Command::new("schtasks");
        c.creation_flags(0x0800_0000);
        let out = c
            .args([
                "/Create",
                "/TN",
                "SingLiteAutostart",
                "/TR",
                &cmd_str,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .output()
            .map_err(|e| format!("schtasks error: {e}"))?;
        if !out.status.success() {
            return Err("Не удалось создать задачу автозапуска".to_string());
        }
    } else {
        let mut c = Command::new("schtasks");
        c.creation_flags(0x0800_0000);
        let _ = c
            .args(["/Delete", "/TN", "SingLiteAutostart", "/F"])
            .output();
    }
    Ok(())
}

pub fn set_uri_handler(enabled: bool) -> Result<(), String> {
    let schemes = ["singlite", "vless", "happ", "hiddify", "v2raytun"];
    let exe = std::env::current_exe().map_err(|e| format!("exe path error: {e}"))?;
    let cmd_str = format!("\"{}\" \"%1\"", exe.to_string_lossy());
    for scheme in schemes {
        let base_sub = format!("Software\\Classes\\{scheme}");
        if !enabled {
            let wsub = to_wide(&base_sub);
            unsafe {
                RegDeleteTreeW(HKEY_CURRENT_USER, wsub.as_ptr());
            }
            continue;
        }
        let cmd_sub = format!("{base_sub}\\shell\\open\\command");
        let mut base_key: HKEY = null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                to_wide(&base_sub).as_ptr(),
                0,
                null_mut(),
                0,
                KEY_WRITE,
                null(),
                &mut base_key,
                null_mut(),
            )
        };
        if rc == 0 {
            let _ = reg_write_string(base_key, "", &format!("URL:SingLite {scheme}"));
            let _ = reg_write_string(base_key, "URL Protocol", "");
            unsafe { RegCloseKey(base_key) };
        }
        let mut cmd_key: HKEY = null_mut();
        let rc2 = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                to_wide(&cmd_sub).as_ptr(),
                0,
                null_mut(),
                0,
                KEY_WRITE,
                null(),
                &mut cmd_key,
                null_mut(),
            )
        };
        if rc2 == 0 {
            let _ = reg_write_string(cmd_key, "", &cmd_str);
            unsafe { RegCloseKey(cmd_key) };
        }
    }
    Ok(())
}

const KILL_SWITCH_RULE: &str = "SingLiteKillSwitchBlock";

pub fn set_tun_kill_switch_block(block: bool) {
    let mut del = Command::new("netsh");
    del.creation_flags(0x0800_0000);
    let _ = del
        .args(["advfirewall", "firewall", "delete", "rule", &format!("name={KILL_SWITCH_RULE}")])
        .output();
    if block {
        // Block non-LAN outbound IPv4/IPv6 ranges when TUN core crashes so real IP does not leak.
        let mut add = Command::new("netsh");
        add.creation_flags(0x0800_0000);
        let _ = add
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={KILL_SWITCH_RULE}"),
                "dir=out",
                "action=block",
                "remoteip=1.0.0.0-9.255.255.255,11.0.0.0-126.255.255.255,128.0.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255",
                "profile=any",
            ])
            .output();
    }
}

pub fn copy_to_clipboard(text: &str) -> bool {
    let wide = to_wide(text);
    let bytes_len = wide.len() * std::mem::size_of::<u16>();
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return false;
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes_len);
        if hmem.is_null() {
            CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(hmem) as *mut u16;
        if !ptr.is_null() {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            GlobalUnlock(hmem);
            SetClipboardData(13, hmem as HANDLE); // CF_UNICODETEXT
        }
        CloseClipboard();
    }
    true
}

pub fn open_folder_in_explorer(path: &Path) {
    let _ = fs::create_dir_all(path);
    let verb = to_wide("open");
    let target = to_wide(&path.to_string_lossy());
    unsafe {
        ShellExecuteW(null_mut(), verb.as_ptr(), target.as_ptr(), null(), null(), 1);
    }
}

fn dib_pixels_to_qr(w: i32, h: i32, bit_count: u16, pixels: &[u8]) -> Option<String> {
    if w <= 0 || bit_count != 24 && bit_count != 32 {
        return None;
    }
    let width = w as usize;
    let abs_h = h.unsigned_abs() as usize;
    if abs_h == 0 {
        return None;
    }
    let bpp = (bit_count / 8) as usize;
    let stride = (width * bpp + 3) & !3;
    if pixels.len() < stride * abs_h {
        return None;
    }
    let top_down = h < 0;
    let mut luma = vec![255u8; width * abs_h];
    for y in 0..abs_h {
        let src_y = if top_down { y } else { abs_h - 1 - y };
        let row = &pixels[src_y * stride..src_y * stride + width * bpp];
        for x in 0..width {
            let p = &row[x * bpp..x * bpp + bpp];
            let lum = ((p[2] as u16 * 77 + p[1] as u16 * 150 + p[0] as u16 * 29) >> 8) as u8;
            luma[y * width + x] = lum;
        }
    }
    decode_qr_luma(width as u32, abs_h as u32, &luma)
}

pub fn read_clipboard_text_or_qr() -> Option<String> {
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return None;
        }
        let text_h = GetClipboardData(13); // CF_UNICODETEXT
        if !text_h.is_null() {
            let ptr = GlobalLock(text_h) as *const u16;
            if !ptr.is_null() {
                let mut len = 0usize;
                while *ptr.add(len) != 0 && len < 262_144 {
                    len += 1;
                }
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                GlobalUnlock(text_h);
                if !s.trim().is_empty() {
                    CloseClipboard();
                    return Some(s.trim().to_string());
                }
            }
        }
        let dib_h = GetClipboardData(8); // CF_DIB
        let mut qr_res = None;
        if !dib_h.is_null() {
            let size = GlobalSize(dib_h);
            let ptr = GlobalLock(dib_h) as *const u8;
            if !ptr.is_null() && size >= std::mem::size_of::<BITMAPINFOHEADER>() {
                let bytes = std::slice::from_raw_parts(ptr, size);
                let hdr = &*(ptr as *const BITMAPINFOHEADER);
                let hdr_sz = hdr.biSize as usize;
                let offset = if hdr.biCompression == 3 && hdr_sz == 40 {
                    hdr_sz + 12
                } else {
                    hdr_sz
                };
                if offset < bytes.len() {
                    qr_res = dib_pixels_to_qr(hdr.biWidth, hdr.biHeight, hdr.biBitCount, &bytes[offset..]);
                }
                GlobalUnlock(dib_h);
            }
        }
        CloseClipboard();
        qr_res
    }
}

pub fn capture_screen_qr() -> Option<String> {
    unsafe {
        let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if w <= 0 || h <= 0 {
            return None;
        }
        let hdc_screen = GetDC(null_mut());
        if hdc_screen.is_null() {
            return None;
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        let hbmp = CreateCompatibleBitmap(hdc_screen, w, h);
        let mut out = None;
        if !hdc_mem.is_null() && !hbmp.is_null() {
            let old = SelectObject(hdc_mem, hbmp as _);
            BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, x, y, SRCCOPY);
            SelectObject(hdc_mem, old);
            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = w;
            bmi.bmiHeader.biHeight = -h; // top-down
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;
            let mut pixels = vec![0u8; (w as usize) * (h as usize) * 4];
            if GetDIBits(
                hdc_mem,
                hbmp,
                0,
                h as u32,
                pixels.as_mut_ptr() as *mut _,
                &mut bmi,
                DIB_RGB_COLORS,
            ) > 0
            {
                let mut luma = vec![255u8; (w as usize) * (h as usize)];
                for (i, chunk) in pixels.as_chunks::<4>().0.iter().enumerate() {
                    luma[i] = ((chunk[2] as u16 * 77 + chunk[1] as u16 * 150 + chunk[0] as u16 * 29) >> 8) as u8;
                }
                out = decode_qr_luma(w as u32, h as u32, &luma);
            }
        }
        if !hbmp.is_null() {
            DeleteObject(hbmp as _);
        }
        if !hdc_mem.is_null() {
            DeleteDC(hdc_mem);
        }
        ReleaseDC(null_mut(), hdc_screen);
        out
    }
}

// --- Lightweight Win32 Tray Icon ---

const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_TRAY_UPDATE: u32 = WM_APP + 2;
const WM_TRAY_QUIT: u32 = WM_APP + 3;
const WM_TRAY_HOTKEY: u32 = WM_APP + 4;
const HOTKEY_TOGGLE_ID: i32 = 1;

const CMD_OPEN: usize = 1001;
const CMD_TOGGLE: usize = 1002;
const CMD_MODE_SYS: usize = 1003;
const CMD_MODE_TUN: usize = 1004;
const CMD_AUTOSTART: usize = 1005;
const CMD_EXIT: usize = 1006;

pub trait TrayHandler: Send + Sync + 'static {
    fn status(&self) -> (TrayStatus, bool /* is_tun */, bool /* autostart */, String /* label */);
    fn on_open_ui(&self);
    fn on_toggle_connect(&self);
    fn on_set_tun(&self, tun: bool);
    fn on_toggle_autostart(&self);
    fn on_quit(&self);
}

#[derive(Clone)]
pub struct TrayNotifier {
    hwnd: isize,
}

impl TrayNotifier {
    pub fn refresh(&self) {
        unsafe {
            PostMessageW(self.hwnd as HWND, WM_TRAY_UPDATE, 0, 0);
        }
    }

    pub fn quit(&self) {
        unsafe {
            PostMessageW(self.hwnd as HWND, WM_TRAY_QUIT, 0, 0);
        }
    }

    pub fn set_hotkey(&self, mods: u32, vk: u32) {
        unsafe {
            PostMessageW(self.hwnd as HWND, WM_TRAY_HOTKEY, mods as usize, vk as isize);
        }
    }
}

struct TrayState {
    handler: std::sync::Arc<dyn TrayHandler>,
    nid: NOTIFYICONDATAW,
    taskbar_created_msg: u32,
    icon_disconnected: HICON,
    icon_connecting: HICON,
    icon_connected: HICON,
    icon_failed: HICON,
}

thread_local! {
    static TRAY_STATE: std::cell::RefCell<Option<TrayState>> = const { std::cell::RefCell::new(None) };
}

fn create_padlock_hicon(variant: PadlockVariant) -> HICON {
    create_padlock_hicon_sized(variant, 32)
}

fn create_padlock_hicon_sized(variant: PadlockVariant, size: i32) -> HICON {
    let rgba = render_padlock_rgba(size, variant);
    let mut pixels = vec![0u32; (size * size) as usize];
    for i in 0..pixels.len() {
        let r = rgba[i * 4] as u32;
        let g = rgba[i * 4 + 1] as u32;
        let b = rgba[i * 4 + 2] as u32;
        let a = rgba[i * 4 + 3] as u32;
        let pr = (r * a) / 255;
        let pg = (g * a) / 255;
        let pb = (b * a) / 255;
        pixels[i] = (a << 24) | (pr << 16) | (pg << 8) | pb;
    }

    unsafe {
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = size;
        bmi.bmiHeader.biHeight = -size;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let hdc = GetDC(null_mut());
        let mut bits: *mut std::ffi::c_void = null_mut();
        let hbm_color = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        ReleaseDC(null_mut(), hdc);
        if !bits.is_null() {
            std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits as *mut u32, pixels.len());
        }
        let hbm_mask = CreateBitmap(size, size, 1, 1, null());
        let ii = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let hicon = CreateIconIndirect(&ii);
        DeleteObject(hbm_color);
        DeleteObject(hbm_mask);
        hicon
    }
}

fn update_tray_icon(state: &mut TrayState) {
    let (status, is_tun, _autostart, label) = state.handler.status();
    state.nid.hIcon = match status {
        TrayStatus::Disconnected => state.icon_disconnected,
        TrayStatus::Connecting => state.icon_connecting,
        TrayStatus::Connected => state.icon_connected,
        TrayStatus::Failed => state.icon_failed,
    };
    let status_text = match status {
        TrayStatus::Disconnected => "Отключён",
        TrayStatus::Connecting => "Подключение...",
        TrayStatus::Connected => {
            if is_tun {
                "Подключён (TUN)"
            } else {
                "Подключён (Proxy)"
            }
        }
        TrayStatus::Failed => "Ошибка подключения",
    };
    let tip = if label.is_empty() {
        format!("SingLite — {status_text}")
    } else {
        format!("SingLite — {status_text}\n{label}")
    };
    let wide = to_wide(&tip);
    state.nid.szTip.fill(0);
    let copy_len = wide.len().min(state.nid.szTip.len() - 1);
    state.nid.szTip[..copy_len].copy_from_slice(&wide[..copy_len]);
    state.nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &state.nid);
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    enum Action {
        None,
        Handled(LRESULT),
        OpenUi(std::sync::Arc<dyn TrayHandler>),
        ShowMenu(TrayStatus, bool, bool),
        Command(std::sync::Arc<dyn TrayHandler>, usize),
    }

    let action = TRAY_STATE.with_borrow_mut(|slot| {
        let Some(state) = slot.as_mut() else {
            return Action::None;
        };
        if msg == state.taskbar_created_msg && state.taskbar_created_msg != 0 {
            unsafe {
                Shell_NotifyIconW(NIM_ADD, &state.nid);
            }
            update_tray_icon(state);
            return Action::Handled(0);
        }
        match msg {
            WM_TRAY_UPDATE => {
                update_tray_icon(state);
                Action::Handled(0)
            }
            WM_TRAY_HOTKEY => {
                unsafe {
                    UnregisterHotKey(hwnd, HOTKEY_TOGGLE_ID);
                    if lparam != 0 {
                        RegisterHotKey(
                            hwnd,
                            HOTKEY_TOGGLE_ID,
                            (wparam as u32) | MOD_NOREPEAT,
                            lparam as u32,
                        );
                    }
                }
                Action::Handled(0)
            }
            WM_HOTKEY => Action::Command(state.handler.clone(), CMD_TOGGLE),
            WM_TRAY_QUIT => {
                unsafe {
                    UnregisterHotKey(hwnd, HOTKEY_TOGGLE_ID);
                    Shell_NotifyIconW(NIM_DELETE, &state.nid);
                    PostQuitMessage(0);
                }
                Action::Handled(0)
            }
            WM_TRAY_CALLBACK => {
                let event = (lparam as u32) & 0xFFFF;
                if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                    Action::OpenUi(state.handler.clone())
                } else if event == WM_RBUTTONUP {
                    let (status, is_tun, autostart, _) = state.handler.status();
                    Action::ShowMenu(status, is_tun, autostart)
                } else {
                    Action::None
                }
            }
            WM_COMMAND => Action::Command(state.handler.clone(), wparam & 0xFFFF),
            WM_DESTROY => {
                unsafe {
                    UnregisterHotKey(hwnd, HOTKEY_TOGGLE_ID);
                    Shell_NotifyIconW(NIM_DELETE, &state.nid);
                    DestroyIcon(state.icon_disconnected);
                    DestroyIcon(state.icon_connecting);
                    DestroyIcon(state.icon_connected);
                    DestroyIcon(state.icon_failed);
                    PostQuitMessage(0);
                }
                Action::Handled(0)
            }
            _ => Action::None,
        }
    });

    match action {
        Action::Handled(r) => return r,
        Action::OpenUi(h) => {
            h.on_open_ui();
            return 0;
        }
        Action::ShowMenu(status, is_tun, autostart) => {
            unsafe {
                let menu = CreatePopupMenu();
                let open_txt = to_wide("Открыть SingLite");
                let toggle_txt = to_wide(if matches!(status, TrayStatus::Disconnected | TrayStatus::Failed) {
                    "Подключить"
                } else {
                    "Отключить"
                });
                let sys_txt = to_wide("Режим: System Proxy");
                let tun_txt = to_wide("Режим: TUN (весь трафик)");
                let auto_txt = to_wide("Запускать с системой");
                let exit_txt = to_wide("Выход");

                AppendMenuW(menu, MF_STRING, CMD_OPEN, open_txt.as_ptr());
                AppendMenuW(
                    menu,
                    if status == TrayStatus::Connecting {
                        MF_STRING | MF_GRAYED
                    } else {
                        MF_STRING
                    },
                    CMD_TOGGLE,
                    toggle_txt.as_ptr(),
                );
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                AppendMenuW(
                    menu,
                    MF_STRING | if !is_tun { MF_CHECKED } else { 0 },
                    CMD_MODE_SYS,
                    sys_txt.as_ptr(),
                );
                AppendMenuW(
                    menu,
                    MF_STRING | if is_tun { MF_CHECKED } else { 0 },
                    CMD_MODE_TUN,
                    tun_txt.as_ptr(),
                );
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                AppendMenuW(
                    menu,
                    MF_STRING | if autostart { MF_CHECKED } else { 0 },
                    CMD_AUTOSTART,
                    auto_txt.as_ptr(),
                );
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                AppendMenuW(menu, MF_STRING, CMD_EXIT, exit_txt.as_ptr());

                let mut pt = POINT { x: 0, y: 0 };
                GetCursorPos(&mut pt);
                SetForegroundWindow(hwnd);
                let cmd = TrackPopupMenu(
                    menu,
                    TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
                    pt.x,
                    pt.y,
                    0,
                    hwnd,
                    null(),
                );
                DestroyMenu(menu);
                if cmd != 0 {
                    PostMessageW(hwnd, WM_COMMAND, cmd as usize, 0);
                }
            }
            return 0;
        }
        Action::Command(h, cmd) => {
            match cmd {
                CMD_OPEN => h.on_open_ui(),
                CMD_TOGGLE => h.on_toggle_connect(),
                CMD_MODE_SYS => h.on_set_tun(false),
                CMD_MODE_TUN => h.on_set_tun(true),
                CMD_AUTOSTART => h.on_toggle_autostart(),
                CMD_EXIT => {
                    h.on_quit();
                    unsafe {
                        PostQuitMessage(0);
                    }
                }
                _ => {}
            }
            return 0;
        }
        Action::None => {}
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

pub fn run_tray_loop(
    handler: std::sync::Arc<dyn TrayHandler>,
    on_ready: impl FnOnce(TrayNotifier),
) {
    unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(null());
        let class_name = to_wide("SingLiteTrayWindowClass");
        let wnd_name = to_wide("SingLiteTray");

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(tray_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            wnd_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );

        let icon_disconnected = create_padlock_hicon(PadlockVariant::Open);
        let icon_connecting = create_padlock_hicon(PadlockVariant::Connecting);
        let icon_connected = create_padlock_hicon(PadlockVariant::Closed);
        let icon_failed = create_padlock_hicon(PadlockVariant::Failed);

        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid.hIcon = icon_disconnected;

        let taskbar_msg_name = to_wide("TaskbarCreated");
        let taskbar_created_msg = RegisterWindowMessageW(taskbar_msg_name.as_ptr());

        let mut state = TrayState {
            handler,
            nid,
            taskbar_created_msg,
            icon_disconnected,
            icon_connecting,
            icon_connected,
            icon_failed,
        };

        Shell_NotifyIconW(NIM_ADD, &state.nid);
        update_tray_icon(&mut state);

        TRAY_STATE.set(Some(state));

        on_ready(TrayNotifier {
            hwnd: hwnd as isize,
        });

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if let Some(st) = TRAY_STATE.take() {
            Shell_NotifyIconW(NIM_DELETE, &st.nid);
        }
    }
}
