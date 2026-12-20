#![windows_subsystem = "windows"]

mod adaptive;
mod apps;
mod config;
mod diag;
mod fluent;
mod flyout;
mod icons;
mod icons_data;
mod killswitch;
mod masque;
mod netutil;
mod orchestrator;
mod tray_menu;
mod ovpn_svc;
mod pool;
mod probe;
mod rules;
mod scm;
mod setup;
mod singbox;
mod warp_cli;
mod warp_native;
mod wgnt;
mod wifi;
mod wizard;

use config::{
    amneziawg_exe_path, app_data_dir, is_autostart_enabled, is_singbox_ready,
    is_system_apps_light_theme, is_system_taskbar_light_theme, local_hhmm, log_line, log_path,
    openvpn_exe_path, set_autostart, to_wide, wireguard_dll_path, wireguard_exe_path, AppConfig,
    Mode, StartupMode, ThemeMode, WarpBackendStatus, WarpTransport, APP_VERSION, SVC_CF_WARP,
    SVC_KILLSWITCH, SVC_MASQUE_WARP, SVC_NATIVE_WARP, SVC_NATIVE_WARP_SEC, SVC_SINGBOX,
};
use diag::build_diagnostics_report;
use icons::{create_tray_icon, tray_icon_size_for_dpi, IconState};
use netutil::lock_or_recover;
pub(crate) use orchestrator::*;
pub(crate) use tray_menu::*;
use pool::{load_vpn_pool, probe_pool, vpn_pool_path, ProbeStat, TunnelEngine, VpnServer};
use probe::{
    check_captive_portal, check_ipv6_leak, check_vpn_trace_ok, flush_windows_dns_cache,
    probe_ipify, probe_ipify_v6, probe_trace, PortalStatus,
};
use rules::{AdaptiveConfig, AdaptivePlane, AdaptivePreset, BUILTIN_PACKS};
use scm::{
    query_state, register_network_watcher, spawn_service_watcher, start_service_and_wait,
    start_service_with_arg_and_wait, stop_service_and_wait, SvcState, SVC_STATE_DELETED,
};
use setup::{
    current_user_sid, has_flag, launch_elevated_self, pick_conf_files, quote_win_arg,
    staged_files_need_ovpn_auth, try_handle_cli, warp_backend_status, warp_backend_status_for,
    CliStartupAction, COPYDATA_STAGED_FILES_MAGIC,
};
use warp_cli::{
    connect_official_warp, disconnect_and_stop_official_warp, query_warp_status, WarpCliState,
};
use wifi::{current_wifi_ssid, evaluate_wifi_autoprotect, register_wifi_watcher, WifiDecision};
use wizard::{
    prompt_ovpn_credentials, should_auto_open_wizard, show_manager_tab, show_setup_wizard,
    WizardStep,
};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, GlobalFree, ERROR_ALREADY_EXISTS, HANDLE, HWND, LPARAM, LRESULT,
    POINT, WPARAM,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData, COPYDATASTRUCT,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Services::{SERVICE_RUNNING, SERVICE_STOPPED};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT,
};
use windows::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_WARNING,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CheckMenuRadioItem, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW, GetCursorPos,
    GetMessageW, KillTimer, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SetForegroundWindow, SetTimer, TrackPopupMenu, TranslateMessage, HICON, HMENU, MF_BYCOMMAND,
    MF_CHECKED, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MSG, SW_SHOWNORMAL,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_COMMAND,
    WM_COPYDATA, WM_DESTROY, WM_DPICHANGED, WM_ENDSESSION, WM_HOTKEY, WM_LBUTTONUP, WM_NULL,
    WM_POWERBROADCAST, WM_RBUTTONUP, WM_SETTINGCHANGE, WM_TIMER, WNDCLASSW, WS_OVERLAPPEDWINDOW,
};

const PBT_APMRESUMESUSPEND: u32 = 0x0007;
const PBT_APMRESUMEAUTOMATIC: u32 = 0x0012;
const CF_UNICODETEXT: u32 = 13;

const WM_TRAYICON: u32 = WM_APP + 1;
pub(crate) const WM_STATE_UPDATED: u32 = WM_APP + 2;
pub(crate) const WM_SCM_CHANGED: u32 = WM_APP + 3;
const WM_NET_CHANGED: u32 = WM_APP + 4;
const WM_SHOW_MENU: u32 = WM_APP + 5;
pub(crate) const WM_ARM_SELF_HEAL: u32 = WM_APP + 6;
pub(crate) const WM_FINISH_EXIT: u32 = WM_APP + 7;
const WM_WIFI_CHANGED: u32 = WM_APP + 8;
pub(crate) const WM_ARM_PORTAL_POLL: u32 = WM_APP + 9;
pub(crate) const WM_ARM_ADAPTIVE_RETRY: u32 = WM_APP + 10;

const ID_TIMER_TRAY_RETRY: usize = 1;
pub(crate) const ID_TIMER_SELF_HEAL: usize = 2;
pub(crate) const ID_TIMER_PORTAL_CHECK: usize = 3;
pub(crate) const ID_TIMER_PAUSE_RESUME: usize = 4;
const ID_TIMER_PAC_REFRESH: usize = 5;
const ID_TIMER_ADAPTIVE_RETRY: usize = 6;
const ID_HOTKEY_TOGGLE: i32 = 1;

pub(crate) const ID_MODE_NORMAL: usize = 1001;
pub(crate) const ID_MODE_WARP: usize = 1002;
pub(crate) const ID_MODE_VPN: usize = 1003;
pub(crate) const ID_MODE_ADAPTIVE: usize = 1004;
pub(crate) const ID_NEXT_VPN_SERVER: usize = 1008;
pub(crate) const ID_COPY_IP: usize = 1009;
pub(crate) const ID_VERIFY_NOW: usize = 1010;
pub(crate) const ID_PROBE_POOL_NOW: usize = 1011;
pub(crate) const ID_AUTOSTART: usize = 1020;
pub(crate) const ID_NOTIFICATIONS: usize = 1021;
pub(crate) const ID_KILL_SWITCH_TOGGLE: usize = 1022;
pub(crate) const ID_STARTUP_NORMAL: usize = 1030;
pub(crate) const ID_STARTUP_WARP: usize = 1031;
pub(crate) const ID_STARTUP_VPN: usize = 1032;
pub(crate) const ID_STARTUP_LAST: usize = 1033;
pub(crate) const ID_STARTUP_ADAPTIVE: usize = 1034;
pub(crate) const ID_ENABLE_WARP_ADMIN: usize = 1038;
pub(crate) const ID_COPY_DIAGNOSTICS: usize = 1041;
pub(crate) const ID_SETUP_WIZARD: usize = 1043;
pub(crate) const ID_ADD_CONFIGS: usize = 1044;
pub(crate) const ID_VPN_AUTO: usize = 1045;
pub(crate) const ID_OPEN_ADAPTIVE_TAB: usize = 1046;
pub(crate) const ID_OPEN_LOG: usize = 1040;
pub(crate) const ID_PAUSE_5: usize = 1080;
pub(crate) const ID_PAUSE_15: usize = 1081;
pub(crate) const ID_PAUSE_30: usize = 1082;
pub(crate) const ID_RESUME_PAUSE: usize = 1083;
pub(crate) const ID_DISCONNECT_EXIT: usize = 1049;
pub(crate) const ID_EXIT: usize = 1050;
pub(crate) const ID_THEME_SYSTEM: usize = 1060;
pub(crate) const ID_THEME_DARK: usize = 1061;
pub(crate) const ID_THEME_LIGHT: usize = 1062;
pub(crate) const ID_WIFI_AUTOPROTECT: usize = 1070;
pub(crate) const ID_WIFI_TARGET_WARP: usize = 1071;
pub(crate) const ID_WIFI_TARGET_VPN: usize = 1072;
pub(crate) const ID_WIFI_TRUST_CURRENT: usize = 1073;
pub(crate) const ID_HOTKEY_SETTING: usize = 1074;
pub(crate) const ID_VPN_SERVER_BASE: usize = 2000;

pub(crate) const TAG_CF_WARP: usize = 1;
pub(crate) const TAG_NATIVE_WARP: usize = 2;
pub(crate) const TAG_MASQUE_WARP: usize = 3;
pub(crate) const TAG_VPN_BASE: usize = 100;

pub(crate) enum WorkerCmd {
    Switch(Mode, u64),
    NextVpnServer(u64),
    SelectVpnServer(String, u64),
    ProbePoolNow,
    Verify(usize, u64),
    UpdateAdaptive(u64),
    ScmEvent(usize, u32),
    NetworkChanged,
    WifiChanged,
    PortalTick,
    PowerResume,
    DisconnectAndExit,
    Shutdown,
}

pub(crate) struct SharedState {
    desired_mode: Mode,
    active_mode: Mode,
    icon_state: IconState,
    status_line: String,
    tooltip: String,
    switching: bool,
    config: AppConfig,
    vpn_pool: Vec<VpnServer>,
    active_vpn_id: Option<String>,
    last_rtts: HashMap<String, Option<u32>>,
    pending_balloon: Option<(String, String)>,
    last_direct_ip: Option<String>,
    last_direct_loc: Option<String>,
    last_direct_ipv6: Option<String>,
    last_verified_ip: Option<String>,
    ipv6_leak_warning: bool,
    connected_since: Option<Instant>,
    current_ssid: Option<String>,
    manual_override_ssid: Option<String>,
    paused_until: Option<Instant>,
    paused_resume_mode: Option<Mode>,
    pending_startup_target: Option<Mode>,
    startup_retry_count: u8,
    adaptive_ip_conflict: bool,
}

pub(crate) struct AppContext {
    hwnd_raw: isize,
    state: Mutex<SharedState>,
    tx: mpsc::Sender<WorkerCmd>,
    icons: Mutex<[isize; 7]>,
    current_dpi: AtomicU32,
    tag_registry: Mutex<Vec<String>>,
    active_watcher_flags: Mutex<HashMap<String, Arc<AtomicBool>>>,
    cf_watcher_spawned: Arc<AtomicBool>,
    native_warp_watcher_spawned: Arc<AtomicBool>,
    masque_warp_watcher_spawned: Arc<AtomicBool>,
    adaptive_router: Mutex<Option<adaptive::AdaptiveRouter>>,
    ks_mode: AtomicU8,
    maintenance_until: Mutex<Option<Instant>>,
    shutdown: Arc<AtomicBool>,
    tray_added: AtomicBool,
    tray_retries: AtomicU32,
    self_heal_attempts: AtomicU32,
    vpn_stall_recovered: AtomicBool,
    portal_checks: AtomicU32,
    switch_gen: AtomicU64,
    net_change_pending: AtomicBool,
}

pub(crate) static APP: OnceLock<Arc<AppContext>> = OnceLock::new();
static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static WM_RELOAD_POOL: AtomicU32 = AtomicU32::new(0);
static WM_SHOW_WIZARD: AtomicU32 = AtomicU32::new(0);
static WM_SHOW_FLYOUT: AtomicU32 = AtomicU32::new(0);
static WM_MAINTENANCE_STATE: AtomicU32 = AtomicU32::new(0);

pub(crate) fn set_maintenance_active(active: bool) {
    if let Some(ctx) = APP.get() {
        *lock_or_recover(&ctx.maintenance_until) =
            active.then(|| Instant::now() + Duration::from_secs(90));
        if active {
            let mut st = lock_or_recover(&ctx.state);
            st.icon_state = IconState::Switching;
            st.status_line = "Updating WARP edge...".to_string();
            st.tooltip = "LARP — Updating WARP edge...".to_string();
            drop(st);
            notify_ui(ctx);
        }
    }
}

pub(crate) fn is_maintenance_active(ctx: &AppContext) -> bool {
    let mut guard = lock_or_recover(&ctx.maintenance_until);
    if let Some(until) = *guard {
        if Instant::now() < until {
            return true;
        }
        *guard = None;
    }
    false
}

#[derive(Clone, Copy)]
struct UxThemeApi {
    set_preferred: unsafe extern "system" fn(i32) -> i32,
    flush_menus: Option<unsafe extern "system" fn()>,
}

static UX_THEME: OnceLock<Option<UxThemeApi>> = OnceLock::new();

fn get_uxtheme_api() -> Option<UxThemeApi> {
    *UX_THEME.get_or_init(|| unsafe {
        let dll = to_wide("uxtheme.dll");
        let Ok(hmod) = LoadLibraryW(PCWSTR(dll.as_ptr())) else {
            return None;
        };
        let p135 = GetProcAddress(hmod, PCSTR(135usize as *const u8))?;
        let p136 = GetProcAddress(hmod, PCSTR(136usize as *const u8));
        Some(UxThemeApi {
            set_preferred: std::mem::transmute::<unsafe extern "system" fn() -> isize, unsafe extern "system" fn(i32) -> i32>(p135),
            flush_menus: p136.map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, unsafe extern "system" fn()>(f)),
        })
    })
}

fn apply_theme(mode: ThemeMode) -> bool {
    let use_dark = match mode {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::System => !is_system_apps_light_theme(),
    };
    let pref = if use_dark { 2 } else { 3 };

    if let Some(api) = get_uxtheme_api() {
        unsafe {
            let _ = (api.set_preferred)(pref);
            if let Some(flush) = api.flush_menus {
                flush();
            }
        }
        true
    } else {
        false
    }
}

fn sync_hotkey(hwnd: HWND, enabled: bool) {
    unsafe {
        let _ = UnregisterHotKey(hwnd, ID_HOTKEY_TOGGLE);
        if enabled {
            let mods = MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT;
            if RegisterHotKey(hwnd, ID_HOTKEY_TOGGLE, mods, b'V' as u32).is_err() {
                log_line("Warning: failed to register Ctrl+Alt+Shift+V hotkey (already in use)");
            }
        }
    }
}

fn build_icon_set(size: i32, light_taskbar: bool) -> [isize; 7] {
    [
        create_tray_icon(IconState::Normal, size, light_taskbar).0 as isize,
        create_tray_icon(IconState::Warp, size, light_taskbar).0 as isize,
        create_tray_icon(IconState::Vpn, size, light_taskbar).0 as isize,
        create_tray_icon(IconState::VpnAwg, size, light_taskbar).0 as isize,
        create_tray_icon(IconState::Switching, size, light_taskbar).0 as isize,
        create_tray_icon(IconState::Error, size, light_taskbar).0 as isize,
        create_tray_icon(IconState::Adaptive, size, light_taskbar).0 as isize,
    ]
}

fn rebuild_icons(ctx: &AppContext, dpi_override: u32) {
    let dpi = if dpi_override != 0 {
        ctx.current_dpi.store(dpi_override, Ordering::SeqCst);
        dpi_override
    } else {
        ctx.current_dpi.load(Ordering::SeqCst)
    };
    let size = tray_icon_size_for_dpi(dpi);
    let light_tb = is_system_taskbar_light_theme();
    let fresh = build_icon_set(size, light_tb);
    let old = {
        let mut guard = lock_or_recover(&ctx.icons);
        let prev = *guard;
        *guard = fresh;
        prev
    };
    unsafe {
        for raw in old {
            let h = HICON(raw as *mut core::ffi::c_void);
            if !h.is_invalid() {
                let _ = DestroyIcon(h);
            }
        }
    }
}

pub(crate) fn copy_text_to_clipboard(hwnd: HWND, text: &str) {
    unsafe {
        if OpenClipboard(hwnd).is_err() {
            return;
        }
        let _ = EmptyClipboard();
        let wide = to_wide(text);
        let byte_len = wide.len() * std::mem::size_of::<u16>();
        if let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) {
            let ptr = GlobalLock(hmem) as *mut u16;
            if !ptr.is_null() {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                let _ = GlobalUnlock(hmem);
                if SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0)).is_err() {
                    let _ = GlobalFree(hmem);
                }
            } else {
                let _ = GlobalFree(hmem);
            }
        }
        let _ = CloseClipboard();
    }
}

pub(crate) fn friendly_colo(colo: &str) -> &'static str {
    match colo {
        "BOM" => "Mumbai",
        "CCU" => "Kolkata",
        "MAA" => "Chennai",
        "DEL" => "Delhi",
        "HYD" => "Hyderabad",
        "BLR" => "Bengaluru",
        "SIN" => "Singapore",
        "MRS" => "Marseille",
        "NRT" => "Tokyo",
        "AMS" => "Amsterdam",
        "FRA" => "Frankfurt",
        "LHR" => "London",
        "SJC" | "LAX" | "EWR" | "IAD" | "ORD" => "United States",
        _ => "",
    }
}

pub(crate) fn format_location(loc: &str, colo: &str) -> String {
    let city = friendly_colo(colo);
    if !city.is_empty() {
        format!("{city} ({colo})")
    } else if !loc.is_empty() && !colo.is_empty() {
        format!("{loc} ({colo})")
    } else if !loc.is_empty() {
        loc.to_string()
    } else {
        "Verified".to_string()
    }
}

pub fn format_uptime(elapsed: Duration) -> String {
    let mins = elapsed.as_secs() / 60;
    if mins == 0 {
        "<1m".to_string()
    } else if mins < 60 {
        format!("{mins}m")
    } else {
        format!("{}h {}m", mins / 60, mins % 60)
    }
}

pub fn format_pause_remaining(until: Instant) -> Option<String> {
    let now = Instant::now();
    if until <= now {
        return None;
    }
    let secs = until.duration_since(now).as_secs();
    let mins = secs.div_ceil(60);
    Some(format!("{mins}m"))
}

fn icon_index(s: IconState) -> usize {
    match s {
        IconState::Normal => 0,
        IconState::Warp => 1,
        IconState::Vpn => 2,
        IconState::VpnAwg => 3,
        IconState::Switching => 4,
        IconState::Error => 5,
        IconState::Adaptive => 6,
    }
}

pub(crate) fn active_vpn_icon(pool: &[VpnServer], active_vpn_id: Option<&str>) -> IconState {
    if let Some(aid) = active_vpn_id {
        if let Some(s) = pool.iter().find(|x| x.id == aid) {
            if s.engine == TunnelEngine::AmneziaWg {
                return IconState::VpnAwg;
            }
        }
    }
    IconState::Vpn
}

fn copy_wide_into(dst: &mut [u16], text: &str) {
    dst.fill(0);
    for (i, ch) in text.encode_utf16().take(dst.len().saturating_sub(1)).enumerate() {
        dst[i] = ch;
    }
}

pub(crate) fn ensure_tray_icon(ctx: &AppContext, force_add: bool) {
    let (icon_state, tooltip, balloon) = {
        let mut st = lock_or_recover(&ctx.state);
        let b = st.pending_balloon.take();
        (st.icon_state, st.tooltip.clone(), b)
    };

    let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
    let hicon_raw = lock_or_recover(&ctx.icons)[icon_index(icon_state)];
    let hicon = HICON(hicon_raw as *mut core::ffi::c_void);

    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: WM_TRAYICON,
        hIcon: hicon,
        ..Default::default()
    };
    copy_wide_into(&mut nid.szTip, &tooltip);

    if let Some((title, body)) = balloon {
        nid.uFlags |= NIF_INFO;
        nid.dwInfoFlags = NIIF_WARNING;
        copy_wide_into(&mut nid.szInfoTitle, &title);
        copy_wide_into(&mut nid.szInfo, &body);
    }

    unsafe {
        let was_added = ctx.tray_added.load(Ordering::SeqCst);
        let mut added = was_added;
        let ok = if !was_added || force_add {
            added = true;
            Shell_NotifyIconW(NIM_ADD, &nid).as_bool()
        } else {
            let mod_ok = Shell_NotifyIconW(NIM_MODIFY, &nid).as_bool();
            if !mod_ok {
                added = true;
                Shell_NotifyIconW(NIM_ADD, &nid).as_bool()
            } else {
                true
            }
        };

        if !ok && added {
            let err = GetLastError().0;
            let tries = ctx.tray_retries.fetch_add(1, Ordering::SeqCst);
            if tries == 0 || tries.is_multiple_of(10) {
                log_line(&format!(
                    "Shell_NotifyIconW(NIM_ADD) failed (err={err:#x}, retry={tries}); scheduling retry"
                ));
            }
            ctx.tray_added.store(false, Ordering::SeqCst);
            let delay = if tries < 20 { 1500 } else { 10000 };
            let _ = SetTimer(hwnd, ID_TIMER_TRAY_RETRY, delay, None);
        } else if ok && (!was_added || force_add) {
            let _ = KillTimer(hwnd, ID_TIMER_TRAY_RETRY);
            ctx.tray_retries.store(0, Ordering::SeqCst);
            ctx.tray_added.store(true, Ordering::SeqCst);
            log_line(&format!(
                "Shell_NotifyIconW(add=true) ok=true err=0x0 hwnd={:?} hicon={:?}",
                hwnd.0, hicon.0
            ));
        }
    }
}

fn remove_tray_icon(hwnd: HWND) {
    let nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        ..Default::default()
    };
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

fn trigger_mode_switch(hwnd: HWND, ctx: &AppContext, target: Mode) {
    unsafe {
        let _ = KillTimer(hwnd, ID_TIMER_ADAPTIVE_RETRY);
        let _ = KillTimer(hwnd, ID_TIMER_PORTAL_CHECK);
        let _ = KillTimer(hwnd, ID_TIMER_PAUSE_RESUME);
    }
    let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
    {
        let mut st = lock_or_recover(&ctx.state);
        st.paused_until = None;
        st.paused_resume_mode = None;
        st.pending_startup_target = None;
        if target == Mode::Normal {
            st.manual_override_ssid = st.current_ssid.clone();
        } else {
            st.manual_override_ssid = None;
        }
        st.desired_mode = target;
        st.switching = true;
        st.last_verified_ip = None;
        st.icon_state = IconState::Switching;
        st.status_line = format!("Switching to {}...", target.short_label());
        st.tooltip = format!("LARP — Switching to {}...", target.label());
    }
    ensure_tray_icon(ctx, false);
    flyout::refresh_if_open();
    ctx.self_heal_attempts.store(0, Ordering::SeqCst);
    let _ = ctx.tx.send(WorkerCmd::Switch(target, gen_id));
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let taskbar_msg = WM_TASKBAR_CREATED.load(Ordering::Relaxed);
    if taskbar_msg != 0 && msg == taskbar_msg {
        if let Some(ctx) = APP.get() {
            log_line("TaskbarCreated received; re-adding tray icon");
            ctx.tray_added.store(false, Ordering::SeqCst);
            ctx.tray_retries.store(0, Ordering::SeqCst);
            ensure_tray_icon(ctx, true);
        }
        return LRESULT(0);
    }

    let reload_msg = WM_RELOAD_POOL.load(Ordering::Relaxed);
    if reload_msg != 0 && msg == reload_msg {
        if let Some(ctx) = APP.get() {
            let new_pool = load_vpn_pool();
            let new_cfg = AppConfig::load();
            let count = new_pool.len();
            let hotkey_en = new_cfg.hotkey_enabled;
            let (was_adaptive, wifi_changed, warp_retrigger) = {
                let mut st = lock_or_recover(&ctx.state);
                let prev_cfg = st.config.clone();
                let wifi_changed = new_cfg.wifi_autoprotect
                    && (!prev_cfg.wifi_autoprotect
                        || prev_cfg.wifi_protect_mode != new_cfg.wifi_protect_mode);
                if wifi_changed {
                    st.manual_override_ssid = None;
                }
                let warp_retrigger = prev_cfg.warp_transport != new_cfg.warp_transport
                    && st.active_mode == Mode::Warp
                    && !st.switching;
                st.vpn_pool = new_pool.clone();
                st.config = new_cfg;
                (
                    st.active_mode == Mode::Adaptive || st.desired_mode == Mode::Adaptive,
                    wifi_changed,
                    warp_retrigger,
                )
            };
            let acfg = AdaptiveConfig::load();
            if let Some(ref router) = *lock_or_recover(&ctx.adaptive_router) {
                if router.update_rules(acfg.clone()) {
                    let _ = SetTimer(hwnd, ID_TIMER_PAC_REFRESH, 900, None);
                }
            }
            let switched_off_adaptive = was_adaptive && !acfg.enabled;
            if switched_off_adaptive {
                trigger_mode_switch(hwnd, ctx, Mode::Normal);
            } else if warp_retrigger {
                trigger_mode_switch(hwnd, ctx, Mode::Warp);
            }
            sync_hotkey(hwnd, hotkey_en);
            ensure_watchers_for_pool(ctx, &new_pool);
            log_line(&format!("Reloaded VPN pool & config: {count} server(s)"));
            flyout::refresh_if_open();
            wizard::refresh_theme_if_open();
            if wifi_changed {
                let _ = ctx.tx.send(WorkerCmd::WifiChanged);
            }
            if !switched_off_adaptive && !warp_retrigger {
                if was_adaptive && acfg.enabled {
                    let _ = KillTimer(hwnd, ID_TIMER_ADAPTIVE_RETRY);
                    let next_gen = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
                    let _ = ctx.tx.send(WorkerCmd::UpdateAdaptive(next_gen));
                } else {
                    let cur_gen = ctx.switch_gen.load(Ordering::SeqCst);
                    let _ = ctx.tx.send(WorkerCmd::Verify(1, cur_gen));
                }
            }
        }
        return LRESULT(0);
    }

    let wiz_msg = WM_SHOW_WIZARD.load(Ordering::Relaxed);
    if wiz_msg != 0 && msg == wiz_msg {
        if let Some(ctx) = APP.get() {
            let cfg = lock_or_recover(&ctx.state).config.clone();
            show_setup_wizard(&cfg, ctx.hwnd_raw, WM_RELOAD_POOL.load(Ordering::Relaxed));
        }
        return LRESULT(0);
    }

    let fly_msg = WM_SHOW_FLYOUT.load(Ordering::Relaxed);
    if fly_msg != 0 && msg == fly_msg {
        if let Some(ctx) = APP.get() {
            if !ctx.tray_added.load(Ordering::SeqCst) {
                ensure_tray_icon(ctx, true);
            }
            flyout::open_flyout_force(hwnd);
        }
        return LRESULT(0);
    }

    let maint_msg = WM_MAINTENANCE_STATE.load(Ordering::Relaxed);
    if maint_msg != 0 && msg == maint_msg {
        if let Some(ctx) = APP.get() {
            if wparam.0 != 0 {
                set_maintenance_active(true);
                log_line("Entering maintenance mode (suppressing transient SCM/network alerts)");
            } else {
                set_maintenance_active(false);
                let cur_gen = ctx.switch_gen.load(Ordering::SeqCst);
                let _ = ctx.tx.send(WorkerCmd::Verify(2, cur_gen));
            }
        }
        return LRESULT(0);
    }

    match msg {
        WM_COPYDATA => {
            if lparam.0 == 0 {
                return LRESULT(0);
            }
            let cds = &*(lparam.0 as *const COPYDATASTRUCT);
            if cds.dwData == COPYDATA_STAGED_FILES_MAGIC
                && !cds.lpData.is_null()
                && cds.cbData >= 2
            {
                let wlen = (cds.cbData as usize) / std::mem::size_of::<u16>();
                let slice = std::slice::from_raw_parts(cds.lpData as *const u16, wlen);
                let text = String::from_utf16_lossy(slice).trim_end_matches('\0').to_string();
                let files: Vec<PathBuf> = text
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect();
                if let Some(ctx) = APP.get() {
                    let cfg = lock_or_recover(&ctx.state).config.clone();
                    show_manager_tab(
                        &cfg,
                        WizardStep::Configure,
                        files,
                        ctx.hwnd_raw,
                        WM_RELOAD_POOL.load(Ordering::Relaxed),
                    );
                }
                return LRESULT(1);
            }
            LRESULT(0)
        }
        WM_TRAYICON => {
            let ev = (lparam.0 & 0xffff) as u32;
            if ev == WM_LBUTTONUP {
                if let Some(ctx) = APP.get() {
                    if let Some(ssid) = current_wifi_ssid() {
                        lock_or_recover(&ctx.state).current_ssid = Some(ssid);
                    }
                }
                flyout::toggle_flyout(hwnd);
            } else if ev == WM_RBUTTONUP {
                if let Some(ctx) = APP.get() {
                    show_context_menu(hwnd, ctx);
                }
            }
            LRESULT(0)
        }
        WM_SHOW_MENU => {
            if let Some(ctx) = APP.get() {
                if !ctx.tray_added.load(Ordering::SeqCst) {
                    ensure_tray_icon(ctx, true);
                }
                flyout::open_flyout_force(hwnd);
            }
            LRESULT(0)
        }
        WM_HOTKEY => {
            if wparam.0 as i32 == ID_HOTKEY_TOGGLE {
                if let Some(ctx) = APP.get() {
                    let target = {
                        let st = lock_or_recover(&ctx.state);
                        if st.active_mode == Mode::Normal {
                            if st.config.last_mode != Mode::Normal {
                                st.config.last_mode
                            } else {
                                st.config.wifi_protect_mode
                            }
                        } else {
                            Mode::Normal
                        }
                    };
                    trigger_mode_switch(hwnd, ctx, target);
                }
            }
            LRESULT(0)
        }
        WM_SETTINGCHANGE => {
            if lparam.0 != 0 {
                let ptr = lparam.0 as *const u16;
                let mut len = 0usize;
                while len < 64 && *ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                if String::from_utf16_lossy(slice) == "ImmersiveColorSet" {
                    if let Some(ctx) = APP.get() {
                        let theme = lock_or_recover(&ctx.state).config.theme;
                        let _ = apply_theme(theme);
                        rebuild_icons(ctx, 0);
                        ensure_tray_icon(ctx, false);
                        flyout::refresh_if_open();
                        wizard::refresh_theme_if_open();
                    }
                }
            }
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 >> 16) & 0xffff) as u32;
            if new_dpi >= 96 {
                if let Some(ctx) = APP.get() {
                    rebuild_icons(ctx, new_dpi);
                    ensure_tray_icon(ctx, false);
                }
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if let Some(ctx) = APP.get() {
                if wparam.0 == ID_TIMER_TRAY_RETRY {
                    ensure_tray_icon(ctx, true);
                } else if wparam.0 == ID_TIMER_SELF_HEAL {
                    let _ = KillTimer(hwnd, ID_TIMER_SELF_HEAL);
                    let g = ctx.switch_gen.load(Ordering::SeqCst);
                    let _ = ctx.tx.send(WorkerCmd::Verify(1, g));
                } else if wparam.0 == ID_TIMER_ADAPTIVE_RETRY {
                    let _ = KillTimer(hwnd, ID_TIMER_ADAPTIVE_RETRY);
                    let generation = ctx.switch_gen.load(Ordering::SeqCst);
                    let still_unverified = {
                        let state = lock_or_recover(&ctx.state);
                        state.desired_mode == Mode::Adaptive && !state.switching
                            && state.icon_state == IconState::Error
                    };
                    if still_unverified {
                        let _ = ctx.tx.send(WorkerCmd::Verify(0, generation));
                    }
                } else if wparam.0 == ID_TIMER_PAC_REFRESH {
                    let _ = KillTimer(hwnd, ID_TIMER_PAC_REFRESH);
                    if let Some(router) = lock_or_recover(&ctx.adaptive_router).as_ref() {
                        if let Err(error) = router.refresh_pac() {
                            log_line(&format!("Could not refresh Windows proxy: {error}"));
                        }
                    }
                } else if wparam.0 == ID_TIMER_PORTAL_CHECK {
                    let _ = KillTimer(hwnd, ID_TIMER_PORTAL_CHECK);
                    let _ = ctx.tx.send(WorkerCmd::PortalTick);
                } else if wparam.0 == ID_TIMER_PAUSE_RESUME {
                    let resume_target = {
                        let mut st = lock_or_recover(&ctx.state);
                        if let Some(until) = st.paused_until {
                            if let Some(rem) = format_pause_remaining(until) {
                                if !st.switching {
                                    st.status_line = format!("Paused · {rem} left");
                                    st.tooltip = format!("LARP — Paused ({rem} remaining)");
                                }
                                None
                            } else {
                                st.paused_until = None;
                                st.paused_resume_mode.take()
                            }
                        } else {
                            None
                        }
                    };
                    if let Some(mode) = resume_target {
                        log_line(&format!("Quick Pause expired; resuming {mode:?}"));
                        trigger_mode_switch(hwnd, ctx, mode);
                    } else {
                        flyout::refresh_if_open();
                    }
                }
            }
            LRESULT(0)
        }
        WM_ARM_ADAPTIVE_RETRY => {
            if APP.get().is_some_and(|ctx| !is_cancelled(ctx, wparam.0 as u64)) {
                let _ = SetTimer(hwnd, ID_TIMER_ADAPTIVE_RETRY, lparam.0 as u32, None);
            }
            LRESULT(0)
        }
        WM_ARM_SELF_HEAL => {
            let _ = SetTimer(hwnd, ID_TIMER_SELF_HEAL, 8000, None);
            LRESULT(0)
        }
        WM_ARM_PORTAL_POLL => {
            let _ = SetTimer(hwnd, ID_TIMER_PORTAL_CHECK, 10000, None);
            LRESULT(0)
        }
        WM_STATE_UPDATED => {
            if let Some(ctx) = APP.get() {
                ensure_tray_icon(ctx, false);
                flyout::refresh_if_open();
                wizard::refresh_if_open();
            }
            LRESULT(0)
        }
        WM_SCM_CHANGED => {
            if let Some(ctx) = APP.get() {
                let _ = ctx.tx.send(WorkerCmd::ScmEvent(wparam.0, lparam.0 as u32));
            }
            LRESULT(0)
        }
        WM_NET_CHANGED => {
            if let Some(ctx) = APP.get() {
                if !ctx.net_change_pending.swap(true, Ordering::SeqCst) {
                    let _ = ctx.tx.send(WorkerCmd::NetworkChanged);
                }
            }
            LRESULT(0)
        }
        WM_WIFI_CHANGED => {
            let _ = KillTimer(hwnd, ID_TIMER_PORTAL_CHECK);
            if let Some(ctx) = APP.get() {
                let _ = ctx.tx.send(WorkerCmd::WifiChanged);
            }
            LRESULT(0)
        }
        WM_POWERBROADCAST => {
            let ev = wparam.0 as u32;
            if ev == PBT_APMRESUMEAUTOMATIC || ev == PBT_APMRESUMESUSPEND {
                if let Some(ctx) = APP.get() {
                    let _ = ctx.tx.send(WorkerCmd::PowerResume);
                }
            }
            LRESULT(1)
        }
        WM_FINISH_EXIT => {
            remove_tray_icon(hwnd);
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xffff;
            if let Some(ctx) = APP.get() {
                match id {
                    ID_MODE_NORMAL => trigger_mode_switch(hwnd, ctx, Mode::Normal),
                    ID_MODE_WARP => {
                        let transport = lock_or_recover(&ctx.state).config.warp_transport;
                        match warp_backend_status_for(transport) {
                            WarpBackendStatus::NotInstalled => {
                                let cfg = lock_or_recover(&ctx.state).config.clone();
                                show_manager_tab(
                                    &cfg,
                                    WizardStep::Engines,
                                    Vec::new(),
                                    ctx.hwnd_raw,
                                    WM_RELOAD_POOL.load(Ordering::Relaxed),
                                );
                            }
                            WarpBackendStatus::Locked => handle_enable_warp_admin(hwnd),
                            WarpBackendStatus::Ready => trigger_mode_switch(hwnd, ctx, Mode::Warp),
                        }
                    }
                    ID_MODE_VPN => {
                        let (has_servers, missing_eng) = {
                            let pool = lock_or_recover(&ctx.state).vpn_pool.clone();
                            (
                                !installed_vpn_servers(&pool).is_empty(),
                                has_pool_with_missing_engine(&pool),
                            )
                        };
                        if has_servers {
                            trigger_mode_switch(hwnd, ctx, Mode::Vpn);
                        } else if missing_eng {
                            let cfg = lock_or_recover(&ctx.state).config.clone();
                            show_manager_tab(
                                &cfg,
                                WizardStep::Engines,
                                Vec::new(),
                                ctx.hwnd_raw,
                                WM_RELOAD_POOL.load(Ordering::Relaxed),
                            );
                        } else {
                            let cfg = lock_or_recover(&ctx.state).config.clone();
                            show_manager_tab(
                                &cfg,
                                WizardStep::Configure,
                                Vec::new(),
                                ctx.hwnd_raw,
                                WM_RELOAD_POOL.load(Ordering::Relaxed),
                            );
                        }
                    }
                    ID_MODE_ADAPTIVE => {
                        let rules = AdaptiveConfig::load();
                        let needs_setup = {
                            let st = lock_or_recover(&ctx.state);
                            adaptive_activation_error(&rules, &st.vpn_pool, &st.config.vpn_selection).is_some()
                        };
                        if needs_setup {
                            let cfg = lock_or_recover(&ctx.state).config.clone();
                            show_manager_tab(
                                &cfg,
                                WizardStep::Adaptive,
                                Vec::new(),
                                ctx.hwnd_raw,
                                WM_RELOAD_POOL.load(Ordering::Relaxed),
                            );
                        } else {
                            trigger_mode_switch(hwnd, ctx, Mode::Adaptive);
                        }
                    }
                    ID_OPEN_ADAPTIVE_TAB => {
                        let cfg = lock_or_recover(&ctx.state).config.clone();
                        show_manager_tab(
                            &cfg,
                            WizardStep::Adaptive,
                            Vec::new(),
                            ctx.hwnd_raw,
                            WM_RELOAD_POOL.load(Ordering::Relaxed),
                        );
                    }
                    ID_PAUSE_5 => begin_pause(hwnd, ctx, 5),
                    ID_PAUSE_15 => begin_pause(hwnd, ctx, 15),
                    ID_PAUSE_30 => begin_pause(hwnd, ctx, 30),
                    ID_RESUME_PAUSE => {
                        let target = lock_or_recover(&ctx.state)
                            .paused_resume_mode
                            .unwrap_or(Mode::Warp);
                        trigger_mode_switch(hwnd, ctx, target);
                    }
                    ID_NEXT_VPN_SERVER => {
                        let _ = KillTimer(hwnd, ID_TIMER_PAUSE_RESUME);
                        let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
                        {
                            let mut st = lock_or_recover(&ctx.state);
                            st.paused_until = None;
                            st.paused_resume_mode = None;
                            st.pending_startup_target = None;
                            st.desired_mode = Mode::Vpn;
                            st.switching = true;
                            st.icon_state = IconState::Switching;
                            st.status_line = "Rotating to next VPN server...".to_string();
                            st.tooltip = "LARP — Rotating VPN server...".to_string();
                        }
                        ensure_tray_icon(ctx, false);
                        flyout::refresh_if_open();
                        ctx.self_heal_attempts.store(0, Ordering::SeqCst);
                        let _ = ctx.tx.send(WorkerCmd::NextVpnServer(gen_id));
                    }
                    ID_PROBE_POOL_NOW => {
                        let _ = ctx.tx.send(WorkerCmd::ProbePoolNow);
                    }
                    ID_VPN_AUTO => {
                        let _ = KillTimer(hwnd, ID_TIMER_PAUSE_RESUME);
                        let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
                        {
                            let mut st = lock_or_recover(&ctx.state);
                            st.paused_until = None;
                            st.paused_resume_mode = None;
                            st.pending_startup_target = None;
                            st.desired_mode = Mode::Vpn;
                            st.switching = true;
                            st.icon_state = IconState::Switching;
                            st.status_line = "Selecting fastest VPN server...".to_string();
                            st.tooltip = "LARP — Selecting fastest VPN server...".to_string();
                        }
                        ensure_tray_icon(ctx, false);
                        flyout::refresh_if_open();
                        ctx.self_heal_attempts.store(0, Ordering::SeqCst);
                        let _ = ctx.tx.send(WorkerCmd::SelectVpnServer("auto".to_string(), gen_id));
                    }
                    ID_ADD_CONFIGS => handle_add_configs(hwnd),
                    ID_SETUP_WIZARD => {
                        let cfg = lock_or_recover(&ctx.state).config.clone();
                        show_setup_wizard(&cfg, ctx.hwnd_raw, WM_RELOAD_POOL.load(Ordering::Relaxed));
                    }
                    x if x >= ID_VPN_SERVER_BASE => {
                        let idx = x - ID_VPN_SERVER_BASE;
                        let sel = lock_or_recover(&ctx.state)
                            .vpn_pool
                            .get(idx)
                            .map(|s| (s.id.clone(), s.label.clone()));
                        if let Some((sid, lbl)) = sel {
                            let _ = KillTimer(hwnd, ID_TIMER_PAUSE_RESUME);
                            let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
                            {
                                let mut st = lock_or_recover(&ctx.state);
                                st.paused_until = None;
                                st.paused_resume_mode = None;
                                st.pending_startup_target = None;
                                st.desired_mode = Mode::Vpn;
                                st.switching = true;
                                st.icon_state = IconState::Switching;
                                st.status_line = format!("Connecting to {lbl}...");
                                st.tooltip = format!("LARP — Connecting to {lbl}...");
                            }
                            ensure_tray_icon(ctx, false);
                            flyout::refresh_if_open();
                            ctx.self_heal_attempts.store(0, Ordering::SeqCst);
                            let _ = ctx.tx.send(WorkerCmd::SelectVpnServer(sid, gen_id));
                        }
                    }
                    ID_COPY_IP => {
                        let ip = lock_or_recover(&ctx.state).last_verified_ip.clone();
                        if let Some(ip) = ip {
                            copy_text_to_clipboard(hwnd, &ip);
                            log_line(&format!("Copied IP to clipboard: {ip}"));
                        }
                    }
                    ID_VERIFY_NOW => {
                        {
                            let mut st = lock_or_recover(&ctx.state);
                            st.switching = true;
                            st.status_line = "Verifying connection...".to_string();
                        }
                        flyout::refresh_if_open();
                        ctx.self_heal_attempts.store(0, Ordering::SeqCst);
                        let gen_id = ctx.switch_gen.load(Ordering::SeqCst);
                        let _ = ctx.tx.send(WorkerCmd::Verify(1, gen_id));
                    }
                    ID_AUTOSTART => {
                        let cur = is_autostart_enabled();
                        let ok = set_autostart(!cur);
                        log_line(&format!("Autostart set to {} -> ok={ok}", !cur));
                        wizard::refresh_if_open();
                    }
                    ID_KILL_SWITCH_TOGGLE => {
                        if query_state(SVC_KILLSWITCH) == SvcState::Missing {
                            if let Ok(sid) = current_user_sid() {
                                let pool_str = vpn_pool_path().to_string_lossy().into_owned();
                                let args = format!(
                                    "--enable-killswitch --pool-path {} --user-sid {}",
                                    quote_win_arg(&pool_str),
                                    sid
                                );
                                if launch_elevated_self(hwnd, &args).is_ok() {
                                    let mut st = lock_or_recover(&ctx.state);
                                    st.config.kill_switch = true;
                                    st.config.save();
                                }
                            }
                        } else {
                            {
                                let mut st = lock_or_recover(&ctx.state);
                                st.config.kill_switch = !st.config.kill_switch;
                                st.config.save();
                            }
                            let active = lock_or_recover(&ctx.state).active_mode;
                            sync_killswitch(ctx, active == Mode::Warp || active == Mode::Vpn);
                            flyout::refresh_if_open();
                        }
                    }
                    ID_NOTIFICATIONS => {
                        let mut st = lock_or_recover(&ctx.state);
                        st.config.notifications = !st.config.notifications;
                        st.config.save();
                    }
                    ID_WIFI_AUTOPROTECT => {
                        let enabled = {
                            let mut st = lock_or_recover(&ctx.state);
                            st.config.wifi_autoprotect = !st.config.wifi_autoprotect;
                            st.manual_override_ssid = None;
                            st.config.save();
                            st.config.wifi_autoprotect
                        };
                        log_line(&format!("Wi-Fi Auto-Protect set to {enabled}"));
                        if enabled {
                            let _ = ctx.tx.send(WorkerCmd::WifiChanged);
                        }
                    }
                    ID_WIFI_TARGET_WARP | ID_WIFI_TARGET_VPN => {
                        let mode = if id == ID_WIFI_TARGET_VPN { Mode::Vpn } else { Mode::Warp };
                        let mut st = lock_or_recover(&ctx.state);
                        st.config.wifi_protect_mode = mode;
                        st.config.save();
                    }
                    ID_WIFI_TRUST_CURRENT => {
                        let live_ssid = current_wifi_ssid();
                        let (ssid_opt, now_trusted) = {
                            let mut st = lock_or_recover(&ctx.state);
                            if let Some(ref s) = live_ssid {
                                st.current_ssid = Some(s.clone());
                            }
                            let ssid_opt = live_ssid.or_else(|| st.current_ssid.clone());
                            let mut now_trusted = false;
                            if let Some(ref ssid) = ssid_opt {
                                if let Some(pos) = st.config.trusted_ssids.iter().position(|x| x == ssid) {
                                    st.config.trusted_ssids.remove(pos);
                                } else {
                                    st.config.trusted_ssids.push(ssid.clone());
                                    st.manual_override_ssid = None;
                                    now_trusted = true;
                                }
                                st.config.save();
                            }
                            (ssid_opt, now_trusted)
                        };
                        if ssid_opt.is_some() {
                            log_line(&format!("Updated Wi-Fi trust status: trusted={now_trusted}"));
                            if !now_trusted {
                                let _ = ctx.tx.send(WorkerCmd::WifiChanged);
                            }
                        }
                    }
                    ID_HOTKEY_SETTING => {
                        let enabled = {
                            let mut st = lock_or_recover(&ctx.state);
                            st.config.hotkey_enabled = !st.config.hotkey_enabled;
                            st.config.save();
                            st.config.hotkey_enabled
                        };
                        sync_hotkey(hwnd, enabled);
                    }
                    ID_COPY_DIAGNOSTICS => {
                        let report = {
                            let st = lock_or_recover(&ctx.state);
                            build_diagnostics_report(
                                &st.config,
                                &st.vpn_pool,
                                st.active_mode,
                                st.active_vpn_id.as_deref(),
                                st.current_ssid.as_deref(),
                                &st.status_line,
                            )
                        };
                        copy_text_to_clipboard(hwnd, &report);
                        log_line("Copied sanitized diagnostics report to clipboard");
                    }
                    ID_STARTUP_NORMAL
                    | ID_STARTUP_WARP
                    | ID_STARTUP_VPN
                    | ID_STARTUP_ADAPTIVE
                    | ID_STARTUP_LAST => {
                        let mode = match id {
                            ID_STARTUP_WARP => StartupMode::Warp,
                            ID_STARTUP_VPN => StartupMode::Vpn,
                            ID_STARTUP_ADAPTIVE => StartupMode::Adaptive,
                            ID_STARTUP_LAST => StartupMode::Last,
                            _ => StartupMode::Normal,
                        };
                        let mut st = lock_or_recover(&ctx.state);
                        st.config.startup_mode = mode;
                        st.config.save();
                        log_line(&format!("Startup mode set to {}", mode.as_str()));
                    }
                    ID_ENABLE_WARP_ADMIN => handle_enable_warp_admin(hwnd),
                    ID_THEME_SYSTEM | ID_THEME_DARK | ID_THEME_LIGHT => {
                        let mode = match id {
                            ID_THEME_DARK => ThemeMode::Dark,
                            ID_THEME_LIGHT => ThemeMode::Light,
                            _ => ThemeMode::System,
                        };
                        {
                            let mut st = lock_or_recover(&ctx.state);
                            st.config.theme = mode;
                            st.config.save();
                        }
                        let _ = apply_theme(mode);
                        rebuild_icons(ctx, 0);
                        ensure_tray_icon(ctx, false);
                        flyout::refresh_if_open();
                        wizard::refresh_theme_if_open();
                    }
                    ID_OPEN_LOG => {
                        let p = to_wide(&log_path().to_string_lossy());
                        let op = to_wide("open");
                        let _ = ShellExecuteW(
                            hwnd,
                            PCWSTR(op.as_ptr()),
                            PCWSTR(p.as_ptr()),
                            PCWSTR::null(),
                            PCWSTR::null(),
                            SW_SHOWNORMAL,
                        );
                    }
                    ID_DISCONNECT_EXIT => {
                        let _ = UnregisterHotKey(hwnd, ID_HOTKEY_TOGGLE);
                        {
                            let mut st = lock_or_recover(&ctx.state);
                            st.switching = true;
                            st.icon_state = IconState::Switching;
                            st.status_line = "Disconnecting before exit...".to_string();
                            st.tooltip = "LARP — Disconnecting...".to_string();
                        }
                        ensure_tray_icon(ctx, false);
                        let _ = ctx.tx.send(WorkerCmd::DisconnectAndExit);
                    }
                    ID_EXIT => {
                        let _ = UnregisterHotKey(hwnd, ID_HOTKEY_TOGGLE);
                        stop_adaptive_router_and_pac(ctx);
                        remove_tray_icon(hwnd);
                        let _ = ctx.tx.send(WorkerCmd::Shutdown);
                        let _ = DestroyWindow(hwnd);
                    }
                    _ => {}
                }
            }
            LRESULT(0)
        }
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                let _ = UnregisterHotKey(hwnd, ID_HOTKEY_TOGGLE);
                if let Some(ctx) = APP.get() {
                    stop_killswitch_on_exit(ctx);
                    stop_adaptive_router_and_pac(ctx);
                }
                remove_tray_icon(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let _ = KillTimer(hwnd, ID_TIMER_PAUSE_RESUME);
            let _ = UnregisterHotKey(hwnd, ID_HOTKEY_TOGGLE);
            if let Some(ctx) = APP.get() {
                stop_adaptive_router_and_pac(ctx);
            }
            remove_tray_icon(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn main() {
    let mut open_files_from_cli: Vec<PathBuf> = Vec::new();
    match try_handle_cli() {
        Some(CliStartupAction::Exit(code)) => std::process::exit(code),
        Some(CliStartupAction::OpenManagerWithFiles(files)) => open_files_from_cli = files,
        None => {}
    }

    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);

        let cfg = AppConfig::load();
        let theme_ok = apply_theme(cfg.theme);

        let mutex_name = to_wide("Local\\LarpTrayMutex");
        let mutex_handle = CreateMutexW(None, true, PCWSTR(mutex_name.as_ptr()));
        let already = GetLastError() == ERROR_ALREADY_EXISTS;
        if already {
            let class_name = to_wide("LarpTrayWindowClass");
            if let Ok(existing) = FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) {
                if !existing.0.is_null() {
                    let _ = PostMessageW(existing, WM_SHOW_MENU, WPARAM(0), LPARAM(0));
                }
            }
            if let Ok(h) = mutex_handle {
                let _ = CloseHandle(h);
            }
            return;
        }

        adaptive::recover_stale_pac_on_startup();

        let tb_msg_name = to_wide("TaskbarCreated");
        WM_TASKBAR_CREATED.store(RegisterWindowMessageW(PCWSTR(tb_msg_name.as_ptr())), Ordering::Relaxed);
        let reload_msg_name = to_wide("LARP_ReloadPool");
        WM_RELOAD_POOL.store(RegisterWindowMessageW(PCWSTR(reload_msg_name.as_ptr())), Ordering::Relaxed);
        let wiz_msg_name = to_wide("LARP_ShowWizard");
        WM_SHOW_WIZARD.store(RegisterWindowMessageW(PCWSTR(wiz_msg_name.as_ptr())), Ordering::Relaxed);
        let fly_msg_name = to_wide("LARP_ShowFlyout");
        WM_SHOW_FLYOUT.store(RegisterWindowMessageW(PCWSTR(fly_msg_name.as_ptr())), Ordering::Relaxed);
        let maint_msg_name = to_wide("LARP_MaintenanceState");
        WM_MAINTENANCE_STATE.store(RegisterWindowMessageW(PCWSTR(maint_msg_name.as_ptr())), Ordering::Relaxed);

        let hinstance = GetModuleHandleW(None).unwrap_or_default();
        let class_name = to_wide("LarpTrayWindowClass");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance.into(),
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let title = to_wide("LARP");
        let Ok(hwnd) = CreateWindowExW(
            Default::default(),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            0,
            0,
            None,
            None,
            hinstance,
            None,
        ) else {
            log_line("CreateWindowExW failed");
            return;
        };

        sync_hotkey(hwnd, cfg.hotkey_enabled);

        let vpn_pool = load_vpn_pool();
        let startup_target = resolve_startup_target(&cfg, AdaptiveConfig::load().enabled);
        let (live, live_vpn_id) = enforce_startup_cleanliness(startup_target, &vpn_pool);
        let initial_icon = match live {
            Mode::Normal => IconState::Normal,
            Mode::Warp => IconState::Warp,
            Mode::Vpn => active_vpn_icon(&vpn_pool, live_vpn_id.as_deref()),
            Mode::Adaptive => IconState::Adaptive,
        };
        let initial_ssid = current_wifi_ssid();

        let icons = build_icon_set(tray_icon_size_for_dpi(0), is_system_taskbar_light_theme());
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<WorkerCmd>();
        let ctx = Arc::new(AppContext {
            hwnd_raw: hwnd.0 as isize,
            state: Mutex::new(SharedState {
                desired_mode: live,
                active_mode: live,
                icon_state: initial_icon,
                status_line: format!("{} · checking...", live.short_label()),
                tooltip: format!("LARP — {}", live.label()),
                switching: false,
                config: cfg.clone(),
                vpn_pool: vpn_pool.clone(),
                active_vpn_id: live_vpn_id,
                last_rtts: HashMap::new(),
                pending_balloon: None,
                last_direct_ip: None,
                last_direct_loc: None,
                last_direct_ipv6: None,
                last_verified_ip: None,
                ipv6_leak_warning: false,
                connected_since: (live != Mode::Normal).then(Instant::now),
                current_ssid: initial_ssid.clone(),
                manual_override_ssid: None,
                paused_until: None,
                paused_resume_mode: None,
                pending_startup_target: None,
                startup_retry_count: 0,
                adaptive_ip_conflict: false,
            }),
            tx: tx.clone(),
            icons: Mutex::new(icons),
            current_dpi: AtomicU32::new(0),
            tag_registry: Mutex::new(Vec::new()),
            active_watcher_flags: Mutex::new(HashMap::new()),
            cf_watcher_spawned: Arc::new(AtomicBool::new(false)),
            native_warp_watcher_spawned: Arc::new(AtomicBool::new(false)),
            masque_warp_watcher_spawned: Arc::new(AtomicBool::new(false)),
            adaptive_router: Mutex::new(None),
            ks_mode: AtomicU8::new(KS_OFF),
            maintenance_until: Mutex::new(None),
            shutdown: Arc::clone(&shutdown),
            tray_added: AtomicBool::new(false),
            tray_retries: AtomicU32::new(0),
            self_heal_attempts: AtomicU32::new(0),
            vpn_stall_recovered: AtomicBool::new(false),
            portal_checks: AtomicU32::new(0),
            switch_gen: AtomicU64::new(1),
            net_change_pending: AtomicBool::new(false),
        });
        let _ = APP.set(Arc::clone(&ctx));
        log_line(&format!(
            "LARP v{APP_VERSION} started; theme_api={theme_ok} ({}); live_mode={live:?}; pool_size={}; wifi_connected={}",
            cfg.theme.as_str(),
            vpn_pool.len(),
            initial_ssid.is_some()
        ));

        ensure_tray_icon(&ctx, true);
        spawn_worker(Arc::clone(&ctx), rx);
        ensure_watchers_for_pool(&ctx, &vpn_pool);
        let _net_watcher = register_network_watcher(hwnd.0 as isize, WM_NET_CHANGED);
        let _wifi_watcher = register_wifi_watcher(hwnd.0 as isize, WM_WIFI_CHANGED);

        if !open_files_from_cli.is_empty() {
            show_manager_tab(
                &cfg,
                WizardStep::Configure,
                open_files_from_cli,
                hwnd.0 as isize,
                WM_RELOAD_POOL.load(Ordering::Relaxed),
            );
        } else if should_auto_open_wizard(&cfg, vpn_pool.len(), has_flag("--wizard")) {
            show_setup_wizard(&cfg, hwnd.0 as isize, WM_RELOAD_POOL.load(Ordering::Relaxed));
        }

        if live == Mode::Normal && startup_target != Mode::Normal {
            {
                let mut st = lock_or_recover(&ctx.state);
                st.pending_startup_target = Some(startup_target);
                st.startup_retry_count = 0;
            }
            let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = tx.send(WorkerCmd::Switch(startup_target, gen_id));
        } else {
            let gen_id = ctx.switch_gen.load(Ordering::SeqCst);
            let _ = tx.send(WorkerCmd::Verify(1, gen_id));
            if cfg.wifi_autoprotect && live == Mode::Normal {
                let _ = tx.send(WorkerCmd::WifiChanged);
            }
        }

        if has_flag("--flyout") {
            flyout::open_flyout_force(hwnd);
        }

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        shutdown.store(true, Ordering::SeqCst);
        let _ = tx.send(WorkerCmd::Shutdown);
        stop_adaptive_router_and_pac(&ctx);
        drop(_wifi_watcher);
        drop(_net_watcher);

        for raw in *lock_or_recover(&ctx.icons) {
            let h = HICON(raw as *mut core::ffi::c_void);
            if !h.is_invalid() {
                let _ = DestroyIcon(h);
            }
        }
        if let Ok(h) = mutex_handle {
            let _ = CloseHandle(h);
        }
        CoUninitialize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_recheck_backs_off_to_one_minute() {
        assert_eq!(adaptive_retry_delay_ms(0), 3_000);
        assert_eq!(adaptive_retry_delay_ms(1), 10_000);
        assert_eq!(adaptive_retry_delay_ms(2), 30_000);
        assert_eq!(adaptive_retry_delay_ms(3), 60_000);
        assert_eq!(adaptive_retry_delay_ms(40), 60_000);
    }

    #[test]
    fn maps_expected_active_service_name() {
        let pool = vec![VpnServer {
            id: "sg1".into(),
            service_name: "WireGuardTunnel$larp_sg1".into(),
            label: "Singapore #1".into(),
            country: "SG".into(),
            endpoint_ip: "198.51.100.10".into(),
            engine: TunnelEngine::WireGuard,
            endpoint_port: 51820,
            proto_tcp: false,
        }];
        let stopped = |_: &str| SvcState::Stopped;
        assert_eq!(expected_active_service(Mode::Normal, None, &pool, stopped), None);
        assert_eq!(expected_active_service(Mode::Warp, None, &pool, stopped), Some(SVC_CF_WARP));
        for active in [SVC_NATIVE_WARP, SVC_MASQUE_WARP] {
            let state = |name: &str| {
                if name == active { SvcState::Running } else { SvcState::Stopped }
            };
            assert_eq!(expected_active_service(Mode::Warp, None, &pool, state), Some(active));
        }
        assert_eq!(
            expected_active_service(Mode::Vpn, Some("sg1"), &pool, stopped),
            Some("WireGuardTunnel$larp_sg1")
        );
    }

    #[test]
    fn builds_failover_candidate_order() {
        let make_srv = |id: &str, ip: &str| VpnServer {
            id: id.into(),
            service_name: format!("s_{id}"),
            label: id.to_uppercase(),
            country: "SG".into(),
            endpoint_ip: ip.into(),
            engine: TunnelEngine::WireGuard,
            endpoint_port: 51820,
            proto_tcp: false,
        };
        let pool = vec![
            make_srv("sg1", "1.1.1.1"),
            make_srv("sg2", "1.1.1.2"),
            make_srv("nl1", "1.1.1.3"),
        ];
        let stats = vec![
            ProbeStat {
                server: pool[1].clone(),
                avg_rtt_ms: Some(80),
                jitter_ms: 2,
                replies: 2,
                score: 82,
            },
            ProbeStat {
                server: pool[2].clone(),
                avg_rtt_ms: Some(160),
                jitter_ms: 2,
                replies: 2,
                score: 162,
            },
            ProbeStat {
                server: pool[0].clone(),
                avg_rtt_ms: Some(75),
                jitter_ms: 1,
                replies: 2,
                score: 76,
            },
        ];
        let pinned_order: Vec<_> = build_vpn_candidates(&pool, &stats, Some("nl1"), None)
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(pinned_order, vec!["nl1", "sg2", "sg1"]);

        let rot_order: Vec<_> = build_vpn_candidates(&pool, &stats, None, Some("sg1"))
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(rot_order, vec!["sg2", "nl1", "sg1"]);
    }

    #[test]
    fn bypasses_net_cooldown_when_in_error_state() {
        assert!(should_skip_net_verify_cooldown(false, 5));
        assert!(!should_skip_net_verify_cooldown(false, 15));
        assert!(!should_skip_net_verify_cooldown(true, 1));
    }

    #[test]
    fn classifies_duplicate_tunnel_ip_error_and_stops_retry_storm() {
        assert!(is_duplicate_tunnel_ip_error(
            "LarpWgTunnel$larp_jpfree12_sec exited with error code 5010"
        ));
        assert!(!is_duplicate_tunnel_ip_error(
            "LarpWgTunnel$larp_jpfree12_sec exited with error code 5"
        ));
        assert!(!is_duplicate_tunnel_ip_error(
            "Timed out waiting for service to start"
        ));

        let is_error = true;
        let ip_conflict = true;
        let transient_error = is_error && !ip_conflict;
        assert!(should_skip_net_verify_cooldown(transient_error, 3));
    }

    #[test]
    fn formats_session_uptime_pause_and_selects_awg_icon() {
        assert_eq!(format_uptime(Duration::from_secs(30)), "<1m");
        assert_eq!(format_uptime(Duration::from_secs(720)), "12m");
        assert_eq!(format_uptime(Duration::from_secs(8100)), "2h 15m");
        assert_eq!(
            format_pause_remaining(Instant::now() + Duration::from_secs(125)).as_deref(),
            Some("3m")
        );

        let pool = vec![
            VpnServer {
                id: "wg1".into(),
                service_name: "WireGuardTunnel$larp_wg1".into(),
                label: "WG1".into(),
                country: "SG".into(),
                endpoint_ip: "1.1.1.1".into(),
                engine: TunnelEngine::WireGuard,
                endpoint_port: 51820,
                proto_tcp: false,
            },
            VpnServer {
                id: "awg1".into(),
                service_name: "AmneziaWGTunnel$larp_awg1".into(),
                label: "AWG1".into(),
                country: "DE".into(),
                endpoint_ip: "1.1.1.2".into(),
                engine: TunnelEngine::AmneziaWg,
                endpoint_port: 51820,
                proto_tcp: false,
            },
        ];
        assert_eq!(active_vpn_icon(&pool, Some("wg1")), IconState::Vpn);
        assert_eq!(active_vpn_icon(&pool, Some("awg1")), IconState::VpnAwg);
    }

    #[test]
    fn formats_known_and_fallback_locations_and_unknown_vpn() {
        assert_eq!(format_location("IN", "BOM"), "Mumbai (BOM)");
        assert_eq!(format_location("SG", "SIN"), "Singapore (SIN)");
        assert_eq!(format_location("CH", "ZRH"), "CH (ZRH)");
        assert_eq!(format_location("", ""), "Verified");
        assert_eq!(expected_active_service(Mode::Vpn, Some("missing"), &[], |_| SvcState::Stopped), None);
    }

    #[test]
    fn startup_target_falls_back_when_adaptive_disabled_and_pause_skips_last_mode() {
        let mut cfg = AppConfig {
            startup_mode: StartupMode::Adaptive,
            last_mode: Mode::Adaptive,
            ..Default::default()
        };
        assert_eq!(resolve_startup_target(&cfg, false), Mode::Normal);
        assert_eq!(resolve_startup_target(&cfg, true), Mode::Adaptive);
        cfg.startup_mode = StartupMode::Last;
        assert_eq!(resolve_startup_target(&cfg, false), Mode::Normal);
        assert_eq!(resolve_startup_target(&cfg, true), Mode::Adaptive);
        assert!(!should_persist_last_mode(true));
        assert!(should_persist_last_mode(false));
    }

    #[test]
    fn retries_startup_target_only_while_idle_unpaused_and_under_limit() {
        assert_eq!(
            should_retry_startup_target(Some(Mode::Warp), 0, Mode::Normal, false, false),
            Some(Mode::Warp)
        );
        assert_eq!(
            should_retry_startup_target(Some(Mode::Vpn), 1, Mode::Normal, false, false),
            Some(Mode::Vpn)
        );
        assert_eq!(
            should_retry_startup_target(Some(Mode::Warp), 2, Mode::Normal, false, false),
            None
        );
        assert_eq!(
            should_retry_startup_target(Some(Mode::Normal), 0, Mode::Normal, false, false),
            None
        );
        assert_eq!(
            should_retry_startup_target(None, 0, Mode::Normal, false, false),
            None
        );
        assert_eq!(
            should_retry_startup_target(Some(Mode::Warp), 0, Mode::Warp, false, false),
            None
        );
        assert_eq!(
            should_retry_startup_target(Some(Mode::Warp), 0, Mode::Normal, true, false),
            None
        );
        assert_eq!(
            should_retry_startup_target(Some(Mode::Warp), 0, Mode::Normal, false, true),
            None
        );
    }
}
