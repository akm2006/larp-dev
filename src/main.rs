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
    staged_files_need_ovpn_auth, try_handle_cli, warp_backend_status, CliStartupAction,
    COPYDATA_STAGED_FILES_MAGIC,
};
use warp_cli::{
    connect_official_warp, disconnect_and_stop_official_warp, query_warp_status, WarpCliState,
};
use wifi::{current_wifi_ssid, evaluate_wifi_autoprotect, register_wifi_watcher, WifiDecision};
use wizard::{
    prompt_ovpn_credentials, should_auto_open_wizard, show_manager_tab, show_setup_wizard,
    WizardStep,
};

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, GlobalFree, ERROR_ALREADY_EXISTS, HANDLE, HWND, LPARAM, LRESULT,
    POINT, WPARAM,
};
use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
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
const WM_STATE_UPDATED: u32 = WM_APP + 2;
const WM_SCM_CHANGED: u32 = WM_APP + 3;
const WM_NET_CHANGED: u32 = WM_APP + 4;
const WM_SHOW_MENU: u32 = WM_APP + 5;
const WM_ARM_SELF_HEAL: u32 = WM_APP + 6;
const WM_FINISH_EXIT: u32 = WM_APP + 7;
const WM_WIFI_CHANGED: u32 = WM_APP + 8;
const WM_ARM_PORTAL_POLL: u32 = WM_APP + 9;
const WM_ARM_ADAPTIVE_RETRY: u32 = WM_APP + 10;

const ID_TIMER_TRAY_RETRY: usize = 1;
const ID_TIMER_SELF_HEAL: usize = 2;
const ID_TIMER_PORTAL_CHECK: usize = 3;
const ID_TIMER_PAUSE_RESUME: usize = 4;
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
const ID_PROBE_POOL_NOW: usize = 1011;
const ID_AUTOSTART: usize = 1020;
const ID_NOTIFICATIONS: usize = 1021;
const ID_KILL_SWITCH_TOGGLE: usize = 1022;
const ID_STARTUP_NORMAL: usize = 1030;
const ID_STARTUP_WARP: usize = 1031;
const ID_STARTUP_VPN: usize = 1032;
const ID_STARTUP_LAST: usize = 1033;
const ID_STARTUP_ADAPTIVE: usize = 1034;
const ID_ENABLE_WARP_ADMIN: usize = 1038;
pub(crate) const ID_COPY_DIAGNOSTICS: usize = 1041;
pub(crate) const ID_SETUP_WIZARD: usize = 1043;
const ID_ADD_CONFIGS: usize = 1044;
const ID_VPN_AUTO: usize = 1045;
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
const ID_WIFI_AUTOPROTECT: usize = 1070;
const ID_WIFI_TARGET_WARP: usize = 1071;
const ID_WIFI_TARGET_VPN: usize = 1072;
pub(crate) const ID_WIFI_TRUST_CURRENT: usize = 1073;
const ID_HOTKEY_SETTING: usize = 1074;
pub(crate) const ID_VPN_SERVER_BASE: usize = 2000;

const TAG_CF_WARP: usize = 1;
const TAG_NATIVE_WARP: usize = 2;
const TAG_MASQUE_WARP: usize = 3;
const TAG_VPN_BASE: usize = 100;

enum WorkerCmd {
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

struct SharedState {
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
}

struct AppContext {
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
}

static APP: OnceLock<Arc<AppContext>> = OnceLock::new();
static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static WM_RELOAD_POOL: AtomicU32 = AtomicU32::new(0);
static WM_SHOW_WIZARD: AtomicU32 = AtomicU32::new(0);
static WM_SHOW_FLYOUT: AtomicU32 = AtomicU32::new(0);
static WM_MAINTENANCE_STATE: AtomicU32 = AtomicU32::new(0);

pub(crate) fn set_maintenance_active(active: bool) {
    if let Some(ctx) = APP.get() {
        *ctx.maintenance_until.lock().unwrap() =
            active.then(|| Instant::now() + Duration::from_secs(90));
        if active {
            let mut st = ctx.state.lock().unwrap();
            st.icon_state = IconState::Switching;
            st.status_line = "Updating WARP edge...".to_string();
            st.tooltip = "LARP — Updating WARP edge...".to_string();
            drop(st);
            notify_ui(ctx);
        }
    }
}

fn is_maintenance_active(ctx: &AppContext) -> bool {
    let mut guard = ctx.maintenance_until.lock().unwrap();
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
            set_preferred: std::mem::transmute(p135),
            flush_menus: p136.map(|f| std::mem::transmute(f)),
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
        let mut guard = ctx.icons.lock().unwrap();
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

fn friendly_colo(colo: &str) -> &'static str {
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

fn format_location(loc: &str, colo: &str) -> String {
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
    let mins = (secs + 59) / 60;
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

fn active_vpn_icon(pool: &[VpnServer], active_vpn_id: Option<&str>) -> IconState {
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

fn ensure_tray_icon(ctx: &AppContext, force_add: bool) {
    let (icon_state, tooltip, balloon) = {
        let mut st = ctx.state.lock().unwrap();
        let b = st.pending_balloon.take();
        (st.icon_state, st.tooltip.clone(), b)
    };

    let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
    let hicon_raw = ctx.icons.lock().unwrap()[icon_index(icon_state)];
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
            if tries == 0 || tries % 10 == 0 {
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

fn engine_exe_installed(engine: TunnelEngine) -> bool {
    match engine {
        TunnelEngine::NativeWg => wireguard_dll_path().is_some(),
        TunnelEngine::WireGuard => wireguard_exe_path().is_some(),
        TunnelEngine::AmneziaWg => amneziawg_exe_path().is_some(),
        TunnelEngine::OpenVpn => openvpn_exe_path().is_some(),
    }
}

fn installed_vpn_servers(pool: &[VpnServer]) -> Vec<VpnServer> {
    pool.iter()
        .filter(|s| query_state(&s.service_name) != SvcState::Missing && engine_exe_installed(s.engine))
        .cloned()
        .collect()
}

fn has_pool_with_missing_engine(pool: &[VpnServer]) -> bool {
    !pool.is_empty()
        && pool
            .iter()
            .any(|s| !engine_exe_installed(s.engine) || query_state(&s.service_name) == SvcState::Missing)
}

fn is_official_warp_connected() -> bool {
    query_state(SVC_CF_WARP) == SvcState::Running
        && matches!(query_warp_status(), Ok(WarpCliState::Connected))
}

fn is_any_warp_running() -> bool {
    query_state(SVC_NATIVE_WARP) == SvcState::Running
        || query_state(SVC_MASQUE_WARP) == SvcState::Running
        || is_official_warp_connected()
}

fn detect_live_mode(pool: &[VpnServer]) -> (Mode, Option<String>) {
    let adaptive_live = APP
        .get()
        .is_some_and(|c| c.adaptive_router.lock().unwrap().is_some())
        || query_state(SVC_SINGBOX) == SvcState::Running
        || query_state(SVC_NATIVE_WARP_SEC) == SvcState::Running
        || pool.iter().any(|s| {
            matches!(s.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn)
                && query_state(&format!("{}_sec", s.service_name)) == SvcState::Running
        });
    if adaptive_live {
        return (Mode::Adaptive, None);
    }
    if is_any_warp_running() {
        return (Mode::Warp, None);
    }
    for s in pool {
        if query_state(&s.service_name) == SvcState::Running {
            return (Mode::Vpn, Some(s.id.clone()));
        }
    }
    (Mode::Normal, None)
}

fn expected_active_service<'a>(
    mode: Mode,
    active_vpn_id: Option<&str>,
    pool: &'a [VpnServer],
    state: impl Fn(&str) -> SvcState,
) -> Option<&'a str> {
    match mode {
        Mode::Normal | Mode::Adaptive => None,
        Mode::Warp => {
            if state(SVC_NATIVE_WARP) == SvcState::Running {
                Some(SVC_NATIVE_WARP)
            } else if state(SVC_MASQUE_WARP) == SvcState::Running {
                Some(SVC_MASQUE_WARP)
            } else {
                Some(SVC_CF_WARP)
            }
        }
        Mode::Vpn => active_vpn_id
            .and_then(|id| pool.iter().find(|s| s.id == id))
            .map(|s| s.service_name.as_str()),
    }
}

fn service_for_tag(ctx: &AppContext, tag: usize) -> Option<String> {
    match tag {
        TAG_CF_WARP => Some(SVC_CF_WARP.to_string()),
        TAG_NATIVE_WARP => Some(SVC_NATIVE_WARP.to_string()),
        TAG_MASQUE_WARP => Some(SVC_MASQUE_WARP.to_string()),
        t if t >= TAG_VPN_BASE => ctx
            .tag_registry
            .lock()
            .unwrap()
            .get(t - TAG_VPN_BASE)
            .cloned(),
        _ => None,
    }
}

fn ensure_watchers_for_pool(ctx: &AppContext, pool: &[VpnServer]) {
    let mut reg = ctx.tag_registry.lock().unwrap();
    let mut active_map = ctx.active_watcher_flags.lock().unwrap();
    let hwnd_raw = ctx.hwnd_raw;

    if reg.is_empty() {
        reg.push(String::new());
    }

    if !ctx.cf_watcher_spawned.load(Ordering::SeqCst)
        && query_state(SVC_CF_WARP) != SvcState::Missing
        && !ctx.cf_watcher_spawned.swap(true, Ordering::SeqCst)
    {
        spawn_service_watcher(
            SVC_CF_WARP,
            hwnd_raw,
            WM_SCM_CHANGED,
            TAG_CF_WARP,
            Arc::clone(&ctx.shutdown),
            Some(Arc::clone(&ctx.cf_watcher_spawned)),
        );
    }

    if !ctx.native_warp_watcher_spawned.load(Ordering::SeqCst)
        && query_state(SVC_NATIVE_WARP) != SvcState::Missing
        && !ctx.native_warp_watcher_spawned.swap(true, Ordering::SeqCst)
    {
        spawn_service_watcher(
            SVC_NATIVE_WARP,
            hwnd_raw,
            WM_SCM_CHANGED,
            TAG_NATIVE_WARP,
            Arc::clone(&ctx.shutdown),
            Some(Arc::clone(&ctx.native_warp_watcher_spawned)),
        );
    }

    if !ctx.masque_warp_watcher_spawned.load(Ordering::SeqCst)
        && query_state(SVC_MASQUE_WARP) != SvcState::Missing
        && !ctx.masque_warp_watcher_spawned.swap(true, Ordering::SeqCst)
    {
        spawn_service_watcher(
            SVC_MASQUE_WARP,
            hwnd_raw,
            WM_SCM_CHANGED,
            TAG_MASQUE_WARP,
            Arc::clone(&ctx.shutdown),
            Some(Arc::clone(&ctx.masque_warp_watcher_spawned)),
        );
    }

    let services = std::iter::once(SVC_NATIVE_WARP_SEC.to_owned()).chain(
        pool.iter().flat_map(|server| {
            [
                Some(server.service_name.clone()),
                matches!(server.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn)
                    .then(|| format!("{}_sec", server.service_name)),
            ]
            .into_iter()
            .flatten()
        }),
    );
    for service in services {
        if query_state(&service) == SvcState::Missing
            || active_map.get(&service).is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            continue;
        }
        let tag_idx = if let Some(pos) = reg.iter().position(|name| name == &service) {
            pos
        } else {
            let idx = reg.len();
            reg.push(service.clone());
            idx
        };
        let flag = Arc::new(AtomicBool::new(true));
        active_map.insert(service.clone(), Arc::clone(&flag));
        spawn_service_watcher(
            service,
            hwnd_raw,
            WM_SCM_CHANGED,
            TAG_VPN_BASE + tag_idx,
            Arc::clone(&ctx.shutdown),
            Some(flag),
        );
    }
}

fn enforce_startup_cleanliness(startup_target: Mode, pool: &[VpnServer]) -> (Mode, Option<String>) {
    // Stop any secondary Adaptive adapters left running from an unexpected crash.
    if query_state(SVC_NATIVE_WARP_SEC) == SvcState::Running {
        let _ = stop_service_and_wait(SVC_NATIVE_WARP_SEC, Duration::from_secs(8));
    }
    for s in pool {
        if matches!(s.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn) {
            let sec = format!("{}_sec", s.service_name);
            if query_state(&sec) == SvcState::Running {
                let _ = stop_service_and_wait(&sec, Duration::from_secs(8));
            }
        }
    }

    let cf_running = query_state(SVC_CF_WARP) == SvcState::Running;
    let cf_connected = cf_running && matches!(query_warp_status(), Ok(WarpCliState::Connected));

    if cf_running && !cf_connected && startup_target != Mode::Warp {
        log_line("Stopping idle disconnected CloudflareWARP service on startup");
        let _ = disconnect_and_stop_official_warp();
    }

    let native_warp_running = query_state(SVC_NATIVE_WARP) == SvcState::Running;
    let masque_warp_running = query_state(SVC_MASQUE_WARP) == SvcState::Running;
    let warp_active = cf_connected || native_warp_running || masque_warp_running;

    if native_warp_running && masque_warp_running {
        let _ = stop_service_and_wait(SVC_MASQUE_WARP, Duration::from_secs(8));
    }

    let running_vpns: Vec<&VpnServer> = pool
        .iter()
        .filter(|s| query_state(&s.service_name) == SvcState::Running)
        .collect();

    let total_tunnels = (warp_active as usize) + running_vpns.len();
    if total_tunnels > 1 {
        log_line("Multiple tunnels detected running on startup; enforcing single active tunnel");
        let keep_first_vpn = !warp_active;
        for (i, s) in running_vpns.iter().enumerate() {
            if !(keep_first_vpn && i == 0) {
                let _ = stop_service_and_wait(&s.service_name, Duration::from_secs(10));
            }
        }
    }

    detect_live_mode(pool)
}

const KS_OFF: u8 = 0;
const KS_PER_APP_ONLY: u8 = 1;
const KS_GLOBAL: u8 = 2;

fn sync_killswitch(ctx: &AppContext, allow_global: bool) {
    let st = query_state(SVC_KILLSWITCH);
    if st == SvcState::Missing {
        ctx.ks_mode.store(KS_OFF, Ordering::SeqCst);
        return;
    }
    let cfg_ks = ctx.state.lock().unwrap().config.kill_switch;
    let has_locked_apps = !AdaptiveConfig::load().locked_apps.is_empty();
    let desired = if allow_global && cfg_ks {
        KS_GLOBAL
    } else if has_locked_apps {
        KS_PER_APP_ONLY
    } else {
        KS_OFF
    };
    if desired == KS_OFF {
        if st != SvcState::Stopped {
            if let Err(e) = stop_service_and_wait(SVC_KILLSWITCH, Duration::from_secs(6)) {
                log_line(&format!("Warning: failed stopping KillSwitch: {e}"));
            }
        }
        ctx.ks_mode.store(KS_OFF, Ordering::SeqCst);
        return;
    }
    let current = ctx.ks_mode.load(Ordering::SeqCst);
    if st == SvcState::Running && current == desired {
        return;
    }
    if st != SvcState::Stopped {
        let _ = stop_service_and_wait(SVC_KILLSWITCH, Duration::from_secs(6));
    }
    let res = if desired == KS_GLOBAL {
        start_service_and_wait(SVC_KILLSWITCH, Duration::from_secs(6))
    } else {
        start_service_with_arg_and_wait(SVC_KILLSWITCH, "per-app-only", Duration::from_secs(6))
    };
    match res {
        Ok(()) => ctx.ks_mode.store(desired, Ordering::SeqCst),
        Err(e) => log_line(&format!("Warning: failed starting KillSwitch (mode={desired}): {e}")),
    }
}

fn stop_killswitch_on_exit(ctx: &AppContext) {
    let st = query_state(SVC_KILLSWITCH);
    if st != SvcState::Missing && st != SvcState::Stopped {
        if let Err(e) = stop_service_and_wait(SVC_KILLSWITCH, Duration::from_secs(6)) {
            log_line(&format!("Warning: failed stopping KillSwitch on exit: {e}"));
        }
    }
    ctx.ks_mode.store(KS_OFF, Ordering::SeqCst);
}

fn stop_singbox_if_running() {
    let st = query_state(SVC_SINGBOX);
    if st != SvcState::Stopped && st != SvcState::Missing {
        if let Err(e) = stop_service_and_wait(SVC_SINGBOX, Duration::from_secs(8)) {
            log_line(&format!("Warning: failed stopping LarpSingBox: {e}"));
        }
    }
}

fn write_singbox_runtime_meta(vpn_selection: &str, ovpn_socks_port: Option<u16>) {
    let mut body = format!("vpn_selection={vpn_selection}\n");
    if let Some(p) = ovpn_socks_port {
        body.push_str(&format!("ovpn_socks_port={p}\n"));
    }
    let path = app_data_dir().join(singbox::SINGBOX_RUNTIME_FILE);
    let _ = crate::setup::replace_protected_file(&path, body.as_bytes());
}

fn stop_adaptive_router_and_pac(ctx: &AppContext) {
    stop_singbox_if_running();
    let mut slot = ctx.adaptive_router.lock().unwrap();
    if let Err(error) = adaptive::restore_system_pac() {
        log_line(&format!("Failed restoring Windows proxy settings: {error}"));
    }
    if let Some(router) = slot.take() {
        router.stop();
    }
}

fn stop_all_tunnels(keep_service: Option<&str>, pool: &[VpnServer]) -> Result<(), String> {
    if keep_service != Some(SVC_SINGBOX) {
        let st = query_state(SVC_SINGBOX);
        if st != SvcState::Stopped && st != SvcState::Missing {
            stop_service_and_wait(SVC_SINGBOX, Duration::from_secs(8))?;
        }
    }
    if keep_service != Some(SVC_CF_WARP) {
        let st = query_state(SVC_CF_WARP);
        if st != SvcState::Stopped && st != SvcState::Missing {
            disconnect_and_stop_official_warp()?;
        }
    }
    for svc in [SVC_NATIVE_WARP, SVC_NATIVE_WARP_SEC, SVC_MASQUE_WARP] {
        if keep_service != Some(svc) {
            let st = query_state(svc);
            if st != SvcState::Stopped && st != SvcState::Missing {
                stop_service_and_wait(svc, Duration::from_secs(10))?;
            }
        }
    }
    for s in pool {
        if keep_service != Some(s.service_name.as_str()) {
            let st = query_state(&s.service_name);
            if st != SvcState::Stopped && st != SvcState::Missing {
                stop_service_and_wait(&s.service_name, Duration::from_secs(10))?;
            }
        }
        if matches!(s.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn) {
            let sec = format!("{}_sec", s.service_name);
            if keep_service != Some(sec.as_str()) {
                let st = query_state(&sec);
                if st != SvcState::Stopped && st != SvcState::Missing {
                    stop_service_and_wait(&sec, Duration::from_secs(10))?;
                }
            }
        }
    }
    Ok(())
}

fn should_skip_net_verify_cooldown(is_error: bool, elapsed_secs: u64) -> bool {
    !is_error && elapsed_secs < 15
}

fn arm_self_heal_if_eligible(ctx: &AppContext) {
    let (desired, active_vpn_id, pool) = {
        let st = ctx.state.lock().unwrap();
        (st.desired_mode, st.active_vpn_id.clone(), st.vpn_pool.clone())
    };
    if desired == Mode::Normal {
        return;
    }
    let svc_running = expected_active_service(desired, active_vpn_id.as_deref(), &pool, query_state)
        .is_some_and(|svc| query_state(svc) == SvcState::Running);
    if !svc_running {
        return;
    }
    if ctx.self_heal_attempts.fetch_add(1, Ordering::SeqCst) < 2 {
        unsafe {
            let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
            let _ = PostMessageW(hwnd, WM_ARM_SELF_HEAL, WPARAM(0), LPARAM(0));
        }
    }
}

fn adaptive_retry_delay_ms(attempt: u32) -> u32 {
    match attempt {
        0 => 3_000,
        1 => 10_000,
        2 => 30_000,
        _ => 60_000,
    }
}

fn arm_adaptive_retry(ctx: &AppContext, generation: u64) {
    let attempt = ctx.self_heal_attempts.fetch_add(1, Ordering::Relaxed);
    unsafe {
        let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
        let _ = PostMessageW(
            hwnd,
            WM_ARM_ADAPTIVE_RETRY,
            WPARAM(generation as usize),
            LPARAM(adaptive_retry_delay_ms(attempt) as isize),
        );
    }
}

fn notify_ui(ctx: &AppContext) {
    unsafe {
        let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
        let _ = PostMessageW(hwnd, WM_STATE_UPDATED, WPARAM(0), LPARAM(0));
    }
}

fn is_cancelled(ctx: &AppContext, my_gen: u64) -> bool {
    ctx.switch_gen.load(Ordering::SeqCst) != my_gen
}

fn wait_for_warp_reconnect_if_needed(ctx: &AppContext, expected: Mode, my_gen: u64) {
    if expected != Mode::Warp
        || query_state(SVC_CF_WARP) != SvcState::Running
        || query_state(SVC_NATIVE_WARP) == SvcState::Running
        || query_state(SVC_MASQUE_WARP) == SvcState::Running
    {
        return;
    }
    let need_wait = matches!(
        query_warp_status(),
        Ok(WarpCliState::Connecting) | Ok(WarpCliState::Unknown) | Err(_)
    );
    if !need_wait {
        return;
    }

    log_line("WARP MASQUE is reconnecting; waiting up to 12s...");
    {
        let mut st = ctx.state.lock().unwrap();
        st.icon_state = IconState::Switching;
        st.status_line = "Reconnecting WARP...".to_string();
        st.tooltip = "LARP — Reconnecting Cloudflare WARP...".to_string();
    }
    notify_ui(ctx);

    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(12) {
        if is_cancelled(ctx, my_gen) {
            return;
        }
        let s = query_state(SVC_CF_WARP);
        if s == SvcState::Stopped || s == SvcState::Missing {
            break;
        }
        match query_warp_status() {
            Ok(WarpCliState::Connected) | Ok(WarpCliState::Disconnected) => break,
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn verify_mode(ctx: &AppContext, expected: Mode, retries: usize, my_gen: u64) {
    if is_cancelled(ctx, my_gen) {
        return;
    }

    let pool_snapshot = ctx.state.lock().unwrap().vpn_pool.clone();
    if expected == Mode::Adaptive {
        sync_killswitch(ctx, false);
        let cfg = AdaptiveConfig::load();
        let use_tun = cfg.tun_mode && is_singbox_ready();
        let needs_warp = cfg.needs_lane(AdaptivePlane::Warp);
        let needs_default_vpn = adaptive_needs_default_vpn(&cfg);
        let pinned_targets = cfg.referenced_vpn_targets();
        if use_tun {
            let sb_state = query_state(SVC_SINGBOX);
            let status = if sb_state != SvcState::Running {
                Err("Per-App TUN router stopped")
            } else if probe_trace().is_none() {
                Err("Per-App TUN connectivity check failed")
            } else {
                let has_any_vpn = needs_default_vpn || !pinned_targets.is_empty();
                Ok(match (needs_warp, has_any_vpn) {
                    (true, true) => "WARP, VPN + Direct",
                    (true, false) => "WARP + Direct",
                    (false, true) => "VPN + Direct",
                    (false, false) => "Direct",
                })
            };
            if is_cancelled(ctx, my_gen) {
                return;
            }
            let mut st = ctx.state.lock().unwrap();
            st.active_mode = if sb_state == SvcState::Running {
                Mode::Adaptive
            } else {
                detect_live_mode(&pool_snapshot).0
            };
            st.switching = false;
            st.last_verified_ip = None;
            st.ipv6_leak_warning = false;
            match status {
                Ok(lanes) => {
                    ctx.self_heal_attempts.store(0, Ordering::Relaxed);
                    st.icon_state = IconState::Adaptive;
                    st.connected_since.get_or_insert_with(Instant::now);
                    st.status_line = format!("Smart Routing (TUN) · {lanes}");
                    st.tooltip = format!("LARP — Smart Routing (TUN) · {lanes}");
                    log_line(&format!("Verified Adaptive TUN · {lanes}"));
                }
                Err(warning) => {
                    st.icon_state = IconState::Error;
                    st.connected_since = None;
                    st.status_line = warning.to_string();
                    st.tooltip = format!("LARP — {warning}");
                    log_line(&format!("Adaptive TUN verification: {warning}"));
                }
            }
            drop(st);
            notify_ui(ctx);
            return;
        }
        refresh_adaptive_adapters(ctx);
        let routing = ctx.adaptive_router.lock().unwrap().as_ref()
            .map(|router| (router.owns_system_pac(), router.interfaces()));
        let vpn_selection = ctx.state.lock().unwrap().config.vpn_selection.clone();
        let vpn_service = needs_default_vpn
            .then(|| selected_adaptive_vpn(&pool_snapshot, &vpn_selection))
            .flatten()
            .map(|entry| format!("{}_sec", entry.service_name));
        let pinned_servers: Vec<(String, Option<&VpnServer>)> = pinned_targets
            .iter()
            .map(|target| {
                (
                    target.clone(),
                    resolve_pinned_adaptive_vpn(&pool_snapshot, target),
                )
            })
            .collect();
        let any_pinned_running = pinned_servers.iter().any(|(_, srv)| {
            srv.is_some_and(|s| query_state(&format!("{}_sec", s.service_name)) == SvcState::Running)
        });
        let retryable = routing.as_ref().is_some_and(|(owns_pac, lanes)| {
            *owns_pac
                && (!needs_warp || lanes.warp_if.is_some() || query_state(SVC_NATIVE_WARP_SEC) == SvcState::Running)
                && (!needs_default_vpn
                    || lanes.vpn_if.is_some()
                    || vpn_service.as_deref().is_some_and(|svc| query_state(svc) == SvcState::Running))
                && (pinned_targets.iter().all(|t| lanes.pinned_vpns.contains_key(t)) || any_pinned_running)
                && (needs_warp || needs_default_vpn || !pinned_targets.is_empty())
        });
        let status = match routing {
            None => Err("Adaptive router stopped"),
            Some((false, _)) => Err("Windows proxy inactive"),
            Some((true, lanes)) => {
                let direct_ip = if needs_default_vpn || !pinned_targets.is_empty() {
                    ctx.state.lock().unwrap().last_direct_ip.clone()
                } else {
                    None
                };
                let warp = if needs_warp { lanes.warp_if.and_then(adaptive::probe_lane) } else { None };
                let vpn = if needs_default_vpn && !is_cancelled(ctx, my_gen) {
                    lanes.vpn_if.and_then(adaptive::probe_lane)
                } else {
                    None
                };
                let missing_pinned_profile = pinned_servers.iter().any(|(_, srv)| srv.is_none());
                let missing_pinned_binding = pinned_targets.iter().any(|t| !lanes.pinned_vpns.contains_key(t));
                let mut probed_pinned: HashMap<u32, bool> = HashMap::new();
                let mut pinned_probe_failed = false;
                if !missing_pinned_binding {
                    for t in &pinned_targets {
                        if is_cancelled(ctx, my_gen) {
                            break;
                        }
                        if let Some(binding) = lanes.pinned_vpns.get(t).copied() {
                            if Some(binding) == lanes.vpn_if && vpn.is_some() {
                                continue;
                            }
                            let key = binding
                                .v4
                                .map(|(idx, _)| idx)
                                .or_else(|| binding.v6.map(|(idx, _)| idx))
                                .unwrap_or(0);
                            let ok = if let Some(&cached) = probed_pinned.get(&key) {
                                cached
                            } else {
                                let res = adaptive::probe_lane(binding).is_some_and(|trace| {
                                    check_vpn_trace_ok(direct_ip.as_deref(), &trace.ip, &trace.warp)
                                        .is_ok()
                                });
                                probed_pinned.insert(key, res);
                                res
                            };
                            if !ok {
                                pinned_probe_failed = true;
                                break;
                            }
                        }
                    }
                }
                if needs_warp && lanes.warp_if.is_none() {
                    Err("WARP lane offline")
                } else if needs_default_vpn && lanes.vpn_if.is_none() {
                    Err(if vpn_service.is_some() {
                        "VPN lane offline"
                    } else {
                        "VPN lane needs a native profile"
                    })
                } else if missing_pinned_profile {
                    Err("Pinned region needs matching VPN profile")
                } else if missing_pinned_binding {
                    Err("Pinned VPN lane offline")
                } else if needs_warp && !warp.as_ref().is_some_and(|t| matches!(t.warp.as_str(), "on" | "plus")) {
                    Err("WARP lane could not be verified")
                } else if needs_default_vpn && !vpn.as_ref().is_some_and(|t| check_vpn_trace_ok(direct_ip.as_deref(), &t.ip, &t.warp).is_ok()) {
                    Err("VPN lane could not be verified")
                } else if pinned_probe_failed {
                    Err("Pinned VPN lane could not be verified")
                } else {
                    let has_any_vpn = needs_default_vpn || !pinned_targets.is_empty();
                    Ok(match (needs_warp, has_any_vpn) {
                        (true, true) => "WARP, VPN + Direct",
                        (true, false) => "WARP + Direct",
                        (false, true) => "VPN + Direct",
                        (false, false) => "Direct",
                    })
                }
            }
        };
        if is_cancelled(ctx, my_gen) { return; }
        let router_active = ctx.adaptive_router.lock().unwrap().is_some();
        let mut st = ctx.state.lock().unwrap();
        st.active_mode = if router_active { Mode::Adaptive } else { detect_live_mode(&pool_snapshot).0 };
        st.switching = false;
        st.last_verified_ip = None;
        st.ipv6_leak_warning = false;
        match status {
            Ok(lanes) => {
                ctx.self_heal_attempts.store(0, Ordering::Relaxed);
                st.icon_state = IconState::Adaptive;
                st.connected_since.get_or_insert_with(Instant::now);
                st.status_line = format!("Smart Routing · {lanes}");
                st.tooltip = format!("LARP — Smart Routing · {lanes}");
                log_line(&format!("Verified Adaptive · {lanes}"));
            }
            Err(warning) => {
                st.icon_state = IconState::Error;
                st.connected_since = None;
                st.status_line = warning.to_string();
                st.tooltip = format!("LARP — {warning}");
                log_line(&format!("Adaptive verification: {warning}"));
            }
        }
        drop(st);
        if retryable && status.is_err() {
            arm_adaptive_retry(ctx, my_gen);
        }
        notify_ui(ctx);
        return;
    }

    if expected == Mode::Warp {
        match warp_backend_status() {
            WarpBackendStatus::NotInstalled => {
                sync_killswitch(ctx, false);
                let mut st = ctx.state.lock().unwrap();
                st.switching = false;
                st.desired_mode = Mode::Normal;
                st.active_mode = detect_live_mode(&pool_snapshot).0;
                st.connected_since = None;
                st.ipv6_leak_warning = false;
                st.icon_state = IconState::Error;
                st.status_line = "Cloudflare WARP not installed".to_string();
                st.tooltip = "LARP — Cloudflare WARP not installed".to_string();
                drop(st);
                notify_ui(ctx);
                return;
            }
            WarpBackendStatus::Locked => {
                sync_killswitch(ctx, false);
                let mut st = ctx.state.lock().unwrap();
                st.switching = false;
                st.desired_mode = Mode::Normal;
                st.active_mode = detect_live_mode(&pool_snapshot).0;
                st.connected_since = None;
                st.ipv6_leak_warning = false;
                st.icon_state = IconState::Error;
                st.status_line = "WARP locked · Click Unlock".to_string();
                st.tooltip = "LARP — WARP locked (click Unlock)".to_string();
                drop(st);
                notify_ui(ctx);
                return;
            }
            WarpBackendStatus::Ready => {}
        }
    } else if expected == Mode::Vpn && installed_vpn_servers(&pool_snapshot).is_empty() {
        sync_killswitch(ctx, false);
        let live_now = detect_live_mode(&pool_snapshot).0;
        let msg = if has_pool_with_missing_engine(&pool_snapshot) {
            "VPN engine uninstalled"
        } else {
            "No VPN services installed"
        };
        let mut st = ctx.state.lock().unwrap();
        st.switching = false;
        st.desired_mode = Mode::Normal;
        st.active_mode = live_now;
        st.active_vpn_id = None;
        st.connected_since = None;
        st.ipv6_leak_warning = false;
        st.icon_state = IconState::Error;
        st.status_line = msg.to_string();
        st.tooltip = format!("LARP — {msg}");
        drop(st);
        notify_ui(ctx);
        return;
    }

    wait_for_warp_reconnect_if_needed(ctx, expected, my_gen);
    if is_cancelled(ctx, my_gen) {
        return;
    }

    let mut trace = None;
    for attempt in 0..=retries {
        if is_cancelled(ctx, my_gen) {
            return;
        }
        if let Some(t) = probe_trace() {
            trace = Some(t);
            break;
        }
        if attempt < retries {
            std::thread::sleep(Duration::from_millis(700));
        }
    }
    if is_cancelled(ctx, my_gen) {
        return;
    }

    let pool = ctx.state.lock().unwrap().vpn_pool.clone();
    let (mut live, live_vpn_id) = detect_live_mode(&pool);
    if expected == Mode::Warp
        && (query_state(SVC_CF_WARP) == SvcState::Running
            || query_state(SVC_NATIVE_WARP) == SvcState::Running
            || query_state(SVC_MASQUE_WARP) == SvcState::Running)
    {
        if let Some(ref t) = trace {
            if t.warp == "on" || t.warp == "plus" {
                live = Mode::Warp;
            }
        }
    }

    let mut ipify_fallback = if trace.is_none() && expected == Mode::Vpn && live == Mode::Vpn {
        probe_ipify()
    } else {
        None
    };

    if trace.is_none()
        && ipify_fallback.is_none()
        && expected == Mode::Vpn
        && live == Mode::Vpn
        && !ctx.vpn_stall_recovered.swap(true, Ordering::SeqCst)
    {
        if let Some(ref vid) = live_vpn_id {
            if let Some(srv) = pool.iter().find(|s| &s.id == vid) {
                log_line(&format!(
                    "VPN {} running but HTTPS probes failed; attempting 1-shot stall restart",
                    srv.id
                ));
                let _ = stop_service_and_wait(&srv.service_name, Duration::from_secs(8));
                std::thread::sleep(Duration::from_millis(400));
                if !is_cancelled(ctx, my_gen)
                    && start_service_and_wait(&srv.service_name, Duration::from_secs(10)).is_ok()
                {
                    std::thread::sleep(Duration::from_millis(900));
                    trace = probe_trace();
                    if trace.is_none() {
                        ipify_fallback = probe_ipify();
                    }
                }
            }
        }
    }
    if is_cancelled(ctx, my_gen) {
        return;
    }

    let direct_ipv6_opt = if expected == Mode::Normal {
        probe_ipify_v6()
    } else {
        None
    };
    let vpn_ipv6_opt = if expected == Mode::Vpn && live == Mode::Vpn {
        let has_v6 = ctx.state.lock().unwrap().last_direct_ipv6.is_some();
        if has_v6 {
            probe_ipify_v6()
        } else {
            None
        }
    } else {
        None
    };

    if is_cancelled(ctx, my_gen) {
        return;
    }

    sync_killswitch(ctx, matches!(expected, Mode::Warp | Mode::Vpn) && live == expected);

    let now_hm = local_hhmm();
    let mut st = ctx.state.lock().unwrap();
    st.switching = false;
    if live == Mode::Vpn {
        st.active_vpn_id = live_vpn_id.clone();
    } else {
        st.active_vpn_id = None;
    }

    if live != expected {
        st.active_mode = live;
        st.connected_since = None;
        st.ipv6_leak_warning = false;
        st.icon_state = IconState::Error;
        st.status_line = format!(
            "Mismatch: wanted {}, live {}",
            expected.short_label(),
            live.short_label()
        );
        st.tooltip = format!("LARP — Mismatch ({})", live.short_label());
        log_line(&format!("Service state mismatch: expected={expected:?}, live={live:?}"));
        drop(st);
        notify_ui(ctx);
        arm_self_heal_if_eligible(ctx);
        return;
    }

    match trace {
        Some(t) => {
            let check = match expected {
                Mode::Normal => {
                    if t.warp == "off" {
                        st.last_direct_ip = Some(t.ip.clone());
                        st.last_direct_loc = Some(t.loc.clone());
                        if let Some(v6) = direct_ipv6_opt {
                            st.last_direct_ipv6 = Some(v6);
                        }
                        st.ipv6_leak_warning = false;
                        Ok(())
                    } else {
                        Err(format!("warp={}", t.warp))
                    }
                }
                Mode::Warp => {
                    if t.warp == "on" || t.warp == "plus" {
                        st.ipv6_leak_warning = false;
                        Ok(())
                    } else {
                        Err(format!("warp={} (tunnel bypassed?)", t.warp))
                    }
                }
                Mode::Vpn => check_vpn_trace_ok(st.last_direct_ip.as_deref(), &t.ip, &t.warp),
                Mode::Adaptive => Ok(()),
            };

            st.active_mode = expected;
            st.last_verified_ip = Some(t.ip.clone());
            match check {
                Ok(()) => {
                    ctx.self_heal_attempts.store(0, Ordering::SeqCst);
                    ctx.vpn_stall_recovered.store(false, Ordering::SeqCst);
                    unsafe {
                        let _ = KillTimer(
                            HWND(ctx.hwnd_raw as *mut core::ffi::c_void),
                            ID_TIMER_SELF_HEAL,
                        );
                    }
                    if expected == Mode::Normal {
                        st.connected_since = None;
                        st.icon_state = IconState::Normal;
                        if let Some(rem) = st.paused_until.and_then(format_pause_remaining) {
                            st.status_line = format!("Paused · {rem} left");
                            st.tooltip = format!("LARP — Paused ({rem} remaining)");
                        } else {
                            let loc_str = format_location(&t.loc, &t.colo);
                            st.status_line = format!("Direct · {loc_str} · {now_hm}");
                            st.tooltip = format!("LARP — Normal Internet · {loc_str}");
                        }
                    } else {
                        if st.connected_since.is_none() {
                            st.connected_since = Some(Instant::now());
                        }
                        if expected == Mode::Warp {
                            st.icon_state = IconState::Warp;
                            let loc_str = format_location(&t.loc, &t.colo);
                            st.status_line = format!("WARP · {loc_str} · {now_hm}");
                            st.tooltip = format!("LARP — Cloudflare WARP · {loc_str}");
                        } else {
                            st.ipv6_leak_warning = check_ipv6_leak(
                                st.last_direct_ipv6.as_deref(),
                                vpn_ipv6_opt.as_deref(),
                            );
                            st.icon_state = if st.ipv6_leak_warning {
                                IconState::Error
                            } else {
                                active_vpn_icon(&st.vpn_pool, st.active_vpn_id.as_deref())
                            };
                            let srv_label = st
                                .active_vpn_id
                                .as_ref()
                                .and_then(|id| st.vpn_pool.iter().find(|s| &s.id == id))
                                .map(|s| s.label.clone())
                                .unwrap_or_else(|| "VPN".to_string());
                            let rtt_part = st
                                .active_vpn_id
                                .as_ref()
                                .and_then(|id| st.last_rtts.get(id).copied().flatten())
                                .map(|ms| format!(" · {ms} ms"))
                                .unwrap_or_default();
                            st.status_line = format!("{srv_label}{rtt_part} · {now_hm}");
                            st.tooltip = format!("LARP — VPN ({srv_label})");
                        }
                    }
                    log_line(&format!(
                        "Verified {:?} (vpn={:?}): ip={} loc={} colo={} warp={} ipv6_leak={}",
                        expected, st.active_vpn_id, t.ip, t.loc, t.colo, t.warp, st.ipv6_leak_warning
                    ));
                }
                Err(reason) => {
                    st.connected_since = None;
                    st.icon_state = IconState::Error;
                    st.status_line = format!("Warning: {reason}");
                    st.tooltip = format!("LARP — Warning ({reason})");
                    if st.config.notifications {
                        st.pending_balloon =
                            Some(("LARP — Verification Warning".to_string(), reason.clone()));
                    }
                    log_line(&format!(
                        "Verification warning for {:?}: {} (ip={} loc={})",
                        expected, reason, t.ip, t.loc
                    ));
                    drop(st);
                    notify_ui(ctx);
                    arm_self_heal_if_eligible(ctx);
                    return;
                }
            }
        }
        None => {
            if expected == Mode::Vpn {
                if let Some(ip) = ipify_fallback.or_else(probe_ipify) {
                    let same_ip = st.last_direct_ip.as_deref() == Some(ip.as_str());
                    st.active_mode = Mode::Vpn;
                    st.last_verified_ip = Some(ip.clone());
                    if !same_ip {
                        ctx.self_heal_attempts.store(0, Ordering::SeqCst);
                        ctx.vpn_stall_recovered.store(false, Ordering::SeqCst);
                        unsafe {
                            let _ = KillTimer(
                                HWND(ctx.hwnd_raw as *mut core::ffi::c_void),
                                ID_TIMER_SELF_HEAL,
                            );
                        }
                        if st.connected_since.is_none() {
                            st.connected_since = Some(Instant::now());
                        }
                        st.ipv6_leak_warning = check_ipv6_leak(
                            st.last_direct_ipv6.as_deref(),
                            vpn_ipv6_opt.as_deref(),
                        );
                        st.icon_state = if st.ipv6_leak_warning {
                            IconState::Error
                        } else {
                            active_vpn_icon(&st.vpn_pool, st.active_vpn_id.as_deref())
                        };
                        let srv_label = st
                            .active_vpn_id
                            .as_ref()
                            .and_then(|id| st.vpn_pool.iter().find(|s| &s.id == id))
                            .map(|s| s.label.clone())
                            .unwrap_or_else(|| "VPN".to_string());
                        st.status_line = format!("{srv_label} · {now_hm}");
                        st.tooltip = format!("LARP — VPN ({srv_label})");
                        log_line(&format!("Verified Vpn via ipify fallback: ip={ip}"));
                        drop(st);
                        notify_ui(ctx);
                        return;
                    }
                }
            }
            st.active_mode = live;
            st.connected_since = None;
            st.icon_state = IconState::Error;
            st.status_line = format!("{}: offline or probe failed · {now_hm}", expected.short_label());
            st.tooltip = format!("LARP — {} (offline/unverified)", expected.label());
            log_line(&format!("Probe failed/timed out for {:?}", expected));
            drop(st);
            notify_ui(ctx);
            arm_self_heal_if_eligible(ctx);
            return;
        }
    }
    drop(st);
    notify_ui(ctx);
}

fn build_vpn_candidates(
    available: &[VpnServer],
    stats: &[ProbeStat],
    pinned_id: Option<&str>,
    exclude_id: Option<&str>,
) -> Vec<VpnServer> {
    let mut ordered = Vec::with_capacity(available.len());
    if let Some(pid) = pinned_id {
        if exclude_id != Some(pid) {
            if let Some(p) = available.iter().find(|s| s.id == pid) {
                ordered.push(p.clone());
            }
        }
    }
    for st in stats {
        if !ordered.iter().any(|s| s.id == st.server.id) {
            ordered.push(st.server.clone());
        }
    }
    ordered
}

fn execute_vpn_smart_switch(ctx: &AppContext, rotate_next: bool, my_gen: u64) {
    if is_cancelled(ctx, my_gen) {
        return;
    }

    let (pool, vpn_sel, prev_vpn_id) = {
        let mut st = ctx.state.lock().unwrap();
        let prev = st.active_vpn_id.clone();
        st.desired_mode = Mode::Vpn;
        st.switching = true;
        st.last_verified_ip = None;
        st.connected_since = None;
        st.ipv6_leak_warning = false;
        st.icon_state = IconState::Switching;
        st.status_line = if rotate_next {
            "Rotating to next VPN server...".to_string()
        } else {
            "Probing VPN servers...".to_string()
        };
        st.tooltip = "LARP — Probing VPN servers...".to_string();
        st.config.last_mode = Mode::Vpn;
        st.config.save();
        (st.vpn_pool.clone(), st.config.vpn_selection.clone(), prev)
    };
    notify_ui(ctx);

    stop_adaptive_router_and_pac(ctx);
    if let Err(e) = stop_all_tunnels(None, &pool) {
        log_line(&format!("Failed stopping existing tunnels before VPN probe: {e}"));
        let mut st = ctx.state.lock().unwrap();
        st.switching = false;
        st.active_mode = detect_live_mode(&pool).0;
        st.icon_state = IconState::Error;
        st.status_line = if e == "WARP_LOCKED" {
            "WARP locked · Click Unlock".to_string()
        } else {
            format!("Error: {e}")
        };
        st.tooltip = "LARP — Switch failed".to_string();
        if st.config.notifications {
            st.pending_balloon = Some(("LARP — Switch Failed".to_string(), st.status_line.clone()));
        }
        drop(st);
        notify_ui(ctx);
        return;
    }

    if is_cancelled(ctx, my_gen) {
        return;
    }

    let available = installed_vpn_servers(&pool);
    if available.is_empty() {
        sync_killswitch(ctx, false);
        let msg = if has_pool_with_missing_engine(&pool) {
            "VPN engine uninstalled — fix in Manager"
        } else {
            "No VPN configs installed — add configs"
        };
        let mut st = ctx.state.lock().unwrap();
        st.switching = false;
        st.desired_mode = Mode::Normal;
        st.active_mode = Mode::Normal;
        st.icon_state = IconState::Error;
        st.status_line = msg.to_string();
        st.tooltip = format!("LARP — {msg}");
        drop(st);
        notify_ui(ctx);
        return;
    }

    let exclude = if rotate_next && available.len() > 1 {
        prev_vpn_id.as_deref()
    } else {
        None
    };
    let pinned = if !rotate_next && vpn_sel != "auto" {
        Some(vpn_sel.as_str())
    } else {
        None
    };

    let stats = probe_pool(&available, exclude, Some((&ctx.switch_gen, my_gen)));
    if is_cancelled(ctx, my_gen) {
        return;
    }
    {
        let mut st = ctx.state.lock().unwrap();
        for s in &stats {
            st.last_rtts.insert(s.server.id.clone(), s.avg_rtt_ms);
        }
    }
    let summary: Vec<String> = stats
        .iter()
        .map(|s| match s.avg_rtt_ms {
            Some(ms) => format!("{}={}ms({}/{})", s.server.id, ms, s.replies, 2),
            None => format!("{}=down", s.server.id),
        })
        .collect();
    log_line(&format!("Pool probe: {}", summary.join(", ")));

    let candidates = build_vpn_candidates(&available, &stats, pinned, exclude);
    let max_tries = candidates.len().min(3);
    let mut last_err = String::from("All VPN servers failed verification");
    let (direct_ip, direct_v6) = {
        let st = ctx.state.lock().unwrap();
        (st.last_direct_ip.clone(), st.last_direct_ipv6.clone())
    };

    for (idx, cand) in candidates.into_iter().take(max_tries).enumerate() {
        if is_cancelled(ctx, my_gen) {
            return;
        }
        {
            let mut st = ctx.state.lock().unwrap();
            st.active_vpn_id = Some(cand.id.clone());
            st.status_line = format!("Connecting to {}...", cand.label);
            st.tooltip = format!("LARP — Connecting to {}...", cand.label);
        }
        notify_ui(ctx);
        log_line(&format!(
            "Attempting VPN candidate #{}: {} ({})",
            idx + 1,
            cand.id,
            cand.service_name
        ));

        if let Err(e) = start_service_and_wait(&cand.service_name, Duration::from_secs(14)) {
            log_line(&format!("Failover: {} failed to start ({e})", cand.id));
            let _ = stop_service_and_wait(&cand.service_name, Duration::from_secs(5));
            last_err = e;
            continue;
        }
        if is_cancelled(ctx, my_gen) {
            let _ = stop_service_and_wait(&cand.service_name, Duration::from_secs(5));
            return;
        }

        flush_windows_dns_cache();
        std::thread::sleep(Duration::from_millis(if cand.engine == TunnelEngine::OpenVpn { 1800 } else { 750 }));

        let mut trace = None;
        for attempt in 0..2 {
            if is_cancelled(ctx, my_gen) {
                let _ = stop_service_and_wait(&cand.service_name, Duration::from_secs(5));
                return;
            }
            if let Some(t) = probe_trace() {
                trace = Some(t);
                break;
            }
            if attempt == 0 {
                std::thread::sleep(Duration::from_millis(800));
            }
        }

        let verified_ip = match trace {
            Some(t) => match check_vpn_trace_ok(direct_ip.as_deref(), &t.ip, &t.warp) {
                Ok(()) => Some((t.ip, t.loc, t.colo)),
                Err(reason) => {
                    log_line(&format!("Failover: {} failed trace check ({reason})", cand.id));
                    last_err = reason;
                    None
                }
            },
            None => {
                if let Some(ip) = probe_ipify() {
                    if direct_ip.as_deref() != Some(ip.as_str()) {
                        Some((ip, cand.country.clone(), cand.country.clone()))
                    } else {
                        log_line(&format!("Failover: {} ipify matched direct IP", cand.id));
                        last_err = "possible IP leak".to_string();
                        None
                    }
                } else {
                    log_line(&format!("Failover: {} probe timed out", cand.id));
                    last_err = format!("{} timed out", cand.label);
                    None
                }
            }
        };

        if let Some((ip, loc, colo)) = verified_ip {
            if is_cancelled(ctx, my_gen) {
                let _ = stop_service_and_wait(&cand.service_name, Duration::from_secs(5));
                return;
            }
            sync_killswitch(ctx, true);
            let ipv6_leak = if direct_v6.is_some() {
                let v6_now = probe_ipify_v6();
                check_ipv6_leak(direct_v6.as_deref(), v6_now.as_deref())
            } else {
                false
            };

            ctx.self_heal_attempts.store(0, Ordering::SeqCst);
            ctx.vpn_stall_recovered.store(false, Ordering::SeqCst);
            let now_hm = local_hhmm();
            let mut st = ctx.state.lock().unwrap();
            st.switching = false;
            st.active_mode = Mode::Vpn;
            st.active_vpn_id = Some(cand.id.clone());
            st.last_verified_ip = Some(ip.clone());
            st.ipv6_leak_warning = ipv6_leak;
            st.connected_since = Some(Instant::now());
            st.icon_state = if ipv6_leak {
                IconState::Error
            } else if cand.engine == TunnelEngine::AmneziaWg {
                IconState::VpnAwg
            } else {
                IconState::Vpn
            };
            let rtt_part = st
                .last_rtts
                .get(&cand.id)
                .copied()
                .flatten()
                .map(|ms| format!(" · {ms} ms"))
                .unwrap_or_default();
            st.status_line = format!("{}{} · {now_hm}", cand.label, rtt_part);
            st.tooltip = format!("LARP — VPN ({})", cand.label);
            if idx > 0 && st.config.notifications {
                st.pending_balloon = Some((
                    "LARP — VPN Failover".to_string(),
                    format!("Switched to {} after earlier server failed.", cand.label),
                ));
            }
            log_line(&format!(
                "Verified Vpn ({}): ip={} loc={} colo={} ipv6_leak={ipv6_leak}",
                cand.id, ip, loc, colo
            ));
            drop(st);
            notify_ui(ctx);
            return;
        }

        let _ = stop_service_and_wait(&cand.service_name, Duration::from_secs(6));
    }

    sync_killswitch(ctx, false);
    let _ = stop_all_tunnels(None, &pool);
    if is_cancelled(ctx, my_gen) {
        return;
    }
    let mut st = ctx.state.lock().unwrap();
    st.switching = false;
    st.desired_mode = Mode::Normal;
    st.active_mode = Mode::Normal;
    st.active_vpn_id = None;
    st.connected_since = None;
    st.icon_state = IconState::Error;
    st.status_line = format!("VPN failed: {last_err}");
    st.tooltip = "LARP — VPN failed".to_string();
    if st.config.notifications {
        st.pending_balloon = Some(("LARP — VPN Connection Failed".to_string(), last_err));
    }
    drop(st);
    notify_ui(ctx);
}

pub(crate) fn adaptive_needs_default_vpn(cfg: &AdaptiveConfig) -> bool {
    cfg.enabled
        && (cfg.default_plane == AdaptivePlane::Vpn
            || cfg.enabled_packs.iter().any(|id| {
                BUILTIN_PACKS
                    .iter()
                    .any(|pack| pack.id == id && pack.plane == AdaptivePlane::Vpn)
            })
            || cfg
                .custom_rules
                .iter()
                .any(|rule| rule.plane == AdaptivePlane::Vpn && rule.target_vpn.is_none()))
}

pub(crate) fn selected_adaptive_vpn<'a>(pool: &'a [VpnServer], selection: &str) -> Option<&'a VpnServer> {
    pool.iter().find(|entry| {
        (selection == "auto" || entry.id == selection)
            && matches!(entry.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn)
            && query_state(&format!("{}_sec", entry.service_name)) != SvcState::Missing
    })
}

pub(crate) fn resolve_pinned_adaptive_vpn<'a>(
    pool: &'a [VpnServer],
    target: &str,
) -> Option<&'a VpnServer> {
    let needle = target.trim();
    if needle.is_empty() {
        return None;
    }
    let eligible = |entry: &&VpnServer| {
        matches!(entry.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn)
            && query_state(&format!("{}_sec", entry.service_name)) != SvcState::Missing
    };
    pool.iter()
        .filter(eligible)
        .find(|entry| entry.id.eq_ignore_ascii_case(needle))
        .or_else(|| {
            pool.iter()
                .filter(eligible)
                .find(|entry| entry.country.eq_ignore_ascii_case(needle))
        })
}

fn adapter_binding_for_vpn_sec(entry: &VpnServer) -> Option<wgnt::AdapterBinding> {
    match entry.engine {
        TunnelEngine::NativeWg => {
            wgnt::adapter_binding_by_name(&format!("LARP-larp_{}-sec", entry.id))
        }
        TunnelEngine::OpenVpn => wgnt::adapter_binding_by_description_prefix("OpenVPN"),
        _ => None,
    }
}

fn prepare_adaptive_adapters(
    ctx: &AppContext,
    cfg: &AdaptiveConfig,
    pool: &[VpnServer],
    vpn_selection: &str,
    gen: u64,
) -> adaptive::AdaptiveAdapters {
    let warp_name = "LARP-larp_warp-sec";
    let wants_warp = cfg.needs_lane(AdaptivePlane::Warp);
    let picked_vpn = if adaptive_needs_default_vpn(cfg) {
        selected_adaptive_vpn(pool, vpn_selection)
    } else {
        None
    };

    let mut needed_ids: HashSet<String> = HashSet::new();
    let mut ovpn_active_id: Option<String> = picked_vpn
        .filter(|e| e.engine == TunnelEngine::OpenVpn)
        .map(|e| e.id.clone());
    if let Some(picked) = picked_vpn {
        needed_ids.insert(picked.id.clone());
    }
    let mut pinned_targets: Vec<(String, &VpnServer)> = Vec::new();
    for target in cfg.referenced_vpn_targets() {
        if let Some(srv) = resolve_pinned_adaptive_vpn(pool, &target) {
            if srv.engine == TunnelEngine::OpenVpn {
                if let Some(ref existing_ovpn) = ovpn_active_id {
                    if existing_ovpn != &srv.id {
                        log_line(&format!(
                            "Adaptive pin '{target}' ({}) skipped: only one OpenVPN secondary tunnel may be active at once ({existing_ovpn} already active)",
                            srv.id
                        ));
                        continue;
                    }
                } else {
                    ovpn_active_id = Some(srv.id.clone());
                }
            }
            needed_ids.insert(srv.id.clone());
            pinned_targets.push((target, srv));
        }
    }

    if !wants_warp && query_state(SVC_NATIVE_WARP_SEC) == SvcState::Running {
        if let Err(error) = stop_service_and_wait(SVC_NATIVE_WARP_SEC, Duration::from_secs(8)) {
            log_line(&format!("Adaptive WARP stop failed: {error}"));
        }
    }
    for entry in pool
        .iter()
        .filter(|entry| matches!(entry.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn))
    {
        if needed_ids.contains(&entry.id) {
            continue;
        }
        let service = format!("{}_sec", entry.service_name);
        if query_state(&service) == SvcState::Running {
            if let Err(error) = stop_service_and_wait(&service, Duration::from_secs(8)) {
                log_line(&format!("Adaptive VPN stop failed: {error}"));
            }
        }
    }

    let warp_if = if wants_warp && !is_cancelled(ctx, gen) && query_state(SVC_NATIVE_WARP_SEC) != SvcState::Missing {
        if let Err(error) = start_service_and_wait(SVC_NATIVE_WARP_SEC, Duration::from_secs(8)) {
            log_line(&format!("Adaptive start failed for {SVC_NATIVE_WARP_SEC}: {error}"));
            None
        } else {
            let mut found = None;
            for _ in 0..24 {
                if is_cancelled(ctx, gen) {
                    break;
                }
                if let Some(b) = wgnt::adapter_binding_by_name(warp_name) {
                    found = Some(b);
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            if found.is_none() {
                log_line(&format!("Adaptive adapter {warp_name} has no usable tunnel address"));
            }
            found
        }
    } else {
        None
    };

    let mut started_bindings: HashMap<String, Option<wgnt::AdapterBinding>> = HashMap::new();
    let mut start_vpn = |entry: &VpnServer| -> Option<wgnt::AdapterBinding> {
        if let Some(cached) = started_bindings.get(&entry.id) {
            return *cached;
        }
        if is_cancelled(ctx, gen) {
            return None;
        }
        let service = format!("{}_sec", entry.service_name);
        if query_state(&service) == SvcState::Missing {
            started_bindings.insert(entry.id.clone(), None);
            return None;
        }
        let timeout = if entry.engine == TunnelEngine::OpenVpn {
            Duration::from_secs(14)
        } else {
            Duration::from_secs(8)
        };
        if let Err(error) = start_service_and_wait(&service, timeout) {
            log_line(&format!("Adaptive start failed for {service}: {error}"));
            started_bindings.insert(entry.id.clone(), None);
            return None;
        }
        let mut found = None;
        for _ in 0..40 {
            if is_cancelled(ctx, gen) {
                break;
            }
            if let Some(b) = adapter_binding_for_vpn_sec(entry) {
                found = Some(b);
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        if found.is_none() {
            log_line(&format!("Adaptive adapter {} has no usable tunnel address", entry.id));
        }
        started_bindings.insert(entry.id.clone(), found);
        found
    };

    let vpn_if = picked_vpn.and_then(&mut start_vpn);
    let mut pinned_vpns = HashMap::new();
    for (target, srv) in pinned_targets {
        if let Some(binding) = start_vpn(srv) {
            pinned_vpns.insert(target, binding);
        }
    }

    if !is_cancelled(ctx, gen) {
        ctx.state.lock().unwrap().active_vpn_id = picked_vpn.map(|s| s.id.clone());
    }
    adaptive::AdaptiveAdapters {
        warp_if,
        vpn_if,
        pinned_vpns,
    }
}

fn connect_warp_transport(
    ctx: &AppContext,
    transport: WarpTransport,
    pool: &[VpnServer],
    gen: u64,
) -> Result<(), String> {
    let candidates: &[&str] = match transport {
        WarpTransport::Auto => &[SVC_NATIVE_WARP, SVC_MASQUE_WARP, SVC_CF_WARP],
        WarpTransport::OfficialSvc => &[SVC_CF_WARP],
        WarpTransport::Masque443 => &[SVC_MASQUE_WARP],
        _ => &[SVC_NATIVE_WARP],
    };
    let mut failure = "WARP engine unavailable".to_string();
    for &service in candidates {
        if is_cancelled(ctx, gen) { return Err("CANCELLED".into()); }
        if query_state(service) == SvcState::Missing { continue; }
        stop_all_tunnels(Some(service), pool)?;
        let started = if service == SVC_CF_WARP {
            connect_official_warp(&ctx.switch_gen, gen)
        } else {
            start_service_and_wait(service, Duration::from_secs(12))
        };
        if started.is_ok() && !is_cancelled(ctx, gen) {
            flush_windows_dns_cache();
            wait_for_warp_reconnect_if_needed(ctx, Mode::Warp, gen);
            let verified = if service == SVC_CF_WARP {
                probe_trace().is_some_and(|trace| matches!(trace.warp.as_str(), "on" | "plus"))
            } else {
                let deadline = Instant::now() + Duration::from_secs(6);
                let mut ok = false;
                for attempt in 0..5 {
                    if is_cancelled(ctx, gen) {
                        break;
                    }
                    let delay = Duration::from_millis(if attempt == 0 { 300 } else { 700 });
                    std::thread::sleep(delay);
                    if is_cancelled(ctx, gen) {
                        break;
                    }
                    if probe_trace().is_some_and(|trace| matches!(trace.warp.as_str(), "on" | "plus")) {
                        ok = true;
                        break;
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                }
                ok
            };
            if verified && !is_cancelled(ctx, gen) {
                log_line(&format!("WARP egress verified via {service}"));
                sync_killswitch(ctx, true);
                return Ok(());
            }
        }
        failure = started.err().unwrap_or_else(|| "WARP egress could not be verified".to_string());
        log_line(&format!("Cloudflare WARP transport {service} failed: {failure}"));
        if service == SVC_CF_WARP {
            disconnect_and_stop_official_warp()?;
        } else {
            stop_service_and_wait(service, Duration::from_secs(8))?;
        }
    }
    sync_killswitch(ctx, false);
    if is_cancelled(ctx, gen) { Err("CANCELLED".to_string()) } else { Err(failure) }
}

fn adaptive_activation_error(rules: &AdaptiveConfig, pool: &[VpnServer], selection: &str) -> Option<&'static str> {
    if !rules.enabled {
        Some("Adaptive is turned off")
    } else if adaptive_needs_default_vpn(rules) && selected_adaptive_vpn(pool, selection).is_none() {
        Some("Adaptive VPN needs a native or OpenVPN profile")
    } else if rules
        .referenced_vpn_targets()
        .iter()
        .any(|target| resolve_pinned_adaptive_vpn(pool, target).is_none())
    {
        Some("Pinned Adaptive region needs matching VPN profile")
    } else if rules.needs_lane(AdaptivePlane::Warp) && query_state(SVC_NATIVE_WARP_SEC) == SvcState::Missing {
        Some("Adaptive WARP needs setup")
    } else {
        None
    }
}

fn execute_switch(ctx: &AppContext, target: Mode, my_gen: u64) {
    if is_cancelled(ctx, my_gen) {
        return;
    }
    if target == Mode::Vpn {
        execute_vpn_smart_switch(ctx, false, my_gen);
        return;
    }

    let adaptive = (target == Mode::Adaptive).then(AdaptiveConfig::load);
    if let Some(rules) = adaptive.as_ref() {
        let mut st = ctx.state.lock().unwrap();
        if let Some(message) = adaptive_activation_error(rules, &st.vpn_pool, &st.config.vpn_selection) {
            st.desired_mode = st.active_mode;
            st.switching = false;
            st.icon_state = IconState::Error;
            st.status_line = message.to_string();
            st.tooltip = format!("LARP — {message}");
            log_line(message);
            drop(st);
            notify_ui(ctx);
            return;
        }
    }

    let (pool, warp_transport, vpn_sel) = {
        let mut st = ctx.state.lock().unwrap();
        st.desired_mode = target;
        st.switching = true;
        st.last_verified_ip = None;
        st.active_vpn_id = None;
        st.connected_since = None;
        st.ipv6_leak_warning = false;
        st.icon_state = IconState::Switching;
        st.status_line = format!("Switching to {}...", target.short_label());
        st.tooltip = format!("LARP — Switching to {}...", target.label());
        st.config.last_mode = target;
        st.config.save();
        (
            st.vpn_pool.clone(),
            st.config.warp_transport,
            st.config.vpn_selection.clone(),
        )
    };
    log_line(&format!("Switching to {target:?}"));
    notify_ui(ctx);

    stop_adaptive_router_and_pac(ctx);
    if target == Mode::Normal || target == Mode::Adaptive {
        sync_killswitch(ctx, false);
    }

    let mut error_msg = if target == Mode::Warp {
        None
    } else {
        stop_all_tunnels(None, &pool).err()
    };

    if error_msg.is_none() && !is_cancelled(ctx, my_gen) {
        match target {
            Mode::Normal => {
                flush_windows_dns_cache();
                std::thread::sleep(Duration::from_millis(350));
            }
            Mode::Warp => {
                error_msg = connect_warp_transport(ctx, warp_transport, &pool, my_gen).err();
                if error_msg.as_deref() == Some("CANCELLED") {
                    return;
                }
            }
            Mode::Adaptive => {
                let acfg = adaptive.expect("Adaptive settings loaded before switching");
                if !acfg.enabled {
                    error_msg = Some("Adaptive is turned off in Manager".to_string());
                } else if acfg.tun_mode && is_singbox_ready() {
                    let selected_vpn = selected_adaptive_vpn(&pool, &vpn_sel);
                    let need_ovpn_bridge = adaptive_needs_default_vpn(&acfg)
                        && selected_vpn
                            .is_some_and(|s| s.engine == TunnelEngine::OpenVpn);
                    let mut ovpn_port: Option<u16> = None;
                    if need_ovpn_bridge {
                        let bindings = prepare_adaptive_adapters(ctx, &acfg, &pool, &vpn_sel, my_gen);
                        if is_cancelled(ctx, my_gen) {
                            let _ = stop_all_tunnels(None, &pool);
                            return;
                        }
                        if let Ok(router) = adaptive::AdaptiveRouter::start_with_bindings(acfg.clone(), bindings) {
                            ovpn_port = Some(router.port);
                            *ctx.adaptive_router.lock().unwrap() = Some(router);
                        }
                    }
                    write_singbox_runtime_meta(&vpn_sel, ovpn_port);
                    match start_service_and_wait(SVC_SINGBOX, Duration::from_secs(10)) {
                        Ok(()) => {
                            flush_windows_dns_cache();
                            log_line(&format!(
                                "Started LarpSingBox TUN router ({} app rules, {} site rules)",
                                acfg.app_rules.len(),
                                acfg.custom_rules.len()
                            ));
                        }
                        Err(e) => {
                            stop_adaptive_router_and_pac(ctx);
                            error_msg = Some(format!("Per-App TUN failed to start: {e}"));
                        }
                    }
                } else {
                    let bindings = prepare_adaptive_adapters(ctx, &acfg, &pool, &vpn_sel, my_gen);
                    if is_cancelled(ctx, my_gen) {
                        let _ = stop_all_tunnels(None, &pool);
                        return;
                    }
                    match adaptive::AdaptiveRouter::start_with_bindings(acfg, bindings) {
                        Ok(router) => {
                            let mut slot = ctx.adaptive_router.lock().unwrap();
                            if is_cancelled(ctx, my_gen) || ctx.shutdown.load(Ordering::SeqCst) {
                                router.stop();
                                let _ = stop_all_tunnels(None, &pool);
                                return;
                            }
                            match adaptive::enable_system_pac(router.port) {
                                Ok(()) => {
                                    let port = router.port;
                                    *slot = Some(router);
                                    flush_windows_dns_cache();
                                    log_line(&format!(
                                        "Adaptive HTTP+SOCKS5 proxy listening on 127.0.0.1:{port} and Windows PAC installed"
                                    ));
                                }
                                Err(error) => {
                                    router.stop();
                                    error_msg = Some(format!("Could not install Windows proxy: {error}"));
                                }
                            }
                        }
                        Err(error) => error_msg = Some(format!("Adaptive router failed: {error}")),
                    }
                    if error_msg.is_some() {
                        let _ = stop_all_tunnels(None, &pool);
                    }
                }
            }
            Mode::Vpn => unreachable!(),
        }
    }

    if is_cancelled(ctx, my_gen) {
        return;
    }

    if let Some(err) = error_msg {
        log_line(&format!("Switch error: {err}"));
        let friendly = if err == "WARP_LOCKED" {
            "WARP locked · Click Unlock".to_string()
        } else {
            format!("Error: {err}")
        };
        let mut st = ctx.state.lock().unwrap();
        st.switching = false;
        st.desired_mode = Mode::Normal;
        st.active_mode = detect_live_mode(&pool).0;
        st.icon_state = IconState::Error;
        st.status_line = friendly.clone();
        st.tooltip = "LARP — Switch failed".to_string();
        if st.config.notifications {
            st.pending_balloon = Some(("LARP — Switch Failed".to_string(), friendly));
        }
        drop(st);
        notify_ui(ctx);
    } else {
        verify_mode(ctx, target, 3, my_gen);
    }
}

fn evaluate_and_maybe_autoprotect(ctx: &AppContext, is_portal_tick: bool) -> bool {
    let ssid = current_wifi_ssid();
    let (decision, my_gen) = {
        let mut st = ctx.state.lock().unwrap();
        if st.paused_until.is_some() {
            return false;
        }
        st.current_ssid = ssid.clone();
        let d = evaluate_wifi_autoprotect(
            st.config.wifi_autoprotect,
            st.config.wifi_protect_mode,
            st.current_ssid.as_deref(),
            &st.config.trusted_ssids,
            st.manual_override_ssid.as_deref(),
            st.active_mode,
        );
        if d == WifiDecision::ClearManualOverride {
            st.manual_override_ssid = None;
        }
        (d, ctx.switch_gen.load(Ordering::SeqCst))
    };

    let WifiDecision::Engage(target) = decision else {
        return false;
    };

    if is_portal_tick {
        let checks = ctx.portal_checks.fetch_add(1, Ordering::SeqCst);
        if checks >= 18 {
            log_line("Captive portal watch timed out (3m); stopping retry");
            return false;
        }
    } else {
        ctx.portal_checks.store(0, Ordering::SeqCst);
    }

    match check_captive_portal() {
        PortalStatus::Clear => {
            log_line(&format!(
                "Untrusted Wi-Fi clear of captive portal; auto-protecting with {target:?}"
            ));
            {
                let mut st = ctx.state.lock().unwrap();
                if st.config.notifications {
                    st.pending_balloon = Some((
                        "LARP — Untrusted Wi-Fi Protected".to_string(),
                        format!("Engaged {} automatically.", target.label()),
                    ));
                }
            }
            execute_switch(ctx, target, my_gen);
            true
        }
        PortalStatus::CaptivePortal => {
            log_line("Captive portal detected on Wi-Fi; pausing auto-protect until login");
            {
                let mut st = ctx.state.lock().unwrap();
                st.icon_state = IconState::Switching;
                st.status_line = "Captive portal — sign in to protect".to_string();
                st.tooltip = "LARP — Captive portal detected".to_string();
            }
            notify_ui(ctx);
            unsafe {
                let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
                let _ = PostMessageW(hwnd, WM_ARM_PORTAL_POLL, WPARAM(0), LPARAM(0));
            }
            false
        }
        PortalStatus::Offline => {
            if ctx.portal_checks.load(Ordering::SeqCst) < 3 {
                unsafe {
                    let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
                    let _ = PostMessageW(hwnd, WM_ARM_PORTAL_POLL, WPARAM(0), LPARAM(0));
                }
            }
            false
        }
    }
}

fn refresh_adaptive_adapters(ctx: &AppContext) {
    let warp_if = (query_state(SVC_NATIVE_WARP_SEC) == SvcState::Running)
        .then(|| wgnt::adapter_binding_by_name("LARP-larp_warp-sec"))
        .flatten();
    let cfg = AdaptiveConfig::load();
    let (vpn_if, pinned_vpns) = {
        let state = ctx.state.lock().unwrap();
        let default_vpn = state
            .vpn_pool
            .iter()
            .find(|entry| state.active_vpn_id.as_ref() == Some(&entry.id))
            .filter(|entry| query_state(&format!("{}_sec", entry.service_name)) == SvcState::Running)
            .and_then(adapter_binding_for_vpn_sec);
        let mut pinned = HashMap::new();
        for target in cfg.referenced_vpn_targets() {
            if let Some(entry) = resolve_pinned_adaptive_vpn(&state.vpn_pool, &target) {
                if query_state(&format!("{}_sec", entry.service_name)) == SvcState::Running {
                    if let Some(binding) = adapter_binding_for_vpn_sec(entry) {
                        pinned.insert(target, binding);
                    }
                }
            }
        }
        (default_vpn, pinned)
    };
    if let Some(router) = ctx.adaptive_router.lock().unwrap().as_ref() {
        router.refresh_bindings(adaptive::AdaptiveAdapters {
            warp_if,
            vpn_if,
            pinned_vpns,
        });
    }
}

fn spawn_worker(ctx: Arc<AppContext>, rx: mpsc::Receiver<WorkerCmd>) {
    std::thread::spawn(move || {
        let mut last_switch_done: Option<Instant> = None;
        let mut last_net_verify: Option<Instant> = None;

        while let Ok(cmd) = rx.recv() {
            match cmd {
                WorkerCmd::Shutdown => break,
                WorkerCmd::DisconnectAndExit => {
                    stop_killswitch_on_exit(&ctx);
                    stop_adaptive_router_and_pac(&ctx);
                    let pool = ctx.state.lock().unwrap().vpn_pool.clone();
                    let _ = stop_all_tunnels(None, &pool);
                    unsafe {
                        let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
                        let _ = PostMessageW(hwnd, WM_FINISH_EXIT, WPARAM(0), LPARAM(0));
                    }
                    break;
                }
                WorkerCmd::Switch(target, gen_id) => {
                    execute_switch(&ctx, target, gen_id);
                    last_switch_done = Some(Instant::now());
                }
                WorkerCmd::NextVpnServer(gen_id) => {
                    execute_vpn_smart_switch(&ctx, true, gen_id);
                    last_switch_done = Some(Instant::now());
                }
                WorkerCmd::SelectVpnServer(sel, gen_id) => {
                    {
                        let mut st = ctx.state.lock().unwrap();
                        st.config.vpn_selection = sel.clone();
                        st.config.save();
                    }
                    log_line(&format!("VPN server preference set to {sel}"));
                    execute_vpn_smart_switch(&ctx, false, gen_id);
                    last_switch_done = Some(Instant::now());
                }
                WorkerCmd::ProbePoolNow => {
                    let pool = ctx.state.lock().unwrap().vpn_pool.clone();
                    let available = installed_vpn_servers(&pool);
                    if !available.is_empty() {
                        let stats = probe_pool(&available, None, None);
                        {
                            let mut st = ctx.state.lock().unwrap();
                            for s in &stats {
                                st.last_rtts.insert(s.server.id.clone(), s.avg_rtt_ms);
                            }
                        }
                        let summary: Vec<String> = stats
                            .iter()
                            .map(|s| match s.avg_rtt_ms {
                                Some(ms) => format!("{}={}ms", s.server.id, ms),
                                None => format!("{}=down", s.server.id),
                            })
                            .collect();
                        log_line(&format!("Manual pool probe: {}", summary.join(", ")));
                    }
                    notify_ui(&ctx);
                }
                WorkerCmd::Verify(retries, gen_id) => {
                    let target = ctx.state.lock().unwrap().desired_mode;
                    verify_mode(&ctx, target, retries, gen_id);
                }
                WorkerCmd::UpdateAdaptive(gen) => {
                    if is_cancelled(&ctx, gen) { continue; }
                    sync_killswitch(&ctx, false);
                    let (target, pool, selection) = {
                        let st = ctx.state.lock().unwrap();
                        (st.desired_mode, st.vpn_pool.clone(), st.config.vpn_selection.clone())
                    };
                    if target != Mode::Adaptive { continue; }
                    let cfg = AdaptiveConfig::load();
                    if !cfg.enabled { continue; }
                    let use_tun = cfg.tun_mode && is_singbox_ready();
                    let tun_running = query_state(SVC_SINGBOX) == SvcState::Running;
                    let pac_running = ctx.adaptive_router.lock().unwrap().as_ref().is_some_and(|r| r.owns_system_pac());
                    if use_tun || (tun_running && !use_tun) {
                        // Cleanly switch between PAC and TUN, or restart LarpSingBox with fresh rules
                        execute_switch(&ctx, Mode::Adaptive, gen);
                        continue;
                    }
                    if !pac_running {
                        execute_switch(&ctx, Mode::Adaptive, gen);
                        continue;
                    }
                    let bindings = prepare_adaptive_adapters(&ctx, &cfg, &pool, &selection, gen);
                    if is_cancelled(&ctx, gen) { continue; }
                    let need_port_rebind = {
                        let slot = ctx.adaptive_router.lock().unwrap();
                        slot.as_ref().is_some_and(|r| {
                            cfg.local_proxy_port >= 1024 && r.port != cfg.local_proxy_port
                        })
                    };
                    if need_port_rebind {
                        stop_adaptive_router_and_pac(&ctx);
                        if let Ok(router) = adaptive::AdaptiveRouter::start_with_bindings(cfg, bindings) {
                            let mut slot = ctx.adaptive_router.lock().unwrap();
                            if adaptive::enable_system_pac(router.port).is_ok() {
                                *slot = Some(router);
                            } else {
                                router.stop();
                            }
                        }
                    } else if let Some(router) = ctx.adaptive_router.lock().unwrap().as_ref() {
                        router.refresh_bindings(bindings);
                    }
                    verify_mode(&ctx, target, 1, gen);
                }
                WorkerCmd::ScmEvent(tag, new_state) => {
                    if is_maintenance_active(&ctx) {
                        continue;
                    }
                    let (desired, active_vpn_id, pool) = {
                        let st = ctx.state.lock().unwrap();
                        (st.desired_mode, st.active_vpn_id.clone(), st.vpn_pool.clone())
                    };
                    let expected_svc = expected_active_service(desired, active_vpn_id.as_deref(), &pool, query_state);
                    let Some(svc) = service_for_tag(&ctx, tag) else {
                        continue;
                    };

                    if desired == Mode::Adaptive && svc.ends_with("_sec")
                        && (new_state == SVC_STATE_DELETED || new_state == SERVICE_STOPPED.0 || new_state == SERVICE_RUNNING.0)
                    {
                        let cfg = AdaptiveConfig::load();
                        let relevant = svc == SVC_NATIVE_WARP_SEC
                            || pool.iter().any(|entry| {
                                active_vpn_id.as_ref() == Some(&entry.id)
                                    && svc == format!("{}_sec", entry.service_name)
                            })
                            || cfg.referenced_vpn_targets().iter().any(|target| {
                                resolve_pinned_adaptive_vpn(&pool, target).is_some_and(|entry| {
                                    svc == format!("{}_sec", entry.service_name)
                                })
                            });
                        // On a queued startup notification the mode may have
                        // verified this adapter already. Recheck a recovery only
                        // while the tray still reports an error.
                        let recovering = new_state == SERVICE_RUNNING.0
                            && ctx.state.lock().unwrap().icon_state == IconState::Error;
                        if relevant && (new_state != SERVICE_RUNNING.0 || recovering) {
                            let gen = ctx.switch_gen.load(Ordering::SeqCst);
                            verify_mode(&ctx, desired, 1, gen);
                        }
                        continue;
                    }

                    let deleted = new_state == SVC_STATE_DELETED
                        || (new_state == SERVICE_STOPPED.0 && query_state(&svc) == SvcState::Missing);

                    if deleted {
                        log_line(&format!("ENGINE UNINSTALLED: {svc}"));
                        if expected_svc.as_deref() == Some(svc.as_str()) {
                            sync_killswitch(&ctx, false);
                            let live_now = detect_live_mode(&pool).0;
                            let msg = if svc == SVC_CF_WARP {
                                "Cloudflare WARP was uninstalled"
                            } else {
                                "VPN engine/service uninstalled"
                            };
                            {
                                let mut st = ctx.state.lock().unwrap();
                                st.active_mode = live_now;
                                st.desired_mode = live_now;
                                st.active_vpn_id = None;
                                st.connected_since = None;
                                st.ipv6_leak_warning = false;
                                st.icon_state = IconState::Error;
                                st.status_line = msg.to_string();
                                st.tooltip = format!("LARP — {msg}");
                                if st.config.notifications {
                                    st.pending_balloon =
                                        Some(("LARP — Engine Uninstalled".to_string(), msg.to_string()));
                                }
                            }
                        }
                        notify_ui(&ctx);
                        continue;
                    }

                    if expected_svc.as_deref() != Some(svc.as_str()) {
                        continue;
                    }

                    if new_state == SERVICE_STOPPED.0 {
                        if query_state(&svc) != SvcState::Stopped {
                            continue;
                        }
                        log_line(&format!("UNEXPECTED DROP: {svc} stopped"));
                        {
                            let mut st = ctx.state.lock().unwrap();
                            st.active_mode = detect_live_mode(&pool).0;
                            st.connected_since = None;
                            st.icon_state = IconState::Error;
                            st.status_line = format!("{} dropped unexpectedly!", desired.short_label());
                            st.tooltip = format!("LARP — {} dropped!", desired.label());
                            if st.config.notifications {
                                st.pending_balloon = Some((
                                    "VPN Tunnel Interrupted".to_string(),
                                    format!("{} stopped unexpectedly.", desired.label()),
                                ));
                            }
                        }
                        notify_ui(&ctx);
                    } else if new_state == SERVICE_RUNNING.0 {
                        if let Some(t) = last_switch_done {
                            if t.elapsed() < Duration::from_secs(5) {
                                continue;
                            }
                        }
                        let cur_gen = ctx.switch_gen.load(Ordering::SeqCst);
                        log_line(&format!("Service {svc} entered Running; verifying"));
                        std::thread::sleep(Duration::from_millis(1200));
                        verify_mode(&ctx, desired, 2, cur_gen);
                    }
                }
                WorkerCmd::WifiChanged => {
                    std::thread::sleep(Duration::from_millis(1500));
                    if evaluate_and_maybe_autoprotect(&ctx, false) {
                        last_switch_done = Some(Instant::now());
                    }
                }
                WorkerCmd::PortalTick => {
                    if evaluate_and_maybe_autoprotect(&ctx, true) {
                        last_switch_done = Some(Instant::now());
                    }
                }
                WorkerCmd::NetworkChanged => {
                    if is_maintenance_active(&ctx) {
                        continue;
                    }
                    if let Some(t) = last_switch_done {
                        if t.elapsed() < Duration::from_secs(4) {
                            continue;
                        }
                    }
                    let is_error = ctx.state.lock().unwrap().icon_state == IconState::Error;
                    if let Some(t) = last_net_verify {
                        if should_skip_net_verify_cooldown(is_error, t.elapsed().as_secs()) {
                            continue;
                        }
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    let cur_gen = ctx.switch_gen.load(Ordering::SeqCst);
                    if let Some(t) = last_switch_done {
                        if t.elapsed() < Duration::from_secs(5) {
                            continue;
                        }
                    }
                    let desired = ctx.state.lock().unwrap().desired_mode;
                    log_line("Network change detected; re-verifying connection");
                    verify_mode(&ctx, desired, 2, cur_gen);
                    last_net_verify = Some(Instant::now());
                }
                WorkerCmd::PowerResume => {
                    std::thread::sleep(Duration::from_millis(2500));
                    let cur_gen = ctx.switch_gen.load(Ordering::SeqCst);
                    let desired = ctx.state.lock().unwrap().desired_mode;
                    log_line("System resumed from sleep; re-verifying connection");
                    verify_mode(&ctx, desired, 2, cur_gen);
                }
            }
        }
    });
}

fn handle_add_configs(hwnd: HWND) {
    let files = pick_conf_files(hwnd);
    if files.is_empty() {
        return;
    }
    let mut auth_tmp: Option<PathBuf> = None;
    if staged_files_need_ovpn_auth(&files) {
        let hint = files
            .first()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "OpenVPN profile".to_string());
        let Some((u, p)) = (unsafe { prompt_ovpn_credentials(hwnd, &hint) }) else {
            return;
        };
        let tmp = std::env::temp_dir().join(format!("larp_ovpn_auth_{}.tmp", std::process::id()));
        if std::fs::write(&tmp, format!("{u}\n{p}\n")).is_err() {
            return;
        }
        auth_tmp = Some(tmp);
    }

    let sid = match current_user_sid() {
        Ok(s) => s,
        Err(e) => {
            log_line(&format!("Failed reading caller SID: {e}"));
            return;
        }
    };
    let pool_p = vpn_pool_path();
    let mut parts = vec!["--import".to_string()];
    for f in &files {
        parts.push(quote_win_arg(&f.to_string_lossy()));
    }
    parts.push("--user-sid".to_string());
    parts.push(sid);
    parts.push("--pool-path".to_string());
    parts.push(quote_win_arg(&pool_p.to_string_lossy()));
    parts.push("--mtu-1280".to_string());
    if let Some(ref ap) = auth_tmp {
        parts.push("--ovpn-auth-file".to_string());
        parts.push(quote_win_arg(&ap.to_string_lossy()));
    }

    let cmdline = parts.join(" ");
    match launch_elevated_self(hwnd, &cmdline) {
        Ok(()) => log_line(&format!("Launched elevated importer for {} file(s)", files.len())),
        Err(e) => {
            if let Some(ref ap) = auth_tmp {
                let _ = std::fs::remove_file(ap);
            }
            log_line(&format!("Importer cancelled/failed: {e}"));
        }
    }
}

fn handle_enable_warp_admin(hwnd: HWND) {
    let Ok(sid) = current_user_sid() else {
        return;
    };
    let cmd = format!("--enable-warp --user-sid {sid}");
    if let Err(e) = launch_elevated_self(hwnd, &cmd) {
        log_line(&format!("Enable headless WARP cancelled/failed: {e}"));
    }
}

fn is_dark_for_cfg(cfg: &AppConfig) -> bool {
    match cfg.theme {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::System => !is_system_apps_light_theme(),
    }
}

pub(crate) fn snapshot_for_flyout() -> flyout::FlyoutSnapshot {
    let acfg = AdaptiveConfig::load();
    let adaptive_enabled = acfg.enabled;
    let adaptive_summary = if !acfg.enabled {
        "Off · Set up in Manager".to_string()
    } else {
        let base = match acfg.detected_preset() {
            Some(AdaptivePreset::PrivacyFirst) => {
                if acfg.custom_rules.is_empty() {
                    "Balanced Privacy".to_string()
                } else {
                    format!("Balanced Privacy · {} sites", acfg.custom_rules.len())
                }
            }
            Some(AdaptivePreset::SpeedFirst) => {
                if acfg.custom_rules.is_empty() {
                    "Speed First".to_string()
                } else {
                    format!("Speed First · {} sites", acfg.custom_rules.len())
                }
            }
            _ => {
                let p = acfg.enabled_packs.len();
                let r = acfg.custom_rules.len();
                let p_lbl = if p == 1 { "category" } else { "categories" };
                let r_lbl = if r == 1 { "site" } else { "sites" };
                format!("{p} {p_lbl} · {r} {r_lbl}")
            }
        };
        if acfg.tun_mode && is_singbox_ready() {
            let n = acfg.app_rules.len();
            if n > 0 {
                let a_lbl = if n == 1 { "app" } else { "apps" };
                format!("TUN · {base} · {n} {a_lbl}")
            } else {
                format!("TUN · {base}")
            }
        } else {
            base
        }
    };
    let Some(ctx) = APP.get() else {
        return flyout::FlyoutSnapshot {
            dark: !is_system_apps_light_theme(),
            active_mode: Mode::Normal,
            desired_mode: Mode::Normal,
            icon_state: IconState::Normal,
            switching: false,
            status_line: "Starting...".to_string(),
            verified_ip: None,
            uptime: None,
            current_ssid: None,
            warp_status: warp_backend_status(),
            missing_vpn_engine: false,
            installed_vpn_count: 0,
            vpn_selection: "auto".to_string(),
            active_vpn_id: None,
            active_vpn_label: None,
            active_vpn_rtt: None,
            active_vpn_is_awg: false,
            pause_remaining: None,
            kill_switch_on: false,
            ipv6_leak_warning: false,
            adaptive_enabled,
            adaptive_summary,
            warp_transport_tag: "Auto".to_string(),
        };
    };

    let st = ctx.state.lock().unwrap();
    let dark = is_dark_for_cfg(&st.config);
    let installed_vpn_count = installed_vpn_servers(&st.vpn_pool).len();
    let missing_vpn_engine = has_pool_with_missing_engine(&st.vpn_pool);
    let uptime = st.connected_since.map(|t| format_uptime(t.elapsed()));
    let active_srv = st
        .active_vpn_id
        .as_ref()
        .and_then(|id| st.vpn_pool.iter().find(|s| &s.id == id));
    let active_vpn_label = active_srv.map(|s| s.label.clone());
    let active_vpn_is_awg = active_srv.is_some_and(|s| s.engine == TunnelEngine::AmneziaWg);
    let active_vpn_rtt = st
        .active_vpn_id
        .as_ref()
        .and_then(|id| st.last_rtts.get(id).copied().flatten());
    let pause_remaining = st.paused_until.and_then(format_pause_remaining);
    let kill_switch_on =
        st.config.kill_switch && query_state(SVC_KILLSWITCH) == SvcState::Running;
    let warp_transport_tag = if query_state(SVC_MASQUE_WARP) == SvcState::Running {
        "Connected via HTTPS".to_string()
    } else if query_state(SVC_CF_WARP) == SvcState::Running {
        "Official Cloudflare app".to_string()
    } else {
        "Fast everyday privacy".to_string()
    };

    flyout::FlyoutSnapshot {
        dark,
        active_mode: st.active_mode,
        desired_mode: st.desired_mode,
        icon_state: st.icon_state,
        switching: st.switching,
        status_line: st.status_line.clone(),
        verified_ip: if st.switching || st.icon_state == IconState::Error || st.active_mode == Mode::Adaptive {
            None
        } else {
            st.last_verified_ip.clone()
        },
        uptime,
        current_ssid: st.current_ssid.clone(),
        warp_status: warp_backend_status(),
        missing_vpn_engine,
        installed_vpn_count,
        vpn_selection: st.config.vpn_selection.clone(),
        active_vpn_id: st.active_vpn_id.clone(),
        active_vpn_label,
        active_vpn_rtt,
        active_vpn_is_awg,
        pause_remaining,
        kill_switch_on,
        ipv6_leak_warning: st.ipv6_leak_warning,
        adaptive_enabled,
        adaptive_summary,
        warp_transport_tag,
    }
}

unsafe fn add_menu_item(
    m: HMENU,
    id: usize,
    text: &str,
    flags: windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS,
) {
    let w = to_wide(text);
    let _ = AppendMenuW(m, flags, id, PCWSTR(w.as_ptr()));
}

unsafe fn build_vpn_server_submenu(ctx: &AppContext) -> Option<HMENU> {
    let (switching, cfg, pool, last_rtts) = {
        let st = ctx.state.lock().unwrap();
        (
            st.switching,
            st.config.clone(),
            st.vpn_pool.clone(),
            st.last_rtts.clone(),
        )
    };
    let installed_count = installed_vpn_servers(&pool).len();
    let mf = if switching { MF_STRING | MF_GRAYED } else { MF_STRING };

    let Ok(srv_menu) = CreatePopupMenu() else {
        return None;
    };
    add_menu_item(srv_menu, ID_VPN_AUTO, "Auto (Fastest Healthy)", mf);
    if !pool.is_empty() {
        let _ = AppendMenuW(srv_menu, MF_SEPARATOR, 0, PCWSTR::null());
    }
    for (i, s) in pool.iter().enumerate() {
        let svc_ok = query_state(&s.service_name) != SvcState::Missing;
        let eng_ok = engine_exe_installed(s.engine);
        let rtt_txt = match last_rtts.get(&s.id).copied().flatten() {
            Some(ms) => format!(" · {ms} ms"),
            None => String::new(),
        };
        let eng_tag = format!(" [{}]", s.engine.short_tag());
        let text = if !eng_ok {
            format!("{}{eng_tag} (engine missing)", s.label)
        } else if !svc_ok {
            format!("{}{eng_tag} (service missing)", s.label)
        } else {
            format!("{}{eng_tag}{rtt_txt}", s.label)
        };
        let flags = if svc_ok && eng_ok && !switching {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        add_menu_item(srv_menu, ID_VPN_SERVER_BASE + i, &text, flags);
    }
    let _ = AppendMenuW(srv_menu, MF_SEPARATOR, 0, PCWSTR::null());
    if installed_count > 0 {
        add_menu_item(srv_menu, ID_PROBE_POOL_NOW, "Probe Servers Now", mf);
    }
    add_menu_item(srv_menu, ID_ADD_CONFIGS, "Add VPN Config(s)...", mf);

    let sel_id = if cfg.vpn_selection == "auto" {
        ID_VPN_AUTO
    } else {
        pool.iter()
            .position(|s| s.id == cfg.vpn_selection)
            .map(|i| ID_VPN_SERVER_BASE + i)
            .unwrap_or(ID_VPN_AUTO)
    };
    let max_id = ID_VPN_SERVER_BASE + pool.len().saturating_sub(1);
    let _ = CheckMenuRadioItem(
        srv_menu,
        ID_VPN_AUTO as u32,
        max_id.max(ID_VPN_AUTO) as u32,
        sel_id as u32,
        MF_BYCOMMAND.0,
    );
    Some(srv_menu)
}

unsafe fn build_preferences_submenu(
    ctx: &AppContext,
    include_disconnect_exit: bool,
) -> Option<HMENU> {
    let live_ssid = current_wifi_ssid();
    let (active, switching, cfg, ssid_opt) = {
        let mut st = ctx.state.lock().unwrap();
        if live_ssid.is_some() {
            st.current_ssid = live_ssid;
        }
        (
            st.active_mode,
            st.switching,
            st.config.clone(),
            st.current_ssid.clone(),
        )
    };
    let autostart = is_autostart_enabled();
    let warp_st = warp_backend_status();
    let ks_installed = query_state(SVC_KILLSWITCH) != SvcState::Missing;
    let mf = if switching { MF_STRING | MF_GRAYED } else { MF_STRING };

    let Ok(prefs) = CreatePopupMenu() else {
        return None;
    };
    add_menu_item(
        prefs,
        ID_AUTOSTART,
        "Start with Windows",
        if autostart { MF_STRING | MF_CHECKED } else { MF_STRING },
    );

    if let Ok(sub) = CreatePopupMenu() {
        add_menu_item(sub, ID_STARTUP_NORMAL, "Normal Internet (Default)", MF_STRING);
        add_menu_item(sub, ID_STARTUP_WARP, "Cloudflare WARP", MF_STRING);
        add_menu_item(sub, ID_STARTUP_VPN, "VPN (Auto Fastest)", MF_STRING);
        add_menu_item(sub, ID_STARTUP_LAST, "Last Used Mode", MF_STRING);
        add_menu_item(sub, ID_STARTUP_ADAPTIVE, "Smart Routing", MF_STRING);
        let sub_id = match cfg.startup_mode {
            StartupMode::Normal => ID_STARTUP_NORMAL,
            StartupMode::Warp => ID_STARTUP_WARP,
            StartupMode::Vpn => ID_STARTUP_VPN,
            StartupMode::Adaptive => ID_STARTUP_ADAPTIVE,
            StartupMode::Last => ID_STARTUP_LAST,
        };
        let _ = CheckMenuRadioItem(
            sub,
            ID_STARTUP_NORMAL as u32,
            ID_STARTUP_ADAPTIVE as u32,
            sub_id as u32,
            MF_BYCOMMAND.0,
        );
        let w = to_wide("Startup Mode");
        let _ = AppendMenuW(prefs, MF_POPUP, sub.0 as usize, PCWSTR(w.as_ptr()));
    }

    if warp_st != WarpBackendStatus::NotInstalled {
        let lbl = if warp_st == WarpBackendStatus::Locked {
            "Enable 1-click WARP switching (Admin)..."
        } else {
            "Repair WARP permissions (Admin)..."
        };
        add_menu_item(prefs, ID_ENABLE_WARP_ADMIN, lbl, MF_STRING);
    }

    let ks_lbl = if ks_installed {
        "Internet Kill Switch"
    } else {
        "Internet Kill Switch (Admin)..."
    };
    add_menu_item(
        prefs,
        ID_KILL_SWITCH_TOGGLE,
        ks_lbl,
        if cfg.kill_switch && ks_installed {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        },
    );

    if let Ok(wmenu) = CreatePopupMenu() {
        add_menu_item(
            wmenu,
            ID_WIFI_AUTOPROTECT,
            "Auto-Protect Untrusted Wi-Fi",
            if cfg.wifi_autoprotect { MF_STRING | MF_CHECKED } else { MF_STRING },
        );
        add_menu_item(wmenu, ID_WIFI_TARGET_WARP, "Protect Using: Cloudflare WARP", MF_STRING);
        add_menu_item(wmenu, ID_WIFI_TARGET_VPN, "Protect Using: VPN", MF_STRING);
        let tgt_id = if cfg.wifi_protect_mode == Mode::Vpn {
            ID_WIFI_TARGET_VPN
        } else {
            ID_WIFI_TARGET_WARP
        };
        let _ = CheckMenuRadioItem(
            wmenu,
            ID_WIFI_TARGET_WARP as u32,
            ID_WIFI_TARGET_VPN as u32,
            tgt_id as u32,
            MF_BYCOMMAND.0,
        );
        let _ = AppendMenuW(wmenu, MF_SEPARATOR, 0, PCWSTR::null());
        if let Some(ref ssid) = ssid_opt {
            let trusted = cfg.trusted_ssids.iter().any(|t| t == ssid);
            let lbl = if trusted {
                format!("Untrust Current Wi-Fi (\"{ssid}\")")
            } else {
                format!("Trust Current Wi-Fi (\"{ssid}\")")
            };
            add_menu_item(wmenu, ID_WIFI_TRUST_CURRENT, &lbl, MF_STRING);
        } else {
            add_menu_item(wmenu, 0, "No Wi-Fi Connected", MF_STRING | MF_GRAYED);
        }
        let w = to_wide("Wi-Fi Auto-Protect");
        let _ = AppendMenuW(prefs, MF_POPUP, wmenu.0 as usize, PCWSTR(w.as_ptr()));
    }

    if let Ok(thm) = CreatePopupMenu() {
        add_menu_item(thm, ID_THEME_SYSTEM, "Follow Windows", MF_STRING);
        add_menu_item(thm, ID_THEME_DARK, "Dark", MF_STRING);
        add_menu_item(thm, ID_THEME_LIGHT, "Light", MF_STRING);
        let thm_id = match cfg.theme {
            ThemeMode::System => ID_THEME_SYSTEM,
            ThemeMode::Dark => ID_THEME_DARK,
            ThemeMode::Light => ID_THEME_LIGHT,
        };
        let _ = CheckMenuRadioItem(
            thm,
            ID_THEME_SYSTEM as u32,
            ID_THEME_LIGHT as u32,
            thm_id as u32,
            MF_BYCOMMAND.0,
        );
        let w = to_wide("Theme");
        let _ = AppendMenuW(prefs, MF_POPUP, thm.0 as usize, PCWSTR(w.as_ptr()));
    }

    add_menu_item(
        prefs,
        ID_HOTKEY_SETTING,
        "Global Hotkey (Ctrl+Alt+Shift+V)",
        if cfg.hotkey_enabled { MF_STRING | MF_CHECKED } else { MF_STRING },
    );
    add_menu_item(
        prefs,
        ID_NOTIFICATIONS,
        "Failure Notifications",
        if cfg.notifications { MF_STRING | MF_CHECKED } else { MF_STRING },
    );
    let _ = AppendMenuW(prefs, MF_SEPARATOR, 0, PCWSTR::null());
    add_menu_item(prefs, ID_SETUP_WIZARD, "LARP Manager...", MF_STRING);
    add_menu_item(prefs, ID_ADD_CONFIGS, "Import VPN Profiles...", mf);
    add_menu_item(prefs, ID_COPY_DIAGNOSTICS, "Copy Diagnostics (Sanitized)", MF_STRING);
    add_menu_item(prefs, ID_OPEN_LOG, "Open Log File", MF_STRING);

    if include_disconnect_exit && active != Mode::Normal {
        let _ = AppendMenuW(prefs, MF_SEPARATOR, 0, PCWSTR::null());
        add_menu_item(prefs, ID_DISCONNECT_EXIT, "Disconnect && Exit", mf);
    }

    Some(prefs)
}

pub(crate) fn show_pause_submenu_at(owner: HWND, x: i32, y: i32) -> usize {
    unsafe {
        let Ok(m) = CreatePopupMenu() else { return 0 };
        add_menu_item(m, ID_PAUSE_5, "Pause for 5 minutes", MF_STRING);
        add_menu_item(m, ID_PAUSE_15, "Pause for 15 minutes", MF_STRING);
        add_menu_item(m, ID_PAUSE_30, "Pause for 30 minutes", MF_STRING);
        let _ = SetForegroundWindow(owner);
        let cmd = TrackPopupMenu(
            m,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
            x,
            y,
            0,
            owner,
            None,
        );
        let _ = DestroyMenu(m);
        cmd.0 as usize
    }
}

pub(crate) fn show_vpn_submenu_at(owner: HWND, x: i32, y: i32) -> usize {
    let Some(ctx) = APP.get() else { return 0 };
    unsafe {
        let Some(menu) = build_vpn_server_submenu(ctx) else {
            return 0;
        };
        let _ = SetForegroundWindow(owner);
        let cmd = TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
            x,
            y,
            0,
            owner,
            None,
        );
        let _ = DestroyMenu(menu);
        cmd.0 as usize
    }
}

pub(crate) fn show_prefs_submenu_at(owner: HWND, x: i32, y: i32) -> usize {
    let Some(ctx) = APP.get() else { return 0 };
    unsafe {
        let Some(menu) = build_preferences_submenu(ctx, true) else {
            return 0;
        };
        let _ = SetForegroundWindow(owner);
        let cmd = TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
            x,
            y,
            0,
            owner,
            None,
        );
        let _ = DestroyMenu(menu);
        cmd.0 as usize
    }
}

fn show_context_menu(hwnd: HWND, ctx: &AppContext) {
    let (active, status_line, switching, cfg, ip_opt, pool, active_vpn_id, uptime_opt) = {
        let st = ctx.state.lock().unwrap();
        let up = st.connected_since.map(|t| format_uptime(t.elapsed()));
        (
            st.active_mode,
            st.status_line.clone(),
            st.switching,
            st.config.clone(),
            st.last_verified_ip.clone(),
            st.vpn_pool.clone(),
            st.active_vpn_id.clone(),
            up,
        )
    };
    let installed_count = installed_vpn_servers(&pool).len();
    let warp_st = warp_backend_status();

    let display_status = if let Some(up) = uptime_opt {
        format!("{status_line} · up {up}")
    } else {
        status_line
    };

    unsafe {
        let Ok(menu) = CreatePopupMenu() else { return };

        add_menu_item(menu, 0, &format!("LARP v{APP_VERSION}"), MF_STRING | MF_GRAYED);
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());

        let mf = if switching { MF_STRING | MF_GRAYED } else { MF_STRING };
        let warp_label = match warp_st {
            WarpBackendStatus::Ready => "Cloudflare WARP",
            WarpBackendStatus::Locked => "Cloudflare WARP (Unlock...)",
            WarpBackendStatus::NotInstalled => "Cloudflare WARP (Set up...)",
        };
        let vpn_label = if has_pool_with_missing_engine(&pool) && installed_count == 0 {
            "VPN (Engine missing...)".to_string()
        } else if installed_count == 0 {
            "VPN (Import profiles...)".to_string()
        } else if let Some(ref aid) = active_vpn_id {
            if let Some(s) = pool.iter().find(|x| &x.id == aid) {
                format!("VPN ({})", s.label)
            } else {
                "VPN (Auto Fastest)".to_string()
            }
        } else if cfg.vpn_selection != "auto" {
            if let Some(s) = pool.iter().find(|x| x.id == cfg.vpn_selection) {
                format!("VPN ({})", s.label)
            } else {
                "VPN (Auto Fastest)".to_string()
            }
        } else {
            "VPN (Auto Fastest)".to_string()
        };

        add_menu_item(menu, ID_MODE_NORMAL, Mode::Normal.label(), mf);
        add_menu_item(menu, ID_MODE_WARP, warp_label, mf);
        add_menu_item(menu, ID_MODE_VPN, &vpn_label, mf);
        let acfg = AdaptiveConfig::load();
        let adaptive_label = if acfg.enabled {
            "Smart Routing"
        } else {
            "Smart Routing (Set up...)"
        };
        add_menu_item(menu, ID_MODE_ADAPTIVE, adaptive_label, mf);

        let active_id = match active {
            Mode::Normal => ID_MODE_NORMAL,
            Mode::Warp => ID_MODE_WARP,
            Mode::Vpn => ID_MODE_VPN,
            Mode::Adaptive => ID_MODE_ADAPTIVE,
        };
        let _ = CheckMenuRadioItem(
            menu,
            ID_MODE_NORMAL as u32,
            ID_MODE_ADAPTIVE as u32,
            active_id as u32,
            MF_BYCOMMAND.0,
        );

        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        add_menu_item(menu, 0, &display_status, MF_STRING | MF_GRAYED);
        if active == Mode::Vpn && installed_count > 1 {
            add_menu_item(menu, ID_NEXT_VPN_SERVER, "Switch to Next VPN Server", mf);
        }
        if active != Mode::Normal && !switching {
            add_menu_item(menu, ID_PAUSE_15, "Pause for 15 minutes", MF_STRING);
        }
        if let Some(ref ip) = ip_opt {
            add_menu_item(menu, ID_COPY_IP, &format!("Copy IP: {ip}"), MF_STRING);
        }
        add_menu_item(
            menu,
            ID_VERIFY_NOW,
            "Verify Connection",
            if switching { MF_STRING | MF_GRAYED } else { MF_STRING },
        );

        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());

        if let Some(srv_menu) = build_vpn_server_submenu(ctx) {
            let w = to_wide("VPN Server");
            let _ = AppendMenuW(menu, MF_POPUP, srv_menu.0 as usize, PCWSTR(w.as_ptr()));
        }

        if let Some(prefs) = build_preferences_submenu(ctx, false) {
            let w = to_wide("Preferences");
            let _ = AppendMenuW(menu, MF_POPUP, prefs.0 as usize, PCWSTR(w.as_ptr()));
        }

        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        if active != Mode::Normal {
            add_menu_item(menu, ID_DISCONNECT_EXIT, "Disconnect && Exit", mf);
        }
        add_menu_item(menu, ID_EXIT, "Exit", MF_STRING);

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            None,
        );
        let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
    }
}

fn begin_pause(hwnd: HWND, ctx: &AppContext, mins: u64) {
    let prev_mode = {
        let mut st = ctx.state.lock().unwrap();
        let m = if st.active_mode != Mode::Normal {
            st.active_mode
        } else {
            st.desired_mode
        };
        if m == Mode::Normal {
            return;
        }
        st.paused_until = Some(Instant::now() + Duration::from_secs(mins * 60));
        st.paused_resume_mode = Some(m);
        st.manual_override_ssid = st.current_ssid.clone();
        st.desired_mode = Mode::Normal;
        st.switching = true;
        st.last_verified_ip = None;
        st.icon_state = IconState::Switching;
        st.status_line = format!("Pausing for {mins}m...");
        st.tooltip = format!("LARP — Pausing ({mins}m)...");
        m
    };
    log_line(&format!("Quick Pause started: {mins}m (will resume {prev_mode:?})"));
    let _ = prev_mode;
    unsafe {
        let _ = KillTimer(hwnd, ID_TIMER_PORTAL_CHECK);
        let _ = SetTimer(hwnd, ID_TIMER_PAUSE_RESUME, 15000, None);
    }
    ensure_tray_icon(ctx, false);
    flyout::refresh_if_open();
    ctx.self_heal_attempts.store(0, Ordering::SeqCst);
    let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = ctx.tx.send(WorkerCmd::Switch(Mode::Normal, gen_id));
}

fn trigger_mode_switch(hwnd: HWND, ctx: &AppContext, target: Mode) {
    unsafe {
        let _ = KillTimer(hwnd, ID_TIMER_ADAPTIVE_RETRY);
        let _ = KillTimer(hwnd, ID_TIMER_PORTAL_CHECK);
        let _ = KillTimer(hwnd, ID_TIMER_PAUSE_RESUME);
    }
    let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
    {
        let mut st = ctx.state.lock().unwrap();
        st.paused_until = None;
        st.paused_resume_mode = None;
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
            let was_adaptive = {
                let mut st = ctx.state.lock().unwrap();
                st.vpn_pool = new_pool.clone();
                st.config = new_cfg;
                st.active_mode == Mode::Adaptive || st.desired_mode == Mode::Adaptive
            };
            let acfg = AdaptiveConfig::load();
            if let Some(ref router) = *ctx.adaptive_router.lock().unwrap() {
                if router.update_rules(acfg.clone()) {
                    let _ = SetTimer(hwnd, ID_TIMER_PAC_REFRESH, 900, None);
                }
            }
            if was_adaptive && !acfg.enabled {
                trigger_mode_switch(hwnd, ctx, Mode::Normal);
            }
            sync_hotkey(hwnd, hotkey_en);
            ensure_watchers_for_pool(ctx, &new_pool);
            log_line(&format!("Reloaded VPN pool & config: {count} server(s)"));
            flyout::refresh_if_open();
            wizard::refresh_theme_if_open();
            let cur_gen = ctx.switch_gen.load(Ordering::SeqCst);
            let command = if was_adaptive && acfg.enabled {
                WorkerCmd::UpdateAdaptive(cur_gen)
            } else {
                WorkerCmd::Verify(1, cur_gen)
            };
            let _ = ctx.tx.send(command);
        }
        return LRESULT(0);
    }

    let wiz_msg = WM_SHOW_WIZARD.load(Ordering::Relaxed);
    if wiz_msg != 0 && msg == wiz_msg {
        if let Some(ctx) = APP.get() {
            let cfg = ctx.state.lock().unwrap().config.clone();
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
                    let cfg = ctx.state.lock().unwrap().config.clone();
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
                        ctx.state.lock().unwrap().current_ssid = Some(ssid);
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
                        let st = ctx.state.lock().unwrap();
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
                        let theme = ctx.state.lock().unwrap().config.theme;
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
                        let state = ctx.state.lock().unwrap();
                        state.desired_mode == Mode::Adaptive && !state.switching
                            && state.icon_state == IconState::Error
                    };
                    if still_unverified {
                        let _ = ctx.tx.send(WorkerCmd::Verify(0, generation));
                    }
                } else if wparam.0 == ID_TIMER_PAC_REFRESH {
                    let _ = KillTimer(hwnd, ID_TIMER_PAC_REFRESH);
                    if let Some(router) = ctx.adaptive_router.lock().unwrap().as_ref() {
                        if let Err(error) = router.refresh_pac() {
                            log_line(&format!("Could not refresh Windows proxy: {error}"));
                        }
                    }
                } else if wparam.0 == ID_TIMER_PORTAL_CHECK {
                    let _ = KillTimer(hwnd, ID_TIMER_PORTAL_CHECK);
                    let _ = ctx.tx.send(WorkerCmd::PortalTick);
                } else if wparam.0 == ID_TIMER_PAUSE_RESUME {
                    let resume_target = {
                        let mut st = ctx.state.lock().unwrap();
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
                let _ = ctx.tx.send(WorkerCmd::NetworkChanged);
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
                    ID_MODE_WARP => match warp_backend_status() {
                        WarpBackendStatus::NotInstalled => {
                            let cfg = ctx.state.lock().unwrap().config.clone();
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
                    },
                    ID_MODE_VPN => {
                        let (has_servers, missing_eng) = {
                            let pool = ctx.state.lock().unwrap().vpn_pool.clone();
                            (
                                !installed_vpn_servers(&pool).is_empty(),
                                has_pool_with_missing_engine(&pool),
                            )
                        };
                        if has_servers {
                            trigger_mode_switch(hwnd, ctx, Mode::Vpn);
                        } else if missing_eng {
                            let cfg = ctx.state.lock().unwrap().config.clone();
                            show_manager_tab(
                                &cfg,
                                WizardStep::Engines,
                                Vec::new(),
                                ctx.hwnd_raw,
                                WM_RELOAD_POOL.load(Ordering::Relaxed),
                            );
                        } else {
                            let cfg = ctx.state.lock().unwrap().config.clone();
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
                            let st = ctx.state.lock().unwrap();
                            adaptive_activation_error(&rules, &st.vpn_pool, &st.config.vpn_selection).is_some()
                        };
                        if needs_setup {
                            let cfg = ctx.state.lock().unwrap().config.clone();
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
                        let cfg = ctx.state.lock().unwrap().config.clone();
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
                        let target = ctx
                            .state
                            .lock()
                            .unwrap()
                            .paused_resume_mode
                            .unwrap_or(Mode::Warp);
                        trigger_mode_switch(hwnd, ctx, target);
                    }
                    ID_NEXT_VPN_SERVER => {
                        let _ = KillTimer(hwnd, ID_TIMER_PAUSE_RESUME);
                        let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
                        {
                            let mut st = ctx.state.lock().unwrap();
                            st.paused_until = None;
                            st.paused_resume_mode = None;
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
                            let mut st = ctx.state.lock().unwrap();
                            st.paused_until = None;
                            st.paused_resume_mode = None;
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
                        let cfg = ctx.state.lock().unwrap().config.clone();
                        show_setup_wizard(&cfg, ctx.hwnd_raw, WM_RELOAD_POOL.load(Ordering::Relaxed));
                    }
                    x if x >= ID_VPN_SERVER_BASE => {
                        let idx = x - ID_VPN_SERVER_BASE;
                        let sel = ctx
                            .state
                            .lock()
                            .unwrap()
                            .vpn_pool
                            .get(idx)
                            .map(|s| (s.id.clone(), s.label.clone()));
                        if let Some((sid, lbl)) = sel {
                            let _ = KillTimer(hwnd, ID_TIMER_PAUSE_RESUME);
                            let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
                            {
                                let mut st = ctx.state.lock().unwrap();
                                st.paused_until = None;
                                st.paused_resume_mode = None;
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
                        let ip = ctx.state.lock().unwrap().last_verified_ip.clone();
                        if let Some(ip) = ip {
                            copy_text_to_clipboard(hwnd, &ip);
                            log_line(&format!("Copied IP to clipboard: {ip}"));
                        }
                    }
                    ID_VERIFY_NOW => {
                        {
                            let mut st = ctx.state.lock().unwrap();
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
                                    let mut st = ctx.state.lock().unwrap();
                                    st.config.kill_switch = true;
                                    st.config.save();
                                }
                            }
                        } else {
                            {
                                let mut st = ctx.state.lock().unwrap();
                                st.config.kill_switch = !st.config.kill_switch;
                                st.config.save();
                            }
                            let active = ctx.state.lock().unwrap().active_mode;
                            sync_killswitch(ctx, active == Mode::Warp || active == Mode::Vpn);
                            flyout::refresh_if_open();
                        }
                    }
                    ID_NOTIFICATIONS => {
                        let mut st = ctx.state.lock().unwrap();
                        st.config.notifications = !st.config.notifications;
                        st.config.save();
                    }
                    ID_WIFI_AUTOPROTECT => {
                        let enabled = {
                            let mut st = ctx.state.lock().unwrap();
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
                        let mut st = ctx.state.lock().unwrap();
                        st.config.wifi_protect_mode = mode;
                        st.config.save();
                    }
                    ID_WIFI_TRUST_CURRENT => {
                        let (ssid_opt, now_trusted) = {
                            let mut st = ctx.state.lock().unwrap();
                            let ssid_opt = st.current_ssid.clone();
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
                            let mut st = ctx.state.lock().unwrap();
                            st.config.hotkey_enabled = !st.config.hotkey_enabled;
                            st.config.save();
                            st.config.hotkey_enabled
                        };
                        sync_hotkey(hwnd, enabled);
                    }
                    ID_COPY_DIAGNOSTICS => {
                        let report = {
                            let st = ctx.state.lock().unwrap();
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
                        let mut st = ctx.state.lock().unwrap();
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
                            let mut st = ctx.state.lock().unwrap();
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
                            let mut st = ctx.state.lock().unwrap();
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
        let startup_target = cfg.startup_mode.resolve(cfg.last_mode);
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

        for raw in *ctx.icons.lock().unwrap() {
            let h = HICON(raw as *mut core::ffi::c_void);
            if !h.is_invalid() {
                let _ = DestroyIcon(h);
            }
        }
        if let Ok(h) = mutex_handle {
            let _ = CloseHandle(h);
        }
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
}
