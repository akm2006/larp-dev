use crate::adaptive::{
    active_adaptive_proxy_port, snapshot_recent_adaptive_routes, RecentRouteEvent,
};
use crate::apps::{
    discover_installed_apps, extract_app_icon, normalize_slashes, short_app_folder_hint,
    InstalledApp,
};
use crate::config::{
    awg_engine_state, detect_legacy_idle_services, is_autostart_enabled, is_singbox_ready,
    is_system_apps_light_theme, log_line, ovpn_engine_state, remove_openvpn_gui_autorun,
    set_autostart, to_wide, warp_cli_path, wireguard_dll_path, wireguard_exe_path, AppConfig,
    AwgEngineState, Mode, OvpnEngineState, StartupMode, ThemeMode, WarpBackendStatus,
    WarpTransport, APP_VERSION, SVC_CF_WARP, SVC_KILLSWITCH,
};
use crate::fluent::{
    apply_fluent_dwm_chrome, draw_brand_chameleon, draw_chameleon_mark, draw_fluent_button,
    draw_fluent_dropdown, draw_glyph, draw_info_button, draw_nav_indicator, draw_status_dot,
    draw_toggle_switch, fluent_palette, make_font, pt, pt_in_rect, s, ButtonKind, DibCanvas,
    GlyphKind,
};
use crate::icons::IconState;
use crate::pool::{load_vpn_pool, probe_pool, vpn_pool_path, VpnServer};
use crate::rules::{
    adaptive_rules_path, canonical_pin_pattern, normalize_domain_pattern, normalize_vpn_target,
    resolve_route, AdaptiveConfig, AdaptivePlane, AdaptivePreset, AppRule, DomainRule,
    BUILTIN_PACKS,
};
use crate::scm::{query_state, SvcState};
use crate::setup::{
    are_file_associations_registered, can_control_warp_without_admin, current_user_sid,
    is_service_host_outdated, launch_elevated_self, launch_tracked_setup, launch_winget_install,
    open_url, pick_conf_files, pick_single_open_file, pick_single_save_file, quote_win_arg,
    register_file_associations, staged_files_engine_requirements, staged_files_need_ovpn_auth,
    unregister_file_associations, warp_backend_status_for, SetupProcess,
};
use crate::warp_native::is_native_warp_provisioned;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, ClientToScreen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect,
    InvalidateRect, SelectObject, SetBkColor, SetTextColor, DT_CALCRECT, DT_LEFT, DT_NOPREFIX,
    DT_WORDBREAK, HBRUSH, HDC, HFONT, PAINTSTRUCT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, SetFocus, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_ESCAPE, VK_RETURN,
};
use windows::Win32::UI::Shell::{DragAcceptFiles, DragFinish, DragQueryFileW, HDROP};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CheckMenuRadioItem, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, GetWindowRect, GetWindowTextW, IsIconic, KillTimer,
    LoadCursorW, LoadIconW, PostMessageW, RegisterClassW, SendMessageW, SetCursor,
    SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow, TrackPopupMenu,
    TranslateMessage, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, ES_AUTOHSCROLL,
    ES_PASSWORD, GWLP_USERDATA, HICON, HMENU, HWND_TOP, ICON_BIG, ICON_SMALL, IDC_ARROW, IDC_HAND,
    MF_BYCOMMAND, MF_GRAYED, MF_STRING, MINMAXINFO, MSG, SM_CXSCREEN, SM_CYSCREEN, SWP_NOMOVE,
    SWP_SHOWWINDOW, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL, TPM_LEFTALIGN, TPM_LEFTBUTTON, TPM_RETURNCMD,
    TPM_TOPALIGN, WM_ACTIVATE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLORDLG,
    WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_DROPFILES, WM_ERASEBKGND,
    WM_GETMINMAXINFO, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL,
    WM_NCDESTROY, WM_PAINT, WM_SETCURSOR, WM_SETFONT, WM_SETICON, WM_SIZE, WM_TIMER,
    WINDOW_EX_STYLE, WINDOW_STYLE, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN,
    WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_THICKFRAME,
    WS_VISIBLE,
};


mod actions;
mod dialogs;
mod info;
mod paint;

use actions::{handle_hit, notify_host_reload, vpn_lane_configured};
pub use dialogs::prompt_ovpn_credentials;
use dialogs::{prompt_app_search, prompt_custom_rule, prompt_test_domain, show_selection_menu};
use info::{draw_info_after, draw_info_popover, InfoTopic};
#[cfg(test)]
use info::info_topic_content;
use paint::paint_wizard;

const WM_MOUSELEAVE_MSG: u32 = 0x02A3;
const WM_WIZ_REFRESH: u32 = WM_APP + 52;
const WM_STAGE_MORE_FILES: u32 = WM_APP + 53;

const WIZ_W_DIP: i32 = 820;
const WIZ_H_DIP: i32 = 564;
const WIZ_MIN_W_DIP: i32 = 780;
const WIZ_MIN_H_DIP: i32 = 548;
const MAX_PANE_W_DIP: i32 = 960;
const RAIL_W_DIP: i32 = 188;
const WIZ_STYLE: WINDOW_STYLE = WINDOW_STYLE(
    WS_OVERLAPPED.0
        | WS_CAPTION.0
        | WS_SYSMENU.0
        | WS_THICKFRAME.0
        | WS_MINIMIZEBOX.0
        | WS_MAXIMIZEBOX.0
        | WS_CLIPCHILDREN.0,
);
const ID_TIMER_WIZ_REFRESH: usize = 101;
const ID_TIMER_STEP_HINT: usize = 102;
const SRV_PAGE_SIZE: usize = 3;
const APPS_PAGE_SIZE: usize = 5;

static WIZARD_HWND: AtomicIsize = AtomicIsize::new(0);
static PENDING_STAGE_FILES: std::sync::OnceLock<Mutex<Vec<PathBuf>>> = std::sync::OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WizardStep {
    Overview,
    Adaptive,
    Configure,
    Rules,
    Engines,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartRoutingView {
    Simple,
    Apps,
    Advanced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HitId {
    StepOverview,
    Step1,
    StepAdaptive,
    Step2,
    Step3,
    ModeSwitch(Mode),
    OverviewVerify,
    OverviewPause15,
    OverviewResume,
    OverviewNextServer,
    OverviewCopyIp,
    SmartSimpleView,
    SmartAppsView,
    SmartAdvancedView,
    ProvisionWarp,
    RescanWarp,
    RenewWarp,
    UpgradeNativePool,
    CycleWarpTransport,
    InstallWarp,
    UnlockWarp,
    InstallWg,
    InstallOvpn,
    OptimizeOvpn,
    InstallAwg,
    OptimizeAwg,
    InstallSingBox,
    ToggleTunMode,
    SyncServiceHost,
    ToggleAdaptiveEnabled,
    PresetPrivacy,
    PresetSpeed,
    PresetCustom,
    CycleDefaultPlane,
    ToggleDpiShield,
    TogglePack(usize),
    AddCustomRule,
    TestDomainRule,
    CustomPrevPage,
    CustomNextPage,
    CustomCyclePlane(usize),
    CustomRemove(usize),
    RecentRefresh,
    RecentPrevPage,
    RecentNextPage,
    RecentPin(usize, AdaptivePlane),
    ToggleFixedProxyPort,
    CopyProxyEnv,
    ImportRulelist,
    ExportRulelist,
    AppCycleRoute(usize),
    AppToggleLock(usize),
    AppBrowseExe,
    AppApplyFirewall,
    AppSearch,
    AppClearSearch,
    AppFilterAll,
    AppFilterLocked,
    AppPrevPage,
    AppNextPage,
    AppRefreshList,
    DropBrowseConfs,
    ClearConfs,
    LinkProton,
    LinkMullvad,
    LinkIvpn,
    ToggleMtu1280,
    SrvPrevPage,
    SrvNextPage,
    SrvConnect(usize),
    SrvTest(usize),
    SrvRemove(usize),
    ToggleAutostart,
    CycleStartupMode,
    CycleTheme,
    ToggleWifiProtect,
    CycleWifiTarget,
    TrustCurrentWifi,
    ToggleHotkey,
    ToggleFileAssoc,
    ToggleKillSwitch,
    SsidPrevPage,
    SsidNextPage,
    SsidRemove(usize),
    BtnCopyDiag,
    BtnOpenLog,
    BtnUninstallSvcs,
    BtnSkip,
    BtnRefresh,
    BtnBack,
    BtnPrimary,
    BtnClose,
    BtnImport,
    ShowInfo(InfoTopic),
    DismissInfo,
    InfoCardBody,
}

#[derive(Clone, Debug)]
pub struct WizardState {
    pub step: WizardStep,
    pub smart_view: SmartRoutingView,
    pub theme_mode: ThemeMode,
    pub is_first_run: bool,
    pub dark: bool,
    pub warp_status: WarpBackendStatus,
    pub native_warp_provisioned: bool,
    pub warp_transport: WarpTransport,
    pub wg_dll_bundled: bool,
    pub warp_installed: bool,
    pub warp_service_present: bool,
    pub warp_unlocked: bool,
    pub wg_installed: bool,
    pub ovpn_installed: bool,
    pub awg_installed: bool,
    pub ovpn_state: OvpnEngineState,
    pub awg_state: AwgEngineState,
    pub singbox_ready: bool,
    pub svc_host_outdated: bool,
    pub legacy_idle_services: Vec<&'static str>,
    pub killswitch_installed: bool,
    pub file_assoc_enabled: bool,
    pub adaptive: AdaptiveConfig,
    pub custom_page: usize,
    pub recent_page: usize,
    pub recent_cache: Vec<RecentRouteEvent>,
    pub installed_apps: Vec<InstalledApp>,
    pub apps_loaded: bool,
    pub apps_page: usize,
    pub apps_filter_locked_only: bool,
    pub apps_search: String,
    pub apps_dirty: bool,
    pub applied_locked_apps: Vec<String>,
    pub pool: Vec<VpnServer>,
    pub existing_pool_count: usize,
    pub pool_rtts: HashMap<String, Option<u32>>,
    pub srv_page: usize,
    pub ssid_page: usize,
    pub opt_enable_headless_warp: bool,
    pub opt_mtu_1280: bool,
    pub opt_autostart: bool,
    pub opt_wifi_autoprotect: bool,
    pub opt_wifi_target: Mode,
    pub opt_startup_mode: StartupMode,
    pub opt_hotkey: bool,
    pub opt_kill_switch: bool,
    pub trusted_ssids: Vec<String>,
    pub staged_confs: Vec<PathBuf>,
    pub installing_warp: bool,
    pub installing_wg: bool,
    pub installing_ovpn: bool,
    pub installing_awg: bool,
    pub status_banner: Option<(String, bool)>,
}

impl WizardState {
    pub fn scan_system(cfg: &AppConfig) -> Self {
        let warp_status = warp_backend_status_for(cfg.warp_transport);
        let native_warp_provisioned = is_native_warp_provisioned();
        let wg_dll_bundled = wireguard_dll_path().is_some();
        let warp_installed = warp_cli_path().is_some();
        let warp_service_present = query_state(SVC_CF_WARP) != SvcState::Missing;
        let warp_unlocked = can_control_warp_without_admin();
        let wg_installed = wireguard_exe_path().is_some();
        let ovpn_state = ovpn_engine_state();
        let awg_state = awg_engine_state();
        let ovpn_installed = ovpn_state != OvpnEngineState::NotInstalled;
        let awg_installed = awg_state != AwgEngineState::NotInstalled;
        let svc_host_outdated = is_service_host_outdated();
        let legacy_idle_services = detect_legacy_idle_services();
        let killswitch_installed = query_state(SVC_KILLSWITCH) != SvcState::Missing;
        let pool = load_vpn_pool();
        let existing_pool_count = pool.len();
        let dark = match cfg.theme {
            ThemeMode::Dark => true,
            ThemeMode::Light => false,
            ThemeMode::System => !is_system_apps_light_theme(),
        };

        let adaptive = AdaptiveConfig::load();
        let applied_locked_apps = adaptive.locked_apps.clone();
        Self {
            step: if cfg.setup_completed {
                WizardStep::Overview
            } else {
                WizardStep::Engines
            },
            smart_view: SmartRoutingView::Simple,
            theme_mode: cfg.theme,
            is_first_run: !cfg.setup_completed,
            dark,
            warp_status,
            native_warp_provisioned,
            warp_transport: cfg.warp_transport,
            wg_dll_bundled,
            warp_installed,
            warp_service_present,
            warp_unlocked,
            wg_installed,
            ovpn_installed,
            awg_installed,
            ovpn_state,
            awg_state,
            singbox_ready: is_singbox_ready(),
            svc_host_outdated,
            legacy_idle_services,
            killswitch_installed,
            file_assoc_enabled: are_file_associations_registered(),
            adaptive,
            custom_page: 0,
            recent_page: 0,
            recent_cache: snapshot_recent_adaptive_routes(),
            installed_apps: Vec::new(),
            apps_loaded: false,
            apps_page: 0,
            apps_filter_locked_only: false,
            apps_search: String::new(),
            apps_dirty: false,
            applied_locked_apps,
            pool,
            existing_pool_count,
            pool_rtts: HashMap::new(),
            srv_page: 0,
            ssid_page: 0,
            opt_enable_headless_warp: warp_service_present && !warp_unlocked,
            opt_mtu_1280: true,
            opt_autostart: is_autostart_enabled(),
            opt_wifi_autoprotect: cfg.wifi_autoprotect,
            opt_wifi_target: cfg.wifi_protect_mode,
            opt_startup_mode: cfg.startup_mode,
            opt_hotkey: cfg.hotkey_enabled,
            opt_kill_switch: cfg.kill_switch,
            trusted_ssids: cfg.trusted_ssids.clone(),
            staged_confs: Vec::new(),
            installing_warp: false,
            installing_wg: false,
            installing_ovpn: false,
            installing_awg: false,
            status_banner: None,
        }
    }

    pub fn sync_install_progress_banner(&mut self) {
        let warp_ready = self.warp_installed || self.warp_service_present;
        let wg_ready = self.wg_installed;
        let ovpn_ready = self.ovpn_installed;
        let awg_ready = self.awg_installed;
        let mut finished = Vec::new();

        if self.installing_warp && warp_ready {
            self.installing_warp = false;
            finished.push("Cloudflare WARP");
        }
        if self.installing_wg && wg_ready {
            self.installing_wg = false;
            finished.push("WireGuard");
        }
        if self.installing_ovpn && ovpn_ready {
            self.installing_ovpn = false;
            finished.push("OpenVPN");
        }
        if self.installing_awg && awg_ready {
            self.installing_awg = false;
            finished.push("AmneziaWG");
        }

        if !finished.is_empty() {
            let still =
                self.installing_warp || self.installing_wg || self.installing_ovpn || self.installing_awg;
            let msg = if still {
                format!("{} installed. Remaining installs still running...", finished.join(", "))
            } else {
                format!("{} installed — ready to configure.", finished.join(" & "))
            };
            self.status_banner = Some((msg, false));
        }
    }

    pub fn refresh_live(&mut self, cfg: &AppConfig) {
        self.warp_status = warp_backend_status_for(cfg.warp_transport);
        self.native_warp_provisioned = is_native_warp_provisioned();
        self.warp_transport = cfg.warp_transport;
        self.wg_dll_bundled = wireguard_dll_path().is_some();
        self.warp_installed = warp_cli_path().is_some();
        self.warp_service_present = query_state(SVC_CF_WARP) != SvcState::Missing;
        self.warp_unlocked = can_control_warp_without_admin();
        self.wg_installed = wireguard_exe_path().is_some();
        self.ovpn_state = ovpn_engine_state();
        self.awg_state = awg_engine_state();
        self.ovpn_installed = self.ovpn_state != OvpnEngineState::NotInstalled;
        self.awg_installed = self.awg_state != AwgEngineState::NotInstalled;
        self.singbox_ready = is_singbox_ready();
        self.svc_host_outdated = is_service_host_outdated();
        self.legacy_idle_services = detect_legacy_idle_services();
        self.killswitch_installed = query_state(SVC_KILLSWITCH) != SvcState::Missing;
        self.file_assoc_enabled = are_file_associations_registered();
        self.adaptive = AdaptiveConfig::load();
        self.recent_cache = snapshot_recent_adaptive_routes();
        let max_cp = self.adaptive.custom_rules.len().div_ceil(2);
        if self.custom_page >= max_cp && max_cp > 0 {
            self.custom_page = max_cp - 1;
        }
        let max_rp = self.recent_cache.len().div_ceil(2);
        if self.recent_page >= max_rp && max_rp > 0 {
            self.recent_page = max_rp - 1;
        }
        self.pool = load_vpn_pool();
        self.existing_pool_count = self.pool.len();
        let max_srv_pages = self.pool.len().div_ceil(SRV_PAGE_SIZE);
        if self.srv_page >= max_srv_pages && max_srv_pages > 0 {
            self.srv_page = max_srv_pages - 1;
        }
        self.opt_autostart = is_autostart_enabled();
        self.opt_wifi_autoprotect = cfg.wifi_autoprotect;
        self.opt_wifi_target = cfg.wifi_protect_mode;
        self.opt_startup_mode = cfg.startup_mode;
        self.opt_hotkey = cfg.hotkey_enabled;
        self.opt_kill_switch = cfg.kill_switch;
        self.trusted_ssids = cfg.trusted_ssids.clone();
        if self.warp_service_present && !self.warp_unlocked {
            self.opt_enable_headless_warp = true;
        } else if self.warp_unlocked {
            self.opt_enable_headless_warp = false;
        }
        self.theme_mode = cfg.theme;
        self.dark = match cfg.theme {
            ThemeMode::Dark => true,
            ThemeMode::Light => false,
            ThemeMode::System => !is_system_apps_light_theme(),
        };
        self.sync_install_progress_banner();
    }

    pub fn add_staged_confs(&mut self, paths: Vec<PathBuf>) -> usize {
        let mut added = 0;
        for p in paths {
            let valid_ext = p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                e.eq_ignore_ascii_case("conf")
                    || e.eq_ignore_ascii_case("wg")
                    || e.eq_ignore_ascii_case("ovpn")
                    || e.eq_ignore_ascii_case("zip")
            });
            if !valid_ext {
                continue;
            }
            if !self.staged_confs.iter().any(|existing| existing == &p) {
                self.staged_confs.push(p);
                added += 1;
            }
        }
        added
    }

    pub fn needs_uac_elevation(&self) -> bool {
        (self.opt_enable_headless_warp && self.warp_service_present && !self.warp_unlocked)
            || !self.staged_confs.is_empty()
    }

    pub fn build_batch_cli_args(
        &self,
        user_sid: &str,
        pool_path: &str,
        ovpn_auth_file: Option<&str>,
    ) -> Option<String> {
        if !self.needs_uac_elevation() {
            return None;
        }
        let mut parts = Vec::new();
        if self.opt_enable_headless_warp && self.warp_service_present && !self.warp_unlocked {
            parts.push("--enable-warp".to_string());
        }
        if !self.staged_confs.is_empty() {
            parts.push("--import".to_string());
            for p in &self.staged_confs {
                parts.push(quote_win_arg(&p.to_string_lossy()));
            }
            parts.push("--pool-path".to_string());
            parts.push(quote_win_arg(pool_path));
            if self.opt_mtu_1280 {
                parts.push("--mtu-1280".to_string());
            }
            if let Some(af) = ovpn_auth_file {
                parts.push("--ovpn-auth-file".to_string());
                parts.push(quote_win_arg(af));
            }
        }
        parts.push("--user-sid".to_string());
        parts.push(user_sid.to_string());
        Some(parts.join(" "))
    }
}

fn pool_file_mtime() -> Option<std::time::SystemTime> {
    std::fs::metadata(vpn_pool_path())
        .ok()
        .and_then(|m| m.modified().ok())
}

struct WizardWindowData {
    state: WizardState,
    dpi: u32,
    hits: Vec<(RECT, HitId)>,
    hovered: Option<HitId>,
    pressed: Option<HitId>,
    tracking_mouse: bool,
    notify_hwnd_raw: isize,
    notify_msg: u32,
    pool_count_before_apply: usize,
    pool_mtime_before_apply: Option<std::time::SystemTime>,
    step_hint_ticks: u32,
    wiz_refresh_ticks: u32,
    native_setup: Option<(SetupProcess, HitId)>,
    rtts_shared: Arc<Mutex<HashMap<String, Option<u32>>>>,
    visible_apps: Vec<(String, String, Option<AdaptivePlane>, bool)>,
    app_icons: HashMap<String, Option<isize>>,
    active_info: Option<(InfoTopic, RECT)>,
}

impl Drop for WizardWindowData {
    fn drop(&mut self) {
        for raw in self.app_icons.values().flatten() {
            if *raw != 0 {
                unsafe {
                    let _ = DestroyIcon(HICON(*raw as *mut core::ffi::c_void));
                }
            }
        }
    }
}

fn get_or_extract_app_icon(cache: &mut HashMap<String, Option<isize>>, exe_path: &str) -> Option<HICON> {
    let key = normalize_slashes(exe_path).to_ascii_lowercase();
    let entry = cache
        .entry(key)
        .or_insert_with(|| extract_app_icon(exe_path).map(|h| h.0 as isize));
    entry.map(|raw| HICON(raw as *mut core::ffi::c_void))
}

fn build_visible_apps(
    installed: &[InstalledApp],
    app_rules: &[AppRule],
    locked: &[String],
    active_only: bool,
    search: &str,
) -> Vec<(String, String, Option<AdaptivePlane>, bool)> {
    let locked_set: HashSet<String> = locked
        .iter()
        .map(|p| normalize_slashes(p).to_ascii_lowercase())
        .collect();
    let route_map: HashMap<String, AdaptivePlane> = app_rules
        .iter()
        .map(|r| (normalize_slashes(&r.exe_path).to_ascii_lowercase(), r.plane))
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut items: Vec<(String, String, Option<AdaptivePlane>, bool)> = Vec::new();

    for app in installed {
        let norm = normalize_slashes(&app.exe_path);
        let key = norm.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            continue;
        }
        let route = route_map.get(&key).copied();
        let is_locked = locked_set.contains(&key);
        items.push((app.name.clone(), norm, route, is_locked));
    }

    for r in app_rules {
        let norm = normalize_slashes(&r.exe_path);
        if norm.is_empty() {
            continue;
        }
        let key = norm.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            continue;
        }
        let display = std::path::Path::new(&norm)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&norm)
            .to_string();
        items.push((display, norm, Some(r.plane), locked_set.contains(&key)));
    }

    for raw in locked {
        let norm = normalize_slashes(raw);
        if norm.is_empty() {
            continue;
        }
        let key = norm.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            continue;
        }
        let display = std::path::Path::new(&norm)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&norm)
            .to_string();
        items.push((display, norm, route_map.get(&key).copied(), true));
    }

    let q = search.trim().to_ascii_lowercase();
    items.retain(|(name, path, route, is_locked)| {
        if active_only && !*is_locked && route.is_none() {
            return false;
        }
        if !q.is_empty() {
            return name.to_ascii_lowercase().contains(&q)
                || path.to_ascii_lowercase().contains(&q);
        }
        true
    });

    items.sort_by(|a, b| {
        let a_active = a.2.is_some() || a.3;
        let b_active = b.2.is_some() || b.3;
        b_active
            .cmp(&a_active)
            .then_with(|| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()))
    });
    items
}

fn data_setup_status(data: &WizardWindowData) -> Option<(Result<u32, String>, HitId)> {
    let (process, hit) = data.native_setup.as_ref()?;
    match process.exit_code() {
        Ok(None) => None,
        Ok(Some(exit)) => Some((Ok(exit), *hit)),
        Err(error) => Some((Err(error), *hit)),
    }
}

pub fn refresh_if_open() {
    refresh_theme_if_open();
}

pub fn refresh_theme_if_open() {
    let raw = WIZARD_HWND.load(Ordering::SeqCst);
    if raw != 0 {
        unsafe {
            let _ = PostMessageW(
                HWND(raw as *mut core::ffi::c_void),
                WM_WIZ_REFRESH,
                WPARAM(0),
                LPARAM(0),
            );
        }
    }
}

unsafe extern "system" fn wizard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WizardWindowData;

    match msg {
        WM_CREATE => {
            let cs = &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
            let boxed = cs.lpCreateParams as *mut WizardWindowData;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, boxed as isize);
            DragAcceptFiles(hwnd, true);
            if !boxed.is_null() {
                apply_fluent_dwm_chrome(hwnd, (*boxed).state.dark, false);
            }
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            if !ptr.is_null() {
                paint_wizard(hwnd, &mut *ptr);
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_WIZ_REFRESH => {
            if !ptr.is_null() {
                let d = &mut *ptr;
                let cfg = AppConfig::load();
                d.state.refresh_live(&cfg);
                d.state.pool_rtts = crate::netutil::lock_or_recover(&d.rtts_shared).clone();
                let current_mtime = pool_file_mtime();
                if d.state.existing_pool_count != d.pool_count_before_apply
                    || current_mtime != d.pool_mtime_before_apply
                {
                    d.state.staged_confs.clear();
                    d.pool_count_before_apply = d.state.existing_pool_count;
                    d.pool_mtime_before_apply = current_mtime;
                }
                apply_fluent_dwm_chrome(hwnd, d.state.dark, false);
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_STAGE_MORE_FILES => {
            if !ptr.is_null() {
                let files = PENDING_STAGE_FILES
                    .get_or_init(|| Mutex::new(Vec::new()))
                    .lock()
                    .unwrap()
                    .drain(..)
                    .collect::<Vec<_>>();
                let added = (*ptr).state.add_staged_confs(files);
                if added > 0 {
                    (*ptr).state.step = WizardStep::Configure;
                    (*ptr).state.status_banner = Some((
                        format!("Staged {added} VPN file(s) from File Explorer."),
                        false,
                    ));
                }
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            if !ptr.is_null() {
                let d = &mut *ptr;
                if !d.tracking_mouse {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    let _ = TrackMouseEvent(&mut tme);
                    d.tracking_mouse = true;
                }
                let x = (lparam.0 & 0xffff) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xffff) as i16 as i32;
                let new_hov = d
                    .hits
                    .iter()
                    .rev()
                    .find(|(r, _)| pt_in_rect(r, x, y))
                    .map(|(_, id)| *id);
                if new_hov != d.hovered {
                    d.hovered = new_hov;
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_MOUSELEAVE_MSG => {
            if !ptr.is_null() {
                let d = &mut *ptr;
                d.tracking_mouse = false;
                if d.hovered.is_some() || d.pressed.is_some() {
                    d.hovered = None;
                    d.pressed = None;
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_SETCURSOR => {
            if !ptr.is_null()
                && matches!((*ptr).hovered, Some(h) if h != HitId::InfoCardBody)
            {
                if let Ok(cur) = LoadCursorW(None, IDC_HAND) {
                    SetCursor(cur);
                    return LRESULT(1);
                }
            } else if (lparam.0 & 0xffff) as u32 == 1 {
                if let Ok(cur) = LoadCursorW(None, IDC_ARROW) {
                    SetCursor(cur);
                    return LRESULT(1);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_LBUTTONDOWN => {
            if !ptr.is_null() {
                let x = (lparam.0 & 0xffff) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xffff) as i16 as i32;
                let down = (*ptr)
                    .hits
                    .iter()
                    .rev()
                    .find(|(r, _)| pt_in_rect(r, x, y))
                    .map(|(_, id)| *id);
                if down != (*ptr).pressed {
                    (*ptr).pressed = down;
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            if !ptr.is_null() {
                let x = (lparam.0 & 0xffff) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xffff) as i16 as i32;
                let clicked = (*ptr)
                    .hits
                    .iter()
                    .rev()
                    .find(|(r, _)| pt_in_rect(r, x, y))
                    .map(|(r, id)| (*r, *id));
                let prev_pressed = (*ptr).pressed.take();
                let _ = InvalidateRect(hwnd, None, false);
                if let Some((hit_rect, hit)) = clicked {
                    if prev_pressed.is_none() || prev_pressed == Some(hit) {
                        handle_hit(hwnd, &mut *ptr, hit, hit_rect);
                    }
                }
            }
            LRESULT(0)
        }
        WM_DROPFILES => {
            if !ptr.is_null() {
                let hdrop = HDROP(wparam.0 as *mut core::ffi::c_void);
                let count = DragQueryFileW(hdrop, u32::MAX, None);
                let mut dropped = Vec::with_capacity(count as usize);
                for idx in 0..count {
                    let len = DragQueryFileW(hdrop, idx, None);
                    if len > 0 {
                        let mut buf = vec![0u16; (len + 1) as usize];
                        let written = DragQueryFileW(hdrop, idx, Some(&mut buf));
                        if written > 0 {
                            dropped.push(PathBuf::from(String::from_utf16_lossy(
                                &buf[..written as usize],
                            )));
                        }
                    }
                }
                DragFinish(hdrop);
                let added = (*ptr).state.add_staged_confs(dropped);
                if added > 0 {
                    (*ptr).state.step = WizardStep::Configure;
                    (*ptr).state.status_banner =
                        Some((format!("Staged {added} VPN file(s) via drag & drop."), false));
                } else {
                    (*ptr).state.status_banner = Some((
                        "Drop .conf, .wg, .ovpn, or .zip VPN files.".to_string(),
                        true,
                    ));
                }
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            if !ptr.is_null() {
                let vk = wparam.0 as u16;
                if vk == VK_ESCAPE.0 && (lparam.0 & (1 << 30)) != 0 {
                    return LRESULT(0);
                }
                if (*ptr).active_info.is_some() {
                    if vk == VK_ESCAPE.0 || vk == VK_RETURN.0 {
                        (*ptr).active_info = None;
                        (*ptr).hovered = None;
                        (*ptr).pressed = None;
                        let _ = InvalidateRect(hwnd, None, false);
                    }
                    return LRESULT(0);
                }
                if vk == VK_RETURN.0 {
                    if !(*ptr).state.is_first_run {
                        if (*ptr).state.step == WizardStep::Configure && !(*ptr).state.staged_confs.is_empty() {
                            handle_hit(hwnd, &mut *ptr, HitId::BtnImport, RECT::default());
                        } else {
                            handle_hit(hwnd, &mut *ptr, HitId::BtnClose, RECT::default());
                        }
                    } else {
                        handle_hit(hwnd, &mut *ptr, HitId::BtnPrimary, RECT::default());
                    }
                } else if vk == VK_ESCAPE.0 {
                    notify_host_reload(&*ptr);
                    let _ = DestroyWindow(hwnd);
                } else if vk == 0x31 {
                    handle_hit(hwnd, &mut *ptr, HitId::StepOverview, RECT::default());
                } else if vk == 0x32 {
                    handle_hit(hwnd, &mut *ptr, HitId::StepAdaptive, RECT::default());
                } else if vk == 0x33 {
                    handle_hit(hwnd, &mut *ptr, HitId::Step2, RECT::default());
                } else if vk == 0x34 {
                    handle_hit(hwnd, &mut *ptr, HitId::Step3, RECT::default());
                } else if vk == 0x35 {
                    handle_hit(hwnd, &mut *ptr, HitId::Step1, RECT::default());
                }
            }
            LRESULT(0)
        }
        WM_ACTIVATE => {
            if !ptr.is_null() {
                if (wparam.0 & 0xffff) == 0 {
                    if (*ptr).active_info.is_some() {
                        (*ptr).active_info = None;
                        (*ptr).hovered = None;
                        (*ptr).pressed = None;
                        let _ = InvalidateRect(hwnd, None, false);
                    }
                } else {
                    let cfg = AppConfig::load();
                    (*ptr).state.refresh_live(&cfg);
                    apply_fluent_dwm_chrome(hwnd, (*ptr).state.dark, false);
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if !ptr.is_null() {
                let d = &mut *ptr;
                if wparam.0 == ID_TIMER_WIZ_REFRESH {
                    d.wiz_refresh_ticks = d.wiz_refresh_ticks.saturating_add(1);
                    let cfg = AppConfig::load();
                    d.state.refresh_live(&cfg);
                    if let Some((process, hit)) = data_setup_status(d) {
                        d.native_setup.take();
                        if matches!(
                            hit,
                            HitId::RescanWarp
                                | HitId::ProvisionWarp
                                | HitId::RenewWarp
                                | HitId::SyncServiceHost
                        ) {
                            crate::set_maintenance_active(false);
                        }
                        if matches!(process, Ok(0)) && matches!(hit, HitId::InstallOvpn | HitId::OptimizeOvpn) {
                            let _ = remove_openvpn_gui_autorun();
                        }
                        d.state.refresh_live(&cfg);
                        let rescan_msg = crate::setup::last_warp_scan_summary();
                        let (message, error) = match (process, hit) {
                            (Ok(0), HitId::ProvisionWarp | HitId::RenewWarp) => ("Native WARP setup complete.".to_string(), false),
                            (Ok(0), HitId::RescanWarp) => (
                                rescan_msg.unwrap_or_else(|| "WARP endpoint scan complete.".to_string()),
                                false,
                            ),
                            (Ok(0), HitId::InstallOvpn) => ("Headless OpenVPN 2.7 DCO installed — zero GUI or idle services.".to_string(), false),
                            (Ok(0), HitId::OptimizeOvpn) => ("OpenVPN switched to Headless DCO — GUI & idle services removed.".to_string(), false),
                            (Ok(0), HitId::InstallAwg) => ("Headless AmneziaWG 3.1 installed — zero manager service.".to_string(), false),
                            (Ok(0), HitId::OptimizeAwg) => ("AmneziaWG switched to Headless — manager service removed.".to_string(), false),
                            (Ok(0), HitId::InstallSingBox) => {
                                let mut next = d.state.adaptive.clone();
                                next.tun_mode = true;
                                let _ = next.save();
                                d.state.adaptive = next;
                                ("Headless sing-box TUN engine installed & enabled — 0 MB RAM when off.".to_string(), false)
                            }
                            (Ok(0), HitId::SyncServiceHost) => ("Service host binary updated to match LARP.".to_string(), false),
                            (Ok(0), HitId::AppApplyFirewall) => {
                                d.state.applied_locked_apps = d.state.adaptive.locked_apps.clone();
                                d.state.apps_dirty = false;
                                ("App filter applied to Windows Firewall.".to_string(), false)
                            }
                            (Ok(0), _) => ("WireGuard profile upgrade complete.".to_string(), false),
                            (Ok(_), HitId::InstallSingBox) => {
                                let detail = crate::setup::last_setup_error()
                                    .unwrap_or_else(|| "check setup.log for details.".to_string());
                                (format!("sing-box install failed: {detail}"), true)
                            }
                            (Ok(_), HitId::AppApplyFirewall) => (
                                "Could not apply app filter — check setup.log or try again.".to_string(),
                                true,
                            ),
                            (Ok(_), HitId::RescanWarp) => (
                                rescan_msg.unwrap_or_else(|| "No faster WARP edge completed handshake; kept saved endpoint.".to_string()),
                                true,
                            ),
                            (Ok(_), HitId::InstallOvpn) => ("OpenVPN headless install failed — check setup.log or install manually.".to_string(), true),
                            (Ok(_), HitId::InstallAwg) => ("AmneziaWG headless install failed — check setup.log or install manually.".to_string(), true),
                            (Ok(_), _) => ("Setup failed. Check diagnostics or re-import the original profile.".to_string(), true),
                            (Err(_), _) => ("Could not read setup status. Refresh after it completes.".to_string(), true),
                        };
                        d.state.status_banner = Some((message, error));
                        notify_host_reload(d);
                    }
                    let _ = InvalidateRect(hwnd, None, false);
                    if d.native_setup.is_none()
                        && ((!d.state.installing_warp
                            && !d.state.installing_wg
                            && !d.state.installing_ovpn
                            && !d.state.installing_awg)
                            || d.wiz_refresh_ticks >= 60)
                    {
                        let _ = KillTimer(hwnd, ID_TIMER_WIZ_REFRESH);
                    }
                } else if wparam.0 == ID_TIMER_STEP_HINT {
                    d.step_hint_ticks = d.step_hint_ticks.saturating_add(1);
                    let cfg = AppConfig::load();
                    d.state.refresh_live(&cfg);
                    let current_mtime = pool_file_mtime();
                    let pool_updated = d.state.existing_pool_count != d.pool_count_before_apply
                        || current_mtime != d.pool_mtime_before_apply;
                    if pool_updated {
                        d.state.staged_confs.clear();
                        d.pool_count_before_apply = d.state.existing_pool_count;
                        d.pool_mtime_before_apply = current_mtime;
                        d.state.status_banner = Some((
                            format!("Pool updated ({} servers).", d.state.existing_pool_count),
                            false,
                        ));
                    }
                    let _ = InvalidateRect(hwnd, None, false);
                    if pool_updated || !d.state.needs_uac_elevation() || d.step_hint_ticks >= 25 {
                        let _ = KillTimer(hwnd, ID_TIMER_STEP_HINT);
                        notify_host_reload(d);
                    }
                }
            }
            LRESULT(0)
        }
        WM_MOUSEWHEEL => {
            if !ptr.is_null() {
                let d = &mut *ptr;
                if d.state.step == WizardStep::Adaptive
                    && d.state.smart_view == SmartRoutingView::Apps
                {
                    let delta = ((wparam.0 >> 16) & 0xffff) as i16;
                    if delta > 0 {
                        d.state.apps_page = d.state.apps_page.saturating_sub(1);
                    } else if delta < 0 {
                        d.state.apps_page = d.state.apps_page.saturating_add(1);
                    }
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_GETMINMAXINFO => {
            if lparam.0 != 0 {
                let dpi = if !ptr.is_null() {
                    (*ptr).dpi
                } else {
                    let d = GetDpiForWindow(hwnd);
                    if d >= 96 { d } else { 96 }
                };
                let (min_w, min_h) = outer_size_for_client(WIZ_MIN_W_DIP, WIZ_MIN_H_DIP, WIZ_STYLE, dpi);
                let mmi = &mut *(lparam.0 as *mut MINMAXINFO);
                mmi.ptMinTrackSize.x = min_w;
                mmi.ptMinTrackSize.y = min_h;
            }
            LRESULT(0)
        }
        WM_SIZE => {
            if !ptr.is_null() {
                (*ptr).active_info = None;
            }
            let _ = InvalidateRect(hwnd, None, false);
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 >> 16) & 0xffff) as u32;
            if !ptr.is_null() && new_dpi >= 96 {
                (*ptr).dpi = new_dpi;
                let (min_w, min_h) =
                    outer_size_for_client(WIZ_MIN_W_DIP, WIZ_MIN_H_DIP, WIZ_STYLE, new_dpi);
                if lparam.0 != 0 {
                    let suggested = &*(lparam.0 as *const RECT);
                    let w = (suggested.right - suggested.left).max(min_w);
                    let h = (suggested.bottom - suggested.top).max(min_h);
                    let _ = SetWindowPos(
                        hwnd,
                        HWND_TOP,
                        suggested.left,
                        suggested.top,
                        w,
                        h,
                        windows::Win32::UI::WindowsAndMessaging::SWP_NOZORDER
                            | windows::Win32::UI::WindowsAndMessaging::SWP_NOACTIVATE,
                    );
                } else {
                    let (w, h) = outer_size_for_client(WIZ_W_DIP, WIZ_H_DIP, WIZ_STYLE, new_dpi);
                    let _ = SetWindowPos(hwnd, HWND_TOP, 0, 0, w, h, SWP_NOMOVE);
                }
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let _ = KillTimer(hwnd, ID_TIMER_WIZ_REFRESH);
            let _ = KillTimer(hwnd, ID_TIMER_STEP_HINT);
            WIZARD_HWND.store(0, Ordering::SeqCst);
            LRESULT(0)
        }
        WM_NCDESTROY => {
            if !ptr.is_null() {
                drop(Box::from_raw(ptr));
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub(super) fn compute_pane_bounds(cw: i32, rail_w: i32, pad_x: i32, max_pane_w: i32) -> (i32, i32) {
    let avail_w = (cw - (rail_w + 1) - 2 * pad_x).max(1);
    let pane_w = avail_w.min(max_pane_w);
    let pane_x = rail_w + 1 + pad_x + (avail_w - pane_w) / 2;
    (pane_x, pane_w)
}

pub(super) fn dynamic_rows_for_space(avail_h: i32, row_h: i32, min_rows: usize) -> usize {
    if row_h <= 0 {
        return min_rows;
    }
    (avail_h / row_h).max(min_rows as i32) as usize
}

unsafe fn outer_size_for_client(
    client_w_dip: i32,
    client_h_dip: i32,
    style: WINDOW_STYLE,
    dpi: u32,
) -> (i32, i32) {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: s(client_w_dip, dpi),
        bottom: s(client_h_dip, dpi),
    };
    let _ = AdjustWindowRectExForDpi(&mut rc, style, false, WINDOW_EX_STYLE(0), dpi);
    (rc.right - rc.left, rc.bottom - rc.top)
}

pub fn show_manager_tab(
    cfg: &AppConfig,
    tab: WizardStep,
    staged_files: Vec<PathBuf>,
    notify_hwnd_raw: isize,
    notify_msg: u32,
) {
    let existing = WIZARD_HWND.load(Ordering::SeqCst);
    if existing != 0 {
        unsafe {
            let h = HWND(existing as *mut core::ffi::c_void);
            if !staged_files.is_empty() {
                PENDING_STAGE_FILES
                    .get_or_init(|| Mutex::new(Vec::new()))
                    .lock()
                    .unwrap()
                    .extend(staged_files);
                let _ = PostMessageW(h, WM_STAGE_MORE_FILES, WPARAM(0), LPARAM(0));
            }
            let _ = ShowWindow(h, if IsIconic(h).as_bool() { SW_RESTORE } else { SW_SHOW });
            let _ = SetForegroundWindow(h);
        }
        return;
    }

    unsafe {
        let hinstance = GetModuleHandleW(None).unwrap_or_default();
        let app_icon = LoadIconW(hinstance, PCWSTR(std::ptr::dangling::<u16>())).unwrap_or_default();
        let class_name = to_wide("LarpSetupWizardClass");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wizard_wnd_proc),
            hInstance: hinstance.into(),
            hIcon: app_icon,
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let dpi = {
            let d = if notify_hwnd_raw != 0 {
                GetDpiForWindow(HWND(notify_hwnd_raw as *mut core::ffi::c_void))
            } else {
                96
            };
            if d >= 96 { d } else { 96 }
        };
        let style = WIZ_STYLE;
        let (win_w, win_h) = outer_size_for_client(WIZ_W_DIP, WIZ_H_DIP, style, dpi);
        let scr_w = GetSystemMetrics(SM_CXSCREEN);
        let scr_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((scr_w - win_w) / 2).max(20);
        let pos_y = ((scr_h - win_h) / 2).max(20);

        let mut initial_state = WizardState::scan_system(cfg);
        initial_state.step = tab;
        if cfg.setup_completed {
            initial_state.is_first_run = false;
        }
        if !staged_files.is_empty() {
            let added = initial_state.add_staged_confs(staged_files);
            if added > 0 {
                initial_state.status_banner = Some((
                    format!("Staged {added} VPN file(s). Click Import (1 UAC) to add them."),
                    false,
                ));
            }
        }
        let pool_init = initial_state.existing_pool_count;
        let boxed = Box::into_raw(Box::new(WizardWindowData {
            state: initial_state,
            dpi,
            hits: Vec::new(),
            hovered: None,
            pressed: None,
            tracking_mouse: false,
            notify_hwnd_raw,
            notify_msg,
            pool_count_before_apply: pool_init,
            pool_mtime_before_apply: pool_file_mtime(),
            step_hint_ticks: 0,
            wiz_refresh_ticks: 0,
            native_setup: None,
            rtts_shared: Arc::new(Mutex::new(HashMap::new())),
            visible_apps: Vec::new(),
            app_icons: HashMap::new(),
            active_info: None,
        }));

        let title = to_wide("LARP Manager");
        if let Ok(hwnd) = CreateWindowExW(
            Default::default(),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title.as_ptr()),
            style,
            pos_x,
            pos_y,
            win_w,
            win_h,
            None,
            HMENU::default(),
            hinstance,
            Some(boxed as *const core::ffi::c_void),
        ) {
            WIZARD_HWND.store(hwnd.0 as isize, Ordering::SeqCst);
            if !app_icon.is_invalid() {
                let _ = SendMessageW(hwnd, WM_SETICON, WPARAM(ICON_BIG as usize), LPARAM(app_icon.0 as isize));
                let _ = SendMessageW(hwnd, WM_SETICON, WPARAM(ICON_SMALL as usize), LPARAM(app_icon.0 as isize));
            }
            let actual_dpi = GetDpiForWindow(hwnd);
            if actual_dpi >= 96 && actual_dpi != dpi {
                (*boxed).dpi = actual_dpi;
                let (rw, rh) = outer_size_for_client(WIZ_W_DIP, WIZ_H_DIP, style, actual_dpi);
                let rx = ((scr_w - rw) / 2).max(20);
                let ry = ((scr_h - rh) / 2).max(20);
                let _ = SetWindowPos(hwnd, HWND_TOP, rx, ry, rw, rh, SWP_SHOWWINDOW);
            } else {
                let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
            }
            let _ = SetForegroundWindow(hwnd);
        } else {
            drop(Box::from_raw(boxed));
        }
    }
}

pub fn show_setup_wizard(cfg: &AppConfig, notify_hwnd_raw: isize, notify_msg: u32) {
    let tab = if cfg.setup_completed {
        WizardStep::Overview
    } else {
        WizardStep::Engines
    };
    show_manager_tab(cfg, tab, Vec::new(), notify_hwnd_raw, notify_msg);
}

pub(super) fn locked_apps_differ(a: &[String], b: &[String]) -> bool {
    if a.len() != b.len() {
        return true;
    }
    a.iter().any(|item| !b.iter().any(|other| item.eq_ignore_ascii_case(other)))
}

pub fn should_auto_open_wizard(cfg: &AppConfig, pool_len: usize, force_flag: bool) -> bool {
    force_flag || (!cfg.setup_completed && pool_len == 0 && !can_control_warp_without_admin())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> WizardState {
        WizardState {
            step: WizardStep::Engines,
            smart_view: SmartRoutingView::Simple,
            theme_mode: ThemeMode::Dark,
            is_first_run: true,
            dark: true,
            warp_status: WarpBackendStatus::Locked,
            native_warp_provisioned: false,
            warp_transport: WarpTransport::Auto,
            wg_dll_bundled: true,
            warp_installed: true,
            warp_service_present: true,
            warp_unlocked: false,
            wg_installed: true,
            ovpn_installed: false,
            awg_installed: false,
            ovpn_state: OvpnEngineState::NotInstalled,
            awg_state: AwgEngineState::NotInstalled,
            singbox_ready: false,
            svc_host_outdated: false,
            legacy_idle_services: Vec::new(),
            killswitch_installed: false,
            file_assoc_enabled: false,
            adaptive: AdaptiveConfig::default(),
            custom_page: 0,
            recent_page: 0,
            recent_cache: Vec::new(),
            installed_apps: Vec::new(),
            apps_loaded: false,
            apps_page: 0,
            apps_filter_locked_only: false,
            apps_search: String::new(),
            apps_dirty: false,
            applied_locked_apps: Vec::new(),
            pool: Vec::new(),
            existing_pool_count: 0,
            pool_rtts: HashMap::new(),
            srv_page: 0,
            ssid_page: 0,
            opt_enable_headless_warp: true,
            opt_mtu_1280: true,
            opt_autostart: true,
            opt_wifi_autoprotect: false,
            opt_wifi_target: Mode::Warp,
            opt_startup_mode: StartupMode::Normal,
            opt_hotkey: false,
            opt_kill_switch: false,
            trusted_ssids: Vec::new(),
            staged_confs: Vec::new(),
            installing_warp: false,
            installing_wg: false,
            installing_ovpn: false,
            installing_awg: false,
            status_banner: None,
        }
    }

    #[test]
    fn filters_and_deduplicates_all_vpn_file_extensions() {
        let mut st = sample_state();
        let added = st.add_staged_confs(vec![
            PathBuf::from(r"C:\tmp\sg1.conf"),
            PathBuf::from(r"C:\tmp\notes.txt"),
            PathBuf::from(r"C:\tmp\sg1.conf"),
            PathBuf::from(r"C:\tmp\JP.OVPN"),
            PathBuf::from(r"C:\tmp\mullvad.wg"),
            PathBuf::from(r"C:\tmp\bundle.zip"),
        ]);
        assert_eq!(added, 4);
        assert_eq!(st.staged_confs.len(), 4);
    }

    #[test]
    fn builds_single_uac_batch_cli_arguments_with_ovpn_auth() {
        let mut st = sample_state();
        assert!(st.needs_uac_elevation());
        st.add_staged_confs(vec![PathBuf::from(r"C:\My Configs\jp-free.ovpn")]);

        let args = st
            .build_batch_cli_args(
                "S-1-5-21-100-200-300-1001",
                r"C:\Users\Test User\AppData\Local\LARP\vpn_pool.ini",
                Some(r"C:\Users\Test User\AppData\Local\Temp\auth.tmp"),
            )
            .expect("uac batch expected");
        assert!(args.contains("--enable-warp"));
        assert!(args.contains("--import \"C:\\My Configs\\jp-free.ovpn\""));
        assert!(args.contains("--ovpn-auth-file \"C:\\Users\\Test User\\AppData\\Local\\Temp\\auth.tmp\""));
        assert!(args.contains("--user-sid S-1-5-21-100-200-300-1001"));
    }

    #[test]
    fn skips_uac_when_already_unlocked_and_no_confs_staged() {
        let mut st = sample_state();
        st.warp_unlocked = true;
        st.opt_enable_headless_warp = false;
        assert!(!st.needs_uac_elevation());
        assert!(st
            .build_batch_cli_args("S-1-5-21-1-2-3-1001", r"C:\pool.ini", None)
            .is_none());
    }

    #[test]
    fn auto_open_wizard_respects_setup_flag_and_cli_override() {
        let mut cfg = AppConfig::default();
        assert!(!cfg.setup_completed);
        cfg.setup_completed = true;
        assert!(!should_auto_open_wizard(&cfg, 0, false));
        assert!(should_auto_open_wizard(&cfg, 4, true));
    }

    #[test]
    fn updates_install_banner_when_engines_finish_installing() {
        let mut st = sample_state();
        st.warp_installed = false;
        st.warp_service_present = false;
        st.wg_installed = false;
        st.installing_wg = true;
        st.status_banner = Some(("Installing WireGuard via winget...".to_string(), false));

        st.wg_installed = true;
        st.sync_install_progress_banner();
        assert!(!st.installing_wg);
        assert_eq!(
            st.status_banner.as_ref().unwrap().0,
            "WireGuard installed — ready to configure."
        );

        // Concurrent OpenVPN + WARP completion
        st.installing_warp = true;
        st.installing_ovpn = true;
        st.warp_installed = true;
        st.sync_install_progress_banner();
        assert!(st
            .status_banner
            .as_ref()
            .unwrap()
            .0
            .contains("Remaining installs still running"));

        st.ovpn_installed = true;
        st.sync_install_progress_banner();
        assert!(!st.installing_ovpn);
        assert_eq!(
            st.status_banner.as_ref().unwrap().0,
            "OpenVPN installed — ready to configure."
        );

        st.installing_awg = true;
        st.awg_installed = true;
        st.sync_install_progress_banner();
        assert!(!st.installing_awg);
        assert_eq!(
            st.status_banner.as_ref().unwrap().0,
            "AmneziaWG installed — ready to configure."
        );
    }

    #[test]
    fn smart_routing_defaults_to_simple_view_and_toggles_advanced() {
        let mut st = sample_state();
        assert_eq!(st.smart_view, SmartRoutingView::Simple);
        assert_eq!(st.recent_page, 0);
        st.smart_view = SmartRoutingView::Apps;
        assert_eq!(st.smart_view, SmartRoutingView::Apps);
        st.smart_view = SmartRoutingView::Advanced;
        assert_eq!(st.smart_view, SmartRoutingView::Advanced);
    }

    #[test]
    fn build_visible_apps_pins_locked_merges_manual_and_filters() {
        let installed = vec![
            InstalledApp {
                name: "Brave".to_string(),
                exe_path: r"C:\Program Files\Brave\brave.exe".to_string(),
                exe_name: "brave.exe".to_string(),
            },
            InstalledApp {
                name: "Google Chrome".to_string(),
                exe_path: r"C:\Program Files\Google\Chrome\chrome.exe".to_string(),
                exe_name: "chrome.exe".to_string(),
            },
            InstalledApp {
                name: "qBittorrent".to_string(),
                exe_path: r"C:\Program Files\qBittorrent\qbittorrent.exe".to_string(),
                exe_name: "qbittorrent.exe".to_string(),
            },
        ];
        let app_rules = vec![AppRule {
            exe_path: r"C:/Program Files/Google/Chrome/chrome.exe".to_string(),
            plane: AdaptivePlane::Direct,
            target_vpn: None,
        }];
        let locked = vec![
            r"c:/program files/qbittorrent/qbittorrent.exe".to_string(),
            r"D:\Portable\MyTool.exe".to_string(),
        ];

        // Active (routed or locked) apps pinned first alphabetically, then remaining installed apps
        let all = build_visible_apps(&installed, &app_rules, &locked, false, "");
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].0, "Google Chrome");
        assert_eq!(all[0].2, Some(AdaptivePlane::Direct));
        assert!(!all[0].3);
        assert_eq!(all[1].0, "MyTool");
        assert!(all[1].3);
        assert_eq!(all[2].0, "qBittorrent");
        assert!(all[2].3);
        assert_eq!(all[3].0, "Brave");
        assert_eq!(all[3].2, None);
        assert!(!all[3].3);

        // Active-only filter includes both routed and locked apps
        let only_active = build_visible_apps(&installed, &app_rules, &locked, true, "");
        assert_eq!(only_active.len(), 3);
        assert!(only_active.iter().all(|(_, _, r, l)| r.is_some() || *l));

        // Search filter matches both display name and exe path case-insensitively
        let search_name = build_visible_apps(&installed, &app_rules, &locked, false, "chrome");
        assert_eq!(search_name.len(), 1);
        assert_eq!(search_name[0].0, "Google Chrome");
        let search_path = build_visible_apps(&installed, &app_rules, &locked, false, "portable");
        assert_eq!(search_path.len(), 1);
        assert_eq!(search_path[0].0, "MyTool");
    }

    #[test]
    fn all_info_topics_have_non_empty_content() {
        let topics = [
            InfoTopic::TaskbarKey,
            InfoTopic::SmartRouting,
            InfoTopic::WebsitePacks,
            InfoTopic::TunEngine,
            InfoTopic::AppRoute,
            InfoTopic::LeakLock,
            InfoTopic::IspBypass,
            InfoTopic::LocalProxy,
            InfoTopic::Mtu1280,
            InfoTopic::KillSwitch,
            InfoTopic::WifiProtect,
            InfoTopic::WarpTransport,
            InfoTopic::OptionalEngines,
        ];
        for topic in topics {
            let (title, body) = info_topic_content(topic);
            assert!(!title.trim().is_empty(), "empty title for {topic:?}");
            assert!(body.trim().len() >= 40, "body too short for {topic:?}");
        }
    }

    #[test]
    fn compares_locked_apps_case_insensitively() {
        assert!(!locked_apps_differ(&[], &[]));
        assert!(!locked_apps_differ(
            &["C:\\App\\Foo.exe".into(), "C:\\App\\Bar.exe".into()],
            &["c:\\app\\bar.exe".into(), "C:\\app\\foo.exe".into()],
        ));
        assert!(locked_apps_differ(&["C:\\App\\Foo.exe".into()], &[]));
        assert!(locked_apps_differ(
            &["C:\\App\\Foo.exe".into()],
            &["C:\\App\\Bar.exe".into()],
        ));
    }

    #[test]
    fn computes_centered_pane_bounds_and_dynamic_row_counts() {
        let (x_def, w_def) = compute_pane_bounds(WIZ_W_DIP, RAIL_W_DIP, 26, MAX_PANE_W_DIP);
        assert_eq!(w_def, 579);
        assert_eq!(x_def, 215);

        let (x_min, w_min) = compute_pane_bounds(WIZ_MIN_W_DIP, RAIL_W_DIP, 26, MAX_PANE_W_DIP);
        assert_eq!(w_min, 539);
        assert_eq!(x_min, 215);

        let (x_max, w_max) = compute_pane_bounds(1920, RAIL_W_DIP, 26, MAX_PANE_W_DIP);
        assert_eq!(w_max, MAX_PANE_W_DIP);
        let right_margin = 1920 - (x_max + w_max);
        let left_margin = x_max - (RAIL_W_DIP + 1);
        assert!((left_margin - right_margin).abs() <= 1);

        assert_eq!(dynamic_rows_for_space(100, 42, 5), 5);
        assert_eq!(dynamic_rows_for_space(0, 42, 3), 3);
        assert_eq!(dynamic_rows_for_space(42, 0, 2), 2);
        // Maximized 1080p client height (~1000px minus headers/footer) should fit >10 app rows
        assert!(dynamic_rows_for_space(1000 - 54 - 48 - (20 + 144 + 32 + 20), 42, 5) > 10);
    }

    #[test]
    fn static_helper_strings_fit_at_min_and_default_widths_across_dpi() {
        use windows::Win32::Graphics::Gdi::{GetDC, ReleaseDC};

        for dpi in [96u32, 144u32] {
            let (_px, pane_w) =
                compute_pane_bounds(s(WIZ_MIN_W_DIP, dpi), s(RAIL_W_DIP, dpi), s(26, dpi), s(MAX_PANE_W_DIP, dpi));
            unsafe {
                let hdc = GetDC(None);
                let cv = DibCanvas::new(hdc, 64, 64).expect("canvas");
                let f_small = make_font(s(11, dpi), 400, "Segoe UI Variable Small");

                let cases: &[(&str, i32)] = &[
                    (
                        "Legacy WireGuard — upgrade for Smart Routing & lower RAM.",
                        pane_w - s(136, dpi) - s(48, dpi),
                    ),
                    (
                        "Optional plugin · 0 MB off, ~30 MB on · routes TCP/UDP apps",
                        pane_w - s(156, dpi),
                    ),
                    (
                        "Active · routes any TCP/UDP app via Wintun TUN (0 MB off)",
                        pane_w - s(156, dpi),
                    ),
                    (
                        "Installed · turn on to route games, Discord, torrents & CLI",
                        pane_w - s(156, dpi),
                    ),
                    (
                        "Pending firewall update for 99 locked app(s) — click Apply Lock (1 UAC).",
                        pane_w - s(36, dpi),
                    ),
                    (
                        "Custom app routes saved — toggle TUN On above to route those apps.",
                        pane_w - s(36, dpi),
                    ),
                    (
                        "Custom app routes need sing-box TUN — click Install (1 UAC) above.",
                        pane_w - s(36, dpi),
                    ),
                    (
                        "Route picks Direct/WARP/VPN (needs TUN). Lock blocks Direct leaks even with TUN Off.",
                        pane_w - s(36, dpi),
                    ),
                    (
                        "HTTP + SOCKS5 proxy live on 127.0.0.1:65535",
                        pane_w - s(270, dpi),
                    ),
                    (
                        "HTTP + SOCKS5 proxy set to 127.0.0.1:65535",
                        pane_w - s(270, dpi),
                    ),
                    (
                        "HTTP + SOCKS5 proxy (auto port when active)",
                        pane_w - s(270, dpi),
                    ),
                ];

                for &(text, box_w) in cases {
                    let measured_w = cv.measure_text_w(text, f_small);
                    assert!(
                        measured_w <= box_w,
                        "text truncated at {dpi} DPI: measured={measured_w}px > box={box_w}px for {text:?}"
                    );
                }

                let _ = DeleteObject(f_small);
                let _ = ReleaseDC(None, hdc);
            }
        }
    }
}
