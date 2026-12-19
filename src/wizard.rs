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
    unregister_file_associations, warp_backend_status, SetupProcess,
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
    GetSystemMetrics, GetWindowLongPtrW, GetWindowRect, GetWindowTextW, KillTimer, LoadCursorW,
    LoadIconW, PostMessageW, RegisterClassW, SendMessageW, SetCursor, SetForegroundWindow,
    SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow, TrackPopupMenu, TranslateMessage,
    BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, ES_AUTOHSCROLL, ES_PASSWORD,
    GWLP_USERDATA, HICON, HMENU, HWND_TOP, ICON_BIG, ICON_SMALL, IDC_ARROW, IDC_HAND,
    MF_BYCOMMAND, MF_GRAYED, MF_STRING, MSG, SM_CXSCREEN, SM_CYSCREEN, SWP_NOMOVE, SWP_SHOWWINDOW,
    SW_SHOWNORMAL, TPM_LEFTALIGN, TPM_LEFTBUTTON, TPM_RETURNCMD, TPM_TOPALIGN, WM_ACTIVATE, WM_APP,
    WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLORDLG, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY,
    WM_DPICHANGED, WM_DROPFILES, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR, WM_SETFONT, WM_SETICON,
    WM_TIMER, WINDOW_EX_STYLE, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN,
    WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};

const WM_MOUSELEAVE_MSG: u32 = 0x02A3;
const WM_WIZ_REFRESH: u32 = WM_APP + 52;
const WM_STAGE_MORE_FILES: u32 = WM_APP + 53;

const WIZ_W_DIP: i32 = 760;
const WIZ_H_DIP: i32 = 548;
const RAIL_W_DIP: i32 = 188;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InfoTopic {
    TaskbarKey,
    SmartRouting,
    WebsitePacks,
    TunEngine,
    AppRoute,
    LeakLock,
    IspBypass,
    LocalProxy,
    Mtu1280,
    KillSwitch,
    WifiProtect,
    WarpTransport,
    OptionalEngines,
}

fn info_topic_content(topic: InfoTopic) -> (&'static str, &'static str) {
    match topic {
        InfoTopic::TaskbarKey => (
            "Taskbar icon key",
            "The chameleon icon in your taskbar shows how your internet is routed right now:\n\n• Gray — Direct ISP (normal speed, no VPN)\n• Orange — Cloudflare WARP (encrypted everyday privacy)\n• Green — VPN server (full location privacy)\n• Purple — Smart Routing (automatic per-site / per-app)\n• Blue — Switching or checking the connection\n• Red — Needs attention (click the tray icon to fix)",
        ),
        InfoTopic::SmartRouting => (
            "Smart Routing",
            "Instead of routing your entire PC through one tunnel, Smart Routing sends each website or app down the best lane automatically:\n\n• Direct — banking, UPI, local dev, and low-latency sites\n• WARP — fast privacy & bypassing ISP throttling\n• VPN — strict foreign-IP or privacy-sensitive traffic\n\nWebsites work immediately in browsers via Windows proxy. Use the Apps tab for full-device TCP/UDP routing.",
        ),
        InfoTopic::WebsitePacks => (
            "Website categories",
            "Pre-built domain groups so you don't have to add sites one by one.\n\nEach category is tagged with its lane (Direct, WARP, or VPN). Toggle any group on or off, or override individual websites in the custom rules list below. Your custom rules always take priority over categories.",
        ),
        InfoTopic::TunEngine => (
            "Full-Device App Routing (sing-box TUN)",
            "Browser proxy rules only cover HTTP/HTTPS traffic in proxy-aware apps.\n\nThe optional sing-box TUN engine creates a lightweight virtual network adapter (Wintun) that can route any app — games, Discord, torrents, CLI tools, and raw UDP.\n\n• Uses 0 MB RAM when turned off\n• Stops completely when you switch away from Smart Routing\n• Uses ~30 MB RAM only while actively running",
        ),
        InfoTopic::AppRoute => (
            "Route (TUN) per app",
            "Chooses which lane an app's traffic takes while Smart Routing + TUN are turned on:\n\n• Auto — follows Smart Routing's default rules\n• Direct — skips tunnels and uses your normal ISP\n• WARP — sends this app through Cloudflare WARP\n• VPN — sends this app through your selected VPN\n\nNote: Direct cannot be combined with Leak Lock because Leak Lock blocks Direct ISP traffic.",
        ),
        InfoTopic::LeakLock => (
            "Leak Lock (Firewall)",
            "Adds a strict Windows Firewall rule blocking this app from sending traffic directly over your normal ISP.\n\nIt still protects the app even if TUN is off or a VPN drops unexpectedly — so apps like torrent clients never leak your real IP.\n\nClick Apply Lock once after toggling to update Windows Firewall (1 UAC prompt). WARP/VPN routes work together with Leak Lock; Direct does not.",
        ),
        InfoTopic::IspBypass => (
            "ISP Bypass (DPI split)",
            "Splits the initial TLS ClientHello packet on Direct HTTPS connections.\n\nThis helps bypass basic ISP SNI throttling or slowdowns without adding VPN latency or changing your IP address.\n\nTurn it off if a specific banking or government site fails to load.",
        ),
        InfoTopic::LocalProxy => (
            "Local HTTP + SOCKS5 proxy",
            "While Smart Routing is active, LARP runs a local-only proxy on 127.0.0.1 that applies all your website rules.\n\nUse Copy Proxy URL to configure terminals, git, curl, or browsers manually. Switch Port between Auto and a fixed port if an external tool needs a permanent address.",
        ),
        InfoTopic::Mtu1280 => (
            "Optimize packet size (MTU 1280)",
            "Sets WireGuard's MTU to 1280 bytes during import.\n\nThis prevents packet fragmentation, stalled pages, and random disconnects on Wi-Fi networks, mobile hotspots, and PPPoE fiber connections.\n\nRecommended for most home and mobile connections.",
        ),
        InfoTopic::KillSwitch => (
            "Internet Kill Switch",
            "Uses Windows Firewall rules to block accidental Direct ISP leaks if your VPN disconnects unexpectedly.\n\nRequires a one-time Administrator approval to install the lightweight guard service. You can turn it off anytime from Protection.",
        ),
        InfoTopic::WifiProtect => (
            "Auto-protect untrusted Wi-Fi",
            "Whenever you join a Wi-Fi network that isn't in your Trusted Wi-Fi list (such as cafés, hotels, or airports), LARP automatically switches to your chosen protection mode (WARP or VPN).\n\nAdd your home and office networks below so LARP leaves them alone.",
        ),
        InfoTopic::WarpTransport => (
            "Cloudflare WARP transport",
            "Controls how built-in Cloudflare WARP connects:\n\n• Auto — tries fast WireGuard first, then falls back to HTTPS :443 (MASQUE) if UDP is blocked\n• WireGuard — lowest latency on open networks\n• MASQUE (:443) — disguises traffic as standard HTTPS for strict firewalls & campus Wi-Fi\n\nUse Scan Edges to pick the lowest-ping Cloudflare server near you.",
        ),
        InfoTopic::OptionalEngines => (
            "Optional headless engines",
            "LARP works out of the box with built-in WireGuardNT and Cloudflare WARP.\n\nOnly install these if you need them:\n• OpenVPN (.ovpn) — headless 2.7 DCO engine with no GUI bloat\n• AmneziaWG (DPI) — obfuscated WireGuard for censored networks\n• sing-box TUN — per-app TCP/UDP routing for Smart Routing",
        ),
    }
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
        let warp_status = warp_backend_status();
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
            adaptive: AdaptiveConfig::load(),
            custom_page: 0,
            recent_page: 0,
            recent_cache: snapshot_recent_adaptive_routes(),
            installed_apps: Vec::new(),
            apps_loaded: false,
            apps_page: 0,
            apps_filter_locked_only: false,
            apps_search: String::new(),
            apps_dirty: false,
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
        self.warp_status = warp_backend_status();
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
        let max_cp = (self.adaptive.custom_rules.len() + 1) / 2;
        if self.custom_page >= max_cp && max_cp > 0 {
            self.custom_page = max_cp - 1;
        }
        let max_rp = (self.recent_cache.len() + 1) / 2;
        if self.recent_page >= max_rp && max_rp > 0 {
            self.recent_page = max_rp - 1;
        }
        self.pool = load_vpn_pool();
        self.existing_pool_count = self.pool.len();
        let max_srv_pages = (self.pool.len() + SRV_PAGE_SIZE - 1) / SRV_PAGE_SIZE;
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

struct OvpnPromptState {
    user_edit: HWND,
    pass_edit: HWND,
    done: bool,
    result: Option<(String, String)>,
}

const ID_CRED_OK: usize = 9001;
const ID_CRED_CANCEL: usize = 9002;

unsafe extern "system" fn cred_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut OvpnPromptState;
    match msg {
        WM_CREATE => {
            let cs = &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xffff;
            if !ptr.is_null() {
                if id == ID_CRED_OK {
                    let mut ubuf = [0u16; 256];
                    let mut pbuf = [0u16; 256];
                    let ulen = GetWindowTextW((*ptr).user_edit, &mut ubuf);
                    let plen = GetWindowTextW((*ptr).pass_edit, &mut pbuf);
                    let u = String::from_utf16_lossy(&ubuf[..ulen as usize]).trim().to_string();
                    let p = String::from_utf16_lossy(&pbuf[..plen as usize]).to_string();
                    if !u.is_empty() && !p.is_empty() {
                        (*ptr).result = Some((u, p));
                        (*ptr).done = true;
                        let _ = DestroyWindow(hwnd);
                    }
                } else if id == ID_CRED_CANCEL {
                    (*ptr).done = true;
                    let _ = DestroyWindow(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            if !ptr.is_null() {
                (*ptr).done = true;
            }
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Prompts natively for OpenVPN username/password (used by Proton VPN / commercial `.ovpn` profiles).
pub unsafe fn prompt_ovpn_credentials(owner: HWND, filename_hint: &str) -> Option<(String, String)> {
    let hinst = GetModuleHandleW(None).unwrap_or_default();
    let cls = to_wide("LarpOvpnCredDlg");
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(cred_wnd_proc),
        hInstance: hinst.into(),
        hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
        hbrBackground: windows::Win32::Graphics::Gdi::HBRUSH(
            (windows::Win32::Graphics::Gdi::COLOR_WINDOW.0 + 1) as *mut core::ffi::c_void,
        ),
        lpszClassName: PCWSTR(cls.as_ptr()),
        ..Default::default()
    };
    RegisterClassW(&wc);

    let state = Box::into_raw(Box::new(OvpnPromptState {
        user_edit: HWND::default(),
        pass_edit: HWND::default(),
        done: false,
        result: None,
    }));

    let dpi = if !owner.0.is_null() {
        GetDpiForWindow(owner).max(96)
    } else {
        96
    };
    let w = s(400, dpi);
    let h = s(228, dpi);
    let sx = GetSystemMetrics(SM_CXSCREEN);
    let sy = GetSystemMetrics(SM_CYSCREEN);
    let title = to_wide("OpenVPN Credentials Required");
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;

    let Ok(dlg) = CreateWindowExW(
        Default::default(),
        PCWSTR(cls.as_ptr()),
        PCWSTR(title.as_ptr()),
        style,
        (sx - w) / 2,
        (sy - h) / 2,
        w,
        h,
        owner,
        HMENU::default(),
        hinst,
        Some(state as *const core::ffi::c_void),
    ) else {
        drop(Box::from_raw(state));
        return None;
    };

    let font = make_font(s(12, dpi), 400, "Segoe UI Variable Text");
    let make_ctrl = |class: &str, text: &str, cstyle: u32, x: i32, y: i32, cw: i32, ch: i32, id: usize| -> HWND {
        let wc_name = to_wide(class);
        let wt = to_wide(text);
        let h_ctrl = CreateWindowExW(
            Default::default(),
            PCWSTR(wc_name.as_ptr()),
            PCWSTR(wt.as_ptr()),
            windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(cstyle),
            s(x, dpi),
            s(y, dpi),
            s(cw, dpi),
            s(ch, dpi),
            dlg,
            HMENU(id as *mut core::ffi::c_void),
            hinst,
            None,
        )
        .unwrap_or_default();
        let _ = SendMessageW(h_ctrl, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
        h_ctrl
    };

    let hint = format!(
        "Profile: {filename_hint}\nFor Proton VPN, use your OpenVPN/IKEv2 credentials from account.protonvpn.com (not your login password)."
    );
    make_ctrl(
        "STATIC",
        &hint,
        WS_CHILD.0 | WS_VISIBLE.0,
        16,
        12,
        352,
        44,
        0,
    );
    make_ctrl("STATIC", "Username:", WS_CHILD.0 | WS_VISIBLE.0, 16, 66, 84, 20, 0);
    let u_edit = make_ctrl(
        "EDIT",
        "",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | (ES_AUTOHSCROLL as u32),
        104,
        64,
        264,
        24,
        101,
    );
    make_ctrl("STATIC", "Password:", WS_CHILD.0 | WS_VISIBLE.0, 16, 100, 84, 20, 0);
    let p_edit = make_ctrl(
        "EDIT",
        "",
        WS_CHILD.0
            | WS_VISIBLE.0
            | WS_BORDER.0
            | WS_TABSTOP.0
            | (ES_AUTOHSCROLL as u32)
            | (ES_PASSWORD as u32),
        104,
        98,
        264,
        24,
        102,
    );
    make_ctrl(
        "BUTTON",
        "Continue",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_DEFPUSHBUTTON as u32),
        200,
        142,
        80,
        28,
        ID_CRED_OK,
    );
    make_ctrl(
        "BUTTON",
        "Cancel",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_PUSHBUTTON as u32),
        288,
        142,
        80,
        28,
        ID_CRED_CANCEL,
    );

    (*state).user_edit = u_edit;
    (*state).pass_edit = p_edit;
    if !owner.0.is_null() {
        let _ = EnableWindow(owner, false);
    }
    let _ = ShowWindow(dlg, SW_SHOWNORMAL);
    let _ = SetFocus(u_edit);

    let mut msg = MSG::default();
    while !(*state).done && GetMessageW(&mut msg, None, 0, 0).as_bool() {
        if msg.message == WM_KEYDOWN {
            if msg.wParam.0 as u16 == VK_RETURN.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_CRED_OK), LPARAM(0));
                continue;
            } else if msg.wParam.0 as u16 == VK_ESCAPE.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_CRED_CANCEL), LPARAM(0));
                continue;
            }
        }
        let _ = TranslateMessage(&msg);
        let _ = DispatchMessageW(&msg);
    }

    if !owner.0.is_null() {
        let _ = EnableWindow(owner, true);
        let _ = SetForegroundWindow(owner);
    }
    let res = (*state).result.clone();
    let _ = DeleteObject(font);
    drop(Box::from_raw(state));
    res
}

struct CustomRulePromptState {
    dom_edit: HWND,
    region_edit: HWND,
    region_lbl: HWND,
    lane_btn: HWND,
    plane: AdaptivePlane,
    test_mode: bool,
    dark: bool,
    bg_brush: HBRUSH,
    edit_brush: HBRUSH,
    done: bool,
    result: Option<(String, AdaptivePlane, Option<String>)>,
}

const ID_RULE_OK: usize = 9101;
const ID_RULE_CANCEL: usize = 9102;
const ID_RULE_LANE: usize = 9103;

unsafe fn show_selection_menu(
    hwnd: HWND,
    anchor: RECT,
    items: &[(&str, bool)],
    selected_idx: Option<usize>,
) -> Option<usize> {
    if items.is_empty() {
        return None;
    }
    let menu = CreatePopupMenu().ok()?;
    for (idx, (label, enabled)) in items.iter().enumerate() {
        let w = to_wide(label);
        let flags = if *enabled {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        let _ = AppendMenuW(menu, flags, idx + 1, PCWSTR(w.as_ptr()));
    }
    if let Some(sel) = selected_idx {
        if sel < items.len() {
            let _ = CheckMenuRadioItem(menu, 1, items.len() as u32, (sel + 1) as u32, MF_BYCOMMAND.0);
        }
    }
    let mut pt_scr = POINT {
        x: anchor.left,
        y: anchor.bottom + 2,
    };
    let _ = ClientToScreen(hwnd, &mut pt_scr);
    let _ = SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD | TPM_LEFTBUTTON,
        pt_scr.x,
        pt_scr.y,
        0,
        hwnd,
        None,
    );
    let _ = DestroyMenu(menu);
    if cmd.0 > 0 {
        Some((cmd.0 as usize) - 1)
    } else {
        None
    }
}

unsafe fn show_selection_menu_screen(
    hwnd: HWND,
    screen_x: i32,
    screen_y: i32,
    items: &[(&str, bool)],
    selected_idx: Option<usize>,
) -> Option<usize> {
    if items.is_empty() {
        return None;
    }
    let menu = CreatePopupMenu().ok()?;
    for (idx, (label, enabled)) in items.iter().enumerate() {
        let w = to_wide(label);
        let flags = if *enabled {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        let _ = AppendMenuW(menu, flags, idx + 1, PCWSTR(w.as_ptr()));
    }
    if let Some(sel) = selected_idx {
        if sel < items.len() {
            let _ = CheckMenuRadioItem(menu, 1, items.len() as u32, (sel + 1) as u32, MF_BYCOMMAND.0);
        }
    }
    let _ = SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD | TPM_LEFTBUTTON,
        screen_x,
        screen_y,
        0,
        hwnd,
        None,
    );
    let _ = DestroyMenu(menu);
    if cmd.0 > 0 {
        Some((cmd.0 as usize) - 1)
    } else {
        None
    }
}

unsafe extern "system" fn rule_dlg_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut CustomRulePromptState;
    match msg {
        WM_CREATE => {
            let cs = &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
            LRESULT(0)
        }
        WM_ERASEBKGND => {
            if !ptr.is_null() {
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                FillRect(HDC(wparam.0 as *mut core::ffi::c_void), &rc, (*ptr).bg_brush);
                return LRESULT(1);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => {
            if !ptr.is_null() {
                let hdc = HDC(wparam.0 as *mut core::ffi::c_void);
                let (fg, bg) = if (*ptr).dark {
                    (COLORREF(0x00F3_F3F3), COLORREF(0x0020_2020))
                } else {
                    (COLORREF(0x001A_1A1A), COLORREF(0x00F3_F3F3))
                };
                SetTextColor(hdc, fg);
                SetBkColor(hdc, bg);
                return LRESULT((*ptr).bg_brush.0 as isize);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CTLCOLOREDIT => {
            if !ptr.is_null() {
                let hdc = HDC(wparam.0 as *mut core::ffi::c_void);
                let (fg, bg) = if (*ptr).dark {
                    (COLORREF(0x00F3_F3F3), COLORREF(0x002D_2D2D))
                } else {
                    (COLORREF(0x001A_1A1A), COLORREF(0x00FF_FFFF))
                };
                SetTextColor(hdc, fg);
                SetBkColor(hdc, bg);
                return LRESULT((*ptr).edit_brush.0 as isize);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xffff;
            if !ptr.is_null() {
                if id == ID_RULE_LANE && !(*ptr).test_mode {
                    let choices = [
                        ("Direct (ISP)", true),
                        ("ISP Bypass (DPI Split)", true),
                        ("Cloudflare WARP", true),
                        ("VPN", true),
                    ];
                    let cur = match (*ptr).plane {
                        AdaptivePlane::Direct => 0,
                        AdaptivePlane::DpiDirect => 1,
                        AdaptivePlane::Warp => 2,
                        AdaptivePlane::Vpn => 3,
                    };
                    let mut brc = RECT::default();
                    let _ = GetWindowRect((*ptr).lane_btn, &mut brc);
                    if let Some(pick) =
                        show_selection_menu_screen(hwnd, brc.left, brc.bottom + 2, &choices, Some(cur))
                    {
                        (*ptr).plane = match pick {
                            0 => AdaptivePlane::Direct,
                            1 => AdaptivePlane::DpiDirect,
                            2 => AdaptivePlane::Warp,
                            _ => AdaptivePlane::Vpn,
                        };
                        let wlbl = to_wide(&format!(
                            "Route via: {} ▾",
                            (*ptr).plane.short_label()
                        ));
                        let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                            (*ptr).lane_btn,
                            PCWSTR(wlbl.as_ptr()),
                        );
                        let is_vpn = (*ptr).plane == AdaptivePlane::Vpn;
                        if !(*ptr).region_edit.0.is_null() {
                            let _ = EnableWindow((*ptr).region_edit, is_vpn);
                        }
                        if !(*ptr).region_lbl.0.is_null() {
                            let rlbl = to_wide(if is_vpn {
                                "Optional VPN region/ID pin (e.g. SG, NL, protonjp):"
                            } else {
                                "Optional VPN region/ID pin (select VPN above):"
                            });
                            let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                                (*ptr).region_lbl,
                                PCWSTR(rlbl.as_ptr()),
                            );
                        }
                    }
                } else if id == ID_RULE_OK {
                    let mut buf = [0u16; 256];
                    let len = GetWindowTextW((*ptr).dom_edit, &mut buf);
                    let raw = String::from_utf16_lossy(&buf[..len as usize]);
                    let parsed = if (*ptr).test_mode {
                        normalize_domain_pattern(&raw)
                    } else {
                        canonical_pin_pattern(&raw)
                    };
                    if let Some(clean) = parsed {
                        let target_vpn = if !(*ptr).test_mode
                            && (*ptr).plane == AdaptivePlane::Vpn
                            && !(*ptr).region_edit.0.is_null()
                        {
                            let mut rbuf = [0u16; 128];
                            let rlen = GetWindowTextW((*ptr).region_edit, &mut rbuf);
                            let rraw = String::from_utf16_lossy(&rbuf[..rlen as usize]);
                            normalize_vpn_target(&rraw)
                        } else {
                            None
                        };
                        (*ptr).result = Some((clean, (*ptr).plane, target_vpn));
                        (*ptr).done = true;
                        let _ = DestroyWindow(hwnd);
                    }
                } else if id == ID_RULE_CANCEL {
                    (*ptr).done = true;
                    let _ = DestroyWindow(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            if !ptr.is_null() {
                (*ptr).done = true;
            }
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub unsafe fn prompt_custom_rule(
    owner: HWND,
    dark: bool,
) -> Option<(String, AdaptivePlane, Option<String>)> {
    prompt_rule_or_test(owner, dark, false)
}

unsafe fn prompt_test_domain(owner: HWND, dark: bool) -> Option<String> {
    prompt_rule_or_test(owner, dark, true).map(|(host, _, _)| host)
}

unsafe fn prompt_app_search(owner: HWND, dark: bool, current: &str) -> Option<String> {
    let hinst = GetModuleHandleW(None).unwrap_or_default();
    let cls = to_wide("LarpAppSearchDlg");
    let bg_brush = CreateSolidBrush(COLORREF(if dark { 0x0020_2020 } else { 0x00F3_F3F3 }));
    let edit_brush = CreateSolidBrush(COLORREF(if dark { 0x002D_2D2D } else { 0x00FF_FFFF }));

    struct SearchDlgState {
        edit: HWND,
        dark: bool,
        bg_brush: HBRUSH,
        edit_brush: HBRUSH,
        done: bool,
        result: Option<String>,
    }

    unsafe extern "system" fn search_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut SearchDlgState;
        match msg {
            WM_CREATE => {
                let cs = &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
                LRESULT(0)
            }
            WM_ERASEBKGND => {
                if !ptr.is_null() {
                    let mut rc = RECT::default();
                    let _ = GetClientRect(hwnd, &mut rc);
                    FillRect(HDC(wparam.0 as *mut core::ffi::c_void), &rc, (*ptr).bg_brush);
                    return LRESULT(1);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_CTLCOLORDLG | WM_CTLCOLORSTATIC => {
                if !ptr.is_null() {
                    let hdc = HDC(wparam.0 as *mut core::ffi::c_void);
                    let (fg, bg) = if (*ptr).dark {
                        (COLORREF(0x00F3_F3F3), COLORREF(0x0020_2020))
                    } else {
                        (COLORREF(0x001A_1A1A), COLORREF(0x00F3_F3F3))
                    };
                    SetTextColor(hdc, fg);
                    SetBkColor(hdc, bg);
                    return LRESULT((*ptr).bg_brush.0 as isize);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_CTLCOLOREDIT => {
                if !ptr.is_null() {
                    let hdc = HDC(wparam.0 as *mut core::ffi::c_void);
                    let (fg, bg) = if (*ptr).dark {
                        (COLORREF(0x00F3_F3F3), COLORREF(0x002D_2D2D))
                    } else {
                        (COLORREF(0x001A_1A1A), COLORREF(0x00FF_FFFF))
                    };
                    SetTextColor(hdc, fg);
                    SetBkColor(hdc, bg);
                    return LRESULT((*ptr).edit_brush.0 as isize);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xffff;
                if !ptr.is_null() {
                    if id == ID_RULE_OK {
                        let mut buf = [0u16; 256];
                        let len = GetWindowTextW((*ptr).edit, &mut buf);
                        let raw = String::from_utf16_lossy(&buf[..len as usize]);
                        (*ptr).result = Some(raw.trim().to_string());
                        (*ptr).done = true;
                        let _ = DestroyWindow(hwnd);
                    } else if id == ID_RULE_CANCEL {
                        (*ptr).done = true;
                        let _ = DestroyWindow(hwnd);
                    }
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                if !ptr.is_null() {
                    (*ptr).done = true;
                }
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(search_wnd_proc),
        hInstance: hinst.into(),
        hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
        hbrBackground: HBRUSH::default(),
        lpszClassName: PCWSTR(cls.as_ptr()),
        ..Default::default()
    };
    RegisterClassW(&wc);

    let state = Box::into_raw(Box::new(SearchDlgState {
        edit: HWND::default(),
        dark,
        bg_brush,
        edit_brush,
        done: false,
        result: None,
    }));

    let dpi = if !owner.0.is_null() {
        GetDpiForWindow(owner).max(96)
    } else {
        96
    };
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let cw = s(400, dpi);
    let ch = s(128, dpi);
    let mut wr = RECT {
        left: 0,
        top: 0,
        right: cw,
        bottom: ch,
    };
    let _ = AdjustWindowRectExForDpi(&mut wr, style, false, WINDOW_EX_STYLE(0), dpi);
    let w = wr.right - wr.left;
    let h = wr.bottom - wr.top;
    let sx = GetSystemMetrics(SM_CXSCREEN);
    let sy = GetSystemMetrics(SM_CYSCREEN);
    let mut or = RECT::default();
    let (dx, dy) = if !owner.0.is_null() && GetWindowRect(owner, &mut or).is_ok() {
        let px = or.left + ((or.right - or.left) - w) / 2;
        let py = or.top + ((or.bottom - or.top) - h) / 2;
        (px.clamp(16, (sx - w - 16).max(16)), py.clamp(16, (sy - h - 16).max(16)))
    } else {
        (((sx - w) / 2).max(16), ((sy - h) / 2).max(16))
    };

    let title = to_wide("Filter Installed Apps");
    let Ok(dlg) = CreateWindowExW(
        Default::default(),
        PCWSTR(cls.as_ptr()),
        PCWSTR(title.as_ptr()),
        style,
        dx,
        dy,
        w,
        h,
        owner,
        HMENU::default(),
        hinst,
        Some(state as *const core::ffi::c_void),
    ) else {
        let _ = DeleteObject(bg_brush);
        let _ = DeleteObject(edit_brush);
        drop(Box::from_raw(state));
        return None;
    };
    apply_fluent_dwm_chrome(dlg, dark, false);

    let font = make_font(s(14, dpi), 400, "Segoe UI Variable Text");
    let make_ctrl = |class: &str, text: &str, cstyle: u32, x: i32, y: i32, cw: i32, ch: i32, id: usize| -> HWND {
        let wc_name = to_wide(class);
        let wt = to_wide(text);
        let h_ctrl = CreateWindowExW(
            Default::default(),
            PCWSTR(wc_name.as_ptr()),
            PCWSTR(wt.as_ptr()),
            windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(cstyle),
            s(x, dpi),
            s(y, dpi),
            s(cw, dpi),
            s(ch, dpi),
            dlg,
            HMENU(id as *mut core::ffi::c_void),
            hinst,
            None,
        )
        .unwrap_or_default();
        let _ = SendMessageW(h_ctrl, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
        h_ctrl
    };

    make_ctrl(
        "STATIC",
        "App name or executable (leave empty to show all):",
        WS_CHILD.0 | WS_VISIBLE.0,
        16,
        14,
        368,
        20,
        0,
    );
    let edit = make_ctrl(
        "EDIT",
        current,
        WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | (ES_AUTOHSCROLL as u32),
        16,
        38,
        368,
        26,
        301,
    );
    make_ctrl(
        "BUTTON",
        "Filter",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_DEFPUSHBUTTON as u32),
        204,
        80,
        86,
        32,
        ID_RULE_OK,
    );
    make_ctrl(
        "BUTTON",
        "Cancel",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_PUSHBUTTON as u32),
        298,
        80,
        86,
        32,
        ID_RULE_CANCEL,
    );

    (*state).edit = edit;
    if !owner.0.is_null() {
        let _ = EnableWindow(owner, false);
    }
    let _ = ShowWindow(dlg, SW_SHOWNORMAL);
    let _ = SetFocus(edit);
    let _ = SendMessageW(edit, 0x00B1, WPARAM(0), LPARAM(-1)); // EM_SETSEL all

    let mut msg = MSG::default();
    while !(*state).done && GetMessageW(&mut msg, None, 0, 0).as_bool() {
        if msg.message == WM_KEYDOWN {
            if msg.wParam.0 as u16 == VK_RETURN.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_RULE_OK), LPARAM(0));
                continue;
            } else if msg.wParam.0 as u16 == VK_ESCAPE.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_RULE_CANCEL), LPARAM(0));
                continue;
            }
        }
        let _ = TranslateMessage(&msg);
        let _ = DispatchMessageW(&msg);
    }

    if !owner.0.is_null() {
        let _ = EnableWindow(owner, true);
        let _ = SetForegroundWindow(owner);
    }
    let res = (*state).result.clone();
    let _ = DeleteObject(font);
    let _ = DeleteObject(bg_brush);
    let _ = DeleteObject(edit_brush);
    drop(Box::from_raw(state));
    res
}

unsafe fn prompt_rule_or_test(
    owner: HWND,
    dark: bool,
    test_mode: bool,
) -> Option<(String, AdaptivePlane, Option<String>)> {
    let hinst = GetModuleHandleW(None).unwrap_or_default();
    let cls = to_wide("LarpAdaptiveRuleDlg");
    let bg_brush = CreateSolidBrush(COLORREF(if dark { 0x0020_2020 } else { 0x00F3_F3F3 }));
    let edit_brush = CreateSolidBrush(COLORREF(if dark { 0x002D_2D2D } else { 0x00FF_FFFF }));
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(rule_dlg_wnd_proc),
        hInstance: hinst.into(),
        hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
        hbrBackground: HBRUSH::default(),
        lpszClassName: PCWSTR(cls.as_ptr()),
        ..Default::default()
    };
    RegisterClassW(&wc);

    let state = Box::into_raw(Box::new(CustomRulePromptState {
        dom_edit: HWND::default(),
        region_edit: HWND::default(),
        region_lbl: HWND::default(),
        lane_btn: HWND::default(),
        plane: AdaptivePlane::Direct,
        test_mode,
        dark,
        bg_brush,
        edit_brush,
        done: false,
        result: None,
    }));

    let dpi = if !owner.0.is_null() {
        GetDpiForWindow(owner).max(96)
    } else {
        96
    };
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let cw = s(460, dpi);
    let ch = s(if test_mode { 132 } else { 232 }, dpi);
    let mut wr = RECT {
        left: 0,
        top: 0,
        right: cw,
        bottom: ch,
    };
    let _ = AdjustWindowRectExForDpi(&mut wr, style, false, WINDOW_EX_STYLE(0), dpi);
    let w = wr.right - wr.left;
    let h = wr.bottom - wr.top;
    let sx = GetSystemMetrics(SM_CXSCREEN);
    let sy = GetSystemMetrics(SM_CYSCREEN);
    let mut or = RECT::default();
    let (dx, dy) = if !owner.0.is_null() && GetWindowRect(owner, &mut or).is_ok() {
        let px = or.left + ((or.right - or.left) - w) / 2;
        let py = or.top + ((or.bottom - or.top) - h) / 2;
        (px.clamp(16, (sx - w - 16).max(16)), py.clamp(16, (sy - h - 16).max(16)))
    } else {
        (((sx - w) / 2).max(16), ((sy - h) / 2).max(16))
    };

    let title = to_wide(if test_mode {
        "Test Adaptive Domain / IP"
    } else {
        "Add Adaptive Rule"
    });

    let Ok(dlg) = CreateWindowExW(
        Default::default(),
        PCWSTR(cls.as_ptr()),
        PCWSTR(title.as_ptr()),
        style,
        dx,
        dy,
        w,
        h,
        owner,
        HMENU::default(),
        hinst,
        Some(state as *const core::ffi::c_void),
    ) else {
        let _ = DeleteObject(bg_brush);
        let _ = DeleteObject(edit_brush);
        drop(Box::from_raw(state));
        return None;
    };
    apply_fluent_dwm_chrome(dlg, dark, false);

    let font = make_font(s(14, dpi), 400, "Segoe UI Variable Text");
    let make_ctrl = |class: &str, text: &str, cstyle: u32, x: i32, y: i32, cw: i32, ch: i32, id: usize| -> HWND {
        let wc_name = to_wide(class);
        let wt = to_wide(text);
        let h_ctrl = CreateWindowExW(
            Default::default(),
            PCWSTR(wc_name.as_ptr()),
            PCWSTR(wt.as_ptr()),
            windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(cstyle),
            s(x, dpi),
            s(y, dpi),
            s(cw, dpi),
            s(ch, dpi),
            dlg,
            HMENU(id as *mut core::ffi::c_void),
            hinst,
            None,
        )
        .unwrap_or_default();
        let _ = SendMessageW(h_ctrl, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
        h_ctrl
    };

    make_ctrl(
        "STATIC",
        if test_mode {
            "Enter domain, wildcard, or IP (e.g. instagram.com):"
        } else {
            "Domain, *.domain, IP, or CIDR (e.g. openai.com or 198.51.100.0/24):"
        },
        WS_CHILD.0 | WS_VISIBLE.0,
        16,
        14,
        428,
        20,
        0,
    );
    let d_edit = make_ctrl(
        "EDIT",
        "",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | (ES_AUTOHSCROLL as u32),
        16,
        38,
        428,
        26,
        201,
    );

    let (l_btn, r_lbl, r_edit, btn_y) = if test_mode {
        (HWND::default(), HWND::default(), HWND::default(), 84)
    } else {
        let lb = make_ctrl(
            "BUTTON",
            "Route via: Direct ▾",
            WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_PUSHBUTTON as u32),
            16,
            74,
            428,
            30,
            ID_RULE_LANE,
        );
        let rl = make_ctrl(
            "STATIC",
            "Optional VPN region/ID pin (select VPN above):",
            WS_CHILD.0 | WS_VISIBLE.0,
            16,
            114,
            428,
            20,
            0,
        );
        let re = make_ctrl(
            "EDIT",
            "",
            WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | (ES_AUTOHSCROLL as u32),
            16,
            138,
            428,
            26,
            202,
        );
        let _ = EnableWindow(re, false);
        (lb, rl, re, 182)
    };

    make_ctrl(
        "BUTTON",
        if test_mode { "Test" } else { "Add Rule" },
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_DEFPUSHBUTTON as u32),
        254,
        btn_y,
        90,
        32,
        ID_RULE_OK,
    );
    make_ctrl(
        "BUTTON",
        "Cancel",
        WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_PUSHBUTTON as u32),
        354,
        btn_y,
        90,
        32,
        ID_RULE_CANCEL,
    );

    (*state).dom_edit = d_edit;
    (*state).region_lbl = r_lbl;
    (*state).region_edit = r_edit;
    (*state).lane_btn = l_btn;
    if !owner.0.is_null() {
        let _ = EnableWindow(owner, false);
    }
    let _ = ShowWindow(dlg, SW_SHOWNORMAL);
    let _ = SetFocus(d_edit);

    let mut msg = MSG::default();
    while !(*state).done && GetMessageW(&mut msg, None, 0, 0).as_bool() {
        if msg.message == WM_KEYDOWN {
            if msg.wParam.0 as u16 == VK_RETURN.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_RULE_OK), LPARAM(0));
                continue;
            } else if msg.wParam.0 as u16 == VK_ESCAPE.0 {
                let _ = SendMessageW(dlg, WM_COMMAND, WPARAM(ID_RULE_CANCEL), LPARAM(0));
                continue;
            }
        }
        let _ = TranslateMessage(&msg);
        let _ = DispatchMessageW(&msg);
    }

    if !owner.0.is_null() {
        let _ = EnableWindow(owner, true);
        let _ = SetForegroundWindow(owner);
    }
    let res = (*state).result.clone();
    let _ = DeleteObject(font);
    let _ = DeleteObject(bg_brush);
    let _ = DeleteObject(edit_brush);
    drop(Box::from_raw(state));
    res
}

unsafe fn draw_info_after(
    cv: &mut DibCanvas,
    data: &mut WizardWindowData,
    text_x: i32,
    text: &str,
    font: HFONT,
    row_mid_y: i32,
    max_right: i32,
    topic: InfoTopic,
    dpi: u32,
    pal: crate::fluent::FluentPalette,
) {
    let tw = cv.measure_text_w(text, font);
    let sz = s(18, dpi);
    let ix = (text_x + tw + s(6, dpi)).min(max_right - sz).max(text_x);
    let irc = pt(ix, row_mid_y - sz / 2, sz, sz);
    let hit = HitId::ShowInfo(topic);
    let active = data.active_info.map(|(t, _)| t) == Some(topic);
    draw_info_button(cv, irc, data.hovered == Some(hit), active, dpi, pal);
    data.hits.push((irc, hit));
}

unsafe fn draw_info_popover(
    cv: &mut DibCanvas,
    client: RECT,
    data: &mut WizardWindowData,
    topic: InfoTopic,
    anchor: RECT,
    dpi: u32,
    pal: crate::fluent::FluentPalette,
    f_card: HFONT,
    f_body: HFONT,
    f_small: HFONT,
) {
    let cw = (client.right - client.left).max(1);
    let ch = (client.bottom - client.top).max(1);
    let (title, body) = info_topic_content(topic);

    // Replace hit regions so clicks behind the backdrop dismiss cleanly
    data.hits.clear();
    cv.dim_rect(client, if pal.dark { 0.40 } else { 0.16 });

    let margin = s(16, dpi);
    let card_w = s(364, dpi).min((cw - margin * 2).max(s(240, dpi)));
    let pad_x = s(16, dpi);
    let text_w = card_w - pad_x * 2 - s(4, dpi);

    // Measure wrapped body height accurately using DrawTextW DT_CALCRECT
    let mut body_w: Vec<u16> = body.encode_utf16().collect();
    let old_f = SelectObject(cv.hdc, f_body);
    let mut calc_rc = RECT {
        left: 0,
        top: 0,
        right: text_w,
        bottom: 0,
    };
    if !body_w.is_empty() {
        let _ = DrawTextW(
            cv.hdc,
            &mut body_w,
            &mut calc_rc,
            DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_CALCRECT,
        );
    }
    SelectObject(cv.hdc, old_f);
    let body_h = (calc_rc.bottom - calc_rc.top).max(s(24, dpi));

    let hdr_h = s(38, dpi);
    let body_pad_top = s(10, dpi);
    let body_pad_bot = s(10, dpi);
    let foot_h = s(42, dpi);
    let card_h = hdr_h + body_pad_top + body_h + body_pad_bot + foot_h;

    let gap = s(8, dpi);
    let x = (anchor.left - s(16, dpi))
        .clamp(margin, (cw - card_w - margin).max(margin));
    let below_y = anchor.bottom + gap;
    let y = if below_y + card_h <= ch - margin {
        below_y
    } else if anchor.top - gap - card_h >= margin {
        anchor.top - gap - card_h
    } else {
        (ch - card_h - margin).max(margin)
    };

    let card_rc = pt(x, y, card_w, card_h);
    let r = s(8, dpi) as f32;
    let sheen = if pal.dark { 0.11 } else { 0.0 };
    cv.round_box(card_rc, r, pal.card, pal.stroke_strong, 1.0, sheen);

    // Subtle left accent bar
    let bar_rc = pt(card_rc.left + s(2, dpi), card_rc.top + s(10, dpi), s(3, dpi), card_h - s(20, dpi));
    cv.round_box(bar_rc, s(2, dpi) as f32, pal.accent, pal.accent, 0.0, 0.0);

    // Header row
    draw_glyph(
        cv,
        card_rc.left + pad_x + s(8, dpi),
        card_rc.top + hdr_h / 2,
        s(13, dpi),
        GlyphKind::Info,
        pal.accent,
        dpi,
    );
    cv.text_line(
        pt(card_rc.left + pad_x + s(22, dpi), card_rc.top, card_w - pad_x * 2 - s(22, dpi), hdr_h),
        title,
        pal.text,
        f_card,
        0,
    );
    cv.fill_rect(pt(card_rc.left + s(6, dpi), card_rc.top + hdr_h, card_w - s(12, dpi), 1), pal.divider);

    // Body text
    cv.text_wrap(
        pt(card_rc.left + pad_x + s(2, dpi), card_rc.top + hdr_h + body_pad_top, text_w, body_h + s(4, dpi)),
        body,
        pal.text_sec,
        f_body,
    );

    // Footer with Got it button
    let btn_w = s(78, dpi);
    let btn_h = s(26, dpi);
    let got_it_rc = pt(
        card_rc.right - pad_x - btn_w,
        card_rc.bottom - foot_h + (foot_h - btn_h) / 2,
        btn_w,
        btn_h,
    );
    draw_fluent_button(
        cv,
        got_it_rc,
        "Got it",
        ButtonKind::Accent,
        data.hovered == Some(HitId::DismissInfo),
        data.pressed == Some(HitId::DismissInfo),
        false,
        dpi,
        f_small,
        pal,
    );

    // Reverse-search hit order: backdrop -> card body (swallow clicks) -> Got it button
    data.hits.push((client, HitId::DismissInfo));
    data.hits.push((card_rc, HitId::InfoCardBody));
    data.hits.push((got_it_rc, HitId::DismissInfo));
}

unsafe fn paint_wizard(hwnd: HWND, data: &mut WizardWindowData) {
    let mut ps = PAINTSTRUCT::default();
    let hdc = BeginPaint(hwnd, &mut ps);
    let mut client = RECT::default();
    let _ = GetClientRect(hwnd, &mut client);
    let cw = (client.right - client.left).max(1);
    let ch = (client.bottom - client.top).max(1);

    let Some(mut cv) = DibCanvas::new(hdc, cw, ch) else {
        let _ = EndPaint(hwnd, &ps);
        return;
    };

    let dpi = data.dpi;
    let pal = fluent_palette(data.state.dark);
    let card_sheen = if pal.dark { 0.07 } else { 0.0 };
    data.hits.clear();

    cv.fill_rect(client, pal.canvas);

    let f_brand = make_font(s(15, dpi), 600, "Segoe UI Variable Text");
    let f_page_title = make_font(s(22, dpi), 600, "Segoe UI Variable Display");
    let f_card = make_font(s(13, dpi), 600, "Segoe UI Variable Text");
    let f_nav = make_font(s(13, dpi), 400, "Segoe UI Variable Text");
    let f_body = make_font(s(12, dpi), 400, "Segoe UI Variable Text");
    let f_small = make_font(s(11, dpi), 400, "Segoe UI Variable Small");

    // --- Left Navigation Rail ---
    let rail_w = s(RAIL_W_DIP, dpi);
    cv.fill_rect(pt(rail_w, 0, 1, ch), pal.divider);

    draw_brand_chameleon(&mut cv, s(18, dpi), s(18, dpi), s(28, dpi));
    cv.text_line(
        pt(s(54, dpi), s(16, dpi), rail_w - s(62, dpi), s(20, dpi)),
        "LARP",
        pal.text,
        f_brand,
        0,
    );
    cv.text_line(
        pt(s(54, dpi), s(35, dpi), rail_w - s(62, dpi), s(16, dpi)),
        "Manager",
        pal.text_muted,
        f_small,
        0,
    );

    let top_nav = [
        (WizardStep::Overview, "Overview", HitId::StepOverview),
        (WizardStep::Adaptive, "Smart Routing", HitId::StepAdaptive),
        (WizardStep::Configure, "VPN Servers", HitId::Step2),
    ];
    let bottom_nav = [
        (WizardStep::Rules, "Protection", HitId::Step3),
        (WizardStep::Engines, "Advanced", HitId::Step1),
    ];
    let nav_x = s(10, dpi);
    let nav_w = rail_w - s(20, dpi);
    let nav_h = s(36, dpi);
    let nav_y0 = s(74, dpi);
    let nav_gap = s(4, dpi);
    let bot_y0 = ch - s(134, dpi);
    cv.fill_rect(pt(nav_x + s(6, dpi), bot_y0 - s(12, dpi), nav_w - s(12, dpi), 1), pal.divider);

    let mut draw_nav_item = |ny: i32, step_kind: WizardStep, lbl: &str, hit_id: HitId| {
        let nrc = pt(nav_x, ny, nav_w, nav_h);
        let active = data.state.step == step_kind;
        let hov = data.hovered == Some(hit_id);
        let press = data.pressed == Some(hit_id);

        if active {
            cv.round_box(nrc, s(4, dpi) as f32, pal.card, pal.stroke, 1.0, card_sheen);
            draw_nav_indicator(
                &mut cv,
                nrc.left + s(3, dpi),
                ny + nav_h / 2,
                s(3, dpi),
                s(16, dpi),
                pal.accent,
            );
        } else if press {
            cv.round_box(nrc, s(4, dpi) as f32, pal.card_pressed, pal.card_pressed, 0.0, 0.0);
        } else if hov {
            cv.round_box(nrc, s(4, dpi) as f32, pal.card_hover, pal.card_hover, 0.0, 0.0);
        }
        cv.text_line(
            pt(nrc.left + s(16, dpi), ny, nav_w - s(22, dpi), nav_h),
            lbl,
            if active { pal.text } else { pal.text_sec },
            if active { f_card } else { f_nav },
            0,
        );
        data.hits.push((nrc, hit_id));
    };

    for (idx, (step_kind, lbl, hit_id)) in top_nav.iter().enumerate() {
        let ny = nav_y0 + (idx as i32) * (nav_h + nav_gap);
        draw_nav_item(ny, *step_kind, lbl, *hit_id);
    }

    for (idx, (step_kind, lbl, hit_id)) in bottom_nav.iter().enumerate() {
        let ny = bot_y0 + (idx as i32) * (nav_h + nav_gap);
        draw_nav_item(ny, *step_kind, lbl, *hit_id);
    }

    cv.text_line(
        pt(s(18, dpi), ch - s(32, dpi), rail_w - s(28, dpi), s(18, dpi)),
        &format!("Version {APP_VERSION}"),
        pal.text_muted,
        f_small,
        0,
    );

    // --- Right Content Pane ---
    let pad_x = s(26, dpi);
    let pane_x = rail_w + 1 + pad_x;
    let pane_w = cw - pane_x - pad_x;
    let top_y = s(20, dpi);
    let foot_h = s(54, dpi);
    let r_card = s(6, dpi) as f32;

    match data.state.step {
        WizardStep::Overview => {
            let snap = crate::snapshot_for_flyout();
            cv.text_line(
                pt(pane_x, top_y, pane_w, s(28, dpi)),
                "Overview",
                pal.text,
                f_page_title,
                0,
            );
            cv.text_line(
                pt(pane_x, top_y + s(32, dpi), pane_w, s(18, dpi)),
                "Switch modes in one click or check your connection at a glance.",
                pal.text_sec,
                f_body,
                0,
            );

            // 1. Live Status Hero Card (Mullvad + Proton inspired)
            let hero_y = top_y + s(60, dpi);
            let hero_h = s(84, dpi);
            let hero_rc = pt(pane_x, hero_y, pane_w, hero_h);
            cv.round_box(hero_rc, r_card, pal.card, pal.stroke_strong, 1.0, card_sheen);

            let state_col = if snap.switching {
                pal.status_connecting
            } else if snap.ipv6_leak_warning || snap.pause_remaining.is_some() {
                pal.status_warn
            } else {
                match snap.icon_state {
                    IconState::Error => pal.status_err,
                    IconState::Warp => pal.status_warp,
                    IconState::Vpn | IconState::VpnAwg => pal.status_ok,
                    IconState::Adaptive => pal.status_adaptive,
                    IconState::Switching => pal.status_connecting,
                    IconState::Normal => pal.text_muted,
                }
            };
            draw_chameleon_mark(
                &mut cv,
                hero_rc.left + s(16, dpi),
                hero_y + s(21, dpi),
                s(38, dpi),
                snap.icon_state,
                !pal.dark,
            );

            let hero_tx = hero_rc.left + s(66, dpi);
            let hero_tw = pane_w - s(218, dpi);
            draw_status_dot(&mut cv, hero_tx + s(4, dpi), hero_y + s(28, dpi), s(8, dpi), state_col);
            cv.text_line(
                pt(hero_tx + s(16, dpi), hero_y + s(17, dpi), hero_tw - s(16, dpi), s(22, dpi)),
                &snap.status_line,
                pal.text,
                f_brand,
                0,
            );
            let mut sub_parts = Vec::new();
            if let Some(ref ip) = snap.verified_ip {
                sub_parts.push(ip.clone());
            } else if snap.active_mode == Mode::Adaptive {
                sub_parts.push(snap.adaptive_summary.clone());
            }
            if let Some(ref up) = snap.uptime {
                sub_parts.push(format!("up {up}"));
            }
            if let Some(ref ssid) = snap.current_ssid {
                sub_parts.push(ssid.clone());
            }
            let hero_sub = if snap.switching {
                "Updating connection and checking route…".to_string()
            } else if let Some(ref rem) = snap.pause_remaining {
                format!("Protection paused · {rem} remaining")
            } else if sub_parts.is_empty() {
                "Ready".to_string()
            } else {
                sub_parts.join(" · ")
            };
            let sub_rc = pt(hero_tx, hero_y + s(44, dpi), hero_tw, s(20, dpi));
            let copy_ok = !snap.switching && snap.verified_ip.is_some();
            cv.text_line(
                sub_rc,
                &hero_sub,
                if copy_ok && data.hovered == Some(HitId::OverviewCopyIp) {
                    pal.accent
                } else {
                    pal.text_sec
                },
                f_small,
                0,
            );
            if copy_ok {
                data.hits.push((sub_rc, HitId::OverviewCopyIp));
            }

            // Hero right action buttons
            let act_x = hero_rc.right - s(134, dpi);
            let act_y = hero_y + s(16, dpi);
            let act_rc = pt(act_x, act_y, s(118, dpi), s(26, dpi));
            if let Some(_) = snap.pause_remaining {
                draw_fluent_button(&mut cv, act_rc, "Resume now", ButtonKind::Accent, data.hovered == Some(HitId::OverviewResume), data.pressed == Some(HitId::OverviewResume), false, dpi, f_small, pal);
                data.hits.push((act_rc, HitId::OverviewResume));
            } else if snap.active_mode == Mode::Vpn && snap.installed_vpn_count > 1 && !snap.switching {
                draw_fluent_button(&mut cv, act_rc, "Next server", ButtonKind::Standard, data.hovered == Some(HitId::OverviewNextServer), data.pressed == Some(HitId::OverviewNextServer), false, dpi, f_small, pal);
                data.hits.push((act_rc, HitId::OverviewNextServer));
            } else if matches!(snap.active_mode, Mode::Warp | Mode::Vpn) && !snap.switching {
                draw_fluent_button(&mut cv, act_rc, "Pause 15m", ButtonKind::Standard, data.hovered == Some(HitId::OverviewPause15), data.pressed == Some(HitId::OverviewPause15), false, dpi, f_small, pal);
                data.hits.push((act_rc, HitId::OverviewPause15));
            } else {
                draw_fluent_button(&mut cv, act_rc, "Check status", ButtonKind::Standard, data.hovered == Some(HitId::OverviewVerify), data.pressed == Some(HitId::OverviewVerify), snap.switching, dpi, f_small, pal);
                if !snap.switching {
                    data.hits.push((act_rc, HitId::OverviewVerify));
                }
            }
            if snap.kill_switch_on {
                cv.text_line(
                    pt(act_x, hero_y + s(48, dpi), s(118, dpi), s(16, dpi)),
                    "Kill Switch ON",
                    pal.status_ok,
                    f_small,
                    2,
                );
            } else if !snap.switching {
                let recheck_rc = pt(act_x, hero_y + s(46, dpi), s(118, dpi), s(22, dpi));
                if !matches!(snap.active_mode, Mode::Normal | Mode::Adaptive) || snap.pause_remaining.is_some() {
                    draw_fluent_button(&mut cv, recheck_rc, "Refresh status", ButtonKind::Subtle, data.hovered == Some(HitId::OverviewVerify), data.pressed == Some(HitId::OverviewVerify), false, dpi, f_small, pal);
                    data.hits.push((recheck_rc, HitId::OverviewVerify));
                }
            }

            // 2. 2x2 Mode Switcher Grid (full parity with taskbar flyout!)
            let g_hdr_y = hero_rc.bottom + s(18, dpi);
            cv.text_line(
                pt(pane_x, g_hdr_y, pane_w, s(18, dpi)),
                "Choose network mode",
                pal.text_sec,
                f_small,
                0,
            );
            let grid_y = g_hdr_y + s(24, dpi);
            let g_gap = s(10, dpi);
            let g_w = (pane_w - g_gap) / 2;
            let g_h = s(78, dpi);
            let highlighted = if snap.switching { snap.desired_mode } else { snap.active_mode };
            let vpn_desc = if snap.installed_vpn_count == 0 {
                "Add a VPN profile to get started".to_string()
            } else if snap.active_mode == Mode::Vpn {
                snap.active_vpn_label
                    .clone()
                    .unwrap_or_else(|| "Full-device encrypted tunnel".to_string())
            } else {
                format!("Full VPN ({} servers ready)", snap.installed_vpn_count)
            };
            let warp_desc = match snap.warp_status {
                WarpBackendStatus::Ready => "Fast everyday encrypted privacy",
                WarpBackendStatus::Locked => "Click to enable 1-click switching",
                WarpBackendStatus::NotInstalled => "Click to set up in Advanced",
            };
            let mode_cards = [
                (Mode::Normal, "Normal Internet", "Direct connection · No VPN", GlyphKind::Normal, pal.text_sec),
                (Mode::Warp, "Cloudflare WARP", warp_desc, GlyphKind::Warp, pal.status_warp),
                (Mode::Vpn, "VPN", vpn_desc.as_str(), GlyphKind::Vpn, pal.status_ok),
                (Mode::Adaptive, "Smart Routing", snap.adaptive_summary.as_str(), GlyphKind::Adaptive, pal.status_adaptive),
            ];
            for (idx, (m, title, desc, glyph, col)) in mode_cards.iter().enumerate() {
                let cx = pane_x + ((idx % 2) as i32) * (g_w + g_gap);
                let cy = grid_y + ((idx / 2) as i32) * (g_h + g_gap);
                let crc = pt(cx, cy, g_w, g_h);
                let is_sel = highlighted == *m;
                let hid = HitId::ModeSwitch(*m);
                let hov = data.hovered == Some(hid);
                let press = data.pressed == Some(hid);
                cv.round_box(
                    crc,
                    r_card,
                    if is_sel {
                        pal.card_active
                    } else if press {
                        pal.card_pressed
                    } else if hov {
                        pal.card_hover
                    } else {
                        pal.card
                    },
                    if is_sel || hov { pal.stroke_strong } else { pal.stroke },
                    1.0,
                    card_sheen,
                );
                if is_sel {
                    let bar_col = if snap.switching { pal.status_connecting } else { *col };
                    draw_nav_indicator(&mut cv, crc.left + s(4, dpi), cy + g_h / 2, s(3, dpi), s(34, dpi), bar_col);
                }
                draw_glyph(
                    &mut cv,
                    crc.left + s(24, dpi),
                    cy + s(28, dpi),
                    s(18, dpi),
                    *glyph,
                    if is_sel {
                        if snap.switching { pal.status_connecting } else { *col }
                    } else {
                        pal.text_sec
                    },
                    dpi,
                );
                let badge = if snap.switching && snap.desired_mode == *m {
                    Some(("Connecting…", pal.status_connecting))
                } else if !snap.switching && snap.active_mode == *m {
                    Some(("Active", *col))
                } else {
                    None
                };
                cv.text_line(
                    pt(crc.left + s(44, dpi), cy + s(16, dpi), g_w - s(118, dpi), s(22, dpi)),
                    title,
                    pal.text,
                    f_card,
                    0,
                );
                if let Some((bt, bc)) = badge {
                    cv.text_line(
                        pt(crc.right - s(82, dpi), cy + s(18, dpi), s(70, dpi), s(18, dpi)),
                        bt,
                        bc,
                        f_small,
                        2,
                    );
                }
                cv.text_line(
                    pt(crc.left + s(44, dpi), cy + s(40, dpi), g_w - s(56, dpi), s(18, dpi)),
                    desc,
                    pal.text_sec,
                    f_small,
                    0,
                );
                data.hits.push((crc, hid));
            }

            // 3. Compact Taskbar Icon Key Strip
            let leg_y = grid_y + 2 * g_h + g_gap + s(18, dpi);
            let leg_rc = pt(pane_x, leg_y, pane_w, s(70, dpi));
            cv.round_box(leg_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
            cv.text_line(
                pt(leg_rc.left + s(14, dpi), leg_y + s(8, dpi), s(260, dpi), s(16, dpi)),
                "Taskbar icon key",
                pal.text_sec,
                f_small,
                0,
            );
            draw_info_after(
                &mut cv,
                data,
                leg_rc.left + s(14, dpi),
                "Taskbar icon key",
                f_small,
                leg_y + s(16, dpi),
                leg_rc.right - s(12, dpi),
                InfoTopic::TaskbarKey,
                dpi,
                pal,
            );
            let legend = [
                (IconState::Normal, "Direct"),
                (IconState::Warp, "WARP"),
                (IconState::Vpn, "VPN"),
                (IconState::Adaptive, "Smart"),
                (IconState::Switching, "Connecting"),
                (IconState::Error, "Alert"),
            ];
            let slot_w = (pane_w - s(20, dpi)) / (legend.len() as i32);
            for (idx, (st_kind, lbl)) in legend.iter().enumerate() {
                let sx = leg_rc.left + s(10, dpi) + (idx as i32) * slot_w;
                draw_chameleon_mark(
                    &mut cv,
                    sx + (slot_w - s(20, dpi)) / 2,
                    leg_y + s(27, dpi),
                    s(20, dpi),
                    *st_kind,
                    !pal.dark,
                );
                cv.text_line(pt(sx, leg_y + s(49, dpi), slot_w, s(14, dpi)), lbl, pal.text_muted, f_small, 1);
            }
        }
        WizardStep::Engines => {
            cv.text_line(
                pt(pane_x, top_y, pane_w, s(28, dpi)),
                "Advanced",
                pal.text,
                f_page_title,
                0,
            );
            cv.text_line(
                pt(pane_x, top_y + s(32, dpi), pane_w, s(18, dpi)),
                "WARP engine tuning, optional protocols, diagnostics, and cleanup.",
                pal.text_sec,
                f_body,
                0,
            );

            // 1. Cloudflare WARP (Built-in Native Engine + Transport Selector)
            {
                let cy = top_y + s(60, dpi);
                let ch1 = s(98, dpi);
                let crc = pt(pane_x, cy, pane_w, ch1);
                cv.round_box(crc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                cv.text_line(
                    pt(crc.left + s(16, dpi), cy + s(10, dpi), pane_w - s(196, dpi), s(20, dpi)),
                    "Cloudflare WARP",
                    pal.text,
                    f_card,
                    0,
                );
                draw_info_after(
                    &mut cv,
                    data,
                    crc.left + s(16, dpi),
                    "Cloudflare WARP",
                    f_card,
                    cy + s(20, dpi),
                    crc.right - s(164, dpi),
                    InfoTopic::WarpTransport,
                    dpi,
                    pal,
                );
                let tr_rc = pt(crc.right - s(156, dpi), cy + s(8, dpi), s(142, dpi), s(24, dpi));
                draw_fluent_dropdown(
                    &mut cv,
                    tr_rc,
                    data.state.warp_transport.short_label(),
                    None,
                    data.hovered == Some(HitId::CycleWarpTransport),
                    data.pressed == Some(HitId::CycleWarpTransport),
                    false,
                    dpi,
                    f_small,
                    pal,
                );
                data.hits.push((tr_rc, HitId::CycleWarpTransport));

                let desc = if data.state.native_warp_provisioned {
                    "Built-in WireGuardNT is registered. Verify the connection from the tray."
                } else if data.state.warp_status == WarpBackendStatus::Ready {
                    "The official WARP service is available. Built-in WARP is optional."
                } else if data.state.warp_status == WarpBackendStatus::Locked {
                    "Legacy WARP installed (locked), or enroll Native WARP with zero MSI."
                } else {
                    "1-click self-enroll via WireGuardNT + MASQUE :443 (no 120 MB MSI needed)."
                };
                cv.text_wrap(
                    pt(crc.left + s(16, dpi), cy + s(32, dpi), pane_w - s(32, dpi), s(28, dpi)),
                    desc,
                    pal.text_sec,
                    f_small,
                );

                let btn_y = cy + s(62, dpi);
                if data.state.native_warp_provisioned {
                    let sx = crc.left + s(24, dpi);
                    draw_status_dot(&mut cv, sx, btn_y + s(13, dpi), s(7, dpi), pal.status_ok);
                    cv.text_line(
                        pt(sx + s(10, dpi), btn_y, s(190, dpi), s(26, dpi)),
                        "Native registered",
                        pal.status_ok,
                        f_small,
                        0,
                    );
                    let scan_rc = pt(crc.right - s(134, dpi), btn_y, s(120, dpi), s(26, dpi));
                    draw_fluent_button(
                        &mut cv,
                        scan_rc,
                        "Find Fastest",
                        ButtonKind::Standard,
                        data.hovered == Some(HitId::RescanWarp),
                        data.pressed == Some(HitId::RescanWarp),
                        false,
                        dpi,
                        f_small,
                        pal,
                    );
                    data.hits.push((scan_rc, HitId::RescanWarp));
                    let renew_rc = pt(scan_rc.left - s(106, dpi), btn_y, s(98, dpi), s(26, dpi));
                    draw_fluent_button(
                        &mut cv, renew_rc, "Reset Account", ButtonKind::Standard,
                        data.hovered == Some(HitId::RenewWarp), data.pressed == Some(HitId::RenewWarp),
                        data.native_setup.is_some(), dpi, f_small, pal,
                    );
                    data.hits.push((renew_rc, HitId::RenewWarp));
                } else {
                    let prov_rc = pt(crc.left + s(16, dpi), btn_y, s(156, dpi), s(26, dpi));
                    draw_fluent_button(
                        &mut cv,
                        prov_rc,
                        "Setup Native (1 UAC)",
                        ButtonKind::Accent,
                        data.hovered == Some(HitId::ProvisionWarp),
                        data.pressed == Some(HitId::ProvisionWarp),
                        false,
                        dpi,
                        f_small,
                        pal,
                    );
                    data.hits.push((prov_rc, HitId::ProvisionWarp));

                    if data.state.warp_status == WarpBackendStatus::Locked {
                        let urc = pt(prov_rc.right + s(8, dpi), btn_y, s(118, dpi), s(26, dpi));
                        draw_fluent_button(
                            &mut cv,
                            urc,
                            "Unlock Official",
                            ButtonKind::Standard,
                            data.hovered == Some(HitId::UnlockWarp),
                            data.pressed == Some(HitId::UnlockWarp),
                            false,
                            dpi,
                            f_small,
                            pal,
                        );
                        data.hits.push((urc, HitId::UnlockWarp));
                    } else if data.state.warp_status == WarpBackendStatus::NotInstalled {
                        let irc = pt(prov_rc.right + s(8, dpi), btn_y, s(116, dpi), s(26, dpi));
                        draw_fluent_button(
                            &mut cv,
                            irc,
                            "Official MSI",
                            ButtonKind::Subtle,
                            data.hovered == Some(HitId::InstallWarp),
                            data.pressed == Some(HitId::InstallWarp),
                            false,
                            dpi,
                            f_small,
                            pal,
                        );
                        data.hits.push((irc, HitId::InstallWarp));
                    }
                }
            }

            // 2. Embedded WireGuardNT Card
            {
                let cy = top_y + s(166, dpi);
                let ch2 = s(64, dpi);
                let crc = pt(pane_x, cy, pane_w, ch2);
                cv.round_box(crc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                cv.text_line(
                    pt(crc.left + s(16, dpi), cy + s(9, dpi), pane_w - s(150, dpi), s(20, dpi)),
                    "WireGuard Engine (Built-in WireGuardNT)",
                    pal.text,
                    f_card,
                    0,
                );
                cv.text_wrap(
                    pt(crc.left + s(16, dpi), cy + s(30, dpi), pane_w - s(150, dpi), s(28, dpi)),
                    if data.state.wg_dll_bundled {
                        "Signed wireguard.dll embedded — .conf & .wg import with zero extra apps."
                    } else {
                        "External WireGuard for Windows driver for .conf / .wg profiles."
                    },
                    pal.text_sec,
                    f_small,
                );
                if data.state.wg_dll_bundled || data.state.wg_installed {
                    let sx = crc.right - s(124, dpi);
                    draw_status_dot(&mut cv, sx, cy + ch2 / 2, s(7, dpi), pal.status_ok);
                    cv.text_line(
                        pt(sx + s(10, dpi), cy, s(106, dpi), ch2),
                        if data.state.wg_dll_bundled { "Built-in Ready" } else { "Installed" },
                        pal.text_sec,
                        f_small,
                        0,
                    );
                } else {
                    let brc = pt(crc.right - s(112, dpi), cy + s(17, dpi), s(96, dpi), s(30, dpi));
                    draw_fluent_button(
                        &mut cv,
                        brc,
                        "Install",
                        ButtonKind::Standard,
                        data.hovered == Some(HitId::InstallWg),
                        data.pressed == Some(HitId::InstallWg),
                        false,
                        dpi,
                        f_body,
                        pal,
                    );
                    data.hits.push((brc, HitId::InstallWg));
                }
            }

            // 3. Optional Protocol Engines (OpenVPN .ovpn / AmneziaWG DPI / sing-box TUN)
            {
                let cy = top_y + s(234, dpi);
                let ch3 = s(150, dpi);
                let crc = pt(pane_x, cy, pane_w, ch3);
                cv.round_box(crc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                cv.text_line(
                    pt(crc.left + s(16, dpi), cy + s(7, dpi), pane_w - s(56, dpi), s(18, dpi)),
                    "Optional engines (headless — skip unless you need them)",
                    pal.text,
                    f_card,
                    0,
                );
                draw_info_after(
                    &mut cv,
                    data,
                    crc.left + s(16, dpi),
                    "Optional engines (headless — skip unless you need them)",
                    f_card,
                    cy + s(16, dpi),
                    crc.right - s(12, dpi),
                    InfoTopic::OptionalEngines,
                    dpi,
                    pal,
                );

                // Row 1: OpenVPN (.ovpn)
                let r1_y = cy + s(29, dpi);
                let ovpn_sub = match data.state.ovpn_state {
                    OvpnEngineState::HeadlessReady => "Headless 2.7 DCO · zero GUI or idle services",
                    OvpnEngineState::GuiBloatPresent => "GUI & idle services active — safe to strip",
                    OvpnEngineState::NotInstalled => "Headless 2.7 DCO — installs without GUI or services",
                };
                let ovpn_text_w = if data.state.ovpn_state == OvpnEngineState::GuiBloatPresent {
                    pane_w - s(248, dpi)
                } else {
                    pane_w - s(160, dpi)
                };
                cv.text_line(pt(crc.left + s(16, dpi), r1_y, ovpn_text_w, s(17, dpi)), "OpenVPN (.ovpn)", pal.text, f_body, 0);
                cv.text_line(pt(crc.left + s(16, dpi), r1_y + s(17, dpi), ovpn_text_w, s(15, dpi)), ovpn_sub, pal.text_muted, f_small, 0);
                match data.state.ovpn_state {
                    OvpnEngineState::HeadlessReady => {
                        let sx = crc.right - s(126, dpi);
                        draw_status_dot(&mut cv, sx, r1_y + s(16, dpi), s(6, dpi), pal.status_ok);
                        cv.text_line(pt(sx + s(10, dpi), r1_y + s(6, dpi), s(108, dpi), s(20, dpi)), "Headless Ready", pal.text_sec, f_small, 0);
                    }
                    OvpnEngineState::GuiBloatPresent => {
                        let bw = s(126, dpi);
                        let brc = pt(crc.right - s(16, dpi) - bw, r1_y + s(4, dpi), bw, s(24, dpi));
                        let sx = brc.left - s(84, dpi);
                        draw_status_dot(&mut cv, sx, r1_y + s(16, dpi), s(6, dpi), pal.status_warn);
                        cv.text_line(pt(sx + s(10, dpi), r1_y + s(6, dpi), s(68, dpi), s(20, dpi)), "GUI active", pal.status_warn, f_small, 0);
                        draw_fluent_button(&mut cv, brc, "Strip GUI (1 UAC)", ButtonKind::Standard, data.hovered == Some(HitId::OptimizeOvpn), data.pressed == Some(HitId::OptimizeOvpn), data.native_setup.is_some(), dpi, f_small, pal);
                        data.hits.push((brc, HitId::OptimizeOvpn));
                    }
                    OvpnEngineState::NotInstalled => {
                        let bw = s(126, dpi);
                        let brc = pt(crc.right - s(16, dpi) - bw, r1_y + s(4, dpi), bw, s(24, dpi));
                        draw_fluent_button(&mut cv, brc, "Install Headless", ButtonKind::Standard, data.hovered == Some(HitId::InstallOvpn), data.pressed == Some(HitId::InstallOvpn), data.native_setup.is_some(), dpi, f_small, pal);
                        data.hits.push((brc, HitId::InstallOvpn));
                    }
                }

                cv.fill_rect(pt(crc.left + s(16, dpi), cy + s(67, dpi), pane_w - s(32, dpi), 1), pal.stroke);

                // Row 2: AmneziaWG (DPI)
                let r2_y = cy + s(71, dpi);
                let awg_sub = match data.state.awg_state {
                    AwgEngineState::HeadlessReady => "Headless 3.1+ engine · zero manager service",
                    AwgEngineState::ManagerBloatPresent => "Idle manager service active — safe to strip",
                    AwgEngineState::NotInstalled => "Headless 3.1+ engine · DPI obfuscation",
                };
                let awg_text_w = if data.state.awg_state == AwgEngineState::ManagerBloatPresent {
                    pane_w - s(274, dpi)
                } else {
                    pane_w - s(160, dpi)
                };
                cv.text_line(pt(crc.left + s(16, dpi), r2_y, awg_text_w, s(17, dpi)), "AmneziaWG (DPI)", pal.text, f_body, 0);
                cv.text_line(pt(crc.left + s(16, dpi), r2_y + s(17, dpi), awg_text_w, s(15, dpi)), awg_sub, pal.text_muted, f_small, 0);
                match data.state.awg_state {
                    AwgEngineState::HeadlessReady => {
                        let sx = crc.right - s(126, dpi);
                        draw_status_dot(&mut cv, sx, r2_y + s(16, dpi), s(6, dpi), pal.status_ok);
                        cv.text_line(pt(sx + s(10, dpi), r2_y + s(6, dpi), s(108, dpi), s(20, dpi)), "Headless Ready", pal.text_sec, f_small, 0);
                    }
                    AwgEngineState::ManagerBloatPresent => {
                        let bw = s(142, dpi);
                        let brc = pt(crc.right - s(16, dpi) - bw, r2_y + s(4, dpi), bw, s(24, dpi));
                        let sx = brc.left - s(96, dpi);
                        draw_status_dot(&mut cv, sx, r2_y + s(16, dpi), s(6, dpi), pal.status_warn);
                        cv.text_line(pt(sx + s(10, dpi), r2_y + s(6, dpi), s(80, dpi), s(20, dpi)), "Manager active", pal.status_warn, f_small, 0);
                        draw_fluent_button(&mut cv, brc, "Strip Manager (1 UAC)", ButtonKind::Standard, data.hovered == Some(HitId::OptimizeAwg), data.pressed == Some(HitId::OptimizeAwg), data.native_setup.is_some(), dpi, f_small, pal);
                        data.hits.push((brc, HitId::OptimizeAwg));
                    }
                    AwgEngineState::NotInstalled => {
                        let bw = s(126, dpi);
                        let brc = pt(crc.right - s(16, dpi) - bw, r2_y + s(4, dpi), bw, s(24, dpi));
                        draw_fluent_button(&mut cv, brc, "Install Headless", ButtonKind::Standard, data.hovered == Some(HitId::InstallAwg), data.pressed == Some(HitId::InstallAwg), data.native_setup.is_some(), dpi, f_small, pal);
                        data.hits.push((brc, HitId::InstallAwg));
                    }
                }

                cv.fill_rect(pt(crc.left + s(16, dpi), cy + s(109, dpi), pane_w - s(32, dpi), 1), pal.stroke);

                // Row 3: Per-App Router (sing-box TUN)
                let r3_y = cy + s(113, dpi);
                cv.text_line(pt(crc.left + s(16, dpi), r3_y, pane_w - s(160, dpi), s(17, dpi)), "Per-App Router (sing-box)", pal.text, f_body, 0);
                cv.text_line(
                    pt(crc.left + s(16, dpi), r3_y + s(17, dpi), pane_w - s(160, dpi), s(15, dpi)),
                    "Optional Wintun TUN · 0 MB when off, ~30 MB when active",
                    pal.text_muted,
                    f_small,
                    0,
                );
                if data.state.singbox_ready {
                    let sx = crc.right - s(126, dpi);
                    draw_status_dot(&mut cv, sx, r3_y + s(16, dpi), s(6, dpi), pal.status_ok);
                    cv.text_line(pt(sx + s(10, dpi), r3_y + s(6, dpi), s(108, dpi), s(20, dpi)), "Headless Ready", pal.text_sec, f_small, 0);
                } else {
                    let bw = s(126, dpi);
                    let brc = pt(crc.right - s(16, dpi) - bw, r3_y + s(4, dpi), bw, s(24, dpi));
                    draw_fluent_button(
                        &mut cv,
                        brc,
                        "Install Headless",
                        ButtonKind::Standard,
                        data.hovered == Some(HitId::InstallSingBox),
                        data.pressed == Some(HitId::InstallSingBox),
                        data.native_setup.is_some(),
                        dpi,
                        f_small,
                        pal,
                    );
                    data.hits.push((brc, HitId::InstallSingBox));
                }
            }

            if data.state.svc_host_outdated {
                let hy = top_y + s(390, dpi);
                let hrc = pt(pane_x, hy, pane_w, s(36, dpi));
                cv.round_box(hrc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                draw_status_dot(&mut cv, hrc.left + s(16, dpi), hy + s(18, dpi), s(6, dpi), pal.status_warn);
                let bw = s(132, dpi);
                let brc = pt(hrc.right - s(12, dpi) - bw, hy + s(5, dpi), bw, s(26, dpi));
                cv.text_line(
                    pt(hrc.left + s(28, dpi), hy + s(9, dpi), pane_w - bw - s(48, dpi), s(18, dpi)),
                    "Service host binary outdated — sync C:\\ProgramData\\LARP\\larp-svc.exe",
                    pal.status_warn,
                    f_small,
                    0,
                );
                draw_fluent_button(
                    &mut cv,
                    brc,
                    "Update Service",
                    ButtonKind::Standard,
                    data.hovered == Some(HitId::SyncServiceHost),
                    data.pressed == Some(HitId::SyncServiceHost),
                    data.native_setup.is_some(),
                    dpi,
                    f_small,
                    pal,
                );
                data.hits.push((brc, HitId::SyncServiceHost));
            } else if data.state.pool.iter().any(|s| s.engine == crate::pool::TunnelEngine::WireGuard)
                && data.state.wg_dll_bundled
            {
                let hy = top_y + s(390, dpi);
                let hrc = pt(pane_x, hy, pane_w, s(36, dpi));
                cv.round_box(hrc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                draw_status_dot(&mut cv, hrc.left + s(16, dpi), hy + s(18, dpi), s(6, dpi), pal.status_warn);
                let bw = s(136, dpi);
                let brc = pt(hrc.right - s(12, dpi) - bw, hy + s(5, dpi), bw, s(26, dpi));
                cv.text_line(
                    pt(hrc.left + s(28, dpi), hy + s(9, dpi), pane_w - bw - s(48, dpi), s(18, dpi)),
                    "Legacy WireGuard profiles found — upgrade for Smart Routing & lower RAM.",
                    pal.text_sec,
                    f_small,
                    0,
                );
                draw_fluent_button(
                    &mut cv,
                    brc,
                    "Upgrade Profiles",
                    ButtonKind::Standard,
                    data.hovered == Some(HitId::UpgradeNativePool),
                    data.pressed == Some(HitId::UpgradeNativePool),
                    data.native_setup.is_some(),
                    dpi,
                    f_small,
                    pal,
                );
                data.hits.push((brc, HitId::UpgradeNativePool));
            } else if !data.state.legacy_idle_services.is_empty() {
                let hy = top_y + s(390, dpi);
                let hrc = pt(pane_x, hy, pane_w, s(36, dpi));
                cv.round_box(hrc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                draw_status_dot(&mut cv, hrc.left + s(16, dpi), hy + s(18, dpi), s(6, dpi), pal.status_warn);
                let joined = data.state.legacy_idle_services.join(", ");
                let note = format!("Idle background service(s): {joined} — safe to clean up.");
                cv.text_line(
                    pt(hrc.left + s(28, dpi), hy + s(9, dpi), pane_w - s(44, dpi), s(18, dpi)),
                    &note,
                    pal.text_sec,
                    f_small,
                    0,
                );
            }

            // Diagnostics & Reset utility row (merged from former System tab)
            let util_y = top_y + s(424, dpi);
            let u_w = (pane_w - s(16, dpi)) / 3;
            for (idx, (lbl, hit)) in [
                ("Copy Diagnostics", HitId::BtnCopyDiag),
                ("Open Log File", HitId::BtnOpenLog),
                ("Uninstall Services", HitId::BtnUninstallSvcs),
            ]
            .iter()
            .enumerate()
            {
                let ux = pane_x + (idx as i32) * (u_w + s(8, dpi));
                let urc = pt(ux, util_y, u_w, s(30, dpi));
                draw_fluent_button(
                    &mut cv,
                    urc,
                    lbl,
                    ButtonKind::Standard,
                    data.hovered == Some(*hit),
                    data.pressed == Some(*hit),
                    false,
                    dpi,
                    f_small,
                    pal,
                );
                data.hits.push((urc, *hit));
            }
        }
        WizardStep::Adaptive => {
            cv.text_line(
                pt(pane_x, top_y, pane_w - s(294, dpi), s(28, dpi)),
                "Smart Routing",
                pal.text,
                f_page_title,
                0,
            );
            draw_info_after(
                &mut cv,
                data,
                pane_x,
                "Smart Routing",
                f_page_title,
                top_y + s(14, dpi),
                pane_x + pane_w - s(266, dpi),
                InfoTopic::SmartRouting,
                dpi,
                pal,
            );
            // Segmented Websites | Apps | Advanced toggle (progressive disclosure!)
            let seg_specs = [
                (SmartRoutingView::Simple, "Websites", 72, HitId::SmartSimpleView),
                (SmartRoutingView::Apps, "Apps", 54, HitId::SmartAppsView),
                (SmartRoutingView::Advanced, "Advanced", 72, HitId::SmartAdvancedView),
            ];
            let seg_total_dip: i32 = seg_specs.iter().map(|(_, _, w, _)| *w).sum::<i32>() + 8;
            let mut bx = pane_x + pane_w - s(seg_total_dip + 52, dpi);
            let seg_y = top_y + s(3, dpi);
            for (view, lbl, w_dip, hid) in seg_specs {
                let bw = s(w_dip, dpi);
                let brc = pt(bx, seg_y, bw, s(24, dpi));
                draw_fluent_button(
                    &mut cv,
                    brc,
                    lbl,
                    if data.state.smart_view == view { ButtonKind::Accent } else { ButtonKind::Standard },
                    data.hovered == Some(hid),
                    data.pressed == Some(hid),
                    false,
                    dpi,
                    f_small,
                    pal,
                );
                data.hits.push((brc, hid));
                bx += bw + s(4, dpi);
            }
            let msw = pt(pane_x + pane_w - s(44, dpi), top_y + s(4, dpi), s(42, dpi), s(22, dpi));
            draw_toggle_switch(
                &mut cv,
                msw,
                data.state.adaptive.enabled,
                false,
                data.hovered == Some(HitId::ToggleAdaptiveEnabled),
                data.pressed == Some(HitId::ToggleAdaptiveEnabled),
                dpi,
                pal,
            );
            data.hits.push((msw, HitId::ToggleAdaptiveEnabled));

            let profiles = &data.state.pool;
            let native_vpn = vpn_lane_configured(profiles);
            let warp_missing = data.state.adaptive.needs_lane(AdaptivePlane::Warp) && !data.state.native_warp_provisioned;
            let vpn_missing = data.state.adaptive.needs_lane(AdaptivePlane::Vpn) && !native_vpn;
            let (subtitle_txt, subtitle_warn) = if data.state.smart_view == SmartRoutingView::Apps {
                if data.state.apps_dirty {
                    (
                        "App lock changes saved — click Apply (1 UAC) to update Windows Firewall.",
                        true,
                    )
                } else if !data.state.adaptive.locked_apps.is_empty() && !data.state.killswitch_installed {
                    (
                        "Click Enable & Apply (1 UAC) to enforce firewall protection for locked apps.",
                        true,
                    )
                } else {
                    (
                        "Choose which lane each app uses, or lock apps against Direct ISP leaks.",
                        false,
                    )
                }
            } else if !data.state.adaptive.enabled {
                ("Smart Routing is turned off. Pick a preset or toggle it on.", false)
            } else if vpn_missing {
                ("Some rules need a VPN server. Import or upgrade one in VPN Servers.", true)
            } else if warp_missing {
                ("Some rules need Cloudflare WARP. Set it up in Advanced.", true)
            } else {
                ("Send each website directly, through WARP, or through VPN automatically.", false)
            };
            cv.text_line(
                pt(pane_x, top_y + s(32, dpi), pane_w, s(18, dpi)),
                subtitle_txt,
                if subtitle_warn { pal.status_warn } else { pal.text_sec },
                f_body,
                0,
            );

            match data.state.smart_view {
                SmartRoutingView::Simple => {
                    // 1. Friendly 3-card Presets
                    let pre_y = top_y + s(60, dpi);
                    let pre_gap = s(10, dpi);
                    let pre_w = (pane_w - 2 * pre_gap) / 3;
                    let pre_h = s(58, dpi);
                    let cur_pre = data.state.adaptive.detected_preset();
                    let presets = [
                        (AdaptivePreset::PrivacyFirst, "Balanced Privacy", "WARP default · banks & OTT direct", HitId::PresetPrivacy),
                        (AdaptivePreset::SpeedFirst, "Speed First", "Direct default · AI & dev on WARP", HitId::PresetSpeed),
                        (AdaptivePreset::CustomOnly, "Custom", "Only your rules & selected packs", HitId::PresetCustom),
                    ];
                    for (idx, (pk, title, sub, phit)) in presets.iter().enumerate() {
                        let prc = pt(pane_x + (idx as i32) * (pre_w + pre_gap), pre_y, pre_w, pre_h);
                        let active = cur_pre == Some(*pk);
                        let hov = data.hovered == Some(*phit);
                        cv.round_box(
                            prc,
                            r_card,
                            if active { pal.card_active } else if hov { pal.card_hover } else { pal.card },
                            if active { pal.accent } else if hov { pal.stroke_strong } else { pal.stroke },
                            1.0,
                            card_sheen,
                        );
                        cv.text_line(pt(prc.left + s(12, dpi), pre_y + s(10, dpi), pre_w - s(24, dpi), s(18, dpi)), title, pal.text, f_card, 0);
                        cv.text_line(pt(prc.left + s(12, dpi), pre_y + s(31, dpi), pre_w - s(24, dpi), s(16, dpi)), sub, pal.text_sec, f_small, 0);
                        data.hits.push((prc, *phit));
                    }

                    // 2. Website Categories (2-col clean grid)
                    let p_hdr_y = pre_y + pre_h + s(14, dpi);
                    cv.text_line(
                        pt(pane_x, p_hdr_y, pane_w - s(28, dpi), s(18, dpi)),
                        "Website categories",
                        pal.text_sec,
                        f_small,
                        0,
                    );
                    draw_info_after(
                        &mut cv,
                        data,
                        pane_x,
                        "Website categories",
                        f_small,
                        p_hdr_y + s(9, dpi),
                        pane_x + pane_w,
                        InfoTopic::WebsitePacks,
                        dpi,
                        pal,
                    );
                    let pack_y0 = p_hdr_y + s(22, dpi);
                    let p_gap = s(8, dpi);
                    let p_col_w = (pane_w - p_gap) / 2;
                    let p_row_h = s(30, dpi);
                    for (idx, pack) in BUILTIN_PACKS.iter().enumerate() {
                        let col = (idx % 2) as i32;
                        let row = (idx / 2) as i32;
                        let px = pane_x + col * (p_col_w + p_gap);
                        let py = pack_y0 + row * (p_row_h + s(6, dpi));
                        let trc = pt(px, py, p_col_w, p_row_h);
                        let checked = data.state.adaptive.is_pack_enabled(pack.id);
                        let hov = data.hovered == Some(HitId::TogglePack(idx));
                        cv.round_box(
                            trc,
                            s(4, dpi) as f32,
                            if checked { pal.card_active } else if hov { pal.card_hover } else { pal.card },
                            if hov || checked { pal.stroke_strong } else { pal.stroke },
                            1.0,
                            0.0,
                        );
                        let chk_rc = pt(px + s(10, dpi), py + s(8, dpi), s(14, dpi), s(14, dpi));
                        cv.round_box(
                            chk_rc,
                            s(3, dpi) as f32,
                            if checked { pal.accent } else { pal.layer },
                            if checked { pal.accent } else { pal.stroke_strong },
                            1.0,
                            0.0,
                        );
                        if checked {
                            draw_glyph(&mut cv, chk_rc.left + s(7, dpi), chk_rc.top + s(7, dpi), s(10, dpi), GlyphKind::Check, pal.accent_fg, dpi);
                        }
                        let lane_col = match pack.plane {
                            AdaptivePlane::Direct | AdaptivePlane::DpiDirect => pal.text_sec,
                            AdaptivePlane::Warp => pal.status_warp,
                            AdaptivePlane::Vpn => pal.status_ok,
                        };
                        cv.text_line(pt(px + s(32, dpi), py, p_col_w - s(98, dpi), p_row_h), pack.name, pal.text, f_small, 0);
                        cv.text_line(pt(px + p_col_w - s(64, dpi), py, s(54, dpi), p_row_h), pack.plane.short_label(), lane_col, f_small, 2);
                        data.hits.push((trc, HitId::TogglePack(idx)));
                    }

                    // 3. Custom Sites Card (clean, spacious)
                    let cust_y = pack_y0 + BUILTIN_PACKS.len().div_ceil(2) as i32 * (p_row_h + s(6, dpi)) + s(10, dpi);
                    let cust_h = s(108, dpi);
                    let cust_rc = pt(pane_x, cust_y, pane_w, cust_h);
                    cv.round_box(cust_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                    cv.text_line(
                        pt(cust_rc.left + s(14, dpi), cust_y + s(8, dpi), s(200, dpi), s(22, dpi)),
                        &format!("Custom sites ({})", data.state.adaptive.custom_rules.len()),
                        pal.text,
                        f_card,
                        0,
                    );
                    let add_rc = pt(cust_rc.right - s(96, dpi), cust_y + s(7, dpi), s(84, dpi), s(24, dpi));
                    draw_fluent_button(&mut cv, add_rc, "+ Add Site", ButtonKind::Accent, data.hovered == Some(HitId::AddCustomRule), data.pressed == Some(HitId::AddCustomRule), false, dpi, f_small, pal);
                    data.hits.push((add_rc, HitId::AddCustomRule));

                    let rec_rc = pt(add_rc.left - s(106, dpi), cust_y + s(7, dpi), s(98, dpi), s(24, dpi));
                    draw_fluent_button(&mut cv, rec_rc, "Recent Sites →", ButtonKind::Standard, data.hovered == Some(HitId::SmartAdvancedView), data.pressed == Some(HitId::SmartAdvancedView), false, dpi, f_small, pal);
                    data.hits.push((rec_rc, HitId::SmartAdvancedView));

                    let cp_pages = ((data.state.adaptive.custom_rules.len() + 1) / 2).max(1);
                    if cp_pages > 1 {
                        let next_rc = pt(rec_rc.left - s(30, dpi), cust_y + s(7, dpi), s(24, dpi), s(24, dpi));
                        let prev_rc = pt(next_rc.left - s(28, dpi), cust_y + s(7, dpi), s(24, dpi), s(24, dpi));
                        draw_fluent_button(&mut cv, prev_rc, "<", ButtonKind::Standard, data.hovered == Some(HitId::CustomPrevPage), data.pressed == Some(HitId::CustomPrevPage), data.state.custom_page == 0, dpi, f_small, pal);
                        draw_fluent_button(&mut cv, next_rc, ">", ButtonKind::Standard, data.hovered == Some(HitId::CustomNextPage), data.pressed == Some(HitId::CustomNextPage), data.state.custom_page + 1 >= cp_pages, dpi, f_small, pal);
                        if data.state.custom_page > 0 { data.hits.push((prev_rc, HitId::CustomPrevPage)); }
                        if data.state.custom_page + 1 < cp_pages { data.hits.push((next_rc, HitId::CustomNextPage)); }
                    }

                    if data.state.adaptive.custom_rules.is_empty() {
                        cv.text_line(
                            pt(cust_rc.left + s(14, dpi), cust_y + s(54, dpi), pane_w - s(28, dpi), s(20, dpi)),
                            "No custom rules yet — click + Add Site to send any website your way.",
                            pal.text_muted,
                            f_small,
                            0,
                        );
                    } else {
                        let start = data.state.custom_page * 2;
                        for (slot, (idx, rule)) in data.state.adaptive.custom_rules.iter().enumerate().skip(start).take(2).enumerate() {
                            let ry = cust_y + s(38, dpi) + (slot as i32) * s(32, dpi);
                            cv.text_line(pt(cust_rc.left + s(14, dpi), ry, pane_w - s(228, dpi), s(26, dpi)), &rule.pattern, pal.text, f_body, 0);
                            let lbl = rule.plane_label();
                            let ldot = match rule.plane {
                                AdaptivePlane::Direct | AdaptivePlane::DpiDirect => Some(pal.text_sec),
                                AdaptivePlane::Warp => Some(pal.status_warp),
                                AdaptivePlane::Vpn => Some(pal.status_ok),
                            };
                            let lrc = pt(cust_rc.right - s(208, dpi), ry + s(2, dpi), s(126, dpi), s(22, dpi));
                            draw_fluent_dropdown(&mut cv, lrc, &lbl, ldot, data.hovered == Some(HitId::CustomCyclePlane(idx)), data.pressed == Some(HitId::CustomCyclePlane(idx)), false, dpi, f_small, pal);
                            data.hits.push((lrc, HitId::CustomCyclePlane(idx)));
                            let rrc = pt(cust_rc.right - s(74, dpi), ry + s(2, dpi), s(62, dpi), s(22, dpi));
                            draw_fluent_button(&mut cv, rrc, "Remove", ButtonKind::Subtle, data.hovered == Some(HitId::CustomRemove(idx)), data.pressed == Some(HitId::CustomRemove(idx)), false, dpi, f_small, pal);
                            data.hits.push((rrc, HitId::CustomRemove(idx)));
                        }
                    }
                }
                SmartRoutingView::Apps => {
                    let all_apps = build_visible_apps(
                        &data.state.installed_apps,
                        &data.state.adaptive.app_rules,
                        &data.state.adaptive.locked_apps,
                        false,
                        "",
                    );
                    let total_count = all_apps.len();
                    let active_count = all_apps
                        .iter()
                        .filter(|(_, _, route, l)| route.is_some() || *l)
                        .count();
                    let locked_count = all_apps.iter().filter(|(_, _, _, l)| *l).count();
                    let visible = build_visible_apps(
                        &data.state.installed_apps,
                        &data.state.adaptive.app_rules,
                        &data.state.adaptive.locked_apps,
                        data.state.apps_filter_locked_only,
                        &data.state.apps_search,
                    );
                    data.visible_apps = visible;

                    let total_pages = data.visible_apps.len().div_ceil(APPS_PAGE_SIZE).max(1);
                    if data.state.apps_page >= total_pages {
                        data.state.apps_page = total_pages - 1;
                    }

                    // 1. Top Optional Full-Device TUN Engine Banner
                    let eng_y = top_y + s(56, dpi);
                    let eng_h = s(46, dpi);
                    let eng_rc = pt(pane_x, eng_y, pane_w, eng_h);
                    cv.round_box(eng_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                    let tun_active = data.state.singbox_ready && data.state.adaptive.tun_mode;
                    draw_status_dot(
                        &mut cv,
                        eng_rc.left + s(16, dpi),
                        eng_y + eng_h / 2,
                        s(7, dpi),
                        if tun_active {
                            pal.status_adaptive
                        } else if data.state.singbox_ready {
                            pal.status_ok
                        } else {
                            pal.stroke_strong
                        },
                    );
                    cv.text_line(
                        pt(eng_rc.left + s(29, dpi), eng_y + s(6, dpi), pane_w - s(192, dpi), s(18, dpi)),
                        "Full-Device App Routing (sing-box TUN)",
                        pal.text,
                        f_card,
                        0,
                    );
                    draw_info_after(
                        &mut cv,
                        data,
                        eng_rc.left + s(29, dpi),
                        "Full-Device App Routing (sing-box TUN)",
                        f_card,
                        eng_y + s(15, dpi),
                        eng_rc.right - s(128, dpi),
                        InfoTopic::TunEngine,
                        dpi,
                        pal,
                    );
                    let eng_sub = if !data.state.singbox_ready {
                        "Optional plugin · 0 MB when off, ~30 MB when active · routes any TCP/UDP app"
                    } else if data.state.adaptive.tun_mode {
                        "Enabled · Smart Routing uses Wintun TUN (stops completely when turned off)"
                    } else {
                        "Installed · toggle on to route non-browser apps (games, Discord, torrents)"
                    };
                    cv.text_line(
                        pt(eng_rc.left + s(29, dpi), eng_y + s(24, dpi), pane_w - s(170, dpi), s(16, dpi)),
                        eng_sub,
                        pal.text_muted,
                        f_small,
                        0,
                    );
                    let busy = data.native_setup.is_some();
                    if !data.state.singbox_ready {
                        let irc = pt(eng_rc.right - s(124, dpi), eng_y + s(10, dpi), s(112, dpi), s(26, dpi));
                        draw_fluent_button(
                            &mut cv,
                            irc,
                            "Install (1 UAC)",
                            ButtonKind::Accent,
                            data.hovered == Some(HitId::InstallSingBox),
                            data.pressed == Some(HitId::InstallSingBox),
                            busy,
                            dpi,
                            f_small,
                            pal,
                        );
                        if !busy {
                            data.hits.push((irc, HitId::InstallSingBox));
                        }
                    } else {
                        let sw_lbl = if data.state.adaptive.tun_mode { "TUN On" } else { "TUN Off" };
                        cv.text_line(
                            pt(eng_rc.right - s(112, dpi), eng_y, s(54, dpi), eng_h),
                            sw_lbl,
                            if data.state.adaptive.tun_mode { pal.status_adaptive } else { pal.text_muted },
                            f_small,
                            2,
                        );
                        let sw_rc = pt(eng_rc.right - s(54, dpi), eng_y + (eng_h - s(20, dpi)) / 2, s(40, dpi), s(20, dpi));
                        draw_toggle_switch(
                            &mut cv,
                            sw_rc,
                            data.state.adaptive.tun_mode,
                            false,
                            data.hovered == Some(HitId::ToggleTunMode),
                            data.pressed == Some(HitId::ToggleTunMode),
                            dpi,
                            pal,
                        );
                        data.hits.push((pt(eng_rc.right - s(120, dpi), eng_y, s(120, dpi), eng_h), HitId::ToggleTunMode));
                    }

                    // 2. Toolbar row
                    let tb_y = top_y + s(110, dpi);
                    let tb_h = s(26, dpi);
                    let all_lbl = format!("All ({total_count})");
                    let all_rc = pt(pane_x, tb_y, s(70, dpi), tb_h);
                    draw_fluent_button(
                        &mut cv,
                        all_rc,
                        &all_lbl,
                        if !data.state.apps_filter_locked_only { ButtonKind::Accent } else { ButtonKind::Standard },
                        data.hovered == Some(HitId::AppFilterAll),
                        data.pressed == Some(HitId::AppFilterAll),
                        false,
                        dpi,
                        f_small,
                        pal,
                    );
                    data.hits.push((all_rc, HitId::AppFilterAll));

                    let act_lbl = format!("Active ({active_count})");
                    let act_rc = pt(all_rc.right + s(6, dpi), tb_y, s(78, dpi), tb_h);
                    draw_fluent_button(
                        &mut cv,
                        act_rc,
                        &act_lbl,
                        if data.state.apps_filter_locked_only { ButtonKind::Accent } else { ButtonKind::Standard },
                        data.hovered == Some(HitId::AppFilterLocked),
                        data.pressed == Some(HitId::AppFilterLocked),
                        false,
                        dpi,
                        f_small,
                        pal,
                    );
                    data.hits.push((act_rc, HitId::AppFilterLocked));

                    if data.state.apps_search.is_empty() {
                        let sr_rc = pt(act_rc.right + s(6, dpi), tb_y, s(66, dpi), tb_h);
                        draw_fluent_button(&mut cv, sr_rc, "Search…", ButtonKind::Standard, data.hovered == Some(HitId::AppSearch), data.pressed == Some(HitId::AppSearch), false, dpi, f_small, pal);
                        data.hits.push((sr_rc, HitId::AppSearch));
                    } else {
                        let sr_rc = pt(act_rc.right + s(6, dpi), tb_y, s(56, dpi), tb_h);
                        draw_fluent_button(&mut cv, sr_rc, "Search", ButtonKind::Standard, data.hovered == Some(HitId::AppSearch), data.pressed == Some(HitId::AppSearch), false, dpi, f_small, pal);
                        data.hits.push((sr_rc, HitId::AppSearch));
                        let clr_rc = pt(sr_rc.right + s(4, dpi), tb_y, s(54, dpi), tb_h);
                        draw_fluent_button(&mut cv, clr_rc, "× Clear", ButtonKind::Accent, data.hovered == Some(HitId::AppClearSearch), data.pressed == Some(HitId::AppClearSearch), false, dpi, f_small, pal);
                        data.hits.push((clr_rc, HitId::AppClearSearch));
                    }

                    let needs_apply = data.state.apps_dirty
                        || (!data.state.adaptive.locked_apps.is_empty()
                            && !data.state.killswitch_installed);
                    let right_edge = pane_x + pane_w;
                    let browse_rc = if needs_apply {
                        let apply_lbl = if !data.state.killswitch_installed {
                            "Enable Lock"
                        } else {
                            "Apply Lock"
                        };
                        let apply_rc = pt(right_edge - s(88, dpi), tb_y, s(88, dpi), tb_h);
                        draw_fluent_button(
                            &mut cv,
                            apply_rc,
                            apply_lbl,
                            ButtonKind::Accent,
                            data.hovered == Some(HitId::AppApplyFirewall),
                            data.pressed == Some(HitId::AppApplyFirewall),
                            busy,
                            dpi,
                            f_small,
                            pal,
                        );
                        if !busy {
                            data.hits.push((apply_rc, HitId::AppApplyFirewall));
                        }
                        pt(apply_rc.left - s(94, dpi), tb_y, s(88, dpi), tb_h)
                    } else {
                        pt(right_edge - s(92, dpi), tb_y, s(92, dpi), tb_h)
                    };
                    draw_fluent_button(
                        &mut cv,
                        browse_rc,
                        "Browse .exe…",
                        ButtonKind::Standard,
                        data.hovered == Some(HitId::AppBrowseExe),
                        data.pressed == Some(HitId::AppBrowseExe),
                        false,
                        dpi,
                        f_small,
                        pal,
                    );
                    data.hits.push((browse_rc, HitId::AppBrowseExe));

                    // 3. Installed Apps Card (with native .exe icons!)
                    let card_y = top_y + s(144, dpi);
                    let hdr_h = s(32, dpi);
                    let col_h = s(20, dpi);
                    let row_h = s(42, dpi);
                    let card_h = hdr_h + col_h + (APPS_PAGE_SIZE as i32) * row_h;
                    let crc = pt(pane_x, card_y, pane_w, card_h);
                    cv.round_box(crc, r_card, pal.card, pal.stroke, 1.0, card_sheen);

                    let hdr_title = if !data.state.apps_search.is_empty() {
                        format!("Apps matching \"{}\"", data.state.apps_search)
                    } else if data.state.apps_filter_locked_only {
                        "Configured apps (routed or locked)".to_string()
                    } else {
                        "Installed desktop apps".to_string()
                    };
                    cv.text_line(
                        pt(crc.left + s(14, dpi), card_y + s(6, dpi), pane_w - s(210, dpi), s(20, dpi)),
                        &hdr_title,
                        pal.text,
                        f_card,
                        0,
                    );

                    let ref_rc = pt(crc.right - s(66, dpi), card_y + s(5, dpi), s(54, dpi), s(22, dpi));
                    draw_fluent_button(&mut cv, ref_rc, "Refresh", ButtonKind::Standard, data.hovered == Some(HitId::AppRefreshList), data.pressed == Some(HitId::AppRefreshList), false, dpi, f_small, pal);
                    data.hits.push((ref_rc, HitId::AppRefreshList));

                    if total_pages > 1 {
                        let next_rc = pt(ref_rc.left - s(28, dpi), card_y + s(5, dpi), s(23, dpi), s(22, dpi));
                        let prev_rc = pt(next_rc.left - s(27, dpi), card_y + s(5, dpi), s(23, dpi), s(22, dpi));
                        let pg_txt = format!("Page {}/{}", data.state.apps_page + 1, total_pages);
                        cv.text_line(pt(prev_rc.left - s(66, dpi), card_y + s(7, dpi), s(60, dpi), s(18, dpi)), &pg_txt, pal.text_muted, f_small, 2);
                        draw_fluent_button(&mut cv, prev_rc, "<", ButtonKind::Standard, data.hovered == Some(HitId::AppPrevPage), data.pressed == Some(HitId::AppPrevPage), data.state.apps_page == 0, dpi, f_small, pal);
                        draw_fluent_button(&mut cv, next_rc, ">", ButtonKind::Standard, data.hovered == Some(HitId::AppNextPage), data.pressed == Some(HitId::AppNextPage), data.state.apps_page + 1 >= total_pages, dpi, f_small, pal);
                        if data.state.apps_page > 0 { data.hits.push((prev_rc, HitId::AppPrevPage)); }
                        if data.state.apps_page + 1 < total_pages { data.hits.push((next_rc, HitId::AppNextPage)); }
                    }

                    cv.fill_rect(pt(crc.left + 1, card_y + hdr_h, pane_w - 2, 1), pal.divider);
                    // Column headers
                    let col_y = card_y + hdr_h + s(2, dpi);
                    let route_w = s(96, dpi);
                    let lock_w = s(78, dpi);
                    let lock_x = crc.right - s(12, dpi) - lock_w;
                    let route_x = lock_x - s(8, dpi) - route_w;
                    cv.text_line(pt(crc.left + s(46, dpi), col_y, pane_w - s(242, dpi), s(16, dpi)), "Application", pal.text_muted, f_small, 0);
                    let r_hdr_w = cv.measure_text_w("Route (TUN)", f_small);
                    let r_hdr_x = route_x + (route_w - r_hdr_w - s(20, dpi)).max(0) / 2;
                    cv.text_line(pt(r_hdr_x, col_y, r_hdr_w + s(2, dpi), s(16, dpi)), "Route (TUN)", pal.text_muted, f_small, 0);
                    draw_info_after(&mut cv, data, r_hdr_x, "Route (TUN)", f_small, col_y + s(8, dpi), route_x + route_w, InfoTopic::AppRoute, dpi, pal);
                    let l_hdr_w = cv.measure_text_w("Leak Lock", f_small);
                    let l_hdr_x = lock_x + (lock_w - l_hdr_w - s(20, dpi)).max(0) / 2;
                    cv.text_line(pt(l_hdr_x, col_y, l_hdr_w + s(2, dpi), s(16, dpi)), "Leak Lock", pal.text_muted, f_small, 0);
                    draw_info_after(&mut cv, data, l_hdr_x, "Leak Lock", f_small, col_y + s(8, dpi), lock_x + lock_w, InfoTopic::LeakLock, dpi, pal);
                    cv.fill_rect(pt(crc.left + 1, card_y + hdr_h + col_h, pane_w - 2, 1), pal.divider);

                    if data.visible_apps.is_empty() {
                        let empty_msg = if !data.state.apps_search.is_empty() {
                            "No apps match your search. Clear the filter or click Browse .exe… to pick one."
                        } else if data.state.apps_filter_locked_only {
                            "No apps have a custom route or lock yet. Switch to All to configure apps."
                        } else {
                            "No installed desktop apps found. Click Refresh or Browse .exe… to add one."
                        };
                        cv.text_wrap(
                            pt(crc.left + s(18, dpi), card_y + hdr_h + col_h + s(26, dpi), pane_w - s(36, dpi), s(44, dpi)),
                            empty_msg,
                            pal.text_muted,
                            f_body,
                        );
                    } else {
                        let start = data.state.apps_page * APPS_PAGE_SIZE;
                        let icon_sz = s(22, dpi);
                        for slot in 0..APPS_PAGE_SIZE {
                            let abs_idx = start + slot;
                            let Some((name, exe_path, route, is_locked)) = data.visible_apps.get(abs_idx).cloned() else {
                                break;
                            };
                            let ry = card_y + hdr_h + col_h + (slot as i32) * row_h;
                            let rrc = pt(crc.left + 1, ry + 1, pane_w - 2, row_h - 1);
                            if slot > 0 {
                                cv.fill_rect(pt(crc.left + s(14, dpi), ry, pane_w - s(28, dpi), 1), pal.divider);
                            }

                            let icon_x = crc.left + s(14, dpi);
                            let icon_y = ry + (row_h - icon_sz) / 2;
                            if let Some(hicon) = get_or_extract_app_icon(&mut data.app_icons, &exe_path) {
                                cv.draw_hicon(icon_x, icon_y, icon_sz, hicon);
                            } else {
                                let badge_rc = pt(icon_x, icon_y, icon_sz, icon_sz);
                                cv.round_box(badge_rc, s(4, dpi) as f32, pal.layer, pal.stroke_strong, 1.0, 0.0);
                                let initial = name.chars().next().unwrap_or('A').to_ascii_uppercase().to_string();
                                cv.text_line(badge_rc, &initial, pal.text_sec, f_small, 1);
                            }

                            let text_x = icon_x + icon_sz + s(10, dpi);
                            let text_w = (route_x - text_x - s(8, dpi)).max(s(60, dpi));
                            cv.text_line(pt(text_x, ry + s(4, dpi), text_w, s(19, dpi)), &name, pal.text, f_body, 0);
                            let exe_name = std::path::Path::new(&exe_path)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or(&exe_path);
                            let sub_line = format!("{exe_name} · {}", short_app_folder_hint(&exe_path));
                            cv.text_line(pt(text_x, ry + s(22, dpi), text_w, s(15, dpi)), &sub_line, pal.text_muted, f_small, 0);

                            // Route (TUN) dropdown selector: Auto / Direct / WARP / VPN
                            let r_btn = pt(route_x, ry + (row_h - s(24, dpi)) / 2, route_w, s(24, dpi));
                            let r_hit = HitId::AppCycleRoute(abs_idx);
                            let (r_lbl, r_dot) = match route {
                                None => ("Auto", None),
                                Some(AdaptivePlane::Direct) | Some(AdaptivePlane::DpiDirect) => ("Direct", Some(pal.text_sec)),
                                Some(AdaptivePlane::Warp) => ("WARP", Some(pal.status_warp)),
                                Some(AdaptivePlane::Vpn) => ("VPN", Some(pal.status_ok)),
                            };
                            draw_fluent_dropdown(&mut cv, r_btn, r_lbl, r_dot, data.hovered == Some(r_hit), data.pressed == Some(r_hit), false, dpi, f_small, pal);
                            data.hits.push((r_btn, r_hit));

                            // Leak Lock toggle button (subtle when app is routed Direct)
                            let l_btn = pt(lock_x + s(7, dpi), ry + (row_h - s(24, dpi)) / 2, lock_w - s(14, dpi), s(24, dpi));
                            let l_hit = HitId::AppToggleLock(abs_idx);
                            let is_direct = matches!(route, Some(AdaptivePlane::Direct) | Some(AdaptivePlane::DpiDirect));
                            let lock_kind = if is_locked {
                                ButtonKind::Accent
                            } else if is_direct {
                                ButtonKind::Subtle
                            } else {
                                ButtonKind::Standard
                            };
                            draw_fluent_button(
                                &mut cv,
                                l_btn,
                                if is_locked { "Locked" } else { "Lock" },
                                lock_kind,
                                data.hovered == Some(l_hit),
                                data.pressed == Some(l_hit),
                                false,
                                dpi,
                                f_small,
                                pal,
                            );
                            data.hits.push((l_btn, l_hit));
                            let _ = rrc;
                        }
                    }

                    // 4. Bottom helper strip
                    let st_y = card_y + card_h + s(8, dpi);
                    let st_rc = pt(pane_x, st_y, pane_w, s(30, dpi));
                    cv.round_box(st_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                    let has_custom_app_routes = !data.state.adaptive.app_rules.is_empty();
                    let warn_strip = needs_apply || (!tun_active && has_custom_app_routes);
                    let (st_col, st_txt) = if needs_apply {
                        (
                            pal.status_warn,
                            format!("Pending firewall update for {locked_count} locked app(s) — click Apply Lock once (1 UAC)."),
                        )
                    } else if !tun_active && has_custom_app_routes {
                        (
                            pal.status_warn,
                            if data.state.singbox_ready {
                                "Custom app routes are saved — toggle TUN On above to route those apps.".to_string()
                            } else {
                                "Custom app routes need sing-box TUN — click Install (1 UAC) above to enable.".to_string()
                            },
                        )
                    } else {
                        (
                            pal.text_muted,
                            "Route picks Direct/WARP/VPN (requires TUN On). Lock blocks Direct ISP leaks even when TUN is Off.".to_string(),
                        )
                    };
                    draw_status_dot(&mut cv, st_rc.left + s(14, dpi), st_y + s(15, dpi), s(6, dpi), st_col);
                    cv.text_line(
                        pt(st_rc.left + s(26, dpi), st_y, pane_w - s(36, dpi), s(30, dpi)),
                        &st_txt,
                        if warn_strip { pal.status_warn } else { pal.text_sec },
                        f_small,
                        0,
                    );
                }
                SmartRoutingView::Advanced => {
                    // Card 1: Fallback & ISP Bypass
                    let c1_y = top_y + s(60, dpi);
                    let c1_rc = pt(pane_x, c1_y, pane_w, s(76, dpi));
                    cv.round_box(c1_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                    cv.text_line(pt(c1_rc.left + s(14, dpi), c1_y + s(6, dpi), s(190, dpi), s(28, dpi)), "Unmatched websites use:", pal.text, f_body, 0);
                    let def_rc = pt(c1_rc.right - s(142, dpi), c1_y + s(8, dpi), s(128, dpi), s(24, dpi));
                    let def_dot = match data.state.adaptive.default_plane {
                        AdaptivePlane::Direct | AdaptivePlane::DpiDirect => Some(pal.text_sec),
                        AdaptivePlane::Warp => Some(pal.status_warp),
                        AdaptivePlane::Vpn => Some(pal.status_ok),
                    };
                    draw_fluent_dropdown(&mut cv, def_rc, data.state.adaptive.default_plane.short_label(), def_dot, data.hovered == Some(HitId::CycleDefaultPlane), data.pressed == Some(HitId::CycleDefaultPlane), false, dpi, f_small, pal);
                    data.hits.push((def_rc, HitId::CycleDefaultPlane));
                    cv.fill_rect(pt(c1_rc.left + 1, c1_y + s(38, dpi), pane_w - 2, 1), pal.divider);
                    let isp_lbl = "ISP Bypass on Direct sites (evades ISP throttling)";
                    cv.text_line(pt(c1_rc.left + s(14, dpi), c1_y + s(42, dpi), pane_w - s(96, dpi), s(28, dpi)), isp_lbl, pal.text, f_small, 0);
                    let dpi_sw = pt(c1_rc.right - s(54, dpi), c1_y + s(47, dpi), s(40, dpi), s(20, dpi));
                    draw_toggle_switch(&mut cv, dpi_sw, data.state.adaptive.dpi_shield_on_direct, false, data.hovered == Some(HitId::ToggleDpiShield), data.pressed == Some(HitId::ToggleDpiShield), dpi, pal);
                    data.hits.push((pt(c1_rc.left, c1_y + s(38, dpi), pane_w, s(38, dpi)), HitId::ToggleDpiShield));
                    // Push info button AFTER full-row hit rect so clicking ⓘ opens popover
                    draw_info_after(&mut cv, data, c1_rc.left + s(14, dpi), isp_lbl, f_small, c1_y + s(56, dpi), dpi_sw.left - s(8, dpi), InfoTopic::IspBypass, dpi, pal);

                    // Card 2: Recent Sites & Rule Tester
                    let c2_y = c1_rc.bottom + s(12, dpi);
                    let c2_rc = pt(pane_x, c2_y, pane_w, s(114, dpi));
                    cv.round_box(c2_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
                    cv.text_line(
                        pt(c2_rc.left + s(14, dpi), c2_y + s(8, dpi), s(220, dpi), s(22, dpi)),
                        &format!("Recent live sites ({} in RAM)", data.state.recent_cache.len()),
                        pal.text,
                        f_card,
                        0,
                    );
                    let ref_rc = pt(c2_rc.right - s(80, dpi), c2_y + s(7, dpi), s(68, dpi), s(24, dpi));
                    draw_fluent_button(&mut cv, ref_rc, "Refresh", ButtonKind::Standard, data.hovered == Some(HitId::RecentRefresh), data.pressed == Some(HitId::RecentRefresh), false, dpi, f_small, pal);
                    data.hits.push((ref_rc, HitId::RecentRefresh));
                    let test_rc = pt(ref_rc.left - s(84, dpi), c2_y + s(7, dpi), s(76, dpi), s(24, dpi));
                    draw_fluent_button(&mut cv, test_rc, "Test Site", ButtonKind::Standard, data.hovered == Some(HitId::TestDomainRule), data.pressed == Some(HitId::TestDomainRule), false, dpi, f_small, pal);
                    data.hits.push((test_rc, HitId::TestDomainRule));

                    let rp_pages = ((data.state.recent_cache.len() + 1) / 2).max(1);
                    if rp_pages > 1 {
                        let next_rc = pt(test_rc.left - s(30, dpi), c2_y + s(7, dpi), s(24, dpi), s(24, dpi));
                        let prev_rc = pt(next_rc.left - s(28, dpi), c2_y + s(7, dpi), s(24, dpi), s(24, dpi));
                        draw_fluent_button(&mut cv, prev_rc, "<", ButtonKind::Standard, data.hovered == Some(HitId::RecentPrevPage), data.pressed == Some(HitId::RecentPrevPage), data.state.recent_page == 0, dpi, f_small, pal);
                        draw_fluent_button(&mut cv, next_rc, ">", ButtonKind::Standard, data.hovered == Some(HitId::RecentNextPage), data.pressed == Some(HitId::RecentNextPage), data.state.recent_page + 1 >= rp_pages, dpi, f_small, pal);
                        if data.state.recent_page > 0 { data.hits.push((prev_rc, HitId::RecentPrevPage)); }
                        if data.state.recent_page + 1 < rp_pages { data.hits.push((next_rc, HitId::RecentNextPage)); }
                    }

                    if data.state.recent_cache.is_empty() {
                        cv.text_line(
                            pt(c2_rc.left + s(14, dpi), c2_y + s(56, dpi), pane_w - s(28, dpi), s(20, dpi)),
                            "No live Smart Routing traffic yet (kept in memory only, never saved to disk).",
                            pal.text_muted,
                            f_small,
                            0,
                        );
                    } else {
                        let start = data.state.recent_page * 2;
                        for (slot, (idx, ev)) in data.state.recent_cache.iter().enumerate().skip(start).take(2).enumerate() {
                            let ry = c2_y + s(40, dpi) + (slot as i32) * s(32, dpi);
                            let pin_suffix = ev.target_vpn.as_deref().map(|t| format!(" ({t})")).unwrap_or_default();
                            let summary = format!("{}  ·  {} {}{pin_suffix}", ev.host, ev.proto, ev.plane.short_label());
                            cv.text_line(pt(c2_rc.left + s(14, dpi), ry, pane_w - s(204, dpi), s(26, dpi)), &summary, pal.text, f_small, 0);
                            for (p_idx, (plane, plbl, pw)) in [
                                (AdaptivePlane::Direct, "Direct", 52),
                                (AdaptivePlane::Warp, "WARP", 50),
                                (AdaptivePlane::Vpn, "VPN", 48),
                            ]
                            .into_iter()
                            .enumerate()
                            {
                                let px = c2_rc.right - s(174, dpi) + (p_idx as i32) * s(56, dpi);
                                let prc = pt(px, ry + s(2, dpi), s(pw, dpi), s(22, dpi));
                                let active_lane = ev.plane == plane;
                                let hid = HitId::RecentPin(idx, plane);
                                draw_fluent_button(&mut cv, prc, plbl, if active_lane { ButtonKind::Accent } else { ButtonKind::Standard }, data.hovered == Some(hid), data.pressed == Some(hid), false, dpi, f_small, pal);
                                data.hits.push((prc, hid));
                            }
                        }
                    }

                    // Card 3: Power Tools (Local Proxy, Rulelists, App Leak Lock)
                    let c3_y = c2_rc.bottom + s(12, dpi);
                    let c3_rc = pt(pane_x, c3_y, pane_w, s(120, dpi));
                    cv.round_box(c3_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);

                    let r0 = c3_y + s(8, dpi);
                    let proxy_desc = match active_adaptive_proxy_port() {
                        Some(p) => format!("Local HTTP + SOCKS5 proxy live on 127.0.0.1:{p}"),
                        None if data.state.adaptive.local_proxy_port >= 1024 => format!("Local HTTP + SOCKS5 proxy set to 127.0.0.1:{}", data.state.adaptive.local_proxy_port),
                        None => "Local HTTP + SOCKS5 proxy (auto port when active)".to_string(),
                    };
                    cv.text_line(pt(c3_rc.left + s(14, dpi), r0, pane_w - s(270, dpi), s(26, dpi)), &proxy_desc, pal.text, f_small, 0);
                    let copy_rc = pt(c3_rc.right - s(124, dpi), r0 + s(1, dpi), s(112, dpi), s(24, dpi));
                    draw_fluent_button(&mut cv, copy_rc, "Copy Proxy URL", ButtonKind::Accent, data.hovered == Some(HitId::CopyProxyEnv), data.pressed == Some(HitId::CopyProxyEnv), false, dpi, f_small, pal);
                    data.hits.push((copy_rc, HitId::CopyProxyEnv));
                    let port_lbl = if data.state.adaptive.local_proxy_port >= 1024 {
                        format!("Port: :{}", data.state.adaptive.local_proxy_port)
                    } else {
                        "Port: Auto".to_string()
                    };
                    let port_rc = pt(copy_rc.left - s(96, dpi), r0 + s(1, dpi), s(90, dpi), s(24, dpi));
                    draw_fluent_button(&mut cv, port_rc, &port_lbl, ButtonKind::Standard, data.hovered == Some(HitId::ToggleFixedProxyPort), data.pressed == Some(HitId::ToggleFixedProxyPort), false, dpi, f_small, pal);
                    data.hits.push((port_rc, HitId::ToggleFixedProxyPort));
                    draw_info_after(&mut cv, data, c3_rc.left + s(14, dpi), &proxy_desc, f_small, r0 + s(13, dpi), port_rc.left - s(6, dpi), InfoTopic::LocalProxy, dpi, pal);

                    cv.fill_rect(pt(c3_rc.left + 1, c3_y + s(40, dpi), pane_w - 2, 1), pal.divider);
                    let r1 = c3_y + s(47, dpi);
                    cv.text_line(pt(c3_rc.left + s(14, dpi), r1, pane_w - s(204, dpi), s(26, dpi)), "Share or back up custom site rules as plain text (.txt)", pal.text_sec, f_small, 0);
                    let exp_rc = pt(c3_rc.right - s(92, dpi), r1 + s(1, dpi), s(80, dpi), s(24, dpi));
                    draw_fluent_button(&mut cv, exp_rc, "Export .txt", ButtonKind::Standard, data.hovered == Some(HitId::ExportRulelist), data.pressed == Some(HitId::ExportRulelist), false, dpi, f_small, pal);
                    data.hits.push((exp_rc, HitId::ExportRulelist));
                    let imp_rc = pt(exp_rc.left - s(88, dpi), r1 + s(1, dpi), s(80, dpi), s(24, dpi));
                    draw_fluent_button(&mut cv, imp_rc, "Import .txt", ButtonKind::Standard, data.hovered == Some(HitId::ImportRulelist), data.pressed == Some(HitId::ImportRulelist), false, dpi, f_small, pal);
                    data.hits.push((imp_rc, HitId::ImportRulelist));

                    cv.fill_rect(pt(c3_rc.left + 1, c3_y + s(80, dpi), pane_w - 2, 1), pal.divider);
                    let r2 = c3_y + s(87, dpi);
                    let lock_n = data.state.adaptive.locked_apps.len();
                    let lock_desc = if lock_n == 0 {
                        "App filter: lock desktop apps to VPN/WARP (0 apps locked)".to_string()
                    } else {
                        let first = std::path::Path::new(&data.state.adaptive.locked_apps[0])
                            .file_name().and_then(|s| s.to_str()).unwrap_or(&data.state.adaptive.locked_apps[0]);
                        format!("App filter: {lock_n} app(s) locked to VPN/WARP (e.g. {first})")
                    };
                    cv.text_line(pt(c3_rc.left + s(14, dpi), r2, pane_w - s(146, dpi), s(26, dpi)), &lock_desc, pal.text_sec, f_small, 0);
                    let manage_rc = pt(c3_rc.right - s(124, dpi), r2 + s(1, dpi), s(112, dpi), s(24, dpi));
                    draw_fluent_button(&mut cv, manage_rc, "Manage Apps →", ButtonKind::Standard, data.hovered == Some(HitId::SmartAppsView), data.pressed == Some(HitId::SmartAppsView), false, dpi, f_small, pal);
                    data.hits.push((manage_rc, HitId::SmartAppsView));
                }
            }
        }
        WizardStep::Configure => {
            cv.text_line(
                pt(pane_x, top_y, pane_w, s(28, dpi)),
                "VPN Servers",
                pal.text,
                f_page_title,
                0,
            );
            cv.text_line(
                pt(pane_x, top_y + s(32, dpi), pane_w, s(18, dpi)),
                "Import WireGuard (.conf/.wg), OpenVPN (.ovpn), AmneziaWG, or .zip bundles.",
                pal.text_sec,
                f_body,
                0,
            );

            // Drop/Import Card
            let card_imp_y = top_y + s(58, dpi);
            let card_imp = pt(pane_x, card_imp_y, pane_w, s(126, dpi));
            cv.round_box(card_imp, r_card, pal.card, pal.stroke, 1.0, card_sheen);

            cv.text_line(
                pt(card_imp.left + s(14, dpi), card_imp_y + s(8, dpi), s(240, dpi), s(18, dpi)),
                "Add VPN profiles",
                pal.text,
                f_card,
                0,
            );
            let link_specs = [
                ("Proton", HitId::LinkProton, s(44, dpi)),
                ("Mullvad", HitId::LinkMullvad, s(50, dpi)),
                ("IVPN", HitId::LinkIvpn, s(34, dpi)),
            ];
            let mut lx = card_imp.right - s(14, dpi);
            for (lbl, lhit, lw) in link_specs.iter().rev() {
                lx -= *lw;
                let lrc = pt(lx, card_imp_y + s(8, dpi), *lw, s(18, dpi));
                cv.text_line(
                    lrc,
                    lbl,
                    if data.hovered == Some(*lhit) { pal.accent_hover } else { pal.accent },
                    f_small,
                    1,
                );
                data.hits.push((lrc, *lhit));
                lx -= s(6, dpi);
            }

            let drop_rc = pt(card_imp.left + s(14, dpi), card_imp_y + s(32, dpi), pane_w - s(28, dpi), s(56, dpi));
            let drop_hov = data.hovered == Some(HitId::DropBrowseConfs);
            cv.round_box(
                drop_rc,
                s(4, dpi) as f32,
                if data.pressed == Some(HitId::DropBrowseConfs) {
                    pal.card_pressed
                } else if drop_hov {
                    pal.card_hover
                } else {
                    pal.layer
                },
                if drop_hov { pal.accent } else { pal.stroke_strong },
                1.0,
                0.0,
            );
            let icon_col = if !data.state.staged_confs.is_empty() {
                pal.status_ok
            } else if drop_hov {
                pal.accent
            } else {
                pal.text_sec
            };
            draw_glyph(
                &mut cv,
                drop_rc.left + s(24, dpi),
                drop_rc.top + s(28, dpi),
                s(18, dpi),
                if data.state.staged_confs.is_empty() {
                    GlyphKind::Upload
                } else {
                    GlyphKind::Check
                },
                icon_col,
                dpi,
            );
            let drop_main = if !data.state.staged_confs.is_empty() {
                let names: Vec<String> = data
                    .state
                    .staged_confs
                    .iter()
                    .take(3)
                    .map(|p| p.file_name().unwrap_or_default().to_string_lossy().into_owned())
                    .collect();
                let extra = if data.state.staged_confs.len() > 3 {
                    format!(" +{} more", data.state.staged_confs.len() - 3)
                } else {
                    String::new()
                };
                format!("{} staged: {}{}", data.state.staged_confs.len(), names.join(", "), extra)
            } else {
                "Drop .conf / .wg / .ovpn / .zip here, or click to browse".to_string()
            };
            let drop_tx = drop_rc.left + s(44, dpi);
            let drop_tw = (drop_rc.right - drop_tx) - s(12, dpi);
            cv.text_line(
                pt(drop_tx, drop_rc.top + s(9, dpi), drop_tw, s(18, dpi)),
                &drop_main,
                if data.state.staged_confs.is_empty() { pal.text } else { pal.status_ok },
                f_body,
                0,
            );
            cv.text_line(
                pt(drop_tx, drop_rc.top + s(29, dpi), drop_tw, s(16, dpi)),
                "Checked for safety automatically · Stored securely on this PC",
                pal.text_muted,
                f_small,
                0,
            );
            data.hits.push((drop_rc, HitId::DropBrowseConfs));

            let opt_y = drop_rc.bottom + s(9, dpi);
            let mtu_sw = pt(card_imp.right - s(56, dpi), opt_y, s(40, dpi), s(20, dpi));
            draw_toggle_switch(
                &mut cv,
                mtu_sw,
                data.state.opt_mtu_1280,
                false,
                data.hovered == Some(HitId::ToggleMtu1280),
                data.pressed == Some(HitId::ToggleMtu1280),
                dpi,
                pal,
            );
            let mtu_limit = if data.state.staged_confs.is_empty() {
                pane_w - s(84, dpi)
            } else {
                let clr_rc = pt(mtu_sw.left - s(64, dpi), opt_y - s(2, dpi), s(54, dpi), s(24, dpi));
                draw_fluent_button(
                    &mut cv,
                    clr_rc,
                    "Clear",
                    ButtonKind::Subtle,
                    data.hovered == Some(HitId::ClearConfs),
                    data.pressed == Some(HitId::ClearConfs),
                    false,
                    dpi,
                    f_small,
                    pal,
                );
                data.hits.push((clr_rc, HitId::ClearConfs));
                pane_w - s(148, dpi)
            };
            let mtu_lbl = "Optimize packet size (MTU 1280) for Wi-Fi & hotspots";
            cv.text_line(
                pt(card_imp.left + s(14, dpi), opt_y, mtu_limit - s(22, dpi), s(20, dpi)),
                mtu_lbl,
                pal.text_sec,
                f_small,
                0,
            );
            data.hits.push((
                pt(card_imp.left + s(14, dpi), opt_y - s(3, dpi), mtu_limit + s(56, dpi), s(26, dpi)),
                HitId::ToggleMtu1280,
            ));
            // Push info button AFTER ToggleMtu1280 hit rect so clicking ⓘ opens popover
            draw_info_after(
                &mut cv,
                data,
                card_imp.left + s(14, dpi),
                mtu_lbl,
                f_small,
                opt_y + s(10, dpi),
                card_imp.left + s(14, dpi) + mtu_limit,
                InfoTopic::Mtu1280,
                dpi,
                pal,
            );

            // Installed Servers List Card
            let srv_y = card_imp.bottom + s(10, dpi);
            let srv_card_h = s(174, dpi);
            let srv_rc = pt(pane_x, srv_y, pane_w, srv_card_h);
            cv.round_box(srv_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);

            cv.text_line(
                pt(srv_rc.left + s(14, dpi), srv_y + s(9, dpi), s(260, dpi), s(18, dpi)),
                &format!("Saved VPN servers ({})", data.state.pool.len()),
                pal.text,
                f_card,
                0,
            );

            let total_pages = ((data.state.pool.len() + SRV_PAGE_SIZE - 1) / SRV_PAGE_SIZE).max(1);
            if total_pages > 1 {
                let page_txt = format!("Page {}/{}", data.state.srv_page + 1, total_pages);
                cv.text_line(
                    pt(srv_rc.right - s(140, dpi), srv_y + s(9, dpi), s(68, dpi), s(18, dpi)),
                    &page_txt,
                    pal.text_muted,
                    f_small,
                    2,
                );
                let prev_rc = pt(srv_rc.right - s(66, dpi), srv_y + s(6, dpi), s(24, dpi), s(22, dpi));
                let next_rc = pt(srv_rc.right - s(38, dpi), srv_y + s(6, dpi), s(24, dpi), s(22, dpi));
                draw_fluent_button(
                    &mut cv,
                    prev_rc,
                    "<",
                    ButtonKind::Standard,
                    data.hovered == Some(HitId::SrvPrevPage),
                    data.pressed == Some(HitId::SrvPrevPage),
                    data.state.srv_page == 0,
                    dpi,
                    f_small,
                    pal,
                );
                draw_fluent_button(
                    &mut cv,
                    next_rc,
                    ">",
                    ButtonKind::Standard,
                    data.hovered == Some(HitId::SrvNextPage),
                    data.pressed == Some(HitId::SrvNextPage),
                    data.state.srv_page + 1 >= total_pages,
                    dpi,
                    f_small,
                    pal,
                );
                if data.state.srv_page > 0 {
                    data.hits.push((prev_rc, HitId::SrvPrevPage));
                }
                if data.state.srv_page + 1 < total_pages {
                    data.hits.push((next_rc, HitId::SrvNextPage));
                }
            }

            if data.state.pool.is_empty() {
                cv.text_line(
                    pt(srv_rc.left + s(14, dpi), srv_y + s(74, dpi), pane_w - s(28, dpi), s(20, dpi)),
                    "No servers installed yet. Drop configs above and click Apply.",
                    pal.text_muted,
                    f_body,
                    1,
                );
            } else {
                let snap = crate::snapshot_for_flyout();
                let start = data.state.srv_page * SRV_PAGE_SIZE;
                let row_h = s(44, dpi);
                let row_y0 = srv_y + s(34, dpi);
                for (slot, (idx, srv)) in data
                    .state
                    .pool
                    .iter()
                    .enumerate()
                    .skip(start)
                    .take(SRV_PAGE_SIZE)
                    .enumerate()
                {
                    let ry = row_y0 + (slot as i32) * row_h;
                    if slot > 0 {
                        cv.fill_rect(pt(srv_rc.left + s(12, dpi), ry, pane_w - s(24, dpi), 1), pal.divider);
                    }
                    let svc_ok = query_state(&srv.service_name) != SvcState::Missing;
                    let dot_c = if svc_ok { pal.status_ok } else { pal.status_warn };
                    draw_status_dot(&mut cv, srv_rc.left + s(20, dpi), ry + row_h / 2, s(6, dpi), dot_c);

                    let rtt_txt = match data.state.pool_rtts.get(&srv.id).copied().flatten() {
                        Some(ms) => format!(" · {ms} ms"),
                        None if data.state.pool_rtts.contains_key(&srv.id) => " · timeout".to_string(),
                        None => String::new(),
                    };
                    let title = format!("{} [{}]{}", srv.label, srv.engine.short_tag(), rtt_txt);
                    cv.text_line(
                        pt(srv_rc.left + s(32, dpi), ry + s(5, dpi), pane_w - s(248, dpi), s(18, dpi)),
                        &title,
                        pal.text,
                        f_body,
                        0,
                    );
                    cv.text_line(
                        pt(srv_rc.left + s(32, dpi), ry + s(23, dpi), pane_w - s(248, dpi), s(16, dpi)),
                        &format!(
                            "{} · {}:{}",
                            srv.country,
                            srv.endpoint_ip,
                            srv.endpoint_port
                        ),
                        pal.text_muted,
                        f_small,
                        0,
                    );

                    let conn_rc = pt(srv_rc.right - s(208, dpi), ry + s(9, dpi), s(70, dpi), s(26, dpi));
                    let test_rc = pt(srv_rc.right - s(132, dpi), ry + s(9, dpi), s(52, dpi), s(26, dpi));
                    let rem_rc = pt(srv_rc.right - s(74, dpi), ry + s(9, dpi), s(60, dpi), s(26, dpi));
                    let is_active_srv = snap.active_mode == Mode::Vpn
                        && snap.active_vpn_id.as_deref() == Some(srv.id.as_str());
                    if is_active_srv {
                        cv.round_box(conn_rc, s(4, dpi) as f32, pal.card_active, pal.status_ok, 1.0, 0.0);
                        draw_status_dot(&mut cv, conn_rc.left + s(13, dpi), conn_rc.top + s(13, dpi), s(6, dpi), pal.status_ok);
                        cv.text_line(
                            pt(conn_rc.left + s(21, dpi), conn_rc.top, s(45, dpi), s(26, dpi)),
                            "Active",
                            pal.status_ok,
                            f_small,
                            0,
                        );
                    } else {
                        draw_fluent_button(
                            &mut cv,
                            conn_rc,
                            "Connect",
                            ButtonKind::Accent,
                            data.hovered == Some(HitId::SrvConnect(idx)),
                            data.pressed == Some(HitId::SrvConnect(idx)),
                            !svc_ok,
                            dpi,
                            f_small,
                            pal,
                        );
                    }
                    draw_fluent_button(
                        &mut cv,
                        test_rc,
                        "Ping",
                        ButtonKind::Standard,
                        data.hovered == Some(HitId::SrvTest(idx)),
                        data.pressed == Some(HitId::SrvTest(idx)),
                        false,
                        dpi,
                        f_small,
                        pal,
                    );
                    draw_fluent_button(
                        &mut cv,
                        rem_rc,
                        "Remove",
                        ButtonKind::Subtle,
                        data.hovered == Some(HitId::SrvRemove(idx)),
                        data.pressed == Some(HitId::SrvRemove(idx)),
                        false,
                        dpi,
                        f_small,
                        pal,
                    );
                    if svc_ok && !is_active_srv {
                        data.hits.push((conn_rc, HitId::SrvConnect(idx)));
                    }
                    data.hits.push((test_rc, HitId::SrvTest(idx)));
                    data.hits.push((rem_rc, HitId::SrvRemove(idx)));
                }
            }

            if data.state.is_first_run {
                if let Some((ref msg, is_err)) = data.state.status_banner {
                    cv.text_line(
                        pt(pane_x, srv_rc.bottom + s(8, dpi), pane_w, s(18, dpi)),
                        msg,
                        if is_err { pal.status_warn } else { pal.status_ok },
                        f_small,
                        0,
                    );
                }
            }
        }
        WizardStep::Rules => {
            cv.text_line(
                pt(pane_x, top_y, pane_w, s(28, dpi)),
                "Protection",
                pal.text,
                f_page_title,
                0,
            );
            cv.text_line(
                pt(pane_x, top_y + s(32, dpi), pane_w, s(18, dpi)),
                "Startup, appearance, Wi-Fi auto-protection, and leak prevention.",
                pal.text_sec,
                f_body,
                0,
            );

            let cy0 = top_y + s(58, dpi);
            let row_h = s(36, dpi);
            let card_r = pt(pane_x, cy0, pane_w, row_h * 7);
            cv.round_box(card_r, r_card, pal.card, pal.stroke, 1.0, card_sheen);

            let startup_lbl = match data.state.opt_startup_mode {
                StartupMode::Normal => "Normal Internet",
                StartupMode::Warp => "Cloudflare WARP",
                StartupMode::Vpn => "VPN",
                StartupMode::Adaptive => "Smart Routing",
                StartupMode::Last => "Last Used",
            };
            let theme_lbl = match data.state.theme_mode {
                ThemeMode::System => "Follow Windows",
                ThemeMode::Dark => "Dark",
                ThemeMode::Light => "Light",
            };
            let target_lbl = if data.state.opt_wifi_target == Mode::Vpn {
                "VPN"
            } else {
                "Cloudflare WARP"
            };

            for i in 1..7 {
                cv.fill_rect(
                    pt(card_r.left + 1, cy0 + (i as i32) * row_h, pane_w - 2, 1),
                    pal.divider,
                );
            }

            let toggles = [
                (0, "Start LARP with Windows", data.state.opt_autostart, HitId::ToggleAutostart),
                (3, "Keyboard shortcut (Ctrl+Alt+Shift+V)", data.state.opt_hotkey, HitId::ToggleHotkey),
                (
                    4,
                    "Double-click .ovpn / .wg / .conf files to import",
                    data.state.file_assoc_enabled,
                    HitId::ToggleFileAssoc,
                ),
                (
                    5,
                    if data.state.killswitch_installed {
                        "Internet Kill Switch (blocks leaks if VPN drops)"
                    } else {
                        "Internet Kill Switch (admin approval once)"
                    },
                    data.state.opt_kill_switch,
                    HitId::ToggleKillSwitch,
                ),
            ];

            for (row_idx, lbl, on, hid) in toggles {
                let ry = cy0 + (row_idx as i32) * row_h;
                cv.text_line(
                    pt(card_r.left + s(14, dpi), ry, pane_w - s(78, dpi), row_h),
                    lbl,
                    pal.text,
                    f_body,
                    0,
                );
                draw_toggle_switch(
                    &mut cv,
                    pt(card_r.right - s(54, dpi), ry + s(8, dpi), s(40, dpi), s(20, dpi)),
                    on,
                    false,
                    data.hovered == Some(hid),
                    data.pressed == Some(hid),
                    dpi,
                    pal,
                );
                data.hits.push((pt(card_r.left, ry, pane_w, row_h), hid));
                if hid == HitId::ToggleKillSwitch {
                    draw_info_after(
                        &mut cv,
                        data,
                        card_r.left + s(14, dpi),
                        lbl,
                        f_body,
                        ry + row_h / 2,
                        card_r.right - s(64, dpi),
                        InfoTopic::KillSwitch,
                        dpi,
                        pal,
                    );
                }
            }

            // Row 1: Startup mode dropdown
            let r1y = cy0 + row_h;
            cv.text_line(pt(card_r.left + s(14, dpi), r1y, pane_w - s(168, dpi), row_h), "Startup mode", pal.text, f_body, 0);
            let sm_rc = pt(card_r.right - s(154, dpi), r1y + s(5, dpi), s(140, dpi), s(26, dpi));
            draw_fluent_dropdown(&mut cv, sm_rc, startup_lbl, None, data.hovered == Some(HitId::CycleStartupMode), data.pressed == Some(HitId::CycleStartupMode), false, dpi, f_small, pal);
            data.hits.push((sm_rc, HitId::CycleStartupMode));

            // Row 2: Live Appearance dropdown
            let r2y = cy0 + 2 * row_h;
            cv.text_line(pt(card_r.left + s(14, dpi), r2y, pane_w - s(168, dpi), row_h), "Appearance", pal.text, f_body, 0);
            let th_rc = pt(card_r.right - s(154, dpi), r2y + s(5, dpi), s(140, dpi), s(26, dpi));
            draw_fluent_dropdown(&mut cv, th_rc, theme_lbl, None, data.hovered == Some(HitId::CycleTheme), data.pressed == Some(HitId::CycleTheme), false, dpi, f_small, pal);
            data.hits.push((th_rc, HitId::CycleTheme));

            // Row 6: Wi-Fi Auto-Protect + Target dropdown
            let r6y = cy0 + 6 * row_h;
            cv.text_line(pt(card_r.left + s(14, dpi), r6y, pane_w - s(212, dpi), row_h), "Auto-protect untrusted Wi-Fi", pal.text, f_body, 0);
            let wt_rc = pt(card_r.right - s(196, dpi), r6y + s(5, dpi), s(130, dpi), s(26, dpi));
            let wt_dot = if data.state.opt_wifi_target == Mode::Vpn {
                Some(pal.status_ok)
            } else {
                Some(pal.status_warp)
            };
            draw_fluent_dropdown(&mut cv, wt_rc, target_lbl, wt_dot, data.hovered == Some(HitId::CycleWifiTarget), data.pressed == Some(HitId::CycleWifiTarget), false, dpi, f_small, pal);
            data.hits.push((wt_rc, HitId::CycleWifiTarget));
            let wp_sw = pt(card_r.right - s(54, dpi), r6y + s(8, dpi), s(40, dpi), s(20, dpi));
            draw_toggle_switch(&mut cv, wp_sw, data.state.opt_wifi_autoprotect, false, data.hovered == Some(HitId::ToggleWifiProtect), data.pressed == Some(HitId::ToggleWifiProtect), dpi, pal);
            data.hits.push((pt(wp_sw.left - s(6, dpi), r6y, s(56, dpi), row_h), HitId::ToggleWifiProtect));
            draw_info_after(
                &mut cv,
                data,
                card_r.left + s(14, dpi),
                "Auto-protect untrusted Wi-Fi",
                f_body,
                r6y + row_h / 2,
                wt_rc.left - s(8, dpi),
                InfoTopic::WifiProtect,
                dpi,
                pal,
            );

            // Trusted Wi-Fi SSIDs card
            let ssid_y = card_r.bottom + s(10, dpi);
            let ssid_h = s(100, dpi);
            let ssid_rc = pt(pane_x, ssid_y, pane_w, ssid_h);
            cv.round_box(ssid_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);
            cv.text_line(
                pt(ssid_rc.left + s(14, dpi), ssid_y + s(8, dpi), s(260, dpi), s(18, dpi)),
                &format!("Trusted Wi-Fi networks ({})", data.state.trusted_ssids.len()),
                pal.text,
                f_card,
                0,
            );
            let trust_rc = pt(ssid_rc.right - s(146, dpi), ssid_y + s(5, dpi), s(134, dpi), s(24, dpi));
            draw_fluent_button(&mut cv, trust_rc, "+ Trust Current Wi-Fi", ButtonKind::Standard, data.hovered == Some(HitId::TrustCurrentWifi), data.pressed == Some(HitId::TrustCurrentWifi), false, dpi, f_small, pal);
            data.hits.push((trust_rc, HitId::TrustCurrentWifi));

            if data.state.trusted_ssids.is_empty() {
                cv.text_line(
                    pt(ssid_rc.left + s(14, dpi), ssid_y + s(48, dpi), pane_w - s(28, dpi), s(20, dpi)),
                    "No trusted Wi-Fi networks yet — click + Trust Current Wi-Fi on your home network.",
                    pal.text_muted,
                    f_small,
                    0,
                );
            } else {
                let sp_pages = ((data.state.trusted_ssids.len() + 1) / 2).max(1);
                if sp_pages > 1 {
                    let prev_rc = pt(trust_rc.left - s(58, dpi), ssid_y + s(7, dpi), s(24, dpi), s(20, dpi));
                    let next_rc = pt(trust_rc.left - s(30, dpi), ssid_y + s(7, dpi), s(24, dpi), s(20, dpi));
                    draw_fluent_button(&mut cv, prev_rc, "<", ButtonKind::Standard, data.hovered == Some(HitId::SsidPrevPage), data.pressed == Some(HitId::SsidPrevPage), data.state.ssid_page == 0, dpi, f_small, pal);
                    draw_fluent_button(&mut cv, next_rc, ">", ButtonKind::Standard, data.hovered == Some(HitId::SsidNextPage), data.pressed == Some(HitId::SsidNextPage), data.state.ssid_page + 1 >= sp_pages, dpi, f_small, pal);
                    if data.state.ssid_page > 0 { data.hits.push((prev_rc, HitId::SsidPrevPage)); }
                    if data.state.ssid_page + 1 < sp_pages { data.hits.push((next_rc, HitId::SsidNextPage)); }
                }
                let start = data.state.ssid_page * 2;
                for (slot, (idx, name)) in data.state.trusted_ssids.iter().enumerate().skip(start).take(2).enumerate() {
                    let ry = ssid_y + s(34, dpi) + (slot as i32) * s(30, dpi);
                    cv.text_line(pt(ssid_rc.left + s(16, dpi), ry, pane_w - s(104, dpi), s(26, dpi)), name, pal.text, f_body, 0);
                    let r_rc = pt(ssid_rc.right - s(76, dpi), ry + s(2, dpi), s(62, dpi), s(22, dpi));
                    draw_fluent_button(&mut cv, r_rc, "Remove", ButtonKind::Subtle, data.hovered == Some(HitId::SsidRemove(idx)), data.pressed == Some(HitId::SsidRemove(idx)), false, dpi, f_small, pal);
                    data.hits.push((r_rc, HitId::SsidRemove(idx)));
                }
            }
        }
    }

    // --- Bottom Action Bar ---
    let foot_y = ch - foot_h;
    cv.fill_rect(pt(rail_w + 1, foot_y, cw - rail_w - 1, foot_h), pal.layer);
    cv.fill_rect(pt(rail_w + 1, foot_y, cw - rail_w - 1, 1), pal.divider);

    let btn_h = s(32, dpi);
    let btn_y = foot_y + (foot_h - btn_h) / 2;
    let prim_w = s(124, dpi);
    let sec_w = s(84, dpi);

    let prim_rc = pt(cw - pad_x - prim_w, btn_y, prim_w, btn_h);
    if data.state.is_first_run {
    let prim_lbl = match data.state.step {
        WizardStep::Engines | WizardStep::Adaptive | WizardStep::Overview => "Next",
        WizardStep::Configure => {
            if !data.state.staged_confs.is_empty() {
                "Import (1 UAC)"
            } else {
                "Next"
            }
        }
        WizardStep::Rules => "Finish",
    };
    draw_fluent_button(
        &mut cv,
        prim_rc,
        prim_lbl,
        ButtonKind::Accent,
        data.hovered == Some(HitId::BtnPrimary),
        data.pressed == Some(HitId::BtnPrimary),
        false,
        dpi,
        f_card,
        pal,
    );
    data.hits.push((prim_rc, HitId::BtnPrimary));

    match data.state.step {
        WizardStep::Engines => {
            let skip_rc = pt(pane_x, btn_y, s(72, dpi), btn_h);
            draw_fluent_button(
                &mut cv,
                skip_rc,
                "Skip",
                ButtonKind::Subtle,
                data.hovered == Some(HitId::BtnSkip),
                data.pressed == Some(HitId::BtnSkip),
                false,
                dpi,
                f_body,
                pal,
            );
            data.hits.push((skip_rc, HitId::BtnSkip));

            let ref_rc = pt(prim_rc.left - s(8, dpi) - sec_w, btn_y, sec_w, btn_h);
            draw_fluent_button(
                &mut cv,
                ref_rc,
                "Refresh",
                ButtonKind::Standard,
                data.hovered == Some(HitId::BtnRefresh),
                data.pressed == Some(HitId::BtnRefresh),
                false,
                dpi,
                f_body,
                pal,
            );
            data.hits.push((ref_rc, HitId::BtnRefresh));
        }
        WizardStep::Overview | WizardStep::Adaptive | WizardStep::Configure | WizardStep::Rules => {
            let back_rc = pt(pane_x, btn_y, sec_w, btn_h);
            draw_fluent_button(
                &mut cv,
                back_rc,
                "Back",
                ButtonKind::Standard,
                data.hovered == Some(HitId::BtnBack),
                data.pressed == Some(HitId::BtnBack),
                false,
                dpi,
                f_body,
                pal,
            );
            data.hits.push((back_rc, HitId::BtnBack));
        }
    }
    } else {
        let close_rc = pt(cw - pad_x - prim_w, btn_y, prim_w, btn_h);
        draw_fluent_button(&mut cv, close_rc, "Done", ButtonKind::Accent,
            data.hovered == Some(HitId::BtnClose), data.pressed == Some(HitId::BtnClose), false, dpi, f_card, pal);
        data.hits.push((close_rc, HitId::BtnClose));
        let refresh_rc = pt(close_rc.left - s(8, dpi) - sec_w, btn_y, sec_w, btn_h);
        draw_fluent_button(&mut cv, refresh_rc, "Refresh", ButtonKind::Standard,
            data.hovered == Some(HitId::BtnRefresh), data.pressed == Some(HitId::BtnRefresh), false, dpi, f_body, pal);
        data.hits.push((refresh_rc, HitId::BtnRefresh));
        let mut leftmost_btn_x = refresh_rc.left;
        if data.state.step == WizardStep::Configure && !data.state.staged_confs.is_empty() {
            let import_rc = pt(refresh_rc.left - s(8, dpi) - s(116, dpi), btn_y, s(116, dpi), btn_h);
            draw_fluent_button(&mut cv, import_rc, "Import (1 UAC)", ButtonKind::Accent,
                data.hovered == Some(HitId::BtnImport), data.pressed == Some(HitId::BtnImport), false, dpi, f_small, pal);
            data.hits.push((import_rc, HitId::BtnImport));
            leftmost_btn_x = import_rc.left;
        }
        if let Some((message, is_error)) = &data.state.status_banner {
            let status_color = if *is_error { pal.status_warn } else { pal.status_ok };
            let msg_w = (leftmost_btn_x - pane_x - s(12, dpi)).max(s(40, dpi));
            cv.text_line(pt(pane_x, btn_y, msg_w, btn_h), message, status_color, f_small, 0);
        }
    }

    if let Some((topic, anchor)) = data.active_info {
        draw_info_popover(&mut cv, client, data, topic, anchor, dpi, pal, f_card, f_body, f_small);
    }

    cv.present_and_drop(hdc);
    let _ = DeleteObject(f_brand);
    let _ = DeleteObject(f_page_title);
    let _ = DeleteObject(f_card);
    let _ = DeleteObject(f_nav);
    let _ = DeleteObject(f_body);
    let _ = DeleteObject(f_small);
    let _ = EndPaint(hwnd, &ps);
}

fn finish_wizard_and_notify(hwnd: HWND, data: &WizardWindowData) {
    let mut cfg = AppConfig::load();
    cfg.setup_completed = true;
    cfg.wifi_autoprotect = data.state.opt_wifi_autoprotect;
    cfg.save();
    if data.notify_hwnd_raw != 0 {
        unsafe {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                data.notify_msg,
                WPARAM(0),
                LPARAM(0),
            );
        }
    }
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
}

fn notify_host_reload(data: &WizardWindowData) {
    if data.notify_hwnd_raw != 0 {
        unsafe {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                data.notify_msg,
                WPARAM(0),
                LPARAM(0),
            );
        }
    }
}

unsafe fn trigger_staged_import(hwnd: HWND, data: &mut WizardWindowData) {
    let (has_wg_like, has_ovpn) = staged_files_engine_requirements(&data.state.staged_confs);
    if has_wg_like
        && !data.state.wg_dll_bundled
        && !data.state.wg_installed
        && !data.state.awg_installed
    {
        data.state.status_banner = Some((
            "WireGuard engine missing — install WireGuard or AmneziaWG in Engines.".to_string(),
            true,
        ));
        return;
    }
    if has_ovpn && !data.state.ovpn_installed {
        data.state.status_banner = Some((
            "Install Headless OpenVPN 2.7 (DCO) in Engines before importing .ovpn files.".to_string(),
            true,
        ));
        return;
    }

    let mut auth_tmp: Option<PathBuf> = None;
    if staged_files_need_ovpn_auth(&data.state.staged_confs) {
        let hint = data
            .state
            .staged_confs
            .first()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "OpenVPN profile".to_string());
        let Some((u, p)) = prompt_ovpn_credentials(hwnd, &hint) else {
            data.state.status_banner = Some((
                "OpenVPN import cancelled (credentials required).".to_string(),
                true,
            ));
            return;
        };
        let tmp = std::env::temp_dir().join(format!("larp_ovpn_auth_{}.tmp", std::process::id()));
        if std::fs::write(&tmp, format!("{u}\n{p}\n")).is_err() {
            data.state.status_banner =
                Some(("Failed creating temporary auth file.".to_string(), true));
            return;
        }
        auth_tmp = Some(tmp);
    }

    let sid = match current_user_sid() {
        Ok(s) => s,
        Err(e) => {
            data.state.status_banner = Some((e, true));
            return;
        }
    };
    let pool_str = vpn_pool_path().to_string_lossy().into_owned();
    let auth_str = auth_tmp.as_ref().map(|p| p.to_string_lossy().into_owned());
    if let Some(args) = data
        .state
        .build_batch_cli_args(&sid, &pool_str, auth_str.as_deref())
    {
        data.pool_count_before_apply = data.state.existing_pool_count;
        data.pool_mtime_before_apply = pool_file_mtime();
        match launch_elevated_self(hwnd, &args) {
            Ok(()) => {
                log_line("Manager launched single-UAC import");
                data.state.status_banner = Some((
                    "Importing profiles cleanly (services stay stopped until used)...".to_string(),
                    false,
                ));
                data.step_hint_ticks = 0;
                let _ = SetTimer(hwnd, ID_TIMER_STEP_HINT, 800, None);
            }
            Err(_) => {
                if let Some(ref p) = auth_tmp {
                    let _ = std::fs::remove_file(p);
                }
                data.state.status_banner = Some((
                    "UAC cancelled — click Import (1 UAC) to retry.".to_string(),
                    true,
                ));
            }
        }
    }
}

fn vpn_lane_configured(pool: &[VpnServer]) -> bool {
    crate::selected_adaptive_vpn(pool, &AppConfig::load().vpn_selection).is_some()
}

fn save_adaptive_edit(data: &mut WizardWindowData, next: AdaptiveConfig) -> bool {
    let previous = &data.state.adaptive;
    let unavailable = if next.adds_lane_assignments(previous, AdaptivePlane::Vpn)
        && !vpn_lane_configured(&load_vpn_pool())
    {
        Some("Set up a native VPN profile first.")
    } else if next.adds_lane_assignments(previous, AdaptivePlane::Warp)
        && !is_native_warp_provisioned()
    {
        Some("Set up native WARP first.")
    } else {
        None
    };
    if let Some(message) = unavailable {
        data.state.status_banner = Some((message.into(), true));
        return false;
    }
    if let Err(error) = next.save() {
        crate::config::log_line(&format!("Could not save Adaptive rules: {error}"));
        data.state.status_banner = Some(("Could not save Adaptive rules.".into(), true));
        return false;
    }
    data.state.adaptive = next;
    data.state.status_banner = None;
    notify_host_reload(data);
    true
}

unsafe fn handle_hit(hwnd: HWND, data: &mut WizardWindowData, hit: HitId, hit_rect: RECT) {
    match hit {
        HitId::ShowInfo(topic) => {
            if data.active_info.map(|(t, _)| t) == Some(topic) {
                data.active_info = None;
            } else {
                data.active_info = Some((topic, hit_rect));
            }
            return;
        }
        HitId::DismissInfo => {
            data.active_info = None;
            return;
        }
        HitId::InfoCardBody => {
            return;
        }
        HitId::StepOverview => {
            data.active_info = None;
            data.state.step = WizardStep::Overview;
            data.state.status_banner = None;
        }
        HitId::Step1 => {
            data.active_info = None;
            data.state.step = WizardStep::Engines;
            data.state.status_banner = None;
        }
        HitId::StepAdaptive => {
            data.active_info = None;
            data.state.step = WizardStep::Adaptive;
            data.state.status_banner = None;
        }
        HitId::Step2 => {
            data.active_info = None;
            data.state.step = WizardStep::Configure;
            data.state.status_banner = None;
        }
        HitId::Step3 => {
            data.active_info = None;
            data.state.step = WizardStep::Rules;
            data.state.status_banner = None;
        }
        HitId::ModeSwitch(mode) => {
            let cmd = match mode {
                Mode::Normal => crate::ID_MODE_NORMAL,
                Mode::Warp => crate::ID_MODE_WARP,
                Mode::Vpn => crate::ID_MODE_VPN,
                Mode::Adaptive => crate::ID_MODE_ADAPTIVE,
            };
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(cmd),
                LPARAM(0),
            );
            data.state.status_banner = Some((format!("Switching to {}…", mode.label()), false));
        }
        HitId::OverviewVerify => {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(crate::ID_VERIFY_NOW),
                LPARAM(0),
            );
            data.state.status_banner = Some(("Checking connection status…".into(), false));
        }
        HitId::OverviewPause15 => {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(crate::ID_PAUSE_15),
                LPARAM(0),
            );
        }
        HitId::OverviewResume => {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(crate::ID_RESUME_PAUSE),
                LPARAM(0),
            );
        }
        HitId::OverviewNextServer => {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(crate::ID_NEXT_VPN_SERVER),
                LPARAM(0),
            );
        }
        HitId::OverviewCopyIp => {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(crate::ID_COPY_IP),
                LPARAM(0),
            );
            data.state.status_banner = Some(("Public IP copied to clipboard.".into(), false));
        }
        HitId::SmartSimpleView => {
            data.active_info = None;
            data.state.smart_view = SmartRoutingView::Simple;
        }
        HitId::SmartAppsView => {
            data.active_info = None;
            data.state.smart_view = SmartRoutingView::Apps;
            if !data.state.apps_loaded {
                data.state.installed_apps = discover_installed_apps();
                data.state.apps_loaded = true;
            }
        }
        HitId::SmartAdvancedView => {
            data.active_info = None;
            data.state.smart_view = SmartRoutingView::Advanced;
            data.state.recent_cache = snapshot_recent_adaptive_routes();
            let pages = data.state.recent_cache.len().div_ceil(2);
            data.state.recent_page = data.state.recent_page.min(pages.saturating_sub(1));
        }
        HitId::ProvisionWarp
        | HitId::RescanWarp
        | HitId::RenewWarp
        | HitId::UpgradeNativePool
        | HitId::InstallOvpn
        | HitId::OptimizeOvpn
        | HitId::InstallAwg
        | HitId::OptimizeAwg
        | HitId::InstallSingBox
        | HitId::SyncServiceHost => {
            if data.native_setup.is_some() { return; }
            let needs_sid = matches!(
                hit,
                HitId::ProvisionWarp
                    | HitId::RenewWarp
                    | HitId::UpgradeNativePool
                    | HitId::InstallSingBox
            );
            let sid = if needs_sid {
                match current_user_sid() {
                    Ok(s) => s,
                    Err(_) => {
                        data.state.status_banner = Some(("Could not identify your Windows account.".into(), true));
                        return;
                    }
                }
            } else {
                String::new()
            };
            let (args, progress) = match hit {
                HitId::ProvisionWarp => (format!("--provision-warp --user-sid {sid}"), "Setting up Native WARP…"),
                HitId::RescanWarp => ("--rescan-warp".to_owned(), "Scanning & verifying WARP edges…"),
                HitId::RenewWarp => (format!("--renew-native-warp --user-sid {sid}"), "Renewing Native WARP enrollment…"),
                HitId::InstallOvpn => ("--install-ovpn-headless".to_owned(), "Downloading & installing Headless OpenVPN 2.7 DCO (1 UAC)…"),
                HitId::OptimizeOvpn => ("--optimize-ovpn".to_owned(), "Stripping OpenVPN GUI & idle services…"),
                HitId::InstallAwg => ("--install-awg-headless".to_owned(), "Downloading & installing Headless AmneziaWG 3.1 (1 UAC)…"),
                HitId::OptimizeAwg => ("--optimize-awg".to_owned(), "Removing AmneziaWGManager idle service…"),
                HitId::InstallSingBox => {
                    let pool = quote_win_arg(&vpn_pool_path().to_string_lossy());
                    let rules = quote_win_arg(&adaptive_rules_path().to_string_lossy());
                    (
                        format!("--install-singbox --user-sid {sid} --pool-path {pool} --rules-path {rules}"),
                        "Downloading & installing headless sing-box TUN engine (1 UAC)…",
                    )
                }
                HitId::SyncServiceHost => {
                    let pool = quote_win_arg(&vpn_pool_path().to_string_lossy());
                    (format!("--sync-service-host --pool-path {pool}"), "Updating LARP service host binary (1 UAC)…")
                }
                _ => {
                    let pool = quote_win_arg(&vpn_pool_path().to_string_lossy());
                    (format!("--upgrade-native-pool --user-sid {sid} --pool-path {pool}"), "Upgrading WireGuard profiles…")
                }
            };
            match launch_tracked_setup(hwnd, &args) {
                Ok(process) => {
                    if matches!(
                        hit,
                        HitId::RescanWarp
                            | HitId::ProvisionWarp
                            | HitId::RenewWarp
                            | HitId::SyncServiceHost
                    ) {
                        crate::set_maintenance_active(true);
                    }
                    data.native_setup = Some((process, hit));
                    data.state.status_banner = Some((progress.into(), false));
                    data.wiz_refresh_ticks = 0;
                    let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 750, None);
                }
                Err(error) => data.state.status_banner = Some((format!("Setup did not start. {error}"), true)),
            }
        }
        HitId::CycleWarpTransport => {
            let choices = [
                ("Auto (Fastest)", true),
                ("WireGuard", true),
                ("HTTPS (:443)", true),
                ("Official App", true),
            ];
            let cur = match data.state.warp_transport {
                WarpTransport::Auto => 0,
                WarpTransport::KernelWg => 1,
                WarpTransport::Masque443 => 2,
                WarpTransport::OfficialSvc => 3,
            };
            if let Some(pick) = show_selection_menu(hwnd, hit_rect, &choices, Some(cur)) {
                let next = match pick {
                    0 => WarpTransport::Auto,
                    1 => WarpTransport::KernelWg,
                    2 => WarpTransport::Masque443,
                    _ => WarpTransport::OfficialSvc,
                };
                if next != data.state.warp_transport {
                    let mut cfg = AppConfig::load();
                    cfg.warp_transport = next;
                    cfg.save();
                    data.state.warp_transport = next;
                    data.state.status_banner =
                        Some((format!("WARP transport: {}", next.short_label()), false));
                    notify_host_reload(data);
                }
            }
        }
        HitId::ToggleAdaptiveEnabled => {
            let mut next = data.state.adaptive.clone();
            next.enabled = !next.enabled;
            save_adaptive_edit(data, next);
        }
        HitId::PresetPrivacy | HitId::PresetSpeed | HitId::PresetCustom => {
            let preset = match hit {
                HitId::PresetPrivacy => AdaptivePreset::PrivacyFirst,
                HitId::PresetSpeed => AdaptivePreset::SpeedFirst,
                _ => AdaptivePreset::CustomOnly,
            };
            let mut next = data.state.adaptive.clone();
            next.apply_preset(preset);
            save_adaptive_edit(data, next);
        }
        HitId::CycleDefaultPlane => {
            let warp_ok = is_native_warp_provisioned();
            let vpn_ok = vpn_lane_configured(&load_vpn_pool());
            let warp_lbl = if warp_ok { "Cloudflare WARP" } else { "Cloudflare WARP (not set up)" };
            let vpn_lbl = if vpn_ok { "VPN" } else { "VPN (no server)" };
            let choices = [
                ("Direct (ISP)", true),
                ("ISP Bypass (DPI Split)", true),
                (warp_lbl, warp_ok),
                (vpn_lbl, vpn_ok),
            ];
            let cur = match data.state.adaptive.default_plane {
                AdaptivePlane::Direct => 0,
                AdaptivePlane::DpiDirect => 1,
                AdaptivePlane::Warp => 2,
                AdaptivePlane::Vpn => 3,
            };
            if let Some(pick) = show_selection_menu(hwnd, hit_rect, &choices, Some(cur)) {
                let next_plane = match pick {
                    0 => AdaptivePlane::Direct,
                    1 => AdaptivePlane::DpiDirect,
                    2 => AdaptivePlane::Warp,
                    _ => AdaptivePlane::Vpn,
                };
                let mut next = data.state.adaptive.clone();
                next.default_plane = next_plane;
                save_adaptive_edit(data, next);
            }
        }
        HitId::ToggleDpiShield => {
            let mut next = data.state.adaptive.clone();
            next.dpi_shield_on_direct = !next.dpi_shield_on_direct;
            save_adaptive_edit(data, next);
        }
        HitId::TogglePack(idx) => {
            if let Some(pack) = BUILTIN_PACKS.get(idx) {
                let mut next = data.state.adaptive.clone();
                next.toggle_pack(pack.id);
                next.enabled = true;
                save_adaptive_edit(data, next);
            }
        }
        HitId::AddCustomRule => {
            if let Some((pat, plane, target_vpn)) = prompt_custom_rule(hwnd, data.state.dark) {
                let mut next = data.state.adaptive.clone();
                if let Some(existing) = next.custom_rules.iter_mut().find(|rule| rule.pattern == pat) {
                    existing.plane = plane;
                    existing.target_vpn = target_vpn.clone();
                } else {
                    next.custom_rules.push(DomainRule {
                        pattern: pat.clone(),
                        plane,
                        target_vpn: target_vpn.clone(),
                    });
                }
                next.enabled = true;
                if save_adaptive_edit(data, next) {
                    let via = match (plane, target_vpn.as_deref()) {
                        (AdaptivePlane::Vpn, Some(pin)) => format!("VPN ({pin})"),
                        _ => plane.short_label().to_string(),
                    };
                    data.state.status_banner = Some((format!("Saved rule: {pat} → {via}"), false));
                }
            }
        }
        HitId::TestDomainRule => {
            if let Some(host) = prompt_test_domain(hwnd, data.state.dark) {
                let dec = resolve_route(&host, &data.state.adaptive);
                let via = match (dec.plane, dec.target_vpn.as_deref()) {
                    (AdaptivePlane::Vpn, Some(pin)) => format!("VPN ({pin})"),
                    _ => dec.plane.short_label().to_string(),
                };
                data.state.status_banner =
                    Some((format!("Test '{host}' → {via} ({})", dec.source), false));
            }
        }
        HitId::CustomPrevPage => data.state.custom_page = data.state.custom_page.saturating_sub(1),
        HitId::CustomNextPage => data.state.custom_page = data.state.custom_page.saturating_add(1),
        HitId::CustomCyclePlane(idx) => {
            let Some(cur_plane) = data.state.adaptive.custom_rules.get(idx).map(|r| r.plane) else {
                return;
            };
            let warp_ok = is_native_warp_provisioned();
            let vpn_ok = vpn_lane_configured(&load_vpn_pool());
            let warp_lbl = if warp_ok { "Cloudflare WARP" } else { "Cloudflare WARP (not set up)" };
            let vpn_lbl = if vpn_ok { "VPN" } else { "VPN (no server)" };
            let choices = [
                ("Direct (ISP)", true),
                ("ISP Bypass (DPI Split)", true),
                (warp_lbl, warp_ok),
                (vpn_lbl, vpn_ok),
            ];
            let cur = match cur_plane {
                AdaptivePlane::Direct => 0,
                AdaptivePlane::DpiDirect => 1,
                AdaptivePlane::Warp => 2,
                AdaptivePlane::Vpn => 3,
            };
            if let Some(pick) = show_selection_menu(hwnd, hit_rect, &choices, Some(cur)) {
                let chosen = match pick {
                    0 => AdaptivePlane::Direct,
                    1 => AdaptivePlane::DpiDirect,
                    2 => AdaptivePlane::Warp,
                    _ => AdaptivePlane::Vpn,
                };
                let mut next = data.state.adaptive.clone();
                if let Some(rule) = next.custom_rules.get_mut(idx) {
                    rule.plane = chosen;
                    if chosen != AdaptivePlane::Vpn {
                        rule.target_vpn = None;
                    }
                    save_adaptive_edit(data, next);
                }
            }
        }
        HitId::CustomRemove(idx) => {
            let mut next = data.state.adaptive.clone();
            if idx < next.custom_rules.len() {
                next.custom_rules.remove(idx);
                let pages = next.custom_rules.len().div_ceil(2);
                if save_adaptive_edit(data, next) {
                    data.state.custom_page = data.state.custom_page.min(pages.saturating_sub(1));
                }
            }
        }
        HitId::RecentRefresh => {
            data.state.recent_cache = snapshot_recent_adaptive_routes();
            let pages = data.state.recent_cache.len().div_ceil(2);
            data.state.recent_page = data.state.recent_page.min(pages.saturating_sub(1));
        }
        HitId::RecentPrevPage => data.state.recent_page = data.state.recent_page.saturating_sub(1),
        HitId::RecentNextPage => data.state.recent_page = data.state.recent_page.saturating_add(1),
        HitId::RecentPin(idx, plane) => {
            let Some(host) = data.state.recent_cache.get(idx).map(|ev| ev.host.clone()) else {
                return;
            };
            let Some(pat) = canonical_pin_pattern(&host) else {
                return;
            };
            let mut next = data.state.adaptive.clone();
            if let Some(existing) = next.custom_rules.iter_mut().find(|rule| rule.pattern == pat) {
                existing.plane = plane;
                existing.target_vpn = None;
            } else {
                next.custom_rules.push(DomainRule {
                    pattern: pat.clone(),
                    plane,
                    target_vpn: None,
                });
            }
            next.enabled = true;
            if save_adaptive_edit(data, next) {
                data.state.status_banner =
                    Some((format!("Pinned {pat} → {}", plane.short_label()), false));
            }
        }
        HitId::ToggleFixedProxyPort => {
            let mut next = data.state.adaptive.clone();
            next.local_proxy_port = if next.local_proxy_port >= 1024 { 0 } else { 10808 };
            if save_adaptive_edit(data, next) {
                let msg = if data.state.adaptive.local_proxy_port >= 1024 {
                    format!(
                        "Fixed HTTP+SOCKS5 port set to 127.0.0.1:{}",
                        data.state.adaptive.local_proxy_port
                    )
                } else {
                    "Local proxy port set to Auto (ephemeral)".to_string()
                };
                data.state.status_banner = Some((msg, false));
            }
        }
        HitId::CopyProxyEnv => {
            let port = active_adaptive_proxy_port()
                .or_else(|| {
                    (data.state.adaptive.local_proxy_port >= 1024)
                        .then_some(data.state.adaptive.local_proxy_port)
                })
                .unwrap_or(10808);
            let env_line = format!("ALL_PROXY=socks5h://127.0.0.1:{port}");
            crate::copy_text_to_clipboard(hwnd, &env_line);
            data.state.status_banner = Some((format!("Copied: {env_line}"), false));
        }
        HitId::ImportRulelist => {
            if let Some(path) = pick_single_open_file(
                hwnd,
                "Import Adaptive Rulelist",
                "Rulelists (*.txt;*.rules)\0*.txt;*.rules\0All Files (*.*)\0*.*\0\0",
            ) {
                match std::fs::read_to_string(&path) {
                    Ok(raw) if raw.len() <= 512 * 1024 => {
                        let bare_plane = if is_native_warp_provisioned() {
                            AdaptivePlane::Warp
                        } else if vpn_lane_configured(&load_vpn_pool()) {
                            AdaptivePlane::Vpn
                        } else {
                            AdaptivePlane::Direct
                        };
                        let mut next = data.state.adaptive.clone();
                        let count = next.import_plain_rulelist(&raw, bare_plane);
                        if count == 0 {
                            data.state.status_banner =
                                Some(("No valid domain or CIDR entries found in file.".into(), true));
                        } else {
                            next.enabled = true;
                            if save_adaptive_edit(data, next) {
                                data.state.status_banner =
                                    Some((format!("Imported {count} Adaptive rule(s)."), false));
                            }
                        }
                    }
                    Ok(_) => {
                        data.state.status_banner =
                            Some(("Rulelist file too large (max 512 KB).".into(), true));
                    }
                    Err(e) => {
                        data.state.status_banner = Some((format!("Read failed: {e}"), true));
                    }
                }
            }
        }
        HitId::ExportRulelist => {
            if let Some(path) = pick_single_save_file(
                hwnd,
                "Export Adaptive Rulelist",
                "Rulelist (*.txt)\0*.txt\0All Files (*.*)\0*.*\0\0",
                "txt",
                "larp-rules.txt",
            ) {
                let text = data.state.adaptive.export_plain_rulelist();
                match std::fs::write(&path, text) {
                    Ok(()) => {
                        data.state.status_banner = Some((
                            format!("Exported {} rule(s).", data.state.adaptive.custom_rules.len()),
                            false,
                        ));
                    }
                    Err(e) => {
                        data.state.status_banner = Some((format!("Export failed: {e}"), true));
                    }
                }
            }
        }
        HitId::AppRefreshList => {
            data.state.installed_apps = discover_installed_apps();
            data.state.apps_loaded = true;
            data.state.apps_page = 0;
            data.state.status_banner = Some((
                format!("Refreshed installed app list ({} found).", data.state.installed_apps.len()),
                false,
            ));
        }
        HitId::AppFilterAll => {
            data.state.apps_filter_locked_only = false;
            data.state.apps_page = 0;
        }
        HitId::AppFilterLocked => {
            data.state.apps_filter_locked_only = true;
            data.state.apps_page = 0;
        }
        HitId::AppSearch => {
            if let Some(query) = prompt_app_search(hwnd, data.state.dark, &data.state.apps_search) {
                data.state.apps_search = query;
                data.state.apps_page = 0;
            }
        }
        HitId::AppClearSearch => {
            data.state.apps_search.clear();
            data.state.apps_page = 0;
        }
        HitId::AppPrevPage => {
            data.state.apps_page = data.state.apps_page.saturating_sub(1);
        }
        HitId::AppNextPage => {
            data.state.apps_page = data.state.apps_page.saturating_add(1);
        }
        HitId::ToggleTunMode => {
            if !data.state.singbox_ready {
                return;
            }
            let mut next = data.state.adaptive.clone();
            next.tun_mode = !next.tun_mode;
            if save_adaptive_edit(data, next) {
                let msg = if data.state.adaptive.tun_mode {
                    "Full-Device TUN routing enabled for Smart Routing."
                } else {
                    "Full-Device TUN disabled (switched back to ultra-light PAC proxy)."
                };
                data.state.status_banner = Some((msg.to_string(), false));
            }
        }
        HitId::AppCycleRoute(idx) => {
            let Some((name, exe_path, cur_route, _)) = data.visible_apps.get(idx).cloned() else {
                return;
            };
            let choices = [
                ("Auto (Follow websites)", true),
                ("Direct (ISP)", true),
                ("Cloudflare WARP", true),
                ("VPN", true),
            ];
            let cur = match cur_route {
                None => 0,
                Some(AdaptivePlane::Direct) | Some(AdaptivePlane::DpiDirect) => 1,
                Some(AdaptivePlane::Warp) => 2,
                Some(AdaptivePlane::Vpn) => 3,
            };
            let Some(pick) = show_selection_menu(hwnd, hit_rect, &choices, Some(cur)) else {
                return;
            };
            let next_route = match pick {
                0 => None,
                1 => Some(AdaptivePlane::Direct),
                2 => Some(AdaptivePlane::Warp),
                _ => Some(AdaptivePlane::Vpn),
            };
            let mut next = data.state.adaptive.clone();
            let cleared_lock = next.set_app_rule(&exe_path, next_route, None);
            if save_adaptive_edit(data, next) {
                if cleared_lock {
                    data.state.apps_dirty = true;
                }
                let lbl = match next_route {
                    None => "Auto (default)",
                    Some(p) => p.short_label(),
                };
                let hint = if cleared_lock {
                    " · Removed Leak Lock (conflicts with Direct). Click Apply Lock."
                } else if !data.state.singbox_ready {
                    " · Install TUN above to enforce"
                } else if !data.state.adaptive.tun_mode {
                    " · Toggle TUN On to enforce"
                } else {
                    ""
                };
                data.state.status_banner = Some((format!("{name} → {lbl}{hint}"), false));
            }
        }
        HitId::AppToggleLock(idx) => {
            let Some((name, exe_path, _, _)) = data.visible_apps.get(idx).cloned() else {
                return;
            };
            let mut next = data.state.adaptive.clone();
            let (now_locked, cleared_direct) = next.toggle_app_lock(&exe_path);
            if save_adaptive_edit(data, next) {
                data.state.apps_dirty = true;
                let msg = if cleared_direct {
                    format!("Locked {name} (cleared Direct route — Leak Lock blocks Direct ISP). Click Apply Lock (1 UAC).")
                } else if now_locked {
                    format!("Locked {name} — click Apply Lock (1 UAC) when ready.")
                } else {
                    format!("Unlocked {name} — click Apply Lock (1 UAC) when ready.")
                };
                data.state.status_banner = Some((msg, false));
            }
        }
        HitId::AppBrowseExe => {
            if let Some(path) = pick_single_open_file(
                hwnd,
                "Select Application Executable to Lock to VPN/WARP",
                "Executables (*.exe)\0*.exe\0\0",
            ) {
                let app_str = normalize_slashes(&path.to_string_lossy());
                if app_str.is_empty() {
                    return;
                }
                let exe_name = std::path::Path::new(&app_str)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&app_str)
                    .to_ascii_lowercase();
                if exe_name == "larp.exe" || exe_name == "larp-svc.exe" {
                    data.state.status_banner = Some((
                        "Cannot lock LARP itself — choose another application.".into(),
                        true,
                    ));
                    return;
                }
                let mut next = data.state.adaptive.clone();
                if data.state.singbox_ready || data.state.adaptive.tun_mode {
                    let default_lane = if data.state.native_warp_provisioned {
                        AdaptivePlane::Warp
                    } else if vpn_lane_configured(&data.state.pool) {
                        AdaptivePlane::Vpn
                    } else {
                        AdaptivePlane::Direct
                    };
                    next.set_app_rule(&app_str, Some(default_lane), None);
                    if save_adaptive_edit(data, next) {
                        data.state.apps_page = 0;
                        data.state.status_banner = Some((
                            format!("Added {exe_name} — click Route to switch Direct / WARP / VPN."),
                            false,
                        ));
                    }
                } else {
                    if !next
                        .locked_apps
                        .iter()
                        .any(|existing| normalize_slashes(existing).eq_ignore_ascii_case(&app_str))
                    {
                        next.locked_apps.push(app_str.clone());
                    }
                    if save_adaptive_edit(data, next) {
                        data.state.apps_dirty = true;
                        data.state.apps_page = 0;
                        data.state.status_banner = Some((
                            format!("Added {exe_name} — click Apply (1 UAC) to enforce."),
                            false,
                        ));
                    }
                }
            }
        }
        HitId::AppApplyFirewall => {
            if data.native_setup.is_some() {
                return;
            }
            let pool_str = vpn_pool_path().to_string_lossy().into_owned();
            let rules_str = adaptive_rules_path().to_string_lossy().into_owned();
            let args = if data.state.killswitch_installed {
                format!(
                    "--sync-killswitch-state --pool-path {} --rules-path {}",
                    quote_win_arg(&pool_str),
                    quote_win_arg(&rules_str)
                )
            } else {
                let Ok(sid) = current_user_sid() else {
                    data.state.status_banner =
                        Some(("Could not identify your Windows account.".into(), true));
                    return;
                };
                format!(
                    "--enable-killswitch --pool-path {} --rules-path {} --user-sid {}",
                    quote_win_arg(&pool_str),
                    quote_win_arg(&rules_str),
                    sid
                )
            };
            match launch_tracked_setup(hwnd, &args) {
                Ok(process) => {
                    data.native_setup = Some((process, HitId::AppApplyFirewall));
                    data.state.status_banner = Some((
                        "Applying app filter rules to Windows Firewall (1 UAC)...".into(),
                        false,
                    ));
                    data.wiz_refresh_ticks = 0;
                    let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 750, None);
                }
                Err(error) => {
                    data.state.status_banner =
                        Some((format!("Firewall update did not start. {error}"), true));
                }
            }
        }
        HitId::InstallWarp => {
            let Ok(sid) = current_user_sid() else {
                data.state.status_banner = Some(("Failed detecting user SID".to_string(), true));
                return;
            };
            let args = format!("--install-warp --user-sid {sid}");
            if launch_elevated_self(hwnd, &args).is_ok() {
                data.state.installing_warp = true;
                data.state.status_banner = Some((
                    "Installing & taming Cloudflare WARP silently (1 UAC)...".to_string(),
                    false,
                ));
                data.wiz_refresh_ticks = 0;
                let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 2000, None);
            } else {
                data.state.status_banner = Some(("UAC cancelled for Cloudflare WARP install.".to_string(), true));
            }
        }
        HitId::UnlockWarp => {
            let Ok(sid) = current_user_sid() else {
                return;
            };
            let args = format!("--enable-warp --user-sid {sid}");
            if launch_elevated_self(hwnd, &args).is_ok() {
                data.state.status_banner = Some(("Unlocking headless Cloudflare WARP...".to_string(), false));
                data.wiz_refresh_ticks = 0;
                let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 1000, None);
            }
        }
        HitId::InstallWg => {
            if let Err(e) = launch_winget_install("WireGuard.WireGuard") {
                data.state.status_banner = Some((e, true));
            } else {
                data.state.installing_wg = true;
                data.state.status_banner = Some(("Installing WireGuard via winget...".to_string(), false));
                data.wiz_refresh_ticks = 0;
                let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 2000, None);
            }
        }
        HitId::DropBrowseConfs => {
            let picked = pick_conf_files(hwnd);
            if !picked.is_empty() {
                data.state.add_staged_confs(picked);
                data.state.status_banner = None;
            }
        }
        HitId::ClearConfs => {
            data.state.staged_confs.clear();
        }
        HitId::LinkProton => open_url(hwnd, "https://account.protonvpn.com/downloads"),
        HitId::LinkMullvad => open_url(hwnd, "https://mullvad.net/account/wireguard-config"),
        HitId::LinkIvpn => open_url(hwnd, "https://www.ivpn.net/account/wireguard-config"),
        HitId::ToggleMtu1280 => data.state.opt_mtu_1280 = !data.state.opt_mtu_1280,
        HitId::SrvPrevPage => {
            data.state.srv_page = data.state.srv_page.saturating_sub(1);
        }
        HitId::SrvNextPage => {
            data.state.srv_page = data.state.srv_page.saturating_add(1);
        }
        HitId::SrvConnect(idx) => {
            if let Some(srv) = data.state.pool.get(idx) {
                let lbl = srv.label.clone();
                let _ = PostMessageW(
                    HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                    WM_COMMAND,
                    WPARAM(crate::ID_VPN_SERVER_BASE + idx),
                    LPARAM(0),
                );
                data.state.status_banner = Some((format!("Connecting to {lbl}…"), false));
            }
        }
        HitId::SrvTest(idx) => {
            if let Some(srv) = data.state.pool.get(idx).cloned() {
                let id = srv.id.clone();
                let lbl = srv.label.clone();
                let rtts_arc = Arc::clone(&data.rtts_shared);
                let hwnd_raw = hwnd.0 as isize;
                data.state.status_banner = Some((format!("Testing latency to {lbl}..."), false));
                std::thread::spawn(move || {
                    let stats = probe_pool(&[srv], None, None);
                    if let Some(st) = stats.first() {
                        rtts_arc.lock().unwrap().insert(id, st.avg_rtt_ms);
                    }
                    let _ = PostMessageW(
                        HWND(hwnd_raw as *mut core::ffi::c_void),
                        WM_WIZ_REFRESH,
                        WPARAM(0),
                        LPARAM(0),
                    );
                });
            }
        }
        HitId::SrvRemove(idx) => {
            if let Some(srv) = data.state.pool.get(idx).cloned() {
                let pool_str = vpn_pool_path().to_string_lossy().into_owned();
                let args = format!(
                    "--remove {} --pool-path {}",
                    quote_win_arg(&srv.id),
                    quote_win_arg(&pool_str)
                );
                if launch_elevated_self(hwnd, &args).is_ok() {
                    data.state.status_banner = Some((format!("Removing {}...", srv.label), false));
                    data.step_hint_ticks = 0;
                    let _ = SetTimer(hwnd, ID_TIMER_STEP_HINT, 800, None);
                }
            }
        }
        HitId::ToggleAutostart => {
            let next = !data.state.opt_autostart;
            if set_autostart(next) {
                data.state.opt_autostart = next;
            }
        }
        HitId::CycleStartupMode => {
            let choices = [
                ("Normal Internet", true),
                ("Cloudflare WARP", true),
                ("VPN", true),
                ("Smart Routing", true),
                ("Remember Last", true),
            ];
            let cur = match data.state.opt_startup_mode {
                StartupMode::Normal => 0,
                StartupMode::Warp => 1,
                StartupMode::Vpn => 2,
                StartupMode::Adaptive => 3,
                StartupMode::Last => 4,
            };
            if let Some(pick) = show_selection_menu(hwnd, hit_rect, &choices, Some(cur)) {
                let next = match pick {
                    0 => StartupMode::Normal,
                    1 => StartupMode::Warp,
                    2 => StartupMode::Vpn,
                    3 => StartupMode::Adaptive,
                    _ => StartupMode::Last,
                };
                let mut cfg = AppConfig::load();
                cfg.startup_mode = next;
                cfg.save();
                data.state.opt_startup_mode = next;
                notify_host_reload(data);
            }
        }
        HitId::ToggleWifiProtect => {
            let next = !data.state.opt_wifi_autoprotect;
            let mut cfg = AppConfig::load();
            cfg.wifi_autoprotect = next;
            cfg.save();
            data.state.opt_wifi_autoprotect = next;
            notify_host_reload(data);
        }
        HitId::CycleWifiTarget => {
            let choices = [("Cloudflare WARP", true), ("VPN", true)];
            let cur = if data.state.opt_wifi_target == Mode::Vpn { 1 } else { 0 };
            if let Some(pick) = show_selection_menu(hwnd, hit_rect, &choices, Some(cur)) {
                let next = if pick == 1 { Mode::Vpn } else { Mode::Warp };
                let mut cfg = AppConfig::load();
                cfg.wifi_protect_mode = next;
                cfg.save();
                data.state.opt_wifi_target = next;
                notify_host_reload(data);
            }
        }
        HitId::ToggleHotkey => {
            let next = !data.state.opt_hotkey;
            let mut cfg = AppConfig::load();
            cfg.hotkey_enabled = next;
            cfg.save();
            data.state.opt_hotkey = next;
            notify_host_reload(data);
        }
        HitId::ToggleFileAssoc => {
            if data.state.file_assoc_enabled {
                unregister_file_associations();
                data.state.file_assoc_enabled = false;
                data.state.status_banner = Some(("Removed File Explorer handlers.".to_string(), false));
            } else {
                match register_file_associations(true, true) {
                    Ok(()) => {
                        data.state.file_assoc_enabled = true;
                        data.state.status_banner = Some((
                            "Registered .ovpn / .wg / .conf Explorer handlers.".to_string(),
                            false,
                        ));
                    }
                    Err(e) => data.state.status_banner = Some((e, true)),
                }
            }
        }
        HitId::CycleTheme => {
            let choices = [("System", true), ("Dark", true), ("Light", true)];
            let cur = match data.state.theme_mode {
                ThemeMode::System => 0,
                ThemeMode::Dark => 1,
                ThemeMode::Light => 2,
            };
            let Some(pick) = show_selection_menu(hwnd, hit_rect, &choices, Some(cur)) else {
                return;
            };
            let (cmd, next) = match pick {
                0 => (crate::ID_THEME_SYSTEM, ThemeMode::System),
                1 => (crate::ID_THEME_DARK, ThemeMode::Dark),
                _ => (crate::ID_THEME_LIGHT, ThemeMode::Light),
            };
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(cmd),
                LPARAM(0),
            );
            data.state.theme_mode = next;
            data.state.dark = match next {
                ThemeMode::Dark => true,
                ThemeMode::Light => false,
                ThemeMode::System => !is_system_apps_light_theme(),
            };
            apply_fluent_dwm_chrome(hwnd, data.state.dark, false);
        }
        HitId::TrustCurrentWifi => {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(crate::ID_WIFI_TRUST_CURRENT),
                LPARAM(0),
            );
            data.state.status_banner = Some(("Updated trusted Wi-Fi list.".into(), false));
            data.wiz_refresh_ticks = 0;
            let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 400, None);
        }
        HitId::ToggleKillSwitch => {
            if !data.state.killswitch_installed {
                let Ok(sid) = current_user_sid() else {
                    return;
                };
                let pool_str = vpn_pool_path().to_string_lossy().into_owned();
                let args = format!(
                    "--enable-killswitch --pool-path {} --user-sid {}",
                    quote_win_arg(&pool_str),
                    sid
                );
                if launch_elevated_self(hwnd, &args).is_ok() {
                    let mut cfg = AppConfig::load();
                    cfg.kill_switch = true;
                    cfg.save();
                    data.state.opt_kill_switch = true;
                    data.state.status_banner = Some(("Provisioning WFP Kill Switch...".to_string(), false));
                    data.wiz_refresh_ticks = 0;
                    let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 1000, None);
                    notify_host_reload(data);
                }
            } else {
                let next = !data.state.opt_kill_switch;
                let mut cfg = AppConfig::load();
                cfg.kill_switch = next;
                cfg.save();
                data.state.opt_kill_switch = next;
                notify_host_reload(data);
            }
        }
        HitId::SsidPrevPage => data.state.ssid_page = data.state.ssid_page.saturating_sub(1),
        HitId::SsidNextPage => data.state.ssid_page = data.state.ssid_page.saturating_add(1),
        HitId::SsidRemove(idx) => {
            let mut cfg = AppConfig::load();
            if idx < cfg.trusted_ssids.len() {
                cfg.trusted_ssids.remove(idx);
                cfg.save();
                data.state.trusted_ssids = cfg.trusted_ssids;
                notify_host_reload(data);
            }
        }
        HitId::BtnCopyDiag => {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(crate::ID_COPY_DIAGNOSTICS),
                LPARAM(0),
            );
            data.state.status_banner = Some(("Sanitized diagnostics copied to clipboard.".to_string(), false));
        }
        HitId::BtnOpenLog => {
            let _ = PostMessageW(
                HWND(data.notify_hwnd_raw as *mut core::ffi::c_void),
                WM_COMMAND,
                WPARAM(crate::ID_OPEN_LOG),
                LPARAM(0),
            );
        }
        HitId::BtnUninstallSvcs => {
            let pool_str = vpn_pool_path().to_string_lossy().into_owned();
            let args = format!("--uninstall --pool-path {}", quote_win_arg(&pool_str));
            if launch_elevated_self(hwnd, &args).is_ok() {
                data.state.status_banner = Some(("Removing LARP services...".to_string(), false));
                data.wiz_refresh_ticks = 0;
                let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 1000, None);
            }
        }
        HitId::BtnRefresh => {
            let cfg = AppConfig::load();
            data.state.refresh_live(&cfg);
            apply_fluent_dwm_chrome(hwnd, data.state.dark, false);
        }
        HitId::BtnSkip => {
            finish_wizard_and_notify(hwnd, data);
            return;
        }
        HitId::BtnBack => match data.state.step {
            WizardStep::Adaptive => data.state.step = WizardStep::Engines,
            WizardStep::Configure => data.state.step = WizardStep::Adaptive,
            WizardStep::Rules => data.state.step = WizardStep::Configure,
            WizardStep::Overview => data.state.step = WizardStep::Overview,
            WizardStep::Engines => {}
        },
        HitId::BtnClose => {
            notify_host_reload(data);
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            return;
        }
        HitId::BtnImport => {
            if !data.state.staged_confs.is_empty() {
                trigger_staged_import(hwnd, data);
            }
        }
        HitId::BtnPrimary => match data.state.step {
            WizardStep::Overview => {
                if !data.state.is_first_run {
                    notify_host_reload(data);
                    let _ = DestroyWindow(hwnd);
                    return;
                }
                data.state.step = WizardStep::Engines;
                data.state.status_banner = None;
            }
            WizardStep::Engines => {
                if !data.state.is_first_run {
                    notify_host_reload(data);
                    let _ = DestroyWindow(hwnd);
                    return;
                }
                data.state.step = WizardStep::Adaptive;
                data.state.status_banner = None;
            }
            WizardStep::Adaptive => {
                if !data.state.is_first_run {
                    notify_host_reload(data);
                    let _ = DestroyWindow(hwnd);
                    return;
                }
                data.state.step = WizardStep::Configure;
                data.state.status_banner = None;
            }
            WizardStep::Configure => {
                if data.state.staged_confs.is_empty() {
                    if !data.state.is_first_run {
                        notify_host_reload(data);
                        let _ = DestroyWindow(hwnd);
                        return;
                    }
                    data.state.step = WizardStep::Rules;
                    data.state.status_banner = None;
                } else {
                    trigger_staged_import(hwnd, data);
                }
            }
            WizardStep::Rules => {
                finish_wizard_and_notify(hwnd, data);
                return;
            }
        },
    }
    let _ = InvalidateRect(hwnd, None, false);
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
                d.state.pool_rtts = d.rtts_shared.lock().unwrap().clone();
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
            if (wparam.0 & 0xffff) != 0 && !ptr.is_null() {
                let cfg = AppConfig::load();
                (*ptr).state.refresh_live(&cfg);
                apply_fluent_dwm_chrome(hwnd, (*ptr).state.dark, false);
                let _ = InvalidateRect(hwnd, None, false);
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
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 >> 16) & 0xffff) as u32;
            if !ptr.is_null() && new_dpi >= 96 {
                (*ptr).dpi = new_dpi;
                let (w, h) = outer_size_for_client(
                    WIZ_W_DIP,
                    WIZ_H_DIP,
                    WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
                    new_dpi,
                );
                let _ = SetWindowPos(hwnd, HWND_TOP, 0, 0, w, h, SWP_NOMOVE);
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

unsafe fn outer_size_for_client(
    client_w_dip: i32,
    client_h_dip: i32,
    style: windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE,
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
            let _ = ShowWindow(h, SW_SHOWNORMAL);
            let _ = SetForegroundWindow(h);
        }
        return;
    }

    unsafe {
        let hinstance = GetModuleHandleW(None).unwrap_or_default();
        let app_icon = LoadIconW(hinstance, PCWSTR(1usize as *const u16)).unwrap_or_default();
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
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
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
}
