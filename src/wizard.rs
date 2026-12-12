use crate::config::{
    amneziawg_exe_path, is_autostart_enabled, is_system_apps_light_theme, log_line, set_autostart,
    to_wide, warp_cli_path, wireguard_exe_path, AppConfig, ThemeMode, APP_VERSION, SVC_CF_WARP,
};
use crate::fluent::{
    apply_fluent_dwm_chrome, draw_brand_chameleon, draw_chameleon_mark, draw_fluent_button,
    draw_glyph, draw_nav_indicator, draw_status_dot, draw_toggle_switch, fluent_palette, make_font,
    pt, pt_in_rect, s, ButtonKind, DibCanvas, GlyphKind,
};
use crate::icons::IconState;
use crate::pool::{load_vpn_pool, vpn_pool_path};
use crate::scm::{query_state, SvcState};
use crate::setup::{
    can_control_warp_without_admin, current_user_sid, launch_elevated_self, launch_winget_install,
    open_url, pick_conf_files, quote_win_arg,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, Ordering};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{BeginPaint, DeleteObject, EndPaint, InvalidateRect, PAINTSTRUCT};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_ESCAPE, VK_RETURN,
};
use windows::Win32::UI::Shell::{DragAcceptFiles, DragFinish, DragQueryFileW, HDROP};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, GetClientRect, GetSystemMetrics,
    GetWindowLongPtrW, KillTimer, LoadCursorW, LoadIconW, PostMessageW, RegisterClassW,
    SendMessageW, SetCursor, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos,
    ShowWindow, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, HMENU, HWND_TOP, ICON_BIG, ICON_SMALL,
    IDC_ARROW, IDC_HAND, SM_CXSCREEN, SM_CYSCREEN, SWP_NOMOVE, SWP_SHOWWINDOW, SW_SHOWNORMAL,
    WM_ACTIVATE, WM_APP, WM_CREATE, WM_DESTROY, WM_DPICHANGED, WM_DROPFILES, WM_ERASEBKGND,
    WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR,
    WM_SETICON, WM_TIMER, WINDOW_EX_STYLE, WNDCLASSW, WS_CAPTION, WS_CLIPCHILDREN, WS_MINIMIZEBOX,
    WS_OVERLAPPED, WS_SYSMENU,
};

const WM_MOUSELEAVE_MSG: u32 = 0x02A3;
const WM_WIZ_REFRESH: u32 = WM_APP + 52;

const WIZ_W_DIP: i32 = 704;
const WIZ_H_DIP: i32 = 496;
const RAIL_W_DIP: i32 = 186;
const ID_TIMER_WIZ_REFRESH: usize = 101;
const ID_TIMER_STEP_HINT: usize = 102;

static WIZARD_HWND: AtomicIsize = AtomicIsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WizardStep {
    Engines,
    Configure,
    Ready,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HitId {
    Step1,
    Step2,
    Step3,
    InstallWarp,
    InstallWg,
    DownloadAwg,
    ToggleWarpHeadless,
    DropBrowseConfs,
    ClearConfs,
    LinkProton,
    LinkMullvad,
    LinkIvpn,
    ToggleMtu1280,
    ToggleAutostart,
    ToggleWifiProtect,
    BtnSkip,
    BtnRefresh,
    BtnBack,
    BtnPrimary,
}

#[derive(Clone, Debug)]
pub struct WizardState {
    pub step: WizardStep,
    pub dark: bool,
    pub warp_installed: bool,
    pub warp_service_present: bool,
    pub warp_unlocked: bool,
    pub wg_installed: bool,
    pub awg_installed: bool,
    pub existing_pool_count: usize,
    pub opt_enable_headless_warp: bool,
    pub opt_mtu_1280: bool,
    pub opt_autostart: bool,
    pub opt_wifi_autoprotect: bool,
    pub staged_confs: Vec<PathBuf>,
    pub installing_warp: bool,
    pub installing_wg: bool,
    pub status_banner: Option<(String, bool)>,
}

impl WizardState {
    pub fn scan_system(cfg: &AppConfig) -> Self {
        let warp_installed = warp_cli_path().is_some();
        let warp_service_present = query_state(SVC_CF_WARP) != SvcState::Missing;
        let warp_unlocked = can_control_warp_without_admin();
        let wg_installed = wireguard_exe_path().is_some();
        let awg_installed = amneziawg_exe_path().is_some();
        let existing_pool_count = load_vpn_pool().len();
        let dark = match cfg.theme {
            ThemeMode::Dark => true,
            ThemeMode::Light => false,
            ThemeMode::System => !is_system_apps_light_theme(),
        };

        Self {
            step: WizardStep::Engines,
            dark,
            warp_installed,
            warp_service_present,
            warp_unlocked,
            wg_installed,
            awg_installed,
            existing_pool_count,
            opt_enable_headless_warp: warp_service_present && !warp_unlocked,
            opt_mtu_1280: true,
            opt_autostart: is_autostart_enabled(),
            opt_wifi_autoprotect: cfg.wifi_autoprotect,
            staged_confs: Vec::new(),
            installing_warp: false,
            installing_wg: false,
            status_banner: None,
        }
    }

    pub fn sync_install_progress_banner(&mut self) {
        let warp_ready = self.warp_installed || self.warp_service_present;
        let wg_ready = self.wg_installed;
        let mut finished_warp = false;
        let mut finished_wg = false;

        if self.installing_warp && warp_ready {
            self.installing_warp = false;
            finished_warp = true;
        }
        if self.installing_wg && wg_ready {
            self.installing_wg = false;
            finished_wg = true;
        }

        if finished_warp || finished_wg {
            let msg = if self.installing_warp {
                "WireGuard installed. Still installing Cloudflare WARP..."
            } else if self.installing_wg {
                "Cloudflare WARP installed. Still installing WireGuard..."
            } else if warp_ready && wg_ready {
                "Cloudflare WARP and WireGuard installed — click Next to configure."
            } else if finished_wg {
                "WireGuard installed."
            } else {
                "Cloudflare WARP installed."
            };
            self.status_banner = Some((msg.to_string(), false));
        }
    }

    pub fn refresh_live(&mut self, theme: ThemeMode) {
        self.warp_installed = warp_cli_path().is_some();
        self.warp_service_present = query_state(SVC_CF_WARP) != SvcState::Missing;
        self.warp_unlocked = can_control_warp_without_admin();
        self.wg_installed = wireguard_exe_path().is_some();
        self.awg_installed = amneziawg_exe_path().is_some();
        self.existing_pool_count = load_vpn_pool().len();
        if self.warp_service_present && !self.warp_unlocked {
            self.opt_enable_headless_warp = true;
        } else if self.warp_unlocked {
            self.opt_enable_headless_warp = false;
        }
        self.dark = match theme {
            ThemeMode::Dark => true,
            ThemeMode::Light => false,
            ThemeMode::System => !is_system_apps_light_theme(),
        };
        self.sync_install_progress_banner();
    }

    pub fn add_staged_confs(&mut self, paths: Vec<PathBuf>) -> usize {
        let mut added = 0;
        for p in paths {
            let is_conf = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("conf"));
            if !is_conf {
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

    pub fn build_batch_cli_args(&self, user_sid: &str, pool_path: &str) -> Option<String> {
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
        }
        parts.push("--user-sid".to_string());
        parts.push(user_sid.to_string());
        Some(parts.join(" "))
    }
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
    step_hint_ticks: u32,
    wiz_refresh_ticks: u32,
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

    // --- Left Navigation Rail (Windows 11 Settings NavigationView) ---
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
        "Setup",
        pal.text_muted,
        f_small,
        0,
    );

    let nav_items = [
        (WizardStep::Engines, "Engines", HitId::Step1),
        (WizardStep::Configure, "Configure", HitId::Step2),
        (WizardStep::Ready, "Summary", HitId::Step3),
    ];
    let nav_x = s(10, dpi);
    let nav_w = rail_w - s(20, dpi);
    let nav_h = s(36, dpi);
    let nav_y0 = s(72, dpi);
    let nav_gap = s(4, dpi);

    for (idx, (step_kind, lbl, hit_id)) in nav_items.iter().enumerate() {
        let ny = nav_y0 + (idx as i32) * (nav_h + nav_gap);
        let nrc = pt(nav_x, ny, nav_w, nav_h);
        let active = data.state.step == *step_kind;
        let hov = data.hovered == Some(*hit_id);
        let press = data.pressed == Some(*hit_id);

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
        data.hits.push((nrc, *hit_id));
    }

    cv.text_line(
        pt(s(18, dpi), ch - s(32, dpi), rail_w - s(28, dpi), s(18, dpi)),
        &format!("Version {APP_VERSION}"),
        pal.text_muted,
        f_small,
        0,
    );

    // --- Right Content Pane ---
    let pad_x = s(28, dpi);
    let pane_x = rail_w + 1 + pad_x;
    let pane_w = cw - pane_x - pad_x;
    let top_y = s(22, dpi);
    let foot_h = s(56, dpi);
    let r_card = s(6, dpi) as f32;

    match data.state.step {
        WizardStep::Engines => {
            cv.text_line(
                pt(pane_x, top_y, pane_w, s(28, dpi)),
                "Network engines",
                pal.text,
                f_page_title,
                0,
            );
            cv.text_line(
                pt(pane_x, top_y + s(32, dpi), pane_w, s(18, dpi)),
                "Install the system tunnel backends LARP controls. No background GUIs stay resident.",
                pal.text_sec,
                f_body,
                0,
            );

            let card_h = s(68, dpi);
            let card_gap = s(8, dpi);
            let cards = [
                (
                    "Cloudflare WARP",
                    "Official headless MASQUE service for everyday encrypted routing.",
                    data.state.warp_installed || data.state.warp_service_present,
                    HitId::InstallWarp,
                    "Install",
                ),
                (
                    "WireGuard for Windows",
                    "Kernel-mode WireGuardNT driver for Proton, Mullvad, or custom .conf files.",
                    data.state.wg_installed,
                    HitId::InstallWg,
                    "Install",
                ),
                (
                    "AmneziaWG (Optional)",
                    "Only needed if your ISP or Wi-Fi blocks standard WireGuard (DPI bypass).",
                    data.state.awg_installed,
                    HitId::DownloadAwg,
                    "Download",
                ),
            ];

            for (i, (title, desc, installed, hit_id, btn_lbl)) in cards.iter().enumerate() {
                let cy = top_y + s(66, dpi) + (i as i32) * (card_h + card_gap);
                let crc = pt(pane_x, cy, pane_w, card_h);
                cv.round_box(crc, r_card, pal.card, pal.stroke, 1.0, card_sheen);

                cv.text_line(
                    pt(crc.left + s(16, dpi), cy + s(11, dpi), pane_w - s(130, dpi), s(20, dpi)),
                    title,
                    pal.text,
                    f_card,
                    0,
                );
                cv.text_wrap(
                    pt(crc.left + s(16, dpi), cy + s(33, dpi), pane_w - s(130, dpi), s(30, dpi)),
                    desc,
                    pal.text_sec,
                    f_small,
                );

                if *installed {
                    let st_x = crc.right - s(92, dpi);
                    draw_status_dot(
                        &mut cv,
                        st_x,
                        cy + card_h / 2,
                        s(7, dpi),
                        pal.status_ok,
                    );
                    cv.text_line(
                        pt(st_x + s(10, dpi), cy, s(72, dpi), card_h),
                        "Installed",
                        pal.text_sec,
                        f_body,
                        0,
                    );
                } else {
                    let brc = pt(crc.right - s(100, dpi), cy + s(19, dpi), s(84, dpi), s(30, dpi));
                    draw_fluent_button(
                        &mut cv,
                        brc,
                        btn_lbl,
                        ButtonKind::Standard,
                        data.hovered == Some(*hit_id),
                        data.pressed == Some(*hit_id),
                        false,
                        dpi,
                        f_body,
                        pal,
                    );
                    data.hits.push((brc, *hit_id));
                }
            }

            if let Some((ref msg, is_err)) = data.state.status_banner {
                cv.text_line(
                    pt(pane_x, top_y + s(302, dpi), pane_w, s(20, dpi)),
                    msg,
                    if is_err { pal.status_warn } else { pal.status_ok },
                    f_small,
                    0,
                );
            }
        }
        WizardStep::Configure => {
            cv.text_line(
                pt(pane_x, top_y, pane_w, s(28, dpi)),
                "Configuration",
                pal.text,
                f_page_title,
                0,
            );
            cv.text_line(
                pt(pane_x, top_y + s(32, dpi), pane_w, s(18, dpi)),
                "Elevated actions apply together in a single UAC prompt.",
                pal.text_sec,
                f_body,
                0,
            );

            // Card A: Headless WARP SettingsCard
            let card_a_y = top_y + s(62, dpi);
            let card_a = pt(pane_x, card_a_y, pane_w, s(58, dpi));
            cv.round_box(card_a, r_card, pal.card, pal.stroke, 1.0, card_sheen);

            let warp_disabled = !data.state.warp_service_present || data.state.warp_unlocked;
            cv.text_line(
                pt(card_a.left + s(16, dpi), card_a_y + s(9, dpi), pane_w - s(136, dpi), s(20, dpi)),
                "Headless Cloudflare WARP",
                if data.state.warp_service_present {
                    pal.text
                } else {
                    pal.text_muted
                },
                f_card,
                0,
            );
            cv.text_line(
                pt(card_a.left + s(16, dpi), card_a_y + s(31, dpi), pane_w - s(136, dpi), s(16, dpi)),
                if !data.state.warp_service_present {
                    "Install Cloudflare WARP in Engines to configure."
                } else {
                    "Allow standard user control and disable GUI autostart."
                },
                pal.text_sec,
                f_small,
                0,
            );

            if data.state.warp_unlocked {
                let cx = card_a.right - s(100, dpi);
                draw_status_dot(&mut cv, cx, card_a_y + s(29, dpi), s(7, dpi), pal.status_ok);
                cv.text_line(
                    pt(cx + s(10, dpi), card_a_y, s(78, dpi), s(58, dpi)),
                    "Configured",
                    pal.text_sec,
                    f_body,
                    0,
                );
            } else if data.state.warp_service_present {
                let sw_rc = pt(card_a.right - s(56, dpi), card_a_y + s(19, dpi), s(40, dpi), s(20, dpi));
                draw_toggle_switch(
                    &mut cv,
                    sw_rc,
                    data.state.opt_enable_headless_warp,
                    false,
                    data.hovered == Some(HitId::ToggleWarpHeadless),
                    data.pressed == Some(HitId::ToggleWarpHeadless),
                    dpi,
                    pal,
                );
                if !warp_disabled {
                    data.hits.push((card_a, HitId::ToggleWarpHeadless));
                }
            } else {
                cv.text_line(
                    pt(card_a.right - s(108, dpi), card_a_y, s(92, dpi), s(58, dpi)),
                    "Not installed",
                    pal.text_muted,
                    f_small,
                    2,
                );
            }

            // Card B: VPN Profiles SettingsCard
            let card_b_y = card_a.bottom + s(8, dpi);
            let card_b = pt(pane_x, card_b_y, pane_w, s(144, dpi));
            cv.round_box(card_b, r_card, pal.card, pal.stroke, 1.0, card_sheen);

            cv.text_line(
                pt(card_b.left + s(16, dpi), card_b_y + s(10, dpi), s(250, dpi), s(20, dpi)),
                "WireGuard & AmneziaWG profiles",
                pal.text,
                f_card,
                0,
            );

            let link_specs = [
                ("Proton", HitId::LinkProton, s(46, dpi)),
                ("Mullvad", HitId::LinkMullvad, s(52, dpi)),
                ("IVPN", HitId::LinkIvpn, s(36, dpi)),
            ];
            let mut lx = card_b.right - s(14, dpi);
            for (lbl, lhit, lw) in link_specs.iter().rev() {
                lx -= *lw;
                let lrc = pt(lx, card_b_y + s(10, dpi), *lw, s(20, dpi));
                let lcol = if data.hovered == Some(*lhit) {
                    pal.accent_hover
                } else {
                    pal.accent
                };
                cv.text_line(lrc, lbl, lcol, f_small, 1);
                data.hits.push((lrc, *lhit));
                lx -= s(6, dpi);
            }

            let drop_rc = pt(
                card_b.left + s(14, dpi),
                card_b_y + s(36, dpi),
                pane_w - s(28, dpi),
                s(62, dpi),
            );
            let drop_hov = data.hovered == Some(HitId::DropBrowseConfs);
            let drop_press = data.pressed == Some(HitId::DropBrowseConfs);
            cv.round_box(
                drop_rc,
                s(4, dpi) as f32,
                if drop_press {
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
                drop_rc.left + s(26, dpi),
                drop_rc.top + s(31, dpi),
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
                    .map(|p| {
                        p.file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned()
                    })
                    .collect();
                let extra = if data.state.staged_confs.len() > 3 {
                    format!(" +{} more", data.state.staged_confs.len() - 3)
                } else {
                    String::new()
                };
                format!(
                    "{} staged: {}{}",
                    data.state.staged_confs.len(),
                    names.join(", "),
                    extra
                )
            } else if data.state.existing_pool_count > 0 {
                format!(
                    "{} server(s) in pool — drop or click to add more",
                    data.state.existing_pool_count
                )
            } else {
                "Drop .conf files here, or click to browse".to_string()
            };
            let drop_tx = drop_rc.left + s(48, dpi);
            let drop_tw = (drop_rc.right - drop_tx) - s(14, dpi);
            cv.text_line(
                pt(drop_tx, drop_rc.top + s(11, dpi), drop_tw, s(20, dpi)),
                &drop_main,
                if data.state.staged_confs.is_empty() {
                    pal.text
                } else {
                    pal.status_ok
                },
                f_body,
                0,
            );
            cv.text_line(
                pt(drop_tx, drop_rc.top + s(32, dpi), drop_tw, s(16, dpi)),
                "PreUp/PostUp hooks stripped · Locked in C:\\ProgramData\\LARP",
                pal.text_muted,
                f_small,
                0,
            );
            data.hits.push((drop_rc, HitId::DropBrowseConfs));

            let mtu_y = drop_rc.bottom + s(12, dpi);
            let mtu_sw = pt(card_b.right - s(56, dpi), mtu_y, s(40, dpi), s(20, dpi));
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
            let text_limit = if data.state.staged_confs.is_empty() {
                pane_w - s(84, dpi)
            } else {
                let clr_rc = pt(mtu_sw.left - s(64, dpi), mtu_y - s(3, dpi), s(54, dpi), s(26, dpi));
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
                pane_w - s(152, dpi)
            };
            cv.text_line(
                pt(card_b.left + s(16, dpi), mtu_y, text_limit, s(20, dpi)),
                "Set MTU = 1280 when omitted",
                pal.text_sec,
                f_body,
                0,
            );
            data.hits.push((
                pt(
                    card_b.left + s(16, dpi),
                    mtu_y - s(4, dpi),
                    text_limit + s(56, dpi),
                    s(28, dpi),
                ),
                HitId::ToggleMtu1280,
            ));

            // Card C: Everyday Preferences (2 Settings rows)
            let card_c_y = card_b.bottom + s(8, dpi);
            let card_c = pt(pane_x, card_c_y, pane_w, s(84, dpi));
            cv.round_box(card_c, r_card, pal.card, pal.stroke, 1.0, card_sheen);
            cv.fill_rect(
                pt(card_c.left + 1, card_c_y + s(42, dpi), pane_w - 2, 1),
                pal.divider,
            );

            let row1 = pt(card_c.left, card_c_y, pane_w, s(42, dpi));
            cv.text_line(
                pt(card_c.left + s(16, dpi), card_c_y, pane_w - s(84, dpi), s(42, dpi)),
                "Start LARP when Windows signs in",
                pal.text,
                f_body,
                0,
            );
            draw_toggle_switch(
                &mut cv,
                pt(card_c.right - s(56, dpi), card_c_y + s(11, dpi), s(40, dpi), s(20, dpi)),
                data.state.opt_autostart,
                false,
                data.hovered == Some(HitId::ToggleAutostart),
                data.pressed == Some(HitId::ToggleAutostart),
                dpi,
                pal,
            );
            data.hits.push((row1, HitId::ToggleAutostart));

            let row2_y = card_c_y + s(42, dpi);
            let row2 = pt(card_c.left, row2_y, pane_w, s(42, dpi));
            cv.text_line(
                pt(card_c.left + s(16, dpi), row2_y, pane_w - s(84, dpi), s(42, dpi)),
                "Auto-protect untrusted Wi-Fi networks",
                pal.text,
                f_body,
                0,
            );
            draw_toggle_switch(
                &mut cv,
                pt(card_c.right - s(56, dpi), row2_y + s(11, dpi), s(40, dpi), s(20, dpi)),
                data.state.opt_wifi_autoprotect,
                false,
                data.hovered == Some(HitId::ToggleWifiProtect),
                data.pressed == Some(HitId::ToggleWifiProtect),
                dpi,
                pal,
            );
            data.hits.push((row2, HitId::ToggleWifiProtect));

            if let Some((ref msg, is_err)) = data.state.status_banner {
                cv.text_line(
                    pt(pane_x, card_c.bottom + s(8, dpi), pane_w, s(18, dpi)),
                    msg,
                    if is_err { pal.status_warn } else { pal.status_ok },
                    f_small,
                    0,
                );
            }
        }
        WizardStep::Ready => {
            draw_brand_chameleon(&mut cv, pane_x, top_y + s(3, dpi), s(42, dpi));
            cv.text_line(
                pt(pane_x + s(56, dpi), top_y, pane_w - s(56, dpi), s(28, dpi)),
                "Setup complete",
                pal.text,
                f_page_title,
                0,
            );
            cv.text_line(
                pt(
                    pane_x + s(56, dpi),
                    top_y + s(30, dpi),
                    pane_w - s(56, dpi),
                    s(18, dpi),
                ),
                "Ready in your system tray. Left-click the tray icon to switch modes.",
                pal.text_sec,
                f_body,
                0,
            );

            let table_y = top_y + s(66, dpi);
            let row_h = s(40, dpi);
            let sum_rc = pt(pane_x, table_y, pane_w, row_h * 4);
            cv.round_box(sum_rc, r_card, pal.card, pal.stroke, 1.0, card_sheen);

            let warp_summary = if data.state.warp_unlocked {
                ("Headless MASQUE ready", pal.status_ok)
            } else if data.state.warp_service_present {
                ("Installed (unlock anytime in Preferences)", pal.status_warn)
            } else {
                ("Not installed", pal.text_muted)
            };
            let vpn_summary = if data.state.existing_pool_count > 0 {
                (
                    format!(
                        "{} server(s) ready in Smart Pool",
                        data.state.existing_pool_count
                    ),
                    pal.status_ok,
                )
            } else if !data.state.staged_confs.is_empty() {
                ("Importing staged profiles...".to_string(), pal.accent)
            } else {
                ("No profiles added yet".to_string(), pal.text_muted)
            };

            let rows = [
                (
                    "Cloudflare WARP",
                    warp_summary.0.to_string(),
                    Some(warp_summary.1),
                ),
                ("VPN Smart Pool", vpn_summary.0, Some(vpn_summary.1)),
                (
                    "Start with Windows",
                    if data.state.opt_autostart {
                        "Enabled".to_string()
                    } else {
                        "Disabled".to_string()
                    },
                    None,
                ),
                (
                    "Wi-Fi Auto-Protect",
                    if data.state.opt_wifi_autoprotect {
                        "Enabled".to_string()
                    } else {
                        "Disabled".to_string()
                    },
                    None,
                ),
            ];

            for (i, (k, v, dot_opt)) in rows.iter().enumerate() {
                let ry = table_y + (i as i32) * row_h;
                if i > 0 {
                    cv.fill_rect(pt(sum_rc.left + 1, ry, pane_w - 2, 1), pal.divider);
                }
                cv.text_line(
                    pt(sum_rc.left + s(16, dpi), ry, s(150, dpi), row_h),
                    k,
                    pal.text_sec,
                    f_body,
                    0,
                );
                let val_x = sum_rc.left + s(174, dpi);
                let text_off = if let Some(dc) = dot_opt {
                    draw_status_dot(&mut cv, val_x + s(4, dpi), ry + row_h / 2, s(7, dpi), *dc);
                    s(16, dpi)
                } else {
                    0
                };
                cv.text_line(
                    pt(
                        val_x + text_off,
                        ry,
                        pane_w - s(190, dpi) - text_off,
                        row_h,
                    ),
                    v,
                    pal.text,
                    f_body,
                    0,
                );
            }

            // Live Taskbar Icon Legend Strip (teaches first-time users what each tray state means)
            let leg_y = sum_rc.bottom + s(12, dpi);
            let leg_h = s(52, dpi);
            let leg_rc = pt(pane_x, leg_y, pane_w, leg_h);
            cv.round_box(leg_rc, r_card, pal.layer, pal.stroke, 1.0, 0.0);

            let legend = [
                (IconState::Normal, "Direct ISP"),
                (IconState::Warp, "WARP"),
                (IconState::Vpn, "VPN Pool"),
                (IconState::Error, "Alert"),
            ];
            let col_w = (pane_w - s(24, dpi)) / 4;
            for (idx, (ic_st, lbl)) in legend.iter().enumerate() {
                let lx = leg_rc.left + s(14, dpi) + (idx as i32) * col_w;
                draw_chameleon_mark(
                    &mut cv,
                    lx,
                    leg_y + s(15, dpi),
                    s(22, dpi),
                    *ic_st,
                    !data.state.dark,
                );
                cv.text_line(
                    pt(lx + s(28, dpi), leg_y, col_w - s(30, dpi), leg_h),
                    lbl,
                    pal.text_sec,
                    f_small,
                    0,
                );
            }

            cv.text_line(
                pt(pane_x, leg_rc.bottom + s(10, dpi), pane_w, s(16, dpi)),
                "Reopen Setup anytime from the LARP tray panel.",
                pal.text_muted,
                f_small,
                0,
            );
        }
    }

    // --- Bottom Action Bar ---
    let foot_y = ch - foot_h;
    cv.fill_rect(pt(rail_w + 1, foot_y, cw - rail_w - 1, foot_h), pal.layer);
    cv.fill_rect(pt(rail_w + 1, foot_y, cw - rail_w - 1, 1), pal.divider);

    let btn_h = s(32, dpi);
    let btn_y = foot_y + (foot_h - btn_h) / 2;
    let prim_w = s(116, dpi);
    let sec_w = s(86, dpi);

    let prim_rc = pt(cw - pad_x - prim_w, btn_y, prim_w, btn_h);
    let prim_lbl = match data.state.step {
        WizardStep::Engines => "Next",
        WizardStep::Configure => {
            if data.state.needs_uac_elevation() {
                "Apply (1 UAC)"
            } else {
                "Apply"
            }
        }
        WizardStep::Ready => "Finish",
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
        WizardStep::Configure | WizardStep::Ready => {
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

unsafe fn handle_hit(hwnd: HWND, data: &mut WizardWindowData, hit: HitId) {
    match hit {
        HitId::Step1 => {
            data.state.step = WizardStep::Engines;
            data.state.status_banner = None;
        }
        HitId::Step2 => {
            data.state.step = WizardStep::Configure;
            data.state.status_banner = None;
        }
        HitId::Step3 => {
            data.state.step = WizardStep::Ready;
            data.state.status_banner = None;
        }
        HitId::InstallWarp => {
            if let Err(e) = launch_winget_install("Cloudflare.Warp") {
                data.state.status_banner = Some((e, true));
            } else {
                data.state.installing_warp = true;
                data.state.status_banner =
                    Some(("Installing Cloudflare WARP via winget...".to_string(), false));
                data.wiz_refresh_ticks = 0;
                let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 2000, None);
            }
        }
        HitId::InstallWg => {
            if let Err(e) = launch_winget_install("WireGuard.WireGuard") {
                data.state.status_banner = Some((e, true));
            } else {
                data.state.installing_wg = true;
                data.state.status_banner =
                    Some(("Installing WireGuard via winget...".to_string(), false));
                data.wiz_refresh_ticks = 0;
                let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 2000, None);
            }
        }
        HitId::DownloadAwg => {
            open_url(
                hwnd,
                "https://github.com/amnezia-vpn/amneziawg-windows-client/releases",
            );
        }
        HitId::ToggleWarpHeadless => {
            if data.state.warp_service_present && !data.state.warp_unlocked {
                data.state.opt_enable_headless_warp = !data.state.opt_enable_headless_warp;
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
        HitId::ToggleAutostart => data.state.opt_autostart = !data.state.opt_autostart,
        HitId::ToggleWifiProtect => {
            data.state.opt_wifi_autoprotect = !data.state.opt_wifi_autoprotect
        }
        HitId::BtnRefresh => {
            let theme = AppConfig::load().theme;
            data.state.refresh_live(theme);
            apply_fluent_dwm_chrome(hwnd, data.state.dark, false);
        }
        HitId::BtnSkip => {
            finish_wizard_and_notify(hwnd, data);
            return;
        }
        HitId::BtnBack => match data.state.step {
            WizardStep::Configure => data.state.step = WizardStep::Engines,
            WizardStep::Ready => data.state.step = WizardStep::Configure,
            WizardStep::Engines => {}
        },
        HitId::BtnPrimary => match data.state.step {
            WizardStep::Engines => {
                data.state.step = WizardStep::Configure;
                data.state.status_banner = None;
            }
            WizardStep::Configure => {
                if !data.state.staged_confs.is_empty()
                    && !data.state.wg_installed
                    && !data.state.awg_installed
                {
                    data.state.status_banner = Some((
                        "Install WireGuard or AmneziaWG in Engines before importing .conf files."
                            .to_string(),
                        true,
                    ));
                    let _ = InvalidateRect(hwnd, None, false);
                    return;
                }

                let mut cfg = AppConfig::load();
                cfg.wifi_autoprotect = data.state.opt_wifi_autoprotect;
                cfg.setup_completed = true;
                cfg.save();
                let _ = set_autostart(data.state.opt_autostart);

                if data.state.needs_uac_elevation() {
                    let sid = match current_user_sid() {
                        Ok(s) => s,
                        Err(e) => {
                            data.state.status_banner = Some((e, true));
                            let _ = InvalidateRect(hwnd, None, false);
                            return;
                        }
                    };
                    let pool_str = vpn_pool_path().to_string_lossy().into_owned();
                    if let Some(args) = data.state.build_batch_cli_args(&sid, &pool_str) {
                        data.pool_count_before_apply = data.state.existing_pool_count;
                        match launch_elevated_self(hwnd, &args) {
                            Ok(()) => {
                                log_line("Wizard launched single-UAC batch setup");
                                data.state.step = WizardStep::Ready;
                                data.state.status_banner = None;
                                data.step_hint_ticks = 0;
                                let _ = SetTimer(hwnd, ID_TIMER_STEP_HINT, 1000, None);
                            }
                            Err(_) => {
                                data.state.status_banner = Some((
                                    "UAC approval was cancelled — click Apply (1 UAC) to retry."
                                        .to_string(),
                                    true,
                                ));
                            }
                        }
                    }
                } else {
                    data.state.step = WizardStep::Ready;
                    data.state.status_banner = None;
                }
            }
            WizardStep::Ready => {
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
                let theme = AppConfig::load().theme;
                d.state.refresh_live(theme);
                if d.state.existing_pool_count > d.pool_count_before_apply {
                    d.state.staged_confs.clear();
                }
                apply_fluent_dwm_chrome(hwnd, d.state.dark, false);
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
            if !ptr.is_null() && (*ptr).hovered.is_some() {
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
                    .map(|(_, id)| *id);
                let prev_pressed = (*ptr).pressed.take();
                let _ = InvalidateRect(hwnd, None, false);
                if let Some(hit) = clicked {
                    if prev_pressed.is_none() || prev_pressed == Some(hit) {
                        handle_hit(hwnd, &mut *ptr, hit);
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
                        Some((format!("Staged {added} .conf file(s) via drag & drop."), false));
                } else {
                    (*ptr).state.status_banner =
                        Some(("Please drop WireGuard/AmneziaWG .conf files.".to_string(), true));
                }
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            if !ptr.is_null() {
                let vk = wparam.0 as u16;
                if vk == VK_RETURN.0 {
                    handle_hit(hwnd, &mut *ptr, HitId::BtnPrimary);
                } else if vk == VK_ESCAPE.0 {
                    let d = &*ptr;
                    if d.notify_hwnd_raw != 0 {
                        let _ = PostMessageW(
                            HWND(d.notify_hwnd_raw as *mut core::ffi::c_void),
                            d.notify_msg,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                    let _ = DestroyWindow(hwnd);
                } else if vk == 0x31 {
                    handle_hit(hwnd, &mut *ptr, HitId::Step1);
                } else if vk == 0x32 {
                    handle_hit(hwnd, &mut *ptr, HitId::Step2);
                } else if vk == 0x33 {
                    handle_hit(hwnd, &mut *ptr, HitId::Step3);
                }
            }
            LRESULT(0)
        }
        WM_ACTIVATE => {
            if (wparam.0 & 0xffff) != 0 && !ptr.is_null() {
                let theme = AppConfig::load().theme;
                (*ptr).state.refresh_live(theme);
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
                    let theme = AppConfig::load().theme;
                    d.state.refresh_live(theme);
                    let _ = InvalidateRect(hwnd, None, false);
                    if (!d.state.installing_warp && !d.state.installing_wg)
                        || d.wiz_refresh_ticks >= 60
                    {
                        let _ = KillTimer(hwnd, ID_TIMER_WIZ_REFRESH);
                    }
                } else if wparam.0 == ID_TIMER_STEP_HINT {
                    d.step_hint_ticks = d.step_hint_ticks.saturating_add(1);
                    let theme = AppConfig::load().theme;
                    d.state.refresh_live(theme);
                    if d.state.existing_pool_count > d.pool_count_before_apply {
                        d.state.staged_confs.clear();
                    }
                    let _ = InvalidateRect(hwnd, None, false);
                    if !d.state.needs_uac_elevation() || d.step_hint_ticks >= 25 {
                        let _ = KillTimer(hwnd, ID_TIMER_STEP_HINT);
                        if d.notify_hwnd_raw != 0 {
                            let _ = PostMessageW(
                                HWND(d.notify_hwnd_raw as *mut core::ffi::c_void),
                                d.notify_msg,
                                WPARAM(0),
                                LPARAM(0),
                            );
                        }
                    }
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

pub fn show_setup_wizard(cfg: &AppConfig, notify_hwnd_raw: isize, notify_msg: u32) {
    let existing = WIZARD_HWND.load(Ordering::SeqCst);
    if existing != 0 {
        unsafe {
            let h = HWND(existing as *mut core::ffi::c_void);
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
            if d >= 96 {
                d
            } else {
                96
            }
        };
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let (win_w, win_h) = outer_size_for_client(WIZ_W_DIP, WIZ_H_DIP, style, dpi);
        let scr_w = GetSystemMetrics(SM_CXSCREEN);
        let scr_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((scr_w - win_w) / 2).max(20);
        let pos_y = ((scr_h - win_h) / 2).max(20);

        let initial_state = WizardState::scan_system(cfg);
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
            step_hint_ticks: 0,
            wiz_refresh_ticks: 0,
        }));

        let title = to_wide("LARP Setup");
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
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    WPARAM(ICON_BIG as usize),
                    LPARAM(app_icon.0 as isize),
                );
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    WPARAM(ICON_SMALL as usize),
                    LPARAM(app_icon.0 as isize),
                );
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

pub fn should_auto_open_wizard(cfg: &AppConfig, pool_len: usize, force_flag: bool) -> bool {
    force_flag || (!cfg.setup_completed && pool_len == 0 && !can_control_warp_without_admin())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> WizardState {
        WizardState {
            step: WizardStep::Engines,
            dark: true,
            warp_installed: true,
            warp_service_present: true,
            warp_unlocked: false,
            wg_installed: true,
            awg_installed: false,
            existing_pool_count: 0,
            opt_enable_headless_warp: true,
            opt_mtu_1280: true,
            opt_autostart: true,
            opt_wifi_autoprotect: false,
            staged_confs: Vec::new(),
            installing_warp: false,
            installing_wg: false,
            status_banner: None,
        }
    }

    #[test]
    fn filters_and_deduplicates_dropped_conf_files() {
        let mut st = sample_state();
        let added = st.add_staged_confs(vec![
            PathBuf::from(r"C:\tmp\sg1.conf"),
            PathBuf::from(r"C:\tmp\notes.txt"),
            PathBuf::from(r"C:\tmp\sg1.conf"),
            PathBuf::from(r"C:\tmp\JP.CONF"),
        ]);
        assert_eq!(added, 2);
        assert_eq!(st.staged_confs.len(), 2);
    }

    #[test]
    fn builds_single_uac_batch_cli_arguments() {
        let mut st = sample_state();
        assert!(st.needs_uac_elevation());
        st.add_staged_confs(vec![PathBuf::from(r"C:\My Configs\sg-free.conf")]);

        let args = st
            .build_batch_cli_args(
                "S-1-5-21-100-200-300-1001",
                r"C:\Users\Test User\AppData\Local\LARP\vpn_pool.ini",
            )
            .expect("uac batch expected");
        assert!(args.contains("--enable-warp"));
        assert!(args.contains("--import \"C:\\My Configs\\sg-free.conf\""));
        assert!(args.contains("--mtu-1280"));
        assert!(args.contains("--user-sid S-1-5-21-100-200-300-1001"));
    }

    #[test]
    fn skips_uac_when_already_unlocked_and_no_confs_staged() {
        let mut st = sample_state();
        st.warp_unlocked = true;
        st.opt_enable_headless_warp = false;
        assert!(!st.needs_uac_elevation());
        assert!(st
            .build_batch_cli_args("S-1-5-21-1-2-3-1001", r"C:\pool.ini")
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
        let (msg, is_err) = st.status_banner.as_ref().expect("banner set");
        assert!(!is_err);
        assert_eq!(msg, "WireGuard installed.");

        // Concurrent installation transitions smoothly
        st.wg_installed = false;
        st.installing_warp = true;
        st.installing_wg = true;
        st.warp_installed = true;
        st.sync_install_progress_banner();
        assert!(!st.installing_warp);
        assert!(st.installing_wg);
        assert_eq!(
            st.status_banner.as_ref().unwrap().0,
            "Cloudflare WARP installed. Still installing WireGuard..."
        );

        st.wg_installed = true;
        st.sync_install_progress_banner();
        assert!(!st.installing_wg);
        assert_eq!(
            st.status_banner.as_ref().unwrap().0,
            "Cloudflare WARP and WireGuard installed — click Next to configure."
        );
    }
}
