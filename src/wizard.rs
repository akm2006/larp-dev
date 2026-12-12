use crate::config::{
    amneziawg_exe_path, is_autostart_enabled, is_system_apps_light_theme, log_line, set_autostart,
    to_wide, warp_cli_path, wireguard_exe_path, AppConfig, ThemeMode, APP_VERSION, SVC_CF_WARP,
};
use crate::icons::{render_icon_rgba, IconState};
use crate::pool::{load_vpn_pool, vpn_pool_path};
use crate::scm::{query_state, SvcState};
use crate::setup::{
    can_control_warp_without_admin, current_user_sid, launch_elevated_self,
    launch_winget_install, open_url, pick_conf_files, quote_win_arg,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, Ordering};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR,
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateDIBSection,
    CreateFontW, CreatePen, CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint,
    FillRect, GdiAlphaBlend, InvalidateRect, LineTo, MoveToEx, RoundRect, SelectObject,
    SetBkMode, SetTextColor, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, BLENDFUNCTION,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DIB_RGB_COLORS,
    DRAW_TEXT_FORMAT, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE,
    DT_VCENTER, DT_WORDBREAK, FF_SWISS, HDC, HFONT, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_DASH,
    PS_SOLID, SRCCOPY, TRANSPARENT,
};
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
    WM_ACTIVATE, WM_CREATE, WM_DESTROY, WM_DPICHANGED, WM_DROPFILES, WM_ERASEBKGND, WM_KEYDOWN,
    WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR, WM_SETICON, WM_TIMER,
    WINDOW_EX_STYLE, WNDCLASSW, WS_CAPTION, WS_CLIPCHILDREN, WS_MINIMIZEBOX, WS_OVERLAPPED,
    WS_SYSMENU,
};

const WM_MOUSELEAVE_MSG: u32 = 0x02A3;

const WIZ_W_DIP: i32 = 680;
const WIZ_H_DIP: i32 = 540;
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
    pub status_banner: Option<(String, bool)>, // (text, is_error)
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
            status_banner: None,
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
    tracking_mouse: bool,
    notify_hwnd_raw: isize,
    notify_msg: u32,
}

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
}

#[derive(Clone, Copy)]
struct Palette {
    bg: u32,
    surface: u32,
    surface_alt: u32,
    border: u32,
    border_hover: u32,
    text: u32,
    text_muted: u32,
    emerald: u32,
    emerald_hover: u32,
    orange: u32,
    amber: u32,
    pill_green_bg: u32,
    pill_green_fg: u32,
    pill_amber_bg: u32,
    pill_amber_fg: u32,
    pill_muted_bg: u32,
    pill_muted_fg: u32,
    btn_sec_bg: u32,
    btn_sec_hover: u32,
    btn_sec_fg: u32,
    link: u32,
}

fn palette(dark: bool) -> Palette {
    if dark {
        Palette {
            bg: rgb(14, 19, 28),          // #0E131C
            surface: rgb(22, 29, 43),     // #161D2B
            surface_alt: rgb(28, 37, 54), // #1C2536
            border: rgb(42, 54, 76),      // #2A364C
            border_hover: rgb(71, 95, 133),
            text: rgb(241, 245, 249),     // #F1F5F9
            text_muted: rgb(148, 163, 184),
            emerald: rgb(16, 185, 129),   // #10B981
            emerald_hover: rgb(5, 150, 105),
            orange: rgb(246, 130, 31),
            amber: rgb(245, 158, 11),
            pill_green_bg: rgb(14, 58, 46),
            pill_green_fg: rgb(110, 231, 183),
            pill_amber_bg: rgb(66, 42, 14),
            pill_amber_fg: rgb(252, 211, 77),
            pill_muted_bg: rgb(33, 42, 58),
            pill_muted_fg: rgb(148, 163, 184),
            btn_sec_bg: rgb(32, 41, 58),
            btn_sec_hover: rgb(46, 58, 82),
            btn_sec_fg: rgb(226, 232, 240),
            link: rgb(56, 189, 248),
        }
    } else {
        Palette {
            bg: rgb(248, 250, 252),       // #F8FAFC
            surface: rgb(255, 255, 255),  // #FFFFFF
            surface_alt: rgb(241, 245, 249),
            border: rgb(203, 213, 225),   // #CBD5E1
            border_hover: rgb(100, 116, 139),
            text: rgb(15, 23, 42),        // #0F172A
            text_muted: rgb(71, 85, 105),
            emerald: rgb(16, 185, 129),
            emerald_hover: rgb(5, 150, 105),
            orange: rgb(234, 88, 12),
            amber: rgb(217, 119, 6),
            pill_green_bg: rgb(209, 250, 229),
            pill_green_fg: rgb(6, 95, 70),
            pill_amber_bg: rgb(254, 243, 199),
            pill_amber_fg: rgb(146, 64, 14),
            pill_muted_bg: rgb(226, 232, 240),
            pill_muted_fg: rgb(71, 85, 105),
            btn_sec_bg: rgb(226, 232, 240),
            btn_sec_hover: rgb(203, 213, 225),
            btn_sec_fg: rgb(15, 23, 42),
            link: rgb(2, 132, 199),
        }
    }
}

fn s(dip: i32, dpi: u32) -> i32 {
    (dip * (dpi as i32) + 48) / 96
}

fn pt(x: i32, y: i32, w: i32, h: i32) -> RECT {
    RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}

unsafe fn make_font(px_height: i32, weight: i32, face: &str) -> HFONT {
    let wface = to_wide(face);
    CreateFontW(
        -px_height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET.0 as u32,
        OUT_DEFAULT_PRECIS.0 as u32,
        CLIP_DEFAULT_PRECIS.0 as u32,
        CLEARTYPE_QUALITY.0 as u32,
        DEFAULT_PITCH.0 as u32 | FF_SWISS.0 as u32,
        PCWSTR(wface.as_ptr()),
    )
}

unsafe fn draw_round_box(
    hdc: HDC,
    rc: RECT,
    radius: i32,
    fill: u32,
    stroke: u32,
    stroke_w: i32,
    dashed: bool,
) {
    let pen_style = if dashed { PS_DASH } else { PS_SOLID };
    let pen = CreatePen(pen_style, stroke_w, COLORREF(stroke));
    let brush = CreateSolidBrush(COLORREF(fill));
    let old_pen = SelectObject(hdc, pen);
    let old_brush = SelectObject(hdc, brush);
    let _ = RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_brush);
    let _ = DeleteObject(pen);
    let _ = DeleteObject(brush);
}

unsafe fn draw_text_line(
    hdc: HDC,
    mut rc: RECT,
    text: &str,
    color: u32,
    font: HFONT,
    align: u32,
) {
    let old_f = SelectObject(hdc, font);
    SetTextColor(hdc, COLORREF(color));
    let mut w: Vec<u16> = text.encode_utf16().collect();
    if w.is_empty() {
        SelectObject(hdc, old_f);
        return;
    }
    let flags = DRAW_TEXT_FORMAT(align) | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX;
    let _ = DrawTextW(hdc, &mut w, &mut rc, flags);
    SelectObject(hdc, old_f);
}

unsafe fn draw_text_wrap(hdc: HDC, mut rc: RECT, text: &str, color: u32, font: HFONT) {
    let old_f = SelectObject(hdc, font);
    SetTextColor(hdc, COLORREF(color));
    let mut w: Vec<u16> = text.encode_utf16().collect();
    if !w.is_empty() {
        let _ = DrawTextW(hdc, &mut w, &mut rc, DT_LEFT | DT_WORDBREAK | DT_NOPREFIX);
    }
    SelectObject(hdc, old_f);
}

unsafe fn draw_chameleon_badge(hdc: HDC, x: i32, y: i32, size: i32, state: IconState) {
    let squircle = pt(x, y, size, size);
    draw_round_box(
        hdc,
        squircle,
        size / 3,
        rgb(20, 26, 38),
        rgb(48, 62, 88),
        1,
        false,
    );

    let icon_sz = (size * 3 / 4).clamp(16, 48);
    let pixels = render_icon_rgba(state, icon_sz, false);

    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: icon_sz,
        biHeight: -icon_sz,
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        ..Default::default()
    };
    let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
    let Ok(dib) = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, None, 0) else {
        return;
    };
    if !dib.is_invalid() && !bits.is_null() {
        let dst = std::slice::from_raw_parts_mut(bits as *mut u32, (icon_sz * icon_sz) as usize);
        dst.copy_from_slice(&pixels);
        let src_dc = CreateCompatibleDC(hdc);
        let old = SelectObject(src_dc, dib);
        let off = (size - icon_sz) / 2;
        let bf = BLENDFUNCTION {
            BlendOp: 0, // AC_SRC_OVER
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: 1, // AC_SRC_ALPHA
        };
        let _ = GdiAlphaBlend(
            hdc,
            x + off,
            y + off,
            icon_sz,
            icon_sz,
            src_dc,
            0,
            0,
            icon_sz,
            icon_sz,
            bf,
        );
        SelectObject(src_dc, old);
        let _ = DeleteDC(src_dc);
    }
    if !dib.is_invalid() {
        let _ = DeleteObject(dib);
    }
}

unsafe fn draw_checkbox(
    hdc: HDC,
    rc: RECT,
    checked: bool,
    disabled: bool,
    hovered: bool,
    pal: Palette,
) {
    let (fill, stroke) = if disabled {
        (pal.surface_alt, pal.border)
    } else if checked {
        (pal.emerald, pal.emerald)
    } else if hovered {
        (pal.surface_alt, pal.border_hover)
    } else {
        (pal.surface_alt, pal.border)
    };
    draw_round_box(hdc, rc, 6, fill, stroke, 1, false);
    if checked {
        let w = rc.right - rc.left;
        let h = rc.bottom - rc.top;
        let pen = CreatePen(PS_SOLID, 2, COLORREF(rgb(255, 255, 255)));
        let old_pen = SelectObject(hdc, pen);
        let _ = MoveToEx(hdc, rc.left + w * 24 / 100, rc.top + h * 52 / 100, None);
        let _ = LineTo(hdc, rc.left + w * 43 / 100, rc.top + h * 72 / 100);
        let _ = LineTo(hdc, rc.left + w * 78 / 100, rc.top + h * 30 / 100);
        SelectObject(hdc, old_pen);
        let _ = DeleteObject(pen);
    }
}

unsafe fn paint_wizard(hwnd: HWND, data: &mut WizardWindowData) {
    let mut ps = PAINTSTRUCT::default();
    let hdc = BeginPaint(hwnd, &mut ps);
    let mut client = RECT::default();
    let _ = GetClientRect(hwnd, &mut client);
    let cw = (client.right - client.left).max(1);
    let ch = (client.bottom - client.top).max(1);

    let mem_dc = CreateCompatibleDC(hdc);
    let mem_bmp = CreateCompatibleBitmap(hdc, cw, ch);
    let old_bmp = SelectObject(mem_dc, mem_bmp);
    SetBkMode(mem_dc, TRANSPARENT);

    let dpi = data.dpi;
    let pal = palette(data.state.dark);
    data.hits.clear();

    let bg_brush = CreateSolidBrush(COLORREF(pal.bg));
    FillRect(mem_dc, &client, bg_brush);
    let _ = DeleteObject(bg_brush);

    let f_title = make_font(s(20, dpi), 600, "Segoe UI Variable Display");
    let f_h2 = make_font(s(17, dpi), 700, "Segoe UI");
    let f_card = make_font(s(14, dpi), 600, "Segoe UI");
    let f_body = make_font(s(13, dpi), 400, "Segoe UI");
    let f_small = make_font(s(11, dpi), 600, "Segoe UI");

    let pad = s(28, dpi);
    let inner_w = cw - pad * 2;

    // --- Header: Chameleon Mark + LARP Setup + Stepper Pills ---
    draw_chameleon_badge(mem_dc, pad, s(18, dpi), s(38, dpi), IconState::Vpn);
    draw_text_line(
        mem_dc,
        pt(pad + s(48, dpi), s(17, dpi), s(210, dpi), s(22, dpi)),
        "LARP Setup",
        pal.text,
        f_title,
        DT_LEFT.0,
    );
    draw_text_line(
        mem_dc,
        pt(pad + s(48, dpi), s(40, dpi), s(240, dpi), s(16, dpi)),
        &format!("v{APP_VERSION} · Lightweight Adaptive Routing"),
        pal.text_muted,
        f_small,
        DT_LEFT.0,
    );

    let steps = [
        (WizardStep::Engines, "1  Engines", HitId::Step1),
        (WizardStep::Configure, "2  Configure", HitId::Step2),
        (WizardStep::Ready, "3  Ready", HitId::Step3),
    ];
    let pill_w = s(88, dpi);
    let pill_h = s(26, dpi);
    let pill_gap = s(8, dpi);
    let pills_x0 = cw - pad - (pill_w * 3 + pill_gap * 2);
    for (idx, (st_kind, st_lbl, hid)) in steps.iter().enumerate() {
        let px = pills_x0 + (idx as i32) * (pill_w + pill_gap);
        let prc = pt(px, s(24, dpi), pill_w, pill_h);
        let active = data.state.step == *st_kind;
        let hov = data.hovered == Some(*hid);
        let (pfill, pstroke, pfg) = if active {
            (pal.emerald, pal.emerald, rgb(255, 255, 255))
        } else if hov {
            (pal.btn_sec_hover, pal.border_hover, pal.text)
        } else {
            (pal.surface, pal.border, pal.text_muted)
        };
        draw_round_box(mem_dc, prc, s(13, dpi), pfill, pstroke, 1, false);
        draw_text_line(mem_dc, prc, st_lbl, pfg, f_small, DT_CENTER.0);
        data.hits.push((prc, *hid));
    }

    // Subtle divider under header
    let div_rc = pt(pad, s(70, dpi), inner_w, 1);
    let div_brush = CreateSolidBrush(COLORREF(pal.border));
    FillRect(mem_dc, &div_rc, div_brush);
    let _ = DeleteObject(div_brush);

    // --- Main Body per Step ---
    let body_y = s(86, dpi);
    match data.state.step {
        WizardStep::Engines => {
            draw_text_line(
                mem_dc,
                pt(pad, body_y, inner_w, s(24, dpi)),
                "Check your network engines",
                pal.text,
                f_h2,
                DT_LEFT.0,
            );
            draw_text_line(
                mem_dc,
                pt(pad, body_y + s(26, dpi), inner_w, s(18, dpi)),
                "LARP manages Windows' native VPN & WARP engines directly — zero heavy GUIs running idle.",
                pal.text_muted,
                f_body,
                DT_LEFT.0,
            );

            let card_h = s(86, dpi);
            let card_gap = s(12, dpi);
            let cards = [
                (
                    "Cloudflare WARP",
                    "Fast everyday privacy using official headless MASQUE (replaces ~490 MB GUI).",
                    data.state.warp_installed || data.state.warp_service_present,
                    HitId::InstallWarp,
                    "Install (winget)",
                    false,
                ),
                (
                    "WireGuard for Windows",
                    "Kernel-mode WireGuardNT tunnel driver for Proton, Mullvad, or custom .conf.",
                    data.state.wg_installed,
                    HitId::InstallWg,
                    "Install (winget)",
                    false,
                ),
                (
                    "AmneziaWG",
                    "Optional obfuscated WireGuard engine for networks that block standard UDP.",
                    data.state.awg_installed,
                    HitId::DownloadAwg,
                    "Download",
                    true,
                ),
            ];

            for (i, (title, desc, installed, action_hit, btn_txt, optional)) in
                cards.iter().enumerate()
            {
                let cy = body_y + s(58, dpi) + (i as i32) * (card_h + card_gap);
                let crc = pt(pad, cy, inner_w, card_h);
                draw_round_box(mem_dc, crc, s(10, dpi), pal.surface, pal.border, 1, false);

                // Accent dot
                let dot_col = if *installed {
                    pal.emerald
                } else if *optional {
                    pal.text_muted
                } else {
                    pal.amber
                };
                draw_round_box(
                    mem_dc,
                    pt(pad + s(16, dpi), cy + s(19, dpi), s(10, dpi), s(10, dpi)),
                    s(5, dpi),
                    dot_col,
                    dot_col,
                    1,
                    false,
                );

                draw_text_line(
                    mem_dc,
                    pt(pad + s(34, dpi), cy + s(12, dpi), s(320, dpi), s(22, dpi)),
                    title,
                    pal.text,
                    f_card,
                    DT_LEFT.0,
                );
                draw_text_wrap(
                    mem_dc,
                    pt(pad + s(34, dpi), cy + s(38, dpi), inner_w - s(170, dpi), s(38, dpi)),
                    desc,
                    pal.text_muted,
                    f_body,
                );

                let pill_rect = pt(
                    crc.right - s(124, dpi),
                    cy + s(27, dpi),
                    s(108, dpi),
                    s(30, dpi),
                );
                if *installed {
                    draw_round_box(
                        mem_dc,
                        pill_rect,
                        s(15, dpi),
                        pal.pill_green_bg,
                        pal.pill_green_bg,
                        1,
                        false,
                    );
                    draw_text_line(
                        mem_dc,
                        pill_rect,
                        "Installed  ✓",
                        pal.pill_green_fg,
                        f_small,
                        DT_CENTER.0,
                    );
                } else {
                    let hov = data.hovered == Some(*action_hit);
                    let (bfill, bstroke, bfg) = if *optional {
                        (
                            if hov { pal.btn_sec_hover } else { pal.btn_sec_bg },
                            pal.border,
                            pal.btn_sec_fg,
                        )
                    } else {
                        (
                            if hov { pal.emerald_hover } else { pal.emerald },
                            pal.emerald,
                            rgb(255, 255, 255),
                        )
                    };
                    draw_round_box(mem_dc, pill_rect, s(15, dpi), bfill, bstroke, 1, false);
                    draw_text_line(mem_dc, pill_rect, btn_txt, bfg, f_small, DT_CENTER.0);
                    data.hits.push((pill_rect, *action_hit));
                }
            }
        }
        WizardStep::Configure => {
            draw_text_line(
                mem_dc,
                pt(pad, body_y, inner_w, s(24, dpi)),
                "Configure headless WARP & VPN profiles",
                pal.text,
                f_h2,
                DT_LEFT.0,
            );
            draw_text_line(
                mem_dc,
                pt(pad, body_y + s(26, dpi), inner_w, s(18, dpi)),
                "Everything applies in one single UAC prompt — daily switching afterwards needs zero prompts.",
                pal.text_muted,
                f_body,
                DT_LEFT.0,
            );

            // Card A: Headless WARP Unlock
            let card_a = pt(pad, body_y + s(54, dpi), inner_w, s(66, dpi));
            draw_round_box(mem_dc, card_a, s(10, dpi), pal.surface, pal.border, 1, false);
            let cb_warp = pt(card_a.left + s(16, dpi), card_a.top + s(23, dpi), s(20, dpi), s(20, dpi));
            let warp_disabled = !data.state.warp_service_present || data.state.warp_unlocked;
            draw_checkbox(
                mem_dc,
                cb_warp,
                data.state.warp_unlocked || data.state.opt_enable_headless_warp,
                warp_disabled,
                data.hovered == Some(HitId::ToggleWarpHeadless),
                pal,
            );
            if !warp_disabled {
                data.hits.push((
                    pt(card_a.left, card_a.top, inner_w - s(130, dpi), s(66, dpi)),
                    HitId::ToggleWarpHeadless,
                ));
            }
            draw_text_line(
                mem_dc,
                pt(card_a.left + s(48, dpi), card_a.top + s(12, dpi), inner_w - s(176, dpi), s(20, dpi)),
                "Enable Headless WARP & disable GUI autostart",
                if data.state.warp_service_present { pal.text } else { pal.text_muted },
                f_card,
                DT_LEFT.0,
            );
            draw_text_line(
                mem_dc,
                pt(card_a.left + s(48, dpi), card_a.top + s(34, dpi), inner_w - s(176, dpi), s(18, dpi)),
                if !data.state.warp_service_present {
                    "Install Cloudflare WARP in Step 1 to unlock headless MASQUE."
                } else {
                    "Scoped start/stop permissions for your user (saves ~490 MB RAM)."
                },
                pal.text_muted,
                f_body,
                DT_LEFT.0,
            );
            let w_pill = pt(card_a.right - s(118, dpi), card_a.top + s(20, dpi), s(102, dpi), s(26, dpi));
            if data.state.warp_unlocked {
                draw_round_box(mem_dc, w_pill, s(13, dpi), pal.pill_green_bg, pal.pill_green_bg, 1, false);
                draw_text_line(mem_dc, w_pill, "Unlocked  ✓", pal.pill_green_fg, f_small, DT_CENTER.0);
            } else if data.state.warp_service_present {
                draw_round_box(mem_dc, w_pill, s(13, dpi), pal.pill_amber_bg, pal.pill_amber_bg, 1, false);
                draw_text_line(mem_dc, w_pill, "1-Click Setup", pal.pill_amber_fg, f_small, DT_CENTER.0);
            } else {
                draw_round_box(mem_dc, w_pill, s(13, dpi), pal.pill_muted_bg, pal.pill_muted_bg, 1, false);
                draw_text_line(mem_dc, w_pill, "Not Installed", pal.pill_muted_fg, f_small, DT_CENTER.0);
            }

            // Card B: VPN Profiles Dropzone & Provider Quick Links
            let card_b = pt(pad, card_a.bottom + s(10, dpi), inner_w, s(164, dpi));
            draw_round_box(mem_dc, card_b, s(10, dpi), pal.surface, pal.border, 1, false);
            draw_text_line(
                mem_dc,
                pt(card_b.left + s(16, dpi), card_b.top + s(10, dpi), s(360, dpi), s(20, dpi)),
                "VPN Profiles (WireGuard / AmneziaWG .conf)",
                pal.text,
                f_card,
                DT_LEFT.0,
            );

            // Quick config download links top-right of Card B
            let link_specs = [
                ("Proton Free", HitId::LinkProton, s(74, dpi)),
                ("Mullvad", HitId::LinkMullvad, s(54, dpi)),
                ("IVPN", HitId::LinkIvpn, s(38, dpi)),
            ];
            let mut lx = card_b.right - s(16, dpi);
            for (lbl, lhit, lw) in link_specs.iter().rev() {
                lx -= *lw;
                let lrc = pt(lx, card_b.top + s(10, dpi), *lw, s(20, dpi));
                let lcol = if data.hovered == Some(*lhit) { pal.emerald } else { pal.link };
                draw_text_line(mem_dc, lrc, lbl, lcol, f_small, DT_CENTER.0);
                data.hits.push((lrc, *lhit));
                lx -= s(8, dpi);
            }

            // Dashed drop zone
            let drop_rc = pt(
                card_b.left + s(16, dpi),
                card_b.top + s(36, dpi),
                inner_w - s(32, dpi),
                s(82, dpi),
            );
            let drop_hov = data.hovered == Some(HitId::DropBrowseConfs);
            draw_round_box(
                mem_dc,
                drop_rc,
                s(8, dpi),
                if drop_hov { pal.surface_alt } else { pal.bg },
                if drop_hov { pal.emerald } else { pal.border_hover },
                1,
                true,
            );
            let drop_main = if !data.state.staged_confs.is_empty() {
                let names: Vec<String> = data
                    .state
                    .staged_confs
                    .iter()
                    .take(4)
                    .map(|p| {
                        p.file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned()
                    })
                    .collect();
                let extra = if data.state.staged_confs.len() > 4 {
                    format!(" (+{} more)", data.state.staged_confs.len() - 4)
                } else {
                    String::new()
                };
                format!(
                    "{} config(s) staged: {}{}",
                    data.state.staged_confs.len(),
                    names.join(", "),
                    extra
                )
            } else if data.state.existing_pool_count > 0 {
                format!(
                    "{} VPN node(s) already active in pool — drop or click to add more",
                    data.state.existing_pool_count
                )
            } else {
                "Drag & drop .conf files here, or click to browse".to_string()
            };
            draw_text_line(
                mem_dc,
                pt(drop_rc.left + s(12, dpi), drop_rc.top + s(18, dpi), (drop_rc.right - drop_rc.left) - s(24, dpi), s(22, dpi)),
                &drop_main,
                if data.state.staged_confs.is_empty() { pal.text } else { pal.emerald },
                f_card,
                DT_CENTER.0,
            );
            draw_text_line(
                mem_dc,
                pt(drop_rc.left + s(12, dpi), drop_rc.top + s(44, dpi), (drop_rc.right - drop_rc.left) - s(24, dpi), s(18, dpi)),
                "Sanitized automatically (PreUp/PostUp blocked) & locked in C:\\ProgramData\\LARP",
                pal.text_muted,
                f_small,
                DT_CENTER.0,
            );
            data.hits.push((drop_rc, HitId::DropBrowseConfs));

            if !data.state.staged_confs.is_empty() {
                let clr_rc = pt(card_b.right - s(76, dpi), card_b.bottom - s(36, dpi), s(60, dpi), s(24, dpi));
                draw_round_box(
                    mem_dc,
                    clr_rc,
                    s(6, dpi),
                    if data.hovered == Some(HitId::ClearConfs) { pal.btn_sec_hover } else { pal.btn_sec_bg },
                    pal.border,
                    1,
                    false,
                );
                draw_text_line(mem_dc, clr_rc, "Clear", pal.btn_sec_fg, f_small, DT_CENTER.0);
                data.hits.push((clr_rc, HitId::ClearConfs));
            }

            // MTU 1280 checkbox inside bottom of Card B
            let cb_mtu = pt(card_b.left + s(16, dpi), card_b.bottom - s(34, dpi), s(18, dpi), s(18, dpi));
            draw_checkbox(
                mem_dc,
                cb_mtu,
                data.state.opt_mtu_1280,
                false,
                data.hovered == Some(HitId::ToggleMtu1280),
                pal,
            );
            draw_text_line(
                mem_dc,
                pt(cb_mtu.right + s(10, dpi), cb_mtu.top - 1, s(380, dpi), s(20, dpi)),
                "Set MTU = 1280 when omitted (prevents ISP TLS blackholes)",
                pal.text_muted,
                f_body,
                DT_LEFT.0,
            );
            data.hits.push((
                pt(cb_mtu.left, cb_mtu.top - s(4, dpi), s(410, dpi), s(26, dpi)),
                HitId::ToggleMtu1280,
            ));

            // Card C: Everyday Toggles (Autostart + Wi-Fi Auto-Protect)
            let card_c = pt(pad, card_b.bottom + s(10, dpi), inner_w, s(56, dpi));
            draw_round_box(mem_dc, card_c, s(10, dpi), pal.surface, pal.border, 1, false);
            let half_w = inner_w / 2;

            let cb_auto = pt(card_c.left + s(16, dpi), card_c.top + s(18, dpi), s(18, dpi), s(18, dpi));
            draw_checkbox(
                mem_dc,
                cb_auto,
                data.state.opt_autostart,
                false,
                data.hovered == Some(HitId::ToggleAutostart),
                pal,
            );
            draw_text_line(
                mem_dc,
                pt(cb_auto.right + s(10, dpi), card_c.top + s(17, dpi), half_w - s(54, dpi), s(20, dpi)),
                "Start LARP with Windows",
                pal.text,
                f_body,
                DT_LEFT.0,
            );
            data.hits.push((pt(card_c.left, card_c.top, half_w, s(56, dpi)), HitId::ToggleAutostart));

            let cb_wifi = pt(card_c.left + half_w + s(8, dpi), card_c.top + s(18, dpi), s(18, dpi), s(18, dpi));
            draw_checkbox(
                mem_dc,
                cb_wifi,
                data.state.opt_wifi_autoprotect,
                false,
                data.hovered == Some(HitId::ToggleWifiProtect),
                pal,
            );
            draw_text_line(
                mem_dc,
                pt(cb_wifi.right + s(10, dpi), card_c.top + s(17, dpi), half_w - s(36, dpi), s(20, dpi)),
                "Auto-Protect Untrusted Wi-Fi",
                pal.text,
                f_body,
                DT_LEFT.0,
            );
            data.hits.push((pt(card_c.left + half_w, card_c.top, half_w, s(56, dpi)), HitId::ToggleWifiProtect));

            if let Some((ref msg, is_err)) = data.state.status_banner {
                draw_text_line(
                    mem_dc,
                    pt(pad, card_c.bottom + s(8, dpi), inner_w, s(20, dpi)),
                    msg,
                    if is_err { pal.amber } else { pal.emerald },
                    f_small,
                    DT_LEFT.0,
                );
            }
        }
        WizardStep::Ready => {
            let hero_sz = s(68, dpi);
            draw_chameleon_badge(
                mem_dc,
                (cw - hero_sz) / 2,
                body_y + s(18, dpi),
                hero_sz,
                IconState::Vpn,
            );
            draw_text_line(
                mem_dc,
                pt(pad, body_y + s(102, dpi), inner_w, s(28, dpi)),
                "LARP is ready in your system tray",
                pal.text,
                f_title,
                DT_CENTER.0,
            );
            draw_text_line(
                mem_dc,
                pt(pad, body_y + s(134, dpi), inner_w, s(20, dpi)),
                "Click the Chameleon icon in your taskbar anytime to switch modes in one click.",
                pal.text_muted,
                f_body,
                DT_CENTER.0,
            );

            let sum_rc = pt(pad + s(40, dpi), body_y + s(174, dpi), inner_w - s(80, dpi), s(164, dpi));
            draw_round_box(mem_dc, sum_rc, s(12, dpi), pal.surface, pal.border, 1, false);

            let warp_summary = if data.state.warp_unlocked {
                "Headless MASQUE Ready (0 UAC, no 500 MB GUI)"
            } else if data.state.warp_service_present {
                "Installed (unlock anytime in Preferences)"
            } else {
                "Not installed (optional)"
            };
            let vpn_summary = if data.state.existing_pool_count > 0 {
                format!("{} server(s) ready in Smart Pool", data.state.existing_pool_count)
            } else if !data.state.staged_confs.is_empty() {
                "Importing selected configs...".to_string()
            } else {
                "None yet (add anytime via Preferences)".to_string()
            };
            let rows = [
                ("Cloudflare WARP:", warp_summary.to_string(), if data.state.warp_unlocked { pal.emerald } else { pal.text_muted }),
                ("VPN Pool:", vpn_summary, if data.state.existing_pool_count > 0 { pal.emerald } else { pal.text_muted }),
                ("Start with Windows:", if data.state.opt_autostart { "Enabled".into() } else { "Disabled".into() }, pal.text),
                ("Footprint:", "~3.9 MB idle RAM · 0.00 s idle CPU · 0 daily UAC".into(), pal.orange),
            ];
            for (i, (k, v, vc)) in rows.iter().enumerate() {
                let ry = sum_rc.top + s(18, dpi) + (i as i32) * s(34, dpi);
                draw_text_line(
                    mem_dc,
                    pt(sum_rc.left + s(22, dpi), ry, s(150, dpi), s(22, dpi)),
                    k,
                    pal.text_muted,
                    f_card,
                    DT_LEFT.0,
                );
                draw_text_line(
                    mem_dc,
                    pt(sum_rc.left + s(178, dpi), ry, (sum_rc.right - sum_rc.left) - s(198, dpi), s(22, dpi)),
                    v,
                    *vc,
                    f_body,
                    DT_LEFT.0,
                );
            }
        }
    }

    // --- Footer Action Bar ---
    let foot_y = ch - s(62, dpi);
    let div_foot = pt(pad, foot_y - s(12, dpi), inner_w, 1);
    let div_brush2 = CreateSolidBrush(COLORREF(pal.border));
    FillRect(mem_dc, &div_foot, div_brush2);
    let _ = DeleteObject(div_brush2);

    let btn_w = s(136, dpi);
    let btn_h = s(36, dpi);
    let sec_w = s(96, dpi);

    // Primary CTA on right
    let primary_rc = pt(cw - pad - btn_w, foot_y, btn_w, btn_h);
    let primary_hov = data.hovered == Some(HitId::BtnPrimary);
    draw_round_box(
        mem_dc,
        primary_rc,
        s(18, dpi),
        if primary_hov { pal.emerald_hover } else { pal.emerald },
        pal.emerald,
        1,
        false,
    );
    let primary_lbl = match data.state.step {
        WizardStep::Engines => "Continue  →",
        WizardStep::Configure => {
            if data.state.needs_uac_elevation() {
                "Apply (1 UAC)"
            } else {
                "Apply & Finish"
            }
        }
        WizardStep::Ready => "Done",
    };
    draw_text_line(mem_dc, primary_rc, primary_lbl, rgb(255, 255, 255), f_card, DT_CENTER.0);
    data.hits.push((primary_rc, HitId::BtnPrimary));

    match data.state.step {
        WizardStep::Engines => {
            let skip_rc = pt(pad, foot_y, sec_w, btn_h);
            draw_round_box(
                mem_dc,
                skip_rc,
                s(18, dpi),
                if data.hovered == Some(HitId::BtnSkip) { pal.btn_sec_hover } else { pal.btn_sec_bg },
                pal.border,
                1,
                false,
            );
            draw_text_line(mem_dc, skip_rc, "Skip Setup", pal.btn_sec_fg, f_small, DT_CENTER.0);
            data.hits.push((skip_rc, HitId::BtnSkip));

            let ref_rc = pt(primary_rc.left - s(12, dpi) - sec_w, foot_y, sec_w, btn_h);
            draw_round_box(
                mem_dc,
                ref_rc,
                s(18, dpi),
                if data.hovered == Some(HitId::BtnRefresh) { pal.btn_sec_hover } else { pal.btn_sec_bg },
                pal.border,
                1,
                false,
            );
            draw_text_line(mem_dc, ref_rc, "Refresh", pal.btn_sec_fg, f_small, DT_CENTER.0);
            data.hits.push((ref_rc, HitId::BtnRefresh));
        }
        WizardStep::Configure => {
            let back_rc = pt(pad, foot_y, sec_w, btn_h);
            draw_round_box(
                mem_dc,
                back_rc,
                s(18, dpi),
                if data.hovered == Some(HitId::BtnBack) { pal.btn_sec_hover } else { pal.btn_sec_bg },
                pal.border,
                1,
                false,
            );
            draw_text_line(mem_dc, back_rc, "←  Back", pal.btn_sec_fg, f_small, DT_CENTER.0);
            data.hits.push((back_rc, HitId::BtnBack));
        }
        WizardStep::Ready => {
            let back_rc = pt(pad, foot_y, sec_w, btn_h);
            draw_round_box(
                mem_dc,
                back_rc,
                s(18, dpi),
                if data.hovered == Some(HitId::BtnBack) { pal.btn_sec_hover } else { pal.btn_sec_bg },
                pal.border,
                1,
                false,
            );
            draw_text_line(mem_dc, back_rc, "←  Back", pal.btn_sec_fg, f_small, DT_CENTER.0);
            data.hits.push((back_rc, HitId::BtnBack));
        }
    }

    let _ = BitBlt(hdc, 0, 0, cw, ch, mem_dc, 0, 0, SRCCOPY);
    SelectObject(mem_dc, old_bmp);
    let _ = DeleteObject(mem_bmp);
    let _ = DeleteDC(mem_dc);
    let _ = DeleteObject(f_title);
    let _ = DeleteObject(f_h2);
    let _ = DeleteObject(f_card);
    let _ = DeleteObject(f_body);
    let _ = DeleteObject(f_small);
    let _ = EndPaint(hwnd, &ps);
}

unsafe fn apply_dwm_chrome(hwnd: HWND, dark: bool) {
    let pal = palette(dark);
    let dark_val: i32 = if dark { 1 } else { 0 };
    let corner: i32 = DWMWCP_ROUND.0;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
        &dark_val as *const i32 as *const _,
        std::mem::size_of::<i32>() as u32,
    );
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE,
        &corner as *const i32 as *const _,
        std::mem::size_of::<i32>() as u32,
    );
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_CAPTION_COLOR,
        &pal.bg as *const u32 as *const _,
        std::mem::size_of::<u32>() as u32,
    );
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_BORDER_COLOR,
        &pal.border as *const u32 as *const _,
        std::mem::size_of::<u32>() as u32,
    );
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
                let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 3000, None);
            }
        }
        HitId::InstallWg => {
            if let Err(e) = launch_winget_install("WireGuard.WireGuard") {
                data.state.status_banner = Some((e, true));
            } else {
                let _ = SetTimer(hwnd, ID_TIMER_WIZ_REFRESH, 3000, None);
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
                        match launch_elevated_self(hwnd, &args) {
                            Ok(()) => {
                                log_line("Wizard launched single-UAC batch setup");
                                data.state.step = WizardStep::Ready;
                                data.state.status_banner = None;
                                let _ = SetTimer(hwnd, ID_TIMER_STEP_HINT, 1500, None);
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
                apply_dwm_chrome(hwnd, (*boxed).state.dark);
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
                    .find(|(r, _)| x >= r.left && x <= r.right && y >= r.top && y <= r.bottom)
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
                if d.hovered.is_some() {
                    d.hovered = None;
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
        WM_LBUTTONUP => {
            if !ptr.is_null() {
                let x = (lparam.0 & 0xffff) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xffff) as i16 as i32;
                let clicked = (*ptr)
                    .hits
                    .iter()
                    .rev()
                    .find(|(r, _)| x >= r.left && x <= r.right && y >= r.top && y <= r.bottom)
                    .map(|(_, id)| *id);
                if let Some(hit) = clicked {
                    handle_hit(hwnd, &mut *ptr, hit);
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
                }
            }
            LRESULT(0)
        }
        WM_ACTIVATE => {
            if (wparam.0 & 0xffff) != 0 && !ptr.is_null() {
                let theme = AppConfig::load().theme;
                (*ptr).state.refresh_live(theme);
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if !ptr.is_null() {
                let d = &mut *ptr;
                if wparam.0 == ID_TIMER_WIZ_REFRESH || wparam.0 == ID_TIMER_STEP_HINT {
                    let theme = AppConfig::load().theme;
                    d.state.refresh_live(theme);
                    let _ = InvalidateRect(hwnd, None, false);
                    if wparam.0 == ID_TIMER_STEP_HINT {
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

        let boxed = Box::into_raw(Box::new(WizardWindowData {
            state: WizardState::scan_system(cfg),
            dpi,
            hits: Vec::new(),
            hovered: None,
            tracking_mouse: false,
            notify_hwnd_raw,
            notify_msg,
        }));

        let title = to_wide("LARP Setup Wizard");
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
    fn computes_colorref_and_dpi_scaling_cleanly() {
        assert_eq!(rgb(16, 185, 129), (129 << 16) | (185 << 8) | 16);
        assert_eq!(s(100, 96), 100);
        assert_eq!(s(100, 120), 125);
        assert_eq!(s(100, 144), 150);
    }
}
