use crate::config::{to_wide, Mode, WarpBackendStatus, APP_VERSION};
use crate::fluent::{
    apply_fluent_dwm_chrome, draw_chameleon_mark, draw_fluent_button, draw_glyph,
    draw_indeterminate_progress, draw_nav_indicator, draw_status_dot, fluent_palette, make_font,
    pt, pt_in_rect, s, ButtonKind, DibCanvas, GlyphKind,
};
use crate::icons::IconState;
use std::sync::atomic::{AtomicIsize, AtomicU64, Ordering};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, ClientToScreen, DeleteObject, EndPaint, GetMonitorInfoW, InvalidateRect,
    MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_ESCAPE, VK_F5,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, GetClientRect, GetCursorPos,
    GetForegroundWindow, GetWindowLongPtrW, GetWindowRect, KillTimer, LoadCursorW, PostMessageW,
    RegisterClassW, SetCursor, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos,
    ShowWindow, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, HMENU, HWND_TOPMOST, IDC_ARROW, IDC_HAND,
    SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_SHOWNORMAL, WM_ACTIVATE, WM_APP, WM_COMMAND, WM_CREATE,
    WM_DESTROY, WM_DPICHANGED, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MOUSEMOVE, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR, WM_TIMER, WNDCLASSW, WS_CLIPCHILDREN,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};

const WM_MOUSELEAVE_MSG: u32 = 0x02A3;
pub const WM_FLYOUT_REFRESH: u32 = WM_APP + 51;

const ID_TIMER_ANIM: usize = 201;
const ID_TIMER_COPY_FEEDBACK: usize = 202;
const ID_TIMER_UPTIME: usize = 203;

const FLY_W_DIP: i32 = 356;
const FLY_H_WITH_BAR_DIP: i32 = 380;
const FLY_H_NO_BAR_DIP: i32 = 340;

static FLYOUT_HWND: AtomicIsize = AtomicIsize::new(0);
static LAST_DISMISS_MS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct FlyoutSnapshot {
    pub dark: bool,
    pub active_mode: Mode,
    pub desired_mode: Mode,
    pub icon_state: IconState,
    pub switching: bool,
    pub status_line: String,
    pub verified_ip: Option<String>,
    pub uptime: Option<String>,
    pub current_ssid: Option<String>,
    pub warp_status: WarpBackendStatus,
    pub missing_vpn_engine: bool,
    pub installed_vpn_count: usize,
    pub vpn_selection: String,
    pub active_vpn_id: Option<String>,
    pub active_vpn_label: Option<String>,
    pub active_vpn_rtt: Option<u32>,
    pub active_vpn_is_awg: bool,
    pub pause_remaining: Option<String>,
    pub kill_switch_on: bool,
    pub ipv6_leak_warning: bool,
    pub adaptive_enabled: bool,
    pub adaptive_summary: String,
    pub warp_transport_tag: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HitFly {
    Wizard,
    OpenAdaptive,
    Verify,
    CopyIp,
    ModeNormal,
    ModeWarp,
    ModeVpn,
    ModeAdaptive,
    VpnServerMenu,
    NextServer,
    PauseMenu,
    ResumeNow,
    Preferences,
    Exit,
}

struct FlyoutWindowData {
    main_hwnd: isize,
    snap: FlyoutSnapshot,
    dpi: u32,
    hits: Vec<(RECT, HitFly)>,
    hovered: Option<HitFly>,
    pressed: Option<HitFly>,
    tracking_mouse: bool,
    anim_phase: u32,
    copied_feedback: bool,
    submenu_open: bool,
    vpn_btn_anchor: RECT,
    pause_btn_anchor: RECT,
    prefs_btn_anchor: RECT,
}

fn has_quick_bar(snap: &FlyoutSnapshot) -> bool {
    snap.installed_vpn_count > 0
        || snap.active_mode == Mode::Warp
        || snap.active_mode == Mode::Adaptive
        || snap.pause_remaining.is_some()
}

fn flyout_height_dip(snap: &FlyoutSnapshot) -> i32 {
    let base = if has_quick_bar(snap) {
        FLY_H_WITH_BAR_DIP
    } else {
        FLY_H_NO_BAR_DIP
    };
    if snap.adaptive_enabled {
        base + 60
    } else {
        base
    }
}

pub fn refresh_if_open() {
    let raw = FLYOUT_HWND.load(Ordering::SeqCst);
    if raw != 0 {
        unsafe {
            let _ = PostMessageW(
                HWND(raw as *mut core::ffi::c_void),
                WM_FLYOUT_REFRESH,
                WPARAM(0),
                LPARAM(0),
            );
        }
    }
}

pub fn toggle_flyout(main_hwnd: HWND) {
    let existing = FLYOUT_HWND.load(Ordering::SeqCst);
    if existing != 0 {
        unsafe {
            let _ = DestroyWindow(HWND(existing as *mut core::ffi::c_void));
        }
        return;
    }
    let now = unsafe { GetTickCount64() };
    let last = LAST_DISMISS_MS.load(Ordering::SeqCst);
    if now.saturating_sub(last) < 220 {
        return;
    }
    open_flyout_force(main_hwnd);
}

pub fn open_flyout_force(main_hwnd: HWND) {
    let existing = FLYOUT_HWND.load(Ordering::SeqCst);
    if existing != 0 {
        unsafe {
            let h = HWND(existing as *mut core::ffi::c_void);
            let _ = PostMessageW(h, WM_FLYOUT_REFRESH, WPARAM(0), LPARAM(0));
            let _ = ShowWindow(h, SW_SHOWNORMAL);
            let _ = SetForegroundWindow(h);
        }
        return;
    }

    let snap = crate::snapshot_for_flyout();
    unsafe {
        let hinstance = GetModuleHandleW(None).unwrap_or_default();
        let class_name = to_wide("LarpTrayFlyoutClass");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(flyout_wnd_proc),
            hInstance: hinstance.into(),
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let mut cur = POINT::default();
        let _ = GetCursorPos(&mut cur);
        let hmon = MonitorFromPoint(cur, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        let _ = GetMonitorInfoW(hmon, &mut mi);
        let work = mi.rcWork;

        let dpi = {
            let d = if !main_hwnd.0.is_null() {
                GetDpiForWindow(main_hwnd)
            } else {
                96
            };
            if d >= 96 { d } else { 96 }
        };

        let win_w = s(FLY_W_DIP, dpi);
        let win_h = s(flyout_height_dip(&snap), dpi);
        let margin = s(12, dpi);

        let near_bottom = cur.y >= work.bottom - s(96, dpi);
        let near_top = cur.y <= work.top + s(96, dpi);
        let pos_x = if near_bottom || near_top {
            (cur.x - win_w / 2).clamp(
                work.left + margin,
                (work.right - win_w - margin).max(work.left),
            )
        } else {
            (work.right - win_w - margin).max(work.left + margin)
        };
        let pos_y = if near_top {
            work.top + margin
        } else {
            (work.bottom - win_h - margin).max(work.top + margin)
        };

        let is_switching = snap.switching;
        let dark = snap.dark;
        let boxed = Box::into_raw(Box::new(FlyoutWindowData {
            main_hwnd: main_hwnd.0 as isize,
            snap,
            dpi,
            hits: Vec::new(),
            hovered: None,
            pressed: None,
            tracking_mouse: false,
            anim_phase: 15,
            copied_feedback: false,
            submenu_open: false,
            vpn_btn_anchor: RECT::default(),
            pause_btn_anchor: RECT::default(),
            prefs_btn_anchor: RECT::default(),
        }));

        let title = to_wide("LARP Network Panel");
        if let Ok(hwnd) = CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title.as_ptr()),
            WS_POPUP | WS_CLIPCHILDREN,
            pos_x,
            pos_y,
            win_w,
            win_h,
            main_hwnd,
            HMENU::default(),
            hinstance,
            Some(boxed as *const core::ffi::c_void),
        ) {
            FLYOUT_HWND.store(hwnd.0 as isize, Ordering::SeqCst);
            let actual_dpi = GetDpiForWindow(hwnd);
            if actual_dpi >= 96 && actual_dpi != dpi {
                (*boxed).dpi = actual_dpi;
                let rw = s(FLY_W_DIP, actual_dpi);
                let rh = s(flyout_height_dip(&(*boxed).snap), actual_dpi);
                let rx = (work.right - rw - s(12, actual_dpi)).max(work.left);
                let ry = (work.bottom - rh - s(12, actual_dpi)).max(work.top);
                let _ = SetWindowPos(hwnd, HWND_TOPMOST, rx, ry, rw, rh, SWP_SHOWWINDOW);
            } else {
                let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
            }
            apply_fluent_dwm_chrome(hwnd, dark, true);
            if is_switching {
                let _ = SetTimer(hwnd, ID_TIMER_ANIM, 48, None);
            }
            let _ = SetTimer(hwnd, ID_TIMER_UPTIME, 15000, None);
            let _ = SetForegroundWindow(hwnd);
        } else {
            drop(Box::from_raw(boxed));
        }
    }
}

fn format_mode_vpn_subtitle(snap: &FlyoutSnapshot) -> String {
    if snap.missing_vpn_engine && snap.installed_vpn_count == 0 {
        return "Engine uninstalled · Click to fix".to_string();
    }
    if snap.installed_vpn_count == 0 {
        return "No profiles · Click to add configs".to_string();
    }
    if snap.active_mode == Mode::Vpn {
        if let Some(ref lbl) = snap.active_vpn_label {
            let awg = if snap.active_vpn_is_awg { " [AWG]" } else { "" };
            return match snap.active_vpn_rtt {
                Some(ms) => format!("{lbl}{awg} · {ms} ms"),
                None => format!("{lbl}{awg} · Connected"),
            };
        }
    }
    if snap.vpn_selection == "auto" {
        format!("Auto fastest ({} servers)", snap.installed_vpn_count)
    } else {
        format!("Pinned: {}", snap.vpn_selection)
    }
}

fn format_server_button_label(snap: &FlyoutSnapshot) -> String {
    if snap.active_mode == Mode::Vpn {
        if let Some(ref lbl) = snap.active_vpn_label {
            return format!("Server: {lbl}");
        }
    }
    if snap.vpn_selection == "auto" {
        format!("Server: Auto ({})", snap.installed_vpn_count)
    } else {
        format!("Server: {}", snap.vpn_selection)
    }
}

unsafe fn paint_flyout(hwnd: HWND, d: &mut FlyoutWindowData) {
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

    let dpi = d.dpi;
    let pal = fluent_palette(d.snap.dark);
    let card_sheen = if pal.dark { 0.07 } else { 0.0 };
    d.hits.clear();

    cv.fill_rect(client, pal.canvas);

    let f_title = make_font(s(14, dpi), 600, "Segoe UI Variable Text");
    let f_card = make_font(s(13, dpi), 600, "Segoe UI Variable Text");
    let f_body = make_font(s(12, dpi), 400, "Segoe UI Variable Text");
    let f_small = make_font(s(11, dpi), 400, "Segoe UI Variable Small");

    let pad = s(14, dpi);
    let inner_w = cw - pad * 2;

    // 1. Header
    draw_chameleon_mark(
        &mut cv,
        pad,
        s(11, dpi),
        s(24, dpi),
        d.snap.icon_state,
        !d.snap.dark,
    );
    cv.text_line(
        pt(pad + s(32, dpi), s(12, dpi), s(160, dpi), s(22, dpi)),
        "LARP",
        pal.text,
        f_title,
        0,
    );
    cv.text_line(
        pt(cw - pad - s(80, dpi), s(12, dpi), s(80, dpi), s(22, dpi)),
        &format!("v{APP_VERSION}"),
        pal.text_muted,
        f_small,
        2,
    );

    // 2. Live Status Panel
    let st_y = s(46, dpi);
    let st_h = s(56, dpi);
    let st_rc = pt(pad, st_y, inner_w, st_h);
    cv.round_box(st_rc, s(6, dpi) as f32, pal.layer, pal.stroke, 1.0, 0.0);

    let dot_color = if d.snap.switching {
        pal.status_connecting
    } else if d.snap.ipv6_leak_warning || d.snap.pause_remaining.is_some() {
        pal.status_warn
    } else {
        match d.snap.icon_state {
            IconState::Error => pal.status_err,
            IconState::Warp => pal.status_warp,
            IconState::Vpn | IconState::VpnAwg => pal.status_ok,
            IconState::Adaptive => pal.status_adaptive,
            IconState::Switching => pal.status_connecting,
            IconState::Normal => pal.text_muted,
        }
    };
    draw_status_dot(
        &mut cv,
        st_rc.left + s(16, dpi),
        st_y + s(19, dpi),
        s(8, dpi),
        dot_color,
    );

    let text_x = st_rc.left + s(30, dpi);
    let text_w = inner_w - s(62, dpi);
    cv.text_line(
        pt(text_x, st_y + s(8, dpi), text_w, s(20, dpi)),
        &d.snap.status_line,
        pal.text,
        f_card,
        0,
    );

    let has_copyable_ip = !d.snap.switching && d.snap.verified_ip.is_some();
    let copy_hov = d.hovered == Some(HitFly::CopyIp) && has_copyable_ip;

    let sub_line = if d.copied_feedback {
        "Public IP copied to clipboard".to_string()
    } else if d.snap.switching {
        "Updating tunnel and checking the route…".to_string()
    } else if d.snap.icon_state == IconState::Error {
        "Open Manager or press R to check again".to_string()
    } else if d.snap.active_mode == Mode::Adaptive {
        d.snap.adaptive_summary.clone()
    } else {
        let mut parts = Vec::new();
        if let Some(ref ip) = d.snap.verified_ip {
            parts.push(ip.clone());
        }
        if let Some(ref up) = d.snap.uptime {
            parts.push(format!("up {up}"));
        }
        if let Some(ref ssid) = d.snap.current_ssid {
            parts.push(ssid.clone());
        }
        if d.snap.ipv6_leak_warning {
            parts.push("IPv6 leak!".to_string());
        }
        if parts.is_empty() {
            "Ready".to_string()
        } else {
            parts.join(" · ")
        }
    };

    let sub_color = if d.copied_feedback {
        pal.status_ok
    } else if d.snap.ipv6_leak_warning {
        pal.status_warn
    } else if copy_hov {
        pal.accent
    } else {
        pal.text_sec
    };

    let sub_icon_off = if has_copyable_ip || d.copied_feedback {
        let g_kind = if d.copied_feedback {
            GlyphKind::Check
        } else {
            GlyphKind::Copy
        };
        draw_glyph(
            &mut cv,
            text_x + s(6, dpi),
            st_y + s(38, dpi),
            s(11, dpi),
            g_kind,
            sub_color,
            dpi,
        );
        s(16, dpi)
    } else {
        0
    };

    let sub_rc = pt(text_x, st_y + s(29, dpi), text_w, s(18, dpi));
    cv.text_line(
        pt(
            text_x + sub_icon_off,
            st_y + s(29, dpi),
            text_w - sub_icon_off,
            s(18, dpi),
        ),
        &sub_line,
        sub_color,
        f_small,
        0,
    );
    if has_copyable_ip {
        d.hits.push((sub_rc, HitFly::CopyIp));
    }

    let icon_btn_sz = s(28, dpi);
    let ver_rc = pt(
        st_rc.right - s(36, dpi),
        st_y + s(14, dpi),
        icon_btn_sz,
        icon_btn_sz,
    );
    let ver_hov = !d.snap.switching && d.hovered == Some(HitFly::Verify);
    let ver_press = !d.snap.switching && d.pressed == Some(HitFly::Verify);
    if ver_hov || ver_press {
        let f = if ver_press { pal.card_pressed } else { pal.card_hover };
        cv.round_box(ver_rc, s(4, dpi) as f32, f, pal.stroke, 1.0, 0.0);
    }
    draw_glyph(
        &mut cv,
        ver_rc.left + icon_btn_sz / 2,
        ver_rc.top + icon_btn_sz / 2,
        s(14, dpi),
        GlyphKind::Refresh,
        if d.snap.switching {
            pal.text_muted
        } else if ver_hov {
            pal.text
        } else {
            pal.text_sec
        },
        dpi,
    );
    if !d.snap.switching {
        d.hits.push((ver_rc, HitFly::Verify));
    }

    if d.snap.switching {
        let prog_rc = pt(
            st_rc.left + s(6, dpi),
            st_rc.bottom - s(4, dpi),
            inner_w - s(12, dpi),
            s(3, dpi),
        );
        draw_indeterminate_progress(&mut cv, prog_rc, d.anim_phase, pal);
    }

    // 3. Mode Selector Cards
    let cards_y0 = s(112, dpi);
    let card_h = s(54, dpi);
    let card_gap = s(6, dpi);
    let highlighted_mode = if d.snap.switching {
        d.snap.desired_mode
    } else {
        d.snap.active_mode
    };

    let warp_sub = match d.snap.warp_status {
        WarpBackendStatus::Ready => d.snap.warp_transport_tag.as_str(),
        WarpBackendStatus::Locked => "Needs 1-click unlock (UAC)",
        WarpBackendStatus::NotInstalled => "Click to set up (zero MSI)",
    };
    let vpn_sub = format_mode_vpn_subtitle(&d.snap);

    let mut mode_specs = vec![
        (
            Mode::Normal,
            "Normal Internet",
            "Direct connection · No VPN",
            GlyphKind::Normal,
            HitFly::ModeNormal,
        ),
        (
            Mode::Warp,
            "Cloudflare WARP",
            warp_sub,
            GlyphKind::Warp,
            HitFly::ModeWarp,
        ),
        (
            Mode::Vpn,
            "VPN",
            vpn_sub.as_str(),
            GlyphKind::Vpn,
            HitFly::ModeVpn,
        ),
    ];
    if d.snap.adaptive_enabled {
        mode_specs.push((
            Mode::Adaptive,
            "Smart Routing",
            d.snap.adaptive_summary.as_str(),
            GlyphKind::Adaptive,
            HitFly::ModeAdaptive,
        ));
    }

    for (idx, (m, title, sub, glyph, hit_id)) in mode_specs.iter().enumerate() {
        let cy = cards_y0 + (idx as i32) * (card_h + card_gap);
        let crc = pt(pad, cy, inner_w, card_h);
        let is_selected = highlighted_mode == *m;
        let hov = d.hovered == Some(*hit_id);
        let press = d.pressed == Some(*hit_id);

        let mode_color = match *m {
            Mode::Normal => pal.text_sec,
            Mode::Warp => pal.status_warp,
            Mode::Vpn => pal.status_ok,
            Mode::Adaptive => pal.status_adaptive,
        };

        let (fill, stroke, sheen) = if is_selected {
            (pal.card_active, pal.stroke_strong, card_sheen)
        } else if press {
            (pal.card_pressed, pal.stroke, 0.0)
        } else if hov {
            (pal.card_hover, pal.stroke_strong, card_sheen)
        } else {
            (pal.card, pal.stroke, card_sheen)
        };
        cv.round_box(crc, s(6, dpi) as f32, fill, stroke, 1.0, sheen);

        if is_selected {
            let ind_col = if d.snap.switching {
                pal.status_connecting
            } else {
                mode_color
            };
            draw_nav_indicator(
                &mut cv,
                crc.left + s(4, dpi),
                cy + card_h / 2,
                s(3, dpi),
                s(22, dpi),
                ind_col,
            );
        }

        let glyph_col = if is_selected {
            if d.snap.switching {
                pal.status_connecting
            } else {
                mode_color
            }
        } else if hov {
            pal.text
        } else {
            pal.text_sec
        };
        draw_glyph(
            &mut cv,
            crc.left + s(24, dpi),
            cy + card_h / 2,
            s(16, dpi),
            *glyph,
            glyph_col,
            dpi,
        );

        let right_lbl = if d.snap.switching && d.snap.desired_mode == *m {
            Some(("Connecting...", pal.status_connecting))
        } else if !d.snap.switching && d.snap.active_mode == *m {
            Some(("Active", mode_color))
        } else if *m == Mode::Warp && d.snap.warp_status == WarpBackendStatus::NotInstalled {
            Some(("Install", pal.accent))
        } else if *m == Mode::Warp && d.snap.warp_status == WarpBackendStatus::Locked {
            Some(("Unlock", pal.status_warn))
        } else if *m == Mode::Vpn
            && d.snap.missing_vpn_engine
            && d.snap.installed_vpn_count == 0
        {
            Some(("Fix", pal.status_warn))
        } else {
            None
        };
        let label_r_pad = if right_lbl.is_some() { s(88, dpi) } else { s(14, dpi) };
        cv.text_line(
            pt(crc.left + s(44, dpi), cy + s(9, dpi), inner_w - s(44, dpi) - label_r_pad, s(20, dpi)),
            title,
            pal.text,
            f_card,
            0,
        );
        cv.text_line(
            pt(crc.left + s(44, dpi), cy + s(29, dpi), inner_w - s(44, dpi) - label_r_pad, s(17, dpi)),
            sub,
            pal.text_sec,
            f_small,
            0,
        );
        if let Some((tag, tcol)) = right_lbl {
            cv.text_line(
                pt(crc.right - s(86, dpi), cy + s(17, dpi), s(74, dpi), s(20, dpi)),
                tag,
                tcol,
                f_small,
                2,
            );
        }

        if !d.snap.switching || *m != d.snap.desired_mode {
            d.hits.push((crc, *hit_id));
        }
    }

    // 4. Contextual Quick Bar (Servers / Pause / Resume / Adaptive)
    let card_count = mode_specs.len() as i32;
    if has_quick_bar(&d.snap) {
        let bar_y = cards_y0 + card_count * (card_h + card_gap) + s(4, dpi);
        let bar_h = s(32, dpi);
        if let Some(ref rem) = d.snap.pause_remaining {
            let lbl_w = inner_w - s(112, dpi);
            let st_box = pt(pad, bar_y, lbl_w - s(6, dpi), bar_h);
            cv.round_box(st_box, s(4, dpi) as f32, pal.card, pal.stroke, 1.0, 0.0);
            cv.text_line(
                pt(st_box.left + s(10, dpi), bar_y, lbl_w - s(20, dpi), bar_h),
                &format!("Paused · {rem} left"),
                pal.status_warn,
                f_body,
                0,
            );
            let res_rc = pt(pad + lbl_w, bar_y, s(112, dpi), bar_h);
            draw_fluent_button(
                &mut cv,
                res_rc,
                "Resume now",
                ButtonKind::Accent,
                d.hovered == Some(HitFly::ResumeNow),
                d.pressed == Some(HitFly::ResumeNow),
                false,
                dpi,
                f_body,
                pal,
            );
            d.hits.push((res_rc, HitFly::ResumeNow));
        } else if d.snap.active_mode == Mode::Adaptive && !d.snap.switching {
            let cfg_w = s(106, dpi);
            let info_w = inner_w - cfg_w - s(6, dpi);
            let info_rc = pt(pad, bar_y, info_w, bar_h);
            cv.round_box(info_rc, s(4, dpi) as f32, pal.card, pal.stroke, 1.0, 0.0);
            cv.text_line(
                pt(info_rc.left + s(10, dpi), bar_y, info_w - s(16, dpi), bar_h),
                if d.snap.icon_state == IconState::Error { "Needs setup in Manager" } else { "Smart Routing is active" },
                pal.text_sec,
                f_small,
                0,
            );
            let cfg_rc = pt(info_rc.right + s(6, dpi), bar_y, cfg_w, bar_h);
            draw_fluent_button(
                &mut cv,
                cfg_rc,
                if d.snap.icon_state == IconState::Error { "Open Manager" } else { "Edit Rules" },
                ButtonKind::Standard,
                d.hovered == Some(HitFly::OpenAdaptive),
                d.pressed == Some(HitFly::OpenAdaptive),
                false,
                dpi,
                f_small,
                pal,
            );
            d.hits.push((cfg_rc, HitFly::OpenAdaptive));
        } else if d.snap.active_mode == Mode::Warp && !d.snap.switching {
            let pause_w = s(96, dpi);
            let info_w = inner_w - pause_w - s(6, dpi);
            let info_rc = pt(pad, bar_y, info_w, bar_h);
            cv.round_box(info_rc, s(4, dpi) as f32, pal.card, pal.stroke, 1.0, 0.0);
            cv.text_line(
                pt(info_rc.left + s(10, dpi), bar_y, info_w - s(16, dpi), bar_h),
                "Site blocking VPN? Pause briefly",
                pal.text_sec,
                f_small,
                0,
            );
            let pause_rc = pt(info_rc.right + s(6, dpi), bar_y, pause_w, bar_h);
            d.pause_btn_anchor = pause_rc;
            draw_fluent_button(
                &mut cv,
                pause_rc,
                "Pause ▾",
                ButtonKind::Standard,
                d.hovered == Some(HitFly::PauseMenu),
                d.pressed == Some(HitFly::PauseMenu),
                false,
                dpi,
                f_body,
                pal,
            );
            d.hits.push((pause_rc, HitFly::PauseMenu));
        } else if d.snap.installed_vpn_count > 0 {
            let show_pause = d.snap.active_mode == Mode::Vpn && !d.snap.switching;
            let show_next = show_pause && d.snap.installed_vpn_count > 1;
            let pause_w = if show_pause { s(74, dpi) } else { 0 };
            let next_w = if show_next { s(62, dpi) } else { 0 };
            let gap = s(6, dpi);
            let extra_w = (if show_next { next_w + gap } else { 0 })
                + (if show_pause { pause_w + gap } else { 0 });
            let srv_w = inner_w - extra_w;

            let srv_rc = pt(pad, bar_y, srv_w, bar_h);
            let srv_hov = d.hovered == Some(HitFly::VpnServerMenu);
            let srv_press = d.pressed == Some(HitFly::VpnServerMenu);
            cv.round_box(
                srv_rc,
                s(4, dpi) as f32,
                if srv_press {
                    pal.card_pressed
                } else if srv_hov {
                    pal.card_hover
                } else {
                    pal.card
                },
                if srv_hov && !srv_press { pal.stroke_strong } else { pal.stroke },
                1.0,
                if pal.dark && !srv_press { 0.08 } else { 0.0 },
            );
            let srv_lbl = format_server_button_label(&d.snap);
            cv.text_line(
                pt(srv_rc.left + s(10, dpi), bar_y, srv_w - s(26, dpi), bar_h),
                &srv_lbl,
                pal.text,
                f_body,
                0,
            );
            draw_glyph(
                &mut cv,
                srv_rc.right - s(13, dpi),
                bar_y + bar_h / 2,
                s(10, dpi),
                GlyphKind::ChevronDown,
                pal.text_sec,
                dpi,
            );
            d.vpn_btn_anchor = srv_rc;
            d.hits.push((srv_rc, HitFly::VpnServerMenu));

            let mut cur_x = srv_rc.right + gap;
            if show_next {
                let next_rc = pt(cur_x, bar_y, next_w, bar_h);
                draw_fluent_button(
                    &mut cv,
                    next_rc,
                    "Next",
                    ButtonKind::Standard,
                    d.hovered == Some(HitFly::NextServer),
                    d.pressed == Some(HitFly::NextServer),
                    false,
                    dpi,
                    f_body,
                    pal,
                );
                d.hits.push((next_rc, HitFly::NextServer));
                cur_x = next_rc.right + gap;
            }
            if show_pause {
                let pause_rc = pt(cur_x, bar_y, pause_w, bar_h);
                d.pause_btn_anchor = pause_rc;
                draw_fluent_button(
                    &mut cv,
                    pause_rc,
                    "Pause ▾",
                    ButtonKind::Standard,
                    d.hovered == Some(HitFly::PauseMenu),
                    d.pressed == Some(HitFly::PauseMenu),
                    false,
                    dpi,
                    f_body,
                    pal,
                );
                d.hits.push((pause_rc, HitFly::PauseMenu));
            }
        }
    }

    // 5. Compact Footer Band
    let foot_h = s(40, dpi);
    let foot_y = ch - foot_h;
    cv.fill_rect(pt(0, foot_y, cw, foot_h), pal.layer);
    cv.fill_rect(pt(0, foot_y, cw, 1), pal.divider);

    let pref_rc = pt(pad, foot_y + s(6, dpi), s(90, dpi), s(28, dpi));
    d.prefs_btn_anchor = pref_rc;
    draw_fluent_button(
        &mut cv,
        pref_rc,
        "Preferences",
        ButtonKind::Subtle,
        d.hovered == Some(HitFly::Preferences),
        d.pressed == Some(HitFly::Preferences),
        false,
        dpi,
        f_body,
        pal,
    );
    d.hits.push((pref_rc, HitFly::Preferences));

    let setup_rc = pt(pref_rc.right + s(4, dpi), foot_y + s(6, dpi), s(72, dpi), s(28, dpi));
    draw_fluent_button(
        &mut cv,
        setup_rc,
        "Manager",
        ButtonKind::Subtle,
        d.hovered == Some(HitFly::Wizard),
        d.pressed == Some(HitFly::Wizard),
        false,
        dpi,
        f_body,
        pal,
    );
    d.hits.push((setup_rc, HitFly::Wizard));

    if d.snap.kill_switch_on {
        cv.text_line(
            pt(cw - pad - s(126, dpi), foot_y + s(6, dpi), s(70, dpi), s(28, dpi)),
            "KS Armed",
            pal.status_ok,
            f_small,
            2,
        );
    } else if !d.snap.adaptive_enabled {
        let ad_rc = pt(setup_rc.right + s(4, dpi), foot_y + s(6, dpi), s(88, dpi), s(28, dpi));
        draw_fluent_button(
            &mut cv,
            ad_rc,
            "Smart: Off",
            ButtonKind::Subtle,
            d.hovered == Some(HitFly::OpenAdaptive),
            d.pressed == Some(HitFly::OpenAdaptive),
            false,
            dpi,
            f_small,
            pal,
        );
        d.hits.push((ad_rc, HitFly::OpenAdaptive));
    }

    let exit_rc = pt(cw - pad - s(52, dpi), foot_y + s(6, dpi), s(52, dpi), s(28, dpi));
    draw_fluent_button(
        &mut cv,
        exit_rc,
        "Exit",
        ButtonKind::Subtle,
        d.hovered == Some(HitFly::Exit),
        d.pressed == Some(HitFly::Exit),
        false,
        dpi,
        f_body,
        pal,
    );
    d.hits.push((exit_rc, HitFly::Exit));

    cv.present_and_drop(hdc);
    let _ = DeleteObject(f_title);
    let _ = DeleteObject(f_card);
    let _ = DeleteObject(f_body);
    let _ = DeleteObject(f_small);
    let _ = EndPaint(hwnd, &ps);
}

unsafe fn anchor_screen_point(hwnd: HWND, rc: RECT) -> POINT {
    let mut pt_scr = POINT {
        x: rc.left,
        y: rc.top,
    };
    let _ = ClientToScreen(hwnd, &mut pt_scr);
    pt_scr
}

unsafe fn handle_hit(hwnd: HWND, d: &mut FlyoutWindowData, hit: HitFly) {
    let main_hwnd = HWND(d.main_hwnd as *mut core::ffi::c_void);
    match hit {
        HitFly::ModeNormal => {
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_MODE_NORMAL), LPARAM(0));
        }
        HitFly::ModeWarp => {
            if d.snap.warp_status == WarpBackendStatus::NotInstalled {
                let _ = DestroyWindow(hwnd);
                let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_SETUP_WIZARD), LPARAM(0));
            } else {
                let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_MODE_WARP), LPARAM(0));
            }
        }
        HitFly::ModeVpn => {
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_MODE_VPN), LPARAM(0));
        }
        HitFly::ModeAdaptive => {
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_MODE_ADAPTIVE), LPARAM(0));
        }
        HitFly::OpenAdaptive => {
            let _ = DestroyWindow(hwnd);
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_OPEN_ADAPTIVE_TAB), LPARAM(0));
        }
        HitFly::NextServer => {
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_NEXT_VPN_SERVER), LPARAM(0));
        }
        HitFly::PauseMenu => {
            d.submenu_open = true;
            let p = anchor_screen_point(hwnd, d.pause_btn_anchor);
            let cmd = crate::show_pause_submenu_at(hwnd, p.x, p.y);
            d.submenu_open = false;
            if cmd != 0 {
                let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(cmd), LPARAM(0));
                let _ = SetForegroundWindow(hwnd);
            } else if GetForegroundWindow() != hwnd {
                let _ = DestroyWindow(hwnd);
            }
        }
        HitFly::ResumeNow => {
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_RESUME_PAUSE), LPARAM(0));
        }
        HitFly::Verify => {
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_VERIFY_NOW), LPARAM(0));
        }
        HitFly::CopyIp => {
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_COPY_IP), LPARAM(0));
            d.copied_feedback = true;
            let _ = SetTimer(hwnd, ID_TIMER_COPY_FEEDBACK, 1500, None);
            let _ = InvalidateRect(hwnd, None, false);
        }
        HitFly::Wizard => {
            let _ = DestroyWindow(hwnd);
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_SETUP_WIZARD), LPARAM(0));
        }
        HitFly::Exit => {
            let _ = DestroyWindow(hwnd);
            let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(crate::ID_EXIT), LPARAM(0));
        }
        HitFly::VpnServerMenu => {
            d.submenu_open = true;
            let p = anchor_screen_point(hwnd, d.vpn_btn_anchor);
            let cmd = crate::show_vpn_submenu_at(hwnd, p.x, p.y);
            d.submenu_open = false;
            if cmd != 0 {
                let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(cmd), LPARAM(0));
                let _ = SetForegroundWindow(hwnd);
            } else if GetForegroundWindow() != hwnd {
                let _ = DestroyWindow(hwnd);
            }
        }
        HitFly::Preferences => {
            d.submenu_open = true;
            let p = anchor_screen_point(hwnd, d.prefs_btn_anchor);
            let cmd = crate::show_prefs_submenu_at(hwnd, p.x, p.y);
            d.submenu_open = false;
            if cmd != 0 {
                if cmd == crate::ID_SETUP_WIZARD
                    || cmd == crate::ID_EXIT
                    || cmd == crate::ID_DISCONNECT_EXIT
                {
                    let _ = DestroyWindow(hwnd);
                } else {
                    let _ = SetForegroundWindow(hwnd);
                }
                let _ = PostMessageW(main_hwnd, WM_COMMAND, WPARAM(cmd), LPARAM(0));
            } else if GetForegroundWindow() != hwnd {
                let _ = DestroyWindow(hwnd);
            }
        }
    }
}

unsafe extern "system" fn flyout_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut FlyoutWindowData;

    match msg {
        WM_CREATE => {
            let cs = &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
            let boxed = cs.lpCreateParams as *mut FlyoutWindowData;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, boxed as isize);
            if !boxed.is_null() {
                apply_fluent_dwm_chrome(hwnd, (*boxed).snap.dark, true);
            }
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            if !ptr.is_null() {
                paint_flyout(hwnd, &mut *ptr);
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_FLYOUT_REFRESH => {
            if !ptr.is_null() {
                let d = &mut *ptr;
                let prev_dark = d.snap.dark;
                let prev_h = flyout_height_dip(&d.snap);
                d.snap = crate::snapshot_for_flyout();
                if d.snap.dark != prev_dark {
                    apply_fluent_dwm_chrome(hwnd, d.snap.dark, true);
                }
                let next_h = flyout_height_dip(&d.snap);
                if next_h != prev_h {
                    let mut rc = RECT::default();
                    let _ = GetWindowRect(hwnd, &mut rc);
                    let w = s(FLY_W_DIP, d.dpi);
                    let h = s(next_h, d.dpi);
                    let _ =
                        SetWindowPos(hwnd, HWND_TOPMOST, rc.left, rc.bottom - h, w, h, SWP_NOACTIVATE);
                }
                if d.snap.switching {
                    let _ = SetTimer(hwnd, ID_TIMER_ANIM, 48, None);
                } else {
                    let _ = KillTimer(hwnd, ID_TIMER_ANIM);
                }
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if !ptr.is_null() {
                let d = &mut *ptr;
                if wparam.0 == ID_TIMER_ANIM {
                    if d.snap.switching {
                        d.anim_phase = (d.anim_phase + 4) % 100;
                        let _ = InvalidateRect(hwnd, None, false);
                    } else {
                        let _ = KillTimer(hwnd, ID_TIMER_ANIM);
                    }
                } else if wparam.0 == ID_TIMER_COPY_FEEDBACK {
                    let _ = KillTimer(hwnd, ID_TIMER_COPY_FEEDBACK);
                    d.copied_feedback = false;
                    let _ = InvalidateRect(hwnd, None, false);
                } else if wparam.0 == ID_TIMER_UPTIME {
                    d.snap = crate::snapshot_for_flyout();
                    let _ = InvalidateRect(hwnd, None, false);
                }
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
                let up = (*ptr)
                    .hits
                    .iter()
                    .rev()
                    .find(|(r, _)| pt_in_rect(r, x, y))
                    .map(|(_, id)| *id);
                let prev_pressed = (*ptr).pressed.take();
                let _ = InvalidateRect(hwnd, None, false);
                if let Some(hit) = up {
                    if prev_pressed.is_none() || prev_pressed == Some(hit) {
                        handle_hit(hwnd, &mut *ptr, hit);
                    }
                }
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            if !ptr.is_null() {
                let d = &mut *ptr;
                let vk = wparam.0 as u16;
                if vk == VK_ESCAPE.0 {
                    let _ = DestroyWindow(hwnd);
                } else if !d.snap.switching {
                    match vk {
                        0x31 => handle_hit(hwnd, d, HitFly::ModeNormal),
                        0x32 => handle_hit(hwnd, d, HitFly::ModeWarp),
                        0x33 => handle_hit(hwnd, d, HitFly::ModeVpn),
                        0x34 if d.snap.adaptive_enabled => handle_hit(hwnd, d, HitFly::ModeAdaptive),
                        0x52 => handle_hit(hwnd, d, HitFly::Verify),
                        x if x == VK_F5.0 => handle_hit(hwnd, d, HitFly::Verify),
                        0x4E if d.snap.active_mode == Mode::Vpn && d.snap.installed_vpn_count > 1 => {
                            handle_hit(hwnd, d, HitFly::NextServer);
                        }
                        0x43 if d.snap.verified_ip.is_some() => {
                            handle_hit(hwnd, d, HitFly::CopyIp);
                        }
                        _ => {}
                    }
                }
            }
            LRESULT(0)
        }
        WM_ACTIVATE => {
            if (wparam.0 & 0xffff) == 0 && !ptr.is_null() && !(*ptr).submenu_open {
                LAST_DISMISS_MS.store(GetTickCount64(), Ordering::SeqCst);
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 >> 16) & 0xffff) as u32;
            if !ptr.is_null() && new_dpi >= 96 {
                (*ptr).dpi = new_dpi;
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let _ = KillTimer(hwnd, ID_TIMER_ANIM);
            let _ = KillTimer(hwnd, ID_TIMER_COPY_FEEDBACK);
            let _ = KillTimer(hwnd, ID_TIMER_UPTIME);
            LAST_DISMISS_MS.store(GetTickCount64(), Ordering::SeqCst);
            FLYOUT_HWND.store(0, Ordering::SeqCst);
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
