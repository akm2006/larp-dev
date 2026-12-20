use super::*;

pub(super) unsafe fn paint_wizard(hwnd: HWND, data: &mut WizardWindowData) {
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
    let (pane_x, pane_w) = compute_pane_bounds(cw, rail_w, pad_x, s(MAX_PANE_W_DIP, dpi));
    let top_y = s(20, dpi);
    let foot_h = s(54, dpi);
    let r_card = s(6, dpi) as f32;

    let ctx = PaintCtx {
        dpi,
        pal,
        card_sheen,
        cw,
        ch,
        rail_w,
        pane_x,
        pane_w,
        top_y,
        foot_h,
        r_card,
        f_brand,
        f_page_title,
        f_card,
        f_body,
        f_small,
    };

    match data.state.step {
        WizardStep::Overview => paint_overview_tab(&mut cv, data, &ctx),
        WizardStep::Engines => paint_advanced_tab(&mut cv, data, &ctx),
        WizardStep::Adaptive => paint_smart_routing_tab(&mut cv, data, &ctx),
        WizardStep::Configure => paint_vpn_servers_tab(&mut cv, data, &ctx),
        WizardStep::Rules => paint_protection_tab(&mut cv, data, &ctx),
    }

    paint_footer(&mut cv, data, &ctx);

    if let Some((topic, anchor)) = data.active_info {
        draw_info_popover(&mut cv, client, data, topic, anchor, &ctx);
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

pub(super) struct PaintCtx {
    pub(super) dpi: u32,
    pub(super) pal: crate::fluent::FluentPalette,
    pub(super) card_sheen: f32,
    pub(super) cw: i32,
    pub(super) ch: i32,
    pub(super) rail_w: i32,
    pub(super) pane_x: i32,
    pub(super) pane_w: i32,
    pub(super) top_y: i32,
    pub(super) foot_h: i32,
    pub(super) r_card: f32,
    pub(super) f_brand: HFONT,
    pub(super) f_page_title: HFONT,
    pub(super) f_card: HFONT,
    pub(super) f_body: HFONT,
    pub(super) f_small: HFONT,
}

unsafe fn paint_overview_tab(cv: &mut DibCanvas, data: &mut WizardWindowData, ctx: &PaintCtx) {
let snap = crate::snapshot_for_flyout();
cv.text_line(
    pt(ctx.pane_x, ctx.top_y, ctx.pane_w, s(28, ctx.dpi)),
    "Overview",
    ctx.pal.text,
    ctx.f_page_title,
    0,
);
cv.text_line(
    pt(ctx.pane_x, ctx.top_y + s(32, ctx.dpi), ctx.pane_w, s(18, ctx.dpi)),
    "Switch modes in one click or check your connection at a glance.",
    ctx.pal.text_sec,
    ctx.f_body,
    0,
);

// 1. Live Status Hero Card (Mullvad + Proton inspired)
let hero_y = ctx.top_y + s(60, ctx.dpi);
let hero_h = s(84, ctx.dpi);
let hero_rc = pt(ctx.pane_x, hero_y, ctx.pane_w, hero_h);
cv.round_box(hero_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke_strong, 1.0, ctx.card_sheen);

let state_col = if snap.switching {
    ctx.pal.status_connecting
} else if snap.ipv6_leak_warning || snap.pause_remaining.is_some() {
    ctx.pal.status_warn
} else {
    match snap.icon_state {
        IconState::Error => ctx.pal.status_err,
        IconState::Warp => ctx.pal.status_warp,
        IconState::Vpn | IconState::VpnAwg => ctx.pal.status_ok,
        IconState::Adaptive => ctx.pal.status_adaptive,
        IconState::Switching => ctx.pal.status_connecting,
        IconState::Normal => ctx.pal.text_muted,
    }
};
draw_chameleon_mark(
    cv,
    hero_rc.left + s(16, ctx.dpi),
    hero_y + s(21, ctx.dpi),
    s(38, ctx.dpi),
    snap.icon_state,
    !ctx.pal.dark,
);

let hero_tx = hero_rc.left + s(66, ctx.dpi);
let hero_tw = ctx.pane_w - s(218, ctx.dpi);
draw_status_dot(cv, hero_tx + s(4, ctx.dpi), hero_y + s(28, ctx.dpi), s(8, ctx.dpi), state_col);
cv.text_line(
    pt(hero_tx + s(16, ctx.dpi), hero_y + s(17, ctx.dpi), hero_tw - s(16, ctx.dpi), s(22, ctx.dpi)),
    &snap.status_line,
    ctx.pal.text,
    ctx.f_brand,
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
let sub_rc = pt(hero_tx, hero_y + s(44, ctx.dpi), hero_tw, s(20, ctx.dpi));
let copy_ok = !snap.switching && snap.verified_ip.is_some();
cv.text_line(
    sub_rc,
    &hero_sub,
    if copy_ok && data.hovered == Some(HitId::OverviewCopyIp) {
        ctx.pal.accent
    } else {
        ctx.pal.text_sec
    },
    ctx.f_small,
    0,
);
if copy_ok {
    data.hits.push((sub_rc, HitId::OverviewCopyIp));
}

// Hero right action buttons
let act_x = hero_rc.right - s(134, ctx.dpi);
let act_y = hero_y + s(16, ctx.dpi);
let act_rc = pt(act_x, act_y, s(118, ctx.dpi), s(26, ctx.dpi));
if snap.pause_remaining.is_some() {
    draw_fluent_button(cv, act_rc, "Resume now", crate::fluent::UiState { hovered: data.hovered == Some(HitId::OverviewResume), pressed: data.pressed == Some(HitId::OverviewResume), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    data.hits.push((act_rc, HitId::OverviewResume));
} else if snap.active_mode == Mode::Vpn && snap.installed_vpn_count > 1 && !snap.switching {
    draw_fluent_button(cv, act_rc, "Next server", crate::fluent::UiState { hovered: data.hovered == Some(HitId::OverviewNextServer), pressed: data.pressed == Some(HitId::OverviewNextServer), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    data.hits.push((act_rc, HitId::OverviewNextServer));
} else if matches!(snap.active_mode, Mode::Warp | Mode::Vpn) && !snap.switching {
    draw_fluent_button(cv, act_rc, "Pause 15m", crate::fluent::UiState { hovered: data.hovered == Some(HitId::OverviewPause15), pressed: data.pressed == Some(HitId::OverviewPause15), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    data.hits.push((act_rc, HitId::OverviewPause15));
} else {
    draw_fluent_button(cv, act_rc, "Check status", crate::fluent::UiState { hovered: data.hovered == Some(HitId::OverviewVerify), pressed: data.pressed == Some(HitId::OverviewVerify), disabled: snap.switching }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    if !snap.switching {
        data.hits.push((act_rc, HitId::OverviewVerify));
    }
}
if snap.kill_switch_on {
    cv.text_line(
        pt(act_x, hero_y + s(48, ctx.dpi), s(118, ctx.dpi), s(16, ctx.dpi)),
        "Kill Switch ON",
        ctx.pal.status_ok,
        ctx.f_small,
        2,
    );
} else if !snap.switching {
    let recheck_rc = pt(act_x, hero_y + s(46, ctx.dpi), s(118, ctx.dpi), s(22, ctx.dpi));
    if !matches!(snap.active_mode, Mode::Normal | Mode::Adaptive) || snap.pause_remaining.is_some() {
        draw_fluent_button(cv, recheck_rc, "Refresh status", crate::fluent::UiState { hovered: data.hovered == Some(HitId::OverviewVerify), pressed: data.pressed == Some(HitId::OverviewVerify), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Subtle, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((recheck_rc, HitId::OverviewVerify));
    }
}

// 2. 2x2 Mode Switcher Grid (full parity with taskbar flyout!)
let g_hdr_y = hero_rc.bottom + s(18, ctx.dpi);
cv.text_line(
    pt(ctx.pane_x, g_hdr_y, ctx.pane_w, s(18, ctx.dpi)),
    "Choose network mode",
    ctx.pal.text_sec,
    ctx.f_small,
    0,
);
let grid_y = g_hdr_y + s(24, ctx.dpi);
let g_gap = s(10, ctx.dpi);
let g_w = (ctx.pane_w - g_gap) / 2;
let g_h = s(78, ctx.dpi);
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
    (Mode::Normal, "Normal Internet", "Direct connection · No VPN", GlyphKind::Normal, ctx.pal.text_sec),
    (Mode::Warp, "Cloudflare WARP", warp_desc, GlyphKind::Warp, ctx.pal.status_warp),
    (Mode::Vpn, "VPN", vpn_desc.as_str(), GlyphKind::Vpn, ctx.pal.status_ok),
    (Mode::Adaptive, "Smart Routing", snap.adaptive_summary.as_str(), GlyphKind::Adaptive, ctx.pal.status_adaptive),
];
for (idx, (m, title, desc, glyph, col)) in mode_cards.iter().enumerate() {
    let cx = ctx.pane_x + ((idx % 2) as i32) * (g_w + g_gap);
    let cy = grid_y + ((idx / 2) as i32) * (g_h + g_gap);
    let crc = pt(cx, cy, g_w, g_h);
    let is_sel = highlighted == *m;
    let hid = HitId::ModeSwitch(*m);
    let hov = data.hovered == Some(hid);
    let press = data.pressed == Some(hid);
    cv.round_box(
        crc,
        ctx.r_card,
        if is_sel {
            ctx.pal.card_active
        } else if press {
            ctx.pal.card_pressed
        } else if hov {
            ctx.pal.card_hover
        } else {
            ctx.pal.card
        },
        if is_sel || hov { ctx.pal.stroke_strong } else { ctx.pal.stroke },
        1.0,
        ctx.card_sheen,
    );
    if is_sel {
        let bar_col = if snap.switching { ctx.pal.status_connecting } else { *col };
        draw_nav_indicator(cv, crc.left + s(4, ctx.dpi), cy + g_h / 2, s(3, ctx.dpi), s(34, ctx.dpi), bar_col);
    }
    draw_glyph(
        cv,
        crc.left + s(24, ctx.dpi),
        cy + s(28, ctx.dpi),
        s(18, ctx.dpi),
        *glyph,
        if is_sel {
            if snap.switching { ctx.pal.status_connecting } else { *col }
        } else {
            ctx.pal.text_sec
        },
        ctx.dpi,
    );
    let badge = if snap.switching && snap.desired_mode == *m {
        Some(("Connecting…", ctx.pal.status_connecting))
    } else if !snap.switching && snap.active_mode == *m {
        Some(("Active", *col))
    } else {
        None
    };
    cv.text_line(
        pt(crc.left + s(44, ctx.dpi), cy + s(16, ctx.dpi), g_w - s(118, ctx.dpi), s(22, ctx.dpi)),
        title,
        ctx.pal.text,
        ctx.f_card,
        0,
    );
    if let Some((bt, bc)) = badge {
        cv.text_line(
            pt(crc.right - s(82, ctx.dpi), cy + s(18, ctx.dpi), s(70, ctx.dpi), s(18, ctx.dpi)),
            bt,
            bc,
            ctx.f_small,
            2,
        );
    }
    cv.text_line(
        pt(crc.left + s(44, ctx.dpi), cy + s(40, ctx.dpi), g_w - s(56, ctx.dpi), s(18, ctx.dpi)),
        desc,
        ctx.pal.text_sec,
        ctx.f_small,
        0,
    );
    data.hits.push((crc, hid));
}

// 3. Compact Taskbar Icon Key Strip
let leg_y = grid_y + 2 * g_h + g_gap + s(18, ctx.dpi);
let leg_rc = pt(ctx.pane_x, leg_y, ctx.pane_w, s(70, ctx.dpi));
cv.round_box(leg_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
cv.text_line(
    pt(leg_rc.left + s(14, ctx.dpi), leg_y + s(8, ctx.dpi), s(260, ctx.dpi), s(16, ctx.dpi)),
    "Taskbar icon key",
    ctx.pal.text_sec,
    ctx.f_small,
    0,
);
draw_info_after(cv, data, ctx, "Taskbar icon key", ctx.f_small, (leg_rc.left + s(14, ctx.dpi), leg_y + s(16, ctx.dpi), leg_rc.right - s(12, ctx.dpi)), InfoTopic::TaskbarKey);
let legend = [
    (IconState::Normal, "Direct"),
    (IconState::Warp, "WARP"),
    (IconState::Vpn, "VPN"),
    (IconState::Adaptive, "Smart"),
    (IconState::Switching, "Connecting"),
    (IconState::Error, "Alert"),
];
let slot_w = (ctx.pane_w - s(20, ctx.dpi)) / (legend.len() as i32);
for (idx, (st_kind, lbl)) in legend.iter().enumerate() {
    let sx = leg_rc.left + s(10, ctx.dpi) + (idx as i32) * slot_w;
    draw_chameleon_mark(
        cv,
        sx + (slot_w - s(20, ctx.dpi)) / 2,
        leg_y + s(27, ctx.dpi),
        s(20, ctx.dpi),
        *st_kind,
        !ctx.pal.dark,
    );
    cv.text_line(pt(sx, leg_y + s(49, ctx.dpi), slot_w, s(14, ctx.dpi)), lbl, ctx.pal.text_muted, ctx.f_small, 1);
}

}

unsafe fn paint_advanced_tab(cv: &mut DibCanvas, data: &mut WizardWindowData, ctx: &PaintCtx) {
cv.text_line(
    pt(ctx.pane_x, ctx.top_y, ctx.pane_w, s(28, ctx.dpi)),
    "Advanced",
    ctx.pal.text,
    ctx.f_page_title,
    0,
);
cv.text_line(
    pt(ctx.pane_x, ctx.top_y + s(32, ctx.dpi), ctx.pane_w, s(18, ctx.dpi)),
    "WARP engine tuning, optional protocols, diagnostics, and cleanup.",
    ctx.pal.text_sec,
    ctx.f_body,
    0,
);

// 1. Cloudflare WARP (Built-in Native Engine + Transport Selector)
{
    let cy = ctx.top_y + s(60, ctx.dpi);
    let ch1 = s(98, ctx.dpi);
    let crc = pt(ctx.pane_x, cy, ctx.pane_w, ch1);
    cv.round_box(crc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
    cv.text_line(
        pt(crc.left + s(16, ctx.dpi), cy + s(10, ctx.dpi), ctx.pane_w - s(196, ctx.dpi), s(20, ctx.dpi)),
        "Cloudflare WARP",
        ctx.pal.text,
        ctx.f_card,
        0,
    );
    draw_info_after(cv, data, ctx, "Cloudflare WARP", ctx.f_card, (crc.left + s(16, ctx.dpi), cy + s(20, ctx.dpi), crc.right - s(164, ctx.dpi)), InfoTopic::WarpTransport);
    let tr_rc = pt(crc.right - s(156, ctx.dpi), cy + s(8, ctx.dpi), s(142, ctx.dpi), s(24, ctx.dpi));
    draw_fluent_dropdown(
        cv,
        tr_rc,
        data.state.warp_transport.short_label(),
        None,
        data.hovered == Some(HitId::CycleWarpTransport),
        data.pressed == Some(HitId::CycleWarpTransport),
        false,
        ctx.dpi,
        ctx.f_small,
        ctx.pal,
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
        pt(crc.left + s(16, ctx.dpi), cy + s(32, ctx.dpi), ctx.pane_w - s(32, ctx.dpi), s(28, ctx.dpi)),
        desc,
        ctx.pal.text_sec,
        ctx.f_small,
    );

    let btn_y = cy + s(62, ctx.dpi);
    if data.state.native_warp_provisioned {
        let sx = crc.left + s(24, ctx.dpi);
        draw_status_dot(cv, sx, btn_y + s(13, ctx.dpi), s(7, ctx.dpi), ctx.pal.status_ok);
        cv.text_line(
            pt(sx + s(10, ctx.dpi), btn_y, s(190, ctx.dpi), s(26, ctx.dpi)),
            "Native registered",
            ctx.pal.status_ok,
            ctx.f_small,
            0,
        );
        let scan_rc = pt(crc.right - s(134, ctx.dpi), btn_y, s(120, ctx.dpi), s(26, ctx.dpi));
        draw_fluent_button(cv, scan_rc, "Find Fastest", crate::fluent::UiState { hovered: data.hovered == Some(HitId::RescanWarp), pressed: data.pressed == Some(HitId::RescanWarp), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((scan_rc, HitId::RescanWarp));
        let renew_rc = pt(scan_rc.left - s(106, ctx.dpi), btn_y, s(98, ctx.dpi), s(26, ctx.dpi));
        draw_fluent_button(cv, renew_rc, "Reset Account", crate::fluent::UiState { hovered: data.hovered == Some(HitId::RenewWarp), pressed: data.pressed == Some(HitId::RenewWarp), disabled: data.native_setup.is_some() }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((renew_rc, HitId::RenewWarp));
    } else {
        let prov_rc = pt(crc.left + s(16, ctx.dpi), btn_y, s(156, ctx.dpi), s(26, ctx.dpi));
        draw_fluent_button(cv, prov_rc, "Setup Native (1 UAC)", crate::fluent::UiState { hovered: data.hovered == Some(HitId::ProvisionWarp), pressed: data.pressed == Some(HitId::ProvisionWarp), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((prov_rc, HitId::ProvisionWarp));

        if data.state.warp_status == WarpBackendStatus::Locked {
            let urc = pt(prov_rc.right + s(8, ctx.dpi), btn_y, s(118, ctx.dpi), s(26, ctx.dpi));
            draw_fluent_button(cv, urc, "Unlock Official", crate::fluent::UiState { hovered: data.hovered == Some(HitId::UnlockWarp), pressed: data.pressed == Some(HitId::UnlockWarp), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            data.hits.push((urc, HitId::UnlockWarp));
        } else if data.state.warp_status == WarpBackendStatus::NotInstalled {
            let irc = pt(prov_rc.right + s(8, ctx.dpi), btn_y, s(116, ctx.dpi), s(26, ctx.dpi));
            draw_fluent_button(cv, irc, "Official MSI", crate::fluent::UiState { hovered: data.hovered == Some(HitId::InstallWarp), pressed: data.pressed == Some(HitId::InstallWarp), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Subtle, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            data.hits.push((irc, HitId::InstallWarp));
        }
    }
}

// 2. Embedded WireGuardNT Card
{
    let cy = ctx.top_y + s(166, ctx.dpi);
    let ch2 = s(64, ctx.dpi);
    let crc = pt(ctx.pane_x, cy, ctx.pane_w, ch2);
    cv.round_box(crc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
    cv.text_line(
        pt(crc.left + s(16, ctx.dpi), cy + s(9, ctx.dpi), ctx.pane_w - s(150, ctx.dpi), s(20, ctx.dpi)),
        "WireGuard Engine (Built-in WireGuardNT)",
        ctx.pal.text,
        ctx.f_card,
        0,
    );
    cv.text_wrap(
        pt(crc.left + s(16, ctx.dpi), cy + s(30, ctx.dpi), ctx.pane_w - s(150, ctx.dpi), s(28, ctx.dpi)),
        if data.state.wg_dll_bundled {
            "Signed wireguard.dll embedded — .conf & .wg import with zero extra apps."
        } else {
            "External WireGuard for Windows driver for .conf / .wg profiles."
        },
        ctx.pal.text_sec,
        ctx.f_small,
    );
    if data.state.wg_dll_bundled || data.state.wg_installed {
        let sx = crc.right - s(124, ctx.dpi);
        draw_status_dot(cv, sx, cy + ch2 / 2, s(7, ctx.dpi), ctx.pal.status_ok);
        cv.text_line(
            pt(sx + s(10, ctx.dpi), cy, s(106, ctx.dpi), ch2),
            if data.state.wg_dll_bundled { "Built-in Ready" } else { "Installed" },
            ctx.pal.text_sec,
            ctx.f_small,
            0,
        );
    } else {
        let brc = pt(crc.right - s(112, ctx.dpi), cy + s(17, ctx.dpi), s(96, ctx.dpi), s(30, ctx.dpi));
        draw_fluent_button(cv, brc, "Install", crate::fluent::UiState { hovered: data.hovered == Some(HitId::InstallWg), pressed: data.pressed == Some(HitId::InstallWg), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_body, pal: ctx.pal });
        data.hits.push((brc, HitId::InstallWg));
    }
}

// 3. Optional Protocol Engines (OpenVPN .ovpn / AmneziaWG DPI / sing-box TUN)
{
    let cy = ctx.top_y + s(234, ctx.dpi);
    let ch3 = s(150, ctx.dpi);
    let crc = pt(ctx.pane_x, cy, ctx.pane_w, ch3);
    cv.round_box(crc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
    cv.text_line(
        pt(crc.left + s(16, ctx.dpi), cy + s(7, ctx.dpi), ctx.pane_w - s(56, ctx.dpi), s(18, ctx.dpi)),
        "Optional engines (headless — skip unless you need them)",
        ctx.pal.text,
        ctx.f_card,
        0,
    );
    draw_info_after(cv, data, ctx, "Optional engines (headless — skip unless you need them)", ctx.f_card, (crc.left + s(16, ctx.dpi), cy + s(16, ctx.dpi), crc.right - s(12, ctx.dpi)), InfoTopic::OptionalEngines);

    // Row 1: OpenVPN (.ovpn)
    let r1_y = cy + s(29, ctx.dpi);
    let ovpn_sub = match data.state.ovpn_state {
        OvpnEngineState::HeadlessReady => "Headless 2.7 DCO · zero GUI or idle services",
        OvpnEngineState::GuiBloatPresent => "GUI & idle services active — safe to strip",
        OvpnEngineState::NotInstalled => "Headless 2.7 DCO — installs without GUI or services",
    };
    let ovpn_text_w = if data.state.ovpn_state == OvpnEngineState::GuiBloatPresent {
        ctx.pane_w - s(248, ctx.dpi)
    } else {
        ctx.pane_w - s(160, ctx.dpi)
    };
    cv.text_line(pt(crc.left + s(16, ctx.dpi), r1_y, ovpn_text_w, s(17, ctx.dpi)), "OpenVPN (.ovpn)", ctx.pal.text, ctx.f_body, 0);
    cv.text_line(pt(crc.left + s(16, ctx.dpi), r1_y + s(17, ctx.dpi), ovpn_text_w, s(15, ctx.dpi)), ovpn_sub, ctx.pal.text_muted, ctx.f_small, 0);
    match data.state.ovpn_state {
        OvpnEngineState::HeadlessReady => {
            let sx = crc.right - s(126, ctx.dpi);
            draw_status_dot(cv, sx, r1_y + s(16, ctx.dpi), s(6, ctx.dpi), ctx.pal.status_ok);
            cv.text_line(pt(sx + s(10, ctx.dpi), r1_y + s(6, ctx.dpi), s(108, ctx.dpi), s(20, ctx.dpi)), "Headless Ready", ctx.pal.text_sec, ctx.f_small, 0);
        }
        OvpnEngineState::GuiBloatPresent => {
            let bw = s(126, ctx.dpi);
            let brc = pt(crc.right - s(16, ctx.dpi) - bw, r1_y + s(4, ctx.dpi), bw, s(24, ctx.dpi));
            let sx = brc.left - s(84, ctx.dpi);
            draw_status_dot(cv, sx, r1_y + s(16, ctx.dpi), s(6, ctx.dpi), ctx.pal.status_warn);
            cv.text_line(pt(sx + s(10, ctx.dpi), r1_y + s(6, ctx.dpi), s(68, ctx.dpi), s(20, ctx.dpi)), "GUI active", ctx.pal.status_warn, ctx.f_small, 0);
            draw_fluent_button(cv, brc, "Strip GUI (1 UAC)", crate::fluent::UiState { hovered: data.hovered == Some(HitId::OptimizeOvpn), pressed: data.pressed == Some(HitId::OptimizeOvpn), disabled: data.native_setup.is_some() }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            data.hits.push((brc, HitId::OptimizeOvpn));
        }
        OvpnEngineState::NotInstalled => {
            let bw = s(126, ctx.dpi);
            let brc = pt(crc.right - s(16, ctx.dpi) - bw, r1_y + s(4, ctx.dpi), bw, s(24, ctx.dpi));
            draw_fluent_button(cv, brc, "Install Headless", crate::fluent::UiState { hovered: data.hovered == Some(HitId::InstallOvpn), pressed: data.pressed == Some(HitId::InstallOvpn), disabled: data.native_setup.is_some() }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            data.hits.push((brc, HitId::InstallOvpn));
        }
    }

    cv.fill_rect(pt(crc.left + s(16, ctx.dpi), cy + s(67, ctx.dpi), ctx.pane_w - s(32, ctx.dpi), 1), ctx.pal.stroke);

    // Row 2: AmneziaWG (DPI)
    let r2_y = cy + s(71, ctx.dpi);
    let awg_sub = match data.state.awg_state {
        AwgEngineState::HeadlessReady => "Headless 3.1+ engine · zero manager service",
        AwgEngineState::ManagerBloatPresent => "Idle manager service active — safe to strip",
        AwgEngineState::NotInstalled => "Headless 3.1+ engine · DPI obfuscation",
    };
    let awg_text_w = if data.state.awg_state == AwgEngineState::ManagerBloatPresent {
        ctx.pane_w - s(274, ctx.dpi)
    } else {
        ctx.pane_w - s(160, ctx.dpi)
    };
    cv.text_line(pt(crc.left + s(16, ctx.dpi), r2_y, awg_text_w, s(17, ctx.dpi)), "AmneziaWG (DPI)", ctx.pal.text, ctx.f_body, 0);
    cv.text_line(pt(crc.left + s(16, ctx.dpi), r2_y + s(17, ctx.dpi), awg_text_w, s(15, ctx.dpi)), awg_sub, ctx.pal.text_muted, ctx.f_small, 0);
    match data.state.awg_state {
        AwgEngineState::HeadlessReady => {
            let sx = crc.right - s(126, ctx.dpi);
            draw_status_dot(cv, sx, r2_y + s(16, ctx.dpi), s(6, ctx.dpi), ctx.pal.status_ok);
            cv.text_line(pt(sx + s(10, ctx.dpi), r2_y + s(6, ctx.dpi), s(108, ctx.dpi), s(20, ctx.dpi)), "Headless Ready", ctx.pal.text_sec, ctx.f_small, 0);
        }
        AwgEngineState::ManagerBloatPresent => {
            let bw = s(142, ctx.dpi);
            let brc = pt(crc.right - s(16, ctx.dpi) - bw, r2_y + s(4, ctx.dpi), bw, s(24, ctx.dpi));
            let sx = brc.left - s(96, ctx.dpi);
            draw_status_dot(cv, sx, r2_y + s(16, ctx.dpi), s(6, ctx.dpi), ctx.pal.status_warn);
            cv.text_line(pt(sx + s(10, ctx.dpi), r2_y + s(6, ctx.dpi), s(80, ctx.dpi), s(20, ctx.dpi)), "Manager active", ctx.pal.status_warn, ctx.f_small, 0);
            draw_fluent_button(cv, brc, "Strip Manager (1 UAC)", crate::fluent::UiState { hovered: data.hovered == Some(HitId::OptimizeAwg), pressed: data.pressed == Some(HitId::OptimizeAwg), disabled: data.native_setup.is_some() }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            data.hits.push((brc, HitId::OptimizeAwg));
        }
        AwgEngineState::NotInstalled => {
            let bw = s(126, ctx.dpi);
            let brc = pt(crc.right - s(16, ctx.dpi) - bw, r2_y + s(4, ctx.dpi), bw, s(24, ctx.dpi));
            draw_fluent_button(cv, brc, "Install Headless", crate::fluent::UiState { hovered: data.hovered == Some(HitId::InstallAwg), pressed: data.pressed == Some(HitId::InstallAwg), disabled: data.native_setup.is_some() }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            data.hits.push((brc, HitId::InstallAwg));
        }
    }

    cv.fill_rect(pt(crc.left + s(16, ctx.dpi), cy + s(109, ctx.dpi), ctx.pane_w - s(32, ctx.dpi), 1), ctx.pal.stroke);

    // Row 3: Per-App Router (sing-box TUN)
    let r3_y = cy + s(113, ctx.dpi);
    cv.text_line(pt(crc.left + s(16, ctx.dpi), r3_y, ctx.pane_w - s(160, ctx.dpi), s(17, ctx.dpi)), "Per-App Router (sing-box)", ctx.pal.text, ctx.f_body, 0);
    cv.text_line(
        pt(crc.left + s(16, ctx.dpi), r3_y + s(17, ctx.dpi), ctx.pane_w - s(160, ctx.dpi), s(15, ctx.dpi)),
        "Optional Wintun TUN · 0 MB when off, ~30 MB when active",
        ctx.pal.text_muted,
        ctx.f_small,
        0,
    );
    if data.state.singbox_ready {
        let sx = crc.right - s(126, ctx.dpi);
        draw_status_dot(cv, sx, r3_y + s(16, ctx.dpi), s(6, ctx.dpi), ctx.pal.status_ok);
        cv.text_line(pt(sx + s(10, ctx.dpi), r3_y + s(6, ctx.dpi), s(108, ctx.dpi), s(20, ctx.dpi)), "Headless Ready", ctx.pal.text_sec, ctx.f_small, 0);
    } else {
        let bw = s(126, ctx.dpi);
        let brc = pt(crc.right - s(16, ctx.dpi) - bw, r3_y + s(4, ctx.dpi), bw, s(24, ctx.dpi));
        draw_fluent_button(cv, brc, "Install Headless", crate::fluent::UiState { hovered: data.hovered == Some(HitId::InstallSingBox), pressed: data.pressed == Some(HitId::InstallSingBox), disabled: data.native_setup.is_some() }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((brc, HitId::InstallSingBox));
    }
}

if data.state.svc_host_outdated {
    let hy = ctx.top_y + s(392, ctx.dpi);
    let hrc = pt(ctx.pane_x, hy, ctx.pane_w, s(36, ctx.dpi));
    cv.round_box(hrc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
    draw_status_dot(cv, hrc.left + s(16, ctx.dpi), hy + s(18, ctx.dpi), s(6, ctx.dpi), ctx.pal.status_warn);
    let bw = s(132, ctx.dpi);
    let brc = pt(hrc.right - s(12, ctx.dpi) - bw, hy + s(5, ctx.dpi), bw, s(26, ctx.dpi));
    cv.text_line(
        pt(hrc.left + s(28, ctx.dpi), hy + s(9, ctx.dpi), ctx.pane_w - bw - s(48, ctx.dpi), s(18, ctx.dpi)),
        "Background service outdated — click Update Service",
        ctx.pal.status_warn,
        ctx.f_small,
        0,
    );
    draw_fluent_button(cv, brc, "Update Service", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SyncServiceHost), pressed: data.pressed == Some(HitId::SyncServiceHost), disabled: data.native_setup.is_some() }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    data.hits.push((brc, HitId::SyncServiceHost));
} else if data.state.pool.iter().any(|s| s.engine == crate::pool::TunnelEngine::WireGuard)
    && data.state.wg_dll_bundled
{
    let hy = ctx.top_y + s(392, ctx.dpi);
    let hrc = pt(ctx.pane_x, hy, ctx.pane_w, s(36, ctx.dpi));
    cv.round_box(hrc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
    draw_status_dot(cv, hrc.left + s(16, ctx.dpi), hy + s(18, ctx.dpi), s(6, ctx.dpi), ctx.pal.status_warn);
    let bw = s(136, ctx.dpi);
    let brc = pt(hrc.right - s(12, ctx.dpi) - bw, hy + s(5, ctx.dpi), bw, s(26, ctx.dpi));
    cv.text_line(
        pt(hrc.left + s(28, ctx.dpi), hy + s(9, ctx.dpi), ctx.pane_w - bw - s(48, ctx.dpi), s(18, ctx.dpi)),
        "Legacy WireGuard — upgrade for Smart Routing & lower RAM.",
        ctx.pal.text_sec,
        ctx.f_small,
        0,
    );
    draw_fluent_button(cv, brc, "Upgrade Profiles", crate::fluent::UiState { hovered: data.hovered == Some(HitId::UpgradeNativePool), pressed: data.pressed == Some(HitId::UpgradeNativePool), disabled: data.native_setup.is_some() }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    data.hits.push((brc, HitId::UpgradeNativePool));
} else if !data.state.legacy_idle_services.is_empty() {
    let hy = ctx.top_y + s(392, ctx.dpi);
    let hrc = pt(ctx.pane_x, hy, ctx.pane_w, s(36, ctx.dpi));
    cv.round_box(hrc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
    draw_status_dot(cv, hrc.left + s(16, ctx.dpi), hy + s(18, ctx.dpi), s(6, ctx.dpi), ctx.pal.status_warn);
    let joined = data.state.legacy_idle_services.join(", ");
    let note = format!("Idle background service(s): {joined} — safe to clean up.");
    cv.text_line(
        pt(hrc.left + s(28, ctx.dpi), hy + s(9, ctx.dpi), ctx.pane_w - s(44, ctx.dpi), s(18, ctx.dpi)),
        &note,
        ctx.pal.text_sec,
        ctx.f_small,
        0,
    );
}

// Diagnostics & Reset utility row (merged from former System tab)
let util_y = ctx.top_y + s(436, ctx.dpi);
let u_w = (ctx.pane_w - s(16, ctx.dpi)) / 3;
for (idx, (lbl, hit)) in [
    ("Copy Diagnostics", HitId::BtnCopyDiag),
    ("Open Log File", HitId::BtnOpenLog),
    ("Uninstall Services", HitId::BtnUninstallSvcs),
]
.iter()
.enumerate()
{
    let ux = ctx.pane_x + (idx as i32) * (u_w + s(8, ctx.dpi));
    let urc = pt(ux, util_y, u_w, s(30, ctx.dpi));
    draw_fluent_button(cv, urc, lbl, crate::fluent::UiState { hovered: data.hovered == Some(*hit), pressed: data.pressed == Some(*hit), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    data.hits.push((urc, *hit));
}

}

unsafe fn paint_smart_routing_tab(cv: &mut DibCanvas, data: &mut WizardWindowData, ctx: &PaintCtx) {
cv.text_line(
    pt(ctx.pane_x, ctx.top_y, ctx.pane_w - s(294, ctx.dpi), s(28, ctx.dpi)),
    "Smart Routing",
    ctx.pal.text,
    ctx.f_page_title,
    0,
);
draw_info_after(cv, data, ctx, "Smart Routing", ctx.f_page_title, (ctx.pane_x, ctx.top_y + s(14, ctx.dpi), ctx.pane_x + ctx.pane_w - s(266, ctx.dpi)), InfoTopic::SmartRouting);
// Segmented Websites | Apps | Advanced toggle (progressive disclosure!)
let seg_specs = [
    (SmartRoutingView::Simple, "Websites", 72, HitId::SmartSimpleView),
    (SmartRoutingView::Apps, "Apps", 54, HitId::SmartAppsView),
    (SmartRoutingView::Advanced, "Advanced", 72, HitId::SmartAdvancedView),
];
let seg_total_dip: i32 = seg_specs.iter().map(|(_, _, w, _)| *w).sum::<i32>() + 8;
let mut bx = ctx.pane_x + ctx.pane_w - s(seg_total_dip + 52, ctx.dpi);
let seg_y = ctx.top_y + s(3, ctx.dpi);
for (view, lbl, w_dip, hid) in seg_specs {
    let bw = s(w_dip, ctx.dpi);
    let brc = pt(bx, seg_y, bw, s(24, ctx.dpi));
    draw_fluent_button(cv, brc, lbl, crate::fluent::UiState { hovered: data.hovered == Some(hid), pressed: data.pressed == Some(hid), disabled: false }, crate::fluent::ButtonStyle { kind: if data.state.smart_view == view { ButtonKind::Accent } else { ButtonKind::Standard }, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    data.hits.push((brc, hid));
    bx += bw + s(4, ctx.dpi);
}
let msw = pt(ctx.pane_x + ctx.pane_w - s(44, ctx.dpi), ctx.top_y + s(4, ctx.dpi), s(42, ctx.dpi), s(22, ctx.dpi));
draw_toggle_switch(cv, msw, data.state.adaptive.enabled, crate::fluent::UiState { hovered: data.hovered == Some(HitId::ToggleAdaptiveEnabled), pressed: data.pressed == Some(HitId::ToggleAdaptiveEnabled), disabled: false }, ctx.pal);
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
    pt(ctx.pane_x, ctx.top_y + s(32, ctx.dpi), ctx.pane_w, s(18, ctx.dpi)),
    subtitle_txt,
    if subtitle_warn { ctx.pal.status_warn } else { ctx.pal.text_sec },
    ctx.f_body,
    0,
);

match data.state.smart_view {
    SmartRoutingView::Simple => {
        // 1. Friendly 3-card Presets
        let pre_y = ctx.top_y + s(60, ctx.dpi);
        let pre_gap = s(10, ctx.dpi);
        let pre_w = (ctx.pane_w - 2 * pre_gap) / 3;
        let pre_h = s(58, ctx.dpi);
        let cur_pre = data.state.adaptive.detected_preset();
        let presets = [
            (AdaptivePreset::PrivacyFirst, "Balanced Privacy", "WARP default · banks direct", HitId::PresetPrivacy),
            (AdaptivePreset::SpeedFirst, "Speed First", "Direct · AI & dev on WARP", HitId::PresetSpeed),
            (AdaptivePreset::CustomOnly, "Custom", "Your rules & categories", HitId::PresetCustom),
        ];
        for (idx, (pk, title, sub, phit)) in presets.iter().enumerate() {
            let prc = pt(ctx.pane_x + (idx as i32) * (pre_w + pre_gap), pre_y, pre_w, pre_h);
            let active = cur_pre == Some(*pk);
            let hov = data.hovered == Some(*phit);
            cv.round_box(
                prc,
                ctx.r_card,
                if active { ctx.pal.card_active } else if hov { ctx.pal.card_hover } else { ctx.pal.card },
                if active { ctx.pal.accent } else if hov { ctx.pal.stroke_strong } else { ctx.pal.stroke },
                1.0,
                ctx.card_sheen,
            );
            cv.text_line(pt(prc.left + s(12, ctx.dpi), pre_y + s(10, ctx.dpi), pre_w - s(24, ctx.dpi), s(18, ctx.dpi)), title, ctx.pal.text, ctx.f_card, 0);
            cv.text_line(pt(prc.left + s(12, ctx.dpi), pre_y + s(31, ctx.dpi), pre_w - s(24, ctx.dpi), s(16, ctx.dpi)), sub, ctx.pal.text_sec, ctx.f_small, 0);
            data.hits.push((prc, *phit));
        }

        // 2. Website Categories (2-col clean grid)
        let p_hdr_y = pre_y + pre_h + s(14, ctx.dpi);
        cv.text_line(
            pt(ctx.pane_x, p_hdr_y, ctx.pane_w - s(28, ctx.dpi), s(18, ctx.dpi)),
            "Website categories",
            ctx.pal.text_sec,
            ctx.f_small,
            0,
        );
        draw_info_after(cv, data, ctx, "Website categories", ctx.f_small, (ctx.pane_x, p_hdr_y + s(9, ctx.dpi), ctx.pane_x + ctx.pane_w), InfoTopic::WebsitePacks);
        let pack_y0 = p_hdr_y + s(22, ctx.dpi);
        let p_gap = s(8, ctx.dpi);
        let p_col_w = (ctx.pane_w - p_gap) / 2;
        let p_row_h = s(30, ctx.dpi);
        for (idx, pack) in BUILTIN_PACKS.iter().enumerate() {
            let col = (idx % 2) as i32;
            let row = (idx / 2) as i32;
            let px = ctx.pane_x + col * (p_col_w + p_gap);
            let py = pack_y0 + row * (p_row_h + s(6, ctx.dpi));
            let trc = pt(px, py, p_col_w, p_row_h);
            let checked = data.state.adaptive.is_pack_enabled(pack.id);
            let hov = data.hovered == Some(HitId::TogglePack(idx));
            cv.round_box(
                trc,
                s(4, ctx.dpi) as f32,
                if checked { ctx.pal.card_active } else if hov { ctx.pal.card_hover } else { ctx.pal.card },
                if hov || checked { ctx.pal.stroke_strong } else { ctx.pal.stroke },
                1.0,
                0.0,
            );
            let chk_rc = pt(px + s(10, ctx.dpi), py + s(8, ctx.dpi), s(14, ctx.dpi), s(14, ctx.dpi));
            cv.round_box(
                chk_rc,
                s(3, ctx.dpi) as f32,
                if checked { ctx.pal.accent } else { ctx.pal.layer },
                if checked { ctx.pal.accent } else { ctx.pal.stroke_strong },
                1.0,
                0.0,
            );
            if checked {
                draw_glyph(cv, chk_rc.left + s(7, ctx.dpi), chk_rc.top + s(7, ctx.dpi), s(10, ctx.dpi), GlyphKind::Check, ctx.pal.accent_fg, ctx.dpi);
            }
            let lane_col = match pack.plane {
                AdaptivePlane::Direct | AdaptivePlane::DpiDirect => ctx.pal.text_sec,
                AdaptivePlane::Warp => ctx.pal.status_warp,
                AdaptivePlane::Vpn => ctx.pal.status_ok,
            };
            cv.text_line(pt(px + s(32, ctx.dpi), py, p_col_w - s(98, ctx.dpi), p_row_h), pack.name, ctx.pal.text, ctx.f_small, 0);
            cv.text_line(pt(px + p_col_w - s(64, ctx.dpi), py, s(54, ctx.dpi), p_row_h), pack.plane.short_label(), lane_col, ctx.f_small, 2);
            data.hits.push((trc, HitId::TogglePack(idx)));
        }

        // 3. Custom Sites Card (clean, spacious, grows vertically when taller)
        let cust_y = pack_y0 + BUILTIN_PACKS.len().div_ceil(2) as i32 * (p_row_h + s(6, ctx.dpi)) + s(10, ctx.dpi);
        let cust_avail = ctx.ch - ctx.foot_h - s(14, ctx.dpi) - cust_y;
        let cust_hdr_pad = s(44, ctx.dpi);
        let cust_row_h = s(32, ctx.dpi);
        let cust_page_size = dynamic_rows_for_space(cust_avail - cust_hdr_pad, cust_row_h, 2);
        let cust_h = cust_hdr_pad + (cust_page_size as i32) * cust_row_h;
        let cust_rc = pt(ctx.pane_x, cust_y, ctx.pane_w, cust_h);
        cv.round_box(cust_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
        cv.text_line(
            pt(cust_rc.left + s(14, ctx.dpi), cust_y + s(8, ctx.dpi), s(200, ctx.dpi), s(22, ctx.dpi)),
            &format!("Custom sites ({})", data.state.adaptive.custom_rules.len()),
            ctx.pal.text,
            ctx.f_card,
            0,
        );
        let add_rc = pt(cust_rc.right - s(96, ctx.dpi), cust_y + s(7, ctx.dpi), s(84, ctx.dpi), s(24, ctx.dpi));
        draw_fluent_button(cv, add_rc, "+ Add Site", crate::fluent::UiState { hovered: data.hovered == Some(HitId::AddCustomRule), pressed: data.pressed == Some(HitId::AddCustomRule), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((add_rc, HitId::AddCustomRule));

        let rec_rc = pt(add_rc.left - s(106, ctx.dpi), cust_y + s(7, ctx.dpi), s(98, ctx.dpi), s(24, ctx.dpi));
        draw_fluent_button(cv, rec_rc, "Recent Sites →", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SmartAdvancedView), pressed: data.pressed == Some(HitId::SmartAdvancedView), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((rec_rc, HitId::SmartAdvancedView));

        let cp_pages = data.state.adaptive.custom_rules.len().div_ceil(cust_page_size).max(1);
        if data.state.custom_page >= cp_pages {
            data.state.custom_page = cp_pages - 1;
        }
        if cp_pages > 1 {
            let next_rc = pt(rec_rc.left - s(30, ctx.dpi), cust_y + s(7, ctx.dpi), s(24, ctx.dpi), s(24, ctx.dpi));
            let prev_rc = pt(next_rc.left - s(28, ctx.dpi), cust_y + s(7, ctx.dpi), s(24, ctx.dpi), s(24, ctx.dpi));
            draw_fluent_button(cv, prev_rc, "<", crate::fluent::UiState { hovered: data.hovered == Some(HitId::CustomPrevPage), pressed: data.pressed == Some(HitId::CustomPrevPage), disabled: data.state.custom_page == 0 }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            draw_fluent_button(cv, next_rc, ">", crate::fluent::UiState { hovered: data.hovered == Some(HitId::CustomNextPage), pressed: data.pressed == Some(HitId::CustomNextPage), disabled: data.state.custom_page + 1 >= cp_pages }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            if data.state.custom_page > 0 { data.hits.push((prev_rc, HitId::CustomPrevPage)); }
            if data.state.custom_page + 1 < cp_pages { data.hits.push((next_rc, HitId::CustomNextPage)); }
        }

        if data.state.adaptive.custom_rules.is_empty() {
            cv.text_line(
                pt(cust_rc.left + s(14, ctx.dpi), cust_y + s(54, ctx.dpi), ctx.pane_w - s(28, ctx.dpi), s(20, ctx.dpi)),
                "No custom rules yet — click + Add Site to send any website your way.",
                ctx.pal.text_muted,
                ctx.f_small,
                0,
            );
        } else {
            let start = data.state.custom_page * cust_page_size;
            for (slot, (idx, rule)) in data.state.adaptive.custom_rules.iter().enumerate().skip(start).take(cust_page_size).enumerate() {
                let ry = cust_y + s(38, ctx.dpi) + (slot as i32) * cust_row_h;
                cv.text_line(pt(cust_rc.left + s(14, ctx.dpi), ry, ctx.pane_w - s(228, ctx.dpi), s(26, ctx.dpi)), &rule.pattern, ctx.pal.text, ctx.f_body, 0);
                let lbl = rule.plane_label();
                let ldot = match rule.plane {
                    AdaptivePlane::Direct | AdaptivePlane::DpiDirect => Some(ctx.pal.text_sec),
                    AdaptivePlane::Warp => Some(ctx.pal.status_warp),
                    AdaptivePlane::Vpn => Some(ctx.pal.status_ok),
                };
                let lrc = pt(cust_rc.right - s(208, ctx.dpi), ry + s(2, ctx.dpi), s(126, ctx.dpi), s(22, ctx.dpi));
                draw_fluent_dropdown(cv, lrc, &lbl, ldot, data.hovered == Some(HitId::CustomCyclePlane(idx)), data.pressed == Some(HitId::CustomCyclePlane(idx)), false, ctx.dpi, ctx.f_small, ctx.pal);
                data.hits.push((lrc, HitId::CustomCyclePlane(idx)));
                let rrc = pt(cust_rc.right - s(74, ctx.dpi), ry + s(2, ctx.dpi), s(62, ctx.dpi), s(22, ctx.dpi));
                draw_fluent_button(cv, rrc, "Remove", crate::fluent::UiState { hovered: data.hovered == Some(HitId::CustomRemove(idx)), pressed: data.pressed == Some(HitId::CustomRemove(idx)), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Subtle, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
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

        let card_y = ctx.top_y + s(144, ctx.dpi);
        let hdr_h = s(32, ctx.dpi);
        let col_h = s(20, ctx.dpi);
        let row_h = s(42, ctx.dpi);
        let avail_rows_h = ctx.ch - ctx.foot_h - s(48, ctx.dpi) - (card_y + hdr_h + col_h);
        let apps_page_size = dynamic_rows_for_space(avail_rows_h, row_h, APPS_PAGE_SIZE);

        let total_pages = data.visible_apps.len().div_ceil(apps_page_size).max(1);
        if data.state.apps_page >= total_pages {
            data.state.apps_page = total_pages - 1;
        }

        // 1. Top Optional Full-Device TUN Engine Banner
        let eng_y = ctx.top_y + s(56, ctx.dpi);
        let eng_h = s(46, ctx.dpi);
        let eng_rc = pt(ctx.pane_x, eng_y, ctx.pane_w, eng_h);
        cv.round_box(eng_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
        let tun_active = data.state.singbox_ready && data.state.adaptive.tun_mode;
        draw_status_dot(
            cv,
            eng_rc.left + s(16, ctx.dpi),
            eng_y + eng_h / 2,
            s(7, ctx.dpi),
            if tun_active {
                ctx.pal.status_adaptive
            } else if data.state.singbox_ready {
                ctx.pal.status_ok
            } else {
                ctx.pal.stroke_strong
            },
        );
        cv.text_line(
            pt(eng_rc.left + s(29, ctx.dpi), eng_y + s(6, ctx.dpi), ctx.pane_w - s(192, ctx.dpi), s(18, ctx.dpi)),
            "Full-Device App Routing (sing-box TUN)",
            ctx.pal.text,
            ctx.f_card,
            0,
        );
        draw_info_after(cv, data, ctx, "Full-Device App Routing (sing-box TUN)", ctx.f_card, (eng_rc.left + s(29, ctx.dpi), eng_y + s(15, ctx.dpi), eng_rc.right - s(128, ctx.dpi)), InfoTopic::TunEngine);
        let eng_sub = if !data.state.singbox_ready {
            "Optional plugin · 0 MB off, ~30 MB on · routes TCP/UDP apps"
        } else if data.state.adaptive.tun_mode {
            "Active · routes any TCP/UDP app via Wintun TUN (0 MB off)"
        } else {
            "Installed · turn on to route games, Discord, torrents & CLI"
        };
        cv.text_line(
            pt(eng_rc.left + s(29, ctx.dpi), eng_y + s(24, ctx.dpi), ctx.pane_w - s(156, ctx.dpi), s(16, ctx.dpi)),
            eng_sub,
            ctx.pal.text_muted,
            ctx.f_small,
            0,
        );
        let busy = data.native_setup.is_some();
        if !data.state.singbox_ready {
            let irc = pt(eng_rc.right - s(124, ctx.dpi), eng_y + s(10, ctx.dpi), s(112, ctx.dpi), s(26, ctx.dpi));
            draw_fluent_button(cv, irc, "Install (1 UAC)", crate::fluent::UiState { hovered: data.hovered == Some(HitId::InstallSingBox), pressed: data.pressed == Some(HitId::InstallSingBox), disabled: busy }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            if !busy {
                data.hits.push((irc, HitId::InstallSingBox));
            }
        } else {
            let sw_lbl = if data.state.adaptive.tun_mode { "TUN On" } else { "TUN Off" };
            cv.text_line(
                pt(eng_rc.right - s(112, ctx.dpi), eng_y, s(54, ctx.dpi), eng_h),
                sw_lbl,
                if data.state.adaptive.tun_mode { ctx.pal.status_adaptive } else { ctx.pal.text_muted },
                ctx.f_small,
                2,
            );
            let sw_rc = pt(eng_rc.right - s(54, ctx.dpi), eng_y + (eng_h - s(20, ctx.dpi)) / 2, s(40, ctx.dpi), s(20, ctx.dpi));
            draw_toggle_switch(cv, sw_rc, data.state.adaptive.tun_mode, crate::fluent::UiState { hovered: data.hovered == Some(HitId::ToggleTunMode), pressed: data.pressed == Some(HitId::ToggleTunMode), disabled: false }, ctx.pal);
            data.hits.push((pt(eng_rc.right - s(120, ctx.dpi), eng_y, s(120, ctx.dpi), eng_h), HitId::ToggleTunMode));
        }

        // 2. Toolbar row
        let tb_y = ctx.top_y + s(110, ctx.dpi);
        let tb_h = s(26, ctx.dpi);
        let all_lbl = format!("All ({total_count})");
        let all_rc = pt(ctx.pane_x, tb_y, s(70, ctx.dpi), tb_h);
        draw_fluent_button(cv, all_rc, &all_lbl, crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppFilterAll), pressed: data.pressed == Some(HitId::AppFilterAll), disabled: false }, crate::fluent::ButtonStyle { kind: if !data.state.apps_filter_locked_only { ButtonKind::Accent } else { ButtonKind::Standard }, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((all_rc, HitId::AppFilterAll));

        let act_lbl = format!("Active ({active_count})");
        let act_rc = pt(all_rc.right + s(6, ctx.dpi), tb_y, s(78, ctx.dpi), tb_h);
        draw_fluent_button(cv, act_rc, &act_lbl, crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppFilterLocked), pressed: data.pressed == Some(HitId::AppFilterLocked), disabled: false }, crate::fluent::ButtonStyle { kind: if data.state.apps_filter_locked_only { ButtonKind::Accent } else { ButtonKind::Standard }, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((act_rc, HitId::AppFilterLocked));

        if data.state.apps_search.is_empty() {
            let sr_rc = pt(act_rc.right + s(6, ctx.dpi), tb_y, s(66, ctx.dpi), tb_h);
            draw_fluent_button(cv, sr_rc, "Search…", crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppSearch), pressed: data.pressed == Some(HitId::AppSearch), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            data.hits.push((sr_rc, HitId::AppSearch));
        } else {
            let sr_rc = pt(act_rc.right + s(6, ctx.dpi), tb_y, s(56, ctx.dpi), tb_h);
            draw_fluent_button(cv, sr_rc, "Search", crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppSearch), pressed: data.pressed == Some(HitId::AppSearch), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            data.hits.push((sr_rc, HitId::AppSearch));
            let clr_rc = pt(sr_rc.right + s(4, ctx.dpi), tb_y, s(54, ctx.dpi), tb_h);
            draw_fluent_button(cv, clr_rc, "× Clear", crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppClearSearch), pressed: data.pressed == Some(HitId::AppClearSearch), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            data.hits.push((clr_rc, HitId::AppClearSearch));
        }

        let needs_apply = data.state.apps_dirty
            || (!data.state.adaptive.locked_apps.is_empty()
                && !data.state.killswitch_installed);
        let right_edge = ctx.pane_x + ctx.pane_w;
        let browse_rc = if needs_apply {
            let apply_lbl = if !data.state.killswitch_installed {
                "Enable Lock"
            } else {
                "Apply Lock"
            };
            let apply_rc = pt(right_edge - s(88, ctx.dpi), tb_y, s(88, ctx.dpi), tb_h);
            draw_fluent_button(cv, apply_rc, apply_lbl, crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppApplyFirewall), pressed: data.pressed == Some(HitId::AppApplyFirewall), disabled: busy }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            if !busy {
                data.hits.push((apply_rc, HitId::AppApplyFirewall));
            }
            pt(apply_rc.left - s(94, ctx.dpi), tb_y, s(88, ctx.dpi), tb_h)
        } else {
            pt(right_edge - s(92, ctx.dpi), tb_y, s(92, ctx.dpi), tb_h)
        };
        draw_fluent_button(cv, browse_rc, "Browse .exe…", crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppBrowseExe), pressed: data.pressed == Some(HitId::AppBrowseExe), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((browse_rc, HitId::AppBrowseExe));

        // 3. Installed Apps Card (with native .exe icons!)
        let card_h = hdr_h + col_h + (apps_page_size as i32) * row_h;
        let crc = pt(ctx.pane_x, card_y, ctx.pane_w, card_h);
        cv.round_box(crc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);

        let hdr_title = if !data.state.apps_search.is_empty() {
            format!("Apps matching \"{}\"", data.state.apps_search)
        } else if data.state.apps_filter_locked_only {
            "Configured apps (routed or locked)".to_string()
        } else {
            "Installed desktop apps".to_string()
        };
        cv.text_line(
            pt(crc.left + s(14, ctx.dpi), card_y + s(6, ctx.dpi), ctx.pane_w - s(210, ctx.dpi), s(20, ctx.dpi)),
            &hdr_title,
            ctx.pal.text,
            ctx.f_card,
            0,
        );

        let ref_rc = pt(crc.right - s(66, ctx.dpi), card_y + s(5, ctx.dpi), s(54, ctx.dpi), s(22, ctx.dpi));
        draw_fluent_button(cv, ref_rc, "Refresh", crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppRefreshList), pressed: data.pressed == Some(HitId::AppRefreshList), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((ref_rc, HitId::AppRefreshList));

        if total_pages > 1 {
            let next_rc = pt(ref_rc.left - s(28, ctx.dpi), card_y + s(5, ctx.dpi), s(23, ctx.dpi), s(22, ctx.dpi));
            let prev_rc = pt(next_rc.left - s(27, ctx.dpi), card_y + s(5, ctx.dpi), s(23, ctx.dpi), s(22, ctx.dpi));
            let pg_txt = format!("Page {}/{}", data.state.apps_page + 1, total_pages);
            cv.text_line(pt(prev_rc.left - s(66, ctx.dpi), card_y + s(7, ctx.dpi), s(60, ctx.dpi), s(18, ctx.dpi)), &pg_txt, ctx.pal.text_muted, ctx.f_small, 2);
            draw_fluent_button(cv, prev_rc, "<", crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppPrevPage), pressed: data.pressed == Some(HitId::AppPrevPage), disabled: data.state.apps_page == 0 }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            draw_fluent_button(cv, next_rc, ">", crate::fluent::UiState { hovered: data.hovered == Some(HitId::AppNextPage), pressed: data.pressed == Some(HitId::AppNextPage), disabled: data.state.apps_page + 1 >= total_pages }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            if data.state.apps_page > 0 { data.hits.push((prev_rc, HitId::AppPrevPage)); }
            if data.state.apps_page + 1 < total_pages { data.hits.push((next_rc, HitId::AppNextPage)); }
        }

        cv.fill_rect(pt(crc.left + 1, card_y + hdr_h, ctx.pane_w - 2, 1), ctx.pal.divider);
        // Column headers
        let col_y = card_y + hdr_h + s(2, ctx.dpi);
        let route_w = s(96, ctx.dpi);
        let lock_w = s(78, ctx.dpi);
        let lock_x = crc.right - s(12, ctx.dpi) - lock_w;
        let route_x = lock_x - s(8, ctx.dpi) - route_w;
        cv.text_line(pt(crc.left + s(46, ctx.dpi), col_y, ctx.pane_w - s(242, ctx.dpi), s(16, ctx.dpi)), "Application", ctx.pal.text_muted, ctx.f_small, 0);
        let r_hdr_w = cv.measure_text_w("Route (TUN)", ctx.f_small);
        let r_hdr_x = route_x + (route_w - r_hdr_w - s(20, ctx.dpi)).max(0) / 2;
        cv.text_line(pt(r_hdr_x, col_y, r_hdr_w + s(2, ctx.dpi), s(16, ctx.dpi)), "Route (TUN)", ctx.pal.text_muted, ctx.f_small, 0);
        draw_info_after(cv, data, ctx, "Route (TUN)", ctx.f_small, (r_hdr_x, col_y + s(8, ctx.dpi), route_x + route_w), InfoTopic::AppRoute);
        let l_hdr_w = cv.measure_text_w("Leak Lock", ctx.f_small);
        let l_hdr_x = lock_x + (lock_w - l_hdr_w - s(20, ctx.dpi)).max(0) / 2;
        cv.text_line(pt(l_hdr_x, col_y, l_hdr_w + s(2, ctx.dpi), s(16, ctx.dpi)), "Leak Lock", ctx.pal.text_muted, ctx.f_small, 0);
        draw_info_after(cv, data, ctx, "Leak Lock", ctx.f_small, (l_hdr_x, col_y + s(8, ctx.dpi), lock_x + lock_w), InfoTopic::LeakLock);
        cv.fill_rect(pt(crc.left + 1, card_y + hdr_h + col_h, ctx.pane_w - 2, 1), ctx.pal.divider);

        if data.visible_apps.is_empty() {
            let empty_msg = if !data.state.apps_search.is_empty() {
                "No apps match your search. Clear the filter or click Browse .exe… to pick one."
            } else if data.state.apps_filter_locked_only {
                "No apps have a custom route or lock yet. Switch to All to configure apps."
            } else {
                "No installed desktop apps found. Click Refresh or Browse .exe… to add one."
            };
            cv.text_wrap(
                pt(crc.left + s(18, ctx.dpi), card_y + hdr_h + col_h + s(26, ctx.dpi), ctx.pane_w - s(36, ctx.dpi), s(44, ctx.dpi)),
                empty_msg,
                ctx.pal.text_muted,
                ctx.f_body,
            );
        } else {
            let start = data.state.apps_page * apps_page_size;
            let icon_sz = s(22, ctx.dpi);
            for slot in 0..apps_page_size {
                let abs_idx = start + slot;
                let Some((name, exe_path, route, is_locked)) = data.visible_apps.get(abs_idx).cloned() else {
                    break;
                };
                let ry = card_y + hdr_h + col_h + (slot as i32) * row_h;
                let rrc = pt(crc.left + 1, ry + 1, ctx.pane_w - 2, row_h - 1);
                if slot > 0 {
                    cv.fill_rect(pt(crc.left + s(14, ctx.dpi), ry, ctx.pane_w - s(28, ctx.dpi), 1), ctx.pal.divider);
                }

                let icon_x = crc.left + s(14, ctx.dpi);
                let icon_y = ry + (row_h - icon_sz) / 2;
                if let Some(hicon) = get_or_extract_app_icon(&mut data.app_icons, &exe_path) {
                    cv.draw_hicon(icon_x, icon_y, icon_sz, hicon);
                } else {
                    let badge_rc = pt(icon_x, icon_y, icon_sz, icon_sz);
                    cv.round_box(badge_rc, s(4, ctx.dpi) as f32, ctx.pal.layer, ctx.pal.stroke_strong, 1.0, 0.0);
                    let initial = name.chars().next().unwrap_or('A').to_ascii_uppercase().to_string();
                    cv.text_line(badge_rc, &initial, ctx.pal.text_sec, ctx.f_small, 1);
                }

                let text_x = icon_x + icon_sz + s(10, ctx.dpi);
                let text_w = (route_x - text_x - s(8, ctx.dpi)).max(s(60, ctx.dpi));
                cv.text_line(pt(text_x, ry + s(4, ctx.dpi), text_w, s(19, ctx.dpi)), &name, ctx.pal.text, ctx.f_body, 0);
                let exe_name = std::path::Path::new(&exe_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&exe_path);
                let sub_line = format!("{exe_name} · {}", short_app_folder_hint(&exe_path));
                cv.text_line(pt(text_x, ry + s(22, ctx.dpi), text_w, s(15, ctx.dpi)), &sub_line, ctx.pal.text_muted, ctx.f_small, 0);

                // Route (TUN) dropdown selector: Auto / Direct / WARP / VPN
                let r_btn = pt(route_x, ry + (row_h - s(24, ctx.dpi)) / 2, route_w, s(24, ctx.dpi));
                let r_hit = HitId::AppCycleRoute(abs_idx);
                let (r_lbl, r_dot) = match route {
                    None => ("Auto", None),
                    Some(AdaptivePlane::Direct) | Some(AdaptivePlane::DpiDirect) => ("Direct", Some(ctx.pal.text_sec)),
                    Some(AdaptivePlane::Warp) => ("WARP", Some(ctx.pal.status_warp)),
                    Some(AdaptivePlane::Vpn) => ("VPN", Some(ctx.pal.status_ok)),
                };
                draw_fluent_dropdown(cv, r_btn, r_lbl, r_dot, data.hovered == Some(r_hit), data.pressed == Some(r_hit), false, ctx.dpi, ctx.f_small, ctx.pal);
                data.hits.push((r_btn, r_hit));

                // Leak Lock toggle button (subtle when app is routed Direct)
                let l_btn = pt(lock_x + s(7, ctx.dpi), ry + (row_h - s(24, ctx.dpi)) / 2, lock_w - s(14, ctx.dpi), s(24, ctx.dpi));
                let l_hit = HitId::AppToggleLock(abs_idx);
                let is_direct = matches!(route, Some(AdaptivePlane::Direct) | Some(AdaptivePlane::DpiDirect));
                let lock_kind = if is_locked {
                    ButtonKind::Accent
                } else if is_direct {
                    ButtonKind::Subtle
                } else {
                    ButtonKind::Standard
                };
                draw_fluent_button(cv, l_btn, if is_locked { "Locked" } else { "Lock" }, crate::fluent::UiState { hovered: data.hovered == Some(l_hit), pressed: data.pressed == Some(l_hit), disabled: false }, crate::fluent::ButtonStyle { kind: lock_kind, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
                data.hits.push((l_btn, l_hit));
                let _ = rrc;
            }
        }

        // 4. Bottom helper strip
        let st_y = card_y + card_h + s(8, ctx.dpi);
        let st_rc = pt(ctx.pane_x, st_y, ctx.pane_w, s(30, ctx.dpi));
        cv.round_box(st_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
        let has_custom_app_routes = !data.state.adaptive.app_rules.is_empty();
        let warn_strip = needs_apply || (!tun_active && has_custom_app_routes);
        let (st_col, st_txt) = if needs_apply {
            (
                ctx.pal.status_warn,
                format!("Pending firewall update for {locked_count} locked app(s) — click Apply Lock (1 UAC)."),
            )
        } else if !tun_active && has_custom_app_routes {
            (
                ctx.pal.status_warn,
                if data.state.singbox_ready {
                    "Custom app routes saved — toggle TUN On above to route those apps.".to_string()
                } else {
                    "Custom app routes need sing-box TUN — click Install (1 UAC) above.".to_string()
                },
            )
        } else {
            (
                ctx.pal.text_muted,
                "Route picks Direct/WARP/VPN (needs TUN). Lock blocks Direct leaks even with TUN Off.".to_string(),
            )
        };
        draw_status_dot(cv, st_rc.left + s(14, ctx.dpi), st_y + s(15, ctx.dpi), s(6, ctx.dpi), st_col);
        cv.text_line(
            pt(st_rc.left + s(26, ctx.dpi), st_y, ctx.pane_w - s(36, ctx.dpi), s(30, ctx.dpi)),
            &st_txt,
            if warn_strip { ctx.pal.status_warn } else { ctx.pal.text_sec },
            ctx.f_small,
            0,
        );
    }
    SmartRoutingView::Advanced => {
        // Card 1: Fallback & ISP Bypass
        let c1_y = ctx.top_y + s(60, ctx.dpi);
        let c1_rc = pt(ctx.pane_x, c1_y, ctx.pane_w, s(76, ctx.dpi));
        cv.round_box(c1_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
        cv.text_line(pt(c1_rc.left + s(14, ctx.dpi), c1_y + s(6, ctx.dpi), s(190, ctx.dpi), s(28, ctx.dpi)), "Unmatched websites use:", ctx.pal.text, ctx.f_body, 0);
        let def_rc = pt(c1_rc.right - s(142, ctx.dpi), c1_y + s(8, ctx.dpi), s(128, ctx.dpi), s(24, ctx.dpi));
        let def_dot = match data.state.adaptive.default_plane {
            AdaptivePlane::Direct | AdaptivePlane::DpiDirect => Some(ctx.pal.text_sec),
            AdaptivePlane::Warp => Some(ctx.pal.status_warp),
            AdaptivePlane::Vpn => Some(ctx.pal.status_ok),
        };
        draw_fluent_dropdown(cv, def_rc, data.state.adaptive.default_plane.short_label(), def_dot, data.hovered == Some(HitId::CycleDefaultPlane), data.pressed == Some(HitId::CycleDefaultPlane), false, ctx.dpi, ctx.f_small, ctx.pal);
        data.hits.push((def_rc, HitId::CycleDefaultPlane));
        cv.fill_rect(pt(c1_rc.left + 1, c1_y + s(38, ctx.dpi), ctx.pane_w - 2, 1), ctx.pal.divider);
        let isp_lbl = "ISP Bypass on Direct sites (evades ISP throttling)";
        cv.text_line(pt(c1_rc.left + s(14, ctx.dpi), c1_y + s(42, ctx.dpi), ctx.pane_w - s(96, ctx.dpi), s(28, ctx.dpi)), isp_lbl, ctx.pal.text, ctx.f_small, 0);
        let dpi_sw = pt(c1_rc.right - s(54, ctx.dpi), c1_y + s(47, ctx.dpi), s(40, ctx.dpi), s(20, ctx.dpi));
        draw_toggle_switch(cv, dpi_sw, data.state.adaptive.dpi_shield_on_direct, crate::fluent::UiState { hovered: data.hovered == Some(HitId::ToggleDpiShield), pressed: data.pressed == Some(HitId::ToggleDpiShield), disabled: false }, ctx.pal);
        data.hits.push((pt(c1_rc.left, c1_y + s(38, ctx.dpi), ctx.pane_w, s(38, ctx.dpi)), HitId::ToggleDpiShield));
        // Push info button AFTER full-row hit rect so clicking ⓘ opens popover
        draw_info_after(cv, data, ctx, isp_lbl, ctx.f_small, (c1_rc.left + s(14, ctx.dpi), c1_y + s(56, ctx.dpi), dpi_sw.left - s(8, ctx.dpi)), InfoTopic::IspBypass);

        // Card 2: Recent Sites & Rule Tester
        let c2_y = c1_rc.bottom + s(12, ctx.dpi);
        let c2_rc = pt(ctx.pane_x, c2_y, ctx.pane_w, s(114, ctx.dpi));
        cv.round_box(c2_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
        cv.text_line(
            pt(c2_rc.left + s(14, ctx.dpi), c2_y + s(8, ctx.dpi), s(220, ctx.dpi), s(22, ctx.dpi)),
            &format!("Recent live sites ({} in RAM)", data.state.recent_cache.len()),
            ctx.pal.text,
            ctx.f_card,
            0,
        );
        let ref_rc = pt(c2_rc.right - s(80, ctx.dpi), c2_y + s(7, ctx.dpi), s(68, ctx.dpi), s(24, ctx.dpi));
        draw_fluent_button(cv, ref_rc, "Refresh", crate::fluent::UiState { hovered: data.hovered == Some(HitId::RecentRefresh), pressed: data.pressed == Some(HitId::RecentRefresh), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((ref_rc, HitId::RecentRefresh));
        let test_rc = pt(ref_rc.left - s(84, ctx.dpi), c2_y + s(7, ctx.dpi), s(76, ctx.dpi), s(24, ctx.dpi));
        draw_fluent_button(cv, test_rc, "Test Site", crate::fluent::UiState { hovered: data.hovered == Some(HitId::TestDomainRule), pressed: data.pressed == Some(HitId::TestDomainRule), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((test_rc, HitId::TestDomainRule));

        let rp_pages = data.state.recent_cache.len().div_ceil(2).max(1);
        if rp_pages > 1 {
            let next_rc = pt(test_rc.left - s(30, ctx.dpi), c2_y + s(7, ctx.dpi), s(24, ctx.dpi), s(24, ctx.dpi));
            let prev_rc = pt(next_rc.left - s(28, ctx.dpi), c2_y + s(7, ctx.dpi), s(24, ctx.dpi), s(24, ctx.dpi));
            draw_fluent_button(cv, prev_rc, "<", crate::fluent::UiState { hovered: data.hovered == Some(HitId::RecentPrevPage), pressed: data.pressed == Some(HitId::RecentPrevPage), disabled: data.state.recent_page == 0 }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            draw_fluent_button(cv, next_rc, ">", crate::fluent::UiState { hovered: data.hovered == Some(HitId::RecentNextPage), pressed: data.pressed == Some(HitId::RecentNextPage), disabled: data.state.recent_page + 1 >= rp_pages }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
            if data.state.recent_page > 0 { data.hits.push((prev_rc, HitId::RecentPrevPage)); }
            if data.state.recent_page + 1 < rp_pages { data.hits.push((next_rc, HitId::RecentNextPage)); }
        }

        if data.state.recent_cache.is_empty() {
            cv.text_line(
                pt(c2_rc.left + s(14, ctx.dpi), c2_y + s(56, ctx.dpi), ctx.pane_w - s(28, ctx.dpi), s(20, ctx.dpi)),
                "No live Smart Routing traffic yet (kept in memory only, never saved to disk).",
                ctx.pal.text_muted,
                ctx.f_small,
                0,
            );
        } else {
            let start = data.state.recent_page * 2;
            for (slot, (idx, ev)) in data.state.recent_cache.iter().enumerate().skip(start).take(2).enumerate() {
                let ry = c2_y + s(40, ctx.dpi) + (slot as i32) * s(32, ctx.dpi);
                let pin_suffix = ev.target_vpn.as_deref().map(|t| format!(" ({t})")).unwrap_or_default();
                let summary = format!("{}  ·  {} {}{pin_suffix}", ev.host, ev.proto, ev.plane.short_label());
                cv.text_line(pt(c2_rc.left + s(14, ctx.dpi), ry, ctx.pane_w - s(204, ctx.dpi), s(26, ctx.dpi)), &summary, ctx.pal.text, ctx.f_small, 0);
                for (p_idx, (plane, plbl, pw)) in [
                    (AdaptivePlane::Direct, "Direct", 52),
                    (AdaptivePlane::Warp, "WARP", 50),
                    (AdaptivePlane::Vpn, "VPN", 48),
                ]
                .into_iter()
                .enumerate()
                {
                    let px = c2_rc.right - s(174, ctx.dpi) + (p_idx as i32) * s(56, ctx.dpi);
                    let prc = pt(px, ry + s(2, ctx.dpi), s(pw, ctx.dpi), s(22, ctx.dpi));
                    let active_lane = ev.plane == plane;
                    let hid = HitId::RecentPin(idx, plane);
                    draw_fluent_button(cv, prc, plbl, crate::fluent::UiState { hovered: data.hovered == Some(hid), pressed: data.pressed == Some(hid), disabled: false }, crate::fluent::ButtonStyle { kind: if active_lane { ButtonKind::Accent } else { ButtonKind::Standard }, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
                    data.hits.push((prc, hid));
                }
            }
        }

        // Card 3: Power Tools (Local Proxy, Rulelists, App Leak Lock)
        let c3_y = c2_rc.bottom + s(12, ctx.dpi);
        let c3_rc = pt(ctx.pane_x, c3_y, ctx.pane_w, s(120, ctx.dpi));
        cv.round_box(c3_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);

        let r0 = c3_y + s(8, ctx.dpi);
        let proxy_desc = match active_adaptive_proxy_port() {
            Some(p) => format!("HTTP + SOCKS5 proxy live on 127.0.0.1:{p}"),
            None if data.state.adaptive.local_proxy_port >= 1024 => format!("HTTP + SOCKS5 proxy set to 127.0.0.1:{}", data.state.adaptive.local_proxy_port),
            None => "HTTP + SOCKS5 proxy (auto port when active)".to_string(),
        };
        cv.text_line(pt(c3_rc.left + s(14, ctx.dpi), r0, ctx.pane_w - s(270, ctx.dpi), s(26, ctx.dpi)), &proxy_desc, ctx.pal.text, ctx.f_small, 0);
        let copy_rc = pt(c3_rc.right - s(124, ctx.dpi), r0 + s(1, ctx.dpi), s(112, ctx.dpi), s(24, ctx.dpi));
        draw_fluent_button(cv, copy_rc, "Copy Proxy URL", crate::fluent::UiState { hovered: data.hovered == Some(HitId::CopyProxyEnv), pressed: data.pressed == Some(HitId::CopyProxyEnv), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((copy_rc, HitId::CopyProxyEnv));
        let port_lbl = if data.state.adaptive.local_proxy_port >= 1024 {
            format!("Port: :{}", data.state.adaptive.local_proxy_port)
        } else {
            "Port: Auto".to_string()
        };
        let port_rc = pt(copy_rc.left - s(96, ctx.dpi), r0 + s(1, ctx.dpi), s(90, ctx.dpi), s(24, ctx.dpi));
        draw_fluent_button(cv, port_rc, &port_lbl, crate::fluent::UiState { hovered: data.hovered == Some(HitId::ToggleFixedProxyPort), pressed: data.pressed == Some(HitId::ToggleFixedProxyPort), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((port_rc, HitId::ToggleFixedProxyPort));
        draw_info_after(cv, data, ctx, &proxy_desc, ctx.f_small, (c3_rc.left + s(14, ctx.dpi), r0 + s(13, ctx.dpi), port_rc.left - s(6, ctx.dpi)), InfoTopic::LocalProxy);

        cv.fill_rect(pt(c3_rc.left + 1, c3_y + s(40, ctx.dpi), ctx.pane_w - 2, 1), ctx.pal.divider);
        let r1 = c3_y + s(47, ctx.dpi);
        cv.text_line(pt(c3_rc.left + s(14, ctx.dpi), r1, ctx.pane_w - s(204, ctx.dpi), s(26, ctx.dpi)), "Share or back up custom site rules as plain text (.txt)", ctx.pal.text_sec, ctx.f_small, 0);
        let exp_rc = pt(c3_rc.right - s(92, ctx.dpi), r1 + s(1, ctx.dpi), s(80, ctx.dpi), s(24, ctx.dpi));
        draw_fluent_button(cv, exp_rc, "Export .txt", crate::fluent::UiState { hovered: data.hovered == Some(HitId::ExportRulelist), pressed: data.pressed == Some(HitId::ExportRulelist), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((exp_rc, HitId::ExportRulelist));
        let imp_rc = pt(exp_rc.left - s(88, ctx.dpi), r1 + s(1, ctx.dpi), s(80, ctx.dpi), s(24, ctx.dpi));
        draw_fluent_button(cv, imp_rc, "Import .txt", crate::fluent::UiState { hovered: data.hovered == Some(HitId::ImportRulelist), pressed: data.pressed == Some(HitId::ImportRulelist), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((imp_rc, HitId::ImportRulelist));

        cv.fill_rect(pt(c3_rc.left + 1, c3_y + s(80, ctx.dpi), ctx.pane_w - 2, 1), ctx.pal.divider);
        let r2 = c3_y + s(87, ctx.dpi);
        let lock_n = data.state.adaptive.locked_apps.len();
        let lock_desc = if lock_n == 0 {
            "App filter: lock desktop apps to VPN/WARP (0 apps locked)".to_string()
        } else {
            let first = std::path::Path::new(&data.state.adaptive.locked_apps[0])
                .file_name().and_then(|s| s.to_str()).unwrap_or(&data.state.adaptive.locked_apps[0]);
            format!("App filter: {lock_n} app(s) locked to VPN/WARP (e.g. {first})")
        };
        cv.text_line(pt(c3_rc.left + s(14, ctx.dpi), r2, ctx.pane_w - s(146, ctx.dpi), s(26, ctx.dpi)), &lock_desc, ctx.pal.text_sec, ctx.f_small, 0);
        let manage_rc = pt(c3_rc.right - s(124, ctx.dpi), r2 + s(1, ctx.dpi), s(112, ctx.dpi), s(24, ctx.dpi));
        draw_fluent_button(cv, manage_rc, "Manage Apps →", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SmartAppsView), pressed: data.pressed == Some(HitId::SmartAppsView), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((manage_rc, HitId::SmartAppsView));
    }
}

}

unsafe fn paint_vpn_servers_tab(cv: &mut DibCanvas, data: &mut WizardWindowData, ctx: &PaintCtx) {
cv.text_line(
    pt(ctx.pane_x, ctx.top_y, ctx.pane_w, s(28, ctx.dpi)),
    "VPN Servers",
    ctx.pal.text,
    ctx.f_page_title,
    0,
);
cv.text_line(
    pt(ctx.pane_x, ctx.top_y + s(32, ctx.dpi), ctx.pane_w, s(18, ctx.dpi)),
    "Import WireGuard (.conf/.wg), OpenVPN (.ovpn), AmneziaWG, or .zip bundles.",
    ctx.pal.text_sec,
    ctx.f_body,
    0,
);

// Drop/Import Card
let card_imp_y = ctx.top_y + s(58, ctx.dpi);
let card_imp = pt(ctx.pane_x, card_imp_y, ctx.pane_w, s(126, ctx.dpi));
cv.round_box(card_imp, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);

cv.text_line(
    pt(card_imp.left + s(14, ctx.dpi), card_imp_y + s(8, ctx.dpi), s(240, ctx.dpi), s(18, ctx.dpi)),
    "Add VPN profiles",
    ctx.pal.text,
    ctx.f_card,
    0,
);
let link_specs = [
    ("Proton", HitId::LinkProton, s(44, ctx.dpi)),
    ("Mullvad", HitId::LinkMullvad, s(50, ctx.dpi)),
    ("IVPN", HitId::LinkIvpn, s(34, ctx.dpi)),
];
let mut lx = card_imp.right - s(14, ctx.dpi);
for (lbl, lhit, lw) in link_specs.iter().rev() {
    lx -= *lw;
    let lrc = pt(lx, card_imp_y + s(8, ctx.dpi), *lw, s(18, ctx.dpi));
    cv.text_line(
        lrc,
        lbl,
        if data.hovered == Some(*lhit) { ctx.pal.accent_hover } else { ctx.pal.accent },
        ctx.f_small,
        1,
    );
    data.hits.push((lrc, *lhit));
    lx -= s(6, ctx.dpi);
}

let drop_rc = pt(card_imp.left + s(14, ctx.dpi), card_imp_y + s(32, ctx.dpi), ctx.pane_w - s(28, ctx.dpi), s(56, ctx.dpi));
let drop_hov = data.hovered == Some(HitId::DropBrowseConfs);
cv.round_box(
    drop_rc,
    s(4, ctx.dpi) as f32,
    if data.pressed == Some(HitId::DropBrowseConfs) {
        ctx.pal.card_pressed
    } else if drop_hov {
        ctx.pal.card_hover
    } else {
        ctx.pal.layer
    },
    if drop_hov { ctx.pal.accent } else { ctx.pal.stroke_strong },
    1.0,
    0.0,
);
let icon_col = if !data.state.staged_confs.is_empty() {
    ctx.pal.status_ok
} else if drop_hov {
    ctx.pal.accent
} else {
    ctx.pal.text_sec
};
draw_glyph(
    cv,
    drop_rc.left + s(24, ctx.dpi),
    drop_rc.top + s(28, ctx.dpi),
    s(18, ctx.dpi),
    if data.state.staged_confs.is_empty() {
        GlyphKind::Upload
    } else {
        GlyphKind::Check
    },
    icon_col,
    ctx.dpi,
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
let drop_tx = drop_rc.left + s(44, ctx.dpi);
let drop_tw = (drop_rc.right - drop_tx) - s(12, ctx.dpi);
cv.text_line(
    pt(drop_tx, drop_rc.top + s(9, ctx.dpi), drop_tw, s(18, ctx.dpi)),
    &drop_main,
    if data.state.staged_confs.is_empty() { ctx.pal.text } else { ctx.pal.status_ok },
    ctx.f_body,
    0,
);
cv.text_line(
    pt(drop_tx, drop_rc.top + s(29, ctx.dpi), drop_tw, s(16, ctx.dpi)),
    "Checked for safety automatically · Stored securely on this PC",
    ctx.pal.text_muted,
    ctx.f_small,
    0,
);
data.hits.push((drop_rc, HitId::DropBrowseConfs));

let opt_y = drop_rc.bottom + s(9, ctx.dpi);
let mtu_sw = pt(card_imp.right - s(56, ctx.dpi), opt_y, s(40, ctx.dpi), s(20, ctx.dpi));
draw_toggle_switch(cv, mtu_sw, data.state.opt_mtu_1280, crate::fluent::UiState { hovered: data.hovered == Some(HitId::ToggleMtu1280), pressed: data.pressed == Some(HitId::ToggleMtu1280), disabled: false }, ctx.pal);
let mtu_limit = if data.state.staged_confs.is_empty() {
    ctx.pane_w - s(84, ctx.dpi)
} else {
    let clr_rc = pt(mtu_sw.left - s(64, ctx.dpi), opt_y - s(2, ctx.dpi), s(54, ctx.dpi), s(24, ctx.dpi));
    draw_fluent_button(cv, clr_rc, "Clear", crate::fluent::UiState { hovered: data.hovered == Some(HitId::ClearConfs), pressed: data.pressed == Some(HitId::ClearConfs), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Subtle, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    data.hits.push((clr_rc, HitId::ClearConfs));
    ctx.pane_w - s(148, ctx.dpi)
};
let mtu_lbl = "Optimize packet size (MTU 1280) for Wi-Fi & hotspots";
cv.text_line(
    pt(card_imp.left + s(14, ctx.dpi), opt_y, mtu_limit - s(22, ctx.dpi), s(20, ctx.dpi)),
    mtu_lbl,
    ctx.pal.text_sec,
    ctx.f_small,
    0,
);
data.hits.push((
    pt(card_imp.left + s(14, ctx.dpi), opt_y - s(3, ctx.dpi), mtu_limit + s(56, ctx.dpi), s(26, ctx.dpi)),
    HitId::ToggleMtu1280,
));
// Push info button AFTER ToggleMtu1280 hit rect so clicking ⓘ opens popover
draw_info_after(cv, data, ctx, mtu_lbl, ctx.f_small, (card_imp.left + s(14, ctx.dpi), opt_y + s(10, ctx.dpi), card_imp.left + s(14, ctx.dpi) + mtu_limit), InfoTopic::Mtu1280);

// Installed Servers List Card (grows vertically when taller)
let srv_y = card_imp.bottom + s(10, ctx.dpi);
let srv_avail = ctx.ch - ctx.foot_h - s(14, ctx.dpi) - srv_y;
let srv_row_h = s(44, ctx.dpi);
let srv_hdr_pad = s(42, ctx.dpi);
let srv_page_size = dynamic_rows_for_space(srv_avail - srv_hdr_pad, srv_row_h, SRV_PAGE_SIZE);
let srv_card_h = srv_hdr_pad + (srv_page_size as i32) * srv_row_h;
let srv_rc = pt(ctx.pane_x, srv_y, ctx.pane_w, srv_card_h);
cv.round_box(srv_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);

cv.text_line(
    pt(srv_rc.left + s(14, ctx.dpi), srv_y + s(9, ctx.dpi), s(260, ctx.dpi), s(18, ctx.dpi)),
    &format!("Saved VPN servers ({})", data.state.pool.len()),
    ctx.pal.text,
    ctx.f_card,
    0,
);

let total_pages = data.state.pool.len().div_ceil(srv_page_size).max(1);
if data.state.srv_page >= total_pages {
    data.state.srv_page = total_pages - 1;
}
if total_pages > 1 {
    let page_txt = format!("Page {}/{}", data.state.srv_page + 1, total_pages);
    cv.text_line(
        pt(srv_rc.right - s(140, ctx.dpi), srv_y + s(9, ctx.dpi), s(68, ctx.dpi), s(18, ctx.dpi)),
        &page_txt,
        ctx.pal.text_muted,
        ctx.f_small,
        2,
    );
    let prev_rc = pt(srv_rc.right - s(66, ctx.dpi), srv_y + s(6, ctx.dpi), s(24, ctx.dpi), s(22, ctx.dpi));
    let next_rc = pt(srv_rc.right - s(38, ctx.dpi), srv_y + s(6, ctx.dpi), s(24, ctx.dpi), s(22, ctx.dpi));
    draw_fluent_button(cv, prev_rc, "<", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SrvPrevPage), pressed: data.pressed == Some(HitId::SrvPrevPage), disabled: data.state.srv_page == 0 }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    draw_fluent_button(cv, next_rc, ">", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SrvNextPage), pressed: data.pressed == Some(HitId::SrvNextPage), disabled: data.state.srv_page + 1 >= total_pages }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
    if data.state.srv_page > 0 {
        data.hits.push((prev_rc, HitId::SrvPrevPage));
    }
    if data.state.srv_page + 1 < total_pages {
        data.hits.push((next_rc, HitId::SrvNextPage));
    }
}

if data.state.pool.is_empty() {
    cv.text_line(
        pt(srv_rc.left + s(14, ctx.dpi), srv_y + s(74, ctx.dpi), ctx.pane_w - s(28, ctx.dpi), s(20, ctx.dpi)),
        "No servers installed yet. Drop configs above and click Apply.",
        ctx.pal.text_muted,
        ctx.f_body,
        1,
    );
} else {
    let snap = crate::snapshot_for_flyout();
    let start = data.state.srv_page * srv_page_size;
    let row_h = srv_row_h;
    let row_y0 = srv_y + s(34, ctx.dpi);
    for (slot, (idx, srv)) in data
        .state
        .pool
        .iter()
        .enumerate()
        .skip(start)
        .take(srv_page_size)
        .enumerate()
    {
        let ry = row_y0 + (slot as i32) * row_h;
        if slot > 0 {
            cv.fill_rect(pt(srv_rc.left + s(12, ctx.dpi), ry, ctx.pane_w - s(24, ctx.dpi), 1), ctx.pal.divider);
        }
        let svc_ok = query_state(&srv.service_name) != SvcState::Missing;
        let dot_c = if svc_ok { ctx.pal.status_ok } else { ctx.pal.status_warn };
        draw_status_dot(cv, srv_rc.left + s(20, ctx.dpi), ry + row_h / 2, s(6, ctx.dpi), dot_c);

        let rtt_txt = match data.state.pool_rtts.get(&srv.id).copied().flatten() {
            Some(ms) => format!(" · {ms} ms"),
            None if data.state.pool_rtts.contains_key(&srv.id) => " · timeout".to_string(),
            None => String::new(),
        };
        let title = format!("{} [{}]{}", srv.label, srv.engine.short_tag(), rtt_txt);
        cv.text_line(
            pt(srv_rc.left + s(32, ctx.dpi), ry + s(5, ctx.dpi), ctx.pane_w - s(248, ctx.dpi), s(18, ctx.dpi)),
            &title,
            ctx.pal.text,
            ctx.f_body,
            0,
        );
        cv.text_line(
            pt(srv_rc.left + s(32, ctx.dpi), ry + s(23, ctx.dpi), ctx.pane_w - s(248, ctx.dpi), s(16, ctx.dpi)),
            &format!(
                "{} · {}:{}",
                srv.country,
                srv.endpoint_ip,
                srv.endpoint_port
            ),
            ctx.pal.text_muted,
            ctx.f_small,
            0,
        );

        let conn_rc = pt(srv_rc.right - s(208, ctx.dpi), ry + s(9, ctx.dpi), s(70, ctx.dpi), s(26, ctx.dpi));
        let test_rc = pt(srv_rc.right - s(132, ctx.dpi), ry + s(9, ctx.dpi), s(52, ctx.dpi), s(26, ctx.dpi));
        let rem_rc = pt(srv_rc.right - s(74, ctx.dpi), ry + s(9, ctx.dpi), s(60, ctx.dpi), s(26, ctx.dpi));
        let is_active_srv = snap.active_mode == Mode::Vpn
            && snap.active_vpn_id.as_deref() == Some(srv.id.as_str());
        if is_active_srv {
            cv.round_box(conn_rc, s(4, ctx.dpi) as f32, ctx.pal.card_active, ctx.pal.status_ok, 1.0, 0.0);
            draw_status_dot(cv, conn_rc.left + s(13, ctx.dpi), conn_rc.top + s(13, ctx.dpi), s(6, ctx.dpi), ctx.pal.status_ok);
            cv.text_line(
                pt(conn_rc.left + s(21, ctx.dpi), conn_rc.top, s(45, ctx.dpi), s(26, ctx.dpi)),
                "Active",
                ctx.pal.status_ok,
                ctx.f_small,
                0,
            );
        } else {
            draw_fluent_button(cv, conn_rc, "Connect", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SrvConnect(idx)), pressed: data.pressed == Some(HitId::SrvConnect(idx)), disabled: !svc_ok }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        }
        draw_fluent_button(cv, test_rc, "Ping", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SrvTest(idx)), pressed: data.pressed == Some(HitId::SrvTest(idx)), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        draw_fluent_button(cv, rem_rc, "Remove", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SrvRemove(idx)), pressed: data.pressed == Some(HitId::SrvRemove(idx)), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Subtle, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        if svc_ok && !is_active_srv {
            data.hits.push((conn_rc, HitId::SrvConnect(idx)));
        }
        data.hits.push((test_rc, HitId::SrvTest(idx)));
        data.hits.push((rem_rc, HitId::SrvRemove(idx)));
    }
}

}

unsafe fn paint_protection_tab(cv: &mut DibCanvas, data: &mut WizardWindowData, ctx: &PaintCtx) {
cv.text_line(
    pt(ctx.pane_x, ctx.top_y, ctx.pane_w, s(28, ctx.dpi)),
    "Protection",
    ctx.pal.text,
    ctx.f_page_title,
    0,
);
cv.text_line(
    pt(ctx.pane_x, ctx.top_y + s(32, ctx.dpi), ctx.pane_w, s(18, ctx.dpi)),
    "Startup, appearance, Wi-Fi auto-protection, and leak prevention.",
    ctx.pal.text_sec,
    ctx.f_body,
    0,
);

let cy0 = ctx.top_y + s(58, ctx.dpi);
let row_h = s(36, ctx.dpi);
let card_r = pt(ctx.pane_x, cy0, ctx.pane_w, row_h * 7);
cv.round_box(card_r, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);

let startup_lbl = match data.state.opt_startup_mode {
    StartupMode::Normal => "Normal Internet",
    StartupMode::Warp => "Cloudflare WARP",
    StartupMode::Vpn => "VPN",
    StartupMode::Adaptive => "Smart Routing",
    StartupMode::Last => "Remember Last",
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
        pt(card_r.left + 1, cy0 + i * row_h, ctx.pane_w - 2, 1),
        ctx.pal.divider,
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
    let ry = cy0 + row_idx * row_h;
    cv.text_line(
        pt(card_r.left + s(14, ctx.dpi), ry, ctx.pane_w - s(78, ctx.dpi), row_h),
        lbl,
        ctx.pal.text,
        ctx.f_body,
        0,
    );
    draw_toggle_switch(cv, pt(card_r.right - s(54, ctx.dpi), ry + s(8, ctx.dpi), s(40, ctx.dpi), s(20, ctx.dpi)), on, crate::fluent::UiState { hovered: data.hovered == Some(hid), pressed: data.pressed == Some(hid), disabled: false }, ctx.pal);
    data.hits.push((pt(card_r.left, ry, ctx.pane_w, row_h), hid));
    if hid == HitId::ToggleKillSwitch {
        draw_info_after(cv, data, ctx, lbl, ctx.f_body, (card_r.left + s(14, ctx.dpi), ry + row_h / 2, card_r.right - s(64, ctx.dpi)), InfoTopic::KillSwitch);
    }
}

// Row 1: Startup mode dropdown
let r1y = cy0 + row_h;
cv.text_line(pt(card_r.left + s(14, ctx.dpi), r1y, ctx.pane_w - s(168, ctx.dpi), row_h), "Startup mode", ctx.pal.text, ctx.f_body, 0);
let sm_rc = pt(card_r.right - s(154, ctx.dpi), r1y + s(5, ctx.dpi), s(140, ctx.dpi), s(26, ctx.dpi));
draw_fluent_dropdown(cv, sm_rc, startup_lbl, None, data.hovered == Some(HitId::CycleStartupMode), data.pressed == Some(HitId::CycleStartupMode), false, ctx.dpi, ctx.f_small, ctx.pal);
data.hits.push((sm_rc, HitId::CycleStartupMode));

// Row 2: Live Appearance dropdown
let r2y = cy0 + 2 * row_h;
cv.text_line(pt(card_r.left + s(14, ctx.dpi), r2y, ctx.pane_w - s(168, ctx.dpi), row_h), "Appearance", ctx.pal.text, ctx.f_body, 0);
let th_rc = pt(card_r.right - s(154, ctx.dpi), r2y + s(5, ctx.dpi), s(140, ctx.dpi), s(26, ctx.dpi));
draw_fluent_dropdown(cv, th_rc, theme_lbl, None, data.hovered == Some(HitId::CycleTheme), data.pressed == Some(HitId::CycleTheme), false, ctx.dpi, ctx.f_small, ctx.pal);
data.hits.push((th_rc, HitId::CycleTheme));

// Row 6: Wi-Fi Auto-Protect + Target dropdown
let r6y = cy0 + 6 * row_h;
cv.text_line(pt(card_r.left + s(14, ctx.dpi), r6y, ctx.pane_w - s(212, ctx.dpi), row_h), "Auto-protect untrusted Wi-Fi", ctx.pal.text, ctx.f_body, 0);
let wt_rc = pt(card_r.right - s(196, ctx.dpi), r6y + s(5, ctx.dpi), s(130, ctx.dpi), s(26, ctx.dpi));
let wt_dot = if data.state.opt_wifi_target == Mode::Vpn {
    Some(ctx.pal.status_ok)
} else {
    Some(ctx.pal.status_warp)
};
draw_fluent_dropdown(cv, wt_rc, target_lbl, wt_dot, data.hovered == Some(HitId::CycleWifiTarget), data.pressed == Some(HitId::CycleWifiTarget), false, ctx.dpi, ctx.f_small, ctx.pal);
data.hits.push((wt_rc, HitId::CycleWifiTarget));
let wp_sw = pt(card_r.right - s(54, ctx.dpi), r6y + s(8, ctx.dpi), s(40, ctx.dpi), s(20, ctx.dpi));
draw_toggle_switch(cv, wp_sw, data.state.opt_wifi_autoprotect, crate::fluent::UiState { hovered: data.hovered == Some(HitId::ToggleWifiProtect), pressed: data.pressed == Some(HitId::ToggleWifiProtect), disabled: false }, ctx.pal);
data.hits.push((pt(wp_sw.left - s(6, ctx.dpi), r6y, s(56, ctx.dpi), row_h), HitId::ToggleWifiProtect));
draw_info_after(cv, data, ctx, "Auto-protect untrusted Wi-Fi", ctx.f_body, (card_r.left + s(14, ctx.dpi), r6y + row_h / 2, wt_rc.left - s(8, ctx.dpi)), InfoTopic::WifiProtect);

// Trusted Wi-Fi SSIDs card
let ssid_y = card_r.bottom + s(10, ctx.dpi);
let ssid_h = s(100, ctx.dpi);
let ssid_rc = pt(ctx.pane_x, ssid_y, ctx.pane_w, ssid_h);
cv.round_box(ssid_rc, ctx.r_card, ctx.pal.card, ctx.pal.stroke, 1.0, ctx.card_sheen);
cv.text_line(
    pt(ssid_rc.left + s(14, ctx.dpi), ssid_y + s(8, ctx.dpi), s(260, ctx.dpi), s(18, ctx.dpi)),
    &format!("Trusted Wi-Fi networks ({})", data.state.trusted_ssids.len()),
    ctx.pal.text,
    ctx.f_card,
    0,
);
let trust_rc = pt(ssid_rc.right - s(146, ctx.dpi), ssid_y + s(5, ctx.dpi), s(134, ctx.dpi), s(24, ctx.dpi));
draw_fluent_button(cv, trust_rc, "+ Trust Current Wi-Fi", crate::fluent::UiState { hovered: data.hovered == Some(HitId::TrustCurrentWifi), pressed: data.pressed == Some(HitId::TrustCurrentWifi), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
data.hits.push((trust_rc, HitId::TrustCurrentWifi));

if data.state.trusted_ssids.is_empty() {
    cv.text_line(
        pt(ssid_rc.left + s(14, ctx.dpi), ssid_y + s(48, ctx.dpi), ctx.pane_w - s(28, ctx.dpi), s(20, ctx.dpi)),
        "No trusted Wi-Fi networks yet — click + Trust Current Wi-Fi on your home network.",
        ctx.pal.text_muted,
        ctx.f_small,
        0,
    );
} else {
    let sp_pages = data.state.trusted_ssids.len().div_ceil(2).max(1);
    if sp_pages > 1 {
        let prev_rc = pt(trust_rc.left - s(58, ctx.dpi), ssid_y + s(7, ctx.dpi), s(24, ctx.dpi), s(20, ctx.dpi));
        let next_rc = pt(trust_rc.left - s(30, ctx.dpi), ssid_y + s(7, ctx.dpi), s(24, ctx.dpi), s(20, ctx.dpi));
        draw_fluent_button(cv, prev_rc, "<", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SsidPrevPage), pressed: data.pressed == Some(HitId::SsidPrevPage), disabled: data.state.ssid_page == 0 }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        draw_fluent_button(cv, next_rc, ">", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SsidNextPage), pressed: data.pressed == Some(HitId::SsidNextPage), disabled: data.state.ssid_page + 1 >= sp_pages }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        if data.state.ssid_page > 0 { data.hits.push((prev_rc, HitId::SsidPrevPage)); }
        if data.state.ssid_page + 1 < sp_pages { data.hits.push((next_rc, HitId::SsidNextPage)); }
    }
    let start = data.state.ssid_page * 2;
    for (slot, (idx, name)) in data.state.trusted_ssids.iter().enumerate().skip(start).take(2).enumerate() {
        let ry = ssid_y + s(34, ctx.dpi) + (slot as i32) * s(30, ctx.dpi);
        cv.text_line(pt(ssid_rc.left + s(16, ctx.dpi), ry, ctx.pane_w - s(104, ctx.dpi), s(26, ctx.dpi)), name, ctx.pal.text, ctx.f_body, 0);
        let r_rc = pt(ssid_rc.right - s(76, ctx.dpi), ry + s(2, ctx.dpi), s(62, ctx.dpi), s(22, ctx.dpi));
        draw_fluent_button(cv, r_rc, "Remove", crate::fluent::UiState { hovered: data.hovered == Some(HitId::SsidRemove(idx)), pressed: data.pressed == Some(HitId::SsidRemove(idx)), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Subtle, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((r_rc, HitId::SsidRemove(idx)));
    }
}

}

unsafe fn paint_footer(cv: &mut DibCanvas, data: &mut WizardWindowData, ctx: &PaintCtx) {
let foot_y = ctx.ch - ctx.foot_h;
cv.fill_rect(pt(ctx.rail_w + 1, foot_y, ctx.cw - ctx.rail_w - 1, ctx.foot_h), ctx.pal.layer);
cv.fill_rect(pt(ctx.rail_w + 1, foot_y, ctx.cw - ctx.rail_w - 1, 1), ctx.pal.divider);

let btn_h = s(32, ctx.dpi);
let btn_y = foot_y + (ctx.foot_h - btn_h) / 2;
let prim_w = s(124, ctx.dpi);
let sec_w = s(84, ctx.dpi);

let prim_rc = pt(ctx.pane_x + ctx.pane_w - prim_w, btn_y, prim_w, btn_h);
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
draw_fluent_button(cv, prim_rc, prim_lbl, crate::fluent::UiState { hovered: data.hovered == Some(HitId::BtnPrimary), pressed: data.pressed == Some(HitId::BtnPrimary), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_card, pal: ctx.pal });
data.hits.push((prim_rc, HitId::BtnPrimary));

let (msg_left, msg_right) = match data.state.step {
    WizardStep::Engines => {
        let skip_rc = pt(ctx.pane_x, btn_y, s(72, ctx.dpi), btn_h);
        draw_fluent_button(cv, skip_rc, "Skip", crate::fluent::UiState { hovered: data.hovered == Some(HitId::BtnSkip), pressed: data.pressed == Some(HitId::BtnSkip), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Subtle, dpi: ctx.dpi, font: ctx.f_body, pal: ctx.pal });
        data.hits.push((skip_rc, HitId::BtnSkip));

        let ref_rc = pt(prim_rc.left - s(8, ctx.dpi) - sec_w, btn_y, sec_w, btn_h);
        draw_fluent_button(cv, ref_rc, "Refresh", crate::fluent::UiState { hovered: data.hovered == Some(HitId::BtnRefresh), pressed: data.pressed == Some(HitId::BtnRefresh), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_body, pal: ctx.pal });
        data.hits.push((ref_rc, HitId::BtnRefresh));
        (skip_rc.right + s(12, ctx.dpi), ref_rc.left - s(12, ctx.dpi))
    }
    WizardStep::Overview | WizardStep::Adaptive | WizardStep::Configure | WizardStep::Rules => {
        let back_rc = pt(ctx.pane_x, btn_y, sec_w, btn_h);
        draw_fluent_button(cv, back_rc, "Back", crate::fluent::UiState { hovered: data.hovered == Some(HitId::BtnBack), pressed: data.pressed == Some(HitId::BtnBack), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_body, pal: ctx.pal });
        data.hits.push((back_rc, HitId::BtnBack));
        (back_rc.right + s(12, ctx.dpi), prim_rc.left - s(12, ctx.dpi))
    }
};
if let Some((message, is_error)) = &data.state.status_banner {
    let status_color = if *is_error { ctx.pal.status_warn } else { ctx.pal.status_ok };
    let msg_w = (msg_right - msg_left).max(s(40, ctx.dpi));
    cv.text_line(pt(msg_left, btn_y, msg_w, btn_h), message, status_color, ctx.f_small, 0);
}
} else {
    let close_rc = pt(ctx.pane_x + ctx.pane_w - prim_w, btn_y, prim_w, btn_h);
    draw_fluent_button(cv, close_rc, "Done", crate::fluent::UiState { hovered: data.hovered == Some(HitId::BtnClose), pressed: data.pressed == Some(HitId::BtnClose), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_card, pal: ctx.pal });
    data.hits.push((close_rc, HitId::BtnClose));
    let refresh_rc = pt(close_rc.left - s(8, ctx.dpi) - sec_w, btn_y, sec_w, btn_h);
    draw_fluent_button(cv, refresh_rc, "Refresh", crate::fluent::UiState { hovered: data.hovered == Some(HitId::BtnRefresh), pressed: data.pressed == Some(HitId::BtnRefresh), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Standard, dpi: ctx.dpi, font: ctx.f_body, pal: ctx.pal });
    data.hits.push((refresh_rc, HitId::BtnRefresh));
    let mut leftmost_btn_x = refresh_rc.left;
    if data.state.step == WizardStep::Configure && !data.state.staged_confs.is_empty() {
        let import_rc = pt(refresh_rc.left - s(8, ctx.dpi) - s(116, ctx.dpi), btn_y, s(116, ctx.dpi), btn_h);
        draw_fluent_button(cv, import_rc, "Import (1 UAC)", crate::fluent::UiState { hovered: data.hovered == Some(HitId::BtnImport), pressed: data.pressed == Some(HitId::BtnImport), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi: ctx.dpi, font: ctx.f_small, pal: ctx.pal });
        data.hits.push((import_rc, HitId::BtnImport));
        leftmost_btn_x = import_rc.left;
    }
    if let Some((message, is_error)) = &data.state.status_banner {
        let status_color = if *is_error { ctx.pal.status_warn } else { ctx.pal.status_ok };
        let msg_w = (leftmost_btn_x - ctx.pane_x - s(12, ctx.dpi)).max(s(40, ctx.dpi));
        cv.text_line(pt(ctx.pane_x, btn_y, msg_w, btn_h), message, status_color, ctx.f_small, 0);
    }
}

}
