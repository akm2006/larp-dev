use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InfoTopic {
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

pub(super) fn info_topic_content(topic: InfoTopic) -> (&'static str, &'static str) {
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
            "Controls how built-in Cloudflare WARP connects:\n\n• Auto — tries fast WireGuard first, then falls back to HTTPS :443 (MASQUE) if UDP is blocked\n• WireGuard — lowest latency on open networks\n• MASQUE (:443) — disguises traffic as standard HTTPS for strict firewalls & campus Wi-Fi\n\nUse Find Fastest to pick the lowest-ping Cloudflare server near you.",
        ),
        InfoTopic::OptionalEngines => (
            "Optional headless engines",
            "LARP works out of the box with built-in WireGuardNT and Cloudflare WARP.\n\nOnly install these if you need them:\n• OpenVPN (.ovpn) — headless 2.7 DCO engine with no GUI bloat\n• AmneziaWG (DPI) — obfuscated WireGuard for censored networks\n• sing-box TUN — per-app TCP/UDP routing for Smart Routing",
        ),
    }
}


pub(super) unsafe fn draw_info_after(
    cv: &mut DibCanvas,
    data: &mut WizardWindowData,
    ctx: &super::paint::PaintCtx,
    text: &str,
    font: HFONT,
    anchor: (i32, i32, i32),
    topic: InfoTopic,
) {
    let (text_x, row_mid_y, max_right) = anchor;
    let tw = cv.measure_text_w(text, font);
    let sz = s(18, ctx.dpi);
    let ix = (text_x + tw + s(6, ctx.dpi)).min(max_right - sz).max(text_x);
    let irc = pt(ix, row_mid_y - sz / 2, sz, sz);
    let hit = HitId::ShowInfo(topic);
    let active = data.active_info.map(|(t, _)| t) == Some(topic);
    draw_info_button(cv, irc, data.hovered == Some(hit), active, ctx.dpi, ctx.pal);
    data.hits.push((irc, hit));
}

pub(super) unsafe fn draw_info_popover(
    cv: &mut DibCanvas,
    client: RECT,
    data: &mut WizardWindowData,
    topic: InfoTopic,
    anchor: RECT,
    ctx: &super::paint::PaintCtx,
) {
    let dpi = ctx.dpi;
    let pal = ctx.pal;
    let f_card = ctx.f_card;
    let f_body = ctx.f_body;
    let f_small = ctx.f_small;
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
    draw_fluent_button(cv, got_it_rc, "Got it", crate::fluent::UiState { hovered: data.hovered == Some(HitId::DismissInfo), pressed: data.pressed == Some(HitId::DismissInfo), disabled: false }, crate::fluent::ButtonStyle { kind: ButtonKind::Accent, dpi, font: f_small, pal });

    // Reverse-search hit order: backdrop -> card body (swallow clicks) -> Got it button
    data.hits.push((client, HitId::DismissInfo));
    data.hits.push((card_rc, HitId::InfoCardBody));
    data.hits.push((got_it_rc, HitId::DismissInfo));
}
