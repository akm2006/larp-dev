use crate::orchestrator::*;
use crate::*;

pub(crate) fn handle_add_configs(hwnd: HWND) {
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

pub(crate) fn handle_enable_warp_admin(hwnd: HWND) {
    let Ok(sid) = current_user_sid() else {
        return;
    };
    let cmd = format!("--enable-warp --user-sid {sid}");
    if let Err(e) = launch_elevated_self(hwnd, &cmd) {
        log_line(&format!("Enable headless WARP cancelled/failed: {e}"));
    }
}

pub(crate) fn is_dark_for_cfg(cfg: &AppConfig) -> bool {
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
            missing_vpn_services: false,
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

    let st = lock_or_recover(&ctx.state);
    let dark = is_dark_for_cfg(&st.config);
    let installed_vpn_count = installed_vpn_servers(&st.vpn_pool).len();
    let missing_vpn_engine = has_pool_with_missing_engine(&st.vpn_pool);
    let missing_vpn_services = has_pool_with_missing_services(&st.vpn_pool);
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
    } else if query_state(SVC_NATIVE_WARP) == SvcState::Running {
        "Fast everyday privacy".to_string()
    } else if st.active_mode == Mode::Warp && query_state(SVC_CF_WARP) == SvcState::Running {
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
        warp_status: warp_backend_status_for(st.config.warp_transport),
        missing_vpn_engine,
        missing_vpn_services,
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
        let st = lock_or_recover(&ctx.state);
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
        let mut st = lock_or_recover(&ctx.state);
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

pub(crate) fn show_context_menu(hwnd: HWND, ctx: &AppContext) {
    let (active, status_line, switching, cfg, ip_opt, pool, active_vpn_id, uptime_opt) = {
        let st = lock_or_recover(&ctx.state);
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
    let warp_st = warp_backend_status_for(cfg.warp_transport);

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
        } else if has_pool_with_missing_services(&pool) && installed_count == 0 {
            "VPN (Re-import profiles...)".to_string()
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

pub(crate) fn begin_pause(hwnd: HWND, ctx: &AppContext, mins: u64) {
    let prev_mode = {
        let mut st = lock_or_recover(&ctx.state);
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
        st.pending_startup_target = None;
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

