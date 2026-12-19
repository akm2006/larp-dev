use super::*;

pub(super) fn finish_wizard_and_notify(hwnd: HWND, data: &WizardWindowData) {
    let mut cfg = AppConfig::load();
    cfg.setup_completed = true;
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

pub(super) fn notify_host_reload(data: &WizardWindowData) {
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

pub(super) unsafe fn trigger_staged_import(hwnd: HWND, data: &mut WizardWindowData) {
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

pub(super) fn vpn_lane_configured(pool: &[VpnServer]) -> bool {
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

pub(super) unsafe fn handle_hit(hwnd: HWND, data: &mut WizardWindowData, hit: HitId, hit_rect: RECT) {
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
                    data.state.apps_dirty = locked_apps_differ(
                        &data.state.adaptive.locked_apps,
                        &data.state.applied_locked_apps,
                    );
                }
                let lbl = match next_route {
                    None => "Auto (default)",
                    Some(p) => p.short_label(),
                };
                let hint = if cleared_lock && data.state.apps_dirty {
                    " · Removed Leak Lock (conflicts with Direct). Click Apply Lock."
                } else if cleared_lock {
                    " · Removed Leak Lock (matches current firewall state)."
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
                data.state.apps_dirty = locked_apps_differ(
                    &data.state.adaptive.locked_apps,
                    &data.state.applied_locked_apps,
                );
                let msg = if !data.state.apps_dirty {
                    if now_locked {
                        format!("Locked {name} (matches current Windows Firewall state).")
                    } else {
                        format!("Unlocked {name} (matches current Windows Firewall state).")
                    }
                } else if cleared_direct {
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
                        data.state.apps_dirty = locked_apps_differ(
                            &data.state.adaptive.locked_apps,
                            &data.state.applied_locked_apps,
                        );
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
                        crate::netutil::lock_or_recover(&rtts_arc).insert(id, st.avg_rtt_ms);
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
