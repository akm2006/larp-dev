use crate::*;
use std::collections::HashSet;

pub(crate) fn engine_exe_installed(engine: TunnelEngine) -> bool {
    match engine {
        TunnelEngine::NativeWg => wireguard_dll_path().is_some(),
        TunnelEngine::WireGuard => wireguard_exe_path().is_some(),
        TunnelEngine::AmneziaWg => amneziawg_exe_path().is_some(),
        TunnelEngine::OpenVpn => openvpn_exe_path().is_some(),
    }
}

pub(crate) fn installed_vpn_servers(pool: &[VpnServer]) -> Vec<VpnServer> {
    pool.iter()
        .filter(|s| query_state(&s.service_name) != SvcState::Missing && engine_exe_installed(s.engine))
        .cloned()
        .collect()
}

pub(crate) fn has_pool_with_missing_engine(pool: &[VpnServer]) -> bool {
    !pool.is_empty() && pool.iter().any(|s| !engine_exe_installed(s.engine))
}

pub(crate) fn has_pool_with_missing_services(pool: &[VpnServer]) -> bool {
    !pool.is_empty()
        && pool
            .iter()
            .any(|s| engine_exe_installed(s.engine) && query_state(&s.service_name) == SvcState::Missing)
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

pub(crate) fn detect_live_mode(pool: &[VpnServer]) -> (Mode, Option<String>) {
    let adaptive_live = APP
        .get()
        .is_some_and(|c| lock_or_recover(&c.adaptive_router).is_some())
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

pub(crate) fn expected_active_service<'a>(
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
        t if t >= TAG_VPN_BASE => lock_or_recover(&ctx.tag_registry)
            .get(t - TAG_VPN_BASE)
            .cloned(),
        _ => None,
    }
}

pub(crate) fn ensure_watchers_for_pool(ctx: &AppContext, pool: &[VpnServer]) {
    let mut reg = lock_or_recover(&ctx.tag_registry);
    let mut active_map = lock_or_recover(&ctx.active_watcher_flags);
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

    let services = [SVC_NATIVE_WARP_SEC.to_owned(), SVC_SINGBOX.to_owned()]
        .into_iter()
        .chain(pool.iter().flat_map(|server| {
            [
                Some(server.service_name.clone()),
                matches!(server.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn)
                    .then(|| format!("{}_sec", server.service_name)),
            ]
            .into_iter()
            .flatten()
        }));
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

pub(crate) fn resolve_startup_target(cfg: &AppConfig, adaptive_enabled: bool) -> Mode {
    let target = cfg.startup_mode.resolve(cfg.last_mode);
    if target == Mode::Adaptive && !adaptive_enabled {
        Mode::Normal
    } else {
        target
    }
}

pub(crate) fn should_persist_last_mode(paused: bool) -> bool {
    !paused
}

pub(crate) fn enforce_startup_cleanliness(startup_target: Mode, pool: &[VpnServer]) -> (Mode, Option<String>) {
    // Stop any secondary Adaptive adapters or orphaned sing-box left running from an unexpected crash.
    let keep_singbox = startup_target == Mode::Adaptive
        && AdaptiveConfig::load().tun_mode
        && is_singbox_ready();
    if !keep_singbox && query_state(SVC_SINGBOX) == SvcState::Running {
        let _ = stop_service_and_wait(SVC_SINGBOX, Duration::from_secs(8));
    }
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

pub(crate) const KS_OFF: u8 = 0;
const KS_PER_APP_ONLY: u8 = 1;
const KS_GLOBAL: u8 = 2;

pub(crate) fn sync_killswitch(ctx: &AppContext, allow_global: bool) {
    let st = query_state(SVC_KILLSWITCH);
    if st == SvcState::Missing {
        ctx.ks_mode.store(KS_OFF, Ordering::SeqCst);
        return;
    }
    let cfg_ks = lock_or_recover(&ctx.state).config.kill_switch;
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

pub(crate) fn stop_killswitch_on_exit(ctx: &AppContext) {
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

pub(crate) fn stop_adaptive_router_and_pac(ctx: &AppContext) {
    stop_singbox_if_running();
    let pool = lock_or_recover(&ctx.state).vpn_pool.clone();
    if query_state(SVC_NATIVE_WARP_SEC) == SvcState::Running {
        let _ = stop_service_and_wait(SVC_NATIVE_WARP_SEC, Duration::from_secs(8));
    }
    for s in &pool {
        if matches!(s.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn) {
            let sec = format!("{}_sec", s.service_name);
            if query_state(&sec) == SvcState::Running {
                let _ = stop_service_and_wait(&sec, Duration::from_secs(8));
            }
        }
    }
    let mut slot = lock_or_recover(&ctx.adaptive_router);
    if let Err(error) = adaptive::restore_system_pac() {
        log_line(&format!("Failed restoring Windows proxy settings: {error}"));
    }
    if let Some(router) = slot.take() {
        router.stop();
    }
}

pub(crate) fn stop_all_tunnels(keep_service: Option<&str>, pool: &[VpnServer]) -> Result<(), String> {
    let mut first_err: Option<String> = None;
    let mut record = |res: Result<(), String>| {
        if let Err(e) = res {
            if first_err.is_none() {
                first_err = Some(e);
            } else {
                log_line(&format!("Warning: additional tunnel stop error: {e}"));
            }
        }
    };

    if keep_service != Some(SVC_SINGBOX) {
        let st = query_state(SVC_SINGBOX);
        if st != SvcState::Stopped && st != SvcState::Missing {
            record(stop_service_and_wait(SVC_SINGBOX, Duration::from_secs(8)));
        }
    }
    if keep_service != Some(SVC_CF_WARP) {
        let st = query_state(SVC_CF_WARP);
        if st != SvcState::Stopped && st != SvcState::Missing {
            record(disconnect_and_stop_official_warp());
        }
    }
    for svc in [SVC_NATIVE_WARP, SVC_NATIVE_WARP_SEC, SVC_MASQUE_WARP] {
        if keep_service != Some(svc) {
            let st = query_state(svc);
            if st != SvcState::Stopped && st != SvcState::Missing {
                record(stop_service_and_wait(svc, Duration::from_secs(10)));
            }
        }
    }
    for s in pool {
        if keep_service != Some(s.service_name.as_str()) {
            let st = query_state(&s.service_name);
            if st != SvcState::Stopped && st != SvcState::Missing {
                record(stop_service_and_wait(&s.service_name, Duration::from_secs(10)));
            }
        }
        if matches!(s.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn) {
            let sec = format!("{}_sec", s.service_name);
            if keep_service != Some(sec.as_str()) {
                let st = query_state(&sec);
                if st != SvcState::Stopped && st != SvcState::Missing {
                    record(stop_service_and_wait(&sec, Duration::from_secs(10)));
                }
            }
        }
    }
    first_err.map_or(Ok(()), Err)
}

pub(crate) fn should_skip_net_verify_cooldown(is_error: bool, elapsed_secs: u64) -> bool {
    !is_error && elapsed_secs < 15
}

pub(crate) fn is_duplicate_tunnel_ip_error(err: &str) -> bool {
    err.contains("error code 5010")
}

fn arm_self_heal_if_eligible(ctx: &AppContext) {
    let (desired, active_vpn_id, pool) = {
        let st = lock_or_recover(&ctx.state);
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

pub(crate) fn adaptive_retry_delay_ms(attempt: u32) -> u32 {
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

pub(crate) fn notify_ui(ctx: &AppContext) {
    unsafe {
        let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
        let _ = PostMessageW(hwnd, WM_STATE_UPDATED, WPARAM(0), LPARAM(0));
    }
}

pub(crate) fn is_cancelled(ctx: &AppContext, my_gen: u64) -> bool {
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
        let mut st = lock_or_recover(&ctx.state);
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

    let pool_snapshot = lock_or_recover(&ctx.state).vpn_pool.clone();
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
            let mut st = lock_or_recover(&ctx.state);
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
                    st.pending_startup_target = None;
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
        let routing = lock_or_recover(&ctx.adaptive_router).as_ref()
            .map(|router| (router.owns_system_pac(), router.interfaces()));
        let vpn_selection = lock_or_recover(&ctx.state).config.vpn_selection.clone();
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
        let ip_conflict = lock_or_recover(&ctx.state).adaptive_ip_conflict;
        let retryable = routing.as_ref().is_some_and(|(owns_pac, lanes)| {
            *owns_pac
                && !ip_conflict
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
                    lock_or_recover(&ctx.state).last_direct_ip.clone()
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
                    Err(if ip_conflict {
                        "VPN shares tunnel IP · use TUN"
                    } else if vpn_service.is_some() {
                        "VPN lane offline"
                    } else {
                        "VPN lane needs a native profile"
                    })
                } else if missing_pinned_profile {
                    Err("Pinned region needs matching VPN profile")
                } else if missing_pinned_binding {
                    Err(if ip_conflict {
                        "Pinned VPN shares IP · use TUN"
                    } else {
                        "Pinned VPN lane offline"
                    })
                } else if needs_warp && !warp.as_ref().is_some_and(|t| matches!(t.warp.as_str(), "on" | "plus")) {
                    Err("WARP lane could not be verified")
                } else if needs_default_vpn && vpn.as_ref().is_none_or(|t| check_vpn_trace_ok(direct_ip.as_deref(), &t.ip, &t.warp).is_err()) {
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
        let router_active = lock_or_recover(&ctx.adaptive_router).is_some();
        let mut st = lock_or_recover(&ctx.state);
        st.active_mode = if router_active { Mode::Adaptive } else { detect_live_mode(&pool_snapshot).0 };
        st.switching = false;
        st.last_verified_ip = None;
        st.ipv6_leak_warning = false;
        match status {
            Ok(lanes) => {
                ctx.self_heal_attempts.store(0, Ordering::Relaxed);
                st.pending_startup_target = None;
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
        let transport = lock_or_recover(&ctx.state).config.warp_transport;
        match warp_backend_status_for(transport) {
            WarpBackendStatus::NotInstalled => {
                sync_killswitch(ctx, false);
                let mut st = lock_or_recover(&ctx.state);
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
                let mut st = lock_or_recover(&ctx.state);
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
            "VPN engine uninstalled — fix in Manager"
        } else if !pool_snapshot.is_empty() {
            "VPN services missing — re-import configs"
        } else {
            "No VPN configs installed — add configs"
        };
        let mut st = lock_or_recover(&ctx.state);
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

    let pool = lock_or_recover(&ctx.state).vpn_pool.clone();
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
        let has_v6 = lock_or_recover(&ctx.state).last_direct_ipv6.is_some();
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
    let mut st = lock_or_recover(&ctx.state);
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
                    st.pending_startup_target = None;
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
                        st.pending_startup_target = None;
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

pub(crate) fn build_vpn_candidates(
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
        let mut st = lock_or_recover(&ctx.state);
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
        let mut st = lock_or_recover(&ctx.state);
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
        } else if !pool.is_empty() {
            "VPN services missing — re-import configs"
        } else {
            "No VPN configs installed — add configs"
        };
        let mut st = lock_or_recover(&ctx.state);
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
        let mut st = lock_or_recover(&ctx.state);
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
        let st = lock_or_recover(&ctx.state);
        (st.last_direct_ip.clone(), st.last_direct_ipv6.clone())
    };

    for (idx, cand) in candidates.into_iter().take(max_tries).enumerate() {
        if is_cancelled(ctx, my_gen) {
            return;
        }
        {
            let mut st = lock_or_recover(&ctx.state);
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

        let mut trace = crate::probe::probe_trace_fast_ip(2200);
        if trace.is_none() {
            if is_cancelled(ctx, my_gen) {
                let _ = stop_service_and_wait(&cand.service_name, Duration::from_secs(5));
                return;
            }
            std::thread::sleep(Duration::from_millis(600));
            if is_cancelled(ctx, my_gen) {
                let _ = stop_service_and_wait(&cand.service_name, Duration::from_secs(5));
                return;
            }
            trace = probe_trace();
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
            let mut st = lock_or_recover(&ctx.state);
            st.switching = false;
            st.pending_startup_target = None;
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
    let mut st = lock_or_recover(&ctx.state);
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
    let mut ip_conflict = false;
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
            if is_duplicate_tunnel_ip_error(&error) {
                ip_conflict = true;
                log_line(&format!(
                    "Adaptive start failed for {service}: duplicate tunnel IP (5010); enable Full-Device TUN for simultaneous same-provider VPN regions"
                ));
            } else {
                log_line(&format!("Adaptive start failed for {service}: {error}"));
            }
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
        let mut st = lock_or_recover(&ctx.state);
        st.active_vpn_id = picked_vpn.map(|s| s.id.clone());
        st.adaptive_ip_conflict = ip_conflict;
    }
    adaptive::AdaptiveAdapters {
        warp_if,
        vpn_if,
        pinned_vpns,
    }
}

pub(crate) fn connect_warp_transport(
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
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut ok = false;
                for attempt in 0..3 {
                    if is_cancelled(ctx, gen) {
                        break;
                    }
                    let delay = Duration::from_millis(match attempt {
                        0 => 300,
                        1 => 500,
                        _ => 400,
                    });
                    std::thread::sleep(delay);
                    if is_cancelled(ctx, gen) {
                        break;
                    }
                    let hit = if attempt < 2 {
                        crate::probe::probe_trace_fast_ip(1800)
                    } else {
                        probe_trace()
                    };
                    if hit.is_some_and(|trace| matches!(trace.warp.as_str(), "on" | "plus")) {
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
        let svc_st = query_state(service);
        if svc_st != SvcState::Stopped && svc_st != SvcState::Missing {
            let stop_res = if service == SVC_CF_WARP {
                disconnect_and_stop_official_warp()
            } else {
                stop_service_and_wait(service, Duration::from_secs(8))
            };
            if let Err(e) = stop_res {
                log_line(&format!("Warning: failed stopping {service} during fallback: {e}"));
            }
        }
    }
    sync_killswitch(ctx, false);
    if is_cancelled(ctx, gen) { Err("CANCELLED".to_string()) } else { Err(failure) }
}

pub(crate) fn adaptive_activation_error(rules: &AdaptiveConfig, pool: &[VpnServer], selection: &str) -> Option<&'static str> {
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
        let mut st = lock_or_recover(&ctx.state);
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
        let mut st = lock_or_recover(&ctx.state);
        st.desired_mode = target;
        st.switching = true;
        st.last_verified_ip = None;
        st.active_vpn_id = None;
        st.adaptive_ip_conflict = false;
        st.connected_since = None;
        st.ipv6_leak_warning = false;
        st.icon_state = IconState::Switching;
        st.status_line = format!("Switching to {}...", target.short_label());
        st.tooltip = format!("LARP — Switching to {}...", target.label());
        if should_persist_last_mode(st.paused_until.is_some()) {
            st.config.last_mode = target;
            st.config.save();
        }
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
                        if let Some(vpn_binding) = bindings.vpn_if {
                            match adaptive::AdaptiveRouter::start_vpn_socks_bridge(vpn_binding) {
                                Ok(router) => {
                                    ovpn_port = Some(router.port);
                                    *lock_or_recover(&ctx.adaptive_router) = Some(router);
                                }
                                Err(e) => {
                                    let _ = stop_all_tunnels(None, &pool);
                                    error_msg = Some(format!("OpenVPN bridge failed to start: {e}"));
                                }
                            }
                        } else {
                            let _ = stop_all_tunnels(None, &pool);
                            error_msg = Some("OpenVPN secondary adapter is offline".to_string());
                        }
                    }
                    if error_msg.is_none() {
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
                                let _ = stop_all_tunnels(None, &pool);
                                error_msg = Some(format!("Per-App TUN failed to start: {e}"));
                            }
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
                            let mut slot = lock_or_recover(&ctx.adaptive_router);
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
        let live_now = detect_live_mode(&pool).0;
        let mut st = lock_or_recover(&ctx.state);
        st.switching = false;
        st.desired_mode = live_now;
        st.active_mode = live_now;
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
        let mut st = lock_or_recover(&ctx.state);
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
                let mut st = lock_or_recover(&ctx.state);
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
                let mut st = lock_or_recover(&ctx.state);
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
        let state = lock_or_recover(&ctx.state);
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
    if let Some(router) = lock_or_recover(&ctx.adaptive_router).as_ref() {
        router.refresh_bindings(adaptive::AdaptiveAdapters {
            warp_if,
            vpn_if,
            pinned_vpns,
        });
    }
}

pub(crate) fn should_retry_startup_target(
    pending: Option<Mode>,
    retries: u8,
    active: Mode,
    switching: bool,
    paused: bool,
) -> Option<Mode> {
    if retries < 2 && active == Mode::Normal && !switching && !paused {
        pending.filter(|&m| m != Mode::Normal)
    } else {
        None
    }
}

fn try_take_startup_retry(ctx: &AppContext) -> Option<(Mode, u64)> {
    let mut st = lock_or_recover(&ctx.state);
    let target = should_retry_startup_target(
        st.pending_startup_target,
        st.startup_retry_count,
        st.active_mode,
        st.switching,
        st.paused_until.is_some(),
    )?;
    st.startup_retry_count = st.startup_retry_count.saturating_add(1);
    drop(st);
    let gen_id = ctx.switch_gen.fetch_add(1, Ordering::SeqCst) + 1;
    Some((target, gen_id))
}

pub(crate) fn spawn_worker(ctx: Arc<AppContext>, rx: mpsc::Receiver<WorkerCmd>) {
    std::thread::spawn(move || {
        let mut last_switch_done: Option<Instant> = None;
        let mut last_net_verify: Option<Instant> = None;

        while let Ok(cmd) = rx.recv() {
            match cmd {
                WorkerCmd::Shutdown => break,
                WorkerCmd::DisconnectAndExit => {
                    stop_killswitch_on_exit(&ctx);
                    stop_adaptive_router_and_pac(&ctx);
                    let pool = lock_or_recover(&ctx.state).vpn_pool.clone();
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
                        let mut st = lock_or_recover(&ctx.state);
                        st.config.vpn_selection = sel.clone();
                        st.config.save();
                    }
                    log_line(&format!("VPN server preference set to {sel}"));
                    execute_vpn_smart_switch(&ctx, false, gen_id);
                    last_switch_done = Some(Instant::now());
                }
                WorkerCmd::ProbePoolNow => {
                    let pool = lock_or_recover(&ctx.state).vpn_pool.clone();
                    let available = installed_vpn_servers(&pool);
                    if !available.is_empty() {
                        let stats = probe_pool(&available, None, None);
                        {
                            let mut st = lock_or_recover(&ctx.state);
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
                    let target = lock_or_recover(&ctx.state).desired_mode;
                    verify_mode(&ctx, target, retries, gen_id);
                }
                WorkerCmd::UpdateAdaptive(gen) => {
                    if is_cancelled(&ctx, gen) { continue; }
                    sync_killswitch(&ctx, false);
                    let (target, pool, selection) = {
                        let st = lock_or_recover(&ctx.state);
                        (st.desired_mode, st.vpn_pool.clone(), st.config.vpn_selection.clone())
                    };
                    if target != Mode::Adaptive { continue; }
                    let cfg = AdaptiveConfig::load();
                    if !cfg.enabled {
                        execute_switch(&ctx, Mode::Normal, gen);
                        last_switch_done = Some(Instant::now());
                        continue;
                    }
                    let use_tun = cfg.tun_mode && is_singbox_ready();
                    let tun_running = query_state(SVC_SINGBOX) == SvcState::Running;
                    let pac_running = lock_or_recover(&ctx.adaptive_router).as_ref().is_some_and(|r| r.owns_system_pac());
                    if use_tun || tun_running {
                        // Cleanly switch between PAC and TUN, or restart LarpSingBox with fresh rules
                        execute_switch(&ctx, Mode::Adaptive, gen);
                        last_switch_done = Some(Instant::now());
                        continue;
                    }
                    if !pac_running {
                        execute_switch(&ctx, Mode::Adaptive, gen);
                        last_switch_done = Some(Instant::now());
                        continue;
                    }
                    let bindings = prepare_adaptive_adapters(&ctx, &cfg, &pool, &selection, gen);
                    if is_cancelled(&ctx, gen) { continue; }
                    let need_port_rebind = {
                        let slot = lock_or_recover(&ctx.adaptive_router);
                        slot.as_ref().is_some_and(|r| {
                            cfg.local_proxy_port >= 1024 && r.port != cfg.local_proxy_port
                        })
                    };
                    if need_port_rebind {
                        stop_adaptive_router_and_pac(&ctx);
                        if let Ok(router) = adaptive::AdaptiveRouter::start_with_bindings(cfg, bindings) {
                            let mut slot = lock_or_recover(&ctx.adaptive_router);
                            if adaptive::enable_system_pac(router.port).is_ok() {
                                *slot = Some(router);
                            } else {
                                router.stop();
                            }
                        }
                    } else if let Some(router) = lock_or_recover(&ctx.adaptive_router).as_ref() {
                        router.refresh_bindings(bindings);
                    }
                    verify_mode(&ctx, target, 1, gen);
                    last_switch_done = Some(Instant::now());
                }
                WorkerCmd::ScmEvent(tag, new_state) => {
                    if is_maintenance_active(&ctx) {
                        continue;
                    }
                    let (desired, active_vpn_id, pool) = {
                        let st = lock_or_recover(&ctx.state);
                        (st.desired_mode, st.active_vpn_id.clone(), st.vpn_pool.clone())
                    };
                    let expected_svc = expected_active_service(desired, active_vpn_id.as_deref(), &pool, query_state);
                    let Some(svc) = service_for_tag(&ctx, tag) else {
                        continue;
                    };

                    if desired == Mode::Adaptive
                        && svc == SVC_SINGBOX
                        && (new_state == SVC_STATE_DELETED || new_state == SERVICE_STOPPED.0)
                    {
                        let gen = ctx.switch_gen.load(Ordering::SeqCst);
                        verify_mode(&ctx, desired, 1, gen);
                        continue;
                    }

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
                            && lock_or_recover(&ctx.state).icon_state == IconState::Error;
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
                        if expected_svc == Some(svc.as_str()) {
                            sync_killswitch(&ctx, false);
                            let live_now = detect_live_mode(&pool).0;
                            let msg = if svc == SVC_CF_WARP {
                                "Cloudflare WARP was uninstalled"
                            } else {
                                "VPN engine/service uninstalled"
                            };
                            {
                                let mut st = lock_or_recover(&ctx.state);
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

                    if expected_svc != Some(svc.as_str()) {
                        continue;
                    }

                    if new_state == SERVICE_STOPPED.0 {
                        if query_state(&svc) != SvcState::Stopped {
                            continue;
                        }
                        log_line(&format!("UNEXPECTED DROP: {svc} stopped"));
                        {
                            let mut st = lock_or_recover(&ctx.state);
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
                        ctx.net_change_pending.store(false, Ordering::SeqCst);
                        continue;
                    }
                    if let Some(t) = last_switch_done {
                        if t.elapsed() < Duration::from_secs(4) {
                            ctx.net_change_pending.store(false, Ordering::SeqCst);
                            continue;
                        }
                    }
                    let (is_error, ip_conflict) = {
                        let st = lock_or_recover(&ctx.state);
                        (st.icon_state == IconState::Error, st.adaptive_ip_conflict)
                    };
                    let transient_error = is_error && !ip_conflict;
                    if let Some(t) = last_net_verify {
                        if should_skip_net_verify_cooldown(transient_error, t.elapsed().as_secs()) {
                            ctx.net_change_pending.store(false, Ordering::SeqCst);
                            continue;
                        }
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    ctx.net_change_pending.store(false, Ordering::SeqCst);
                    let cur_gen = ctx.switch_gen.load(Ordering::SeqCst);
                    if let Some(t) = last_switch_done {
                        if t.elapsed() < Duration::from_secs(5) {
                            continue;
                        }
                    }
                    if let Some((retry_target, new_gen)) = try_take_startup_retry(&ctx) {
                        log_line(&format!("Network came online; retrying startup mode {retry_target:?}"));
                        execute_switch(&ctx, retry_target, new_gen);
                        last_switch_done = Some(Instant::now());
                        last_net_verify = Some(Instant::now());
                        continue;
                    }
                    let desired = lock_or_recover(&ctx.state).desired_mode;
                    log_line("Network change detected; re-verifying connection");
                    verify_mode(&ctx, desired, 2, cur_gen);
                    last_net_verify = Some(Instant::now());
                }
                WorkerCmd::PowerResume => {
                    std::thread::sleep(Duration::from_millis(2500));
                    if let Some((retry_target, new_gen)) = try_take_startup_retry(&ctx) {
                        log_line(&format!("System resumed from sleep; retrying startup mode {retry_target:?}"));
                        execute_switch(&ctx, retry_target, new_gen);
                        last_switch_done = Some(Instant::now());
                        continue;
                    }
                    let cur_gen = ctx.switch_gen.load(Ordering::SeqCst);
                    let desired = lock_or_recover(&ctx.state).desired_mode;
                    log_line("System resumed from sleep; re-verifying connection");
                    verify_mode(&ctx, desired, 2, cur_gen);
                }
            }
        }
    });
}

