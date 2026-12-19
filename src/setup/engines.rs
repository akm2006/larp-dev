use super::*;

pub(super) const CF_WARP_MSI_URL: &str =
    "https://1111-releases.cloudflareclient.com/windows/Cloudflare_WARP_Release-x64.msi";
pub(super) const CF_WARP_ALLOWED_HOSTS: &[&str] = &[
    "1111-releases.cloudflareclient.com",
    "downloads.cloudflareclient.com",
];

/// Copies the running exe + embedded driver DLLs into ACL-locked `C:\ProgramData\LARP` so LOCALSYSTEM services never load user-writable binaries.
pub(super) fn sync_locked_service_host_binary(_pd_dir: &Path) -> Result<PathBuf, String> {
    let cur = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let dst = PathBuf::from(PROGRAMDATA_SVC_EXE);
    sync_file_atomically(&cur, &dst)?;
    if let Some(wg_dll) = wireguard_dll_path() {
        sync_file_atomically(&wg_dll, Path::new(PROGRAMDATA_WG_DLL))?;
    }
    if let Some(wt_dll) = wintun_dll_path() {
        sync_file_atomically(&wt_dll, Path::new(PROGRAMDATA_WINTUN_DLL))?;
    }
    if let Ok(sha) = sha256_file_hex(&dst) {
        let _ = set_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(SVC_HOST_SHA_VAL), &sha);
    }
    Ok(dst)
}

pub fn is_service_host_outdated() -> bool {
    let pool = load_vpn_pool_from(&vpn_pool_path());
    let has_larp_hosted = [
        SVC_SINGBOX,
        SVC_NATIVE_WARP,
        SVC_NATIVE_WARP_SEC,
        SVC_MASQUE_WARP,
        SVC_KILLSWITCH,
    ]
    .into_iter()
    .any(|svc| query_state(svc) != SvcState::Missing)
        || pool.iter().any(|entry| {
            matches!(entry.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn)
                && query_state(&entry.service_name) != SvcState::Missing
        });
    if !has_larp_hosted {
        return false;
    }
    let Ok(cur) = std::env::current_exe() else {
        return false;
    };
    let Ok(cur_sha) = sha256_file_hex(&cur) else {
        return false;
    };
    let Some(recorded) = read_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(SVC_HOST_SHA_VAL))
    else {
        return true;
    };
    !recorded.eq_ignore_ascii_case(&cur_sha)
}

pub fn run_sync_service_host(pool_path: &Path) -> Result<(), String> {
    let _maint = MaintenanceGuard::enter();
    let pd_dir = ensure_locked_programdata_dir()?;
    let pool = load_vpn_pool_from(pool_path);
    let mut candidates: Vec<String> = vec![
        SVC_SINGBOX.to_string(),
        SVC_NATIVE_WARP_SEC.to_string(),
        SVC_NATIVE_WARP.to_string(),
        SVC_MASQUE_WARP.to_string(),
        SVC_KILLSWITCH.to_string(),
    ];
    for entry in &pool {
        if matches!(entry.engine, TunnelEngine::NativeWg | TunnelEngine::OpenVpn) {
            if !candidates.contains(&entry.service_name) {
                candidates.push(entry.service_name.clone());
            }
            let sec = format!("{}_sec", entry.service_name);
            if !candidates.contains(&sec) {
                candidates.push(sec);
            }
        }
    }
    let mut to_restart = Vec::new();
    for svc in &candidates {
        if matches!(query_state(svc), SvcState::Running | SvcState::Pending) {
            stop_service_and_wait(svc, Duration::from_secs(8))?;
            // Let the tray app re-engage LarpKillSwitch in its exact mode (global vs per-app-only).
            if svc != SVC_KILLSWITCH {
                to_restart.push(svc.clone());
            }
        }
    }
    sync_locked_service_host_binary(&pd_dir)?;
    let mut result = Ok(());
    for svc in to_restart.into_iter().rev() {
        if let Err(err) = start_service_and_wait(&svc, Duration::from_secs(10)) {
            let msg = format!("Could not restart {svc}: {err}");
            result = Err(match result {
                Ok(()) => msg,
                Err(prior) => format!("{prior}. {msg}"),
            });
        }
    }
    append_setup_log("Synced service host binary and drivers into C:\\ProgramData\\LARP");
    notify_running_tray_reload();
    result
}

pub(super) fn load_validated_locked_apps(rules_path: Option<&Path>) -> Vec<String> {
    let path = rules_path
        .map(PathBuf::from)
        .unwrap_or_else(adaptive_rules_path);
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for app in AdaptiveConfig::parse(&raw).locked_apps {
        let trimmed = app.trim();
        let p = Path::new(trimmed);
        if trimmed.is_empty()
            || trimmed.contains(['\r', '\n', '\0'])
            || !p.is_absolute()
            || !p.is_file()
        {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub(super) fn derive_rules_path_for_pool(pool_path: &Path, rules_path: Option<&Path>) -> Option<PathBuf> {
    rules_path
        .map(PathBuf::from)
        .or_else(|| pool_path.parent().map(|d| d.join("adaptive_rules.ini")))
}

pub(super) fn write_killswitch_state_from_pool(
    pool: &[VpnServer],
    pool_path: &Path,
    rules_path: Option<&Path>,
) {
    let mut endpoints: Vec<IpAddr> = Vec::new();
    for s in pool {
        for addr in resolve_endpoint_addrs(&s.endpoint_ip, s.endpoint_port) {
            if !endpoints.contains(&addr.ip()) {
                endpoints.push(addr.ip());
            }
        }
    }
    let effective_rules = derive_rules_path_for_pool(pool_path, rules_path);
    let rules = KillSwitchRules {
        allow_warp: true,
        global_block: true,
        endpoints,
        locked_apps: load_validated_locked_apps(effective_rules.as_deref()),
    };
    let text = serialize_killswitch_state(&rules);
    if let Err(e) = replace_protected_file(&killswitch_state_path(), text.as_bytes()) {
        append_setup_log(&format!("Failed writing killswitch.state: {e}"));
    }
}

pub fn run_sync_killswitch_state(pool_path: &Path, rules_path: Option<&Path>) -> Result<(), String> {
    if query_state(SVC_KILLSWITCH) == SvcState::Missing {
        return Err("WFP Kill Switch service is not provisioned yet".to_string());
    }
    let pool = load_vpn_pool_from(pool_path);
    write_killswitch_state_from_pool(&pool, pool_path, rules_path);
    if matches!(
        query_state(SVC_KILLSWITCH),
        SvcState::Running | SvcState::Pending
    ) {
        let _ = stop_service_and_wait(SVC_KILLSWITCH, Duration::from_secs(6));
    }
    append_setup_log("Synced killswitch.state endpoints and Per-App Leak Lock rules");
    notify_running_tray_reload();
    Ok(())
}

pub(super) fn notify_running_tray_reload() {
    unsafe {
        let msg_name = to_wide("LARP_ReloadPool");
        let msg = RegisterWindowMessageW(PCWSTR(msg_name.as_ptr()));
        let class_name = to_wide("LarpTrayWindowClass");
        if let Ok(hwnd) = FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) {
            if !hwnd.0.is_null() && msg != 0 {
                let _ = PostMessageW(hwnd, msg, WPARAM(0), LPARAM(0));
            }
        }
    }
}

pub(super) fn notify_running_tray_maintenance(active: bool) {
    unsafe {
        let msg_name = to_wide("LARP_MaintenanceState");
        let msg = RegisterWindowMessageW(PCWSTR(msg_name.as_ptr()));
        let class_name = to_wide("LarpTrayWindowClass");
        if let Ok(hwnd) = FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) {
            if !hwnd.0.is_null() && msg != 0 {
                let _ = PostMessageW(hwnd, msg, WPARAM(active as usize), LPARAM(0));
            }
        }
    }
}

pub(super) struct MaintenanceGuard;

impl MaintenanceGuard {
    fn enter() -> Self {
        notify_running_tray_maintenance(true);
        Self
    }
}

impl Drop for MaintenanceGuard {
    fn drop(&mut self) {
        notify_running_tray_maintenance(false);
    }
}

pub(super) fn append_setup_log(msg: &str) {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    let _ = fs::create_dir_all(&dir);
    let p = dir.join("setup.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(p) {
        use std::io::Write;
        let _ = writeln!(f, "[{}] {msg}", local_timestamp());
    }
}

pub(super) fn is_supported_vpn_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("conf")
                || ext.eq_ignore_ascii_case("wg")
                || ext.eq_ignore_ascii_case("ovpn")
        })
}

pub(super) fn collect_conf_files(inputs: &[String]) -> Result<(Vec<PathBuf>, Vec<TempExtractDir>), String> {
    let mut files = Vec::new();
    let mut guards = Vec::new();
    for raw in inputs {
        let p = PathBuf::from(raw);
        if p.is_file() {
            if p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
            {
                let (extracted, guard) = extract_zip_vpn_configs(&p)?;
                files.extend(extracted);
                guards.push(guard);
            } else if is_supported_vpn_ext(&p) {
                files.push(p);
            }
        } else if p.is_dir() {
            if let Ok(rd) = fs::read_dir(&p) {
                for entry in rd.flatten() {
                    let ep = entry.path();
                    if ep.is_file() && is_supported_vpn_ext(&ep) {
                        files.push(ep);
                    }
                }
            }
        }
    }
    Ok((files, guards))
}

pub(super) fn service_name_for(engine: TunnelEngine, tunnel_name: &str) -> String {
    match engine {
        TunnelEngine::NativeWg => format!("LarpWgTunnel${tunnel_name}"),
        TunnelEngine::WireGuard => format!("WireGuardTunnel${tunnel_name}"),
        TunnelEngine::AmneziaWg => format!("AmneziaWGTunnel${tunnel_name}"),
        TunnelEngine::OpenVpn => format!("LarpOvpnTunnel${tunnel_name}"),
    }
}

pub(super) fn exe_for(engine: TunnelEngine) -> Result<PathBuf, String> {
    match engine {
        TunnelEngine::NativeWg => wireguard_dll_path().ok_or_else(|| {
            "Bundled wireguard.dll is missing from LARP installation".to_string()
        }),
        TunnelEngine::WireGuard => wireguard_exe_path().ok_or_else(|| {
            "WireGuard for Windows (C:\\Program Files\\WireGuard\\wireguard.exe) is not installed"
                .to_string()
        }),
        TunnelEngine::AmneziaWg => amneziawg_exe_path().ok_or_else(|| {
            "AmneziaWG for Windows (C:\\Program Files\\AmneziaWG\\amneziawg.exe) is not installed"
                .to_string()
        }),
        TunnelEngine::OpenVpn => openvpn_exe_path().ok_or_else(|| {
            "OpenVPN (C:\\Program Files\\OpenVPN\\bin\\openvpn.exe) is not installed".to_string()
        }),
    }
}

pub fn run_import(
    inputs: &[String],
    user_sid: &str,
    pool_path: &Path,
    force_mtu_1280: bool,
    ovpn_auth_source: Option<&Path>,
) -> Result<(), String> {
    if !is_valid_user_sid(user_sid) {
        return Err(format!("Invalid user SID: {user_sid}"));
    }
    let (files, _zip_guards) = collect_conf_files(inputs)?;
    if files.is_empty() {
        return Err("No .conf, .wg, .ovpn, or .zip VPN files found to import".to_string());
    }

    let pd_dir = ensure_locked_programdata_dir()?;
    let mut pool = load_vpn_pool_from(pool_path);
    let mut imported_services: Vec<String> = Vec::new();
    let ovpn_auth_text = ovpn_auth_source
        .and_then(|p| fs::read_to_string(p).ok())
        .filter(|s| !s.trim().is_empty());

    for path in files {
        let meta = fs::metadata(&path)
            .map_err(|e| format!("Failed reading metadata for {}: {e}", path.display()))?;
        if meta.len() > 65_536 {
            return Err(format!(
                "Config {} exceeds 64 KiB security limit",
                path.display()
            ));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("tunnel");
        let is_ovpn = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ovpn"));

        let base_id = make_safe_id(stem);
        let preliminary_endpoint = if is_ovpn {
            sanitize_openvpn_conf(&raw, stem, None)?.0.endpoint_host
        } else {
            sanitize_wireguard_conf(&raw, stem, force_mtu_1280)?.endpoint_host
        };

        let mut id = base_id.clone();
        let mut suffix = 2u32;
        while let Some(existing) = pool.iter().find(|s| s.id == id) {
            let expected_svc = service_name_for(existing.engine, &format!("larp_{id}"));
            if existing.service_name == expected_svc && existing.endpoint_ip == preliminary_endpoint {
                break;
            }
            id = format!("{}{}", base_id, suffix);
            suffix += 1;
        }
        let tunnel_name = format!("larp_{id}");
        if !is_valid_tunnel_name(&tunnel_name) {
            return Err(format!("Generated tunnel id '{tunnel_name}' invalid"));
        }

        let (mut parsed, service_name) = if is_ovpn {
            let _ = exe_for(TunnelEngine::OpenVpn)?;
            let svc_host = sync_locked_service_host_binary(&pd_dir)?;
            let auth_dst = pd_dir.join(format!("{tunnel_name}.auth"));
            let auth_arg = if let Some(ref creds) = ovpn_auth_text {
                fs::write(&auth_dst, creds)
                    .map_err(|e| format!("Failed writing OpenVPN auth file: {e}"))?;
                Some(auth_dst.to_string_lossy().into_owned())
            } else {
                None
            };
            let (parsed, needs_auth) =
                sanitize_openvpn_conf(&raw, stem, auth_arg.as_deref())?;
            if needs_auth && auth_arg.is_none() {
                return Err(format!(
                    "{} requires an OpenVPN username & password (--ovpn-auth-file)",
                    path.display()
                ));
            }
            let svc_name = service_name_for(TunnelEngine::OpenVpn, &tunnel_name);
            let svc_sec = format!("{svc_name}_sec");
            let ovpn_dst = pd_dir.join(format!("{tunnel_name}.ovpn"));
            let _ = stop_service_and_wait(&svc_name, Duration::from_secs(8));
            let _ = stop_service_and_wait(&svc_sec, Duration::from_secs(8));
            fs::write(&ovpn_dst, &parsed.sanitized_text)
                .map_err(|e| format!("Failed writing {}: {e}", ovpn_dst.display()))?;
            let bin_cmd = format!("\"{}\" --ovpn-service {tunnel_name}", svc_host.display());
            let bin_sec = format!("\"{}\" --ovpn-service-sec {tunnel_name}", svc_host.display());
            create_or_update_demand_service(
                &svc_name,
                &format!("LARP OpenVPN Tunnel ({})", parsed.label),
                &bin_cmd,
                user_sid,
            )?;
            create_or_update_demand_service(
                &svc_sec,
                &format!("LARP Adaptive OpenVPN ({})", parsed.label),
                &bin_sec,
                user_sid,
            )?;
            (parsed, svc_name)
        } else {
            let mut parsed = sanitize_wireguard_conf(&raw, stem, force_mtu_1280)?;
            if parsed.engine == TunnelEngine::WireGuard && wireguard_dll_path().is_some() {
                parsed.engine = TunnelEngine::NativeWg;
            }
            let conf_dst = pd_dir.join(format!("{tunnel_name}.conf"));
            if parsed.engine == TunnelEngine::NativeWg {
                let svc_host = sync_locked_service_host_binary(&pd_dir)?;
                let svc_name = service_name_for(TunnelEngine::NativeWg, &tunnel_name);
                let svc_sec = format!("{svc_name}_sec");
                let _ = stop_service_and_wait(&svc_name, Duration::from_secs(8));
                let _ = stop_service_and_wait(&svc_sec, Duration::from_secs(8));
                fs::write(&conf_dst, &parsed.sanitized_text)
                    .map_err(|e| format!("Failed writing {}: {e}", conf_dst.display()))?;
                let bin_cmd = format!("\"{}\" --wg-service {tunnel_name}", svc_host.display());
                let bin_sec = format!("\"{}\" --wg-service-sec {tunnel_name}", svc_host.display());
                create_or_update_demand_service(
                    &svc_name,
                    &format!("LARP WireGuardNT ({})", parsed.label),
                    &bin_cmd,
                    user_sid,
                )?;
                create_or_update_demand_service(
                    &svc_sec,
                    &format!("LARP Adaptive WireGuardNT ({})", parsed.label),
                    &bin_sec,
                    user_sid,
                )?;
                (parsed, svc_name)
            } else {
                let exe = exe_for(parsed.engine)?;
                let svc_name = service_name_for(parsed.engine, &tunnel_name);
                if query_state(&svc_name) != SvcState::Missing {
                    let _ = stop_service_and_wait(&svc_name, Duration::from_secs(8));
                    let _ = run_hidden(&exe, &["/uninstalltunnelservice", &tunnel_name]);
                }
                fs::write(&conf_dst, &parsed.sanitized_text)
                    .map_err(|e| format!("Failed writing {}: {e}", conf_dst.display()))?;
                let conf_str = conf_dst.to_string_lossy().into_owned();
                run_hidden(&exe, &["/installtunnelservice", &conf_str])?;
                let _ = set_service_demand_start(&svc_name);
                if let Err(e) = stop_service_and_wait(&svc_name, Duration::from_secs(12)) {
                    append_setup_log(&format!("Warning stopping newly imported {svc_name}: {e}"));
                }
                let base_sddl = get_service_sddl(&svc_name)?;
                let new_sddl = grant_user_service_control_sddl(&base_sddl, user_sid)?;
                set_service_sddl(&svc_name, &new_sddl)?;
                (parsed, svc_name)
            }
        };
        let _ = &mut parsed;

        imported_services.push(service_name.clone());
        let entry = VpnServer {
            id: id.clone(),
            service_name: service_name.clone(),
            label: parsed.label,
            country: parsed.country,
            endpoint_ip: parsed.endpoint_host,
            engine: parsed.engine,
            endpoint_port: parsed.endpoint_port,
            proto_tcp: parsed.proto_tcp,
        };
        if let Some(slot) = pool.iter_mut().find(|s| s.id == id) {
            *slot = entry;
        } else {
            pool.push(entry);
        }
        append_setup_log(&format!("Imported {id} ({service_name}) for {user_sid}"));
    }

    if let Some(src) = ovpn_auth_source {
        let _ = fs::remove_file(src);
    }

    for svc in &imported_services {
        for target_svc in [svc.as_str(), &format!("{svc}_sec")] {
            if !matches!(query_state(target_svc), SvcState::Stopped | SvcState::Missing) {
                if let Err(e) = stop_service_and_wait(target_svc, Duration::from_secs(8)) {
                    append_setup_log(&format!("Final stop sweep warning for {target_svc}: {e}"));
                }
            }
        }
    }

    write_killswitch_state_from_pool(&pool, pool_path, None);
    save_vpn_pool_to(pool_path, &pool)?;
    notify_running_tray_reload();
    Ok(())
}

pub(super) fn managed_tunnel_name(server: &VpnServer) -> Result<String, String> {
    let tunnel = format!("larp_{}", server.id);
    if !is_valid_tunnel_name(&tunnel) || server.service_name != service_name_for(server.engine, &tunnel) {
        return Err("The pool entry does not name a managed LARP tunnel".to_string());
    }
    Ok(tunnel)
}

pub(super) fn remove_managed_tunnel(server: &VpnServer, tunnel: &str) -> Result<(), String> {
    match server.engine {
        TunnelEngine::OpenVpn => {
            delete_service_if_exists(&format!("{}_sec", server.service_name))?;
            delete_service_if_exists(&server.service_name)
        }
        TunnelEngine::NativeWg => {
            delete_service_if_exists(&format!("{}_sec", server.service_name))?;
            delete_service_if_exists(&server.service_name)
        }
        TunnelEngine::WireGuard | TunnelEngine::AmneziaWg => {
            if query_state(&server.service_name) != SvcState::Missing {
                stop_service_and_wait(&server.service_name, Duration::from_secs(8))?;
                if let Ok(exe) = exe_for(server.engine) {
                    run_hidden(&exe, &["/uninstalltunnelservice", tunnel])?;
                } else {
                    delete_service_if_exists(&server.service_name)?;
                }
            }
            Ok(())
        }
    }
}

pub(super) fn remove_file_if_present(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Failed removing {}: {error}", path.display())),
    }
}

pub fn run_remove(id: &str, pool_path: &Path) -> Result<(), String> {
    let mut pool = load_vpn_pool_from(pool_path);
    let Some(idx) = pool.iter().position(|server| server.id == id) else {
        return Err(format!("Tunnel id '{id}' not found in pool"));
    };
    let server = &pool[idx];
    let tunnel = managed_tunnel_name(server)?;
    remove_managed_tunnel(server, &tunnel)?;
    let config_dir = Path::new(PROGRAMDATA_DIR);
    let files: &[&str] = if server.engine == TunnelEngine::OpenVpn {
        &["ovpn", "auth", "ovpn.log"]
    } else {
        &["conf"]
    };
    for extension in files {
        remove_file_if_present(&config_dir.join(format!("{tunnel}.{extension}")))?;
    }
    if server.engine == TunnelEngine::OpenVpn {
        remove_file_if_present(&config_dir.join(format!("{tunnel}_sec.ovpn.log")))?;
    }
    pool.remove(idx);
    save_vpn_pool_to(pool_path, &pool)?;
    write_killswitch_state_from_pool(&pool, pool_path, None);
    notify_running_tray_reload();
    append_setup_log(&format!("Removed tunnel {id}"));
    Ok(())
}

pub fn run_rename(id: &str, new_label: &str, pool_path: &Path) -> Result<(), String> {
    let clean = new_label.trim().replace('|', " ");
    if clean.is_empty() {
        return Err("Server label cannot be empty".to_string());
    }
    let mut pool = load_vpn_pool_from(pool_path);
    let Some(srv) = pool.iter_mut().find(|s| s.id == id) else {
        return Err(format!("Tunnel id '{id}' not found"));
    };
    srv.label = clean.chars().take(48).collect();
    save_vpn_pool_to(pool_path, &pool)?;
    notify_running_tray_reload();
    Ok(())
}

pub(super) fn scan_run_key_for_warp(root: HKEY, subkey: &str) -> Vec<(String, String)> {
    let mut matches = Vec::new();
    unsafe {
        let mut hkey = HKEY::default();
        let sub = to_wide(subkey);
        if RegOpenKeyExW(root, PCWSTR(sub.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return matches;
        }
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let mut kind = 0u32;
            let mut data_buf = [0u8; 1024];
            let mut data_len = data_buf.len() as u32;
            let res = RegEnumValueW(
                hkey,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut kind),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            );
            if res.is_err() {
                break;
            }
            idx += 1;
            if kind == REG_SZ.0 && data_len >= 2 {
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let wslice = std::slice::from_raw_parts(
                    data_buf.as_ptr() as *const u16,
                    (data_len as usize) / 2,
                );
                let val = String::from_utf16_lossy(wslice)
                    .trim_end_matches('\0')
                    .to_string();
                let low_n = name.to_ascii_lowercase();
                let low_v = val.to_ascii_lowercase();
                if low_n.contains("cloudflarewarp")
                    || low_n.contains("cloudflare warp")
                    || low_v.contains("cloudflare warp.exe")
                {
                    matches.push((name, val));
                }
            }
        }
        let _ = RegCloseKey(hkey);
    }
    matches
}

pub(super) fn disable_warp_gui_autostart_if_present(pd_dir: &Path) {
    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const WOW_RUN_KEY: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    const APPROVED_KEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

    let bak_path = pd_dir.join(WARP_GUI_RUN_BACKUP);
    let mut lines = Vec::new();

    for (tag, root, sub) in [
        ("HKLM", HKEY_LOCAL_MACHINE, RUN_KEY),
        ("HKLM_WOW", HKEY_LOCAL_MACHINE, WOW_RUN_KEY),
        ("HKCU", HKEY_CURRENT_USER, RUN_KEY),
    ] {
        for (name, val) in scan_run_key_for_warp(root, sub) {
            lines.push(format!("{tag}\t{name}\t{val}"));
            unsafe {
                let mut hkey = HKEY::default();
                let wsub = to_wide(sub);
                if RegOpenKeyExW(root, PCWSTR(wsub.as_ptr()), 0, KEY_SET_VALUE, &mut hkey).is_ok() {
                    let wname = to_wide(&name);
                    let _ = RegDeleteValueW(hkey, PCWSTR(wname.as_ptr()));
                    let _ = RegCloseKey(hkey);
                }
            }
            append_setup_log(&format!("Disabled WARP GUI autostart ({tag}\\{name})"));
        }
    }

    // Belt-and-suspenders: also mark StartupApproved disabled in HKLM/HKCU so Task Manager / future MSI repairs respect it
    for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        unsafe {
            let mut hkey = HKEY::default();
            let wsub = to_wide(APPROVED_KEY);
            if RegCreateKeyExW(
                root,
                PCWSTR(wsub.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            )
            .is_ok()
            {
                let disabled_val: [u8; 12] = [3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                for vname in ["CloudflareWARP", "Cloudflare WARP"] {
                    let wn = to_wide(vname);
                    let _ = RegSetValueExW(hkey, PCWSTR(wn.as_ptr()), 0, REG_BINARY, Some(&disabled_val));
                }
                let _ = RegCloseKey(hkey);
            }
        }
    }

    if !lines.is_empty() && !bak_path.exists() {
        let _ = fs::write(&bak_path, lines.join("\n"));
    }
}

pub(super) fn restore_warp_gui_autostart_if_backed_up() {
    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const WOW_RUN_KEY: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    let bak_path = PathBuf::from(PROGRAMDATA_DIR).join(WARP_GUI_RUN_BACKUP);
    let Ok(raw) = fs::read_to_string(&bak_path) else {
        return;
    };
    for line in raw.lines() {
        let parts: Vec<&str> = line.splitn(3, '\t').collect();
        if parts.len() != 3 {
            continue;
        }
        let (root, sub) = match parts[0] {
            "HKLM" => (HKEY_LOCAL_MACHINE, RUN_KEY),
            "HKLM_WOW" => (HKEY_LOCAL_MACHINE, WOW_RUN_KEY),
            _ => (HKEY_CURRENT_USER, RUN_KEY),
        };
        unsafe {
            let mut hkey = HKEY::default();
            let wsub = to_wide(sub);
            if RegOpenKeyExW(root, PCWSTR(wsub.as_ptr()), 0, KEY_SET_VALUE, &mut hkey).is_ok() {
                let wname = to_wide(parts[1]);
                let wval = to_wide(parts[2]);
                let bytes = std::slice::from_raw_parts(
                    wval.as_ptr() as *const u8,
                    wval.len() * std::mem::size_of::<u16>(),
                );
                let _ = RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), 0, REG_SZ, Some(bytes));
                let _ = RegCloseKey(hkey);
            }
        }
    }
    let _ = fs::remove_file(&bak_path);
}

pub fn run_enable_warp(user_sid: &str) -> Result<(), String> {
    if !is_valid_user_sid(user_sid) {
        return Err(format!("Invalid user SID: {user_sid}"));
    }
    let mut unlocked_any = false;
    for svc in [SVC_NATIVE_WARP, SVC_NATIVE_WARP_SEC, SVC_MASQUE_WARP] {
        if query_state(svc) != SvcState::Missing {
            let sddl = get_service_sddl(svc)?;
            let new_sddl = grant_user_service_control_sddl(&sddl, user_sid)?;
            set_service_sddl(svc, &new_sddl)?;
            unlocked_any = true;
        }
    }
    if query_state(SVC_CF_WARP) != SvcState::Missing {
        let pd_dir = ensure_locked_programdata_dir()?;
        let bak_path = pd_dir.join(WARP_SDDL_BACKUP);
        let current_sddl = get_service_sddl(SVC_CF_WARP)?;
        if !bak_path.exists() {
            fs::write(&bak_path, &current_sddl)
                .map_err(|e| format!("Failed saving SDDL backup: {e}"))?;
        }
        let _ = set_service_demand_start(SVC_CF_WARP);
        let new_sddl = grant_user_service_control_sddl(&current_sddl, user_sid)?;
        set_service_sddl(SVC_CF_WARP, &new_sddl)?;
        disable_warp_gui_autostart_if_present(&pd_dir);
        // Kill Flutter tray & background auto-updater GUI if running, then park CloudflareWARP idle
        let _ = run_hidden(Path::new("taskkill.exe"), &["/F", "/IM", "Cloudflare WARP.exe"]);
        let _ = stop_service_and_wait(SVC_CF_WARP, Duration::from_secs(10));
        unlocked_any = true;
    }
    if !unlocked_any {
        return Err("No Cloudflare WARP service is installed".to_string());
    }
    append_setup_log(&format!("Enabled headless Cloudflare WARP DACL(s) for {user_sid}"));
    notify_running_tray_reload();
    Ok(())
}

/// Atomically installs Cloudflare WARP silently and tames GUI/autostart/DACL in one UAC step.
pub fn run_install_warp(user_sid: &str) -> Result<(), String> {
    if !is_valid_user_sid(user_sid) {
        return Err(format!("Invalid user SID: {user_sid}"));
    }
    if query_state(SVC_CF_WARP) == SvcState::Missing {
        let mut installed = false;
        if has_winget() {
            let res = run_hidden(
                Path::new("winget.exe"),
                &[
                    "install",
                    "-e",
                    "--id",
                    "Cloudflare.Warp",
                    "--silent",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                    "--override",
                    "/qn /norestart",
                ],
            );
            if res.is_ok() && query_state(SVC_CF_WARP) != SvcState::Missing {
                installed = true;
            }
        }
        if !installed {
            let pd_dir = ensure_locked_programdata_dir()?;
            let tmp_dir = pd_dir.join("tmp");
            fs::create_dir_all(&tmp_dir)
                .map_err(|e| format!("Failed creating staging dir {}: {e}", tmp_dir.display()))?;
            let msi = tmp_dir.join("larp_cf_warp.msi");
            let _msi_guard = TempFileGuard(msi.clone());
            winhttp_download_file(CF_WARP_MSI_URL, CF_WARP_ALLOWED_HOSTS, &msi, 128 * 1024 * 1024)?;
            verify_authenticode_signature(&msi)?;
            let msi_s = msi.to_string_lossy().into_owned();
            run_hidden(Path::new("msiexec.exe"), &["/i", &msi_s, "/qn", "/norestart"])?;
        }
    }
    run_enable_warp(user_sid)
}

pub fn run_disable_warp() -> Result<(), String> {
    let bak_path = PathBuf::from(PROGRAMDATA_DIR).join(WARP_SDDL_BACKUP);
    let orig = fs::read_to_string(&bak_path)
        .map_err(|e| format!("Original CloudflareWARP SDDL backup not found: {e}"))?;
    set_service_sddl(SVC_CF_WARP, orig.trim())?;
    let _ = fs::remove_file(&bak_path);
    restore_warp_gui_autostart_if_backed_up();
    append_setup_log("Restored original CloudflareWARP SDDL");
    notify_running_tray_reload();
    Ok(())
}

pub(super) fn with_native_warp_stopped(operation: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    let _maint = MaintenanceGuard::enter();
    let mut restart = Vec::new();
    let mut result = Ok(());
    for service in [SVC_NATIVE_WARP_SEC, SVC_NATIVE_WARP, SVC_MASQUE_WARP] {
        let state = query_state(service);
        if matches!(state, SvcState::Running | SvcState::Pending) {
            restart.push(service);
            if let Err(error) = stop_service_and_wait(service, Duration::from_secs(8)) {
                result = Err(error);
                break;
            }
        }
    }
    if result.is_ok() { result = operation(); }
    for service in restart {
        if let Err(error) = start_service_and_wait(service, Duration::from_secs(8)) {
            let message = format!("Could not restore {service}: {error}");
            result = Err(match result {
                Ok(()) => message,
                Err(prior) => format!("{prior}. {message}"),
            });
        }
    }
    notify_running_tray_reload();
    result
}

pub fn run_provision_warp(user_sid: &str, license_key: Option<&str>, renew: bool) -> Result<(), String> {
    if !is_valid_user_sid(user_sid) {
        return Err(format!("Invalid user SID: {user_sid}"));
    }
    with_native_warp_stopped(|| provision_warp_services(user_sid, license_key, renew))
}

pub(super) fn provision_warp_services(user_sid: &str, license_key: Option<&str>, renew: bool) -> Result<(), String> {
    let pd_dir = ensure_locked_programdata_dir()?;
    let svc_host = sync_locked_service_host_binary(&pd_dir)?;
    if !Path::new(PROGRAMDATA_WG_DLL).is_file() {
        return Err("wireguard.dll missing — cannot provision native WireGuardNT WARP".to_string());
    }
    let account = if !renew && license_key.is_none() && warp_wg_conf_path().is_file() {
        load_warp_account().filter(|account| !account.wg_device_id.is_empty())
    } else {
        None
    };
    let account = match account {
        Some(account) => account,
        None => provision_native_warp(license_key)?,
    };

    let wg_cmd = format!("\"{}\" --wg-service larp_warp", svc_host.display());
    let wg_sec_cmd = format!("\"{}\" --wg-service-sec larp_warp", svc_host.display());
    create_or_update_demand_service(
        SVC_NATIVE_WARP,
        "LARP Native Cloudflare WARP (WireGuardNT)",
        &wg_cmd,
        user_sid,
    )?;
    create_or_update_demand_service(
        SVC_NATIVE_WARP_SEC,
        "LARP Adaptive Cloudflare WARP",
        &wg_sec_cmd,
        user_sid,
    )?;
    if Path::new(PROGRAMDATA_WINTUN_DLL).is_file() && !account.masque_device_id.is_empty() {
        let mq_cmd = format!("\"{}\" --masque-service", svc_host.display());
        create_or_update_demand_service(
            SVC_MASQUE_WARP,
            "LARP Native Cloudflare WARP (MASQUE :443)",
            &mq_cmd,
            user_sid,
        )?;
    }
    append_setup_log(&format!("Provisioned Native WARP + MASQUE :443 for {user_sid}"));
    if (renew
        || license_key.is_some()
        || account.wg_endpoint == "engage.cloudflareclient.com:2408")
        && !has_running_non_warp_tunnel(&pd_dir)
    {
        match probe_and_select_warp_edge(12, 4, true) {
            Ok(summary) => append_setup_log(&format!("Auto-selected local {summary}")),
            Err(msg) => append_setup_log(&format!("Auto local WARP edge check skipped/fallback: {msg}")),
        }
    }
    Ok(())
}

pub fn is_valid_msi_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if idx == 0 || idx == 37 {
            continue;
        }
        if matches!(idx, 9 | 14 | 19 | 24) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn is_openvpn_uninstall_entry(display_name: &str, uninstall_string: &str) -> bool {
    display_name
        .trim()
        .to_ascii_lowercase()
        .starts_with("openvpn")
        && uninstall_string.to_ascii_lowercase().contains("msiexec")
}

pub(super) fn find_openvpn_msi_product_codes() -> Vec<String> {
    let mut codes = Vec::new();
    for root_subkey in [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ] {
        unsafe {
            let mut hkey = HKEY::default();
            let w_sub = to_wide(root_subkey);
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(w_sub.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
            .is_err()
            {
                continue;
            }
            let mut idx = 0u32;
            loop {
                let mut name_buf = [0u16; 260];
                let mut name_len = name_buf.len() as u32;
                let res = RegEnumKeyExW(
                    hkey,
                    idx,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    PWSTR::null(),
                    None,
                    None,
                );
                if res.is_err() {
                    break;
                }
                idx += 1;
                let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if !is_valid_msi_guid(&sub_name) {
                    continue;
                }
                let entry_key = format!(r"{root_subkey}\{sub_name}");
                let Some(display_name) = read_reg_sz(HKEY_LOCAL_MACHINE, &entry_key, Some("DisplayName")) else {
                    continue;
                };
                let uninstall_str = read_reg_sz(HKEY_LOCAL_MACHINE, &entry_key, Some("UninstallString"))
                    .unwrap_or_default();
                if is_openvpn_uninstall_entry(&display_name, &uninstall_str) && !codes.contains(&sub_name) {
                    codes.push(sub_name);
                }
            }
            let _ = RegCloseKey(hkey);
        }
    }
    codes
}

pub fn run_optimize_ovpn() -> Result<(), String> {
    if openvpn_exe_path().is_none() {
        return Err("OpenVPN is not installed".to_string());
    }
    let _ = Command::new("taskkill.exe")
        .args(["/IM", "openvpn-gui.exe", "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    for svc in [SVC_OPENVPN_LEGACY, SVC_OPENVPN_INTERACTIVE] {
        if query_state(svc) == SvcState::Running {
            let _ = stop_service_and_wait(svc, Duration::from_secs(8));
        }
    }

    let codes = find_openvpn_msi_product_codes();
    for code in &codes {
        let status = Command::new("msiexec.exe")
            .args([
                "/i",
                code,
                "/qn",
                "/norestart",
                "REMOVE=OpenVPN.GUI,OpenVPN.GUI.OnLogon,OpenVPN.Service,OpenVPN.Documentation,OpenVPN.SampleCfg,OpenVPN.PLAP.Register",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("Failed launching msiexec for {code}: {e}"))?;
        let raw = status.code().unwrap_or(-1);
        if !matches!(raw, 0 | 3010 | 1641) {
            return Err(format!("OpenVPN GUI removal exited with msiexec code {raw}"));
        }
    }

    for svc in [SVC_OPENVPN_LEGACY, SVC_OPENVPN_INTERACTIVE] {
        if query_state(svc) != SvcState::Missing {
            delete_service_if_exists(svc)?;
        }
    }
    let _ = remove_openvpn_gui_autorun();
    if openvpn_exe_path().is_none() {
        return Err("OpenVPN core executable disappeared during optimization".to_string());
    }
    append_setup_log(&format!(
        "Stripped OpenVPN GUI/services headlessly (MSI count: {})",
        codes.len()
    ));
    notify_running_tray_reload();
    Ok(())
}

pub fn run_install_ovpn_headless() -> Result<(), String> {
    if openvpn_exe_path().is_some() {
        return run_optimize_ovpn();
    }
    let pd_dir = ensure_locked_programdata_dir()?;
    let tmp_dir = pd_dir.join("tmp");
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Failed creating staging dir {}: {e}", tmp_dir.display()))?;
    let msi_path = tmp_dir.join("larp_openvpn_setup.msi");
    let _msi_guard = TempFileGuard(msi_path.clone());

    let direct_err = (|| -> Result<(), String> {
        let html = winhttp_get_text(OVPN_DOWNLOAD_PAGE_URL, OVPN_ALLOWED_HOSTS, 2 * 1024 * 1024)?;
        let msi_url = extract_latest_openvpn_msi_url(&html)
            .ok_or_else(|| "Could not find OpenVPN amd64 MSI URL on downloads page".to_string())?;
        winhttp_download_file(&msi_url, OVPN_ALLOWED_HOSTS, &msi_path, 64 * 1024 * 1024)?;
        verify_authenticode_signature(&msi_path)?;
        let msi_str = msi_path.to_string_lossy().into_owned();
        let status = Command::new("msiexec.exe")
            .args([
                "/i",
                &msi_str,
                "/qn",
                "/norestart",
                "ADDLOCAL=OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("Failed launching msiexec for OpenVPN: {e}"))?;
        let raw = status.code().unwrap_or(-1);
        if !matches!(raw, 0 | 3010 | 1641) {
            return Err(format!("OpenVPN headless MSI exited with code {raw}"));
        }
        Ok(())
    })();

    if let Err(ref err) = direct_err {
        append_setup_log(&format!("Direct OpenVPN fetch failed ({err}); checking winget fallback"));
        if has_winget() {
            run_hidden(
                Path::new("winget.exe"),
                &[
                    "install",
                    "-e",
                    "--id",
                    "OpenVPNTechnologies.OpenVPN",
                    "--silent",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                    "--override",
                    "/qn /norestart ADDLOCAL=OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6",
                ],
            )?;
        } else {
            return Err(err.clone());
        }
    }

    if openvpn_exe_path().is_none() {
        return Err("OpenVPN core executable not found after headless installation".to_string());
    }
    if crate::config::ovpn_engine_state() == crate::config::OvpnEngineState::GuiBloatPresent {
        run_optimize_ovpn()?;
    } else {
        let _ = remove_openvpn_gui_autorun();
        append_setup_log("Installed Headless OpenVPN 2.7 DCO (zero GUI or idle services)");
        notify_running_tray_reload();
    }
    Ok(())
}


pub fn run_install_singbox(
    user_sid: &str,
    user_data_dir: &Path,
    pool_path: &Path,
) -> Result<(), String> {
    if !is_valid_user_sid(user_sid) {
        return Err(format!("Invalid user SID: {user_sid}"));
    }
    let _maint = MaintenanceGuard::enter();
    let pd_dir = ensure_locked_programdata_dir()?;
    let tmp_dir = pd_dir.join("tmp");
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Failed creating staging dir {}: {e}", tmp_dir.display()))?;
    let tar_exe = Path::new(r"C:\Windows\System32\tar.exe");

    // 1. Ensure signed wintun.dll is present inside C:\ProgramData\LARP (keep tunnel alive!)
    let wintun_dst = Path::new(PROGRAMDATA_WINTUN_DLL);
    if !wintun_dst.is_file() {
        let wt_zip = tmp_dir.join("larp_wintun.zip");
        let _wt_zip_guard = TempFileGuard(wt_zip.clone());
        let wt_ext_dir = tmp_dir.join("larp_wintun_ext");
        let _wt_ext_guard = TempExtractDir(wt_ext_dir.clone());
        let _ = fs::remove_dir_all(&wt_ext_dir);
        fs::create_dir_all(&wt_ext_dir)
            .map_err(|e| format!("Failed creating wintun extract dir: {e}"))?;
        winhttp_download_file(WINTUN_ZIP_URL, WINTUN_ALLOWED_HOSTS, &wt_zip, 8 * 1024 * 1024)?;
        let actual_wt = sha256_file_hex(&wt_zip)?;
        if !actual_wt.eq_ignore_ascii_case(WINTUN_ZIP_SHA256) {
            return Err(format!(
                "wintun.zip SHA-256 mismatch (expected {WINTUN_ZIP_SHA256}, got {actual_wt})"
            ));
        }
        run_hidden(
            tar_exe,
            &[
                "-xf",
                &wt_zip.to_string_lossy(),
                "-C",
                &wt_ext_dir.to_string_lossy(),
                "wintun/bin/amd64/wintun.dll",
            ],
        )?;
        let wt_src = wt_ext_dir.join(r"wintun\bin\amd64\wintun.dll");
        if !wt_src.is_file() {
            return Err("wintun.dll missing from official archive".to_string());
        }
        verify_authenticode_signature(&wt_src)?;
        sync_file_atomically(&wt_src, wintun_dst)?;
    }

    // 2. Download & verify latest official SagerNet/sing-box Windows amd64 archive
    let json = winhttp_get_text(SINGBOX_RELEASES_API_URL, AWG_ALLOWED_HOSTS, 2 * 1024 * 1024)?;
    let (zip_url, expected_sha) = extract_latest_singbox_zip_asset(&json)
        .ok_or_else(|| "Could not find sing-box windows-amd64 zip in latest GitHub release".to_string())?;
    let sb_zip = tmp_dir.join("larp_singbox.zip");
    let _sb_zip_guard = TempFileGuard(sb_zip.clone());
    winhttp_download_file(&zip_url, AWG_ALLOWED_HOSTS, &sb_zip, 64 * 1024 * 1024)?;
    if let Some(expected) = expected_sha {
        let actual = sha256_file_hex(&sb_zip)?;
        if !actual.eq_ignore_ascii_case(&expected) {
            return Err(format!(
                "sing-box SHA-256 mismatch (expected {expected}, got {actual})"
            ));
        }
    }

    let list_out = run_hidden(tar_exe, &["-tf", &sb_zip.to_string_lossy()])?;
    let exe_entry = find_singbox_exe_entry(&list_out)
        .ok_or_else(|| "sing-box.exe not found inside official release archive".to_string())?;

    let ext_dir = tmp_dir.join("larp_singbox_ext");
    let _ext_guard = TempExtractDir(ext_dir.clone());
    let _ = fs::remove_dir_all(&ext_dir);
    fs::create_dir_all(&ext_dir)
        .map_err(|e| format!("Failed creating sing-box extract dir: {e}"))?;
    run_hidden(
        tar_exe,
        &[
            "-xf",
            &sb_zip.to_string_lossy(),
            "-C",
            &ext_dir.to_string_lossy(),
            &exe_entry,
        ],
    )?;
    let extracted_exe = ext_dir.join(exe_entry.replace('/', "\\"));
    if !extracted_exe.is_file() {
        return Err("Failed locating extracted sing-box.exe".to_string());
    }
    // Sanity-check the downloaded binary runs cleanly before installing
    let _ = run_hidden(&extracted_exe, &["version"])?;

    // 3. Hot-swap larp-svc.exe safely if outdated or missing (stop running hosts briefly, then restart)
    let svc_host = PathBuf::from(PROGRAMDATA_SVC_EXE);
    if !svc_host.is_file() || is_service_host_outdated() {
        run_sync_service_host(pool_path)?;
    }

    if matches!(
        query_state(SVC_SINGBOX),
        SvcState::Running | SvcState::Pending
    ) {
        let _ = stop_service_and_wait(SVC_SINGBOX, Duration::from_secs(8));
    }

    sync_file_atomically(&extracted_exe, Path::new(PROGRAMDATA_SINGBOX_EXE))?;
    let user_dir_str = user_data_dir.to_string_lossy().into_owned();
    let userdir_path = singbox_userdir_path();
    let userdir_tmp = userdir_path.with_extension("txt.tmp");
    fs::write(&userdir_tmp, user_dir_str.as_bytes())
        .and_then(|_| fs::rename(&userdir_tmp, &userdir_path))
        .map_err(|e| format!("Failed recording sing-box user data path: {e}"))?;

    let bin_cmd = format!("\"{}\" --singbox-service", svc_host.display());
    create_or_update_demand_service(
        SVC_SINGBOX,
        "LARP Optional Per-App TUN Router (sing-box)",
        &bin_cmd,
        user_sid,
    )?;
    append_setup_log(&format!("Installed headless sing-box TUN service for {user_sid}"));
    notify_running_tray_reload();
    Ok(())
}

pub fn run_install_awg_headless() -> Result<(), String> {
    if amneziawg_exe_path().is_some() {
        return run_optimize_awg();
    }
    let pd_dir = ensure_locked_programdata_dir()?;
    let tmp_dir = pd_dir.join("tmp");
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Failed creating staging dir {}: {e}", tmp_dir.display()))?;
    let msi_path = tmp_dir.join("larp_amneziawg_setup.msi");
    let _msi_guard = TempFileGuard(msi_path.clone());

    let direct_err = (|| -> Result<(), String> {
        let json = winhttp_get_text(AWG_RELEASES_API_URL, AWG_ALLOWED_HOSTS, 2 * 1024 * 1024)?;
        let (msi_url, expected_sha) = extract_latest_amneziawg_msi_asset(&json)
            .ok_or_else(|| "Could not find AmneziaWG amd64 MSI in latest GitHub release".to_string())?;
        winhttp_download_file(&msi_url, AWG_ALLOWED_HOSTS, &msi_path, 64 * 1024 * 1024)?;
        if let Some(expected) = expected_sha {
            let actual = sha256_file_hex(&msi_path)?;
            if !actual.eq_ignore_ascii_case(&expected) {
                return Err(format!(
                    "AmneziaWG MSI SHA-256 mismatch (expected {expected}, got {actual})"
                ));
            }
        } else {
            verify_authenticode_signature(&msi_path)?;
        }
        let msi_str = msi_path.to_string_lossy().into_owned();
        let status = Command::new("msiexec.exe")
            .args(["/i", &msi_str, "DO_NOT_LAUNCH=1", "/qn", "/norestart"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("Failed launching msiexec for AmneziaWG: {e}"))?;
        let raw = status.code().unwrap_or(-1);
        if !matches!(raw, 0 | 3010 | 1641) {
            return Err(format!("AmneziaWG headless MSI exited with code {raw}"));
        }
        Ok(())
    })();

    if let Err(ref err) = direct_err {
        append_setup_log(&format!("Direct AmneziaWG fetch failed ({err}); checking winget fallback"));
        if has_winget() {
            run_hidden(
                Path::new("winget.exe"),
                &[
                    "install",
                    "-e",
                    "--id",
                    "Amnezia.AmneziaWG",
                    "--silent",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                    "--override",
                    "DO_NOT_LAUNCH=1 /qn /norestart",
                ],
            )?;
        } else {
            return Err(err.clone());
        }
    }

    if amneziawg_exe_path().is_none() {
        return Err("AmneziaWG executable not found after headless installation".to_string());
    }
    run_optimize_awg()?;
    append_setup_log("Installed Headless AmneziaWG (zero manager service)");
    notify_running_tray_reload();
    Ok(())
}

pub fn run_optimize_awg() -> Result<(), String> {
    let Some(awg_exe) = amneziawg_exe_path() else {
        return Err("AmneziaWG is not installed".to_string());
    };
    if query_state(SVC_AMNEZIAWG_MANAGER) == SvcState::Running {
        let _ = stop_service_and_wait(SVC_AMNEZIAWG_MANAGER, Duration::from_secs(8));
    }
    // Never terminate `amneziawg.exe` globally — active AmneziaWGTunnel$ services run it too.
    let _ = Command::new(&awg_exe)
        .arg("/uninstallmanagerservice")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if query_state(SVC_AMNEZIAWG_MANAGER) != SvcState::Missing {
        delete_service_if_exists(SVC_AMNEZIAWG_MANAGER)?;
    }
    append_setup_log("Removed AmneziaWGManager idle service cleanly");
    notify_running_tray_reload();
    Ok(())
}

fn has_running_non_warp_tunnel(pd_dir: &Path) -> bool {
    if query_state(SVC_CF_WARP) == SvcState::Running
        || query_state(SVC_SINGBOX) == SvcState::Running
    {
        return true;
    }
    let Ok(entries) = fs::read_dir(pd_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("larp_") || name_str.eq_ignore_ascii_case("larp_warp.conf") {
            continue;
        }
        let stem = if let Some(s) = name_str.strip_suffix(".conf") {
            s
        } else if let Some(s) = name_str.strip_suffix(".ovpn") {
            s
        } else {
            continue;
        };
        if [
            TunnelEngine::NativeWg,
            TunnelEngine::WireGuard,
            TunnelEngine::OpenVpn,
            TunnelEngine::AmneziaWg,
        ]
        .into_iter()
        .any(|engine| {
            matches!(
                query_state(&service_name_for(engine, stem)),
                SvcState::Running | SvcState::Pending
            )
        }) {
            return true;
        }
    }
    false
}

fn probe_and_select_warp_edge(
    deadline_secs: u64,
    max_subnets: usize,
    low_rtt_only: bool,
) -> Result<String, String> {
    let previous_ep = current_native_warp_endpoint();
    let mut ranked = rank_warp_endpoints();
    if low_rtt_only {
        ranked.retain(|(_, rtt)| *rtt < 100);
    }
    if ranked.is_empty() {
        return Err(if low_rtt_only {
            "No local (<100 ms) WARP edge responded to ICMP scan; kept saved endpoint.".to_string()
        } else {
            "No edge responded to ICMP scan; kept saved WARP endpoint.".to_string()
        });
    }
    let candidates = select_diverse_warp_candidates(&ranked, max_subnets);
    let deadline = std::time::Instant::now() + Duration::from_secs(deadline_secs);
    for (ep, rtt) in &candidates {
        if std::time::Instant::now() >= deadline {
            append_setup_log(&format!("WARP edge scan reached {deadline_secs}s deadline"));
            break;
        }
        set_native_warp_endpoint(ep)?;
        if start_service_and_wait(SVC_NATIVE_WARP, Duration::from_secs(6)).is_ok() {
            let mut verified_colo: Option<String> = None;
            for delay_ms in [700u64, 800] {
                std::thread::sleep(Duration::from_millis(delay_ms));
                if let Some(trace) = crate::probe::probe_trace_fast_ip(2200) {
                    if matches!(trace.warp.as_str(), "on" | "plus") {
                        verified_colo = Some(trace.colo);
                        break;
                    }
                }
            }
            let _ = stop_service_and_wait(SVC_NATIVE_WARP, Duration::from_secs(6));
            if let Some(colo) = verified_colo {
                let summary = format!("WARP edge: {ep} ({rtt} ms · {colo})");
                let _ = set_reg_sz(
                    HKEY_LOCAL_MACHINE,
                    HKLM_LARP_KEY,
                    Some(LAST_WARP_SCAN_VAL),
                    &summary,
                );
                append_setup_log(&format!("Verified {summary}"));
                return Ok(summary);
            }
        }
    }
    if let Some(ref prev) = previous_ep {
        let _ = set_native_warp_endpoint(prev);
    }
    Err("No faster edge completed handshake; kept saved endpoint.".to_string())
}

pub fn run_rescan_warp() -> Result<(), String> {
    with_native_warp_stopped(|| {
        let pd_dir = ensure_locked_programdata_dir()?;
        sync_locked_service_host_binary(&pd_dir)?;
        match probe_and_select_warp_edge(35, 6, false) {
            Ok(_) => Ok(()),
            Err(msg) => {
                let _ = set_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(LAST_WARP_SCAN_VAL), &msg);
                Err(msg)
            }
        }
    })
}

/// Upgrades profiles whose sanitized WireGuard configs are still stored in
/// the protected directory. The existing services remain available until
/// the new pair has been installed and the pool update is durable.
pub(super) fn upgrade_native_pool(user_sid: &str, pool_path: &Path) -> Result<(), String> {
    if !is_valid_user_sid(user_sid) {
        return Err("Invalid user SID".to_string());
    }
    let dir = ensure_locked_programdata_dir()?;
    let host = sync_locked_service_host_binary(&dir)?;
    if !Path::new(PROGRAMDATA_WG_DLL).is_file() {
        return Err("Bundled WireGuardNT driver is missing".to_string());
    }
    let mut pool = load_vpn_pool_from(pool_path);
    let mut upgraded = Vec::new();
    let mut created = Vec::new();
    let mut restorable_sddls: Vec<(String, String)> = Vec::new();
    let result = (|| {
        for entry in pool.iter_mut().filter(|entry| entry.engine == TunnelEngine::WireGuard) {
            let name = format!("larp_{}", entry.id);
            if !is_valid_tunnel_name(&name)
                || entry.service_name != service_name_for(TunnelEngine::WireGuard, &name)
                || !matches!(query_state(&entry.service_name), SvcState::Missing | SvcState::Stopped)
            {
                continue;
            }
            let config = dir.join(format!("{name}.conf"));
            let Ok(meta) = fs::symlink_metadata(&config) else { continue };
            if !meta.is_file() || meta.len() > 65536 || meta.file_attributes() & 0x400 != 0 { continue; }
            let Ok(config) = fs::read_to_string(&config) else { continue };
            let Ok(parsed) = sanitize_wireguard_conf(&config, &entry.id, false) else { continue };
            if parsed.engine != TunnelEngine::WireGuard || crate::wgnt::parse_wg_conf(&config).is_err() { continue; }
            let primary = service_name_for(TunnelEngine::NativeWg, &name);
            for (service, command) in [
                (primary.clone(), "--wg-service"),
                (format!("{primary}_sec"), "--wg-service-sec"),
            ] {
                let bin_cmd = format!("\"{}\" {command} {name}", host.display());
                let state = query_state(&service);
                if state == SvcState::Missing {
                    created.push(service.clone());
                    create_or_update_demand_service(
                        &service,
                        &format!("LARP WireGuardNT ({})", entry.label),
                        &bin_cmd,
                        user_sid,
                    )?;
                } else if crate::scm::service_matches_expected(&service, &bin_cmd)
                    && can_control_service_without_admin(&service)
                {
                    // Reuse verified existing LARP native service without mutating it.
                } else {
                    if let Ok(prev_sddl) = get_service_sddl(&service) {
                        restorable_sddls.push((service.clone(), prev_sddl));
                    }
                    create_or_update_demand_service(
                        &service,
                        &format!("LARP WireGuardNT ({})", entry.label),
                        &bin_cmd,
                        user_sid,
                    )?;
                }
            }
            upgraded.push(entry.service_name.clone());
            entry.service_name = primary;
            entry.engine = TunnelEngine::NativeWg;
        }
        if upgraded.is_empty() {
            return Err("No eligible stopped WireGuard profiles could be upgraded. Re-import their original .conf files.".to_string());
        }
        save_vpn_pool_to(pool_path, &pool)
    })();
    if let Err(error) = result {
        for (service, prev_sddl) in restorable_sddls.iter().rev() {
            let _ = set_service_sddl(service, prev_sddl);
        }
        for service in created.iter().rev() {
            if let Err(cleanup_error) = delete_service_if_exists(service) {
                append_setup_log(&format!("Could not roll back {service}: {cleanup_error}"));
            }
        }
        return Err(error);
    }
    for service in upgraded {
        if let Err(error) = delete_service_if_exists(&service) {
            append_setup_log(&format!("Native upgrade completed; could not remove old service {service}: {error}"));
        }
    }
    write_killswitch_state_from_pool(&pool, pool_path, None);
    notify_running_tray_reload();
    Ok(())
}

pub fn run_enable_killswitch(
    user_sid: &str,
    pool_path: &Path,
    rules_path: Option<&Path>,
) -> Result<(), String> {
    if !is_valid_user_sid(user_sid) {
        return Err(format!("Invalid user SID: {user_sid}"));
    }
    let pd_dir = ensure_locked_programdata_dir()?;
    let svc_host = sync_locked_service_host_binary(&pd_dir)?;
    let pool = load_vpn_pool_from(pool_path);
    write_killswitch_state_from_pool(&pool, pool_path, rules_path);
    let bin_cmd = format!("\"{}\" --killswitch-service", svc_host.display());
    create_or_update_demand_service(
        SVC_KILLSWITCH,
        "LARP Dynamic WFP Kill Switch",
        &bin_cmd,
        user_sid,
    )?;
    append_setup_log(&format!("Enabled LarpKillSwitch service DACL for {user_sid}"));
    notify_running_tray_reload();
    Ok(())
}

pub fn run_disable_killswitch() -> Result<(), String> {
    delete_service_if_exists(SVC_KILLSWITCH)?;
    let _ = fs::remove_file(killswitch_state_path());
    append_setup_log("Removed LarpKillSwitch service");
    notify_running_tray_reload();
    Ok(())
}

pub fn run_uninstall(pool_path: &Path) -> Result<(), String> {
    let data = Path::new(PROGRAMDATA_DIR);
    if fs::symlink_metadata(data).is_ok_and(|meta| !meta.is_dir() || meta.file_attributes() & 0x400 != 0) {
        return Err("LARP service data is not a real local directory".to_string());
    }

    let pool = load_vpn_pool_from(pool_path);
    let tunnels: Vec<_> = pool.iter().map(managed_tunnel_name).collect::<Result<_, _>>()?;
    for (server, tunnel) in pool.iter().zip(tunnels) {
        remove_managed_tunnel(server, &tunnel)?;
    }
    for service in [
        SVC_SINGBOX,
        SVC_NATIVE_WARP_SEC,
        SVC_NATIVE_WARP,
        SVC_MASQUE_WARP,
        SVC_KILLSWITCH,
    ] {
        delete_service_if_exists(service)?;
    }
    restore_system_pac().map_err(|error| format!("Could not restore Windows proxy: {error}"))?;
    if data.join(WARP_SDDL_BACKUP).exists() {
        if query_state(SVC_CF_WARP) != SvcState::Missing {
            stop_service_and_wait(SVC_CF_WARP, Duration::from_secs(8))?;
        }
        run_disable_warp()?;
    }
    match fs::remove_dir_all(data) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(format!("Could not remove LARP service data: {error}")),
    }
    if crate::config::is_autostart_enabled() && !set_autostart(false) {
        return Err("Could not disable LARP autostart".to_string());
    }
    Ok(())
}
