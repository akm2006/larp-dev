use super::*;

/// Strictly validates S-1-5-21-... domain/local user SID strings to prevent SDDL injection.
pub fn is_valid_user_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() < 4 || parts.len() > 8 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 12 && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn current_user_sid() -> Result<String, String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| format!("OpenProcessToken failed: {e}"))?;

        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            return Err("GetTokenInformation returned 0 bytes".to_string());
        }

        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut _),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        ok.map_err(|e| format!("GetTokenInformation failed: {e}"))?;

        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_ptr = PWSTR::null();
        ConvertSidToStringSidW(tu.User.Sid, &mut sid_ptr)
            .map_err(|e| format!("ConvertSidToStringSidW failed: {e}"))?;
        let sid = sid_ptr.to_string().unwrap_or_default();
        let _ = LocalFree(HLOCAL(sid_ptr.0 as *mut _));

        if is_valid_user_sid(&sid) {
            Ok(sid)
        } else {
            Err(format!("Unsupported caller SID format: {sid}"))
        }
    }
}


pub fn has_winget() -> bool {
    Command::new("where.exe")
        .arg("winget.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn winget_install_command(package_id: &str) -> Result<String, String> {
    let extra = match package_id {
        "Cloudflare.Warp" => " --silent --override \"/qn /norestart\"",
        "WireGuard.WireGuard" => " --silent",
        "OpenVPNTechnologies.OpenVPN" => {
            " --silent --override \"/qn /norestart ADDLOCAL=OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6\""
        }
        "Amnezia.AmneziaWG" => " --silent --override \"DO_NOT_LAUNCH=1 /qn /norestart\"",
        _ => return Err(format!("Disallowed package id: {package_id}")),
    };
    Ok(format!(
        "winget install -e --id {package_id} --accept-package-agreements --accept-source-agreements{extra}"
    ))
}

pub fn launch_winget_install(package_id: &str) -> Result<(), String> {
    let install_cmd = winget_install_command(package_id)?;
    if has_winget() {
        let cmd_str = format!(
            "{install_cmd} & echo. & echo Installation finished. You can close this window - LARP updates automatically. & pause"
        );
        Command::new("cmd.exe")
            .args(["/c", &cmd_str])
            .spawn()
            .map_err(|e| format!("Failed launching winget installer: {e}"))?;
        Ok(())
    } else {
        let fallback_url = match package_id {
            "Cloudflare.Warp" => "https://1111-releases.cloudflareclient.com/windows/Cloudflare_WARP_Release-x64.msi",
            "WireGuard.WireGuard" => "https://download.wireguard.com/windows-client/wireguard-installer.exe",
            "Amnezia.AmneziaWG" => "https://github.com/amnezia-vpn/amneziawg-windows-client/releases",
            _ => "https://openvpn.net/community-downloads/",
        };
        open_url(HWND::default(), fallback_url);
        Ok(())
    }
}

pub(super) fn can_control_service_without_admin(svc_name: &str) -> bool {
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return false;
        };
        let wide = to_wide(svc_name);
        let ok = match OpenServiceW(
            scm,
            PCWSTR(wide.as_ptr()),
            SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS,
        ) {
            Ok(svc) => {
                let _ = CloseServiceHandle(svc);
                true
            }
            Err(_) => false,
        };
        let _ = CloseServiceHandle(scm);
        ok
    }
}

pub fn can_control_warp_without_admin() -> bool {
    if is_native_warp_provisioned()
        && wireguard_dll_path().is_some()
        && query_state(SVC_NATIVE_WARP) != SvcState::Missing
    {
        return can_control_service_without_admin(SVC_NATIVE_WARP);
    }
    can_control_service_without_admin(SVC_CF_WARP)
}

pub(super) fn classify_warp_backend_status(
    transport: crate::config::WarpTransport,
    native_present: bool,
    native_ready: bool,
    masque_present: bool,
    masque_ready: bool,
    cf_present: bool,
    cf_ready: bool,
) -> WarpBackendStatus {
    match transport {
        crate::config::WarpTransport::OfficialSvc => {
            if cf_ready {
                WarpBackendStatus::Ready
            } else if cf_present {
                WarpBackendStatus::Locked
            } else {
                WarpBackendStatus::NotInstalled
            }
        }
        crate::config::WarpTransport::Masque443 => {
            if masque_ready {
                WarpBackendStatus::Ready
            } else if masque_present {
                WarpBackendStatus::Locked
            } else {
                WarpBackendStatus::NotInstalled
            }
        }
        crate::config::WarpTransport::KernelWg => {
            if native_ready {
                WarpBackendStatus::Ready
            } else if native_present {
                WarpBackendStatus::Locked
            } else {
                WarpBackendStatus::NotInstalled
            }
        }
        crate::config::WarpTransport::Auto => {
            if native_ready || masque_ready || cf_ready {
                WarpBackendStatus::Ready
            } else if native_present || masque_present || cf_present {
                WarpBackendStatus::Locked
            } else {
                WarpBackendStatus::NotInstalled
            }
        }
    }
}

pub fn warp_backend_status_for(transport: crate::config::WarpTransport) -> WarpBackendStatus {
    let native_present = is_native_warp_provisioned()
        && wireguard_dll_path().is_some()
        && query_state(SVC_NATIVE_WARP) != SvcState::Missing;
    let native_ready = native_present && can_control_service_without_admin(SVC_NATIVE_WARP);
    let masque_present = is_native_warp_provisioned()
        && wintun_dll_path().is_some()
        && query_state(SVC_MASQUE_WARP) != SvcState::Missing;
    let masque_ready = masque_present && can_control_service_without_admin(SVC_MASQUE_WARP);
    let cf_state = query_state(SVC_CF_WARP);
    let cf_present = warp_cli_path().is_some() && cf_state != SvcState::Missing;
    // Running CloudflareWARP can be connected/disconnected via warp-cli without admin SERVICE_START/STOP.
    let cf_ready = cf_present
        && (cf_state == SvcState::Running || can_control_service_without_admin(SVC_CF_WARP));
    classify_warp_backend_status(
        transport,
        native_present,
        native_ready,
        masque_present,
        masque_ready,
        cf_present,
        cf_ready,
    )
}

pub fn warp_backend_status() -> WarpBackendStatus {
    warp_backend_status_for(crate::config::WarpTransport::Auto)
}


pub(super) const HKLM_LARP_KEY: &str = r"SOFTWARE\LARP";
pub(super) const SVC_HOST_SHA_VAL: &str = "SvcHostSha256";
pub(super) const LAST_WARP_SCAN_VAL: &str = "LastWarpScan";
pub(super) const LAST_SETUP_ERR_VAL: &str = "LastSetupError";

pub fn last_setup_error() -> Option<String> {
    read_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(LAST_SETUP_ERR_VAL))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn last_warp_scan_summary() -> Option<String> {
    read_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(LAST_WARP_SCAN_VAL))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(super) fn set_hkcu_sz(subkey: &str, value_name: Option<&str>, data: &str) -> Result<(), String> {
    set_reg_sz(HKEY_CURRENT_USER, subkey, value_name, data)
}

pub(super) fn set_reg_sz(root: HKEY, subkey: &str, value_name: Option<&str>, data: &str) -> Result<(), String> {
    unsafe {
        let mut hkey = HKEY::default();
        let wsub = to_wide(subkey);
        RegCreateKeyExW(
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
        .ok()
        .map_err(|e| format!("RegCreateKeyExW({subkey}) failed: {e}"))?;
        let wname = value_name.map(to_wide);
        let wval = to_wide(data);
        let bytes = std::slice::from_raw_parts(
            wval.as_ptr() as *const u8,
            wval.len() * std::mem::size_of::<u16>(),
        );
        let name_ptr = wname
            .as_ref()
            .map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr()));
        let res = RegSetValueExW(hkey, name_ptr, 0, REG_SZ, Some(bytes))
            .ok()
            .map_err(|e| format!("RegSetValueExW({subkey}) failed: {e}"));
        let _ = RegCloseKey(hkey);
        res
    }
}

pub(super) fn set_hkcu_empty_reg_none(subkey: &str, value_name: &str) -> Result<(), String> {
    unsafe {
        let mut hkey = HKEY::default();
        let wsub = to_wide(subkey);
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wsub.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
        .ok()
        .map_err(|e| format!("RegCreateKeyExW({subkey}) failed: {e}"))?;
        let wname = to_wide(value_name);
        let res = RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), 0, REG_BINARY, Some(&[]))
            .ok()
            .map_err(|e| format!("RegSetValueExW({subkey}) failed: {e}"));
        let _ = RegCloseKey(hkey);
        res
    }
}

pub(super) fn read_reg_sz(root: HKEY, subkey: &str, value_name: Option<&str>) -> Option<String> {
    unsafe {
        let mut hkey = HKEY::default();
        let wsub = to_wide(subkey);
        if RegOpenKeyExW(root, PCWSTR(wsub.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }
        let wname = value_name.map(to_wide);
        let name_ptr = wname
            .as_ref()
            .map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr()));
        let mut ty = REG_VALUE_TYPE::default();
        let mut len = 0u32;
        let ok = RegQueryValueExW(hkey, name_ptr, None, Some(&mut ty), None, Some(&mut len)).is_ok();
        if !ok || !(2..=4096).contains(&len) || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
            let _ = RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; (len as usize / 2) + 1];
        let mut actual = (buf.len() * 2) as u32;
        let res = RegQueryValueExW(
            hkey,
            name_ptr,
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut actual),
        );
        let _ = RegCloseKey(hkey);
        if res.is_err() {
            return None;
        }
        let u16_len = (actual as usize / 2).min(buf.len());
        let nul_pos = buf[..u16_len].iter().position(|&c| c == 0).unwrap_or(u16_len);
        let s = String::from_utf16_lossy(&buf[..nul_pos]).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

pub(super) fn is_extension_unowned(ext: &str) -> bool {
    let uc_key = format!(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoice"
    );
    if let Some(prog_id) = read_reg_sz(HKEY_CURRENT_USER, &uc_key, Some("ProgId")) {
        if !prog_id.eq_ignore_ascii_case("LARP.VpnProfile") {
            return false;
        }
    }
    if let Some(hkcr_prog_id) = read_reg_sz(HKEY_CLASSES_ROOT, ext, None) {
        if !hkcr_prog_id.eq_ignore_ascii_case("LARP.VpnProfile") {
            return false;
        }
    }
    true
}

/// Registers per-user File Explorer handlers (HKCU, zero UAC): defaults `.ovpn`/`.wg` and unowned `.conf`, plus "Import into LARP" / OpenWith.
pub fn register_file_associations(claim_ovpn_wg: bool, claim_conf_default: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let exe_str = exe.to_string_lossy().into_owned();
    let open_cmd = format!("\"{exe_str}\" \"%1\"");

    set_hkcu_sz(r"Software\Classes\LARP.VpnProfile", None, "LARP VPN Configuration")?;
    set_hkcu_sz(
        r"Software\Classes\LARP.VpnProfile\DefaultIcon",
        None,
        &format!("\"{exe_str}\",0"),
    )?;
    set_hkcu_sz(
        r"Software\Classes\LARP.VpnProfile\shell\open",
        None,
        "Import into LARP",
    )?;
    set_hkcu_sz(
        r"Software\Classes\LARP.VpnProfile\shell\open\command",
        None,
        &open_cmd,
    )?;

    for ext in [".ovpn", ".wg"] {
        if claim_ovpn_wg {
            set_hkcu_sz(&format!(r"Software\Classes\{ext}"), None, "LARP.VpnProfile")?;
        }
        set_hkcu_empty_reg_none(
            &format!(r"Software\Classes\{ext}\OpenWithProgids"),
            "LARP.VpnProfile",
        )?;
    }

    set_hkcu_empty_reg_none(
        r"Software\Classes\.conf\OpenWithProgids",
        "LARP.VpnProfile",
    )?;
    if claim_conf_default || is_extension_unowned(".conf") {
        set_hkcu_sz(r"Software\Classes\.conf", None, "LARP.VpnProfile")?;
    }
    set_hkcu_sz(
        r"Software\Classes\SystemFileAssociations\.conf\shell\ImportToLARP",
        None,
        "Import into LARP",
    )?;
    set_hkcu_sz(
        r"Software\Classes\SystemFileAssociations\.conf\shell\ImportToLARP",
        Some("Icon"),
        &format!("\"{exe_str}\",0"),
    )?;
    set_hkcu_sz(
        r"Software\Classes\SystemFileAssociations\.conf\shell\ImportToLARP\command",
        None,
        &open_cmd,
    )?;

    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
    }
    Ok(())
}

pub fn unregister_file_associations() {
    unsafe {
        for sub in [
            r"Software\Classes\LARP.VpnProfile",
            r"Software\Classes\SystemFileAssociations\.conf\shell\ImportToLARP",
        ] {
            let w = to_wide(sub);
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(w.as_ptr()));
        }
        for ext in [".ovpn", ".wg", ".conf"] {
            let ext_key = format!(r"Software\Classes\{ext}");
            if read_reg_sz(HKEY_CURRENT_USER, &ext_key, None)
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("LARP.VpnProfile"))
            {
                let wext = to_wide(&ext_key);
                let mut hkey = HKEY::default();
                if RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(wext.as_ptr()),
                    0,
                    KEY_SET_VALUE,
                    &mut hkey,
                )
                .is_ok()
                {
                    let _ = RegDeleteValueW(hkey, PCWSTR::null());
                    let _ = RegCloseKey(hkey);
                }
            }
            let ow = to_wide(&format!(r"Software\Classes\{ext}\OpenWithProgids"));
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(ow.as_ptr()), 0, KEY_SET_VALUE, &mut hkey)
                .is_ok()
            {
                let wp = to_wide("LARP.VpnProfile");
                let _ = RegDeleteValueW(hkey, PCWSTR(wp.as_ptr()));
                let _ = RegCloseKey(hkey);
            }
        }
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
    }
}

pub fn are_file_associations_registered() -> bool {
    unsafe {
        let mut hkey = HKEY::default();
        let wsub = to_wide(r"Software\Classes\LARP.VpnProfile\shell\open\command");
        let ok = RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(wsub.as_ptr()), 0, KEY_READ, &mut hkey)
            .is_ok();
        if ok {
            let _ = RegCloseKey(hkey);
        }
        ok
    }
}

pub(super) fn forward_paths_to_running_larp(paths: &[PathBuf]) -> bool {
    let payload = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let wide = to_wide(&payload);
    unsafe {
        let class_name = to_wide("LarpTrayWindowClass");
        let Ok(existing) = FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) else {
            return false;
        };
        if existing.0.is_null() {
            return false;
        }
        let cds = COPYDATASTRUCT {
            dwData: COPYDATA_STAGED_FILES_MAGIC,
            cbData: (wide.len() * std::mem::size_of::<u16>()) as u32,
            lpData: wide.as_ptr() as *mut core::ffi::c_void,
        };
        let _ = SendMessageW(
            existing,
            WM_COPYDATA,
            WPARAM(0),
            LPARAM(&cds as *const COPYDATASTRUCT as isize),
        );
        true
    }
}

