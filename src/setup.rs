use crate::adaptive::restore_system_pac;
use crate::config::{
    amneziawg_exe_path, app_data_dir, local_timestamp, openvpn_exe_path,
    remove_openvpn_gui_autorun, set_autostart, to_wide, warp_cli_path, wireguard_dll_path,
    wireguard_exe_path, wintun_dll_path, WarpBackendStatus, APP_VERSION, PROGRAMDATA_DIR,
    PROGRAMDATA_SVC_EXE, PROGRAMDATA_SINGBOX_EXE, PROGRAMDATA_WG_DLL, PROGRAMDATA_WINTUN_DLL,
    SVC_AMNEZIAWG_MANAGER, SVC_CF_WARP, SVC_KILLSWITCH, SVC_MASQUE_WARP, SVC_NATIVE_WARP,
    SVC_NATIVE_WARP_SEC, SVC_OPENVPN_INTERACTIVE, SVC_OPENVPN_LEGACY, SVC_SINGBOX,
};
use crate::killswitch::{
    killswitch_state_path, run_killswitch_service, serialize_killswitch_state, KillSwitchRules,
};
use crate::masque::run_masque_service;
use crate::ovpn_svc::{is_valid_tunnel_name, run_ovpn_service};
use crate::singbox::{run_singbox_service, singbox_userdir_path};
use crate::rules::{adaptive_rules_path, AdaptiveConfig};
use crate::pool::{
    load_vpn_pool_from, resolve_endpoint_addrs, save_vpn_pool_to, vpn_pool_path, TunnelEngine,
    VpnServer,
};
use crate::scm::{
    create_or_update_demand_service, delete_service_if_exists, get_service_sddl,
    grant_user_service_control_sddl, query_state, set_service_demand_start, set_service_sddl,
    start_service_and_wait, stop_service_and_wait, SvcState,
};
use crate::warp_native::{
    current_native_warp_endpoint, is_native_warp_provisioned, load_warp_account,
    provision_native_warp, rank_warp_endpoints, select_diverse_warp_candidates,
    set_native_warp_endpoint, warp_wg_conf_path,
};
use crate::wgnt::run_wg_service;
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Write};
use std::os::windows::fs::MetadataExt;
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, LocalFree, HANDLE, HLOCAL, HMODULE, HWND, LPARAM, WPARAM,
};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_DISABLE_REDIRECTS,
    WINHTTP_FLAG_SECURE, WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_LOCATION, WINHTTP_QUERY_STATUS_CODE,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
    SERVICE_START, SERVICE_STOP,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetExitCodeProcess, OpenProcessToken};
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_ALLOWMULTISELECT, OFN_DONTADDTORECENT, OFN_EXPLORER,
    OFN_FILEMUSTEXIST, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::Win32::UI::Shell::{
    SHChangeNotify, ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS,
    SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, MessageBoxW, PostMessageW, RegisterWindowMessageW, SendMessageW,
    MB_ICONINFORMATION, MB_OK, SW_HIDE, SW_SHOWNORMAL, WM_COPYDATA,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WARP_SDDL_BACKUP: &str = "cloudflarewarp-sddl.bak";
const WARP_GUI_RUN_BACKUP: &str = "warp-gui-run.bak";
pub const COPYDATA_STAGED_FILES_MAGIC: usize = 0x4C41_5250; // "LARP"

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTunnelConfig {
    pub id: String,
    pub label: String,
    pub country: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub proto_tcp: bool,
    pub engine: TunnelEngine,
    pub sanitized_text: String,
}

#[derive(Clone, Debug)]
pub enum CliStartupAction {
    Exit(i32),
    OpenManagerWithFiles(Vec<PathBuf>),
}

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

pub fn extract_endpoint_host_port(endpoint: &str) -> Result<(String, u16), String> {
    let ep = endpoint.trim();
    if ep.is_empty() {
        return Err("Missing Peer Endpoint".to_string());
    }
    if let Some(rest) = ep.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once(']') else {
            return Err(format!("Invalid IPv6 Endpoint: {ep}"));
        };
        let Some(port_s) = port_part.strip_prefix(':') else {
            return Err(format!("Invalid IPv6 Endpoint port: {ep}"));
        };
        let port = port_s
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("Invalid IPv6 Endpoint port: {ep}"))?;
        if host.is_empty() {
            return Err(format!("Invalid IPv6 Endpoint: {ep}"));
        }
        return Ok((host.to_string(), port));
    }
    let Some((host, port_s)) = ep.rsplit_once(':') else {
        return Err(format!("Endpoint missing :port: {ep}"));
    };
    let port = port_s
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("Invalid Endpoint: {ep}"))?;
    if host.is_empty() {
        return Err(format!("Invalid Endpoint: {ep}"));
    }
    Ok((host.to_string(), port))
}

#[cfg(test)]
pub fn extract_endpoint_host(endpoint: &str) -> Result<String, String> {
    extract_endpoint_host_port(endpoint).map(|(h, _)| h)
}

pub fn infer_country_code(text: &str) -> String {
    const ISO_CODES: &[&str] = &[
        "AD", "AE", "AL", "AR", "AT", "AU", "BA", "BE", "BG", "BR", "CA", "CH", "CL", "CO", "CR",
        "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GB", "GE", "GR", "HK", "HR", "HU", "ID",
        "IE", "IL", "IN", "IS", "IT", "JP", "KR", "LT", "LU", "LV", "MD", "MK", "MX", "MY", "NL",
        "NO", "NZ", "PE", "PH", "PL", "PT", "RO", "RS", "SE", "SG", "SI", "SK", "TH", "TR", "TW",
        "UA", "UK", "US", "VN", "ZA",
    ];

    for token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.len() == 2 && token.chars().all(|c| c.is_ascii_alphabetic()) {
            let up = token.to_ascii_uppercase();
            if ISO_CODES.binary_search(&up.as_str()).is_ok() {
                return if up == "UK" { "GB".to_string() } else { up };
            }
        }
    }

    let low = text.to_ascii_lowercase();
    for (name, code) in [
        ("singapore", "SG"),
        ("japan", "JP"),
        ("tokyo", "JP"),
        ("netherlands", "NL"),
        ("amsterdam", "NL"),
        ("switzerland", "CH"),
        ("zurich", "CH"),
        ("united states", "US"),
        ("germany", "DE"),
        ("frankfurt", "DE"),
        ("france", "FR"),
        ("united kingdom", "GB"),
        ("london", "GB"),
        ("canada", "CA"),
        ("india", "IN"),
        ("mumbai", "IN"),
        ("sweden", "SE"),
        ("norway", "NO"),
        ("finland", "FI"),
        ("romania", "RO"),
        ("poland", "PL"),
        ("hong kong", "HK"),
        ("taiwan", "TW"),
        ("korea", "KR"),
        ("australia", "AU"),
        ("brazil", "BR"),
    ] {
        if low.contains(name) {
            return code.to_string();
        }
    }
    "VPN".to_string()
}

pub fn make_safe_id(stem: &str) -> String {
    let lower = stem.to_ascii_lowercase();
    let mut trimmed = lower.as_str();
    for prefix in [
        "protonvpn-",
        "protonvpn_",
        "proton-",
        "proton_",
        "wireguard-",
        "amneziawg-",
        "openvpn-",
        "wg-",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            if rest.chars().any(|c| c.is_ascii_alphanumeric()) {
                trimmed = rest;
                break;
            }
        }
    }
    let mut id: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(24)
        .collect();
    if id.is_empty() {
        id = "node".to_string();
    }
    id
}

fn strip_inline_comment(val: &str) -> &str {
    for (idx, ch) in val.char_indices() {
        if (ch == '#' || ch == ';') && idx > 0 {
            let prev = val[..idx].chars().next_back().unwrap_or(' ');
            if prev.is_whitespace() {
                return val[..idx].trim();
            }
        }
    }
    val.trim()
}

fn is_amneziawg_key(lower_key: &str) -> bool {
    matches!(
        lower_key,
        "jc" | "jmin"
            | "jmax"
            | "s1"
            | "s2"
            | "s3"
            | "s4"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "i1"
            | "i2"
            | "i3"
            | "i4"
            | "i5"
    )
}

fn is_safe_interface_key(lower_key: &str) -> bool {
    matches!(
        lower_key,
        "privatekey" | "address" | "dns" | "mtu" | "table" | "listenport"
    ) || is_amneziawg_key(lower_key)
}

fn is_safe_peer_key(lower_key: &str) -> bool {
    matches!(
        lower_key,
        "publickey" | "presharedkey" | "allowedips" | "endpoint" | "persistentkeepalive"
    )
}

/// Parses and security-sanitizes a WireGuard / AmneziaWG `.conf` / `.wg` file before privileged install.
pub fn sanitize_wireguard_conf(
    raw: &str,
    file_stem: &str,
    force_mtu_1280: bool,
) -> Result<ParsedTunnelConfig, String> {
    if raw.len() > 65_536 {
        return Err("Config file exceeds 64 KiB security limit".to_string());
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut sec = Section::None;
    let mut iface_lines: Vec<(String, String)> = Vec::new();
    let mut peer_lines: Vec<(String, String)> = Vec::new();
    let mut has_private_key = false;
    let mut has_mtu = false;
    let mut has_public_key = false;
    let mut endpoint_raw = String::new();
    let mut engine = TunnelEngine::WireGuard;
    let mut iface_comment_hint: Option<String> = None;
    let mut peer_comment_hint: Option<String> = None;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.bytes().any(|b| b < 0x20 && b != b'\t') {
            return Err("Config contains disallowed control characters".to_string());
        }
        if let Some(comment) = trimmed.strip_prefix('#').or_else(|| trimmed.strip_prefix(';')) {
            let c = comment.trim();
            let low = c.to_ascii_lowercase();
            let is_meta = c.is_empty()
                || c.contains('=')
                || low.starts_with("key for")
                || low.starts_with("created")
                || low.starts_with("bouncing")
                || low.starts_with("netshield")
                || low.starts_with("moderate nat")
                || low.starts_with("nat-pmp")
                || low.starts_with("vpn accelerator");
            if !is_meta {
                if sec == Section::Peer && peer_comment_hint.is_none() {
                    peer_comment_hint = Some(c.to_string());
                } else if sec != Section::Peer && iface_comment_hint.is_none() {
                    iface_comment_hint = Some(c.to_string());
                }
            }
            continue;
        }

        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            match trimmed.to_ascii_lowercase().as_str() {
                "[interface]" => sec = Section::Interface,
                "[peer]" => {
                    if !peer_lines.is_empty() {
                        return Err("Multiple [Peer] sections are not supported".to_string());
                    }
                    sec = Section::Peer;
                }
                other => {
                    return Err(format!("Unsupported section {other}"));
                }
            }
            continue;
        }

        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(format!("Malformed line in config: {trimmed}"));
        };
        let key = k.trim();
        let val = strip_inline_comment(v);
        let lower = key.to_ascii_lowercase();

        if matches!(lower.as_str(), "preup" | "postup" | "predown" | "postdown") {
            return Err(format!(
                "Security check blocked command directive '{key}' (PreUp/PostUp/PreDown/PostDown are disallowed)"
            ));
        }

        match sec {
            Section::Interface => {
                if lower == "saveconfig" {
                    // Official WireGuard export metadata; headless tunnel services ignore/strip it cleanly
                    continue;
                }
                if !is_safe_interface_key(&lower) {
                    return Err(format!("Disallowed [Interface] directive '{key}'"));
                }
                if is_amneziawg_key(&lower) {
                    engine = TunnelEngine::AmneziaWg;
                }
                if lower == "privatekey" && !val.is_empty() {
                    has_private_key = true;
                }
                if lower == "mtu" {
                    has_mtu = true;
                }
                iface_lines.push((key.to_string(), val.to_string()));
            }
            Section::Peer => {
                if !is_safe_peer_key(&lower) {
                    return Err(format!("Disallowed [Peer] directive '{key}'"));
                }
                if lower == "publickey" && !val.is_empty() {
                    has_public_key = true;
                }
                if lower == "endpoint" {
                    if val.chars().any(char::is_whitespace) {
                        return Err(format!("Endpoint cannot contain whitespace: {val}"));
                    }
                    endpoint_raw = val.to_string();
                }
                peer_lines.push((key.to_string(), val.to_string()));
            }
            Section::None => {
                return Err(format!("Key '{key}' appeared before [Interface]"));
            }
        }
    }

    if !has_private_key {
        return Err("Config missing [Interface] PrivateKey".to_string());
    }
    if !has_public_key {
        return Err("Config missing [Peer] PublicKey".to_string());
    }
    let (endpoint_host, endpoint_port) = extract_endpoint_host_port(&endpoint_raw)?;

    let mut out = String::from("[Interface]\n");
    for (k, v) in &iface_lines {
        out.push_str(&format!("{k} = {v}\n"));
    }
    if force_mtu_1280 && !has_mtu {
        out.push_str("MTU = 1280\n");
    }
    out.push_str("\n[Peer]\n");
    for (k, v) in &peer_lines {
        out.push_str(&format!("{k} = {v}\n"));
    }

    let comment_hint = peer_comment_hint.or(iface_comment_hint);
    let label = comment_hint
        .as_deref()
        .filter(|s| s.len() <= 48)
        .unwrap_or(file_stem)
        .replace('|', " ");
    let country = infer_country_code(&format!("{file_stem} {label}"));
    let id = make_safe_id(file_stem);

    Ok(ParsedTunnelConfig {
        id,
        label,
        country,
        endpoint_host,
        endpoint_port,
        proto_tcp: false,
        engine,
        sanitized_text: out,
    })
}

fn is_disallowed_ovpn_directive(key: &str) -> bool {
    matches!(
        key,
        "script-security"
            | "up"
            | "down"
            | "route-up"
            | "route-pre-down"
            | "ipchange"
            | "tls-verify"
            | "plugin"
            | "client-connect"
            | "client-disconnect"
            | "learn-address"
            | "auth-user-pass-verify"
            | "management"
            | "management-client"
            | "cd"
            | "chroot"
            | "log"
            | "log-append"
            | "writepid"
            | "tmp-dir"
            | "crl-verify"
            | "askpass"
            | "http-proxy-user-pass"
            | "pass"
            | "daemon"
            | "inetd"
    )
}

fn is_inline_ovpn_tag(tag: &str) -> bool {
    matches!(
        tag,
        "ca" | "cert"
            | "key"
            | "tls-auth"
            | "tls-crypt"
            | "tls-crypt-v2"
            | "extra-certs"
            | "secret"
    )
}

pub fn ovpn_needs_auth(raw: &str) -> bool {
    let mut in_block = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with("</") {
            in_block = false;
            continue;
        }
        if t.starts_with('<') {
            in_block = true;
            continue;
        }
        if !in_block && t.split_whitespace().next().is_some_and(|w| w.eq_ignore_ascii_case("auth-user-pass")) {
            return true;
        }
    }
    false
}

/// Parses and strictly sanitizes an OpenVPN `.ovpn` profile before privileged service installation.
pub fn sanitize_openvpn_conf(
    raw: &str,
    file_stem: &str,
    auth_file_path: Option<&str>,
) -> Result<(ParsedTunnelConfig, bool), String> {
    if raw.len() > 65_536 {
        return Err("Config file exceeds 64 KiB security limit".to_string());
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut active_block: Option<String> = None;
    let mut has_client = false;
    let mut has_block_outside_dns = false;
    let mut proto_tcp = false;
    let mut first_remote_host: Option<String> = None;
    let mut first_remote_port: Option<u16> = None;
    let mut needs_auth = false;
    let mut auth_written = false;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.bytes().any(|b| b < 0x20 && b != b'\t') {
            return Err("OpenVPN config contains disallowed control characters".to_string());
        }
        if trimmed.is_empty() {
            if active_block.is_some() {
                out_lines.push(String::new());
            }
            continue;
        }

        if let Some(ref cur_tag) = active_block {
            if trimmed.starts_with("</") && trimmed.ends_with('>') {
                let close_tag = trimmed[2..trimmed.len() - 1].trim().to_ascii_lowercase();
                if &close_tag != cur_tag {
                    return Err(format!("Mismatched closing tag </{close_tag}> in .ovpn"));
                }
                out_lines.push(format!("</{close_tag}>"));
                active_block = None;
            } else {
                out_lines.push(trimmed.to_string());
            }
            continue;
        }

        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        if trimmed.starts_with('<') && trimmed.ends_with('>') && !trimmed.starts_with("</") {
            let tag = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            if !is_inline_ovpn_tag(&tag) {
                return Err(format!("Unsupported inline block <{tag}> in .ovpn"));
            }
            active_block = Some(tag.clone());
            out_lines.push(format!("<{tag}>"));
            continue;
        }

        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let Some(&key_raw) = parts.first() else {
            continue;
        };
        let key = key_raw.to_ascii_lowercase();

        if is_disallowed_ovpn_directive(&key) {
            return Err(format!(
                "Security check blocked OpenVPN directive '{key_raw}'"
            ));
        }

        if matches!(
            key.as_str(),
            "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "pkcs12" | "secret"
        ) && parts.len() >= 2
        {
            return Err(format!(
                "External file path in '{key_raw}' is disallowed; export a self-contained inline .ovpn"
            ));
        }

        match key.as_str() {
            "status" | "status-version" => continue,
            "client" => has_client = true,
            "block-outside-dns" => has_block_outside_dns = true,
            "proto" => {
                if let Some(p) = parts.get(1) {
                    if p.to_ascii_lowercase().starts_with("tcp") {
                        proto_tcp = true;
                    }
                }
            }
            "remote" => {
                if let Some(&host) = parts.get(1) {
                    if first_remote_host.is_none() {
                        first_remote_host = Some(host.to_string());
                        first_remote_port = parts.get(2).and_then(|s| s.parse::<u16>().ok());
                        if let Some(rp) = parts.get(3) {
                            if rp.to_ascii_lowercase().starts_with("tcp") {
                                proto_tcp = true;
                            }
                        }
                    }
                }
            }
            "auth-user-pass" => {
                needs_auth = true;
                if let Some(ap) = auth_file_path {
                    let escaped = ap.replace('\\', "\\\\");
                    out_lines.push(format!("auth-user-pass \"{escaped}\""));
                    auth_written = true;
                } else {
                    out_lines.push("auth-user-pass".to_string());
                }
                continue;
            }
            _ => {}
        }
        out_lines.push(trimmed.to_string());
    }

    if active_block.is_some() {
        return Err("Unclosed inline certificate/key block in .ovpn".to_string());
    }
    let Some(endpoint_host) = first_remote_host else {
        return Err("OpenVPN config missing 'remote <host>'".to_string());
    };
    if !has_client {
        return Err("OpenVPN config must be a client profile ('client')".to_string());
    }
    if needs_auth && auth_file_path.is_some() && !auth_written {
        let escaped = auth_file_path.unwrap().replace('\\', "\\\\");
        out_lines.push(format!("auth-user-pass \"{escaped}\""));
    }
    if !has_block_outside_dns {
        out_lines.push("block-outside-dns".to_string());
    }

    let endpoint_port = first_remote_port.unwrap_or(if proto_tcp { 443 } else { 1194 });
    let clean_label = file_stem
        .trim_end_matches(".udp")
        .trim_end_matches(".tcp")
        .trim_end_matches(".protonvpn")
        .replace(['_', '|'], " ");
    let label = if clean_label.trim().is_empty() {
        file_stem.to_string()
    } else {
        clean_label.chars().take(48).collect()
    };
    let country = infer_country_code(&format!("{file_stem} {label}"));
    let id = make_safe_id(file_stem);

    Ok((
        ParsedTunnelConfig {
            id,
            label,
            country,
            endpoint_host,
            endpoint_port,
            proto_tcp,
            engine: TunnelEngine::OpenVpn,
            sanitized_text: out_lines.join("\n") + "\n",
        },
        needs_auth,
    ))
}

/// Validates a relative path inside a `.zip` archive to block Zip-Slip traversal and absolute paths.
pub fn is_safe_zip_relative_path(entry: &str) -> bool {
    let t = entry.trim();
    if t.is_empty() || t.starts_with('/') || t.starts_with('\\') || t.contains(':') {
        return false;
    }
    !t.split(['/', '\\']).any(|seg| seg == ".." || seg == ".")
}

/// Validates a VPN profile path inside a `.zip` archive (`.conf`, `.wg`, or `.ovpn`).
pub fn is_safe_zip_entry_name(entry: &str) -> bool {
    if !is_safe_zip_relative_path(entry) {
        return false;
    }
    let low = entry.trim().to_ascii_lowercase();
    low.ends_with(".conf") || low.ends_with(".wg") || low.ends_with(".ovpn")
}

/// Finds the single safe `sing-box.exe` entry in a `tar -tf` listing of the official archive.
pub fn find_singbox_exe_entry(tar_listing: &str) -> Option<String> {
    tar_listing
        .lines()
        .map(str::trim)
        .find(|entry| {
            is_safe_zip_relative_path(entry)
                && entry
                    .rsplit(['/', '\\'])
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("sing-box.exe"))
        })
        .map(str::to_string)
}

struct TempExtractDir(PathBuf);
impl Drop for TempExtractDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn extract_zip_vpn_configs(zip_path: &Path) -> Result<(Vec<PathBuf>, TempExtractDir), String> {
    let meta = fs::metadata(zip_path)
        .map_err(|e| format!("Failed reading zip {}: {e}", zip_path.display()))?;
    if meta.len() > 4 * 1024 * 1024 {
        return Err(format!("Archive {} exceeds 4 MiB limit", zip_path.display()));
    }

    let tar_exe = Path::new(r"C:\Windows\System32\tar.exe");
    let list_out = run_hidden(tar_exe, &["-tf", &zip_path.to_string_lossy()])?;
    let safe_entries: Vec<String> = list_out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.ends_with('/') && !l.ends_with('\\'))
        .map(|l| {
            if !is_safe_zip_entry_name(l) && (l.ends_with(".conf") || l.ends_with(".ovpn") || l.ends_with(".wg")) {
                Err(format!("Unsafe zip entry path blocked: {l}"))
            } else {
                Ok(l.to_string())
            }
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|l| is_safe_zip_entry_name(l))
        .take(64)
        .collect();

    if safe_entries.is_empty() {
        return Err(format!(
            "No .conf, .wg, or .ovpn profiles found inside {}",
            zip_path.display()
        ));
    }

    static ZIP_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let seq = ZIP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!("larp_zip_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("Failed creating temp extract dir: {e}"))?;
    let guard = TempExtractDir(tmp_dir.clone());

    let mut args = vec![
        "-xf".to_string(),
        zip_path.to_string_lossy().into_owned(),
        "-C".to_string(),
        tmp_dir.to_string_lossy().into_owned(),
    ];
    args.extend(safe_entries.iter().cloned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_hidden(tar_exe, &arg_refs)?;

    let mut extracted = Vec::new();
    for rel in &safe_entries {
        let p = tmp_dir.join(rel.replace('/', "\\"));
        if p.is_file() {
            extracted.push(p);
        }
    }
    Ok((extracted, guard))
}

/// Checks whether any staged `.ovpn` (direct or inside a `.zip`) uses `auth-user-pass`.
pub fn staged_files_need_ovpn_auth(paths: &[PathBuf]) -> bool {
    for p in paths {
        let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if ext.eq_ignore_ascii_case("ovpn") {
            if let Ok(raw) = fs::read_to_string(p) {
                if ovpn_needs_auth(&raw) {
                    return true;
                }
            }
        } else if ext.eq_ignore_ascii_case("zip") {
            if let Ok((extracted, _guard)) = extract_zip_vpn_configs(p) {
                for ep in extracted {
                    if ep
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("ovpn"))
                    {
                        if let Ok(raw) = fs::read_to_string(&ep) {
                            if ovpn_needs_auth(&raw) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

/// Inspects staged `.conf`, `.wg`, `.ovpn`, and `.zip` entries to report `(needs_wireguard_or_awg, needs_openvpn)`.
pub fn staged_files_engine_requirements(paths: &[PathBuf]) -> (bool, bool) {
    let mut needs_wg = false;
    let mut needs_ovpn = false;
    for p in paths {
        let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if ext.eq_ignore_ascii_case("conf") || ext.eq_ignore_ascii_case("wg") {
            needs_wg = true;
        } else if ext.eq_ignore_ascii_case("ovpn") {
            needs_ovpn = true;
        } else if ext.eq_ignore_ascii_case("zip") {
            if let Ok((extracted, _guard)) = extract_zip_vpn_configs(p) {
                for ep in extracted {
                    if let Some(ee) = ep.extension().and_then(|e| e.to_str()) {
                        if ee.eq_ignore_ascii_case("ovpn") {
                            needs_ovpn = true;
                        } else if ee.eq_ignore_ascii_case("conf") || ee.eq_ignore_ascii_case("wg") {
                            needs_wg = true;
                        }
                    }
                }
            }
        }
    }
    (needs_wg, needs_ovpn)
}

/// Quickly checks whether a file opened from Explorer is a valid VPN profile (prevents hijacking non-VPN .conf files).
pub fn is_valid_vpn_profile_file(path: &Path) -> Result<bool, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "zip" {
        return Ok(true);
    }
    let meta = fs::metadata(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if meta.len() > 65_536 {
        return Ok(false);
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    match ext.as_str() {
        "ovpn" => Ok(raw.contains("remote ") && raw.contains("client")),
        "conf" | "wg" => {
            let low = raw.to_ascii_lowercase();
            Ok(low.contains("[interface]") && low.contains("[peer]"))
        }
        _ => Ok(false),
    }
}

/// Parses a Win32 `GetOpenFileNameW` UTF-16 result buffer (single file OR folder + NUL-separated names).
pub fn parse_open_filename_buffer(buf: &[u16]) -> Vec<PathBuf> {
    let mut parts = Vec::new();
    let mut start = 0;
    while start < buf.len() {
        let Some(rel_end) = buf[start..].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let s = String::from_utf16_lossy(&buf[start..start + rel_end]);
        parts.push(s);
        start += rel_end + 1;
    }

    if parts.is_empty() {
        Vec::new()
    } else if parts.len() == 1 {
        vec![PathBuf::from(&parts[0])]
    } else {
        let dir = Path::new(&parts[0]);
        parts[1..].iter().map(|name| dir.join(name)).collect()
    }
}

pub fn pick_conf_files(hwnd: HWND) -> Vec<PathBuf> {
    let filter: Vec<u16> =
        "VPN Configs (*.conf;*.wg;*.ovpn;*.zip)\0*.conf;*.wg;*.ovpn;*.zip\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
    let title = to_wide("Select WireGuard, OpenVPN, AmneziaWG, or ZIP Config(s)");
    let mut file_buf = vec![0u16; 16384];

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_ALLOWMULTISELECT
            | OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_DONTADDTORECENT,
        ..Default::default()
    };

    unsafe {
        if GetOpenFileNameW(&mut ofn).as_bool() {
            parse_open_filename_buffer(&file_buf)
        } else {
            Vec::new()
        }
    }
}

pub fn pick_single_open_file(hwnd: HWND, title: &str, filter_pairs: &str) -> Option<PathBuf> {
    let filter: Vec<u16> = filter_pairs.encode_utf16().collect();
    let wtitle = to_wide(title);
    let mut file_buf = vec![0u16; 4096];
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(wtitle.as_ptr()),
        Flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_DONTADDTORECENT,
        ..Default::default()
    };
    unsafe {
        GetOpenFileNameW(&mut ofn)
            .as_bool()
            .then(|| parse_open_filename_buffer(&file_buf).into_iter().next())
            .flatten()
    }
}

pub fn pick_single_save_file(
    hwnd: HWND,
    title: &str,
    filter_pairs: &str,
    default_ext: &str,
    default_name: &str,
) -> Option<PathBuf> {
    let filter: Vec<u16> = filter_pairs.encode_utf16().collect();
    let wtitle = to_wide(title);
    let wext = to_wide(default_ext);
    let mut file_buf = vec![0u16; 4096];
    for (dst, src) in file_buf.iter_mut().zip(default_name.encode_utf16()) {
        *dst = src;
    }
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(wtitle.as_ptr()),
        lpstrDefExt: PCWSTR(wext.as_ptr()),
        Flags: OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_DONTADDTORECENT,
        ..Default::default()
    };
    unsafe {
        GetSaveFileNameW(&mut ofn)
            .as_bool()
            .then(|| parse_open_filename_buffer(&file_buf).into_iter().next())
            .flatten()
    }
}

/// Quotes an argument accurately per Win32 CommandLineToArgvW backslash/quote rules.
pub fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            backslashes = 0;
            out.push('"');
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn open_url(hwnd: HWND, url: &str) {
    let op = to_wide("open");
    let target = to_wide(url);
    unsafe {
        let _ = ShellExecuteW(
            hwnd,
            PCWSTR(op.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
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

fn can_control_service_without_admin(svc_name: &str) -> bool {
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

pub fn warp_backend_status() -> WarpBackendStatus {
    if is_native_warp_provisioned()
        && wireguard_dll_path().is_some()
        && query_state(SVC_NATIVE_WARP) != SvcState::Missing
    {
        return if can_control_service_without_admin(SVC_NATIVE_WARP) {
            WarpBackendStatus::Ready
        } else {
            WarpBackendStatus::Locked
        };
    }
    if warp_cli_path().is_some() && query_state(SVC_CF_WARP) != SvcState::Missing {
        return if can_control_service_without_admin(SVC_CF_WARP) {
            WarpBackendStatus::Ready
        } else {
            WarpBackendStatus::Locked
        };
    }
    WarpBackendStatus::NotInstalled
}

pub fn has_flag(flag: &str) -> bool {
    std::env::args().skip(1).any(|a| a == flag)
}

pub fn launch_elevated_self(hwnd: HWND, args: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let op = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = to_wide(args);
    unsafe {
        let h = ShellExecuteW(
            hwnd,
            PCWSTR(op.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR::null(),
            SW_HIDE,
        );
        if (h.0 as isize) <= 32 {
            Err(format!("UAC elevation cancelled or failed (code {:?})", h.0))
        } else {
            Ok(())
        }
    }
}

pub(crate) struct SetupProcess(HANDLE);

impl SetupProcess {
    pub(crate) fn exit_code(&self) -> Result<Option<u32>, String> {
        let mut status = 0;
        unsafe { GetExitCodeProcess(self.0, &mut status) }.map_err(|error| error.to_string())?;
        Ok((status != 259).then_some(status))
    }
}

impl Drop for SetupProcess {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

pub(crate) fn launch_tracked_setup(hwnd: HWND, args: &str) -> Result<SetupProcess, String> {
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let file = to_wide(&exe.to_string_lossy());
    let verb = to_wide("runas");
    let parameters = to_wide(args);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut info) }.map_err(|error| error.to_string())?;
    if info.hProcess.is_invalid() {
        return Err("Windows did not return a setup process handle".to_string());
    }
    Ok(SetupProcess(info.hProcess))
}

fn run_hidden(program: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed launching {}: {e}", program.display()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format!(
            "{} exited {}: {}{}",
            program.display(),
            out.status,
            stderr.trim(),
            stdout.trim()
        ))
    }
}

fn ensure_locked_programdata_dir() -> Result<PathBuf, String> {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating {}: {e}", dir.display()))?;
    let meta = fs::symlink_metadata(&dir).map_err(|e| format!("Could not inspect {}: {e}", dir.display()))?;
    if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
        return Err("LARP service data must be a real local directory".to_string());
    }
    // Localized-safe SIDs: *S-1-5-18 (SYSTEM), *S-1-5-32-544 (Administrators)
    let _ = run_hidden(
        Path::new("icacls.exe"),
        &[
            PROGRAMDATA_DIR,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ],
    )?;
    Ok(dir)
}

pub(crate) fn replace_protected_file(dst: &Path, bytes: &[u8]) -> Result<(), String> {
    if fs::symlink_metadata(dst).is_ok_and(|meta| meta.file_attributes() & 0x400 != 0) {
        return Err(format!("Refusing to replace a reparse point at {}", dst.display()));
    }
    let tmp = dst.with_extension(format!("{}.staged", std::process::id()));
    let mut file = fs::OpenOptions::new().create_new(true).write(true).open(&tmp)
        .map_err(|error| format!("Could not stage {}: {error}", dst.display()))?;
    let write = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = write.and_then(|()| fs::rename(&tmp, dst)) {
        let _ = fs::remove_file(tmp);
        return Err(format!("Could not replace {}: {error}", dst.display()));
    }
    Ok(())
}

fn sync_file_atomically(src: &Path, dst: &Path) -> Result<(), String> {
    if src == dst { return Ok(()); }
    let bytes = fs::read(src).map_err(|error| format!("Could not read {}: {error}", src.display()))?;
    if fs::symlink_metadata(dst).is_ok_and(|meta| meta.file_attributes() & 0x400 != 0) {
        return Err(format!("Refusing to update a reparse point at {}", dst.display()));
    }
    if fs::read(dst).is_ok_and(|current| current == bytes) { return Ok(()); }
    replace_protected_file(dst, &bytes)
}

const HKLM_LARP_KEY: &str = r"SOFTWARE\LARP";
const SVC_HOST_SHA_VAL: &str = "SvcHostSha256";
const LAST_WARP_SCAN_VAL: &str = "LastWarpScan";
const LAST_SETUP_ERR_VAL: &str = "LastSetupError";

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
const CF_WARP_MSI_URL: &str =
    "https://1111-releases.cloudflareclient.com/windows/Cloudflare_WARP_Release-x64.msi";
const CF_WARP_ALLOWED_HOSTS: &[&str] = &[
    "1111-releases.cloudflareclient.com",
    "downloads.cloudflareclient.com",
];

/// Copies the running exe + embedded driver DLLs into ACL-locked `C:\ProgramData\LARP` so LOCALSYSTEM services never load user-writable binaries.
fn sync_locked_service_host_binary(_pd_dir: &Path) -> Result<PathBuf, String> {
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
            to_restart.push(svc.clone());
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

fn load_validated_locked_apps(rules_path: Option<&Path>) -> Vec<String> {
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

fn write_killswitch_state_from_pool(pool: &[VpnServer], rules_path: Option<&Path>) {
    let mut endpoints: Vec<IpAddr> = Vec::new();
    for s in pool {
        for addr in resolve_endpoint_addrs(&s.endpoint_ip, s.endpoint_port) {
            if !endpoints.contains(&addr.ip()) {
                endpoints.push(addr.ip());
            }
        }
    }
    let rules = KillSwitchRules {
        allow_warp: true,
        global_block: true,
        endpoints,
        locked_apps: load_validated_locked_apps(rules_path),
    };
    let text = serialize_killswitch_state(&rules);
    let _ = fs::write(killswitch_state_path(), text);
}

pub fn run_sync_killswitch_state(pool_path: &Path, rules_path: Option<&Path>) -> Result<(), String> {
    if query_state(SVC_KILLSWITCH) == SvcState::Missing {
        return Err("WFP Kill Switch service is not provisioned yet".to_string());
    }
    let pool = load_vpn_pool_from(pool_path);
    write_killswitch_state_from_pool(&pool, rules_path);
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

fn notify_running_tray_reload() {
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

fn notify_running_tray_maintenance(active: bool) {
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

struct MaintenanceGuard;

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

fn append_setup_log(msg: &str) {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    let _ = fs::create_dir_all(&dir);
    let p = dir.join("setup.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(p) {
        use std::io::Write;
        let _ = writeln!(f, "[{}] {msg}", local_timestamp());
    }
}

fn is_supported_vpn_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("conf")
                || ext.eq_ignore_ascii_case("wg")
                || ext.eq_ignore_ascii_case("ovpn")
        })
}

fn collect_conf_files(inputs: &[String]) -> Result<(Vec<PathBuf>, Vec<TempExtractDir>), String> {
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

fn service_name_for(engine: TunnelEngine, tunnel_name: &str) -> String {
    match engine {
        TunnelEngine::NativeWg => format!("LarpWgTunnel${tunnel_name}"),
        TunnelEngine::WireGuard => format!("WireGuardTunnel${tunnel_name}"),
        TunnelEngine::AmneziaWg => format!("AmneziaWGTunnel${tunnel_name}"),
        TunnelEngine::OpenVpn => format!("LarpOvpnTunnel${tunnel_name}"),
    }
}

fn exe_for(engine: TunnelEngine) -> Result<PathBuf, String> {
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

    write_killswitch_state_from_pool(&pool, None);
    save_vpn_pool_to(pool_path, &pool)?;
    notify_running_tray_reload();
    Ok(())
}

fn managed_tunnel_name(server: &VpnServer) -> Result<String, String> {
    let tunnel = format!("larp_{}", server.id);
    if !is_valid_tunnel_name(&tunnel) || server.service_name != service_name_for(server.engine, &tunnel) {
        return Err("The pool entry does not name a managed LARP tunnel".to_string());
    }
    Ok(tunnel)
}

fn remove_managed_tunnel(server: &VpnServer, tunnel: &str) -> Result<(), String> {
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

fn remove_file_if_present(path: &Path) -> Result<(), String> {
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
    write_killswitch_state_from_pool(&pool, None);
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

fn scan_run_key_for_warp(root: HKEY, subkey: &str) -> Vec<(String, String)> {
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

fn disable_warp_gui_autostart_if_present(pd_dir: &Path) {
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

fn restore_warp_gui_autostart_if_backed_up() {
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
    if query_state(SVC_CF_WARP) == SvcState::Missing {
        return Err("CloudflareWARP service is not installed".to_string());
    }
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
    append_setup_log(&format!("Enabled headless CloudflareWARP DACL for {user_sid}"));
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

fn with_native_warp_stopped(operation: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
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

fn provision_warp_services(user_sid: &str, license_key: Option<&str>, renew: bool) -> Result<(), String> {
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

fn find_openvpn_msi_product_codes() -> Vec<String> {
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

const OVPN_DOWNLOAD_PAGE_URL: &str = "https://openvpn.net/community-downloads/";
const AWG_RELEASES_API_URL: &str =
    "https://api.github.com/repos/amnezia-vpn/amneziawg-windows-client/releases/latest";
const SINGBOX_RELEASES_API_URL: &str =
    "https://api.github.com/repos/SagerNet/sing-box/releases/latest";
const WINTUN_ZIP_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";
const WINTUN_ALLOWED_HOSTS: &[&str] = &["www.wintun.net", "wintun.net"];
const WINTUN_ZIP_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";

const OVPN_ALLOWED_HOSTS: &[&str] = &[
    "openvpn.net",
    "www.openvpn.net",
    "swupdate.openvpn.org",
    "swupdate.openvpn.net",
    "build.openvpn.net",
];
const AWG_ALLOWED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

struct WinHttpHandle(*mut c_void);
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

struct LibraryGuard(HMODULE);
impl Drop for LibraryGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    if url.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err("URL contains invalid whitespace or control characters".to_string());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("Only HTTPS URLs are permitted".to_string());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("URL authority is missing or contains userinfo".to_string());
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains('[') {
            return Err("Invalid HTTPS host/port".to_string());
        }
        let parsed_port = p
            .parse::<u16>()
            .map_err(|_| "Invalid HTTPS port".to_string())?;
        if parsed_port == 0 {
            return Err("Invalid port 0".to_string());
        }
        (h.to_ascii_lowercase(), parsed_port)
    } else {
        (authority.to_ascii_lowercase(), 443)
    };
    if host.is_empty() {
        return Err("Empty HTTPS host".to_string());
    }
    Ok((host, port, path.to_string()))
}

pub fn is_host_allowed(host: &str, allowed: &[&str]) -> bool {
    let lower = host.to_ascii_lowercase();
    allowed.iter().any(|entry| entry.eq_ignore_ascii_case(&lower))
}

fn resolve_redirect_url(current_host: &str, current_port: u16, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.starts_with('/') {
        let authority = if current_port == 443 {
            current_host.to_string()
        } else {
            format!("{current_host}:{current_port}")
        };
        Ok(format!("https://{authority}{loc}"))
    } else {
        Ok(loc.to_string())
    }
}

fn winhttp_fetch_to_writer(
    start_url: &str,
    allowed_hosts: &[&str],
    max_bytes: usize,
    writer: &mut impl Write,
) -> Result<(), String> {
    unsafe {
        let ua = to_wide(&format!("LARP/{APP_VERSION}"));
        let h_session = WinHttpOpen(
            PCWSTR(ua.as_ptr()),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if h_session.is_null() {
            return Err("WinHttpOpen failed".to_string());
        }
        let _session = WinHttpHandle(h_session);
        let _ = WinHttpSetTimeouts(h_session, 15_000, 15_000, 30_000, 30_000);

        let mut current_url = start_url.to_string();
        for _hop in 0..=5 {
            let (host, port, path) = parse_https_url(&current_url)?;
            if !is_host_allowed(&host, allowed_hosts) {
                return Err(format!("Blocked disallowed HTTPS host: {host}"));
            }
            let w_host = to_wide(&host);
            let h_connect = WinHttpConnect(h_session, PCWSTR(w_host.as_ptr()), port, 0);
            if h_connect.is_null() {
                return Err(format!("WinHttpConnect failed for {host}"));
            }
            let _connect = WinHttpHandle(h_connect);

            let method = to_wide("GET");
            let w_path = to_wide(&path);
            let h_request = WinHttpOpenRequest(
                h_connect,
                PCWSTR(method.as_ptr()),
                PCWSTR(w_path.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            );
            if h_request.is_null() {
                return Err(format!("WinHttpOpenRequest failed for {host}"));
            }
            let _request = WinHttpHandle(h_request);

            // Disable automatic redirects so every hop is re-validated against HTTPS + allowlist.
            let disable_redirects = WINHTTP_DISABLE_REDIRECTS;
            let _ = WinHttpSetOption(
                Some(h_request),
                WINHTTP_OPTION_DISABLE_FEATURE,
                Some(&disable_redirects.to_ne_bytes()),
            );

            WinHttpSendRequest(h_request, None, None, 0, 0, 0)
                .map_err(|e| format!("WinHttpSendRequest({host}) failed: {e}"))?;
            WinHttpReceiveResponse(h_request, std::ptr::null_mut())
                .map_err(|e| format!("WinHttpReceiveResponse({host}) failed: {e}"))?;

            let mut status_code: u32 = 0;
            let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
            WinHttpQueryHeaders(
                h_request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some(&mut status_code as *mut u32 as *mut c_void),
                &mut status_len,
                std::ptr::null_mut(),
            )
            .map_err(|e| format!("WinHttpQueryHeaders(status) failed: {e}"))?;

            if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
                let mut loc_buf = [0u16; 2048];
                let mut loc_len = (loc_buf.len() * std::mem::size_of::<u16>()) as u32;
                WinHttpQueryHeaders(
                    h_request,
                    WINHTTP_QUERY_LOCATION,
                    PCWSTR::null(),
                    Some(loc_buf.as_mut_ptr() as *mut c_void),
                    &mut loc_len,
                    std::ptr::null_mut(),
                )
                .map_err(|e| format!("Redirect missing valid Location header: {e}"))?;
                let u16_len = (loc_len as usize / 2).min(loc_buf.len());
                let nul = loc_buf[..u16_len]
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(u16_len);
                let loc = String::from_utf16_lossy(&loc_buf[..nul]);
                current_url = resolve_redirect_url(&host, port, &loc)?;
                continue;
            }

            if status_code != 200 {
                return Err(format!("Unexpected HTTP status {status_code} from {host}"));
            }

            let mut total: usize = 0;
            let mut chunk = vec![0u8; 65_536];
            loop {
                let mut avail: u32 = 0;
                if WinHttpReadData(
                    h_request,
                    chunk.as_mut_ptr() as *mut c_void,
                    chunk.len() as u32,
                    &mut avail,
                )
                .is_err()
                {
                    return Err(format!("WinHttpReadData failed while reading from {host}"));
                }
                if avail == 0 {
                    writer
                        .flush()
                        .map_err(|e| format!("Output flush failed: {e}"))?;
                    return Ok(());
                }
                total = total
                    .checked_add(avail as usize)
                    .ok_or_else(|| "Download size overflow".to_string())?;
                if total > max_bytes {
                    return Err(format!(
                        "Download exceeded limit of {} bytes from {host}",
                        max_bytes
                    ));
                }
                writer
                    .write_all(&chunk[..avail as usize])
                    .map_err(|e| format!("Failed writing downloaded bytes: {e}"))?;
            }
        }
        Err("Too many HTTP redirects".to_string())
    }
}

fn winhttp_get_text(url: &str, allowed_hosts: &[&str], max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    winhttp_fetch_to_writer(url, allowed_hosts, max_bytes, &mut buf)?;
    String::from_utf8(buf).map_err(|e| format!("Response was not valid UTF-8: {e}"))
}

fn winhttp_download_file(
    url: &str,
    allowed_hosts: &[&str],
    dest: &Path,
    max_bytes: usize,
) -> Result<(), String> {
    let mut file =
        fs::File::create(dest).map_err(|e| format!("Could not create {}: {e}", dest.display()))?;
    winhttp_fetch_to_writer(url, allowed_hosts, max_bytes, &mut file)
}

pub fn extract_latest_openvpn_msi_url(html: &str) -> Option<String> {
    let mut best: Option<((u32, u32, u32, u32), String)> = None;
    for prefix in [
        "https://swupdate.openvpn.org/community/releases/OpenVPN-",
        "https://swupdate.openvpn.net/community/releases/OpenVPN-",
    ] {
        let mut cursor = html;
        while let Some(pos) = cursor.find(prefix) {
            let candidate_start = &cursor[pos..];
            let end_idx = candidate_start
                .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, ':' | '/' | '.' | '-' | '_'))
                .unwrap_or(candidate_start.len());
            let url = &candidate_start[..end_idx];
            if let Some(stem) = url
                .strip_prefix(prefix)
                .and_then(|s| s.strip_suffix("-amd64.msi"))
            {
                if stem
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'I')
                {
                    let (ver_part, build_part) = stem.split_once("-I").unwrap_or((stem, "0"));
                    let mut nums = ver_part.split('.').map(|p| p.parse::<u32>().ok());
                    if let (Some(Some(maj)), Some(Some(min))) = (nums.next(), nums.next()) {
                        let pat = nums.next().flatten().unwrap_or(0);
                        let build = build_part.parse::<u32>().unwrap_or(0);
                        let key = (maj, min, pat, build);
                        if best.as_ref().is_none_or(|(b_key, _)| key > *b_key) {
                            best = Some((key, url.to_string()));
                        }
                    }
                }
            }
            cursor = &candidate_start[prefix.len()..];
        }
    }
    best.map(|(_, url)| url)
}

fn find_json_string_field_in_obj(obj: &str, field: &str) -> Option<String> {
    let key = format!("\"{field}\"");
    let mut pos = 0usize;
    while let Some(idx) = obj[pos..].find(&key) {
        let abs = pos + idx + key.len();
        let after_key = obj[abs..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let after_ws = after_colon.trim_start();
            if let Some(str_body) = after_ws.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = str_body.chars();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            let next = chars.next()?;
                            match next {
                                '"' | '\\' | '/' => out.push(next),
                                _ => out.push(next),
                            }
                        }
                        '"' => return Some(out),
                        _ => out.push(c),
                    }
                }
            }
        }
        pos = abs;
    }
    None
}

pub fn extract_latest_amneziawg_msi_asset(json: &str) -> Option<(String, Option<String>)> {
    let assets_pos = json.find("\"assets\"")?;
    let arr_open = json[assets_pos..].find('[')?;
    let mut idx = assets_pos + arr_open + 1;
    let bytes = json.as_bytes();
    while idx < bytes.len() {
        match bytes[idx] {
            b']' => break,
            b'{' => {
                let start = idx;
                let mut depth = 0usize;
                let mut in_str = false;
                let mut escaped = false;
                while idx < bytes.len() {
                    let b = bytes[idx];
                    if in_str {
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == b'"' {
                            in_str = false;
                        }
                    } else {
                        match b {
                            b'"' => in_str = true,
                            b'{' => depth += 1,
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    idx += 1;
                                    break;
                                }
                            }
                            b'[' => depth += 1,
                            b']' => {
                                if depth > 0 {
                                    depth -= 1;
                                }
                            }
                            _ => {}
                        }
                    }
                    idx += 1;
                }
                let obj = &json[start..idx];
                if let Some(name) = find_json_string_field_in_obj(obj, "name") {
                    if name.starts_with("amneziawg-amd64-") && name.ends_with(".msi") {
                        if let Some(url) = find_json_string_field_in_obj(obj, "browser_download_url") {
                            if url.starts_with("https://") {
                                let digest = find_json_string_field_in_obj(obj, "digest")
                                    .and_then(|d| {
                                        let hex = d.strip_prefix("sha256:")?.trim();
                                        (hex.len() == 64
                                            && hex.bytes().all(|ch| ch.is_ascii_hexdigit()))
                                        .then(|| hex.to_ascii_lowercase())
                                    });
                                return Some((url, digest));
                            }
                        }
                    }
                }
            }
            _ => idx += 1,
        }
    }
    None
}

struct Sha256Hasher {
    state: [u32; 8],
    bit_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256Hasher {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            bit_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let o = i * 4;
            w[i] = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *dst = dst.wrapping_add(add);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = data.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                Self::compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finish_hex(mut self) -> String {
        let total_bits = self.bit_len;
        self.update(&[0x80]);
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            Self::compress(&mut self.state, &blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let blk = self.buf;
        Self::compress(&mut self.state, &blk);
        let mut hex = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
    }
}

#[cfg(test)]
pub fn sha256_bytes_hex(data: &[u8]) -> String {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finish_hex()
}

pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish_hex())
}

#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: HANDLE,
    pg_known_subject: *mut GUID,
}

#[repr(C)]
struct WinTrustData {
    cb_struct: u32,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_file: *mut WinTrustFileInfo,
    dw_state_action: u32,
    h_wvt_state_data: HANDLE,
    pwsz_url_reference: *mut u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut c_void,
}

type WinVerifyTrustFn = unsafe extern "system" fn(HWND, *mut GUID, *mut c_void) -> i32;

pub fn verify_authenticode_signature(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!("Cannot verify missing file {}", path.display()));
    }
    unsafe {
        let w_dll = to_wide("wintrust.dll");
        let h_mod = LoadLibraryExW(
            PCWSTR(w_dll.as_ptr()),
            None,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
        .map_err(|e| format!("LoadLibraryExW(wintrust.dll) failed: {e}"))?;
        let _guard = LibraryGuard(h_mod);
        let Some(proc_addr) = GetProcAddress(h_mod, PCSTR(b"WinVerifyTrust\0".as_ptr())) else {
            return Err("WinVerifyTrust export missing in wintrust.dll".to_string());
        };
        let win_verify_trust: WinVerifyTrustFn = std::mem::transmute(proc_addr);

        let w_path = to_wide(&path.to_string_lossy());
        let mut file_info = WinTrustFileInfo {
            cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
            pcwsz_file_path: w_path.as_ptr(),
            h_file: HANDLE::default(),
            pg_known_subject: std::ptr::null_mut(),
        };
        let mut trust_data = WinTrustData {
            cb_struct: std::mem::size_of::<WinTrustData>() as u32,
            p_policy_callback_data: std::ptr::null_mut(),
            p_sip_client_data: std::ptr::null_mut(),
            dw_ui_choice: 2,          // WTD_UI_NONE
            fdw_revocation_checks: 0, // WTD_REVOKE_NONE
            dw_union_choice: 1,       // WTD_CHOICE_FILE
            p_file: &mut file_info,
            dw_state_action: 1, // WTD_STATEACTION_VERIFY
            h_wvt_state_data: HANDLE::default(),
            pwsz_url_reference: std::ptr::null_mut(),
            dw_prov_flags: 0x0000_1000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            dw_ui_context: 0,
            p_signature_settings: std::ptr::null_mut(),
        };
        // WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
        let mut policy = GUID::from_values(
            0x00AA_C56B,
            0xCD44,
            0x11d0,
            [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
        );
        let invalid_hwnd = HWND(-1isize as *mut c_void);
        let status = win_verify_trust(
            invalid_hwnd,
            &mut policy,
            &mut trust_data as *mut WinTrustData as *mut c_void,
        );
        trust_data.dw_state_action = 2; // WTD_STATEACTION_CLOSE
        let _ = win_verify_trust(
            invalid_hwnd,
            &mut policy,
            &mut trust_data as *mut WinTrustData as *mut c_void,
        );
        if status == 0 {
            Ok(())
        } else {
            Err(format!(
                "Authenticode signature verification failed (0x{:08X})",
                status as u32
            ))
        }
    }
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
    let _ = remove_openvpn_gui_autorun();
    append_setup_log("Installed Headless OpenVPN 2.7 DCO (zero GUI or idle services)");
    notify_running_tray_reload();
    Ok(())
}

pub fn extract_latest_singbox_zip_asset(json: &str) -> Option<(String, Option<String>)> {
    let assets_pos = json.find("\"assets\"")?;
    let arr_open = json[assets_pos..].find('[')?;
    let mut idx = assets_pos + arr_open + 1;
    let bytes = json.as_bytes();
    while idx < bytes.len() {
        match bytes[idx] {
            b']' => break,
            b'{' => {
                let start = idx;
                let mut depth = 0usize;
                let mut in_str = false;
                let mut escaped = false;
                while idx < bytes.len() {
                    let b = bytes[idx];
                    if in_str {
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == b'"' {
                            in_str = false;
                        }
                    } else {
                        match b {
                            b'"' => in_str = true,
                            b'{' => depth += 1,
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    idx += 1;
                                    break;
                                }
                            }
                            b'[' => depth += 1,
                            b']' => {
                                if depth > 0 {
                                    depth -= 1;
                                }
                            }
                            _ => {}
                        }
                    }
                    idx += 1;
                }
                let obj = &json[start..idx];
                if let Some(name) = find_json_string_field_in_obj(obj, "name") {
                    let low = name.to_ascii_lowercase();
                    if low.starts_with("sing-box-")
                        && low.ends_with("-windows-amd64.zip")
                        && !low.contains("legacy-windows-7")
                    {
                        if let Some(url) = find_json_string_field_in_obj(obj, "browser_download_url")
                        {
                            let sha = find_json_string_field_in_obj(obj, "digest")
                                .and_then(|d| {
                                    d.strip_prefix("sha256:")
                                        .or_else(|| d.strip_prefix("SHA256:"))
                                        .map(|hex| hex.trim().to_ascii_lowercase())
                                })
                                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
                            return Some((url, sha));
                        }
                    }
                }
            }
            _ => idx += 1,
        }
    }
    None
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

pub fn run_rescan_warp() -> Result<(), String> {
    with_native_warp_stopped(|| {
        let pd_dir = ensure_locked_programdata_dir()?;
        sync_locked_service_host_binary(&pd_dir)?;
        let previous_ep = current_native_warp_endpoint();
        let ranked = rank_warp_endpoints();
        if ranked.is_empty() {
            let msg = "No edge responded to ICMP scan; kept saved WARP endpoint.";
            let _ = set_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(LAST_WARP_SCAN_VAL), msg);
            return Err(msg.to_string());
        }
        let candidates = select_diverse_warp_candidates(&ranked, 6);
        let deadline = std::time::Instant::now() + Duration::from_secs(35);
        for (ep, rtt) in &candidates {
            if std::time::Instant::now() >= deadline {
                append_setup_log("WARP edge scan reached 35s deadline");
                break;
            }
            set_native_warp_endpoint(ep)?;
            if start_service_and_wait(SVC_NATIVE_WARP, Duration::from_secs(6)).is_ok() {
                let mut verified_colo: Option<String> = None;
                for delay_ms in [350u64, 450] {
                    std::thread::sleep(Duration::from_millis(delay_ms));
                    if let Some(trace) = crate::probe::probe_trace_fast_ip(1800) {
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
                    return Ok(());
                }
            }
        }
        if let Some(ref prev) = previous_ep {
            let _ = set_native_warp_endpoint(prev);
        }
        let msg = "No faster edge completed handshake; kept saved endpoint.";
        let _ = set_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(LAST_WARP_SCAN_VAL), msg);
        Err(msg.to_string())
    })
}

/// Upgrades profiles whose sanitized WireGuard configs are still stored in
/// the protected directory. The existing services remain available until
/// the new pair has been installed and the pool update is durable.
fn upgrade_native_pool(user_sid: &str, pool_path: &Path) -> Result<(), String> {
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
    write_killswitch_state_from_pool(&pool, None);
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
    write_killswitch_state_from_pool(&pool, rules_path);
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

fn set_hkcu_sz(subkey: &str, value_name: Option<&str>, data: &str) -> Result<(), String> {
    set_reg_sz(HKEY_CURRENT_USER, subkey, value_name, data)
}

fn set_reg_sz(root: HKEY, subkey: &str, value_name: Option<&str>, data: &str) -> Result<(), String> {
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

fn set_hkcu_empty_reg_none(subkey: &str, value_name: &str) -> Result<(), String> {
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

fn read_reg_sz(root: HKEY, subkey: &str, value_name: Option<&str>) -> Option<String> {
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
        if !ok || len < 2 || len > 4096 || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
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

pub fn is_extension_unowned(ext: &str) -> bool {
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

fn forward_paths_to_running_larp(paths: &[PathBuf]) -> bool {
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

/// Processes CLI & Explorer-open arguments BEFORE single-instance mutex so services/imports/handoffs work anytime.
pub fn try_handle_cli() -> Option<CliStartupAction> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    let mut import_paths: Vec<String> = Vec::new();
    let mut remove_id: Option<String> = None;
    let mut rename_pair: Option<(String, String)> = None;
    let mut enable_warp = false;
    let mut install_warp = false;
    let mut provision_warp = false;
    let mut renew_warp = false;
    let mut warp_license: Option<String> = None;
    let mut rescan_warp = false;
    let mut sync_service_host = false;
    let mut upgrade_native = false;
    let mut install_ovpn_headless = false;
    let mut install_awg_headless = false;
    let mut install_singbox = false;
    let mut optimize_ovpn = false;
    let mut optimize_awg = false;
    let mut disable_warp = false;
    let mut enable_killswitch = false;
    let mut disable_killswitch = false;
    let mut sync_killswitch_state = false;
    let mut uninstall = false;
    let mut force_mtu = false;
    let mut show_wizard = false;
    let mut show_flyout = false;
    let mut ovpn_service: Option<String> = None;
    let mut ovpn_service_sec: Option<String> = None;
    let mut wg_service: Option<String> = None;
    let mut wg_service_sec: Option<String> = None;
    let mut masque_service = false;
    let mut killswitch_service = false;
    let mut singbox_service = false;
    let mut ovpn_auth_file: Option<PathBuf> = None;
    let mut user_sid: Option<String> = None;
    let mut pool_path: Option<PathBuf> = None;
    let mut rules_path: Option<PathBuf> = None;
    let mut open_files: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ovpn-service" => {
                if let Some(name) = args.get(i + 1) {
                    ovpn_service = Some(name.clone());
                    i += 2;
                    continue;
                }
            }
            "--ovpn-service-sec" => {
                if let Some(name) = args.get(i + 1) {
                    ovpn_service_sec = Some(name.clone());
                    i += 2;
                    continue;
                }
            }
            "--wg-service" => {
                if let Some(name) = args.get(i + 1) {
                    wg_service = Some(name.clone());
                    i += 2;
                    continue;
                }
            }
            "--wg-service-sec" => {
                if let Some(name) = args.get(i + 1) {
                    wg_service_sec = Some(name.clone());
                    i += 2;
                    continue;
                }
            }
            "--masque-service" => masque_service = true,
            "--killswitch-service" => killswitch_service = true,
            "--singbox-service" => singbox_service = true,
            "--version" | "-V" => {
                use std::io::Write;
                let _ = writeln!(std::io::stdout(), "larp {APP_VERSION}");
                return Some(CliStartupAction::Exit(0));
            }
            "--help" | "-h" => {
                use std::io::Write;
                let _ = writeln!(
                    std::io::stdout(),
                    "LARP {APP_VERSION} — Lightweight Adaptive Routing Panel\n\
                     Usage:\n  larp.exe                              Start tray app\n  \
                     larp.exe <profile.ovpn|.conf|.zip>    Open & stage VPN file(s)\n  \
                     larp.exe --wizard                     Open LARP Manager\n  \
                     larp.exe --import <path>...           Import .conf/.wg/.ovpn/.zip\n  \
                     larp.exe --remove <id>                Remove an imported tunnel\n  \
                     larp.exe --provision-warp             Self-enroll zero-bloat Native WARP\n  \
                     larp.exe --rescan-warp                Re-scan fastest Cloudflare Anycast IP\n  \
                     larp.exe --install-warp               Install & tame official Cloudflare WARP\n  \
                     larp.exe --enable-warp                Grant non-admin control of CloudflareWARP\n  \
                     larp.exe --disable-warp               Restore CloudflareWARP permissions\n  \
                     larp.exe --enable-killswitch          Provision dynamic WFP kill switch service\n  \
                     larp.exe --disable-killswitch         Remove WFP kill switch service\n  \
                     larp.exe --register-assoc             Register .ovpn/.wg/.conf Explorer handlers\n  \
                     larp.exe --uninstall                  Remove LARP-managed services & autostart\n\
                     Options:\n  --user-sid <SID>  --pool-path <file>  --mtu-1280  --ovpn-auth-file <file>"
                );
                return Some(CliStartupAction::Exit(0));
            }
            "--register-assoc" => {
                let code = match register_file_associations(true, false) {
                    Ok(()) => 0,
                    Err(_) => 1,
                };
                return Some(CliStartupAction::Exit(code));
            }
            "--unregister-assoc" => {
                unregister_file_associations();
                return Some(CliStartupAction::Exit(0));
            }
            "--wizard" => show_wizard = true,
            "--flyout" => show_flyout = true,
            "--import" => {
                i += 1;
                while i < args.len() && !args[i].starts_with("--") {
                    import_paths.push(args[i].clone());
                    i += 1;
                }
                continue;
            }
            "--remove" => {
                if let Some(v) = args.get(i + 1) {
                    remove_id = Some(v.clone());
                    i += 2;
                    continue;
                }
            }
            "--rename" => {
                if let (Some(id), Some(lbl)) = (args.get(i + 1), args.get(i + 2)) {
                    rename_pair = Some((id.clone(), lbl.clone()));
                    i += 3;
                    continue;
                }
            }
            "--ovpn-auth-file" => {
                if let Some(v) = args.get(i + 1) {
                    ovpn_auth_file = Some(PathBuf::from(v));
                    i += 2;
                    continue;
                }
            }
            "--user-sid" => {
                if let Some(v) = args.get(i + 1) {
                    user_sid = Some(v.clone());
                    i += 2;
                    continue;
                }
            }
            "--pool-path" => {
                if let Some(v) = args.get(i + 1) {
                    pool_path = Some(PathBuf::from(v));
                    i += 2;
                    continue;
                }
            }
            "--rules-path" => {
                if let Some(v) = args.get(i + 1) {
                    rules_path = Some(PathBuf::from(v));
                    i += 2;
                    continue;
                }
            }
            "--mtu-1280" => force_mtu = true,
            "--enable-warp" => enable_warp = true,
            "--provision-warp" => provision_warp = true,
            "--renew-native-warp" => {
                provision_warp = true;
                renew_warp = true;
            }
            "--warp-license" => {
                if let Some(v) = args.get(i + 1) {
                    warp_license = Some(v.clone());
                    i += 2;
                    continue;
                }
            }
            "--rescan-warp" => rescan_warp = true,
            "--sync-service-host" => sync_service_host = true,
            "--sync-killswitch-state" => sync_killswitch_state = true,
            "--upgrade-native-pool" => upgrade_native = true,
            "--install-ovpn-headless" => install_ovpn_headless = true,
            "--install-awg-headless" => install_awg_headless = true,
            "--install-singbox" => install_singbox = true,
            "--optimize-ovpn" => optimize_ovpn = true,
            "--optimize-awg" => optimize_awg = true,
            "--install-warp" => install_warp = true,
            "--disable-warp" => disable_warp = true,
            "--enable-killswitch" => enable_killswitch = true,
            "--disable-killswitch" => disable_killswitch = true,
            "--uninstall" => uninstall = true,
            arg if !arg.starts_with("--") => {
                let p = PathBuf::from(arg);
                if p.is_file() {
                    open_files.push(p);
                }
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(ref tunnel_name) = ovpn_service {
        return Some(CliStartupAction::Exit(run_ovpn_service(tunnel_name, false)));
    }
    if let Some(ref tunnel_name) = ovpn_service_sec {
        return Some(CliStartupAction::Exit(run_ovpn_service(tunnel_name, true)));
    }
    if let Some(ref tunnel_name) = wg_service {
        return Some(CliStartupAction::Exit(run_wg_service(tunnel_name, false)));
    }
    if let Some(ref tunnel_name) = wg_service_sec {
        return Some(CliStartupAction::Exit(run_wg_service(tunnel_name, true)));
    }
    if masque_service {
        return Some(CliStartupAction::Exit(run_masque_service()));
    }
    if killswitch_service {
        return Some(CliStartupAction::Exit(run_killswitch_service()));
    }
    if singbox_service {
        return Some(CliStartupAction::Exit(run_singbox_service()));
    }

    if !open_files.is_empty()
        && import_paths.is_empty()
        && !install_warp
        && !enable_warp
        && !disable_warp
        && !enable_killswitch
        && !disable_killswitch
        && !uninstall
        && remove_id.is_none()
    {
        let mut valid_files = Vec::new();
        for p in &open_files {
            if is_valid_vpn_profile_file(p).unwrap_or(false) {
                valid_files.push(p.clone());
            }
        }
        if valid_files.is_empty() {
            unsafe {
                let title = to_wide("LARP — Not a VPN Profile");
                let msg = to_wide(
                    "The selected file does not appear to be a WireGuard, AmneziaWG, or OpenVPN profile.",
                );
                let _ = MessageBoxW(
                    HWND::default(),
                    PCWSTR(msg.as_ptr()),
                    PCWSTR(title.as_ptr()),
                    MB_OK | MB_ICONINFORMATION,
                );
            }
            return Some(CliStartupAction::Exit(0));
        }
        if forward_paths_to_running_larp(&valid_files) {
            return Some(CliStartupAction::Exit(0));
        }
        return Some(CliStartupAction::OpenManagerWithFiles(valid_files));
    }

    if (show_wizard || show_flyout)
        && import_paths.is_empty()
        && !install_warp
        && !enable_warp
        && !disable_warp
        && !enable_killswitch
        && !disable_killswitch
        && !uninstall
        && remove_id.is_none()
    {
        unsafe {
            let class_name = to_wide("LarpTrayWindowClass");
            if let Ok(existing) = FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) {
                if !existing.0.is_null() {
                    let msg_name = to_wide(if show_flyout {
                        "LARP_ShowFlyout"
                    } else {
                        "LARP_ShowWizard"
                    });
                    let msg = RegisterWindowMessageW(PCWSTR(msg_name.as_ptr()));
                    if msg != 0 {
                        let _ = PostMessageW(existing, msg, WPARAM(0), LPARAM(0));
                    }
                    return Some(CliStartupAction::Exit(0));
                }
            }
        }
        return None;
    }

    let resolved_pool = pool_path.unwrap_or_else(|| {
        let _ = app_data_dir();
        vpn_pool_path()
    });
    let resolved_sid = user_sid.or_else(|| current_user_sid().ok());

    let res: Result<(), String> = if !import_paths.is_empty()
        || enable_warp
        || install_warp
        || provision_warp
        || enable_killswitch
    {
        let Some(ref sid) = resolved_sid else {
            append_setup_log("CLI setup error: Missing --user-sid and could not detect caller SID");
            return Some(CliStartupAction::Exit(1));
        };
        let mut combined = Ok(());
        if provision_warp {
            combined = run_provision_warp(sid, warp_license.as_deref(), renew_warp);
        } else if install_warp {
            combined = run_install_warp(sid);
        } else if enable_warp {
            combined = run_enable_warp(sid);
        }
        if combined.is_ok() && !import_paths.is_empty() {
            combined = run_import(
                &import_paths,
                sid,
                &resolved_pool,
                force_mtu,
                ovpn_auth_file.as_deref(),
            );
        }
        if combined.is_ok() && enable_killswitch {
            combined = run_enable_killswitch(sid, &resolved_pool, rules_path.as_deref());
        }
        combined
    } else if upgrade_native {
        match resolved_sid.as_deref() {
            Some(sid) => upgrade_native_pool(sid, &resolved_pool),
            None => Err("User SID unavailable for profile upgrade".to_string()),
        }
    } else if rescan_warp {
        run_rescan_warp()
    } else if sync_service_host {
        run_sync_service_host(&resolved_pool)
    } else if sync_killswitch_state {
        run_sync_killswitch_state(&resolved_pool, rules_path.as_deref())
    } else if install_ovpn_headless {
        run_install_ovpn_headless()
    } else if install_awg_headless {
        run_install_awg_headless()
    } else if install_singbox {
        match resolved_sid.as_deref() {
            Some(sid) => {
                let user_dir = rules_path
                    .as_deref()
                    .and_then(|p| p.parent())
                    .or_else(|| resolved_pool.parent())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(app_data_dir);
                run_install_singbox(sid, &user_dir, &resolved_pool)
            }
            None => Err("User SID unavailable for sing-box install".to_string()),
        }
    } else if optimize_ovpn {
        run_optimize_ovpn()
    } else if optimize_awg {
        run_optimize_awg()
    } else if let Some(ref id) = remove_id {
        run_remove(id, &resolved_pool)
    } else if let Some((ref id, ref lbl)) = rename_pair {
        run_rename(id, lbl, &resolved_pool)
    } else if disable_warp {
        run_disable_warp()
    } else if disable_killswitch {
        run_disable_killswitch()
    } else if uninstall {
        run_uninstall(&resolved_pool)
    } else {
        return None;
    };

    match res {
        Ok(()) => {
            let _ = set_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(LAST_SETUP_ERR_VAL), "");
            Some(CliStartupAction::Exit(0))
        }
        Err(e) => {
            let short: String = e.chars().take(220).collect();
            let _ = set_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(LAST_SETUP_ERR_VAL), &short);
            append_setup_log(&format!("CLI setup error: {e}"));
            eprintln!("LARP setup error: {e}");
            Some(CliStartupAction::Exit(1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_requires_the_managed_service_name_for_the_profile() {
        let mut pool = crate::pool::parse_vpn_pool(
            "sample|LarpWgTunnel$larp_sample|Sample|US|192.0.2.20|native_wg|51820:udp",
        );
        let profile = pool.first_mut().unwrap();
        assert_eq!(managed_tunnel_name(profile).as_deref(), Ok("larp_sample"));
        profile.service_name = "WireGuardTunnel$larp_sample".to_owned();
        assert!(managed_tunnel_name(profile).is_err());
        profile.id = "..\\unrelated".to_owned();
        assert!(managed_tunnel_name(profile).is_err());
    }

    #[test]
    fn validates_user_sids_strictly() {
        assert!(is_valid_user_sid(
            "S-1-5-21-1000000001-2000000002-3000000003-1001"
        ));
        assert!(!is_valid_user_sid("S-1-5-18"));
        assert!(!is_valid_user_sid("S-1-5-21-1-2-3-1001)(A;;GA;;;WD)"));
        assert!(!is_valid_user_sid("S-1-5-21-1-2-3"));
        assert!(!is_valid_user_sid("WD"));
    }

    #[test]
    fn infers_real_iso_countries_never_wg_or_ov() {
        assert_eq!(infer_country_code("WG-US-01"), "US");
        assert_eq!(infer_country_code("Singapore server"), "SG");
        assert_eq!(infer_country_code("tokyo-free-12.protonvpn"), "JP");
        assert_eq!(infer_country_code("OVPN-node-9"), "VPN");
        assert_eq!(make_safe_id("ProtonVPN-SG-FREE-11"), "sgfree11");
        assert_eq!(make_safe_id("ProtonVPN-SG-FREE-21"), "sgfree21");
    }

    #[test]
    fn parses_official_proton_vpn_conf_label_and_strips_saveconfig_comments() {
        let conf = "[Interface]\n\
                    # Key for MyLaptop\n\
                    # Bouncing = 4\n\
                    # NetShield = 1\n\
                    # Moderate NAT = off\n\
                    # NAT-PMP (Port Forwarding) = off\n\
                    # VPN Accelerator = on\n\
                    SaveConfig = true\n\
                    PrivateKey = AAAA=\n\
                    Address = 10.2.0.2/32\n\
                    DNS = 10.2.0.1\n\n\
                    [Peer]\n\
                    # SG-FREE#21\n\
                    PublicKey = BBBB=\n\
                    AllowedIPs = 0.0.0.0/0\n\
                    Endpoint = 198.51.100.75:51820 # official port\n";
        let p = sanitize_wireguard_conf(conf, "wg-SG-FREE-21", true).expect("valid proton conf");
        assert_eq!(p.label, "SG-FREE#21");
        assert_eq!(p.country, "SG");
        assert_eq!(p.endpoint_host, "198.51.100.75");
        assert_eq!(p.endpoint_port, 51820);
        assert!(p.sanitized_text.contains("MTU = 1280"));
        assert!(!p.sanitized_text.contains("SaveConfig"));
        assert!(!p.sanitized_text.contains("# official port"));
    }

    #[test]
    fn sanitizes_valid_wireguard_and_injects_mtu() {
        let conf = "# Proton SG-FREE#11\n\
                    [Interface]\nPrivateKey = AAAA=\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\
                    [Peer]\nPublicKey = BBBB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.10:51820\n";
        let p = sanitize_wireguard_conf(conf, "sg-free-11", true).expect("valid conf");
        assert_eq!(p.engine, TunnelEngine::WireGuard);
        assert_eq!(p.endpoint_host, "198.51.100.10");
        assert_eq!(p.country, "SG");
        assert!(p.sanitized_text.contains("MTU = 1280"));
    }

    #[test]
    fn detects_amneziawg_and_ipv6_endpoint() {
        let conf = "[Interface]\nPrivateKey = AAAA=\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nH1 = 123\n\
                    [Peer]\nPublicKey = BBBB=\nEndpoint = [2001:db8::1]:51820\n";
        let p = sanitize_wireguard_conf(conf, "de_awg", false).expect("valid awg");
        assert_eq!(p.engine, TunnelEngine::AmneziaWg);
        assert_eq!(p.endpoint_host, "2001:db8::1");
        assert_eq!(p.endpoint_port, 51820);
        assert!(!p.sanitized_text.contains("MTU = 1280"));
    }

    #[test]
    fn blocks_command_execution_directives_in_conf() {
        for bad in ["PreUp", "PostUp", "PreDown", "PostDown", "postup"] {
            let conf = format!(
                "[Interface]\nPrivateKey = AAAA=\n{bad} = cmd /c calc.exe\n\
                 [Peer]\nPublicKey = BBBB=\nEndpoint = 1.2.3.4:51820\n"
            );
            let err = sanitize_wireguard_conf(&conf, "evil", false).unwrap_err();
            assert!(err.contains("Security check blocked"), "unexpected err: {err}");
        }
    }

    #[test]
    fn sanitizes_openvpn_conf_with_inline_certs_and_auth() {
        let ovpn = "client\n\
                    dev tun\n\
                    proto udp\n\
                    remote 203.0.113.20 1194\n\
                    auth-user-pass\n\
                    <ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n";
        assert!(ovpn_needs_auth(ovpn));
        let (parsed, needs_auth) = sanitize_openvpn_conf(
            ovpn,
            "jp-free-12.protonvpn.udp",
            Some(r"C:\ProgramData\LARP\larp_jpfree12.auth"),
        )
        .expect("valid ovpn");
        assert!(needs_auth);
        assert_eq!(parsed.engine, TunnelEngine::OpenVpn);
        assert_eq!(parsed.country, "JP");
        assert_eq!(parsed.endpoint_host, "203.0.113.20");
        assert_eq!(parsed.endpoint_port, 1194);
        assert!(!parsed.proto_tcp);
        assert!(parsed.sanitized_text.contains("block-outside-dns"));
        assert!(parsed
            .sanitized_text
            .contains(r#"auth-user-pass "C:\\ProgramData\\LARP\\larp_jpfree12.auth""#));
    }

    #[test]
    fn blocks_dangerous_ovpn_directives_and_zip_slip() {
        let evil = "client\nremote 1.2.3.4 443 tcp\nscript-security 2\nup calc.exe\n";
        let err = sanitize_openvpn_conf(evil, "bad", None).unwrap_err();
        assert!(err.contains("Security check blocked"));

        assert!(is_safe_zip_entry_name("sg-free-11.conf"));
        assert!(is_safe_zip_entry_name("proton/jp.ovpn"));
        assert!(!is_safe_zip_entry_name("../../Windows/evil.conf"));
        assert!(!is_safe_zip_entry_name("C:\\evil.conf"));
        assert!(!is_safe_zip_entry_name("readme.txt"));
    }

    #[test]
    fn parses_single_and_multi_select_open_filename_buffers() {
        let single: Vec<u16> = "C:\\Users\\test\\wg.conf\0\0".encode_utf16().collect();
        assert_eq!(
            parse_open_filename_buffer(&single),
            vec![PathBuf::from(r"C:\Users\test\wg.conf")]
        );

        let multi: Vec<u16> = "C:\\Configs\0sg1.conf\0jp1.conf\0\0".encode_utf16().collect();
        assert_eq!(
            parse_open_filename_buffer(&multi),
            vec![
                PathBuf::from(r"C:\Configs\sg1.conf"),
                PathBuf::from(r"C:\Configs\jp1.conf"),
            ]
        );
    }

    #[test]
    fn rejects_oversized_control_chars_and_quotes_win_args() {
        let huge = "a".repeat(70_000);
        assert!(sanitize_wireguard_conf(&huge, "big", false).is_err());

        let ctrl = "[Interface]\nPrivateKey = AA\x07\n[Peer]\nPublicKey = BB\nEndpoint = 1.1.1.1:51820\n";
        assert!(sanitize_wireguard_conf(ctrl, "ctrl", false).is_err());

        assert_eq!(quote_win_arg("plain.conf"), "plain.conf");
        assert_eq!(quote_win_arg(r"C:\My Configs\"), r#""C:\My Configs\\""#);
        assert_eq!(quote_win_arg(r#"a"b"#), r#""a\"b""#);
    }

    #[test]
    fn rejects_malformed_configs_and_whitespace_endpoints() {
        let ws_ep = "[Interface]\nPrivateKey = A=\n[Peer]\nPublicKey = B=\nEndpoint = 1.2.3.4:51820 extra\n";
        assert!(sanitize_wireguard_conf(ws_ep, "bad", false).is_err());

        let no_priv = "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = B=\nEndpoint = 1.2.3.4:51820\n";
        assert!(sanitize_wireguard_conf(no_priv, "bad", false).is_err());

        assert!(extract_endpoint_host("[2001:db8::1:51820").is_err());
        assert!(extract_endpoint_host("vpn.example.com").is_err());
        assert_eq!(
            extract_endpoint_host("vpn.example.com:51820").as_deref(),
            Ok("vpn.example.com")
        );
    }

    #[test]
    fn builds_headless_winget_commands_and_validates_msi_guids() {
        let ovpn = winget_install_command("OpenVPNTechnologies.OpenVPN").unwrap();
        assert!(ovpn.contains("ADDLOCAL=OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6"));
        assert!(!ovpn.contains("OpenVPN.GUI"));
        assert!(!ovpn.contains("OpenVPN.Service"));

        let awg = winget_install_command("Amnezia.AmneziaWG").unwrap();
        assert!(awg.contains("DO_NOT_LAUNCH=1 /qn /norestart"));
        assert!(winget_install_command("Evil.Package").is_err());

        assert!(is_valid_msi_guid("{076142F8-FC05-4567-B85D-064A32E6745E}"));
        assert!(is_valid_msi_guid("{076142f8-fc05-4567-b85d-064a32e6745e}"));
        assert!(!is_valid_msi_guid("076142F8-FC05-4567-B85D-064A32E6745E"));
        assert!(!is_valid_msi_guid("{076142F8-FC05-4567-B85D-064A32E6745E} && calc"));

        assert!(is_openvpn_uninstall_entry(
            "OpenVPN 2.7.1001",
            r"MsiExec.exe /X{076142F8-FC05-4567-B85D-064A32E6745E}"
        ));
        assert!(!is_openvpn_uninstall_entry(
            "OpenVPN Connect",
            r"C:\Program Files\OpenVPN Connect\uninstall.exe"
        ));
        assert!(!is_openvpn_uninstall_entry(
            "Other VPN",
            r"MsiExec.exe /X{076142F8-FC05-4567-B85D-064A32E6745E}"
        ));
    }

    #[test]
    fn parses_https_urls_and_enforces_host_allowlist() {
        assert_eq!(
            parse_https_url("https://SWUPDATE.OpenVPN.org:8443/community/releases/test.msi"),
            Ok((
                "swupdate.openvpn.org".to_string(),
                8443,
                "/community/releases/test.msi".to_string()
            ))
        );
        assert!(parse_https_url("http://swupdate.openvpn.org/test.msi").is_err());
        assert!(parse_https_url("https://user@github.com/file").is_err());
        assert!(parse_https_url("https://github.com/a b").is_err());
        assert!(is_host_allowed("swupdate.openvpn.net", OVPN_ALLOWED_HOSTS));
        assert!(!is_host_allowed("evil.example.com", OVPN_ALLOWED_HOSTS));
        assert!(is_host_allowed(
            "release-assets.githubusercontent.com",
            AWG_ALLOWED_HOSTS
        ));
    }

    #[test]
    fn extracts_latest_openvpn_msi_and_amneziawg_asset_with_sha256() {
        let html = r#"
            <a href="https://swupdate.openvpn.org/community/releases/OpenVPN-2.6.14-I001-amd64.msi">old</a>
            <a href="https://swupdate.openvpn.net/community/releases/OpenVPN-2.7.10-I001-amd64.msi">new</a>
            <a href="https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.9-I002-amd64.msi">mid</a>
        "#;
        assert_eq!(
            extract_latest_openvpn_msi_url(html).as_deref(),
            Some("https://swupdate.openvpn.net/community/releases/OpenVPN-2.7.10-I001-amd64.msi")
        );

        let gh_json = r#"{
            "tag_name": "3.1.0",
            "assets": [
                {
                    "name": "amneziawg-arm64-3.1.0.msi",
                    "digest": "sha256:3aec023884944890fac151f9cd4be3e92d39f9987c49da248837529c006ea2aa",
                    "browser_download_url": "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/download/3.1.0/amneziawg-arm64-3.1.0.msi"
                },
                {
                    "name": "amneziawg-amd64-3.1.0.msi",
                    "digest": "sha256:A1B48EA8699CD347832A3691D832004574EF8AD65BCF887611AC8ACB99B7DE8B",
                    "browser_download_url": "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/download/3.1.0/amneziawg-amd64-3.1.0.msi"
                }
            ]
        }"#;
        let (url, digest) =
            extract_latest_amneziawg_msi_asset(gh_json).expect("amd64 asset expected");
        assert_eq!(
            url,
            "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/download/3.1.0/amneziawg-amd64-3.1.0.msi"
        );
        assert_eq!(
            digest.as_deref(),
            Some("a1b48ea8699cd347832a3691d832004574ef8ad65bcf887611ac8acb99b7de8b")
        );
    }

    #[test]
    fn computes_rfc6234_sha256_vectors() {
        assert_eq!(
            sha256_bytes_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let a1000 = vec![b'a'; 1000];
        assert_eq!(
            sha256_bytes_hex(&a1000),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn verifies_authenticode_on_embedded_signed_binary_and_rejects_unsigned_file() {
        let signed = Path::new(env!("CARGO_MANIFEST_DIR")).join(r"drivers\amd64\wireguard.dll");
        verify_authenticode_signature(&signed).expect("embedded Authenticode signature should pass");
        let tmp = std::env::temp_dir().join("larp_unsigned_trust_test.bin");
        let _guard = TempFileGuard(tmp.clone());
        fs::write(&tmp, b"not a signed PE or MSI").unwrap();
        assert!(verify_authenticode_signature(&tmp).is_err());
    }

    #[test]
    fn extracts_latest_singbox_amd64_zip_and_skips_legacy_win7() {
        let sample = r#"{
            "assets": [
                {
                    "name": "sing-box-1.14.10-windows-amd64-legacy-windows-7.zip",
                    "browser_download_url": "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64-legacy-windows-7.zip",
                    "digest": "sha256:0615b6a7a621676277ffefa463b6819ae23f531a4ac05ac71232a73b633ec043"
                },
                {
                    "name": "sing-box-1.14.10-windows-amd64.zip",
                    "browser_download_url": "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip",
                    "digest": "sha256:d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77"
                }
            ]
        }"#;
        let (url, sha) = extract_latest_singbox_zip_asset(sample).expect("should find zip asset");
        assert!(url.ends_with("sing-box-1.14.10-windows-amd64.zip"));
        assert!(!url.contains("legacy-windows-7"));
        assert_eq!(
            sha.as_deref(),
            Some("d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77")
        );
        let listing = "sing-box-1.14.10-windows-amd64/LICENSE\n../sing-box.exe\n/sing-box.exe\nsing-box-1.14.10-windows-amd64/sing-box.exe\n";
        assert_eq!(
            find_singbox_exe_entry(listing).as_deref(),
            Some("sing-box-1.14.10-windows-amd64/sing-box.exe")
        );
        assert_eq!(find_singbox_exe_entry("../sing-box.exe\n/sing-box.exe\n"), None);
    }

    #[test]
    #[ignore = "requires live Internet connectivity to upstream release servers"]
    fn live_fetches_and_verifies_upstream_msis() {
        let html = winhttp_get_text(OVPN_DOWNLOAD_PAGE_URL, OVPN_ALLOWED_HOSTS, 2 * 1024 * 1024)
            .expect("openvpn downloads html");
        let ovpn_url = extract_latest_openvpn_msi_url(&html).expect("openvpn msi url");
        let ovpn_tmp = std::env::temp_dir().join("larp_live_ovpn_test.msi");
        let _g1 = TempFileGuard(ovpn_tmp.clone());
        winhttp_download_file(&ovpn_url, OVPN_ALLOWED_HOSTS, &ovpn_tmp, 64 * 1024 * 1024)
            .expect("openvpn msi download");
        assert!(fs::metadata(&ovpn_tmp).unwrap().len() > 1_000_000);
        verify_authenticode_signature(&ovpn_tmp).expect("openvpn msi authenticode");

        let json = winhttp_get_text(AWG_RELEASES_API_URL, AWG_ALLOWED_HOSTS, 2 * 1024 * 1024)
            .expect("amneziawg github api json");
        let (awg_url, expected_sha) =
            extract_latest_amneziawg_msi_asset(&json).expect("amneziawg asset");
        let awg_tmp = std::env::temp_dir().join("larp_live_awg_test.msi");
        let _g2 = TempFileGuard(awg_tmp.clone());
        winhttp_download_file(&awg_url, AWG_ALLOWED_HOSTS, &awg_tmp, 64 * 1024 * 1024)
            .expect("amneziawg msi download");
        assert!(fs::metadata(&awg_tmp).unwrap().len() > 1_000_000);
        if let Some(expected) = expected_sha {
            let actual = sha256_file_hex(&awg_tmp).expect("sha256");
            assert_eq!(actual, expected);
        } else {
            verify_authenticode_signature(&awg_tmp).expect("amneziawg msi authenticode");
        }
    }
}
