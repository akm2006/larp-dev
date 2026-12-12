use crate::config::{
    amneziawg_exe_path, app_data_dir, local_timestamp, set_autostart, to_wide, wireguard_exe_path,
    APP_VERSION, PROGRAMDATA_DIR, SVC_CF_WARP,
};
use crate::pool::{
    load_vpn_pool_from, save_vpn_pool_to, vpn_pool_path, TunnelEngine, VpnServer,
};
use crate::scm::{
    get_service_sddl, grant_user_service_control_sddl, query_state, set_service_sddl,
    stop_service_and_wait, SvcState,
};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, HWND, LPARAM, WPARAM};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_SZ,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
    SERVICE_START, SERVICE_STOP,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_ALLOWMULTISELECT, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, PostMessageW, RegisterWindowMessageW, SW_HIDE, SW_SHOWNORMAL,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WARP_SDDL_BACKUP: &str = "cloudflarewarp-sddl.bak";
const WARP_GUI_RUN_BACKUP: &str = "warp-gui-run.bak";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTunnelConfig {
    pub id: String,
    pub label: String,
    pub country: String,
    pub endpoint_host: String,
    pub engine: TunnelEngine,
    pub sanitized_text: String,
}

/// Validates S-1-5-21-... domain/local user SID strings strictly to prevent SDDL injection.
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

pub fn extract_endpoint_host(endpoint: &str) -> Result<String, String> {
    let ep = endpoint.trim();
    if ep.is_empty() {
        return Err("Missing Peer Endpoint".to_string());
    }
    if let Some(rest) = ep.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once(']') else {
            return Err(format!("Invalid IPv6 Endpoint: {ep}"));
        };
        if host.is_empty() || !port_part.starts_with(':') {
            return Err(format!("Invalid IPv6 Endpoint port: {ep}"));
        }
        return Ok(host.to_string());
    }
    let Some((host, port)) = ep.rsplit_once(':') else {
        return Err(format!("Endpoint missing :port: {ep}"));
    };
    if host.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Invalid Endpoint: {ep}"));
    }
    Ok(host.to_string())
}

fn infer_country_code(text: &str) -> String {
    for token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.len() == 2 && token.chars().all(|c| c.is_ascii_uppercase()) {
            return token.to_string();
        }
        if token.len() >= 2 && token.len() <= 3 && token.chars().all(|c| c.is_ascii_alphabetic()) {
            let up = token.to_ascii_uppercase();
            if matches!(
                up.as_str(),
                "SG" | "JP" | "NL" | "US" | "UK" | "GB" | "DE" | "FR" | "CH" | "CA" | "AU" | "IN"
                    | "SE" | "NO" | "FI" | "HK" | "KR" | "TW" | "RO" | "PL" | "BR" | "IT" | "ES"
            ) {
                return up;
            }
        }
    }
    "VPN".to_string()
}

fn make_safe_id(stem: &str) -> String {
    let mut id: String = stem
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .take(14)
        .collect();
    if id.is_empty() {
        id = "node".to_string();
    }
    id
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

/// Parses and security-sanitizes a WireGuard / AmneziaWG `.conf` file before privileged install.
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
        if trimmed
            .bytes()
            .any(|b| b < 0x20 && b != b'\t')
        {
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
        let val = v.trim();
        let lower = key.to_ascii_lowercase();

        if matches!(lower.as_str(), "preup" | "postup" | "predown" | "postdown") {
            return Err(format!(
                "Security check blocked command directive '{key}' (PreUp/PostUp/PreDown/PostDown are disallowed)"
            ));
        }

        match sec {
            Section::Interface => {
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
    let endpoint_host = extract_endpoint_host(&endpoint_raw)?;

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
        engine,
        sanitized_text: out,
    })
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
    let filter: Vec<u16> = "WireGuard / AmneziaWG Configs (*.conf)\0*.conf\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide("Select WireGuard or AmneziaWG Config(s)");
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

pub fn launch_winget_install(package_id: &str) -> Result<(), String> {
    if !matches!(package_id, "Cloudflare.Warp" | "WireGuard.WireGuard") {
        return Err(format!("Disallowed package id: {package_id}"));
    }
    let cmd_str = format!(
        "winget install -e --id {package_id} --accept-package-agreements --accept-source-agreements & echo. & echo Installation finished. You can close this window - LARP Setup updates automatically. & pause"
    );
    Command::new("cmd.exe")
        .args(["/c", &cmd_str])
        .spawn()
        .map_err(|e| format!("Failed launching winget installer: {e}"))?;
    Ok(())
}

pub fn can_control_warp_without_admin() -> bool {
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return false;
        };
        let wide = to_wide(SVC_CF_WARP);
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

fn append_setup_log(msg: &str) {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    let _ = fs::create_dir_all(&dir);
    let p = dir.join("setup.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(p) {
        use std::io::Write;
        let _ = writeln!(f, "[{}] {msg}", local_timestamp());
    }
}

fn collect_conf_files(inputs: &[String]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for raw in inputs {
        let p = PathBuf::from(raw);
        if p.is_file() {
            files.push(p);
        } else if p.is_dir() {
            if let Ok(rd) = fs::read_dir(&p) {
                for entry in rd.flatten() {
                    let ep = entry.path();
                    if ep.is_file()
                        && ep
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
                    {
                        files.push(ep);
                    }
                }
            }
        }
    }
    files
}

fn service_name_for(engine: TunnelEngine, tunnel_name: &str) -> String {
    match engine {
        TunnelEngine::WireGuard => format!("WireGuardTunnel${tunnel_name}"),
        TunnelEngine::AmneziaWg => format!("AmneziaWGTunnel${tunnel_name}"),
    }
}

fn exe_for(engine: TunnelEngine) -> Result<PathBuf, String> {
    match engine {
        TunnelEngine::WireGuard => wireguard_exe_path().ok_or_else(|| {
            "WireGuard for Windows (C:\\Program Files\\WireGuard\\wireguard.exe) is not installed"
                .to_string()
        }),
        TunnelEngine::AmneziaWg => amneziawg_exe_path().ok_or_else(|| {
            "AmneziaWG for Windows (C:\\Program Files\\AmneziaWG\\amneziawg.exe) is not installed"
                .to_string()
        }),
    }
}

pub fn run_import(
    inputs: &[String],
    user_sid: &str,
    pool_path: &Path,
    force_mtu_1280: bool,
) -> Result<(), String> {
    if !is_valid_user_sid(user_sid) {
        return Err(format!("Invalid user SID: {user_sid}"));
    }
    let files = collect_conf_files(inputs);
    if files.is_empty() {
        return Err("No .conf files found to import".to_string());
    }

    let pd_dir = ensure_locked_programdata_dir()?;
    let mut pool = load_vpn_pool_from(pool_path);
    let mut imported_services: Vec<String> = Vec::new();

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
        let parsed = sanitize_wireguard_conf(&raw, stem, force_mtu_1280)?;
        let exe = exe_for(parsed.engine)?;

        let base_id = parsed.id.clone();
        let mut id = base_id.clone();
        let mut suffix = 2u32;
        while let Some(existing) = pool.iter().find(|s| s.id == id) {
            // Re-import updates same node in place only if label or endpoint matches a previous LARP import
            let expected_svc = service_name_for(parsed.engine, &format!("larp_{id}"));
            if existing.service_name == expected_svc
                && (existing.endpoint_ip == parsed.endpoint_host || existing.label == parsed.label)
            {
                break;
            }
            id = format!("{}{}", base_id, suffix);
            suffix += 1;
        }
        let tunnel_name = format!("larp_{id}");
        let service_name = service_name_for(parsed.engine, &tunnel_name);
        let conf_dst = pd_dir.join(format!("{tunnel_name}.conf"));

        if query_state(&service_name) != SvcState::Missing {
            let _ = stop_service_and_wait(&service_name, Duration::from_secs(8));
            let _ = run_hidden(&exe, &["/uninstalltunnelservice", &tunnel_name]);
        }

        fs::write(&conf_dst, &parsed.sanitized_text)
            .map_err(|e| format!("Failed writing {}: {e}", conf_dst.display()))?;

        let conf_str = conf_dst.to_string_lossy().into_owned();
        run_hidden(&exe, &["/installtunnelservice", &conf_str])?;
        let _ = run_hidden(Path::new("sc.exe"), &["config", &service_name, "start=", "demand"]);
        if let Err(e) = stop_service_and_wait(&service_name, Duration::from_secs(12)) {
            append_setup_log(&format!(
                "Warning stopping newly imported {service_name}: {e}"
            ));
        }
        imported_services.push(service_name.clone());

        let base_sddl = get_service_sddl(&service_name)?;
        let new_sddl = grant_user_service_control_sddl(&base_sddl, user_sid)?;
        set_service_sddl(&service_name, &new_sddl)?;

        let entry = VpnServer {
            id: id.clone(),
            service_name: service_name.clone(),
            label: parsed.label,
            country: parsed.country,
            endpoint_ip: parsed.endpoint_host,
            engine: parsed.engine,
        };
        if let Some(slot) = pool.iter_mut().find(|s| s.id == id) {
            *slot = entry;
        } else {
            pool.push(entry);
        }
        append_setup_log(&format!("Imported {id} ({service_name}) for {user_sid}"));
    }

    for svc in &imported_services {
        if query_state(svc) != SvcState::Stopped {
            if let Err(e) = stop_service_and_wait(svc, Duration::from_secs(8)) {
                append_setup_log(&format!("Final stop sweep warning for {svc}: {e}"));
            }
        }
    }

    save_vpn_pool_to(pool_path, &pool)?;
    notify_running_tray_reload();
    Ok(())
}

pub fn run_remove(id: &str, pool_path: &Path) -> Result<(), String> {
    let mut pool = load_vpn_pool_from(pool_path);
    let Some(idx) = pool.iter().position(|s| s.id == id) else {
        return Err(format!("Tunnel id '{id}' not found in pool"));
    };
    let srv = pool.remove(idx);
    if let Some((_, tunnel_name)) = srv.service_name.split_once('$') {
        let _ = stop_service_and_wait(&srv.service_name, Duration::from_secs(8));
        if let Ok(exe) = exe_for(srv.engine) {
            let _ = run_hidden(&exe, &["/uninstalltunnelservice", tunnel_name]);
        }
        let conf_file = PathBuf::from(PROGRAMDATA_DIR).join(format!("{tunnel_name}.conf"));
        let _ = fs::remove_file(conf_file);
    }
    save_vpn_pool_to(pool_path, &pool)?;
    notify_running_tray_reload();
    append_setup_log(&format!("Removed tunnel {id}"));
    Ok(())
}

fn find_run_entries_for_warp(root: HKEY) -> Vec<(String, String)> {
    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    let mut matches = Vec::new();
    unsafe {
        let mut hkey = HKEY::default();
        let sub = to_wide(RUN_SUBKEY);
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
                if low_n.contains("cloudflare warp") || low_v.contains("cloudflare warp.exe") {
                    matches.push((name, val));
                }
            }
        }
        let _ = RegCloseKey(hkey);
    }
    matches
}

fn disable_warp_gui_autostart_if_present(pd_dir: &Path) {
    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    let bak_path = pd_dir.join(WARP_GUI_RUN_BACKUP);
    let mut lines = Vec::new();

    for (tag, root) in [("HKLM", HKEY_LOCAL_MACHINE), ("HKCU", HKEY_CURRENT_USER)] {
        for (name, val) in find_run_entries_for_warp(root) {
            lines.push(format!("{tag}\t{name}\t{val}"));
            unsafe {
                let mut hkey = HKEY::default();
                let sub = to_wide(RUN_SUBKEY);
                if RegOpenKeyExW(root, PCWSTR(sub.as_ptr()), 0, KEY_SET_VALUE, &mut hkey).is_ok() {
                    let wname = to_wide(&name);
                    let _ = RegDeleteValueW(hkey, PCWSTR(wname.as_ptr()));
                    let _ = RegCloseKey(hkey);
                }
            }
            append_setup_log(&format!("Disabled WARP GUI autostart ({tag}\\{name})"));
        }
    }

    if !lines.is_empty() && !bak_path.exists() {
        let _ = fs::write(&bak_path, lines.join("\n"));
    }
}

fn restore_warp_gui_autostart_if_backed_up() {
    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    let bak_path = PathBuf::from(PROGRAMDATA_DIR).join(WARP_GUI_RUN_BACKUP);
    let Ok(raw) = fs::read_to_string(&bak_path) else {
        return;
    };
    for line in raw.lines() {
        let parts: Vec<&str> = line.splitn(3, '\t').collect();
        if parts.len() != 3 {
            continue;
        }
        let root = if parts[0] == "HKLM" {
            HKEY_LOCAL_MACHINE
        } else {
            HKEY_CURRENT_USER
        };
        unsafe {
            let mut hkey = HKEY::default();
            let sub = to_wide(RUN_SUBKEY);
            if RegOpenKeyExW(root, PCWSTR(sub.as_ptr()), 0, KEY_SET_VALUE, &mut hkey).is_ok() {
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
    let _ = run_hidden(Path::new("sc.exe"), &["config", SVC_CF_WARP, "start=", "demand"]);
    let new_sddl = grant_user_service_control_sddl(&current_sddl, user_sid)?;
    set_service_sddl(SVC_CF_WARP, &new_sddl)?;
    disable_warp_gui_autostart_if_present(&pd_dir);
    // Close any Flutter GUI auto-launched by a fresh Cloudflare WARP installer and park daemon idle
    let _ = run_hidden(Path::new("taskkill.exe"), &["/F", "/IM", "Cloudflare WARP.exe"]);
    let _ = stop_service_and_wait(SVC_CF_WARP, Duration::from_secs(10));
    append_setup_log(&format!("Enabled headless CloudflareWARP DACL for {user_sid}"));
    notify_running_tray_reload();
    Ok(())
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

pub fn run_uninstall(pool_path: &Path) -> Result<(), String> {
    let pool = load_vpn_pool_from(pool_path);
    for srv in &pool {
        if let Some((_, tunnel_name)) = srv.service_name.split_once('$') {
            if tunnel_name.starts_with("larp_") {
                let _ = stop_service_and_wait(&srv.service_name, Duration::from_secs(8));
                if let Ok(exe) = exe_for(srv.engine) {
                    let _ = run_hidden(&exe, &["/uninstalltunnelservice", tunnel_name]);
                }
            }
        }
    }
    if PathBuf::from(PROGRAMDATA_DIR).join(WARP_SDDL_BACKUP).exists() {
        let _ = stop_service_and_wait(SVC_CF_WARP, Duration::from_secs(8));
        let _ = run_disable_warp();
    }
    let _ = fs::remove_dir_all(PROGRAMDATA_DIR);
    let _ = set_autostart(false);
    Ok(())
}

/// Processes setup CLI flags BEFORE single-instance mutex so CLI calls work while tray is open.
pub fn try_handle_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    let mut import_paths: Vec<String> = Vec::new();
    let mut remove_id: Option<String> = None;
    let mut enable_warp = false;
    let mut disable_warp = false;
    let mut uninstall = false;
    let mut force_mtu = false;
    let mut show_wizard = false;
    let mut show_flyout = false;
    let mut user_sid: Option<String> = None;
    let mut pool_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("larp {APP_VERSION}");
                return Some(0);
            }
            "--help" | "-h" => {
                println!(
                    "LARP {APP_VERSION} — Lightweight Adaptive Routing Panel\n\
                     Usage:\n  larp.exe                          Start tray app\n  \
                     larp.exe --wizard                 Open First-Run Setup Wizard\n  \
                     larp.exe --import <path>...       Import WireGuard/AmneziaWG .conf file(s)\n  \
                     larp.exe --remove <id>            Remove an imported tunnel\n  \
                     larp.exe --enable-warp            Grant non-admin control of CloudflareWARP\n  \
                     larp.exe --disable-warp           Restore CloudflareWARP permissions\n  \
                     larp.exe --uninstall              Remove LARP-managed services & autostart\n\
                     Options:\n  --user-sid <SID>  --pool-path <file>  --mtu-1280"
                );
                return Some(0);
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
            "--mtu-1280" => force_mtu = true,
            "--enable-warp" => enable_warp = true,
            "--disable-warp" => disable_warp = true,
            "--uninstall" => uninstall = true,
            _ => {}
        }
        i += 1;
    }

    if (show_wizard || show_flyout)
        && import_paths.is_empty()
        && !enable_warp
        && !disable_warp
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
                    return Some(0);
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

    let res: Result<(), String> = if !import_paths.is_empty() || enable_warp {
        let Some(ref sid) = resolved_sid else {
            append_setup_log("CLI setup error: Missing --user-sid and could not detect caller SID");
            return Some(1);
        };
        let mut combined = Ok(());
        if enable_warp {
            combined = run_enable_warp(sid);
        }
        if combined.is_ok() && !import_paths.is_empty() {
            combined = run_import(&import_paths, sid, &resolved_pool, force_mtu);
        }
        combined
    } else if let Some(ref id) = remove_id {
        run_remove(id, &resolved_pool)
    } else if disable_warp {
        run_disable_warp()
    } else if uninstall {
        run_uninstall(&resolved_pool)
    } else {
        return None;
    };

    match res {
        Ok(()) => Some(0),
        Err(e) => {
            append_setup_log(&format!("CLI setup error: {e}"));
            eprintln!("LARP setup error: {e}");
            Some(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn parses_official_proton_vpn_conf_label_without_metadata_noise() {
        let conf = "[Interface]\n\
                    # Key for MyLaptop\n\
                    # Bouncing = 4\n\
                    # NetShield = 1\n\
                    # Moderate NAT = off\n\
                    # NAT-PMP (Port Forwarding) = off\n\
                    # VPN Accelerator = on\n\
                    PrivateKey = AAAA=\n\
                    Address = 10.2.0.2/32\n\
                    DNS = 10.2.0.1\n\n\
                    [Peer]\n\
                    # SG-FREE#21\n\
                    PublicKey = BBBB=\n\
                    AllowedIPs = 0.0.0.0/0\n\
                    Endpoint = 198.51.100.75:51820\n";
        let p = sanitize_wireguard_conf(conf, "wg-SG-FREE-21", true).expect("valid proton conf");
        assert_eq!(p.label, "SG-FREE#21");
        assert_eq!(p.country, "SG");
        assert!(p.sanitized_text.contains("MTU = 1280"));
    }

    #[test]
    fn sanitizes_valid_wireguard_and_injects_mtu() {
        let conf = "# Proton SG-FREE#11\n\
                    [Interface]\nPrivateKey = AAAA=\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\
                    [Peer]\nPublicKey = BBBB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 149.50.211.154:51820\n";
        let p = sanitize_wireguard_conf(conf, "sg-free-11", true).expect("valid conf");
        assert_eq!(p.engine, TunnelEngine::WireGuard);
        assert_eq!(p.endpoint_host, "149.50.211.154");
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
}
