use super::*;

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

pub fn extract_endpoint_host_port(endpoint: &str) -> Result<(String, u16), String> {
    crate::netutil::parse_host_port(endpoint)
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

pub(super) fn strip_inline_comment(val: &str) -> &str {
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

pub(super) fn is_amneziawg_key(lower_key: &str) -> bool {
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

pub(super) fn is_safe_interface_key(lower_key: &str) -> bool {
    matches!(
        lower_key,
        "privatekey" | "address" | "dns" | "mtu" | "table" | "listenport"
    ) || is_amneziawg_key(lower_key)
}

pub(super) fn is_safe_peer_key(lower_key: &str) -> bool {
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

pub(super) fn is_disallowed_ovpn_directive(key: &str) -> bool {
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

pub(super) fn is_inline_ovpn_tag(tag: &str) -> bool {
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
    if needs_auth && !auth_written {
        if let Some(auth_path) = auth_file_path {
            let escaped = auth_path.replace('\\', "\\\\");
            out_lines.push(format!("auth-user-pass \"{escaped}\""));
        }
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
pub(super) fn is_safe_zip_relative_path(entry: &str) -> bool {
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

pub(super) struct TempExtractDir(pub(super) PathBuf);
impl Drop for TempExtractDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn extract_zip_vpn_configs(zip_path: &Path) -> Result<(Vec<PathBuf>, TempExtractDir), String> {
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

