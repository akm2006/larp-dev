use crate::config::{
    amneziawg_exe_path, config_path, is_singbox_ready, log_path, openvpn_exe_path,
    singbox_exe_path, to_wide, warp_cli_path, wireguard_dll_path, wireguard_exe_path,
    wintun_dll_path, AppConfig, Mode, APP_VERSION, SVC_CF_WARP, SVC_KILLSWITCH, SVC_MASQUE_WARP,
    SVC_NATIVE_WARP, SVC_SINGBOX,
};
use crate::pool::VpnServer;
use crate::rules::AdaptiveConfig;
use crate::scm::{query_state, SvcState};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    REG_SZ,
};

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | ':')
}

fn looks_like_ipv6(tok: &str) -> bool {
    let t = tok.trim_matches(|c| c == '[' || c == ']');
    let colons = t.matches(':').count();
    if colons < 2 {
        return false;
    }
    if Ipv6Addr::from_str(t).is_ok() {
        return true;
    }
    // Real uncompressed/partial IPv6 always has "::" OR 7 colons (rejects HH:MM:SS timestamps)
    if !t.contains("::") && colons < 7 {
        return false;
    }
    t.split(':')
        .all(|seg| seg.len() <= 4 && seg.chars().all(|c| c.is_ascii_hexdigit()))
}

fn looks_like_redactable_ipv4(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    if !parts.iter().all(|p| !p.is_empty() && p.parse::<u8>().is_ok()) {
        return false;
    }
    !matches!(tok, "127.0.0.1" | "0.0.0.0" | "255.255.255.255")
}

/// Redacts IPv4 addresses, IPv6 addresses, and Wi-Fi SSIDs while preserving timestamps & versions.
pub fn redact_sensitive(text: &str, known_ssids: &[String]) -> String {
    let mut s = text.to_string();
    for ssid in known_ssids {
        if !ssid.is_empty() {
            s = s.replace(ssid.as_str(), "<REDACTED_SSID>");
        }
    }

    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if is_token_char(ch) {
            let start = i;
            while i < chars.len() && is_token_char(chars[i]) {
                i += 1;
            }
            let raw_tok: String = chars[start..i].iter().collect();
            let prev_char = start.checked_sub(1).map(|idx| chars[idx]);
            let trimmed_tok = raw_tok.trim_end_matches(|c| c == '.' || c == ':');
            let suffix_len = raw_tok.len() - trimmed_tok.len();

            if looks_like_ipv6(trimmed_tok) {
                out.push_str("<REDACTED_IPV6>");
                out.push_str(&raw_tok[trimmed_tok.len()..]);
            } else if prev_char != Some('v')
                && prev_char != Some('V')
                && looks_like_redactable_ipv4(trimmed_tok)
            {
                out.push_str("<REDACTED_IP>");
                if suffix_len > 0 {
                    out.push_str(&raw_tok[trimmed_tok.len()..]);
                }
            } else if let Ok(_) = Ipv4Addr::from_str(trimmed_tok) {
                // loopback/zero kept intact
                out.push_str(&raw_tok);
            } else {
                out.push_str(&raw_tok);
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

fn read_windows_build_string() -> String {
    unsafe {
        let mut hkey = HKEY::default();
        let subkey = to_wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return "unknown".to_string();
        }

        let mut build_buf = [0u16; 64];
        let mut build_bytes = (build_buf.len() * 2) as u32;
        let mut sz_kind = REG_SZ;
        let bn_name = to_wide("CurrentBuildNumber");
        let build = if RegQueryValueExW(
            hkey,
            PCWSTR(bn_name.as_ptr()),
            None,
            Some(&mut sz_kind),
            Some(build_buf.as_mut_ptr() as *mut u8),
            Some(&mut build_bytes),
        )
        .is_ok()
        {
            let wlen = (build_bytes as usize / 2).min(build_buf.len());
            let end = build_buf[..wlen]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(wlen);
            String::from_utf16_lossy(&build_buf[..end])
        } else {
            "unknown".to_string()
        };

        let mut ubr: u32 = 0;
        let mut ubr_len = std::mem::size_of::<u32>() as u32;
        let mut dw_kind = REG_DWORD;
        let ubr_name = to_wide("UBR");
        let has_ubr = RegQueryValueExW(
            hkey,
            PCWSTR(ubr_name.as_ptr()),
            None,
            Some(&mut dw_kind),
            Some(&mut ubr as *mut u32 as *mut u8),
            Some(&mut ubr_len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);

        if has_ubr {
            format!("{build}.{ubr}")
        } else {
            build
        }
    }
}

pub fn build_diagnostics_report(
    cfg: &AppConfig,
    pool: &[VpnServer],
    active_mode: Mode,
    active_vpn_id: Option<&str>,
    current_ssid: Option<&str>,
    status_line: &str,
) -> String {
    let mut known_ssids = cfg.trusted_ssids.clone();
    if let Some(s) = current_ssid {
        if !s.is_empty() && !known_ssids.iter().any(|x| x == s) {
            known_ssids.push(s.to_string());
        }
    }

    let win_build = read_windows_build_string();
    let cf_svc = query_state(SVC_CF_WARP);
    let native_warp_svc = query_state(SVC_NATIVE_WARP);
    let masque_svc = query_state(SVC_MASQUE_WARP);
    let ks_svc = query_state(SVC_KILLSWITCH);
    let sb_svc = query_state(SVC_SINGBOX);
    let sb_ok = singbox_exe_path().is_some();
    let sb_ready = is_singbox_ready();
    let wg_dll_ok = wireguard_dll_path().is_some();
    let wt_dll_ok = wintun_dll_path().is_some();
    let wg_ok = wireguard_exe_path().is_some();
    let awg_ok = amneziawg_exe_path().is_some();
    let ovpn_ok = openvpn_exe_path().is_some();
    let warp_cli_ok = warp_cli_path().is_some();
    let ad = AdaptiveConfig::load();

    let mut report = String::new();
    report.push_str("=== LARP Diagnostics (Privacy-Sanitized) ===\n");
    report.push_str(&format!("LARP Version : {APP_VERSION}\n"));
    report.push_str(&format!("Windows Build: {win_build}\n"));
    report.push_str(&format!(
        "Active Mode  : {:?} (active_vpn={:?}, warp_transport={:?})\n",
        active_mode, active_vpn_id, cfg.warp_transport
    ));
    report.push_str(&format!("Status Line  : {status_line}\n"));
    report.push_str(&format!(
        "Adaptive Mode: enabled={} tun_mode={} default={} dpi={} packs={} custom_rules={} app_rules={} locked_apps={}\n",
        ad.enabled,
        ad.tun_mode,
        ad.default_plane.as_str(),
        ad.dpi_shield_on_direct,
        ad.enabled_packs.len(),
        ad.custom_rules.len(),
        ad.app_rules.len(),
        ad.locked_apps.len()
    ));
    report.push_str(&format!(
        "Backends     : NativeWARP={native_warp_svc:?}, Masque443={masque_svc:?}, wg_dll={wg_dll_ok}, wintun_dll={wt_dll_ok}, CloudflareWARP={cf_svc:?}, warp-cli={warp_cli_ok}, wireguard={wg_ok}, openvpn={ovpn_ok}, amneziawg={awg_ok}, sing-box={sb_ok} (svc={sb_svc:?}, ready={sb_ready}), killswitch={ks_svc:?}\n"
    ));

    report.push_str("\n--- Pool Summary (endpoints omitted) ---\n");
    if pool.is_empty() {
        report.push_str("(empty)\n");
    } else {
        for s in pool {
            let st = query_state(&s.service_name);
            let installed = st != SvcState::Missing;
            report.push_str(&format!(
                "- id={} engine={:?} installed={} state={st:?} country={}\n",
                s.id, s.engine, installed, s.country
            ));
        }
    }

    report.push_str(&format!(
        "\n--- Config ({}) ---\n",
        config_path().file_name().unwrap_or_default().to_string_lossy()
    ));
    let mut sanitized_cfg = cfg.clone();
    sanitized_cfg.trusted_ssids = cfg
        .trusted_ssids
        .iter()
        .enumerate()
        .map(|(i, _)| format!("TRUSTED_{i}"))
        .collect();
    report.push_str(&sanitized_cfg.serialize());

    report.push_str("\n--- Recent Log (last 40 lines) ---\n");
    if let Ok(raw_log) = fs::read_to_string(log_path()) {
        let lines: Vec<&str> = raw_log.lines().collect();
        let start = lines.len().saturating_sub(40);
        for line in &lines[start..] {
            report.push_str(line);
            report.push('\n');
        }
    } else {
        report.push_str("(no log file)\n");
    }

    redact_sensitive(&report, &known_ssids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_ipv4_ipv6_and_ssids_preserving_timestamps_and_versions() {
        let sample = "[2026-12-12 17:27:02] LARP v1.1.0 started\n\
                      Verified Vpn (sg1): ip=198.51.100.11 loc=SG\n\
                      Verified Warp: ip=2a09:bac5:3ad9::26 colo=BOM\n\
                      Joined Wi-Fi MyHomeNet_5G on 127.0.0.1\n";
        let red = redact_sensitive(sample, &["MyHomeNet_5G".to_string()]);
        assert!(red.contains("[2026-12-12 17:27:02]"));
        assert!(red.contains("v1.1.0"));
        assert!(red.contains("127.0.0.1"));
        assert!(!red.contains("198.51.100.11"));
        assert!(!red.contains("2a09:bac5:3ad9::26"));
        assert!(!red.contains("MyHomeNet_5G"));
        assert!(red.contains("<REDACTED_IP>"));
        assert!(red.contains("<REDACTED_IPV6>"));
        assert!(red.contains("<REDACTED_SSID>"));
    }

    #[test]
    fn redacts_bracketed_ipv6_with_port_and_ignores_non_ip_numbers() {
        let s = "Endpoint=[2001:db8::1]:51820 zero=0.0.0.0 bogus=999.1.2.3 pub=198.51.100.42";
        let red = redact_sensitive(s, &[]);
        assert!(red.contains("<REDACTED_IPV6>"));
        assert!(red.contains("0.0.0.0"));
        assert!(red.contains("999.1.2.3"));
        assert!(!red.contains("198.51.100.42"));
    }

    #[test]
    fn preserves_hhmmss_timestamps_and_redacts_link_local_ipv6() {
        let s = "[2026-12-12 00:05:59] link=fe80::1ff:fe23:4567:890a";
        let red = redact_sensitive(s, &[]);
        assert!(red.contains("[2026-12-12 00:05:59]"));
        assert!(!red.contains("fe80::1ff"));
        assert!(red.contains("<REDACTED_IPV6>"));
    }
}
