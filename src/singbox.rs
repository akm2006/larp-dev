use crate::apps::normalize_slashes;
use crate::config::{
    local_timestamp, to_wide, PROGRAMDATA_DIR, PROGRAMDATA_SINGBOX_EXE, SVC_SINGBOX,
};
use crate::netutil::{json_quote as json_escape, parse_host_port};
use crate::pool::{load_vpn_pool_from, TunnelEngine, VpnServer};
use crate::rules::{AdaptiveConfig, AdaptivePlane, BUILTIN_PACKS};
use crate::wgnt::{encode_base64, parse_wg_conf, NativeWgConfig};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, NO_ERROR};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SINGBOX_USERDIR_FILE: &str = "singbox_userdir.txt";
pub const SINGBOX_RUNTIME_FILE: &str = "singbox_runtime.ini";
const SINGBOX_CONFIG_FILE: &str = "singbox.json";
const SINGBOX_LOG_FILE: &str = "singbox.log";

static SB_STOP_REQ: AtomicBool = AtomicBool::new(false);
static SB_STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
static SB_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);

pub fn singbox_userdir_path() -> PathBuf {
    PathBuf::from(PROGRAMDATA_DIR).join(SINGBOX_USERDIR_FILE)
}

fn singbox_config_path() -> PathBuf {
    PathBuf::from(PROGRAMDATA_DIR).join(SINGBOX_CONFIG_FILE)
}

fn singbox_log_path() -> PathBuf {
    PathBuf::from(PROGRAMDATA_DIR).join(SINGBOX_LOG_FILE)
}

fn append_sb_log(msg: &str) {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("setup.log"))
    {
        let _ = writeln!(f, "[{}] [singbox-svc] {msg}", local_timestamp());
    }
}

fn json_str_array(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", parts.join(", "))
}

fn parse_endpoint_host_port(raw: &str) -> Result<(String, u16), String> {
    parse_host_port(raw)
}

fn as_ip_cidr(pattern: &str) -> Option<String> {
    let p = pattern.trim().trim_matches(['[', ']']);
    if let Some((ip_s, pref_s)) = p.split_once('/') {
        let pref: u8 = pref_s.parse().ok()?;
        if ip_s.parse::<Ipv4Addr>().is_ok() && pref <= 32 {
            return Some(format!("{ip_s}/{pref}"));
        }
        if ip_s.parse::<Ipv6Addr>().is_ok() && pref <= 128 {
            return Some(format!("{ip_s}/{pref}"));
        }
        return None;
    }
    if let Ok(ip) = p.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => Some(format!("{v4}/32")),
            IpAddr::V6(v6) => Some(format!("{v6}/128")),
        };
    }
    None
}

fn resolve_outbound_tag(
    plane: AdaptivePlane,
    target_vpn: Option<&str>,
    available_tags: &[String],
) -> Option<String> {
    match plane {
        AdaptivePlane::Direct | AdaptivePlane::DpiDirect => Some("direct".to_string()),
        AdaptivePlane::Warp => available_tags
            .iter()
            .any(|t| t == "warp")
            .then(|| "warp".to_string()),
        AdaptivePlane::Vpn => {
            if let Some(target) = target_vpn {
                let pinned = format!("vpn_{target}");
                if available_tags.iter().any(|t| t == &pinned) {
                    return Some(pinned);
                }
            }
            available_tags
                .iter()
                .any(|t| t == "vpn")
                .then(|| "vpn".to_string())
        }
    }
}

fn render_wg_endpoint(tag: &str, wg: &NativeWgConfig) -> Result<String, String> {
    let (ep_host, ep_port) = parse_endpoint_host_port(&wg.endpoint_raw)?;
    let addrs: Vec<String> = wg
        .addresses
        .iter()
        .map(|a| format!("{}/{}", a.addr, a.prefix))
        .collect();
    if addrs.is_empty() {
        return Err(format!("WireGuard config '{tag}' has no Interface Address"));
    }
    let priv_b64 = encode_base64(&wg.private_key);
    let pub_b64 = encode_base64(&wg.peer_public_key);
    let mtu = wg.mtu.unwrap_or(1280).clamp(1200, 1500);
    let keepalive = if wg.persistent_keepalive > 0 {
        wg.persistent_keepalive
    } else {
        25
    };
    let psk_line = match wg.preshared_key {
        Some(psk) => format!(",\n          \"pre_shared_key\": {}", json_escape(&encode_base64(&psk))),
        None => String::new(),
    };

    Ok(format!(
        "    {{\n      \"type\": \"wireguard\",\n      \"tag\": {},\n      \"system\": false,\n      \"mtu\": {mtu},\n      \"address\": {},\n      \"private_key\": {},\n      \"peers\": [\n        {{\n          \"address\": {},\n          \"port\": {ep_port},\n          \"public_key\": {}{psk_line},\n          \"allowed_ips\": [\"0.0.0.0/0\", \"::/0\"],\n          \"persistent_keepalive_interval\": {keepalive}\n        }}\n      ]\n    }}",
        json_escape(tag),
        json_str_array(&addrs),
        json_escape(&priv_b64),
        json_escape(&ep_host),
        json_escape(&pub_b64),
    ))
}

/// Generates a strict `sing-box` v1.12–v1.14 compliant JSON config combining LARP's
/// Websites (domains/CIDRs/packs), Apps (`process_path`), WARP, VPN, and Direct lanes.
fn generate_singbox_config(
    acfg: &AdaptiveConfig,
    warp_conf: Option<&NativeWgConfig>,
    vpn_confs: &[(&str, &NativeWgConfig)],
    ovpn_socks_port: Option<u16>,
) -> Result<String, String> {
    let mut endpoint_blocks: Vec<String> = Vec::new();
    let mut available_tags: Vec<String> = vec!["direct".to_string()];
    let mut has_ipv6_tunnel = false;

    if let Some(wg) = warp_conf {
        endpoint_blocks.push(render_wg_endpoint("warp", wg)?);
        available_tags.push("warp".to_string());
        if wg.addresses.iter().any(|a| a.addr.is_ipv6()) {
            has_ipv6_tunnel = true;
        }
    }

    for (tag, wg) in vpn_confs {
        if available_tags.iter().any(|t| t == *tag) {
            continue;
        }
        endpoint_blocks.push(render_wg_endpoint(tag, wg)?);
        available_tags.push((*tag).to_string());
        if wg.addresses.iter().any(|a| a.addr.is_ipv6()) {
            has_ipv6_tunnel = true;
        }
    }

    let mut outbound_blocks: Vec<String> = vec!["    { \"type\": \"direct\", \"tag\": \"direct\" }".to_string()];
    if let Some(port) = ovpn_socks_port {
        if port >= 1024 && !available_tags.iter().any(|t| t == "vpn") {
            outbound_blocks.push(format!(
                "    {{ \"type\": \"socks\", \"tag\": \"vpn\", \"server\": \"127.0.0.1\", \"server_port\": {port} }}"
            ));
            available_tags.push("vpn".to_string());
        }
    }

    let has_warp = available_tags.iter().any(|t| t == "warp");
    let has_vpn = available_tags.iter().any(|t| t == "vpn");

    let final_tag = resolve_outbound_tag(acfg.default_plane, None, &available_tags)
        .unwrap_or_else(|| "direct".to_string());

    let final_has_v6 = match final_tag.as_str() {
        "direct" => true,
        "warp" => warp_conf
            .map(|w| w.addresses.iter().any(|a| a.addr.is_ipv6()))
            .unwrap_or(false),
        other => vpn_confs
            .iter()
            .find(|(t, _)| *t == other)
            .map(|(_, w)| w.addresses.iter().any(|a| a.addr.is_ipv6()))
            .unwrap_or(false),
    };

    let tun_addrs = if has_ipv6_tunnel || final_tag == "direct" {
        "[\"172.19.0.1/30\", \"fdfe:dcba:9876::1/126\"]"
    } else {
        "[\"172.19.0.1/30\"]"
    };

    // --- DNS Servers & Rules ---
    let mut dns_servers = vec!["      { \"tag\": \"dns_local\", \"type\": \"local\" }".to_string()];
    if has_warp {
        dns_servers.push(
            "      { \"tag\": \"dns_warp\", \"type\": \"udp\", \"server\": \"1.1.1.1\", \"server_port\": 53, \"detour\": \"warp\" }".to_string(),
        );
    }
    if has_vpn {
        dns_servers.push(
            "      { \"tag\": \"dns_vpn\", \"type\": \"udp\", \"server\": \"1.1.1.1\", \"server_port\": 53, \"detour\": \"vpn\" }".to_string(),
        );
    }

    let mut custom_domain_entries: Vec<(String, String, String)> = Vec::new();
    let mut custom_domains_lower: HashSet<String> = HashSet::new();
    let mut route_cidr_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut pack_domain_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut pack_dns_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut app_path_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();

    let local_domains: Vec<String> = ["localhost", "local", "lan", "home.arpa"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let local_set: HashSet<String> = local_domains.iter().cloned().collect();

    // Per-app rules (highest user routing priority after anti-loop + private LAN)
    for ar in &acfg.app_rules {
        let Some(tag) = resolve_outbound_tag(ar.plane, ar.target_vpn.as_deref(), &available_tags)
        else {
            continue;
        };
        let norm = normalize_slashes(&ar.exe_path);
        if norm.is_empty() {
            continue;
        }
        let list = app_path_groups.entry(tag).or_default();
        if !list.iter().any(|p| p.eq_ignore_ascii_case(&norm)) {
            list.push(norm);
        }
    }

    // Custom site / IP / CIDR rules (sorted longest-suffix first so specific overrides win!)
    for r in &acfg.custom_rules {
        let Some(tag) = resolve_outbound_tag(r.plane, r.target_vpn.as_deref(), &available_tags)
        else {
            continue;
        };
        if let Some(cidr) = as_ip_cidr(&r.pattern) {
            let list = route_cidr_groups.entry(tag).or_default();
            if !list.contains(&cidr) {
                list.push(cidr);
            }
        } else {
            let dom = r
                .pattern
                .trim()
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if !dom.is_empty() && custom_domains_lower.insert(dom.clone()) {
                let dns_tag = if tag == "warp" && has_warp {
                    "dns_warp"
                } else if (tag == "vpn" || tag.starts_with("vpn_")) && has_vpn {
                    "dns_vpn"
                } else {
                    "dns_local"
                };
                custom_domain_entries.push((dom, tag, dns_tag.to_string()));
            }
        }
    }
    custom_domain_entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

    // Curated domain packs (skip domains overridden by explicit custom rules)
    for pack in BUILTIN_PACKS {
        if !acfg.is_pack_enabled(pack.id) {
            continue;
        }
        let Some(tag) = resolve_outbound_tag(pack.plane, None, &available_tags) else {
            continue;
        };
        let dns_tag = if tag == "warp" && has_warp {
            "dns_warp"
        } else if tag == "vpn" && has_vpn {
            "dns_vpn"
        } else {
            "dns_local"
        };
        let plist = pack_domain_groups.entry(tag).or_default();
        let dlist = pack_dns_groups.entry(dns_tag.to_string()).or_default();
        for dom in pack.domains {
            let ds = dom.to_ascii_lowercase();
            if custom_domains_lower.contains(&ds) {
                continue;
            }
            if !plist.contains(&ds) {
                plist.push(ds.clone());
            }
            if !local_set.contains(&ds) && !dlist.contains(&ds) {
                dlist.push(ds);
            }
        }
    }

    // DNS rule precedence: local domains -> custom rules (most specific first) -> packs
    let mut dns_rules = vec![format!(
        "      {{ \"domain_suffix\": {}, \"server\": \"dns_local\" }}",
        json_str_array(&local_domains)
    )];
    let mut cur_dns_tag: Option<&str> = None;
    let mut cur_dns_batch: Vec<String> = Vec::new();
    for (dom, _out_tag, dns_tag) in &custom_domain_entries {
        if cur_dns_tag == Some(dns_tag.as_str()) {
            cur_dns_batch.push(dom.clone());
        } else {
            if let Some(prev_tag) = cur_dns_tag {
                dns_rules.push(format!(
                    "      {{ \"domain_suffix\": {}, \"server\": {} }}",
                    json_str_array(&cur_dns_batch),
                    json_escape(prev_tag)
                ));
            }
            cur_dns_tag = Some(dns_tag.as_str());
            cur_dns_batch = vec![dom.clone()];
        }
    }
    if let Some(prev_tag) = cur_dns_tag {
        dns_rules.push(format!(
            "      {{ \"domain_suffix\": {}, \"server\": {} }}",
            json_str_array(&cur_dns_batch),
            json_escape(prev_tag)
        ));
    }
    for (srv_tag, domains) in &pack_dns_groups {
        if domains.is_empty() {
            continue;
        }
        dns_rules.push(format!(
            "      {{ \"domain_suffix\": {}, \"server\": {} }}",
            json_str_array(domains),
            json_escape(srv_tag)
        ));
    }

    let dns_final = if final_tag == "warp" && has_warp {
        "dns_warp"
    } else if final_tag == "vpn" && has_vpn {
        "dns_vpn"
    } else {
        "dns_local"
    };
    let dns_strategy = if final_has_v6 {
        "prefer_ipv4"
    } else {
        "ipv4_only"
    };

    // --- Route Rules ---
    let mut route_rules = vec![
        "      { \"action\": \"sniff\" }".to_string(),
        "      { \"protocol\": \"dns\", \"action\": \"hijack-dns\" }".to_string(),
        "      { \"process_name\": [\"larp.exe\", \"larp-svc.exe\", \"sing-box.exe\", \"openvpn.exe\"], \"outbound\": \"direct\" }".to_string(),
        "      { \"ip_is_private\": true, \"outbound\": \"direct\" }".to_string(),
    ];

    for (tag, paths) in &app_path_groups {
        if !paths.is_empty() {
            route_rules.push(format!(
                "      {{ \"process_path\": {}, \"outbound\": {} }}",
                json_str_array(paths),
                json_escape(tag)
            ));
        }
    }
    for (tag, cidrs) in &route_cidr_groups {
        if !cidrs.is_empty() {
            route_rules.push(format!(
                "      {{ \"ip_cidr\": {}, \"outbound\": {} }}",
                json_str_array(cidrs),
                json_escape(tag)
            ));
        }
    }
    // Emit custom domain rules in descending specificity order, batching contiguous same-tag runs.
    let mut cur_rt_tag: Option<&str> = None;
    let mut cur_rt_batch: Vec<String> = Vec::new();
    for (dom, out_tag, _dns_tag) in &custom_domain_entries {
        if cur_rt_tag == Some(out_tag.as_str()) {
            cur_rt_batch.push(dom.clone());
        } else {
            if let Some(prev_tag) = cur_rt_tag {
                route_rules.push(format!(
                    "      {{ \"domain_suffix\": {}, \"outbound\": {} }}",
                    json_str_array(&cur_rt_batch),
                    json_escape(prev_tag)
                ));
            }
            cur_rt_tag = Some(out_tag.as_str());
            cur_rt_batch = vec![dom.clone()];
        }
    }
    if let Some(prev_tag) = cur_rt_tag {
        route_rules.push(format!(
            "      {{ \"domain_suffix\": {}, \"outbound\": {} }}",
            json_str_array(&cur_rt_batch),
            json_escape(prev_tag)
        ));
    }
    for (tag, domains) in &pack_domain_groups {
        if !domains.is_empty() {
            route_rules.push(format!(
                "      {{ \"domain_suffix\": {}, \"outbound\": {} }}",
                json_str_array(domains),
                json_escape(tag)
            ));
        }
    }

    let endpoints_section = if endpoint_blocks.is_empty() {
        String::new()
    } else {
        format!("  \"endpoints\": [\n{}\n  ],\n", endpoint_blocks.join(",\n"))
    };

    Ok(format!(
        "{{\n  \"log\": {{\n    \"level\": \"warn\",\n    \"timestamp\": true\n  }},\n  \"dns\": {{\n    \"servers\": [\n{}\n    ],\n    \"rules\": [\n{}\n    ],\n    \"final\": {},\n    \"strategy\": {}\n  }},\n  \"inbounds\": [\n    {{\n      \"type\": \"tun\",\n      \"tag\": \"tun-in\",\n      \"interface_name\": \"LARP-TUN\",\n      \"address\": {tun_addrs},\n      \"mtu\": 1400,\n      \"auto_route\": true,\n      \"strict_route\": true,\n      \"stack\": \"system\"\n    }}\n  ],\n{endpoints_section}  \"outbounds\": [\n{}\n  ],\n  \"route\": {{\n    \"auto_detect_interface\": true,\n    \"default_domain_resolver\": \"dns_local\",\n    \"rules\": [\n{}\n    ],\n    \"final\": {}\n  }}\n}}\n",
        dns_servers.join(",\n"),
        dns_rules.join(",\n"),
        json_escape(dns_final),
        json_escape(dns_strategy),
        outbound_blocks.join(",\n"),
        route_rules.join(",\n"),
        json_escape(&final_tag),
    ))
}

fn read_runtime_meta(user_dir: &Path) -> (String, Option<u16>) {
    let mut vpn_sel = "auto".to_string();
    let mut ovpn_port: Option<u16> = None;
    let p = user_dir.join(SINGBOX_RUNTIME_FILE);
    if let Ok(raw) = fs::read_to_string(p) {
        for line in raw.lines() {
            let t = line.trim();
            if let Some((k, v)) = t.split_once('=') {
                match k.trim() {
                    "vpn_selection" => {
                        let clean = v.trim();
                        if !clean.is_empty() && clean.len() <= 64 {
                            vpn_sel = clean.to_string();
                        }
                    }
                    "ovpn_socks_port" => {
                        if let Ok(port) = v.trim().parse::<u16>() {
                            if port >= 1024 {
                                ovpn_port = Some(port);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    (vpn_sel, ovpn_port)
}

fn pick_primary_vpn<'a>(pool: &'a [VpnServer], selection: &str) -> Option<&'a VpnServer> {
    let native: Vec<&VpnServer> = pool
        .iter()
        .filter(|s| matches!(s.engine, TunnelEngine::NativeWg))
        .collect();
    if native.is_empty() {
        return None;
    }
    if selection != "auto" {
        if let Some(found) = native.iter().copied().find(|s| s.id.eq_ignore_ascii_case(selection)) {
            return Some(found);
        }
    }
    native.into_iter().next()
}

fn pick_pinned_vpn<'a>(pool: &'a [VpnServer], target: &str) -> Option<&'a VpnServer> {
    let t = target.trim().to_ascii_lowercase();
    pool.iter()
        .filter(|s| matches!(s.engine, TunnelEngine::NativeWg))
        .find(|s| s.id.eq_ignore_ascii_case(&t))
        .or_else(|| {
            pool.iter()
                .filter(|s| matches!(s.engine, TunnelEngine::NativeWg))
                .find(|s| s.country.eq_ignore_ascii_case(&t))
        })
}

fn load_locked_wg_conf(tunnel_stem: &str) -> Option<NativeWgConfig> {
    if tunnel_stem.is_empty()
        || !tunnel_stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    let p = PathBuf::from(PROGRAMDATA_DIR).join(format!("{tunnel_stem}.conf"));
    let raw = fs::read_to_string(&p).ok()?;
    parse_wg_conf(&raw).ok()
}

unsafe fn set_sb_status(state: SERVICE_STATUS_CURRENT_STATE, wait_hint_ms: u32, exit_code: u32) {
    let raw = SB_STATUS_HANDLE.load(Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let handle = SERVICE_STATUS_HANDLE(raw as *mut core::ffi::c_void);
    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let ss = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint_ms,
    };
    let _ = SetServiceStatus(handle, &ss);
}

unsafe extern "system" fn sb_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SB_STOP_REQ.store(true, Ordering::SeqCst);
            let ev = SB_STOP_EVENT.load(Ordering::SeqCst);
            if ev != 0 {
                let _ = SetEvent(HANDLE(ev as *mut core::ffi::c_void));
            }
            set_sb_status(SERVICE_STOP_PENDING, 6000, 0);
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

unsafe extern "system" fn singbox_service_main(
    _argc: u32,
    _argv: *mut windows::core::PWSTR,
) {
    let w_svc = to_wide(SVC_SINGBOX);
    let Ok(h_stat) =
        RegisterServiceCtrlHandlerExW(PCWSTR(w_svc.as_ptr()), Some(sb_ctrl_handler), None)
    else {
        return;
    };
    SB_STATUS_HANDLE.store(h_stat.0 as isize, Ordering::SeqCst);
    set_sb_status(SERVICE_START_PENDING, 8000, 0);

    let sb_exe = PathBuf::from(PROGRAMDATA_SINGBOX_EXE);
    if !sb_exe.is_file() {
        append_sb_log("sing-box.exe missing in C:\\ProgramData\\LARP");
        set_sb_status(SERVICE_STOPPED, 0, 2);
        return;
    }

    let user_dir_raw = match fs::read_to_string(singbox_userdir_path()) {
        Ok(s) => s.trim().to_string(),
        Err(e) => {
            append_sb_log(&format!("Missing singbox_userdir.txt: {e}"));
            set_sb_status(SERVICE_STOPPED, 0, 2);
            return;
        }
    };
    let user_dir = PathBuf::from(&user_dir_raw);
    let rules_raw = fs::read_to_string(user_dir.join("adaptive_rules.ini")).unwrap_or_default();
    let acfg = AdaptiveConfig::parse(&rules_raw);
    let pool = load_vpn_pool_from(&user_dir.join("vpn_pool.ini"));
    let (vpn_sel, ovpn_socks_port) = read_runtime_meta(&user_dir);

    let warp_conf = if acfg.needs_lane(AdaptivePlane::Warp) {
        load_locked_wg_conf("larp_warp")
    } else {
        None
    };

    let mut loaded_vpns: Vec<(String, NativeWgConfig)> = Vec::new();
    if acfg.needs_lane(AdaptivePlane::Vpn) {
        if let Some(primary) = pick_primary_vpn(&pool, &vpn_sel) {
            let stem = primary
                .service_name
                .split_once('$')
                .map(|(_, s)| s)
                .unwrap_or(&primary.id);
            if let Some(wg) = load_locked_wg_conf(stem) {
                loaded_vpns.push(("vpn".to_string(), wg));
            }
        }
        for target in acfg.referenced_vpn_targets() {
            if let Some(srv) = pick_pinned_vpn(&pool, &target) {
                let stem = srv
                    .service_name
                    .split_once('$')
                    .map(|(_, s)| s)
                    .unwrap_or(&srv.id);
                if let Some(wg) = load_locked_wg_conf(stem) {
                    loaded_vpns.push((format!("vpn_{target}"), wg));
                }
            }
        }
    }

    let vpn_refs: Vec<(&str, &NativeWgConfig)> = loaded_vpns
        .iter()
        .map(|(t, c)| (t.as_str(), c))
        .collect();

    let json = match generate_singbox_config(&acfg, warp_conf.as_ref(), &vpn_refs, ovpn_socks_port) {
        Ok(j) => j,
        Err(e) => {
            append_sb_log(&format!("Config generation failed: {e}"));
            set_sb_status(SERVICE_STOPPED, 0, 13);
            return;
        }
    };

    let cfg_path = singbox_config_path();
    let tmp_path = cfg_path.with_extension("json.tmp");
    if let Err(e) = fs::write(&tmp_path, json.as_bytes()).and_then(|_| fs::rename(&tmp_path, &cfg_path)) {
        append_sb_log(&format!("Failed writing singbox.json: {e}"));
        let _ = fs::remove_file(&tmp_path);
        set_sb_status(SERVICE_STOPPED, 0, 5);
        return;
    }

    let stop_ev = match CreateEventW(None, true, false, PCWSTR::null()) {
        Ok(h) => h,
        Err(e) => {
            append_sb_log(&format!("CreateEventW failed: {e}"));
            let _ = fs::remove_file(&cfg_path);
            set_sb_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };
    SB_STOP_EVENT.store(stop_ev.0 as isize, Ordering::SeqCst);

    let log_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(singbox_log_path())
        .ok();

    let mut cmd = Command::new(&sb_exe);
    cmd.args([
        "run",
        "-c",
        &cfg_path.to_string_lossy(),
        "-D",
        PROGRAMDATA_DIR,
    ])
    .creation_flags(CREATE_NO_WINDOW)
    .stdin(Stdio::null());
    if let Some(lf) = log_file {
        if let Ok(lf_err) = lf.try_clone() {
            cmd.stdout(Stdio::from(lf)).stderr(Stdio::from(lf_err));
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::from(lf));
        }
    } else {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            append_sb_log(&format!("Failed spawning sing-box.exe: {e}"));
            SB_STOP_EVENT.store(0, Ordering::SeqCst);
            let _ = CloseHandle(stop_ev);
            let _ = fs::remove_file(&cfg_path);
            set_sb_status(SERVICE_STOPPED, 0, 2);
            return;
        }
    };

    // Confirm sing-box stays alive past initial TUN creation & config validation
    std::thread::sleep(std::time::Duration::from_millis(450));
    if let Ok(Some(exit)) = child.try_wait() {
        let code = exit.code().unwrap_or(1) as u32;
        append_sb_log(&format!("sing-box exited immediately (code={code}); see singbox.log"));
        SB_STOP_EVENT.store(0, Ordering::SeqCst);
        let _ = CloseHandle(stop_ev);
        let _ = fs::remove_file(&cfg_path);
        set_sb_status(SERVICE_STOPPED, 0, if code == 0 { 1 } else { code });
        return;
    }

    append_sb_log(&format!(
        "LarpSingBox TUN UP (warp={}, vpn_endpoints={}, app_rules={})",
        warp_conf.is_some(),
        loaded_vpns.len(),
        acfg.app_rules.len()
    ));
    set_sb_status(SERVICE_RUNNING, 0, 0);

    let child_handle = HANDLE(child.as_raw_handle());
    let wait_handles = [stop_ev, child_handle];
    let _ = WaitForMultipleObjects(&wait_handles, false, INFINITE);

    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = WaitForSingleObject(stop_ev, 0);
    SB_STOP_EVENT.store(0, Ordering::SeqCst);
    let _ = CloseHandle(stop_ev);
    // Remove generated config with tunnel private keys on stop
    let _ = fs::remove_file(&cfg_path);
    append_sb_log("LarpSingBox TUN stopped");
    set_sb_status(SERVICE_STOPPED, 0, 0);
}

/// Hosts the optional headless `sing-box` TUN router under Windows SCM.
pub fn run_singbox_service() -> i32 {
    SB_STOP_REQ.store(false, Ordering::SeqCst);
    SB_STOP_EVENT.store(0, Ordering::SeqCst);
    unsafe {
        let mut svc_buf = to_wide(SVC_SINGBOX);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: windows::core::PWSTR(svc_buf.as_mut_ptr()),
                lpServiceProc: Some(singbox_service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: windows::core::PWSTR::null(),
                lpServiceProc: None,
            },
        ];
        if StartServiceCtrlDispatcherW(table.as_ptr()).is_err() {
            return 1;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::DomainRule;
    use crate::wgnt::CidrIp;

    fn sample_wg(ep: &str, v6: bool) -> NativeWgConfig {
        let mut addresses = vec![CidrIp {
            addr: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
            prefix: 32,
        }];
        if v6 {
            addresses.push(CidrIp {
                addr: IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x110, 0, 0, 0, 0, 2)),
                prefix: 128,
            });
        }
        NativeWgConfig {
            private_key: [7u8; 32],
            addresses,
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            mtu: Some(1280),
            peer_public_key: [9u8; 32],
            preshared_key: None,
            endpoint_raw: ep.to_string(),
            allowed_ips: vec![CidrIp {
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix: 0,
            }],
            persistent_keepalive: 25,
        }
    }

    #[test]
    fn escapes_json_strings_and_parses_endpoints() {
        assert_eq!(
            json_escape(r#"C:\Program Files\App\a"b.exe"#),
            r#""C:\\Program Files\\App\\a\"b.exe""#
        );
        assert_eq!(
            parse_endpoint_host_port("162.159.192.1:2408").unwrap(),
            ("162.159.192.1".to_string(), 2408)
        );
        assert_eq!(
            parse_endpoint_host_port("[2606:4700:d0::a29f:c001]:2408").unwrap(),
            ("2606:4700:d0::a29f:c001".to_string(), 2408)
        );
        assert!(parse_endpoint_host_port("bad-endpoint").is_err());
    }

    #[test]
    fn generates_valid_singbox_1_14_config_with_apps_domains_and_endpoints() {
        let mut cfg = AdaptiveConfig {
            enabled: true,
            tun_mode: true,
            default_plane: AdaptivePlane::Warp,
            ..Default::default()
        };
        cfg.set_app_rule(
            r"C:\Program Files\qBittorrent\qbittorrent.exe",
            Some(AdaptivePlane::Vpn),
            Some("sg".to_string()),
        );
        cfg.set_app_rule(
            r"C:\Program Files (x86)\Steam\steam.exe",
            Some(AdaptivePlane::Direct),
            None,
        );
        cfg.custom_rules.push(DomainRule {
            pattern: "198.51.100.42".to_string(),
            plane: AdaptivePlane::Vpn,
            target_vpn: None,
        });
        cfg.custom_rules.push(DomainRule {
            pattern: "instagram.com".to_string(),
            plane: AdaptivePlane::Vpn,
            target_vpn: Some("sg".to_string()),
        });

        let warp = sample_wg("162.159.192.1:2408", true);
        let vpn = sample_wg("198.51.100.10:51820", false);
        let sg = sample_wg("203.0.113.10:51820", false);

        let json = generate_singbox_config(
            &cfg,
            Some(&warp),
            &[("vpn", &vpn), ("vpn_sg", &sg)],
            None,
        )
        .expect("config should generate");

        assert!(json.contains("\"action\": \"sniff\""));
        assert!(json.contains("\"action\": \"hijack-dns\""));
        assert!(json.contains("\"default_domain_resolver\": \"dns_local\""));
        assert!(json.contains("\"type\": \"wireguard\""));
        assert!(!json.contains("\"detour\": \"direct\""));
        assert!(json.contains("\"tag\": \"vpn_sg\""));
        assert!(json.contains(r#"C:\\Program Files\\qBittorrent\\qbittorrent.exe"#));
        assert!(json.contains(r#"C:\\Program Files (x86)\\Steam\\steam.exe"#));
        assert!(json.contains("\"198.51.100.42/32\""));
        assert!(json.contains("\"instagram.com\""));
        assert!(json.contains("\"final\": \"warp\""));
    }

    #[test]
    #[ignore = "writes generated singbox.json for external sing-box.exe check validation"]
    fn dump_sample_singbox_config_for_check() {
        let mut cfg = AdaptiveConfig {
            enabled: true,
            tun_mode: true,
            default_plane: AdaptivePlane::Warp,
            ..Default::default()
        };
        cfg.set_app_rule(
            r"C:\Program Files\qBittorrent\qbittorrent.exe",
            Some(AdaptivePlane::Vpn),
            Some("sg".to_string()),
        );
        cfg.set_app_rule(
            r"C:\Program Files (x86)\Steam\steam.exe",
            Some(AdaptivePlane::Direct),
            None,
        );
        cfg.custom_rules.push(DomainRule {
            pattern: "198.51.100.42".to_string(),
            plane: AdaptivePlane::Vpn,
            target_vpn: None,
        });
        cfg.custom_rules.push(DomainRule {
            pattern: "instagram.com".to_string(),
            plane: AdaptivePlane::Vpn,
            target_vpn: Some("sg".to_string()),
        });
        let warp = sample_wg("162.159.192.1:2408", true);
        let vpn = sample_wg("198.51.100.10:51820", false);
        let sg = sample_wg("203.0.113.10:51820", false);
        let json = generate_singbox_config(&cfg, Some(&warp), &[("vpn", &vpn), ("vpn_sg", &sg)], None)
            .expect("config should generate");
        let out_path = std::env::var("LARP_SINGBOX_CHECK_OUT")
            .unwrap_or_else(|_| std::env::temp_dir().join("larp_singbox_check.json").to_string_lossy().into_owned());
        fs::write(out_path, json).expect("write check json");
    }

    #[test]
    fn custom_domain_overrides_pack_dns_and_orders_specific_subdomain_first() {
        let cfg = AdaptiveConfig {
            enabled: true,
            tun_mode: true,
            default_plane: AdaptivePlane::Direct,
            enabled_packs: vec!["in_bank".to_string()],
            custom_rules: vec![
                DomainRule {
                    pattern: "hdfcbank.com".to_string(),
                    plane: AdaptivePlane::Vpn,
                    target_vpn: None,
                },
                DomainRule {
                    pattern: "google.com".to_string(),
                    plane: AdaptivePlane::Warp,
                    target_vpn: None,
                },
                DomainRule {
                    pattern: "mail.google.com".to_string(),
                    plane: AdaptivePlane::Vpn,
                    target_vpn: None,
                },
            ],
            ..Default::default()
        };
        let warp = sample_wg("162.159.192.1:2408", true);
        let vpn = sample_wg("198.51.100.10:51820", false);
        let json = generate_singbox_config(&cfg, Some(&warp), &[("vpn", &vpn)], None)
            .expect("config should generate");

        // hdfcbank.com must appear ONLY once in dns rules (under dns_vpn, NOT dns_local)
        let dns_section = json
            .split("\"inbounds\"")
            .next()
            .expect("dns section");
        assert_eq!(
            dns_section.matches("\"hdfcbank.com\"").count(),
            1,
            "hdfcbank.com should not be duplicated in pack dns_local: {dns_section}"
        );
        assert!(dns_section.contains("\"server\": \"dns_vpn\""));

        // mail.google.com (more specific) must precede google.com in both DNS and route rules
        let dns_mail = dns_section.find("\"mail.google.com\"").expect("dns mail");
        let dns_google = dns_section.find("\"google.com\"").expect("dns google");
        assert!(dns_mail < dns_google);

        let route_section = json.split("\"route\":").nth(1).expect("route section");
        let rt_mail = route_section.find("\"mail.google.com\"").expect("route mail");
        let rt_google = route_section.find("\"google.com\"").expect("route google");
        assert!(rt_mail < rt_google);
    }
}
