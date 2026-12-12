use crate::config::app_data_dir;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelEngine {
    WireGuard,
    AmneziaWg,
}

impl TunnelEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            TunnelEngine::WireGuard => "wireguard",
            TunnelEngine::AmneziaWg => "amneziawg",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "amneziawg" | "awg" => TunnelEngine::AmneziaWg,
            _ => TunnelEngine::WireGuard,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnServer {
    pub id: String,
    pub service_name: String,
    pub label: String,
    pub country: String,
    pub endpoint_ip: String,
    pub engine: TunnelEngine,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeStat {
    pub server: VpnServer,
    pub avg_rtt_ms: Option<u32>,
    pub jitter_ms: u32,
    pub replies: u8,
    pub score: u32,
}

pub fn vpn_pool_path() -> PathBuf {
    app_data_dir().join("vpn_pool.ini")
}

pub fn default_vpn_pool() -> Vec<VpnServer> {
    Vec::new()
}

pub fn parse_vpn_pool(text: &str) -> Vec<VpnServer> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = t.split('|').map(|s| s.trim()).collect();
        if parts.len() >= 5 && !parts[0].is_empty() && !parts[1].is_empty() {
            let service_name = parts[1].to_string();
            let engine = if parts.len() >= 6 && !parts[5].is_empty() {
                TunnelEngine::from_str(parts[5])
            } else if service_name.starts_with("AmneziaWGTunnel$") {
                TunnelEngine::AmneziaWg
            } else {
                TunnelEngine::WireGuard
            };
            out.push(VpnServer {
                id: parts[0].to_string(),
                service_name,
                label: parts[2].to_string(),
                country: parts[3].to_string(),
                endpoint_ip: parts[4].to_string(),
                engine,
            });
        }
    }
    out
}

pub fn serialize_vpn_pool(servers: &[VpnServer]) -> String {
    let mut out = String::from("# id|service_name|display_label|country|endpoint_ip|engine\n");
    for s in servers {
        out.push_str(&format!(
            "{}|{}|{}|{}|{}|{}\n",
            s.id.replace('|', " "),
            s.service_name,
            s.label.replace('|', " "),
            s.country.replace('|', " "),
            s.endpoint_ip,
            s.engine.as_str(),
        ));
    }
    out
}

pub fn load_vpn_pool_from(path: &Path) -> Vec<VpnServer> {
    if let Ok(content) = fs::read_to_string(path) {
        return parse_vpn_pool(&content);
    }
    default_vpn_pool()
}

pub fn load_vpn_pool() -> Vec<VpnServer> {
    load_vpn_pool_from(&vpn_pool_path())
}

pub fn save_vpn_pool_to(path: &Path, servers: &[VpnServer]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating pool dir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("ini.tmp");
    let text = serialize_vpn_pool(servers);
    fs::write(&tmp, &text).map_err(|e| format!("Failed writing pool temp file: {e}"))?;
    if fs::rename(&tmp, path).is_err() {
        fs::write(path, &text).map_err(|e| format!("Failed writing pool file: {e}"))?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

pub fn ipv4_to_win32_addr(ip: Ipv4Addr) -> u32 {
    // Win32 IPAddr is network-byte-order u32 matching memory order of octets
    u32::from_ne_bytes(ip.octets())
}

struct IcmpHandle(HANDLE);

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = IcmpCloseHandle(self.0);
            }
        }
    }
}

pub fn ping_ipv4(ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
    unsafe {
        let Ok(raw) = IcmpCreateFile() else {
            return None;
        };
        let handle = IcmpHandle(raw);
        let payload = *b"larp_probe_00001";
        let mut reply_buf = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 16];

        let count = IcmpSendEcho(
            handle.0,
            ipv4_to_win32_addr(ip),
            payload.as_ptr() as *const core::ffi::c_void,
            payload.len() as u16,
            None,
            reply_buf.as_mut_ptr() as *mut core::ffi::c_void,
            reply_buf.len() as u32,
            timeout_ms,
        );
        if count == 0 {
            return None;
        }
        let reply = &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY);
        if reply.Status == 0 {
            Some(reply.RoundTripTime)
        } else {
            None
        }
    }
}

/// Computes `(avg_rtt_ms, jitter_ms, score)` with packet-loss penalty so unstable nodes lose to healthy ones.
pub fn compute_score(rtts: &[u32]) -> (Option<u32>, u32, u32) {
    match rtts.len() {
        0 => (None, 0, u32::MAX),
        1 => (Some(rtts[0]), 0, rtts[0].saturating_add(350)),
        _ => {
            let a = rtts[0];
            let b = rtts[1];
            let avg = (a + b) / 2;
            let jitter = a.abs_diff(b);
            (Some(avg), jitter, avg.saturating_add(jitter))
        }
    }
}

pub fn rank_probe_results(mut stats: Vec<ProbeStat>, exclude_id: Option<&str>) -> Vec<ProbeStat> {
    stats.sort_by_key(|s| {
        let is_excluded = exclude_id.is_some_and(|ex| ex == s.server.id);
        (is_excluded, s.avg_rtt_ms.is_none(), s.score)
    });
    stats
}

pub fn resolve_endpoint_ipv4(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = Ipv4Addr::from_str(host.trim()) {
        return Some(ip);
    }
    if let Ok(addrs) = (host.trim(), 51820).to_socket_addrs() {
        for addr in addrs {
            if let IpAddr::V4(v4) = addr.ip() {
                return Some(v4);
            }
        }
    }
    None
}

/// Probes all pool endpoints concurrently (~750 ms worst-case total) and returns ranked results.
pub fn probe_pool(servers: &[VpnServer], exclude_id: Option<&str>) -> Vec<ProbeStat> {
    let handles: Vec<_> = servers
        .iter()
        .cloned()
        .map(|srv| {
            std::thread::spawn(move || {
                let mut rtts = Vec::with_capacity(2);
                if let Some(ip) = resolve_endpoint_ipv4(&srv.endpoint_ip) {
                    if let Some(r1) = ping_ipv4(ip, 700) {
                        rtts.push(r1);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(80));
                    if let Some(r2) = ping_ipv4(ip, 700) {
                        rtts.push(r2);
                    }
                }
                let (avg_rtt_ms, jitter_ms, score) = compute_score(&rtts);
                ProbeStat {
                    server: srv,
                    avg_rtt_ms,
                    jitter_ms,
                    replies: rtts.len() as u8,
                    score,
                }
            })
        })
        .collect();

    let mut stats = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(st) = h.join() {
            stats.push(st);
        }
    }
    rank_probe_results(stats, exclude_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_5_and_6_column_vpn_pool_lines() {
        let raw = "# header\nsg1|WireGuardTunnel$npmsg|Singapore #1|SG|149.50.211.154\n\n\
                   awg1|AmneziaWGTunnel$larp_awg|Custom AWG|DE|203.0.113.10|amneziawg\n";
        let list = parse_vpn_pool(raw);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, "sg1");
        assert_eq!(list[0].engine, TunnelEngine::WireGuard);
        assert_eq!(list[1].id, "awg1");
        assert_eq!(list[1].engine, TunnelEngine::AmneziaWg);

        let rt = parse_vpn_pool(&serialize_vpn_pool(&list));
        assert_eq!(rt, list);
    }

    #[test]
    fn converts_ipv4_to_win32_network_order() {
        let ip = Ipv4Addr::new(149, 50, 211, 154);
        assert_eq!(ipv4_to_win32_addr(ip).to_ne_bytes(), [149, 50, 211, 154]);
    }

    #[test]
    fn resolves_ip_literals_without_network() {
        assert_eq!(
            resolve_endpoint_ipv4("149.50.211.154"),
            Some(Ipv4Addr::new(149, 50, 211, 154))
        );
        assert_eq!(resolve_endpoint_ipv4("2001:db8::1"), None);
    }

    #[test]
    fn scores_and_ranks_with_loss_jitter_and_exclusion() {
        let make = |id: &str, rtts: &[u32]| {
            let (avg_rtt_ms, jitter_ms, score) = compute_score(rtts);
            ProbeStat {
                server: VpnServer {
                    id: id.to_string(),
                    service_name: format!("WireGuardTunnel${id}"),
                    label: id.to_string(),
                    country: "SG".to_string(),
                    endpoint_ip: "1.1.1.1".to_string(),
                    engine: TunnelEngine::WireGuard,
                },
                avg_rtt_ms,
                jitter_ms,
                replies: rtts.len() as u8,
                score,
            }
        };

        let ranked = rank_probe_results(
            vec![
                make("lossy", &[40]),
                make("dead", &[]),
                make("sg1", &[75, 77]),
                make("sg2", &[70, 120]),
                make("nl1", &[160, 162]),
            ],
            Some("sg1"),
        );
        let ids: Vec<_> = ranked.iter().map(|s| s.server.id.as_str()).collect();
        assert_eq!(ids, vec!["sg2", "nl1", "lossy", "dead", "sg1"]);
    }
}
