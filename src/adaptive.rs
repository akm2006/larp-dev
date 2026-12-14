use crate::config::{app_data_dir, log_line, to_wide};
use crate::rules::{resolve_domain_plane, AdaptiveConfig, AdaptivePlane};
use crate::wgnt::adapter_if_index_by_name;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::io::FromRawSocket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows::Win32::Networking::WinSock::{
    closesocket, connect, setsockopt, socket, AF_INET, AF_INET6, IPPROTO_IP, IPPROTO_IPV6,
    IPPROTO_TCP, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET,
    SOCKET_ERROR, SOCK_STREAM, WSAStartup, WSADATA,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};

const INET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

fn pac_backup_path() -> PathBuf {
    app_data_dir().join("pac_backup.txt")
}

// ============================================================================
// Driverless TLS ClientHello SNI Fragmenter (no WinDivert driver needed)
// ============================================================================

/// Splits an initial TLS `ClientHello` payload so the SNI sits across two TCP segments, evading passive ISP SNI filters.
pub fn split_tls_client_hello(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.len() < 16 || buf[0] != 0x16 || buf[1] != 0x03 || buf[5] != 0x01 {
        return None;
    }
    let split_at = (buf.len() / 2).clamp(6, 40);
    if split_at >= buf.len() {
        return None;
    }
    Some(buf.split_at(split_at))
}

// ============================================================================
// Interface-Bound DNS (1.1.1.1 UDP/53 over target IfIndex) & TCP Dialer
// ============================================================================

pub fn build_dns_a_query(host: &str, tx_id: u16, qtype: u16) -> Option<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes()); // 1=A, 28=AAAA
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(pkt)
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    let mut hops = 0;
    while off < pkt.len() {
        let b = pkt[off];
        if (b & 0xC0) == 0xC0 {
            return (off + 2 <= pkt.len()).then_some(off + 2);
        }
        if b == 0 {
            return Some(off + 1);
        }
        off += 1 + (b as usize);
        hops += 1;
        if hops > 64 {
            return None;
        }
    }
    None
}

pub fn parse_dns_first_ip(pkt: &[u8], tx_id: u16) -> Option<IpAddr> {
    if pkt.len() < 12 || u16::from_be_bytes([pkt[0], pkt[1]]) != tx_id {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
    let an = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_dns_name(pkt, off)?;
        off = off.checked_add(4)?;
    }
    for _ in 0..an {
        off = skip_dns_name(pkt, off)?;
        if off + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(IpAddr::V4(Ipv4Addr::new(
                pkt[off],
                pkt[off + 1],
                pkt[off + 2],
                pkt[off + 3],
            )));
        }
        if rtype == 28 && rdlen == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[off..off + 16]);
            return Some(IpAddr::V6(Ipv6Addr::from(b)));
        }
        off += rdlen;
    }
    None
}

static NEXT_DNS_TXID: AtomicU16 = AtomicU16::new(0x4C52);

fn resolve_via_interface(host: &str, port: u16, if_v4: Option<u32>) -> Vec<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, port)];
    }
    if let Some(idx) = if_v4.filter(|&i| i != 0) {
        for _ in 0..2 {
            let tx_id = NEXT_DNS_TXID.fetch_add(1, Ordering::Relaxed);
            if let Some(q) = build_dns_a_query(host, tx_id, 1) {
                if let Ok(udp) = UdpSocket::bind("0.0.0.0:0") {
                    unsafe {
                        use std::os::windows::io::AsRawSocket;
                        let raw = SOCKET(udp.as_raw_socket() as usize);
                        let val = idx.to_be();
                        let _ = setsockopt(
                            raw,
                            IPPROTO_IP.0,
                            IP_UNICAST_IF,
                            Some(&val.to_ne_bytes()),
                        );
                    }
                    let _ = udp.set_read_timeout(Some(Duration::from_millis(1000)));
                    let _ = udp.set_write_timeout(Some(Duration::from_millis(800)));
                    if udp.send_to(&q, "1.1.1.1:53").is_ok() {
                        let mut resp = [0u8; 512];
                        if let Ok((n, _)) = udp.recv_from(&mut resp) {
                            if let Some(ip) = parse_dns_first_ip(&resp[..n], tx_id) {
                                return vec![SocketAddr::new(ip, port)];
                            }
                        }
                    }
                }
            }
        }
    }
    format!("{host}:{port}")
        .to_socket_addrs()
        .map(|it| it.collect())
        .unwrap_or_default()
}

fn ensure_winsock() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| unsafe {
        let mut wsa = WSADATA::default();
        let _ = WSAStartup(0x0202, &mut wsa);
    });
}

/// Dials a TCP connection pinned strictly to `if_v4` / `if_v6` via WinSock `IP_UNICAST_IF` / `IPV6_UNICAST_IF`.
pub fn dial_tcp_on_interface(
    host: &str,
    port: u16,
    if_v4: Option<u32>,
    if_v6: Option<u32>,
) -> std::io::Result<TcpStream> {
    let addrs = resolve_via_interface(host, port, if_v4);
    if if_v4.is_none() && if_v6.is_none() {
        for sa in &addrs {
            if let Ok(s) = TcpStream::connect_timeout(sa, Duration::from_secs(5)) {
                return Ok(s);
            }
        }
        return Err(std::io::Error::new(
            ErrorKind::NotConnected,
            format!("Direct TCP connect failed for {host}:{port}"),
        ));
    }

    ensure_winsock();
    for sa in addrs {
        unsafe {
            match sa {
                SocketAddr::V4(v4) => {
                    let Some(idx) = if_v4.filter(|&i| i != 0) else {
                        continue;
                    };
                    let sock = socket(AF_INET.0 as i32, SOCK_STREAM, IPPROTO_TCP.0)
                        .map_err(|e| std::io::Error::new(ErrorKind::Other, format!("{e}")))?;
                    let net_idx = idx.to_be();
                    let _ = setsockopt(
                        sock,
                        IPPROTO_IP.0,
                        IP_UNICAST_IF,
                        Some(&net_idx.to_ne_bytes()),
                    );
                    let mut addr = SOCKADDR_IN::default();
                    addr.sin_family = AF_INET;
                    addr.sin_port = v4.port().to_be();
                    addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
                    let rc = connect(
                        sock,
                        &addr as *const SOCKADDR_IN as *const SOCKADDR,
                        std::mem::size_of::<SOCKADDR_IN>() as i32,
                    );
                    if rc == SOCKET_ERROR {
                        let _ = closesocket(sock);
                        continue;
                    }
                    return Ok(TcpStream::from_raw_socket(sock.0 as u64));
                }
                SocketAddr::V6(v6) => {
                    let Some(idx) = if_v6.filter(|&i| i != 0) else {
                        continue;
                    };
                    let sock = socket(AF_INET6.0 as i32, SOCK_STREAM, IPPROTO_TCP.0)
                        .map_err(|e| std::io::Error::new(ErrorKind::Other, format!("{e}")))?;
                    // Microsoft WinSock docs: IPV6_UNICAST_IF takes host byte order DWORD
                    let _ = setsockopt(
                        sock,
                        IPPROTO_IPV6.0,
                        IPV6_UNICAST_IF,
                        Some(&idx.to_ne_bytes()),
                    );
                    let mut addr = SOCKADDR_IN6::default();
                    addr.sin6_family = AF_INET6;
                    addr.sin6_port = v6.port().to_be();
                    addr.sin6_addr.u.Byte = v6.ip().octets();
                    let rc = connect(
                        sock,
                        &addr as *const SOCKADDR_IN6 as *const SOCKADDR,
                        std::mem::size_of::<SOCKADDR_IN6>() as i32,
                    );
                    if rc == SOCKET_ERROR {
                        let _ = closesocket(sock);
                        continue;
                    }
                    return Ok(TcpStream::from_raw_socket(sock.0 as u64));
                }
            }
        }
    }
    Err(std::io::Error::new(
        ErrorKind::NotConnected,
        format!("Interface-bound connect failed for {host}:{port}"),
    ))
}

// ============================================================================
// Crash-Safe Windows System PAC Manager + Startup Recovery
// ============================================================================

fn read_hkcu_internet_str(name: &str) -> Option<String> {
    unsafe {
        let wsub = to_wide(INET_SETTINGS_KEY);
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(wsub.as_ptr()), 0, KEY_READ, &mut hkey).is_err()
        {
            return None;
        }
        let wname = to_wide(name);
        let mut ty = REG_VALUE_TYPE::default();
        let mut len = 0u32;
        if RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut ty),
            None,
            Some(&mut len),
        )
        .is_err()
            || len < 2
            || len > 4096
            || (ty != REG_SZ && ty != REG_EXPAND_SZ)
        {
            let _ = RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; (len as usize / 2) + 1];
        let mut actual = (buf.len() * 2) as u32;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut actual),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if !ok {
            return None;
        }
        let u16_len = (actual as usize / 2).min(buf.len());
        let nul = buf[..u16_len].iter().position(|&c| c == 0).unwrap_or(u16_len);
        Some(String::from_utf16_lossy(&buf[..nul]))
    }
}

fn write_hkcu_internet_str(name: &str, value: Option<&str>) {
    unsafe {
        let wsub = to_wide(INET_SETTINGS_KEY);
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wsub.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
        .is_err()
        {
            return;
        }
        let wname = to_wide(name);
        if let Some(val) = value {
            let wval = to_wide(val);
            let bytes = std::slice::from_raw_parts(wval.as_ptr() as *const u8, wval.len() * 2);
            let _ = RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), 0, REG_SZ, Some(bytes));
        } else {
            let _ = RegDeleteValueW(hkey, PCWSTR(wname.as_ptr()));
        }
        let _ = RegCloseKey(hkey);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
    }
}

pub fn enable_system_pac_rev(port: u16, rev: u64) {
    let bp = pac_backup_path();
    if !bp.is_file() {
        let prev = read_hkcu_internet_str("AutoConfigURL").unwrap_or_default();
        if !prev.starts_with("http://127.0.0.1:") {
            let _ = fs::write(&bp, &prev);
        } else {
            let _ = fs::write(&bp, "");
        }
    }
    let url = format!("http://127.0.0.1:{port}/proxy.pac?v={rev}");
    write_hkcu_internet_str("AutoConfigURL", Some(&url));
}

pub fn enable_system_pac(port: u16) {
    enable_system_pac_rev(port, 1);
}

pub fn restore_system_pac() {
    let bp = pac_backup_path();
    if let Ok(prev) = fs::read_to_string(&bp) {
        let trimmed = prev.trim();
        if trimmed.is_empty() {
            write_hkcu_internet_str("AutoConfigURL", None);
        } else {
            write_hkcu_internet_str("AutoConfigURL", Some(trimmed));
        }
        let _ = fs::remove_file(&bp);
    } else if read_hkcu_internet_str("AutoConfigURL")
        .as_deref()
        .is_some_and(|u| u.starts_with("http://127.0.0.1:"))
    {
        write_hkcu_internet_str("AutoConfigURL", None);
    }
}

pub fn recover_stale_pac_on_startup() {
    if read_hkcu_internet_str("AutoConfigURL")
        .as_deref()
        .is_some_and(|u| u.starts_with("http://127.0.0.1:"))
    {
        log_line("Restoring stale loopback AutoConfigURL from previous session");
        restore_system_pac();
    }
}

// ============================================================================
// Loopback Multi-Plane HTTP/PAC/CONNECT Splicer
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct AdaptiveAdapters {
    pub warp_if: Option<(u32, u32)>,
    pub vpn_if: Option<(u32, u32)>,
}

pub struct AdaptiveRouter {
    pub port: u16,
    stop: Arc<AtomicBool>,
    rules: Arc<RwLock<AdaptiveConfig>>,
    adapters: Arc<RwLock<AdaptiveAdapters>>,
    pac_rev: AtomicU64,
    join: Option<JoinHandle<()>>,
}

impl AdaptiveRouter {
    pub fn start(cfg: AdaptiveConfig, warp_adapter_name: Option<String>, vpn_adapter_name: Option<String>) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let rules = Arc::new(RwLock::new(cfg));
        let initial_ad = AdaptiveAdapters {
            warp_if: warp_adapter_name.as_deref().and_then(adapter_if_index_by_name),
            vpn_if: vpn_adapter_name.as_deref().and_then(adapter_if_index_by_name),
        };
        let adapters = Arc::new(RwLock::new(initial_ad));

        let stop_c = Arc::clone(&stop);
        let rules_c = Arc::clone(&rules);
        let adapters_c = Arc::clone(&adapters);

        let join = std::thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        if stop_c.load(Ordering::SeqCst) {
                            break;
                        }
                        let r = Arc::clone(&rules_c);
                        let a = Arc::clone(&adapters_c);
                        let st = Arc::clone(&stop_c);
                        std::thread::spawn(move || handle_client(client, r, a, st));
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            port,
            stop,
            rules,
            adapters,
            pac_rev: AtomicU64::new(1),
            join: Some(join),
        })
    }

    pub fn update_rules(&self, cfg: AdaptiveConfig) {
        if let Ok(mut w) = self.rules.write() {
            *w = cfg;
        }
        let rev = self.pac_rev.fetch_add(1, Ordering::SeqCst) + 1;
        enable_system_pac_rev(self.port, rev);
    }

    pub fn active_lanes(&self) -> (bool, bool) {
        let ad = self.adapters.read().unwrap();
        (ad.warp_if.is_some(), ad.vpn_if.is_some())
    }

    pub fn refresh_adapters(&self, warp_adapter_name: Option<&str>, vpn_adapter_name: Option<&str>) {
        let next = AdaptiveAdapters {
            warp_if: warp_adapter_name.and_then(adapter_if_index_by_name),
            vpn_if: vpn_adapter_name.and_then(adapter_if_index_by_name),
        };
        if let Ok(mut w) = self.adapters.write() {
            *w = next;
        }
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port),
            Duration::from_millis(150),
        );
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn handle_client(
    mut client: TcpStream,
    rules: Arc<RwLock<AdaptiveConfig>>,
    adapters: Arc<RwLock<AdaptiveAdapters>>,
    stop: Arc<AtomicBool>,
) {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let mut head_buf = [0u8; 4096];
    let n = match client.read(&mut head_buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req_head = String::from_utf8_lossy(&head_buf[..n]);
    let first_line = req_head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("GET") && target.contains("/proxy.pac") {
        let port = client.local_addr().map(|a| a.port()).unwrap_or(0);
        let pac = {
            let cfg = rules.read().unwrap();
            crate::rules::generate_pac_script(&cfg, port)
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            pac.len(),
            pac
        );
        let _ = client.write_all(resp.as_bytes());
        return;
    }

    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n");
        return;
    }

    let Some((host, port_str)) = target.rsplit_once(':') else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
    };
    let host = host.trim_matches('[').trim_matches(']');
    let Ok(port) = port_str.parse::<u16>() else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
    };

    let plane = {
        let cfg = rules.read().unwrap();
        resolve_domain_plane(host, &cfg)
    };
    let (if_v4, if_v6, missing_lane) = {
        let ad = adapters.read().unwrap();
        match plane {
            AdaptivePlane::Warp => match ad.warp_if {
                Some((v4, v6)) => (Some(v4), Some(v6), false),
                None => (None, None, true),
            },
            AdaptivePlane::Vpn => match ad.vpn_if.or(ad.warp_if) {
                Some((v4, v6)) => (Some(v4), Some(v6), false),
                None => (None, None, true),
            },
            AdaptivePlane::Direct | AdaptivePlane::DpiDirect => (None, None, false),
        }
    };
    if missing_lane {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        return;
    }

    let Ok(remote) = dial_tcp_on_interface(host, port, if_v4, if_v6) else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        return;
    };
    let _ = remote.set_nodelay(true);
    let _ = client.set_read_timeout(None);

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }

    let dpi_split = plane == AdaptivePlane::DpiDirect;
    splice_bidirectional(client, remote, dpi_split, stop);
}

fn splice_bidirectional(
    mut client: TcpStream,
    mut remote: TcpStream,
    dpi_split: bool,
    stop: Arc<AtomicBool>,
) {
    let Ok(mut client_r) = client.try_clone() else {
        return;
    };
    let Ok(mut remote_w) = remote.try_clone() else {
        return;
    };

    let stop_up = Arc::clone(&stop);
    let up = std::thread::spawn(move || {
        let mut buf = [0u8; 16384];
        let mut first = dpi_split;
        while !stop_up.load(Ordering::Relaxed) {
            match client_r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if first {
                        first = false;
                        if let Some((a, b)) = split_tls_client_hello(&buf[..n]) {
                            if remote_w.write_all(a).is_err()
                                || remote_w.flush().is_err()
                                || remote_w.write_all(b).is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    }
                    if remote_w.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = remote_w.shutdown(std::net::Shutdown::Write);
    });

    let mut buf = [0u8; 16384];
    while !stop.load(Ordering::Relaxed) {
        match remote.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if client.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_tls_client_hello_and_skips_plain_http() {
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c];
        hello.extend_from_slice(&[0xAA; 28]);
        let (a, b) = split_tls_client_hello(&hello).expect("valid TLS ClientHello split");
        assert!(a.len() >= 6 && !b.is_empty());
        assert_eq!(a.len() + b.len(), hello.len());

        assert!(split_tls_client_hello(b"GET / HTTP/1.1\r\n").is_none());
    }

    #[test]
    fn dns_query_and_response_codec_roundtrip() {
        let q = build_dns_a_query("example.com", 0x1234, 1).expect("valid query");
        assert!(q.len() > 16);

        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0xC0, 0x0C]); // Name ptr
        resp.extend_from_slice(&1u16.to_be_bytes()); // Type A
        resp.extend_from_slice(&1u16.to_be_bytes()); // Class IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLEN
        resp.extend_from_slice(&[93, 184, 216, 34]);
        assert_eq!(
            parse_dns_first_ip(&resp, 0x1234),
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
    }

    #[test]
    fn serves_pac_script_and_connect_over_loopback() {
        let router = AdaptiveRouter::start(AdaptiveConfig::default(), None, None).unwrap();
        let mut pac_stream =
            TcpStream::connect(("127.0.0.1", router.port)).expect("connect pac");
        pac_stream
            .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        pac_stream.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains("FindProxyForURL"));

        // Loopback echo server -> CONNECT tunnel test
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = echo.accept() {
                let mut b = [0u8; 5];
                if s.read_exact(&mut b).is_ok() {
                    let _ = s.write_all(&b);
                }
            }
        });

        let mut c = TcpStream::connect(("127.0.0.1", router.port)).unwrap();
        let req = format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        c.write_all(req.as_bytes()).unwrap();
        let mut hdr = [0u8; 64];
        let n = c.read(&mut hdr).unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n]).contains("200 Connection Established"));
        c.write_all(b"hello").unwrap();
        let mut back = [0u8; 5];
        c.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"hello");

        router.stop();
    }
}
