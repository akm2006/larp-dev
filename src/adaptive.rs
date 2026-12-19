use crate::config::{app_data_dir, log_line, to_wide};
use crate::netutil::{lock_or_recover, rw_read, rw_write};
use crate::rules::{resolve_route, AdaptiveConfig, AdaptivePlane, RouteDecision};
#[cfg(test)]
use crate::wgnt::adapter_binding_by_name;
use crate::wgnt::AdapterBinding;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::io::{AsRawSocket, FromRawSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PSTR};
use windows::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows::Win32::Networking::WinSock::{
    bind, connect, getsockopt, select, setsockopt, socket, AF_INET, AF_INET6, FD_SET,
    IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP, IPV6_UNICAST_IF, IP_UNICAST_IF,
    SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ERROR, SOCK_STREAM, SOL_SOCKET, SO_ERROR,
    TIMEVAL, WSAGetLastError, WSAEWOULDBLOCK, WSAStartup, WSADATA,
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
fn split_tls_client_hello(buf: &[u8]) -> Option<(&[u8], &[u8])> {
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

fn build_dns_a_query(host: &str, tx_id: u16, qtype: u16) -> Option<Vec<u8>> {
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

const MAX_ADDRESSES_PER_FAMILY: usize = 2;

fn parse_dns_ips(pkt: &[u8], tx_id: u16, qtype: u16) -> Option<Vec<IpAddr>> {
    if pkt.len() < 12 || u16::from_be_bytes([pkt[0], pkt[1]]) != tx_id
        || pkt[2] & 0xfa != 0x80 || pkt[3] & 0x0f != 0
    {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
    let an = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_dns_name(pkt, off)?;
        off = off.checked_add(4)?;
    }
    let mut addresses = Vec::with_capacity(MAX_ADDRESSES_PER_FAMILY);
    for _ in 0..an {
        off = skip_dns_name(pkt, off)?;
        if off + 10 > pkt.len() { return None; }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let class = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        let data = pkt.get(off..off + rdlen)?;
        let address = match (class, rtype, qtype, data) {
            (1, 1, 1, &[a, b, c, d]) => Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d))),
            (1, 28, 28, data) => <[u8; 16]>::try_from(data).ok().map(|a| IpAddr::V6(a.into())),
            _ => None,
        };
        if let Some(address) = address {
            if !addresses.contains(&address) {
                addresses.push(address);
                if addresses.len() == MAX_ADDRESSES_PER_FAMILY { break; }
            }
        }
        off += rdlen;
    }
    Some(addresses)
}

static NEXT_DNS_TXID: AtomicU16 = AtomicU16::new(0x4C52);

fn socket_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0)
}

fn check_socket(rc: i32) -> io::Result<()> {
    if rc == SOCKET_ERROR { Err(socket_error()) } else { Ok(()) }
}

fn pin_socket(raw: SOCKET, index: u32, v4: bool) -> io::Result<()> {
    let (level, option, value) = if v4 {
        (IPPROTO_IP.0, IP_UNICAST_IF, index.to_be_bytes())
    } else {
        (IPPROTO_IPV6.0, IPV6_UNICAST_IF, index.to_ne_bytes())
    };
    check_socket(unsafe { setsockopt(raw, level, option, Some(&value)) })
}

fn resolve_bound_dns(host: &str, binding: AdapterBinding, qtype: u16) -> Option<Vec<IpAddr>> {
    // Give each address family its own in-tunnel resolver path. An
    // impaired IPv4 path must not also block discovery of IPv6 destinations.
    let ipv4 = binding.v4.map(|(index, ip)| (index, IpAddr::V4(ip), "1.1.1.1:53"));
    let ipv6 = binding.v6.map(|(index, ip)| (index, IpAddr::V6(ip), "[2606:4700:4700::1111]:53"));
    let (index, local, server) = if qtype == 28 {
        ipv6.or(ipv4)?
    } else {
        ipv4.or(ipv6)?
    };
    let udp = UdpSocket::bind((local, 0)).ok()?;
    pin_socket(SOCKET(udp.as_raw_socket() as usize), index, local.is_ipv4()).ok()?;
    udp.connect(server).ok()?;
    udp.set_read_timeout(Some(Duration::from_millis(950))).ok()?;
    udp.set_write_timeout(Some(Duration::from_millis(950))).ok()?;
    let mut response = [0; 512];
    for _ in 0..2 {
        let tx_id = NEXT_DNS_TXID.fetch_add(1, Ordering::Relaxed);
        let request = build_dns_a_query(host, tx_id, qtype)?;
        if udp.send(&request).is_ok() {
            if let Ok(n) = udp.recv(&mut response) {
                if let Some(addresses) = parse_dns_ips(&response[..n], tx_id, qtype) {
                    return Some(addresses);
                }
            }
        }
    }
    None
}

fn ensure_winsock() -> io::Result<()> {
    static STATUS: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    let result = *STATUS.get_or_init(|| unsafe {
        WSAStartup(0x0202, &mut WSADATA::default())
    });
    if result == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(result)) }
}

fn with_sockaddr(addr: SocketAddr, f: impl FnOnce(*const SOCKADDR, i32) -> i32) -> i32 {
    match addr {
        SocketAddr::V4(v4) => {
            let mut sin_addr = windows::Win32::Networking::WinSock::IN_ADDR::default();
            sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
            let raw = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: v4.port().to_be(),
                sin_addr,
                ..Default::default()
            };
            f((&raw as *const SOCKADDR_IN).cast(), size_of::<SOCKADDR_IN>() as i32)
        }
        SocketAddr::V6(v6) => {
            let mut sin6_addr = windows::Win32::Networking::WinSock::IN6_ADDR::default();
            sin6_addr.u.Byte = v6.ip().octets();
            let raw = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: v6.port().to_be(),
                sin6_addr,
                ..Default::default()
            };
            f((&raw as *const SOCKADDR_IN6).cast(), size_of::<SOCKADDR_IN6>() as i32)
        }
    }
}

const BOUND_CONNECT_BUDGET: Duration = Duration::from_secs(4);

fn connect_bound(remote: SocketAddr, binding: AdapterBinding, timeout: Duration) -> io::Result<TcpStream> {
    let (index, local, family) = if remote.is_ipv4() {
        binding.v4.map(|(idx, ip)| (idx, IpAddr::V4(ip), AF_INET))
    } else {
        binding.v6.map(|(idx, ip)| (idx, IpAddr::V6(ip), AF_INET6))
    }.ok_or_else(|| io::Error::new(ErrorKind::AddrNotAvailable, "Tunnel has no source address for this IP family"))?;
    ensure_winsock()?;

    unsafe {
        let raw = socket(family.0 as i32, SOCK_STREAM, IPPROTO_TCP.0)
            .map_err(|_| socket_error())?;
        // Own the socket before any subsequent operation can fail.
        let stream = TcpStream::from_raw_socket(raw.0 as _);
        pin_socket(raw, index, remote.is_ipv4())?;
        check_socket(with_sockaddr(SocketAddr::new(local, 0), |ptr, len| bind(raw, ptr, len)))?;
        stream.set_nonblocking(true)?;
        if with_sockaddr(remote, |ptr, len| connect(raw, ptr, len)) == SOCKET_ERROR {
            let error = WSAGetLastError();
            if error != WSAEWOULDBLOCK {
                return Err(io::Error::from_raw_os_error(error.0));
            }
            let mut writable = FD_SET { fd_count: 1, ..Default::default() };
            writable.fd_array[0] = raw;
            let mut failed = writable;
            let timeout = TIMEVAL {
                tv_sec: timeout.as_secs() as i32,
                tv_usec: timeout.subsec_micros() as i32,
            };
            let ready = select(0, None, Some(&mut writable), Some(&mut failed), Some(&timeout));
            check_socket(ready)?;
            if ready == 0 {
                return Err(ErrorKind::TimedOut.into());
            }
            let mut status = 0i32;
            let mut length = size_of::<i32>() as i32;
            check_socket(getsockopt(raw, SOL_SOCKET, SO_ERROR, PSTR((&mut status as *mut i32).cast()), &mut length))?;
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status));
            }
        }
        stream.set_nonblocking(false)?;
        Ok(stream)
    }
}

fn dial_tcp(host: &str, port: u16, binding: Option<AdapterBinding>) -> io::Result<TcpStream> {
    let Some(binding) = binding else {
        let mut last = ErrorKind::NotConnected.into();
        for addr in (host, port).to_socket_addrs()?.take(4) {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(4)) {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            }
        }
        return Err(last);
    };
    if let Ok(ip) = host.parse() {
        return connect_bound(SocketAddr::new(ip, port), binding, BOUND_CONNECT_BUDGET);
    }

    // There is no host resolver fallback for a tunnel-selected name.
    let mut last = io::Error::new(ErrorKind::NotConnected, "DNS unavailable on selected tunnel");
    for qtype in [binding.v4.map(|_| 1), binding.v6.map(|_| 28)].into_iter().flatten() {
        let Some(addresses) = resolve_bound_dns(host, binding, qtype) else { continue };
        let deadline = Instant::now() + BOUND_CONNECT_BUDGET;
        let count = addresses.len();
        for (i, address) in addresses.into_iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { break; }
            // Reserve part of the family budget for a second address.
            let budget = remaining / (count - i) as u32;
            match connect_bound(SocketAddr::new(address, port), binding, budget) {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            }
        }
    }
    Err(last)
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
            || !(2..=4096).contains(&len)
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

fn write_hkcu_internet_str(name: &str, value: Option<&str>) -> io::Result<()> {
    unsafe {
        let subkey = to_wide(INET_SETTINGS_KEY);
        let name = to_wide(name);
        let mut key = HKEY::default();
        RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_SET_VALUE, &mut key)
            .ok().map_err(io::Error::other)?;
        let status = if let Some(value) = value {
            let value = to_wide(value);
            let bytes = std::slice::from_raw_parts(value.as_ptr().cast(), value.len() * 2);
            RegSetValueExW(key, PCWSTR(name.as_ptr()), 0, REG_SZ, Some(bytes))
        } else {
            let deleted = RegDeleteValueW(key, PCWSTR(name.as_ptr()));
            if deleted.0 == 2 { windows::Win32::Foundation::NO_ERROR } else { deleted }
        };
        let _ = RegCloseKey(key);
        status.ok().map_err(io::Error::other)?;
        let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
        Ok(())
    }
}

fn is_larp_pac(url: &str) -> bool {
    let Some((port, path)) = url.strip_prefix("http://127.0.0.1:").and_then(|url| url.split_once('/')) else {
        return false;
    };
    port.parse::<u16>().is_ok_and(|port| port != 0)
        && (path == "proxy.pac" || path.strip_prefix("proxy.pac?v=").is_some_and(|v| v.parse::<u64>().is_ok()))
}

pub fn enable_system_pac(port: u16) -> io::Result<()> {
    let url = format!("http://127.0.0.1:{port}/proxy.pac");
    let previous = read_hkcu_internet_str("AutoConfigURL");
    let path = pac_backup_path();
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
    let pending = format!("{url}\n{}\n{}", u8::from(previous.is_some()), previous.as_deref().unwrap_or(""));
    if let Err(error) = file.write_all(pending.as_bytes()).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    drop(file);
    if let Err(error) = write_hkcu_internet_str("AutoConfigURL", Some(&format!("{url}?v=1"))) {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

fn refresh_system_pac(port: u16, rev: u64) -> io::Result<()> {
    let base = format!("http://127.0.0.1:{port}/proxy.pac");
    let current = read_hkcu_internet_str("AutoConfigURL");
    if !current.as_deref().is_some_and(|url| url.split('?').next() == Some(base.as_str()) && is_larp_pac(url)) {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "Windows proxy setting was changed outside LARP"));
    }
    write_hkcu_internet_str("AutoConfigURL", Some(&format!("{base}?v={rev}")))
}

pub fn restore_system_pac() -> io::Result<()> {
    let path = pac_backup_path();
    let backup = match fs::read_to_string(&path) {
        Ok(backup) => backup,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let current = read_hkcu_internet_str("AutoConfigURL");
    let active = current.as_deref();
    match backup.splitn(3, '\n').collect::<Vec<_>>().as_slice() {
        [base, present @ ("0" | "1"), previous] if is_larp_pac(base) => {
            if active.is_some_and(|url| url.split('?').next() == Some(*base) && is_larp_pac(url)) {
                write_hkcu_internet_str("AutoConfigURL", (*present == "1").then_some(*previous))?;
            }
        }
        // Older releases stored a single prior URL. Recover only a matching
        // LARP-shaped PAC URL, and leave other user proxy settings alone.
        _ if !backup.contains('\n') && active.is_some_and(is_larp_pac) => {
            write_hkcu_internet_str("AutoConfigURL", (!backup.is_empty()).then_some(&backup))?;
        }
        _ => (),
    }
    fs::remove_file(path)
}

pub fn recover_stale_pac_on_startup() {
    if let Err(error) = restore_system_pac() {
        log_line(&format!("Could not recover the previous Windows proxy setting: {error}"));
    }
}

// ============================================================================
// Loopback Multi-Plane HTTP/PAC/CONNECT Splicer
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentRouteEvent {
    pub host: String,
    pub plane: AdaptivePlane,
    pub target_vpn: Option<String>,
    pub ok: bool,
    pub proto: &'static str,
}

struct ActiveTelemetry {
    port: u16,
    recent: Mutex<VecDeque<RecentRouteEvent>>,
}

impl ActiveTelemetry {
    fn new(port: u16) -> Arc<Self> {
        Arc::new(Self {
            port,
            recent: Mutex::new(VecDeque::with_capacity(32)),
        })
    }

    fn record(&self, host: &str, decision: &RouteDecision, ok: bool, proto: &'static str) {
        let clean = host.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        let mut ring = lock_or_recover(&self.recent);
        if let Some(pos) = ring.iter().position(|item| item.host == clean) {
            ring.remove(pos);
        }
        if ring.len() >= 32 {
            ring.pop_back();
        }
        ring.push_front(RecentRouteEvent {
            host: clean,
            plane: decision.plane,
            target_vpn: decision.target_vpn.clone(),
            ok,
            proto,
        });
    }
}

static ACTIVE_ADAPTIVE_TELEMETRY: Mutex<Option<Arc<ActiveTelemetry>>> = Mutex::new(None);

pub fn snapshot_recent_adaptive_routes() -> Vec<RecentRouteEvent> {
    lock_or_recover(&ACTIVE_ADAPTIVE_TELEMETRY)
        .as_ref()
        .map(|t| lock_or_recover(&t.recent).iter().cloned().collect())
        .unwrap_or_default()
}

pub fn active_adaptive_proxy_port() -> Option<u16> {
    lock_or_recover(&ACTIVE_ADAPTIVE_TELEMETRY)
        .as_ref()
        .map(|t| t.port)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdaptiveAdapters {
    pub warp_if: Option<AdapterBinding>,
    pub vpn_if: Option<AdapterBinding>,
    pub pinned_vpns: HashMap<String, AdapterBinding>,
}

pub struct AdaptiveRouter {
    pub port: u16,
    stop: Arc<AtomicBool>,
    rules: Arc<RwLock<AdaptiveConfig>>,
    adapters: Arc<RwLock<AdaptiveAdapters>>,
    pac_rev: AtomicU64,
    route_epoch: Arc<AtomicU64>,
    telemetry: Option<Arc<ActiveTelemetry>>,
    join: Option<JoinHandle<()>>,
}

impl AdaptiveRouter {
    #[cfg(test)]
    pub fn start(cfg: AdaptiveConfig, warp_adapter_name: Option<String>, vpn_adapter_name: Option<String>) -> std::io::Result<Self> {
        let adapters = AdaptiveAdapters {
            warp_if: warp_adapter_name.as_deref().and_then(adapter_binding_by_name),
            vpn_if: vpn_adapter_name.as_deref().and_then(adapter_binding_by_name),
            pinned_vpns: HashMap::new(),
        };
        Self::start_with_adapters(cfg, adapters, true)
    }

    pub fn start_with_bindings(cfg: AdaptiveConfig, adapters: AdaptiveAdapters) -> std::io::Result<Self> {
        Self::start_with_adapters(cfg, adapters, true)
    }

    /// Starts an isolated SOCKS5/HTTP loopback bridge that routes all traffic strictly
    /// through the provided VPN secondary adapter (used by `sing-box` TUN for OpenVPN).
    pub fn start_vpn_socks_bridge(vpn_binding: AdapterBinding) -> io::Result<Self> {
        let cfg = AdaptiveConfig {
            enabled: true,
            default_plane: AdaptivePlane::Vpn,
            enabled_packs: Vec::new(),
            custom_rules: Vec::new(),
            app_rules: Vec::new(),
            locked_apps: Vec::new(),
            dpi_shield_on_direct: false,
            tun_mode: false,
            local_proxy_port: 0,
        };
        let adapters = AdaptiveAdapters {
            warp_if: None,
            vpn_if: Some(vpn_binding),
            pinned_vpns: HashMap::new(),
        };
        Self::start_with_adapters(cfg, adapters, false)
    }

    fn start_with_adapters(cfg: AdaptiveConfig, interfaces: AdaptiveAdapters, publish_telemetry: bool) -> io::Result<Self> {
        let listener = if cfg.local_proxy_port >= 1024 {
            TcpListener::bind(("127.0.0.1", cfg.local_proxy_port))
                .or_else(|_| TcpListener::bind("127.0.0.1:0"))?
        } else {
            TcpListener::bind("127.0.0.1:0")?
        };
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let rules = Arc::new(RwLock::new(cfg));
        let adapters = Arc::new(RwLock::new(interfaces));
        let telemetry = publish_telemetry.then(|| {
            let t = ActiveTelemetry::new(port);
            *lock_or_recover(&ACTIVE_ADAPTIVE_TELEMETRY) = Some(Arc::clone(&t));
            t
        });

        let stop_c = Arc::clone(&stop);
        let rules_c = Arc::clone(&rules);
        let adapters_c = Arc::clone(&adapters);
        let telemetry_c = telemetry.clone();

        let route_epoch = Arc::new(AtomicU64::new(0));
        let epochs = Arc::clone(&route_epoch);
        let sessions = Arc::new(AtomicUsize::new(0));
        let join = std::thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        if stop_c.load(Ordering::SeqCst) {
                            break;
                        }
                        let mut cur = sessions.load(Ordering::Relaxed);
                        let mut acquired = false;
                        while cur < 256 {
                            match sessions.compare_exchange_weak(
                                cur,
                                cur + 1,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            ) {
                                Ok(_) => {
                                    acquired = true;
                                    break;
                                }
                                Err(actual) => cur = actual,
                            }
                        }
                        if !acquired {
                            proxy_error(&mut client, "503 Service Unavailable");
                            continue;
                        }
                        let permit = ConnectionPermit(Arc::clone(&sessions));
                        let r = Arc::clone(&rules_c);
                        let a = Arc::clone(&adapters_c);
                        let t = telemetry_c.clone();
                        let route = ConnectionRoute {
                            stop: Arc::clone(&stop_c),
                            epoch: Arc::clone(&epochs),
                            accepted: epochs.load(Ordering::Acquire),
                        };
                        let _ = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || {
                            let _permit = permit;
                            handle_client(client, r, a, route, t);
                        });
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
            route_epoch,
            telemetry,
            join: Some(join),
        })
    }

    pub fn update_rules(&self, cfg: AdaptiveConfig) -> bool {
        let mut rules = rw_write(&self.rules);
        if rules.serialize() == cfg.serialize() {
            return false;
        }
        *rules = cfg;
        self.route_epoch.fetch_add(1, Ordering::AcqRel);
        true
    }

    pub fn refresh_pac(&self) -> io::Result<()> {
        let rev = self.pac_rev.fetch_add(1, Ordering::SeqCst) + 1;
        refresh_system_pac(self.port, rev)
    }

    pub fn owns_system_pac(&self) -> bool {
        let base = format!("http://127.0.0.1:{}/proxy.pac", self.port);
        read_hkcu_internet_str("AutoConfigURL")
            .is_some_and(|url| url.split('?').next() == Some(base.as_str()) && is_larp_pac(&url))
    }

    pub fn interfaces(&self) -> AdaptiveAdapters {
        rw_read(&self.adapters).clone()
    }

    pub fn refresh_bindings(&self, next: AdaptiveAdapters) {
        let mut adapters = rw_write(&self.adapters);
        if *adapters != next {
            *adapters = next;
            self.route_epoch.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(ref own_tel) = self.telemetry {
            let mut slot = lock_or_recover(&ACTIVE_ADAPTIVE_TELEMETRY);
            if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, own_tel)) {
                *slot = None;
            }
        }
        let _ = TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port),
            Duration::from_millis(150),
        );
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Verify egress with the same authenticated HTTPS probe used in the main
/// app. Use an isolated loopback proxy to select a single lane independent
/// of user domain rules, without touching the Windows proxy settings.
pub fn probe_lane(binding: AdapterBinding) -> Option<crate::probe::TraceResult> {
    let router = AdaptiveRouter::start_with_adapters(
        AdaptiveConfig::default(),
        AdaptiveAdapters { warp_if: Some(binding), vpn_if: None, pinned_vpns: HashMap::new() },
        false,
    ).ok()?;
    let result = crate::probe::probe_trace_via_proxy(router.port);
    router.stop();
    result
}

fn select_binding(decision: &RouteDecision, ad: &AdaptiveAdapters) -> Result<Option<AdapterBinding>, ()> {
    match decision.plane {
        AdaptivePlane::Direct | AdaptivePlane::DpiDirect => Ok(None),
        AdaptivePlane::Warp => ad.warp_if.map(Some).ok_or(()),
        AdaptivePlane::Vpn => {
            if let Some(ref key) = decision.target_vpn {
                ad.pinned_vpns.get(key).copied().map(Some).ok_or(())
            } else {
                ad.vpn_if.map(Some).ok_or(())
            }
        }
    }
}

#[derive(Clone)]
struct ConnectionRoute {
    stop: Arc<AtomicBool>,
    epoch: Arc<AtomicU64>,
    accepted: u64,
}

impl ConnectionRoute {
    fn active(&self) -> bool {
        !self.stop.load(Ordering::Relaxed) && self.epoch.load(Ordering::Acquire) == self.accepted
    }
}

struct ConnectionPermit(Arc<AtomicUsize>);

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn proxy_error(client: &mut TcpStream, status: &str) {
    let _ = write!(client, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

fn read_proxy_header(reader: &mut BufReader<TcpStream>) -> io::Result<Vec<u8>> {
    const MAX_HEADER: usize = 16 * 1024;
    let mut head = Vec::with_capacity(1024);
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let time = deadline.saturating_duration_since(Instant::now());
        if time.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        reader.get_ref().set_read_timeout(Some(time))?;
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        // Search across read boundaries while keeping body and CONNECT payload buffered.
        let start = head.len().saturating_sub(3);
        let previous = head.len();
        let count = available.len().min(MAX_HEADER - previous);
        head.extend_from_slice(&available[..count]);
        if let Some(end) = head[start..].windows(4).position(|b| b == b"\r\n\r\n") {
            let end = start + end + 4;
            head.truncate(end);
            reader.consume(end - previous);
            return Ok(head);
        }
        reader.consume(count);
        if head.len() == MAX_HEADER {
            return Err(ErrorKind::InvalidData.into());
        }
    }
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> Option<(&str, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        host.parse::<Ipv6Addr>().ok()?;
        (host, if suffix.is_empty() { default_port? } else { suffix.strip_prefix(':')?.parse().ok()? })
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (authority, default_port?),
        };
        if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') {
            return None;
        }
        (host, port)
    };
    (port != 0).then_some((host, port))
}

fn handle_client(
    mut client: TcpStream,
    rules: Arc<RwLock<AdaptiveConfig>>,
    adapters: Arc<RwLock<AdaptiveAdapters>>,
    route: ConnectionRoute,
    telemetry: Option<Arc<ActiveTelemetry>>,
) {
    let _ = client.set_nodelay(true);
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(reader_stream) = client.try_clone() else { return };
    let mut reader = BufReader::new(reader_stream);
    let _ = reader.get_ref().set_read_timeout(Some(Duration::from_secs(8)));
    let Ok(first) = reader.fill_buf() else { return };
    if first.is_empty() {
        return;
    }
    if first[0] == 0x05 {
        handle_socks5(client, reader, rules, adapters, route, telemetry);
        return;
    }
    let Ok(head) = read_proxy_header(&mut reader) else { return };
    let Ok(head) = std::str::from_utf8(&head) else {
        return proxy_error(&mut client, "400 Bad Request");
    };
    let mut lines = head.split("\r\n");
    let mut fields = lines.next().unwrap_or("").split_ascii_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return proxy_error(&mut client, "400 Bad Request");
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return proxy_error(&mut client, "400 Bad Request");
    }

    if method == "GET" && target.split('?').next() == Some("/proxy.pac") {
        let port = client.local_addr().map(|addr| addr.port()).unwrap_or(0);
        let pac = crate::rules::generate_pac_script(&rw_read(&rules), port);
        let _ = write!(
            client,
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            pac.len(), pac
        );
        return;
    }

    let connect = method == "CONNECT";
    let (authority, path) = if connect {
        (target, String::new())
    } else if let Some(url) = target.strip_prefix("http://") {
        let end = url.find(['/', '?']).unwrap_or(url.len());
        let (authority, path) = url.split_at(end);
        (authority, if path.starts_with('/') { path.to_owned() } else { format!("/{path}") })
    } else {
        return proxy_error(&mut client, "400 Bad Request");
    };
    let Some((host, port)) = parse_authority(authority, (!connect).then_some(80)) else {
        return proxy_error(&mut client, "400 Bad Request");
    };

    let mut body_len = None;
    let mut forwarded = String::new();
    if !connect {
        forwarded = format!("{method} {path} {version}\r\nHost: {authority}\r\nConnection: close\r\n");
        for line in lines.take_while(|line| !line.is_empty()) {
            let Some((name, value)) = line.split_once(':') else {
                return proxy_error(&mut client, "400 Bad Request");
            };
            match name.to_ascii_lowercase().as_str() {
                "transfer-encoding" | "upgrade" | "expect" => {
                    return proxy_error(&mut client, "501 Not Implemented");
                }
                "host" | "connection" | "proxy-connection" | "proxy-authorization" | "keep-alive" => (),
                "content-length" => {
                    let Ok(count) = value.trim().parse::<u64>() else {
                        return proxy_error(&mut client, "400 Bad Request");
                    };
                    if body_len.replace(count).is_some() {
                        return proxy_error(&mut client, "400 Bad Request");
                    }
                    forwarded.push_str(&format!("Content-Length: {count}\r\n"));
                }
                _ => {
                    forwarded.push_str(line);
                    forwarded.push_str("\r\n");
                }
            }
        }
        forwarded.push_str("\r\n");
    }

    let proto = if connect { "CONNECT" } else { "HTTP" };
    let decision = resolve_route(host, &rw_read(&rules));
    let Ok(binding) = select_binding(&decision, &rw_read(&adapters)) else {
        if let Some(ref t) = telemetry { t.record(host, &decision, false, proto); }
        return proxy_error(&mut client, "502 Bad Gateway");
    };
    let Ok(mut remote) = dial_tcp(host, port, binding) else {
        if let Some(ref t) = telemetry { t.record(host, &decision, false, proto); }
        return proxy_error(&mut client, "502 Bad Gateway");
    };
    if let Some(ref t) = telemetry { t.record(host, &decision, true, proto); }
    let _ = remote.set_nodelay(true);
    let _ = remote.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = remote.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = client.set_read_timeout(Some(Duration::from_secs(1)));
    if !route.active() { return; }

    if connect {
        if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
            return;
        }
    } else if remote.write_all(forwarded.as_bytes()).is_err() {
        return proxy_error(&mut client, "502 Bad Gateway");
    }

    // Only deliver one HTTP request on this connection, keeping the authority
    // and the lane fixed for the lifetime of the upstream socket.
    let copy_len = if connect { u64::MAX } else { body_len.unwrap_or(0) };
    relay(
        client,
        reader.take(copy_len),
        remote,
        connect,
        connect && decision.plane == AdaptivePlane::DpiDirect,
        route,
    );
}

fn send_socks5_reply(client: &mut TcpStream, rep: u8, bind_addr: SocketAddr) {
    let mut out = Vec::with_capacity(22);
    out.push(0x05);
    out.push(rep);
    out.push(0x00);
    match bind_addr {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    let _ = client.write_all(&out);
}

fn parse_socks5_address(atyp: u8, r: &mut impl Read) -> io::Result<(String, u16)> {
    let host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b)?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            r.read_exact(&mut l)?;
            let len = l[0] as usize;
            if len == 0 {
                return Err(ErrorKind::InvalidData.into());
            }
            let mut dom = vec![0u8; len];
            r.read_exact(&mut dom)?;
            let s = std::str::from_utf8(&dom).map_err(|_| io::Error::from(ErrorKind::InvalidData))?;
            if !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
                return Err(ErrorKind::InvalidData.into());
            }
            s.to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b)?;
            Ipv6Addr::from(b).to_string()
        }
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    let mut p = [0u8; 2];
    r.read_exact(&mut p)?;
    Ok((host, u16::from_be_bytes(p)))
}

fn parse_socks5_udp_datagram(pkt: &[u8]) -> Option<(String, u16, &[u8])> {
    if pkt.len() < 8 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        return None;
    }
    let atyp = pkt[3];
    let (host, port, offset) = match atyp {
        0x01 => {
            if pkt.len() < 10 { return None; }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            (ip.to_string(), port, 10)
        }
        0x03 => {
            let dlen = *pkt.get(4)? as usize;
            if dlen == 0 || pkt.len() < 5 + dlen + 2 { return None; }
            let host = std::str::from_utf8(&pkt[5..5 + dlen]).ok()?.to_string();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            (host, port, 7 + dlen)
        }
        0x04 => {
            if pkt.len() < 22 { return None; }
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            (Ipv6Addr::from(b).to_string(), port, 22)
        }
        _ => return None,
    };
    Some((host, port, &pkt[offset..]))
}

fn encode_socks5_udp_datagram(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match src {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

fn bind_udp_for_lane(binding: Option<AdapterBinding>, is_v6: bool) -> io::Result<UdpSocket> {
    let Some(b) = binding else {
        let local: IpAddr = if is_v6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let s = UdpSocket::bind((local, 0))?;
        s.set_nonblocking(true)?;
        return Ok(s);
    };
    let (idx, local) = if is_v6 {
        b.v6.map(|(i, ip)| (i, IpAddr::V6(ip)))
    } else {
        b.v4.map(|(i, ip)| (i, IpAddr::V4(ip)))
    }
    .ok_or_else(|| io::Error::new(ErrorKind::AddrNotAvailable, "Missing tunnel family for UDP"))?;
    let s = UdpSocket::bind((local, 0))?;
    pin_socket(SOCKET(s.as_raw_socket() as usize), idx, !is_v6)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

fn resolve_udp_target(host: &str, port: u16, binding: Option<AdapterBinding>) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    if let Some(b) = binding {
        for qtype in [b.v4.map(|_| 1u16), b.v6.map(|_| 28u16)].into_iter().flatten() {
            if let Some(ips) = resolve_bound_dns(host, b, qtype) {
                if let Some(ip) = ips.into_iter().next() {
                    return Some(SocketAddr::new(ip, port));
                }
            }
        }
        return None;
    }
    (host, port).to_socket_addrs().ok()?.next()
}

fn handle_socks5(
    mut client: TcpStream,
    mut reader: BufReader<TcpStream>,
    rules: Arc<RwLock<AdaptiveConfig>>,
    adapters: Arc<RwLock<AdaptiveAdapters>>,
    route: ConnectionRoute,
    telemetry: Option<Arc<ActiveTelemetry>>,
) {
    let mut greet = [0u8; 2];
    if reader.read_exact(&mut greet).is_err() || greet[0] != 0x05 {
        return;
    }
    let nmethods = greet[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if reader.read_exact(&mut methods).is_err() {
        return;
    }
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]);
        return;
    }
    if client.write_all(&[0x05, 0x00]).is_err() {
        return;
    }

    let mut req = [0u8; 4];
    if reader.read_exact(&mut req).is_err() || req[0] != 0x05 {
        return;
    }
    let cmd = req[1];
    let atyp = req[3];
    let Ok((host, dst_port)) = parse_socks5_address(atyp, &mut reader) else {
        send_socks5_reply(&mut client, 0x08, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        return;
    };

    if cmd == 0x03 {
        handle_socks5_udp_associate(client, rules, adapters, route, telemetry);
        return;
    }
    if cmd != 0x01 || dst_port == 0 {
        send_socks5_reply(&mut client, 0x07, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        return;
    }

    let decision = resolve_route(&host, &rw_read(&rules));
    let Ok(binding) = select_binding(&decision, &rw_read(&adapters)) else {
        if let Some(ref t) = telemetry { t.record(&host, &decision, false, "SOCKS5"); }
        send_socks5_reply(&mut client, 0x04, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        return;
    };
    let Ok(remote) = dial_tcp(&host, dst_port, binding) else {
        if let Some(ref t) = telemetry { t.record(&host, &decision, false, "SOCKS5"); }
        send_socks5_reply(&mut client, 0x05, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        return;
    };
    if let Some(ref t) = telemetry { t.record(&host, &decision, true, "SOCKS5"); }
    let _ = remote.set_nodelay(true);
    let _ = remote.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = remote.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = client.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = reader.get_ref().set_read_timeout(Some(Duration::from_secs(1)));
    if !route.active() {
        return;
    }

    send_socks5_reply(&mut client, 0x00, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    relay(
        client,
        reader,
        remote,
        true,
        decision.plane == AdaptivePlane::DpiDirect,
        route,
    );
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct UdpLaneKey {
    plane_id: u8,
    target: Option<String>,
    is_v6: bool,
}

fn handle_socks5_udp_associate(
    mut ctrl: TcpStream,
    rules: Arc<RwLock<AdaptiveConfig>>,
    adapters: Arc<RwLock<AdaptiveAdapters>>,
    route: ConnectionRoute,
    telemetry: Option<Arc<ActiveTelemetry>>,
) {
    let Ok(udp_local) = UdpSocket::bind("127.0.0.1:0") else {
        send_socks5_reply(&mut ctrl, 0x01, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        return;
    };
    let Ok(bind_addr) = udp_local.local_addr() else {
        send_socks5_reply(&mut ctrl, 0x01, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        return;
    };
    let _ = udp_local.set_read_timeout(Some(Duration::from_millis(25)));
    let _ = ctrl.set_nonblocking(true);
    send_socks5_reply(&mut ctrl, 0x00, bind_addr);

    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut lane_sockets: HashMap<UdpLaneKey, UdpSocket> = HashMap::new();
    let mut buf = vec![0u8; 65_535];
    let mut ctrl_buf = [0u8; 16];
    let mut last_io = Instant::now();
    const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

    while route.active() && last_io.elapsed() < UDP_IDLE_TIMEOUT {
        match ctrl.read(&mut ctrl_buf) {
            Ok(0) => break,
            Ok(_) => last_io = Instant::now(),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => break,
        }

        match udp_local.recv_from(&mut buf) {
            Ok((n, src)) => {
                if !src.ip().is_loopback() {
                    continue;
                }
                client_udp_addr.get_or_insert(src);
                last_io = Instant::now();
                if let Some((host, port, payload)) = parse_socks5_udp_datagram(&buf[..n]) {
                    let decision = resolve_route(&host, &rw_read(&rules));
                    let binding = match select_binding(&decision, &rw_read(&adapters)) {
                        Ok(b) => b,
                        Err(()) => {
                            if let Some(ref t) = telemetry { t.record(&host, &decision, false, "UDP"); }
                            continue;
                        }
                    };
                    if let Some(target_addr) = resolve_udp_target(&host, port, binding) {
                        let key = UdpLaneKey {
                            plane_id: decision.plane as u8,
                            target: decision.target_vpn.clone(),
                            is_v6: target_addr.is_ipv6(),
                        };
                        if !lane_sockets.contains_key(&key) {
                            if let Ok(sock) = bind_udp_for_lane(binding, key.is_v6) {
                                lane_sockets.insert(key.clone(), sock);
                            }
                        }
                        if let Some(up) = lane_sockets.get(&key) {
                            let sent = up.send_to(payload, target_addr).is_ok();
                            if let Some(ref t) = telemetry { t.record(&host, &decision, sent, "UDP"); }
                        }
                    } else if let Some(ref t) = telemetry {
                        t.record(&host, &decision, false, "UDP");
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
            Err(_) => break,
        }

        if let Some(cli_addr) = client_udp_addr {
            for up in lane_sockets.values() {
                while let Ok((n, remote_src)) = up.recv_from(&mut buf) {
                    last_io = Instant::now();
                    let framed = encode_socks5_udp_datagram(remote_src, &buf[..n]);
                    let _ = udp_local.send_to(&framed, cli_addr);
                }
            }
        }
    }
}

fn relay(
    mut client: TcpStream,
    mut upstream_data: impl Read + Send + 'static,
    mut remote: TcpStream,
    is_connect: bool,
    dpi_split: bool,
    route: ConnectionRoute,
) {
    const IDLE_TIMEOUT_MS: u64 = 300_000;
    let Ok(mut upstream) = remote.try_clone() else { return };
    let route_up = route.clone();
    let completed = Arc::new(AtomicBool::new(false));
    let completed_up = Arc::clone(&completed);
    let started = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let last_up = Arc::clone(&last_activity_ms);
    let Ok(upload) = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || {
        let mut buf = vec![0u8; 16384];
        let mut first = dpi_split;
        while route_up.active() && !completed_up.load(Ordering::Relaxed) {
            let n = match upstream_data.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    last_up.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                    n
                }
                Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    let elapsed = started.elapsed().as_millis() as u64;
                    if elapsed.saturating_sub(last_up.load(Ordering::Relaxed)) >= IDLE_TIMEOUT_MS {
                        break;
                    }
                    continue;
                }
                Err(_) => break,
            };
            if !route_up.active() { break; }
            if first {
                first = false;
                if let Some((a, b)) = split_tls_client_hello(&buf[..n]) {
                    if upstream.write_all(a).and_then(|()| upstream.write_all(b)).is_err() { break; }
                    continue;
                }
            }
            if upstream.write_all(&buf[..n]).is_err() { break; }
        }
        // An ordinary HTTP origin may abort on an early FIN. Keep the
        // upstream socket open until its response has been relayed.
        if is_connect {
            let _ = upstream.shutdown(Shutdown::Write);
        }
    }) else { return };
    let mut buf = vec![0u8; 16384];
    while route.active() {
        match remote.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                last_activity_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                if !route.active() || client.write_all(&buf[..n]).is_err() { break; }
            }
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                let elapsed = started.elapsed().as_millis() as u64;
                if elapsed.saturating_sub(last_activity_ms.load(Ordering::Relaxed)) >= IDLE_TIMEOUT_MS {
                    break;
                }
                continue;
            }
            Err(_) => break,
        }
    }
    completed.store(true, Ordering::Relaxed);
    let _ = client.shutdown(Shutdown::Both);
    let _ = remote.shutdown(Shutdown::Both);
    let _ = upload.join();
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
            parse_dns_ips(&resp, 0x1234, 1),
            Some(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
        );
    }

    #[test]
    fn dns_replies_keep_a_backup_address_for_the_selected_family() {
        let mut response = build_dns_a_query("example.org", 42, 1).unwrap();
        response[2..4].copy_from_slice(&[0x81, 0x80]);
        response[6..8].copy_from_slice(&4u16.to_be_bytes());
        for last in [1, 1, 2, 3] {
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last]);
        }
        let addresses = parse_dns_ips(&response, 42, 1).unwrap();
        assert_eq!(addresses, vec!["192.0.2.1".parse::<IpAddr>().unwrap(), "192.0.2.2".parse::<IpAddr>().unwrap()]);
        assert!(parse_dns_ips(&response, 42, 28).unwrap().is_empty());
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
    #[test]
    fn fragmented_http_request_preserves_body_and_uses_origin_form() {
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        let origin = std::thread::spawn(move || {
            let (peer, _) = origin.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut reader = BufReader::new(peer);
            let mut request = String::new();
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                request.push_str(&line);
                if line == "\r\n" { break; }
            }
            let mut body = [0; 3];
            reader.read_exact(&mut body).unwrap();
            request.push_str(std::str::from_utf8(&body).unwrap());
            reader.get_ref().set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            let mut extra = [0; 1];
            assert!(matches!(reader.read(&mut extra).unwrap_err().kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut));
            reader.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").unwrap();
            request
        });
        let router = AdaptiveRouter::start(AdaptiveConfig::default(), None, None).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", router.port)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        write!(client, "POST http://127.0.0.1:{port}/hello?x=1 HTTP/1.1\r").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        client.write_all(b"\nContent-Length: 3\r\nProxy-Connection: keep-alive\r\n\r\nabc").unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.ends_with("\r\n\r\nOK"));
        let request = origin.join().unwrap();
        assert!(request.starts_with("POST /hello?x=1 HTTP/1.1\r\n"));
        assert!(request.ends_with("\r\n\r\nabc"));
        assert!(!request.contains("Proxy-Connection"));
        router.stop();
    }

    #[test]
    fn unavailable_vpn_rejects_request_even_with_a_warp_adapter() {
        let router = AdaptiveRouter::start_with_adapters(
            AdaptiveConfig { default_plane: AdaptivePlane::Vpn, ..AdaptiveConfig::default() },
            AdaptiveAdapters {
                warp_if: Some(AdapterBinding { v4: Some((1, Ipv4Addr::LOCALHOST)), v6: None }),
                vpn_if: None,
                pinned_vpns: HashMap::new(),
            },
            false,
        ).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", router.port)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        client.write_all(b"CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid\r\n\r\n").unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 502"));
        router.stop();
    }

    #[test]
    fn stopping_router_closes_idle_open_connect_sessions() {
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        let router = AdaptiveRouter::start(AdaptiveConfig::default(), None, None).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", router.port)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(client, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").unwrap();
        let (_upstream, _) = origin.accept().unwrap();
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("200 Connection Established"));
        reader.read_line(&mut String::new()).unwrap();
        router.stop();
        let mut byte = [0u8];
        assert_eq!(reader.read(&mut byte).unwrap(), 0);
    }

    #[test]
    #[ignore = "requires a running native WARP secondary adapter and Internet connectivity"]
    fn live_warp_lane_uses_tunnel_egress() {
        let binding = adapter_binding_by_name("LARP-larp_warp-sec")
            .expect("start LARP Adaptive WARP before running this check");
        let direct = crate::probe::probe_trace().expect("expected direct trace");
        let literal = "1.1.1.1:443".parse().unwrap();
        let socket = connect_bound(literal, binding, BOUND_CONNECT_BUDGET);
        eprintln!("Tunnel-bound TCP to 1.1.1.1:443: {:?}", socket.as_ref().map(|_| ()));
        let dns = resolve_bound_dns("www.cloudflare.com", binding, 1);
        eprintln!("Tunnel-bound DNS answered: {}", dns.is_some());
        let tunnel = probe_lane(binding).expect("bound HTTPS and DNS over WARP must succeed");
        assert_eq!(direct.warp, "off");
        assert!(matches!(tunnel.warp.as_str(), "on" | "plus"));
        assert_ne!(direct.ip, tunnel.ip, "Direct and WARP must have different egress");
    }

    #[test]
    fn socks5_connect_udp_associate_pinned_fail_closed() {
        let tcp_echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = tcp_echo.accept() {
                let mut b = [0u8; 5];
                if s.read_exact(&mut b).is_ok() {
                    let _ = s.write_all(&b);
                }
            }
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut b = [0u8; 64];
            if let Ok((n, src)) = udp_echo.recv_from(&mut b) {
                let _ = udp_echo.send_to(&b[..n], src);
            }
        });

        let mut cfg = AdaptiveConfig::default();
        cfg.import_plain_rulelist("missing.jp.test|vpn:jp\n", AdaptivePlane::Direct);
        let router = AdaptiveRouter::start_with_adapters(
            cfg,
            AdaptiveAdapters {
                warp_if: Some(AdapterBinding { v4: Some((1, Ipv4Addr::LOCALHOST)), v6: None }),
                vpn_if: Some(AdapterBinding { v4: Some((1, Ipv4Addr::LOCALHOST)), v6: None }),
                pinned_vpns: HashMap::new(),
            },
            false,
        )
        .unwrap();

        let mut fail_c = TcpStream::connect(("127.0.0.1", router.port)).unwrap();
        fail_c
            .write_all(b"CONNECT missing.jp.test:443 HTTP/1.1\r\nHost: missing.jp.test\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        fail_c.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 502"));

        let mut s5 = TcpStream::connect(("127.0.0.1", router.port)).unwrap();
        s5.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s5.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut ack = [0u8; 2];
        s5.read_exact(&mut ack).unwrap();
        assert_eq!(ack, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&tcp_port.to_be_bytes());
        s5.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        s5.read_exact(&mut rep).unwrap();
        assert_eq!(rep[..2], [0x05, 0x00]);
        s5.write_all(b"socks").unwrap();
        let mut back = [0u8; 5];
        s5.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"socks");

        let mut s5u = TcpStream::connect(("127.0.0.1", router.port)).unwrap();
        s5u.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s5u.write_all(&[0x05, 0x01, 0x00]).unwrap();
        s5u.read_exact(&mut ack).unwrap();
        s5u.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();
        s5u.read_exact(&mut rep).unwrap();
        assert_eq!(rep[..4], [0x05, 0x00, 0x00, 0x01]);
        let assoc_port = u16::from_be_bytes([rep[8], rep[9]]);
        let cli_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli_udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let dgram = encode_socks5_udp_datagram(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port),
            b"ping-udp",
        );
        cli_udp.send_to(&dgram, ("127.0.0.1", assoc_port)).unwrap();
        let mut rbuf = [0u8; 64];
        let (rn, _) = cli_udp.recv_from(&mut rbuf).unwrap();
        let (_, _, pl) = parse_socks5_udp_datagram(&rbuf[..rn]).expect("valid udp reply");
        assert_eq!(pl, b"ping-udp");

        router.stop();
    }

    #[test]
    fn vpn_socks_bridge_forces_vpn_plane_without_pack_overrides() {
        let dummy = AdapterBinding {
            v4: Some((1, Ipv4Addr::new(10, 0, 0, 2))),
            v6: None,
        };
        let router = AdaptiveRouter::start_vpn_socks_bridge(dummy).expect("bridge starts");
        assert!(router.port >= 1024);
        let cfg = rw_read(&router.rules).clone();
        assert_eq!(cfg.default_plane, AdaptivePlane::Vpn);
        assert!(cfg.enabled_packs.is_empty());
        assert!(cfg.custom_rules.is_empty());
        assert_eq!(resolve_route("hdfcbank.com", &cfg).plane, AdaptivePlane::Vpn);
        assert_eq!(resolve_route("example.com", &cfg).plane, AdaptivePlane::Vpn);
        router.stop();
    }
}
