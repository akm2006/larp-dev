use crate::config::{app_data_dir, log_line, to_wide};
use crate::rules::{resolve_domain_plane, AdaptiveConfig, AdaptivePlane};
use crate::wgnt::{adapter_binding_by_name, AdapterBinding};
use std::fs;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::io::{AsRawSocket, FromRawSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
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
            let mut raw = SOCKADDR_IN::default();
            raw.sin_family = AF_INET;
            raw.sin_port = v4.port().to_be();
            raw.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
            f((&raw as *const SOCKADDR_IN).cast(), size_of::<SOCKADDR_IN>() as i32)
        }
        SocketAddr::V6(v6) => {
            let mut raw = SOCKADDR_IN6::default();
            raw.sin6_family = AF_INET6;
            raw.sin6_port = v6.port().to_be();
            raw.sin6_addr.u.Byte = v6.ip().octets();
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdaptiveAdapters {
    pub warp_if: Option<AdapterBinding>,
    pub vpn_if: Option<AdapterBinding>,
}

pub struct AdaptiveRouter {
    pub port: u16,
    stop: Arc<AtomicBool>,
    rules: Arc<RwLock<AdaptiveConfig>>,
    adapters: Arc<RwLock<AdaptiveAdapters>>,
    pac_rev: AtomicU64,
    route_epoch: Arc<AtomicU64>,
    join: Option<JoinHandle<()>>,
}

impl AdaptiveRouter {
    pub fn start(cfg: AdaptiveConfig, warp_adapter_name: Option<String>, vpn_adapter_name: Option<String>) -> std::io::Result<Self> {
        let adapters = AdaptiveAdapters {
            warp_if: warp_adapter_name.as_deref().and_then(adapter_binding_by_name),
            vpn_if: vpn_adapter_name.as_deref().and_then(adapter_binding_by_name),
        };
        Self::start_with_adapters(cfg, adapters)
    }

    fn start_with_adapters(cfg: AdaptiveConfig, interfaces: AdaptiveAdapters) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let rules = Arc::new(RwLock::new(cfg));
        let adapters = Arc::new(RwLock::new(interfaces));

        let stop_c = Arc::clone(&stop);
        let rules_c = Arc::clone(&rules);
        let adapters_c = Arc::clone(&adapters);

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
                        if sessions.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                            (n < 256).then_some(n + 1)
                        }).is_err() {
                            proxy_error(&mut client, "503 Service Unavailable");
                            continue;
                        }
                        let permit = ConnectionPermit(Arc::clone(&sessions));
                        let r = Arc::clone(&rules_c);
                        let a = Arc::clone(&adapters_c);
                        let route = ConnectionRoute {
                            stop: Arc::clone(&stop_c),
                            epoch: Arc::clone(&epochs),
                            accepted: epochs.load(Ordering::Acquire),
                        };
                        let _ = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || {
                            let _permit = permit;
                            handle_client(client, r, a, route);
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
            join: Some(join),
        })
    }

    pub fn update_rules(&self, cfg: AdaptiveConfig) -> bool {
        let mut rules = self.rules.write().unwrap();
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
        self.adapters.read().unwrap().clone()
    }

    pub fn refresh_adapters(&self, warp_adapter_name: Option<&str>, vpn_adapter_name: Option<&str>) {
        let next = AdaptiveAdapters {
            warp_if: warp_adapter_name.and_then(adapter_binding_by_name),
            vpn_if: vpn_adapter_name.and_then(adapter_binding_by_name),
        };
        let mut adapters = self.adapters.write().unwrap();
        if *adapters != next {
            *adapters = next;
            self.route_epoch.fetch_add(1, Ordering::AcqRel);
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

/// Verify egress with the same authenticated HTTPS probe used in the main
/// app. Use an isolated loopback proxy to select a single lane independent
/// of user domain rules, without touching the Windows proxy settings.
pub fn probe_lane(binding: AdapterBinding) -> Option<crate::probe::TraceResult> {
    let router = AdaptiveRouter::start_with_adapters(
        AdaptiveConfig::default(),
        AdaptiveAdapters { warp_if: Some(binding), vpn_if: None },
    ).ok()?;
    let result = crate::probe::probe_trace_via_proxy(router.port);
    router.stop();
    result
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
) {
    let _ = client.set_nodelay(true);
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(reader_stream) = client.try_clone() else { return };
    let mut reader = BufReader::new(reader_stream);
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
        let pac = crate::rules::generate_pac_script(&rules.read().unwrap(), port);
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

    let plane = resolve_domain_plane(host, &rules.read().unwrap());
    let binding = {
        let ad = adapters.read().unwrap();
        match plane {
            AdaptivePlane::Warp => ad.warp_if,
            AdaptivePlane::Vpn => ad.vpn_if,
            AdaptivePlane::Direct | AdaptivePlane::DpiDirect => None,
        }
    };
    if matches!(plane, AdaptivePlane::Warp | AdaptivePlane::Vpn) && binding.is_none() {
        return proxy_error(&mut client, "502 Bad Gateway");
    }
    let Ok(mut remote) = dial_tcp(host, port, binding) else {
        return proxy_error(&mut client, "502 Bad Gateway");
    };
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
        connect && plane == AdaptivePlane::DpiDirect,
        route,
    );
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
            },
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

}
