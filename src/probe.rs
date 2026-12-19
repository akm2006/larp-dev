use crate::config::{to_wide, APP_VERSION};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::OnceLock;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_DISABLE_REDIRECTS,
    WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_OPTION_DISABLE_FEATURE,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceResult {
    pub ip: String,
    pub loc: String,
    pub colo: String,
    pub warp: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortalStatus {
    Clear,
    CaptivePortal,
    Offline,
}

struct WinHttpHandle(*mut core::ffi::c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn winhttp_get(
    host: &str,
    path: &str,
    port: u16,
    use_tls: bool,
    timeout_ms: i32,
    max_bytes: usize,
) -> Option<(u32, String)> {
    winhttp_get_with_proxy(host, path, port, use_tls, timeout_ms, max_bytes, None)
}

fn winhttp_get_with_proxy(
    host: &str,
    path: &str,
    port: u16,
    use_tls: bool,
    timeout_ms: i32,
    max_bytes: usize,
    proxy: Option<u16>,
) -> Option<(u32, String)> {
    unsafe {
        let ua = to_wide(&format!("LARP/{APP_VERSION}"));
        let proxy = proxy.map(|port| to_wide(&format!("127.0.0.1:{port}")));
        let (access, proxy_name) = match proxy.as_ref() {
            Some(proxy) => (WINHTTP_ACCESS_TYPE_NAMED_PROXY, PCWSTR(proxy.as_ptr())),
            None => (WINHTTP_ACCESS_TYPE_NO_PROXY, PCWSTR::null()),
        };
        let h_session = WinHttpOpen(
            PCWSTR(ua.as_ptr()),
            access,
            proxy_name,
            PCWSTR::null(),
            0,
        );
        if h_session.is_null() {
            return None;
        }
        let _session = WinHttpHandle(h_session);
        let _ = WinHttpSetTimeouts(h_session, timeout_ms, timeout_ms, timeout_ms, timeout_ms + 500);

        let w_host = to_wide(host);
        let h_connect = WinHttpConnect(h_session, PCWSTR(w_host.as_ptr()), port, 0);
        if h_connect.is_null() {
            return None;
        }
        let _connect = WinHttpHandle(h_connect);

        let method = to_wide("GET");
        let w_path = to_wide(path);
        let flags = if use_tls { WINHTTP_FLAG_SECURE } else { WINHTTP_OPEN_REQUEST_FLAGS(0) };
        let h_request = WinHttpOpenRequest(
            h_connect,
            PCWSTR(method.as_ptr()),
            PCWSTR(w_path.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        );
        if h_request.is_null() {
            return None;
        }
        let _request = WinHttpHandle(h_request);

        // Disable redirects so captive portals cannot spoof 200 OK
        let disable_flag: u32 = WINHTTP_DISABLE_REDIRECTS;
        let _ = WinHttpSetOption(
            Some(h_request),
            WINHTTP_OPTION_DISABLE_FEATURE,
            Some(&disable_flag.to_ne_bytes()),
        );

        if WinHttpSendRequest(h_request, None, None, 0, 0, 0).is_err()
            || WinHttpReceiveResponse(h_request, std::ptr::null_mut()).is_err()
        {
            return None;
        }

        let mut status_code: u32 = 0;
        let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
        if WinHttpQueryHeaders(
            h_request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status_code as *mut u32 as *mut core::ffi::c_void),
            &mut status_len,
            std::ptr::null_mut(),
        )
        .is_err()
        {
            return None;
        }

        let mut body = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let mut read = 0u32;
            if WinHttpReadData(
                h_request,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut read,
            )
            .is_err()
                || read == 0
            {
                break;
            }
            body.extend_from_slice(&buf[..read as usize]);
            if body.len() >= max_bytes {
                break;
            }
        }

        Some((status_code, String::from_utf8_lossy(&body).into_owned()))
    }
}

fn parse_trace(text: &str) -> Option<TraceResult> {
    let mut res = TraceResult::default();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ip" => res.ip = v.trim().to_string(),
                "loc" => res.loc = v.trim().to_string(),
                "colo" => res.colo = v.trim().to_string(),
                "warp" => res.warp = v.trim().to_string(),
                _ => {}
            }
        }
    }
    if IpAddr::from_str(&res.ip).is_ok() && !res.warp.is_empty() {
        Some(res)
    } else {
        None
    }
}

fn parse_plain_ip(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if IpAddr::from_str(trimmed).is_ok() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Dynamic leak check: flags an error only when WARP is unexpectedly active or the VPN exit
/// IP matches the recorded direct ISP IP (supports users choosing a VPN server in their own country).
pub fn check_vpn_trace_ok(
    last_direct_ip: Option<&str>,
    ip: &str,
    warp: &str,
) -> Result<(), String> {
    if warp != "off" {
        return Err(format!("warp={warp}"));
    }
    if last_direct_ip == Some(ip) {
        return Err(format!("possible leak: matches direct IP {ip}"));
    }
    Ok(())
}

fn classify_portal_response(resp: Option<(u32, &str)>) -> PortalStatus {
    match resp {
        Some((200, body)) if body.trim() == "Microsoft Connect Test" => PortalStatus::Clear,
        Some((200, _)) | Some((300..=399, _)) | Some((511, _)) => PortalStatus::CaptivePortal,
        _ => PortalStatus::Offline,
    }
}

pub fn check_captive_portal() -> PortalStatus {
    match winhttp_get("www.msftconnecttest.com", "/connecttest.txt", 80, false, 2500, 1024) {
        Some((code, ref body)) => classify_portal_response(Some((code, body.as_str()))),
        None => PortalStatus::Offline,
    }
}

/// Flushes Windows' DNS client resolver cache via dnsapi.dll after switching tunnels,
/// preventing stale VPN CDN edge answers from causing post-switch errors in Normal mode.
pub fn flush_windows_dns_cache() {
    type FlushFn = unsafe extern "system" fn() -> i32;
    static DNS_FLUSH: OnceLock<Option<FlushFn>> = OnceLock::new();
    let f = *DNS_FLUSH.get_or_init(|| unsafe {
        let dll = to_wide("dnsapi.dll");
        let Ok(hmod) = LoadLibraryW(PCWSTR(dll.as_ptr())) else {
            return None;
        };
        let proc = GetProcAddress(hmod, PCSTR(c"DnsFlushResolverCache".as_ptr().cast()))?;
        Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, FlushFn>(proc))
    });
    if let Some(flush) = f {
        unsafe {
            let _ = flush();
        }
    }
}

pub fn probe_trace() -> Option<TraceResult> {
    for host in ["www.cloudflare.com", "1.1.1.1"] {
        if let Some((status, body)) = winhttp_get(host, "/cdn-cgi/trace", 443, true, 3000, 4096) {
            if status == 200 {
                if let Some(tr) = parse_trace(&body) {
                    return Some(tr);
                }
            }
        }
    }
    None
}

/// Fast IP-literal trace probe skipping DNS lookup so dead WireGuard candidates fail quickly.
pub fn probe_trace_fast_ip(timeout_ms: i32) -> Option<TraceResult> {
    let (status, body) = winhttp_get("1.1.1.1", "/cdn-cgi/trace", 443, true, timeout_ms, 4096)?;
    if status == 200 {
        parse_trace(&body)
    } else {
        None
    }
}

pub fn probe_trace_via_proxy(port: u16) -> Option<TraceResult> {
    // The proxy can try IPv4 and IPv6 in sequence. Allow both bound DNS
    // and connect attempts to complete, plus the HTTPS exchange.
    let (status, body) = winhttp_get_with_proxy(
        "www.cloudflare.com", "/cdn-cgi/trace", 443, true, 14000, 4096, Some(port),
    )?;
    (status == 200).then(|| parse_trace(&body)).flatten()
}

/// Fallback IPv4-only probe (ipify) in case a shared VPN exit is rate-limited by Cloudflare.
pub fn probe_ipify() -> Option<String> {
    let (status, body) = winhttp_get("api.ipify.org", "/", 443, true, 4500, 256)?;
    if status != 200 {
        return None;
    }
    parse_plain_ip(&body)
}

/// Probes current IPv6 egress via api6.ipify.org to detect dual-stack IPv6 leaks on IPv4-only VPNs.
pub fn probe_ipify_v6() -> Option<String> {
    let (status, body) = winhttp_get("api6.ipify.org", "/", 443, true, 2500, 256)?;
    if status != 200 {
        return None;
    }
    let ip = parse_plain_ip(&body)?;
    matches!(IpAddr::from_str(&ip), Ok(IpAddr::V6(_))).then_some(ip)
}

pub fn check_ipv6_leak(last_direct_ipv6: Option<&str>, vpn_ipv6: Option<&str>) -> bool {
    match (last_direct_ipv6, vpn_ipv6) {
        (Some(d), Some(v)) => !d.is_empty() && d == v,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a live Adaptive WARP proxy on this machine"]
    fn adaptive_probe_accepts_slow_proxy_connect() {
        use std::net::{Shutdown, TcpListener, TcpStream};
        use std::time::Duration;

        fn delayed_proxy(upstream: u16) -> (u16, std::thread::JoinHandle<()>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let worker = std::thread::spawn(move || {
                let (mut client, _) = listener.accept().unwrap();
                std::thread::sleep(Duration::from_secs(6));
                let mut proxy = TcpStream::connect(("127.0.0.1", upstream)).unwrap();
                for stream in [&client, &proxy] {
                    stream.set_read_timeout(Some(Duration::from_secs(14))).unwrap();
                    stream.set_write_timeout(Some(Duration::from_secs(14))).unwrap();
                }
                let mut request = client.try_clone().unwrap();
                let mut upstream_write = proxy.try_clone().unwrap();
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        let _ = std::io::copy(&mut request, &mut upstream_write);
                        let _ = upstream_write.shutdown(Shutdown::Write);
                    });
                    let _ = std::io::copy(&mut proxy, &mut client);
                    let _ = client.shutdown(Shutdown::Both);
                });
            });
            (port, worker)
        }

        let upstream: u16 = std::env::var("LARP_AUDIT_UPSTREAM_PROXY_PORT")
            .expect("set the active Adaptive proxy port")
            .parse()
            .unwrap();
        let (old_port, old_worker) = delayed_proxy(upstream);
        let old = winhttp_get_with_proxy(
            "www.cloudflare.com", "/cdn-cgi/trace", 443, true, 4000, 4096, Some(old_port),
        );
        old_worker.join().unwrap();
        eprintln!("Previous probe result: {:?}", old.as_ref().map(|(status, body)| {
            (*status, parse_trace(body).map(|trace| trace.warp))
        }));

        let (port, worker) = delayed_proxy(upstream);
        let trace = probe_trace_via_proxy(port);
        worker.join().unwrap();
        let trace = trace.expect("the revised deadline must allow the slow CONNECT");
        assert!(matches!(trace.warp.as_str(), "on" | "plus"));
    }

    #[test]
    fn parses_valid_cloudflare_trace() {
        let sample = "fl=1\nip=198.51.100.11\ncolo=SIN\nloc=SG\nwarp=off\n";
        let tr = parse_trace(sample).expect("valid trace");
        assert_eq!(tr.ip, "198.51.100.11");
        assert_eq!(tr.colo, "SIN");
        assert_eq!(tr.loc, "SG");
        assert_eq!(tr.warp, "off");
    }

    #[test]
    fn rejects_captive_portal_html() {
        assert!(parse_trace("<html><body>Login required</body></html>").is_none());
        assert!(parse_plain_ip("<html>503 Service Unavailable</html>").is_none());
    }

    #[test]
    fn validates_ipv4_and_ipv6() {
        assert_eq!(
            parse_plain_ip("104.28.210.144\n").as_deref(),
            Some("104.28.210.144")
        );
        assert_eq!(
            parse_plain_ip("2a09:bac5:3ad9::26").as_deref(),
            Some("2a09:bac5:3ad9::26")
        );
    }

    #[test]
    fn dynamic_leak_check_allows_home_country_vpn_and_catches_direct_ip() {
        assert!(check_vpn_trace_ok(Some("203.0.113.5"), "198.51.100.22", "off").is_ok());
        assert!(check_vpn_trace_ok(Some("203.0.113.5"), "203.0.113.5", "off").is_err());
        assert!(check_vpn_trace_ok(Some("203.0.113.5"), "104.28.210.1", "on").is_err());
        assert!(check_vpn_trace_ok(None, "198.51.100.22", "off").is_ok());
        assert!(check_ipv6_leak(
            Some("2001:db8:1::10"),
            Some("2001:db8:1::10")
        ));
        assert!(!check_ipv6_leak(
            Some("2001:db8:1::10"),
            Some("2a09:bac1::1")
        ));
        assert!(!check_ipv6_leak(Some("2001:db8:1::10"), None));
    }

    #[test]
    fn classifies_captive_portal_responses() {
        assert_eq!(
            classify_portal_response(Some((200, "Microsoft Connect Test"))),
            PortalStatus::Clear
        );
        assert_eq!(
            classify_portal_response(Some((302, ""))),
            PortalStatus::CaptivePortal
        );
        assert_eq!(
            classify_portal_response(Some((200, "<html>Hotel Wi-Fi Login</html>"))),
            PortalStatus::CaptivePortal
        );
        assert_eq!(
            classify_portal_response(Some((511, "Network Authentication Required"))),
            PortalStatus::CaptivePortal
        );
        assert_eq!(classify_portal_response(None), PortalStatus::Offline);
    }
}
