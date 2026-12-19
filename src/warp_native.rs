use crate::config::{local_timestamp, to_wide, PROGRAMDATA_DIR};
use crate::netutil::json_escape_inner as json_escape;
use crate::pool::ping_ipv4;
use crate::wgnt::{decode_base64, encode_base64};
use p256::ecdsa::SigningKey;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rand_core::{OsRng, RngCore};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use windows::core::PCWSTR;
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};
use windows::Win32::System::SystemInformation::GetSystemTime;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

const CF_API_HOST: &str = "api.cloudflareclient.com";
const CF_API_REG_PATH: &str = "/v0a4471/reg";
const CF_UA: &str = "WARP for Android";
const CF_CLIENT_VER: &str = "a-6.35-4471";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WarpAccount {
    pub wg_device_id: String,
    pub wg_token: String,
    pub wg_private_key: String,
    pub wg_peer_public_key: String,
    pub wg_addr_v4: String,
    pub wg_addr_v6: String,
    pub wg_endpoint: String,
    pub masque_device_id: String,
    pub masque_priv_pkcs8_b64: String,
    pub masque_endpoint_pub_spki_b64: String,
    pub masque_endpoint_v4: String,
    pub masque_addr_v4: String,
    pub masque_addr_v6: String,
    pub license: String,
}

fn warp_account_path() -> PathBuf {
    PathBuf::from(PROGRAMDATA_DIR).join("warp_account.ini")
}

pub fn warp_wg_conf_path() -> PathBuf {
    PathBuf::from(PROGRAMDATA_DIR).join("larp_warp.conf")
}

fn append_warp_log(msg: &str) {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("setup.log"))
    {
        let _ = writeln!(f, "[{}] [warp-native] {msg}", local_timestamp());
    }
}

struct HttpHandle(*mut core::ffi::c_void);

impl Drop for HttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn cf_api_call(
    method: &str,
    path: &str,
    json_body: &str,
    bearer_token: Option<&str>,
) -> Result<String, String> {
    unsafe {
        let w_ua = to_wide(CF_UA);
        let h_session = WinHttpOpen(
            PCWSTR(w_ua.as_ptr()),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if h_session.is_null() {
            return Err("WinHttpOpen failed".to_string());
        }
        let _sess = HttpHandle(h_session);
        let _ = WinHttpSetTimeouts(h_session, 6000, 6000, 6000, 8000);

        let w_host = to_wide(CF_API_HOST);
        let h_conn = WinHttpConnect(h_session, PCWSTR(w_host.as_ptr()), 443, 0);
        if h_conn.is_null() {
            return Err("WinHttpConnect(api.cloudflareclient.com) failed".to_string());
        }
        let _conn = HttpHandle(h_conn);

        let w_method = to_wide(method);
        let w_path = to_wide(path);
        let h_req = WinHttpOpenRequest(
            h_conn,
            PCWSTR(w_method.as_ptr()),
            PCWSTR(w_path.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_OPEN_REQUEST_FLAGS(WINHTTP_FLAG_SECURE.0),
        );
        if h_req.is_null() {
            return Err("WinHttpOpenRequest failed".to_string());
        }
        let _req = HttpHandle(h_req);

        let mut hdrs = format!(
            "Content-Type: application/json; charset=UTF-8\r\nCF-Client-Version: {CF_CLIENT_VER}\r\nConnection: Close\r\n"
        );
        if let Some(tok) = bearer_token {
            hdrs.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        let w_hdrs = to_wide(&hdrs);
        let body_bytes = json_body.as_bytes();
        let body_ptr = if body_bytes.is_empty() {
            None
        } else {
            Some(body_bytes.as_ptr() as *const core::ffi::c_void)
        };

        WinHttpSendRequest(
            h_req,
            Some(&w_hdrs[..w_hdrs.len() - 1]),
            body_ptr,
            body_bytes.len() as u32,
            body_bytes.len() as u32,
            0,
        )
        .map_err(|e| format!("WinHttpSendRequest({method} {path}) failed: {e}"))?;

        WinHttpReceiveResponse(h_req, std::ptr::null_mut())
            .map_err(|e| format!("WinHttpReceiveResponse failed: {e}"))?;

        let mut status: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut u32 as *mut core::ffi::c_void),
            &mut status_len,
            std::ptr::null_mut(),
        )
        .map_err(|e| format!("WinHttpQueryHeaders failed: {e}"))?;

        let mut out = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            let mut read: u32 = 0;
            if WinHttpReadData(
                h_req,
                chunk.as_mut_ptr() as *mut core::ffi::c_void,
                chunk.len() as u32,
                &mut read,
            )
            .is_err()
                || read == 0
            {
                break;
            }
            out.extend_from_slice(&chunk[..read as usize]);
            if out.len() > 256 * 1024 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&out).into_owned();
        if !(200..300).contains(&status) {
            return Err(format!("Cloudflare API {method} {path} HTTP {status}: {text}"));
        }
        Ok(text)
    }
}

/// Minimal strict JSON string parser supporting escaped chars (`\n`, `\"`, `\\`) scoped inside a subtree marker if given.
fn extract_json_str(json: &str, scope_after: Option<&str>, key: &str) -> Option<String> {
    let hay = if let Some(anchor) = scope_after {
        let idx = json.find(anchor)?;
        &json[idx + anchor.len()..]
    } else {
        json
    };
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = hay[search_from..].find(&needle) {
        let mut idx = search_from + rel + needle.len();
        let bytes = hay.as_bytes();
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b':' {
            search_from += rel + needle.len();
            continue;
        }
        idx += 1;
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b'"' {
            search_from += rel + needle.len();
            continue;
        }
        idx += 1;
        let mut out = String::new();
        let mut escaped = false;
        while idx < bytes.len() {
            let b = bytes[idx];
            if escaped {
                match b {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => out.push(b as char),
                }
                escaped = false;
                idx += 1;
            } else if b == b'\\' {
                escaped = true;
                idx += 1;
            } else if b == b'"' {
                return Some(out);
            } else {
                // Advance full UTF-8 char cleanly
                let rest = &hay[idx..];
                let ch = rest.chars().next()?;
                out.push(ch);
                idx += ch.len_utf8();
            }
        }
        return None;
    }
    None
}

fn generate_serial_hex() -> String {
    let mut raw = [0u8; 8];
    OsRng.fill_bytes(&mut raw);
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

fn pem_spki_to_der_b64(pem: &str) -> Result<String, String> {
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.contains("BEGIN PUBLIC KEY") {
            inside = true;
            continue;
        }
        if t.contains("END PUBLIC KEY") {
            break;
        }
        if inside && !t.is_empty() {
            b64.push_str(t);
        }
    }
    let der = decode_base64(&b64)?;
    Ok(encode_base64(&der))
}

fn wireguard_endpoint(json: &str) -> String {
    const DEFAULT_ENDPOINT: &str = "engage.cloudflareclient.com:2408";
    const ENDPOINT_SCOPE: Option<&str> = Some("\"endpoint\"");
    if let Some(text) = extract_json_str(json, ENDPOINT_SCOPE, "host") {
        if let Ok((host, port)) = crate::setup::extract_endpoint_host_port(&text) {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if host.ends_with(".cloudflareclient.com") && host.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
            }) {
                return format!("{host}:{port}");
            }
        }
    }
    if let Some(text) = extract_json_str(json, ENDPOINT_SCOPE, "v4") {
        if let Ok(mut endpoint) = text.parse::<SocketAddrV4>() {
            if endpoint.port() == 0 { endpoint.set_port(2408); }
            return endpoint.to_string();
        }
        if let Ok(address) = text.parse::<Ipv4Addr>() {
            return SocketAddrV4::new(address, 2408).to_string();
        }
    }
    DEFAULT_ENDPOINT.to_owned()
}

struct WarpRegistrationData {
    id: String,
    token: String,
    peer_pub: String,
    endpoint: String,
    addr_v4: String,
    addr_v6: String,
    license: String,
}

fn utc_iso_timestamp() -> String {
    let st = unsafe { GetSystemTime() };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

fn build_warp_enable_patch_body(tunnel_type: &str, pub_key_b64: &str) -> String {
    if tunnel_type == "masque" {
        format!(
            "{{\"key\":\"{}\",\"key_type\":\"secp256r1\",\"tunnel_type\":\"masque\",\"name\":\"LARP-PC\",\"warp_enabled\":true}}",
            json_escape(pub_key_b64)
        )
    } else {
        "{\"warp_enabled\":true}".to_string()
    }
}

fn enroll_single_device(
    pub_key_b64: &str,
    key_type: &str,
    tunnel_type: &str,
    license: Option<&str>,
) -> Result<WarpRegistrationData, String> {
    // Cloudflare registration always starts with curve25519 + wireguard, then PATCHes warp_enabled=true (and masque if needed)
    let init_wg_key = if key_type == "curve25519" {
        pub_key_b64.to_string()
    } else {
        let sec = X25519Secret::random_from_rng(OsRng);
        encode_base64(X25519Public::from(&sec).as_bytes())
    };
    let serial = generate_serial_hex();
    let tos = utc_iso_timestamp();
    let reg_body = format!(
        "{{\"key\":\"{}\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"{}\",\"model\":\"PC\",\"serial_number\":\"{}\",\"os_version\":\"\",\"key_type\":\"curve25519\",\"tunnel_type\":\"wireguard\",\"locale\":\"en_US\"}}",
        json_escape(&init_wg_key),
        tos,
        serial
    );
    let mut resp = cf_api_call("POST", CF_API_REG_PATH, &reg_body, None)?;
    let id = extract_json_str(&resp, None, "id")
        .ok_or_else(|| "Cloudflare /reg missing device id".to_string())?;
    let token = extract_json_str(&resp, None, "token")
        .ok_or_else(|| "Cloudflare /reg missing access token".to_string())?;

    if let Some(lic) = license.map(str::trim).filter(|s| !s.is_empty()) {
        let lic_body = format!("{{\"license\":\"{}\"}}", json_escape(lic));
        if let Err(e) = cf_api_call(
            "PUT",
            &format!("{CF_API_REG_PATH}/{id}/account"),
            &lic_body,
            Some(&token),
        ) {
            append_warp_log(&format!("WARP+ license attach skipped/warn: {e}"));
        }
    }

    let patch_body = build_warp_enable_patch_body(tunnel_type, pub_key_b64);
    resp = cf_api_call(
        "PATCH",
        &format!("{CF_API_REG_PATH}/{id}"),
        &patch_body,
        Some(&token),
    )?;
    if tunnel_type == "masque" && !resp.contains("\"warp_enabled\":true") {
        resp = cf_api_call(
            "PATCH",
            &format!("{CF_API_REG_PATH}/{id}"),
            "{\"warp_enabled\":true}",
            Some(&token),
        )?;
    }

    let peer_pub = extract_json_str(&resp, Some("\"peers\""), "public_key")
        .ok_or_else(|| "Cloudflare response missing peer public_key".to_string())?;
    let endpoint = if tunnel_type == "wireguard" {
        wireguard_endpoint(&resp)
    } else {
        extract_json_str(&resp, Some("\"endpoint\""), "v4")
            .unwrap_or_else(|| "162.159.198.2:443".to_string())
    };
    let addr_v4 = extract_json_str(&resp, Some("\"addresses\""), "v4")
        .unwrap_or_else(|| "172.16.0.2".to_string());
    let addr_v6 = extract_json_str(&resp, Some("\"addresses\""), "v6").unwrap_or_default();
    let lic_out = extract_json_str(&resp, Some("\"account\""), "license")
        .unwrap_or_else(|| license.unwrap_or("").to_string());

    Ok(WarpRegistrationData {
        id,
        token,
        peer_pub,
        endpoint,
        addr_v4,
        addr_v6,
        license: lic_out,
    })
}

fn strip_port_from_ep(ep: &str) -> &str {
    if let Some(idx) = ep.rfind(':') {
        if !ep[..idx].contains(':') || ep.starts_with('[') {
            return &ep[..idx];
        }
    }
    ep
}

/// Computes median RTT (ms) when at least 2 of 3 samples succeed; drops single-packet blips.
fn median_rtt(samples: &[u32]) -> Option<u32> {
    if samples.len() < 2 {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    Some(sorted[sorted.len() / 2])
}

/// Probes curated Cloudflare WARP Anycast ingress ranges (3 ICMP samples each, >=2 replies)
/// and returns reachable `ip:2408` endpoints sorted ascending by median RTT.
pub fn rank_warp_endpoints() -> Vec<(String, u32)> {
    const CANDIDATES: &[&str] = &[
        "162.159.192.1",
        "162.159.192.2",
        "162.159.192.5",
        "162.159.192.8",
        "162.159.193.1",
        "162.159.193.5",
        "162.159.193.7",
        "162.159.193.10",
        "162.159.195.1",
        "162.159.195.5",
        "188.114.96.1",
        "188.114.96.4",
        "188.114.97.1",
        "188.114.97.4",
        "188.114.98.1",
        "188.114.98.4",
        "188.114.99.1",
        "188.114.99.4",
    ];

    let handles: Vec<_> = CANDIDATES
        .iter()
        .map(|&ip_str| {
            std::thread::spawn(move || {
                let ip: Ipv4Addr = ip_str.parse().unwrap();
                let mut samples = Vec::with_capacity(3);
                for n in 0..3 {
                    if n > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    if let Some(ms) = ping_ipv4(ip, 350) {
                        samples.push(ms);
                    }
                }
                median_rtt(&samples).map(|rtt| (format!("{ip_str}:2408"), rtt))
            })
        })
        .collect();

    let mut ranked: Vec<(String, u32)> = handles
        .into_iter()
        .filter_map(|h| h.join().ok().flatten())
        .collect();
    ranked.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    ranked
}

/// Picks the fastest IP per distinct IPv4 `/24` subnet, then adds official Cloudflare WARP
/// alternate WireGuard ports (`:500`, `:4500`, `:1701`) for low-RTT (`<100 ms`) winners before
/// falling back to higher-RTT subnets on `:2408`.
pub fn select_diverse_warp_candidates(
    ranked: &[(String, u32)],
    max_subnets: usize,
) -> Vec<(String, u32)> {
    let mut seen_subnets: Vec<String> = Vec::new();
    let mut winners: Vec<(String, String, u32)> = Vec::new(); // (ip, base_ep, rtt)
    for (ep, rtt) in ranked {
        let ip = strip_port_from_ep(ep);
        let mut parts = ip.split('.');
        let (Some(a), Some(b), Some(c), Some(_), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let subnet = format!("{a}.{b}.{c}");
        if seen_subnets.contains(&subnet) {
            continue;
        }
        seen_subnets.push(subnet);
        winners.push((ip.to_string(), ep.clone(), *rtt));
        if winners.len() >= max_subnets {
            break;
        }
    }

    let mut out: Vec<(String, u32)> = Vec::new();
    let mut push_unique = |ep: String, rtt: u32| {
        if !out.iter().any(|(existing, _)| existing == &ep) {
            out.push((ep, rtt));
        }
    };

    let low_rtt: Vec<&(String, String, u32)> = winners.iter().filter(|(_, _, r)| *r < 100).collect();
    let high_rtt: Vec<&(String, String, u32)> = winners.iter().filter(|(_, _, r)| *r >= 100).collect();

    for (_, ep, rtt) in &low_rtt {
        push_unique(ep.clone(), *rtt);
    }
    for (idx, (ip, _, rtt)) in low_rtt.iter().take(3).enumerate() {
        push_unique(format!("{ip}:500"), *rtt);
        push_unique(format!("{ip}:4500"), *rtt);
        if idx == 0 {
            push_unique(format!("{ip}:1701"), *rtt);
        }
    }
    for (_, ep, rtt) in &high_rtt {
        push_unique(ep.clone(), *rtt);
    }
    out
}

fn serialize_warp_account(acc: &WarpAccount) -> String {
    format!(
        "wg_device_id={}\nwg_token={}\nwg_private_key={}\nwg_peer_public_key={}\nwg_addr_v4={}\nwg_addr_v6={}\nwg_endpoint={}\nmasque_device_id={}\nmasque_priv_pkcs8_b64={}\nmasque_endpoint_pub_spki_b64={}\nmasque_endpoint_v4={}\nmasque_addr_v4={}\nmasque_addr_v6={}\nlicense={}\n",
        acc.wg_device_id,
        acc.wg_token,
        acc.wg_private_key,
        acc.wg_peer_public_key,
        acc.wg_addr_v4,
        acc.wg_addr_v6,
        acc.wg_endpoint,
        acc.masque_device_id,
        acc.masque_priv_pkcs8_b64,
        acc.masque_endpoint_pub_spki_b64,
        acc.masque_endpoint_v4,
        acc.masque_addr_v4,
        acc.masque_addr_v6,
        acc.license
    )
}

fn parse_warp_account(text: &str) -> WarpAccount {
    let mut a = WarpAccount::default();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let val = v.trim().to_string();
        match k.trim() {
            "wg_device_id" => a.wg_device_id = val,
            "wg_token" => a.wg_token = val,
            "wg_private_key" => a.wg_private_key = val,
            "wg_peer_public_key" => a.wg_peer_public_key = val,
            "wg_addr_v4" => a.wg_addr_v4 = val,
            "wg_addr_v6" => a.wg_addr_v6 = val,
            "wg_endpoint" => a.wg_endpoint = val,
            "masque_device_id" => a.masque_device_id = val,
            "masque_priv_pkcs8_b64" => a.masque_priv_pkcs8_b64 = val,
            "masque_endpoint_pub_spki_b64" => a.masque_endpoint_pub_spki_b64 = val,
            "masque_endpoint_v4" => a.masque_endpoint_v4 = val,
            "masque_addr_v4" => a.masque_addr_v4 = val,
            "masque_addr_v6" => a.masque_addr_v6 = val,
            "license" => a.license = val,
            _ => {}
        }
    }
    a
}

pub fn load_warp_account() -> Option<WarpAccount> {
    let text = fs::read_to_string(warp_account_path()).ok()?;
    let acc = parse_warp_account(&text);
    if acc.wg_private_key.is_empty() && acc.masque_priv_pkcs8_b64.is_empty() {
        None
    } else {
        Some(acc)
    }
}

fn build_warp_wg_conf(acc: &WarpAccount) -> String {
    let mut addr_line = if acc.wg_addr_v4.contains('/') {
        acc.wg_addr_v4.clone()
    } else {
        format!("{}/32", acc.wg_addr_v4)
    };
    if !acc.wg_addr_v6.is_empty() {
        let v6 = if acc.wg_addr_v6.contains('/') {
            acc.wg_addr_v6.clone()
        } else {
            format!("{}/128", acc.wg_addr_v6)
        };
        addr_line.push_str(", ");
        addr_line.push_str(&v6);
    }
    format!(
        "[Interface]\n\
         PrivateKey = {}\n\
         Address = {addr_line}\n\
         DNS = 1.1.1.1, 2606:4700:4700::1111\n\
         MTU = 1280\n\
         \n\
         [Peer]\n\
         PublicKey = {}\n\
         AllowedIPs = 0.0.0.0/0, ::/0\n\
         Endpoint = {}\n\
         PersistentKeepalive = 25\n",
        acc.wg_private_key, acc.wg_peer_public_key, acc.wg_endpoint
    )
}

/// Enrolls both Curve25519 WireGuard and NIST P-256 MASQUE WARP credentials + picks fastest Anycast edge.
pub fn provision_native_warp(license_key: Option<&str>) -> Result<WarpAccount, String> {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all failed: {e}"))?;

    // 1. Curve25519 WireGuard enrollment
    let wg_sec = X25519Secret::random_from_rng(OsRng);
    let wg_priv_b64 = encode_base64(&wg_sec.to_bytes());
    let wg_pub_b64 = encode_base64(X25519Public::from(&wg_sec).as_bytes());

    let WarpRegistrationData {
        id: wg_id,
        token: wg_tok,
        peer_pub: wg_peer_pub,
        endpoint: api_ep_v4,
        addr_v4: wg_v4,
        addr_v6: wg_v6,
        license: lic_out,
    } = enroll_single_device(&wg_pub_b64, "curve25519", "wireguard", license_key)?;

    // Prefer the endpoint assigned with the WireGuard credentials. ICMP
    // latency to an arbitrary anycast IP cannot verify WireGuard reachability.
    let best_ep = api_ep_v4;

    // 3. NIST P-256 ECDSA MASQUE enrollment (independent device so both WG & MASQUE stay permanently valid)
    let p256_sk = SigningKey::random(&mut OsRng);
    let pkcs8_der = p256_sk
        .to_pkcs8_der()
        .map_err(|e| format!("P-256 PKCS8 encode failed: {e}"))?;
    let masque_priv_b64 = encode_base64(pkcs8_der.as_bytes());
    let spki_der = p256_sk
        .verifying_key()
        .to_public_key_der()
        .map_err(|e| format!("P-256 SPKI encode failed: {e}"))?;
    let masque_pub_b64 = encode_base64(spki_der.as_bytes());

    let WarpRegistrationData {
        id: mq_id,
        peer_pub: mq_peer_pem,
        endpoint: mq_ep_v4,
        addr_v4: mq_v4,
        addr_v6: mq_v6,
        ..
    } = match enroll_single_device(&masque_pub_b64, "secp256r1", "masque", license_key) {
        Ok(ok) => ok,
        Err(e) => {
            append_warp_log(&format!("MASQUE enrollment skipped: {e}"));
            WarpRegistrationData {
                id: String::new(),
                token: String::new(),
                peer_pub: String::new(),
                endpoint: "162.159.198.2".to_string(),
                addr_v4: "172.16.0.2".to_string(),
                addr_v6: String::new(),
                license: String::new(),
            }
        }
    };

    let mq_ep_spki_b64 = if mq_peer_pem.contains("BEGIN PUBLIC KEY") {
        pem_spki_to_der_b64(&mq_peer_pem).unwrap_or_default()
    } else {
        String::new()
    };
    let mq_ep_ip = strip_port_from_ep(&mq_ep_v4);
    let mq_ep_clean = if mq_ep_ip.is_empty() || mq_ep_ip == "162.159.198.1" {
        "162.159.198.2".to_string()
    } else {
        mq_ep_ip.to_string()
    };

    let acc = WarpAccount {
        wg_device_id: wg_id,
        wg_token: wg_tok,
        wg_private_key: wg_priv_b64,
        wg_peer_public_key: wg_peer_pub,
        wg_addr_v4: wg_v4,
        wg_addr_v6: wg_v6,
        wg_endpoint: best_ep,
        masque_device_id: mq_id,
        masque_priv_pkcs8_b64: masque_priv_b64,
        masque_endpoint_pub_spki_b64: mq_ep_spki_b64,
        masque_endpoint_v4: mq_ep_clean,
        masque_addr_v4: mq_v4,
        masque_addr_v6: mq_v6,
        license: lic_out,
    };

    write_warp_account_and_config(&acc)?;
    Ok(acc)
}

/// Reads the currently configured native WARP WireGuard endpoint from `warp_account.ini`.
pub fn current_native_warp_endpoint() -> Option<String> {
    let raw = fs::read_to_string(warp_account_path()).ok()?;
    let ep = parse_warp_account(&raw).wg_endpoint;
    (!ep.is_empty()).then_some(ep)
}

/// Atomically updates `wg_endpoint` in `warp_account.ini` and `larp_warp.conf`.
pub fn set_native_warp_endpoint(endpoint: &str) -> Result<(), String> {
    let path = warp_account_path();
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Native WARP not provisioned ({}): {e}", path.display()))?;
    let mut acc = parse_warp_account(&raw);
    if acc.wg_private_key.is_empty() {
        return Err("Missing native WARP keypair".to_string());
    }
    acc.wg_endpoint = endpoint.to_string();
    write_warp_account_and_config(&acc)
}

fn write_warp_account_and_config(acc: &WarpAccount) -> Result<(), String> {
    let account = warp_account_path();
    let conf = warp_wg_conf_path();
    let previous_conf = match fs::read(&conf) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("Could not read previous WARP configuration: {error}")),
    };
    crate::setup::replace_protected_file(&conf, build_warp_wg_conf(acc).as_bytes())?;
    if let Err(error) = crate::setup::replace_protected_file(&account, serialize_warp_account(acc).as_bytes()) {
        let restore = match previous_conf {
            Some(bytes) => crate::setup::replace_protected_file(&conf, &bytes),
            None => fs::remove_file(conf).map_err(|error| error.to_string()),
        };
        return match restore {
            Ok(()) => Err(error),
            Err(restore_error) => Err(format!("{error}. Could not restore prior WARP configuration: {restore_error}")),
        };
    }
    Ok(())
}

pub fn is_native_warp_provisioned() -> bool {
    use crate::config::{SVC_NATIVE_WARP, SVC_NATIVE_WARP_SEC};
    use crate::scm::{query_state, SvcState};

    [SVC_NATIVE_WARP, SVC_NATIVE_WARP_SEC].into_iter()
        .all(|service| query_state(service) != SvcState::Missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_provider_wireguard_host_and_never_uses_port_zero() {
        let advertised = r#"{"endpoint":{"v4":"162.159.193.5:0","host":"engage.cloudflareclient.com:2408"}}"#;
        assert_eq!(wireguard_endpoint(advertised), "engage.cloudflareclient.com:2408");
        let no_host = r#"{"endpoint":{"v4":"162.159.193.5:0"}}"#;
        assert_eq!(wireguard_endpoint(no_host), "162.159.193.5:2408");
        let nonstandard = r#"{"endpoint":{"host":"engage.cloudflareclient.com:500"}}"#;
        assert_eq!(wireguard_endpoint(nonstandard), "engage.cloudflareclient.com:500");
    }

    #[test]
    fn extracts_nested_cloudflare_json_fields() {
        let sample = r#"{
            "id": "dev-111",
            "token": "tok-abc",
            "account": { "id": "acc-222", "license": "LIC-XYZ" },
            "config": {
                "peers": [{
                    "public_key": "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
                    "endpoint": { "v4": "162.159.198.1:443", "v6": "[2606:4700:103::]:443" }
                }],
                "interface": {
                    "addresses": { "v4": "172.16.0.2", "v6": "2606:4700:110::2" }
                }
            }
        }"#;
        assert_eq!(extract_json_str(sample, None, "id").as_deref(), Some("dev-111"));
        assert_eq!(extract_json_str(sample, None, "token").as_deref(), Some("tok-abc"));
        assert_eq!(
            extract_json_str(sample, Some("\"account\""), "license").as_deref(),
            Some("LIC-XYZ")
        );
        let pem = extract_json_str(sample, Some("\"peers\""), "public_key").unwrap();
        assert!(pem.contains("BEGIN PUBLIC KEY"));
        assert_eq!(
            extract_json_str(sample, Some("\"endpoint\""), "v4").as_deref(),
            Some("162.159.198.1:443")
        );
        assert_eq!(
            extract_json_str(sample, Some("\"addresses\""), "v6").as_deref(),
            Some("2606:4700:110::2")
        );
    }

    #[test]
    fn roundtrips_warp_account_and_renders_conf() {
        let acc = WarpAccount {
            wg_device_id: "id1".into(),
            wg_token: "tok1".into(),
            wg_private_key: "PRIV=".into(),
            wg_peer_public_key: "PEER=".into(),
            wg_addr_v4: "172.16.0.2".into(),
            wg_addr_v6: "2606:4700:110::2".into(),
            wg_endpoint: "162.159.193.10:2408".into(),
            masque_device_id: "id2".into(),
            masque_priv_pkcs8_b64: "MQPRIV=".into(),
            masque_endpoint_pub_spki_b64: "MQPUB=".into(),
            masque_endpoint_v4: "162.159.198.2".into(),
            masque_addr_v4: "172.16.0.2".into(),
            masque_addr_v6: "2606:4700:110::2".into(),
            license: "".into(),
        };
        let rt = parse_warp_account(&serialize_warp_account(&acc));
        assert_eq!(rt, acc);
        let conf = build_warp_wg_conf(&rt);
        assert!(conf.contains("PrivateKey = PRIV="));
        assert!(conf.contains("172.16.0.2/32, 2606:4700:110::2/128"));
        assert!(conf.contains("Endpoint = 162.159.193.10:2408"));
    }

    #[test]
    fn computes_median_rtt_and_requires_two_replies() {
        assert_eq!(median_rtt(&[]), None);
        assert_eq!(median_rtt(&[42]), None);
        assert_eq!(median_rtt(&[40, 120]), Some(120));
        assert_eq!(median_rtt(&[190, 38, 41]), Some(41));
    }

    #[test]
    fn selects_diverse_subnets_and_alternate_ports_for_low_rtt_edges() {
        let ranked = vec![
            ("162.159.193.1:2408".to_string(), 32),
            ("162.159.193.5:2408".to_string(), 34),
            ("188.114.96.1:2408".to_string(), 38),
            ("162.159.195.1:2408".to_string(), 45),
            ("162.159.192.1:2408".to_string(), 165),
        ];
        let picks = select_diverse_warp_candidates(&ranked, 6);
        let eps: Vec<&str> = picks.iter().map(|(e, _)| e.as_str()).collect();
        // Low-RTT distinct subnets first (193.5 skipped as duplicate /24)
        assert_eq!(&eps[..3], &["162.159.193.1:2408", "188.114.96.1:2408", "162.159.195.1:2408"]);
        assert!(eps.contains(&"162.159.193.1:500"));
        assert!(eps.contains(&"162.159.193.1:4500"));
        assert!(eps.contains(&"162.159.193.1:1701"));
        assert!(eps.contains(&"188.114.96.1:500"));
        assert!(!eps.contains(&"162.159.193.5:2408"));
        assert_eq!(*eps.last().unwrap(), "162.159.192.1:2408");
    }

    #[test]
    fn builds_warp_enable_patch_and_utc_iso_timestamp() {
        let ts = utc_iso_timestamp();
        assert_eq!(ts.len(), 24);
        assert!(ts.ends_with(".000Z"));
        assert_eq!(ts.as_bytes()[4], b'-');
        assert_eq!(ts.as_bytes()[7], b'-');
        assert_eq!(ts.as_bytes()[10], b'T');

        assert_eq!(
            build_warp_enable_patch_body("wireguard", "PUB="),
            "{\"warp_enabled\":true}"
        );
        let mq = build_warp_enable_patch_body("masque", "MQPUB=");
        assert!(mq.contains("\"tunnel_type\":\"masque\""));
        assert!(mq.contains("\"key_type\":\"secp256r1\""));
        assert!(mq.contains("\"key\":\"MQPUB=\""));
        assert!(mq.contains("\"warp_enabled\":true"));
    }
}
