use super::*;

pub(super) const OVPN_DOWNLOAD_PAGE_URL: &str = "https://openvpn.net/community-downloads/";
pub(super) const AWG_RELEASES_API_URL: &str =
    "https://api.github.com/repos/amnezia-vpn/amneziawg-windows-client/releases/latest";
pub(super) const SINGBOX_RELEASES_API_URL: &str =
    "https://api.github.com/repos/SagerNet/sing-box/releases/latest";
pub(super) const WINTUN_ZIP_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";
pub(super) const WINTUN_ALLOWED_HOSTS: &[&str] = &["www.wintun.net", "wintun.net"];
pub(super) const WINTUN_ZIP_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";

pub(super) const OVPN_ALLOWED_HOSTS: &[&str] = &[
    "openvpn.net",
    "www.openvpn.net",
    "swupdate.openvpn.org",
    "swupdate.openvpn.net",
    "build.openvpn.net",
];
pub(super) const AWG_ALLOWED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

pub(super) struct WinHttpHandle(*mut c_void);
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

pub(super) struct LibraryGuard(HMODULE);
impl Drop for LibraryGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

pub(super) struct TempFileGuard(pub(super) PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    if url.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err("URL contains invalid whitespace or control characters".to_string());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("Only HTTPS URLs are permitted".to_string());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("URL authority is missing or contains userinfo".to_string());
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains('[') {
            return Err("Invalid HTTPS host/port".to_string());
        }
        let parsed_port = p
            .parse::<u16>()
            .map_err(|_| "Invalid HTTPS port".to_string())?;
        if parsed_port == 0 {
            return Err("Invalid port 0".to_string());
        }
        (h.to_ascii_lowercase(), parsed_port)
    } else {
        (authority.to_ascii_lowercase(), 443)
    };
    if host.is_empty() {
        return Err("Empty HTTPS host".to_string());
    }
    Ok((host, port, path.to_string()))
}

pub fn is_host_allowed(host: &str, allowed: &[&str]) -> bool {
    let lower = host.to_ascii_lowercase();
    allowed.iter().any(|entry| entry.eq_ignore_ascii_case(&lower))
}

pub(super) fn resolve_redirect_url(current_host: &str, current_port: u16, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.starts_with('/') {
        let authority = if current_port == 443 {
            current_host.to_string()
        } else {
            format!("{current_host}:{current_port}")
        };
        Ok(format!("https://{authority}{loc}"))
    } else {
        Ok(loc.to_string())
    }
}

pub(super) fn winhttp_fetch_to_writer(
    start_url: &str,
    allowed_hosts: &[&str],
    max_bytes: usize,
    writer: &mut impl Write,
) -> Result<(), String> {
    unsafe {
        let ua = to_wide(&format!("LARP/{APP_VERSION}"));
        let h_session = WinHttpOpen(
            PCWSTR(ua.as_ptr()),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if h_session.is_null() {
            return Err("WinHttpOpen failed".to_string());
        }
        let _session = WinHttpHandle(h_session);
        let _ = WinHttpSetTimeouts(h_session, 15_000, 15_000, 30_000, 30_000);

        let mut current_url = start_url.to_string();
        for _hop in 0..=5 {
            let (host, port, path) = parse_https_url(&current_url)?;
            if !is_host_allowed(&host, allowed_hosts) {
                return Err(format!("Blocked disallowed HTTPS host: {host}"));
            }
            let w_host = to_wide(&host);
            let h_connect = WinHttpConnect(h_session, PCWSTR(w_host.as_ptr()), port, 0);
            if h_connect.is_null() {
                return Err(format!("WinHttpConnect failed for {host}"));
            }
            let _connect = WinHttpHandle(h_connect);

            let method = to_wide("GET");
            let w_path = to_wide(&path);
            let h_request = WinHttpOpenRequest(
                h_connect,
                PCWSTR(method.as_ptr()),
                PCWSTR(w_path.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            );
            if h_request.is_null() {
                return Err(format!("WinHttpOpenRequest failed for {host}"));
            }
            let _request = WinHttpHandle(h_request);

            // Disable automatic redirects so every hop is re-validated against HTTPS + allowlist.
            let disable_redirects = WINHTTP_DISABLE_REDIRECTS;
            let _ = WinHttpSetOption(
                Some(h_request),
                WINHTTP_OPTION_DISABLE_FEATURE,
                Some(&disable_redirects.to_ne_bytes()),
            );

            WinHttpSendRequest(h_request, None, None, 0, 0, 0)
                .map_err(|e| format!("WinHttpSendRequest({host}) failed: {e}"))?;
            WinHttpReceiveResponse(h_request, std::ptr::null_mut())
                .map_err(|e| format!("WinHttpReceiveResponse({host}) failed: {e}"))?;

            let mut status_code: u32 = 0;
            let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
            WinHttpQueryHeaders(
                h_request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some(&mut status_code as *mut u32 as *mut c_void),
                &mut status_len,
                std::ptr::null_mut(),
            )
            .map_err(|e| format!("WinHttpQueryHeaders(status) failed: {e}"))?;

            if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
                let mut loc_buf = [0u16; 2048];
                let mut loc_len = (loc_buf.len() * std::mem::size_of::<u16>()) as u32;
                WinHttpQueryHeaders(
                    h_request,
                    WINHTTP_QUERY_LOCATION,
                    PCWSTR::null(),
                    Some(loc_buf.as_mut_ptr() as *mut c_void),
                    &mut loc_len,
                    std::ptr::null_mut(),
                )
                .map_err(|e| format!("Redirect missing valid Location header: {e}"))?;
                let u16_len = (loc_len as usize / 2).min(loc_buf.len());
                let nul = loc_buf[..u16_len]
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(u16_len);
                let loc = String::from_utf16_lossy(&loc_buf[..nul]);
                current_url = resolve_redirect_url(&host, port, &loc)?;
                continue;
            }

            if status_code != 200 {
                return Err(format!("Unexpected HTTP status {status_code} from {host}"));
            }

            let mut total: usize = 0;
            let mut chunk = vec![0u8; 65_536];
            loop {
                let mut avail: u32 = 0;
                if WinHttpReadData(
                    h_request,
                    chunk.as_mut_ptr() as *mut c_void,
                    chunk.len() as u32,
                    &mut avail,
                )
                .is_err()
                {
                    return Err(format!("WinHttpReadData failed while reading from {host}"));
                }
                if avail == 0 {
                    writer
                        .flush()
                        .map_err(|e| format!("Output flush failed: {e}"))?;
                    return Ok(());
                }
                total = total
                    .checked_add(avail as usize)
                    .ok_or_else(|| "Download size overflow".to_string())?;
                if total > max_bytes {
                    return Err(format!(
                        "Download exceeded limit of {} bytes from {host}",
                        max_bytes
                    ));
                }
                writer
                    .write_all(&chunk[..avail as usize])
                    .map_err(|e| format!("Failed writing downloaded bytes: {e}"))?;
            }
        }
        Err("Too many HTTP redirects".to_string())
    }
}

pub(super) fn winhttp_get_text(url: &str, allowed_hosts: &[&str], max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    winhttp_fetch_to_writer(url, allowed_hosts, max_bytes, &mut buf)?;
    String::from_utf8(buf).map_err(|e| format!("Response was not valid UTF-8: {e}"))
}

pub(super) fn winhttp_download_file(
    url: &str,
    allowed_hosts: &[&str],
    dest: &Path,
    max_bytes: usize,
) -> Result<(), String> {
    let mut file =
        fs::File::create(dest).map_err(|e| format!("Could not create {}: {e}", dest.display()))?;
    winhttp_fetch_to_writer(url, allowed_hosts, max_bytes, &mut file)
}

pub fn extract_latest_openvpn_msi_url(html: &str) -> Option<String> {
    let mut best: Option<((u32, u32, u32, u32), String)> = None;
    for prefix in [
        "https://swupdate.openvpn.org/community/releases/OpenVPN-",
        "https://swupdate.openvpn.net/community/releases/OpenVPN-",
    ] {
        let mut cursor = html;
        while let Some(pos) = cursor.find(prefix) {
            let candidate_start = &cursor[pos..];
            let end_idx = candidate_start
                .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, ':' | '/' | '.' | '-' | '_'))
                .unwrap_or(candidate_start.len());
            let url = &candidate_start[..end_idx];
            if let Some(stem) = url
                .strip_prefix(prefix)
                .and_then(|s| s.strip_suffix("-amd64.msi"))
            {
                if stem
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'I')
                {
                    let (ver_part, build_part) = stem.split_once("-I").unwrap_or((stem, "0"));
                    let mut nums = ver_part.split('.').map(|p| p.parse::<u32>().ok());
                    if let (Some(Some(maj)), Some(Some(min))) = (nums.next(), nums.next()) {
                        let pat = nums.next().flatten().unwrap_or(0);
                        let build = build_part.parse::<u32>().unwrap_or(0);
                        let key = (maj, min, pat, build);
                        if best.as_ref().is_none_or(|(b_key, _)| key > *b_key) {
                            best = Some((key, url.to_string()));
                        }
                    }
                }
            }
            cursor = &candidate_start[prefix.len()..];
        }
    }
    best.map(|(_, url)| url)
}

pub(super) fn find_json_string_field_in_obj(obj: &str, field: &str) -> Option<String> {
    let key = format!("\"{field}\"");
    let mut pos = 0usize;
    while let Some(idx) = obj[pos..].find(&key) {
        let abs = pos + idx + key.len();
        let after_key = obj[abs..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let after_ws = after_colon.trim_start();
            if let Some(str_body) = after_ws.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = str_body.chars();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            let next = chars.next()?;
                            match next {
                                '"' | '\\' | '/' => out.push(next),
                                _ => out.push(next),
                            }
                        }
                        '"' => return Some(out),
                        _ => out.push(c),
                    }
                }
            }
        }
        pos = abs;
    }
    None
}

pub fn extract_latest_amneziawg_msi_asset(json: &str) -> Option<(String, Option<String>)> {
    let assets_pos = json.find("\"assets\"")?;
    let arr_open = json[assets_pos..].find('[')?;
    let mut idx = assets_pos + arr_open + 1;
    let bytes = json.as_bytes();
    while idx < bytes.len() {
        match bytes[idx] {
            b']' => break,
            b'{' => {
                let start = idx;
                let mut depth = 0usize;
                let mut in_str = false;
                let mut escaped = false;
                while idx < bytes.len() {
                    let b = bytes[idx];
                    if in_str {
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == b'"' {
                            in_str = false;
                        }
                    } else {
                        match b {
                            b'"' => in_str = true,
                            b'{' => depth += 1,
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    idx += 1;
                                    break;
                                }
                            }
                            b'[' => depth += 1,
                            b']' => {
                                depth = depth.saturating_sub(1);
                            }
                            _ => {}
                        }
                    }
                    idx += 1;
                }
                let obj = &json[start..idx];
                if let Some(name) = find_json_string_field_in_obj(obj, "name") {
                    if name.starts_with("amneziawg-amd64-") && name.ends_with(".msi") {
                        if let Some(url) = find_json_string_field_in_obj(obj, "browser_download_url") {
                            if url.starts_with("https://") {
                                let digest = find_json_string_field_in_obj(obj, "digest")
                                    .and_then(|d| {
                                        let hex = d.strip_prefix("sha256:")?.trim();
                                        (hex.len() == 64
                                            && hex.bytes().all(|ch| ch.is_ascii_hexdigit()))
                                        .then(|| hex.to_ascii_lowercase())
                                    });
                                return Some((url, digest));
                            }
                        }
                    }
                }
            }
            _ => idx += 1,
        }
    }
    None
}

pub(super) struct Sha256Hasher {
    state: [u32; 8],
    bit_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256Hasher {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            bit_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (slot, chunk) in w.iter_mut().take(16).zip(block.chunks_exact(4)) {
            *slot = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (k, word) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *dst = dst.wrapping_add(add);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = data.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                Self::compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finish_hex(mut self) -> String {
        let total_bits = self.bit_len;
        self.update(&[0x80]);
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            Self::compress(&mut self.state, &blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let blk = self.buf;
        Self::compress(&mut self.state, &blk);
        let mut hex = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
    }
}

#[cfg(test)]
pub fn sha256_bytes_hex(data: &[u8]) -> String {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finish_hex()
}

pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish_hex())
}

#[repr(C)]
pub(super) struct WinTrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: HANDLE,
    pg_known_subject: *mut GUID,
}

#[repr(C)]
pub(super) struct WinTrustData {
    cb_struct: u32,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_file: *mut WinTrustFileInfo,
    dw_state_action: u32,
    h_wvt_state_data: HANDLE,
    pwsz_url_reference: *mut u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut c_void,
}

type WinVerifyTrustFn = unsafe extern "system" fn(HWND, *mut GUID, *mut c_void) -> i32;

pub fn verify_authenticode_signature(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!("Cannot verify missing file {}", path.display()));
    }
    unsafe {
        let w_dll = to_wide("wintrust.dll");
        let h_mod = LoadLibraryExW(
            PCWSTR(w_dll.as_ptr()),
            None,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
        .map_err(|e| format!("LoadLibraryExW(wintrust.dll) failed: {e}"))?;
        let _guard = LibraryGuard(h_mod);
        let Some(proc_addr) = GetProcAddress(h_mod, PCSTR(c"WinVerifyTrust".as_ptr().cast())) else {
            return Err("WinVerifyTrust export missing in wintrust.dll".to_string());
        };
        let win_verify_trust: WinVerifyTrustFn = std::mem::transmute(proc_addr);

        let w_path = to_wide(&path.to_string_lossy());
        let mut file_info = WinTrustFileInfo {
            cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
            pcwsz_file_path: w_path.as_ptr(),
            h_file: HANDLE::default(),
            pg_known_subject: std::ptr::null_mut(),
        };
        let mut trust_data = WinTrustData {
            cb_struct: std::mem::size_of::<WinTrustData>() as u32,
            p_policy_callback_data: std::ptr::null_mut(),
            p_sip_client_data: std::ptr::null_mut(),
            dw_ui_choice: 2,          // WTD_UI_NONE
            fdw_revocation_checks: 0, // WTD_REVOKE_NONE
            dw_union_choice: 1,       // WTD_CHOICE_FILE
            p_file: &mut file_info,
            dw_state_action: 1, // WTD_STATEACTION_VERIFY
            h_wvt_state_data: HANDLE::default(),
            pwsz_url_reference: std::ptr::null_mut(),
            dw_prov_flags: 0x0000_1000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            dw_ui_context: 0,
            p_signature_settings: std::ptr::null_mut(),
        };
        // WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
        let mut policy = GUID::from_values(
            0x00AA_C56B,
            0xCD44,
            0x11d0,
            [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
        );
        let invalid_hwnd = HWND(-1isize as *mut c_void);
        let status = win_verify_trust(
            invalid_hwnd,
            &mut policy,
            &mut trust_data as *mut WinTrustData as *mut c_void,
        );
        trust_data.dw_state_action = 2; // WTD_STATEACTION_CLOSE
        let _ = win_verify_trust(
            invalid_hwnd,
            &mut policy,
            &mut trust_data as *mut WinTrustData as *mut c_void,
        );
        if status == 0 {
            Ok(())
        } else {
            Err(format!(
                "Authenticode signature verification failed (0x{:08X})",
                status as u32
            ))
        }
    }
}


pub fn extract_latest_singbox_zip_asset(json: &str) -> Option<(String, Option<String>)> {
    let assets_pos = json.find("\"assets\"")?;
    let arr_open = json[assets_pos..].find('[')?;
    let mut idx = assets_pos + arr_open + 1;
    let bytes = json.as_bytes();
    while idx < bytes.len() {
        match bytes[idx] {
            b']' => break,
            b'{' => {
                let start = idx;
                let mut depth = 0usize;
                let mut in_str = false;
                let mut escaped = false;
                while idx < bytes.len() {
                    let b = bytes[idx];
                    if in_str {
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == b'"' {
                            in_str = false;
                        }
                    } else {
                        match b {
                            b'"' => in_str = true,
                            b'{' => depth += 1,
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    idx += 1;
                                    break;
                                }
                            }
                            b'[' => depth += 1,
                            b']' => {
                                depth = depth.saturating_sub(1);
                            }
                            _ => {}
                        }
                    }
                    idx += 1;
                }
                let obj = &json[start..idx];
                if let Some(name) = find_json_string_field_in_obj(obj, "name") {
                    let low = name.to_ascii_lowercase();
                    if low.starts_with("sing-box-")
                        && low.ends_with("-windows-amd64.zip")
                        && !low.contains("legacy-windows-7")
                    {
                        if let Some(url) = find_json_string_field_in_obj(obj, "browser_download_url")
                        {
                            let sha = find_json_string_field_in_obj(obj, "digest")
                                .and_then(|d| {
                                    d.strip_prefix("sha256:")
                                        .or_else(|| d.strip_prefix("SHA256:"))
                                        .map(|hex| hex.trim().to_ascii_lowercase())
                                })
                                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
                            return Some((url, sha));
                        }
                    }
                }
            }
            _ => idx += 1,
        }
    }
    None
}

