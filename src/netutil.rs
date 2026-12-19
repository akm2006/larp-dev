use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use windows::core::GUID;
use windows::Win32::Networking::WinSock::{IN6_ADDR, IN_ADDR};

/// Acquires a mutex, recovering the inner state if a previous holder panicked.
pub(crate) fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Acquires a read guard on an `RwLock`, recovering if a writer panicked.
pub(crate) fn rw_read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

/// Acquires a write guard on an `RwLock`, recovering if a writer panicked.
pub(crate) fn rw_write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn ipv4_to_in_addr(v4: Ipv4Addr) -> IN_ADDR {
    let mut addr = IN_ADDR::default();
    addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
    addr
}

pub(crate) fn ipv6_to_in6_addr(v6: Ipv6Addr) -> IN6_ADDR {
    let mut addr = IN6_ADDR::default();
    addr.u.Byte = v6.octets();
    addr
}

pub(crate) fn format_guid(g: &GUID) -> String {
    format!(
        "{{{0:08X}-{1:04X}-{2:04X}-{3:02X}{4:02X}-{5:02X}{6:02X}{7:02X}{8:02X}{9:02X}{10:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

/// Escapes JSON string contents without surrounding double quotes.
pub(crate) fn json_escape_inner(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Escapes and wraps a string as a JSON string literal (`"..."`).
pub(crate) fn json_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 10);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parses `host:port` or `[ipv6]:port`, rejecting empty hosts, whitespace, and port `0`.
pub(crate) fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let ep = raw.trim();
    if ep.is_empty() {
        return Err("Missing Peer Endpoint".to_string());
    }
    if let Some(rest) = ep.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once(']') else {
            return Err(format!("Invalid IPv6 Endpoint: {ep}"));
        };
        let Some(port_s) = port_part.strip_prefix(':') else {
            return Err(format!("Invalid IPv6 Endpoint port: {ep}"));
        };
        let port = port_s
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("Invalid IPv6 Endpoint port: {ep}"))?;
        let host_clean = host.trim();
        if host_clean.is_empty() || host_clean.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(format!("Invalid IPv6 Endpoint: {ep}"));
        }
        return Ok((host_clean.to_string(), port));
    }
    let Some((host, port_s)) = ep.rsplit_once(':') else {
        return Err(format!("Endpoint missing :port: {ep}"));
    };
    let port = port_s
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("Invalid Endpoint: {ep}"))?;
    let host_clean = host.trim();
    if host_clean.is_empty() || host_clean.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(format!("Invalid Endpoint: {ep}"));
    }
    Ok((host_clean.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_rejects_invalid_endpoints() {
        assert_eq!(
            parse_host_port("1.2.3.4:51820").unwrap(),
            ("1.2.3.4".to_string(), 51820)
        );
        assert_eq!(
            parse_host_port("[2606:4700::1]:2408").unwrap(),
            ("2606:4700::1".to_string(), 2408)
        );
        assert!(parse_host_port("").is_err());
        assert!(parse_host_port("example.com:0").is_err());
        assert!(parse_host_port("bad host:443").is_err());
        assert!(parse_host_port("[::1]").is_err());
    }

    #[test]
    fn escapes_json_strings_with_and_without_quotes() {
        assert_eq!(json_escape_inner("a\"b\\c\n\t\x01"), "a\\\"b\\\\c\\n\\t\\u0001");
        assert_eq!(json_quote("hi\"there"), "\"hi\\\"there\"");
    }

    #[test]
    fn recovers_poisoned_mutex_and_rwlock() {
        let m = Mutex::new(42);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = m.lock().unwrap();
            panic!("poison mutex");
        }));
        assert_eq!(*lock_or_recover(&m), 42);

        let rw = RwLock::new(7);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = rw.write().unwrap();
            panic!("poison rwlock");
        }));
        assert_eq!(*rw_read(&rw), 7);
        *rw_write(&rw) = 9;
        assert_eq!(*rw_read(&rw), 9);
    }
}
