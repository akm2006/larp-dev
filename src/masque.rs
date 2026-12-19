use crate::config::{local_timestamp, to_wide, PROGRAMDATA_DIR, PROGRAMDATA_WINTUN_DLL};
use crate::warp_native::load_warp_account;
use crate::wgnt::decode_base64;
use rcgen::{CertificateParams, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use crate::netutil::{format_guid, ipv4_to_in_addr, ipv6_to_in6_addr};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, HANDLE, HMODULE, NO_ERROR, WAIT_OBJECT_0,
};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, GetBestRoute2, GetIpInterfaceEntry, InitializeIpForwardEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    WSAEventSelect, IpDadStatePreferred, AF_INET, AF_INET6, FD_CLOSE, FD_READ, FD_WRITE,
    SOCKADDR_INET, SOCKET, WSAEVENT,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
};

#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache() -> windows::Win32::Foundation::BOOL;
}

const WINTUN_RING_CAPACITY: u32 = 0x40_0000; // 4 MiB
const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

type WintunAdapterHandle = *mut c_void;
type WintunSessionHandle = *mut c_void;

type FnWtCreateAdapter = unsafe extern "system" fn(
    name: PCWSTR,
    tunnel_type: PCWSTR,
    requested_guid: *const GUID,
) -> WintunAdapterHandle;
type FnWtCloseAdapter = unsafe extern "system" fn(adapter: WintunAdapterHandle);
type FnWtGetAdapterLuid =
    unsafe extern "system" fn(adapter: WintunAdapterHandle, luid: *mut NET_LUID_LH);
type FnWtStartSession =
    unsafe extern "system" fn(adapter: WintunAdapterHandle, capacity: u32) -> WintunSessionHandle;
type FnWtEndSession = unsafe extern "system" fn(session: WintunSessionHandle);
type FnWtGetReadWaitEvent = unsafe extern "system" fn(session: WintunSessionHandle) -> HANDLE;
type FnWtReceivePacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: *mut u32) -> *mut u8;
type FnWtReleaseReceivePacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
type FnWtAllocateSendPacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: u32) -> *mut u8;
type FnWtSendPacket = unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);

struct WintunApi {
    module: HMODULE,
    create_adapter: FnWtCreateAdapter,
    close_adapter: FnWtCloseAdapter,
    get_adapter_luid: FnWtGetAdapterLuid,
    start_session: FnWtStartSession,
    end_session: FnWtEndSession,
    get_read_wait_event: FnWtGetReadWaitEvent,
    receive_packet: FnWtReceivePacket,
    release_receive_packet: FnWtReleaseReceivePacket,
    allocate_send_packet: FnWtAllocateSendPacket,
    send_packet: FnWtSendPacket,
}

impl Drop for WintunApi {
    fn drop(&mut self) {
        if !self.module.0.is_null() {
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

unsafe fn wt_sym<T>(module: HMODULE, name: &[u8]) -> Result<T, String> {
    let proc = GetProcAddress(module, PCSTR(name.as_ptr()));
    let Some(p) = proc else {
        let label = std::str::from_utf8(name).unwrap_or("?").trim_end_matches('\0');
        return Err(format!("Missing export {label} in wintun.dll"));
    };
    Ok(std::mem::transmute_copy(&p))
}

impl WintunApi {
    fn load(dll_path: &Path) -> Result<Self, String> {
        let wide = to_wide(&dll_path.to_string_lossy());
        unsafe {
            let module = LoadLibraryExW(
                PCWSTR(wide.as_ptr()),
                HANDLE::default(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
            .map_err(|e| format!("LoadLibraryExW({}) failed: {e}", dll_path.display()))?;

            Ok(Self {
                module,
                create_adapter: wt_sym(module, b"WintunCreateAdapter\0")?,
                close_adapter: wt_sym(module, b"WintunCloseAdapter\0")?,
                get_adapter_luid: wt_sym(module, b"WintunGetAdapterLUID\0")?,
                start_session: wt_sym(module, b"WintunStartSession\0")?,
                end_session: wt_sym(module, b"WintunEndSession\0")?,
                get_read_wait_event: wt_sym(module, b"WintunGetReadWaitEvent\0")?,
                receive_packet: wt_sym(module, b"WintunReceivePacket\0")?,
                release_receive_packet: wt_sym(module, b"WintunReleaseReceivePacket\0")?,
                allocate_send_packet: wt_sym(module, b"WintunAllocateSendPacket\0")?,
                send_packet: wt_sym(module, b"WintunSendPacket\0")?,
            })
        }
    }
}

// ============================================================================
// RFC 9000 Varint + RFC 9484 H2 Datagram Capsule + IPv4/IPv6 Packet Handling
// ============================================================================

fn encode_varint(v: u64, out: &mut Vec<u8>) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        let b = (v as u16 | 0x4000).to_be_bytes();
        out.extend_from_slice(&b);
    } else if v < (1 << 30) {
        let b = ((v as u32) | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    } else {
        let b = (v | 0xC000_0000_0000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    }
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let n = 1usize << (first >> 6);
    if buf.len() < n {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &b in &buf[1..n] {
        v = (v << 8) | (b as u64);
    }
    Some((v, n))
}

fn encode_datagram_capsule(pkt: &[u8], out: &mut Vec<u8>) {
    encode_varint(0, out); // Capsule type = DATAGRAM (0x00)
    encode_varint(pkt.len() as u64, out);
    out.extend_from_slice(pkt);
}

fn decode_datagram_capsule(buf: &[u8]) -> Option<(u64, &[u8], usize)> {
    let (ctype, c_len) = decode_varint(buf)?;
    let (plen, p_len) = decode_varint(&buf[c_len..])?;
    let hdr = c_len + p_len;
    let total = hdr.checked_add(plen as usize)?;
    if buf.len() < total {
        return None;
    }
    Some((ctype, &buf[hdr..total], total))
}

fn prepare_outgoing_ip(pkt: &mut [u8]) -> Result<u8, ()> {
    if pkt.is_empty() {
        return Err(());
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 || pkt[8] <= 1 {
                return Err(());
            }
            pkt[8] -= 1;
            let csum = ipv4_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&csum.to_be_bytes());
            Ok(4)
        }
        6 => {
            if pkt.len() < 40 || pkt[7] <= 1 {
                return Err(());
            }
            pkt[7] -= 1;
            Ok(6)
        }
        _ => Err(()),
    }
}

fn validate_incoming_ip(pkt: &[u8]) -> bool {
    if pkt.is_empty() {
        return false;
    }
    match pkt[0] >> 4 {
        4 => pkt.len() >= 20,
        6 => pkt.len() >= 40,
        _ => false,
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let ihl = (((header[0] & 0x0F) as usize) * 4).min(header.len());
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < ihl {
        if i == 10 {
            i += 2;
            continue;
        }
        let word = if i + 1 < ihl {
            u16::from_be_bytes([header[i], header[i + 1]])
        } else {
            u16::from_be_bytes([header[i], 0])
        };
        sum += word as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

// ============================================================================
// ASN.1 X.509 SPKI Pinning Verifier (zero external ASN.1 crate)
// ============================================================================

fn read_asn1_tlv(buf: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *buf.first()?;
    let b1 = *buf.get(1)?;
    let (len, hdr_len) = if (b1 & 0x80) == 0 {
        (b1 as usize, 2usize)
    } else {
        let count = (b1 & 0x7f) as usize;
        if count == 0 || count > 4 || buf.len() < 2 + count {
            return None;
        }
        let mut l = 0usize;
        for &b in &buf[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    if buf.len() < end {
        return None;
    }
    Some((tag, &buf[hdr_len..end], end))
}

/// Extracts raw SubjectPublicKeyInfo TLV bytes from an X.509 certificate DER.
fn extract_x509_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (t_cert, cert_body, _) = read_asn1_tlv(cert_der)?;
    if t_cert != 0x30 {
        return None;
    }
    let (t_tbs, tbs_body, _) = read_asn1_tlv(cert_body)?;
    if t_tbs != 0x30 {
        return None;
    }
    let mut cur = tbs_body;
    // Optional explicit [0] version
    if let Some((tag, _, used)) = read_asn1_tlv(cur) {
        if tag == 0xA0 {
            cur = &cur[used..];
        }
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        let (_, _, used) = read_asn1_tlv(cur)?;
        cur = &cur[used..];
    }
    let (_, _, spki_total_len) = read_asn1_tlv(cur)?;
    Some(&cur[..spki_total_len])
}

#[derive(Debug)]
struct PinnedSpkiVerifier {
    expected_spki_der: Vec<u8>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let Some(spki) = extract_x509_spki_der(end_entity.as_ref()) else {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        };
        if spki == self.expected_spki_der.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

// ============================================================================
// Minimal Single-Stream RFC 9113 HTTP/2 Framing
// ============================================================================

fn push_h2_frame(out: &mut Vec<u8>, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

fn push_hpack_lit(out: &mut Vec<u8>, name: &str, val: &str) {
    out.push(0x00); // Literal Header Field without Indexing, new name
    encode_hpack_int(out, name.len() as u64, 7, 0x00);
    out.extend_from_slice(name.as_bytes());
    encode_hpack_int(out, val.len() as u64, 7, 0x00);
    out.extend_from_slice(val.as_bytes());
}

fn encode_hpack_int(out: &mut Vec<u8>, mut val: u64, prefix_bits: u8, prefix_mask: u8) {
    let max_in_prefix = (1u64 << prefix_bits) - 1;
    if val < max_in_prefix {
        out.push(prefix_mask | (val as u8));
        return;
    }
    out.push(prefix_mask | (max_in_prefix as u8));
    val -= max_in_prefix;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

const ERROR_PROCESS_ABORTED_CODE: u32 = 1067;

fn build_h2_client_preface_frames() -> Vec<u8> {
    let mut init_frames = Vec::with_capacity(64);
    init_frames.extend_from_slice(H2_CLIENT_PREFACE);
    // SETTINGS: SETTINGS_INITIAL_WINDOW_SIZE (0x04 = 4 MiB).
    // Do NOT send SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08): clients must not advertise it (RFC 8441),
    // and Cloudflare's MASQUE H2 ingress uses plain RFC 9113 CONNECT with cf-connect-proto.
    let mut settings_pl = Vec::with_capacity(6);
    settings_pl.extend_from_slice(&0x0004u16.to_be_bytes());
    settings_pl.extend_from_slice(&0x0040_0000u32.to_be_bytes());
    push_h2_frame(&mut init_frames, 0x04, 0x00, 0, &settings_pl);
    // Connection WINDOW_UPDATE (+3 MiB)
    push_h2_frame(&mut init_frames, 0x08, 0x00, 0, &0x0030_0000u32.to_be_bytes());
    init_frames
}

fn build_connect_headers_block() -> Vec<u8> {
    let mut h = Vec::with_capacity(112);
    push_hpack_lit(&mut h, ":method", "CONNECT");
    push_hpack_lit(&mut h, ":authority", "cloudflareaccess.com:443");
    push_hpack_lit(&mut h, "cf-connect-proto", "cf-connect-ip");
    push_hpack_lit(&mut h, "user-agent", "");
    h
}

fn masque_connect_accepted(flags: u8, block: &[u8]) -> bool {
    // Accept a complete successful CONNECT response on an open stream.
    // Static HPACK table entry 8 is ":status: 200".
    if flags & 0x05 != 0x04 { return false; }
    let (mut start, mut end) = (0, block.len());
    if flags & 0x08 != 0 {
        let Some(&padding) = block.first() else { return false };
        let Some(unpadded) = end.checked_sub(padding as usize) else { return false };
        start += 1;
        end = unpadded;
    }
    if flags & 0x20 != 0 { start += 5; }
    let Some(headers) = block.get(start..end) else { return false };
    headers.starts_with(&[0x88]) || matches!(
        headers,
        [0x08..=0x0e | 0x18..=0x1e | 0x48..=0x4e, 0x03, b'2', b'0', b'0', ..]
    )
}

fn try_pop_h2_frame(buf: &[u8]) -> Option<(u8, u8, u32, Vec<u8>, usize)> {
    if buf.len() < 9 {
        return None;
    }
    let len = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize);
    let total = 9usize.checked_add(len)?;
    if buf.len() < total {
        return None;
    }
    let ftype = buf[3];
    let flags = buf[4];
    let sid = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
    let payload = buf[9..total].to_vec();
    Some((ftype, flags, sid, payload, total))
}

// ============================================================================
// IP & Routing Helpers for LARP-MASQUE Wintun Adapter
// ============================================================================

fn setup_masque_adapter_net(
    luid: NET_LUID_LH,
    v4_ip: Ipv4Addr,
    v6_ip: Option<Ipv6Addr>,
    endpoint_v4: Ipv4Addr,
) -> Option<MIB_IPFORWARD_ROW2> {
    unsafe {
        let mut r4 = MIB_UNICASTIPADDRESS_ROW::default();
        InitializeUnicastIpAddressEntry(&mut r4);
        r4.InterfaceLuid = luid;
        r4.OnLinkPrefixLength = 32;
        r4.DadState = IpDadStatePreferred;
        r4.Address.si_family = AF_INET;
        r4.Address.Ipv4.sin_family = AF_INET;
        r4.Address.Ipv4.sin_addr = ipv4_to_in_addr(v4_ip);
        let st4 = CreateUnicastIpAddressEntry(&r4);
        if st4 != NO_ERROR && st4.0 != 5010 {
            append_masque_log(&format!("CreateUnicastIpAddressEntry v4 error {}", st4.0));
        }

        if let Some(ip6) = v6_ip {
            let mut r6 = MIB_UNICASTIPADDRESS_ROW::default();
            InitializeUnicastIpAddressEntry(&mut r6);
            r6.InterfaceLuid = luid;
            r6.OnLinkPrefixLength = 128;
            r6.DadState = IpDadStatePreferred;
            r6.Address.si_family = AF_INET6;
            r6.Address.Ipv6.sin6_family = AF_INET6;
            r6.Address.Ipv6.sin6_addr = ipv6_to_in6_addr(ip6);
            let st6 = CreateUnicastIpAddressEntry(&r6);
            if st6 != NO_ERROR && st6.0 != 5010 {
                append_masque_log(&format!("CreateUnicastIpAddressEntry v6 error {}", st6.0));
            }
        }

        for fam in [Some(AF_INET), v6_ip.map(|_| AF_INET6)].into_iter().flatten() {
            let mut if_row = MIB_IPINTERFACE_ROW::default();
            InitializeIpInterfaceEntry(&mut if_row);
            if_row.Family = fam;
            if_row.InterfaceLuid = luid;
            if GetIpInterfaceEntry(&mut if_row).is_ok() {
                if_row.UseAutomaticMetric = false.into();
                if_row.Metric = 0;
                if_row.NlMtu = 1280;
                if_row.SitePrefixLength = 0;
                let _ = SetIpInterfaceEntry(&mut if_row);
            }
        }

        // Physical bypass route to MASQUE endpoint IP BEFORE adding 0.0.0.0/0
        let mut bypass = None;
        let mut dst = SOCKADDR_INET::default();
        dst.si_family = AF_INET;
        dst.Ipv4.sin_family = AF_INET;
        dst.Ipv4.sin_addr = ipv4_to_in_addr(endpoint_v4);
        let mut best = MIB_IPFORWARD_ROW2::default();
        let mut best_src = SOCKADDR_INET::default();
        if GetBestRoute2(None, 0, None, &dst, 0, &mut best, &mut best_src).is_ok() {
            let mut host = MIB_IPFORWARD_ROW2::default();
            InitializeIpForwardEntry(&mut host);
            host.InterfaceLuid = best.InterfaceLuid;
            host.InterfaceIndex = best.InterfaceIndex;
            host.DestinationPrefix.Prefix = dst;
            host.DestinationPrefix.PrefixLength = 32;
            host.NextHop = best.NextHop;
            host.Metric = 1;
            if CreateIpForwardEntry2(&host).is_ok() {
                bypass = Some(host);
            }
        }

        let mut guid = GUID::default();
        if ConvertInterfaceLuidToGuid(&luid, &mut guid) == NO_ERROR {
            let gstr = format_guid(&guid);
            for (sub, ns) in [
                (format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{gstr}"), "1.1.1.1"),
                (format!(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{gstr}"), "2606:4700:4700::1111"),
            ] {
                let wsub = to_wide(&sub);
                let mut hk = HKEY::default();
                if RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(wsub.as_ptr()),
                    0,
                    PCWSTR::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    None,
                    &mut hk,
                    None,
                )
                .is_ok()
                {
                    let wn = to_wide("NameServer");
                    let wv = to_wide(ns);
                    let bytes = std::slice::from_raw_parts(wv.as_ptr() as *const u8, wv.len() * 2);
                    let _ = RegSetValueExW(hk, PCWSTR(wn.as_ptr()), 0, REG_SZ, Some(bytes));
                    let _ = RegCloseKey(hk);
                }
            }
            let _ = DnsFlushResolverCache();
        }

        let mut rt4 = MIB_IPFORWARD_ROW2::default();
        InitializeIpForwardEntry(&mut rt4);
        rt4.InterfaceLuid = luid;
        rt4.DestinationPrefix.Prefix.si_family = AF_INET;
        rt4.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
        rt4.DestinationPrefix.PrefixLength = 0;
        rt4.NextHop.si_family = AF_INET;
        rt4.Metric = 0;
        let rs4 = CreateIpForwardEntry2(&rt4);
        if rs4 != NO_ERROR && rs4.0 != 5010 {
            append_masque_log(&format!("CreateIpForwardEntry2 v4 error {}", rs4.0));
        }

        if v6_ip.is_some() {
            let mut rt6 = MIB_IPFORWARD_ROW2::default();
            InitializeIpForwardEntry(&mut rt6);
            rt6.InterfaceLuid = luid;
            rt6.DestinationPrefix.Prefix.si_family = AF_INET6;
            rt6.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
            rt6.DestinationPrefix.PrefixLength = 0;
            rt6.NextHop.si_family = AF_INET6;
            rt6.Metric = 0;
            let rs6 = CreateIpForwardEntry2(&rt6);
            if rs6 != NO_ERROR && rs6.0 != 5010 {
                append_masque_log(&format!("CreateIpForwardEntry2 v6 error {}", rs6.0));
            }
        }

        bypass
    }
}

fn cleanup_masque_dns(luid: NET_LUID_LH) {
    unsafe {
        let mut guid = GUID::default();
        if ConvertInterfaceLuidToGuid(&luid, &mut guid) == NO_ERROR {
            let gstr = format_guid(&guid);
            for sub in [
                format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{gstr}"),
                format!(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{gstr}"),
            ] {
                let wsub = to_wide(&sub);
                let mut hk = HKEY::default();
                if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wsub.as_ptr()), 0, KEY_SET_VALUE, &mut hk).is_ok() {
                    let wn = to_wide("NameServer");
                    let _ = RegDeleteValueW(hk, PCWSTR(wn.as_ptr()));
                    let _ = RegCloseKey(hk);
                }
            }
        }
        let _ = DnsFlushResolverCache();
    }
}

// ============================================================================
// SCM Service Host: LarpMasqueTunnel$warp
// ============================================================================

static MASQUE_STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
static MASQUE_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);

fn append_masque_log(msg: &str) {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("setup.log"))
    {
        let _ = writeln!(f, "[{}] [masque-svc] {msg}", local_timestamp());
    }
}

unsafe fn set_masque_status(state: SERVICE_STATUS_CURRENT_STATE, wait_hint_ms: u32, exit_code: u32) {
    let raw = MASQUE_STATUS_HANDLE.load(Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let handle = SERVICE_STATUS_HANDLE(raw as *mut c_void);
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

unsafe extern "system" fn masque_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_masque_status(SERVICE_STOP_PENDING, 5000, 0);
            let ev = MASQUE_STOP_EVENT.load(Ordering::SeqCst);
            if ev != 0 {
                let _ = SetEvent(HANDLE(ev as *mut c_void));
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

#[allow(deprecated)]
fn build_masque_tls_config(
    priv_pkcs8_b64: &str,
    expected_spki_b64: &str,
) -> Result<ClientConfig, String> {
    let priv_der = decode_base64(priv_pkcs8_b64)?;
    let spki_der = decode_base64(expected_spki_b64)?;

    let kp = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(priv_der.clone()),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .map_err(|e| format!("rcgen KeyPair failed: {e}"))?;
    let params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("CertificateParams failed: {e}"))?;
    let cert = params
        .self_signed(&kp)
        .map_err(|e| format!("self_signed cert failed: {e}"))?;

    let client_cert = CertificateDer::from(cert.der().to_vec());
    let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(priv_der));

    let provider = rustls::crypto::ring::default_provider();
    let verifier = Arc::new(PinnedSpkiVerifier {
        expected_spki_der: spki_der,
        algs: provider.signature_verification_algorithms,
    });

    let mut tls_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![client_cert], client_key)
        .map_err(|e| format!("with_client_auth_cert failed: {e}"))?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(tls_cfg)
}

unsafe extern "system" fn masque_service_main(_argc: u32, _argv: *mut PWSTR) {
    let w_svc = to_wide("LarpMasqueTunnel$warp");
    let Ok(h_stat) =
        RegisterServiceCtrlHandlerExW(PCWSTR(w_svc.as_ptr()), Some(masque_ctrl_handler), None)
    else {
        return;
    };
    MASQUE_STATUS_HANDLE.store(h_stat.0 as isize, Ordering::SeqCst);
    set_masque_status(SERVICE_START_PENDING, 8000, 0);

    let dll_path = Path::new(PROGRAMDATA_WINTUN_DLL);
    if !dll_path.is_file() {
        append_masque_log("wintun.dll missing in C:\\ProgramData\\LARP");
        set_masque_status(SERVICE_STOPPED, 0, 2);
        return;
    }
    let wt = match WintunApi::load(dll_path) {
        Ok(a) => a,
        Err(e) => {
            append_masque_log(&e);
            set_masque_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };
    let Some(acc) = load_warp_account() else {
        append_masque_log("warp_account.ini missing");
        set_masque_status(SERVICE_STOPPED, 0, 2);
        return;
    };
    if acc.masque_priv_pkcs8_b64.is_empty() || acc.masque_endpoint_pub_spki_b64.is_empty() {
        append_masque_log("MASQUE credentials missing in warp_account.ini");
        set_masque_status(SERVICE_STOPPED, 0, 2);
        return;
    }

    let tls_cfg = match build_masque_tls_config(
        &acc.masque_priv_pkcs8_b64,
        &acc.masque_endpoint_pub_spki_b64,
    ) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            append_masque_log(&e);
            set_masque_status(SERVICE_STOPPED, 0, 13);
            return;
        }
    };

    let ep_ip: Ipv4Addr = acc
        .masque_endpoint_v4
        .parse()
        .unwrap_or(Ipv4Addr::new(162, 159, 198, 2));
    let v4_ip: Ipv4Addr = acc
        .masque_addr_v4
        .split('/')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
    let v6_ip: Option<Ipv6Addr> = acc
        .masque_addr_v6
        .split('/')
        .next()
        .and_then(|s| s.parse().ok());

    let stop_ev = match CreateEventW(None, true, false, PCWSTR::null()) {
        Ok(h) => h,
        Err(_) => {
            set_masque_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };
    let sock_ev = match CreateEventW(None, false, false, PCWSTR::null()) {
        Ok(h) => h,
        Err(_) => {
            let _ = CloseHandle(stop_ev);
            set_masque_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };
    MASQUE_STOP_EVENT.store(stop_ev.0 as isize, Ordering::SeqCst);

    // Connect TCP :443 + complete TLS & HTTP/2 CONNECT BEFORE bringing up Wintun routes
    let tcp = match TcpStream::connect_timeout(
        &SocketAddr::new(IpAddr::V4(ep_ip), 443),
        Duration::from_secs(6),
    ) {
        Ok(s) => s,
        Err(e) => {
            append_masque_log(&format!("TCP {ep_ip}:443 connect failed: {e}"));
            MASQUE_STOP_EVENT.store(0, Ordering::SeqCst);
            let _ = CloseHandle(sock_ev);
            let _ = CloseHandle(stop_ev);
            set_masque_status(SERVICE_STOPPED, 0, 10060);
            return;
        }
    };
    let _ = tcp.set_nodelay(true);
    if let Err(error) = tcp.set_read_timeout(Some(Duration::from_secs(3)))
        .and_then(|()| tcp.set_write_timeout(Some(Duration::from_secs(3))))
    {
        append_masque_log(&format!("Could not bound MASQUE startup I/O: {error}"));
        MASQUE_STOP_EVENT.store(0, Ordering::SeqCst);
        let _ = CloseHandle(sock_ev);
        let _ = CloseHandle(stop_ev);
        set_masque_status(SERVICE_STOPPED, 0, 10060);
        return;
    }
    let sni = ServerName::try_from("consumer-masque.cloudflareclient.com").unwrap();
    let conn = match ClientConnection::new(tls_cfg, sni) {
        Ok(c) => c,
        Err(e) => {
            append_masque_log(&format!("TLS ClientConnection init failed: {e}"));
            MASQUE_STOP_EVENT.store(0, Ordering::SeqCst);
            let _ = CloseHandle(sock_ev);
            let _ = CloseHandle(stop_ev);
            set_masque_status(SERVICE_STOPPED, 0, ERROR_PROCESS_ABORTED_CODE);
            return;
        }
    };
    let mut tls = rustls::StreamOwned::new(conn, tcp);

    // RFC 8441 Extended CONNECT: send HTTP/2 preface + SETTINGS + WINDOW_UPDATE first,
    // wait for peer SETTINGS, ACK it, then open Stream 1 CONNECT headers.
    let preface_frames = build_h2_client_preface_frames();
    if let Err(e) = tls.write_all(&preface_frames).and_then(|_| tls.flush()) {
        append_masque_log(&format!("HTTP/2 preface send failed: {e}"));
        MASQUE_STOP_EVENT.store(0, Ordering::SeqCst);
        let _ = CloseHandle(sock_ev);
        let _ = CloseHandle(stop_ev);
        set_masque_status(SERVICE_STOPPED, 0, ERROR_PROCESS_ABORTED_CODE);
        return;
    }

    // Read server SETTINGS, ACK it + send CONNECT headers, then wait for Stream 1 HEADERS response.
    let mut h2_rx_buf = Vec::<u8>::with_capacity(16384);
    let mut connected_h2 = false;
    let mut connect_sent = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    'response: while !connected_h2 && std::time::Instant::now() < deadline {
        let mut tmp = [0u8; 4096];
        match tls.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                h2_rx_buf.extend_from_slice(&tmp[..n]);
                if h2_rx_buf.len() > 65536 {
                    break 'response;
                }
                while let Some((ftype, flags, sid, payload, used)) = try_pop_h2_frame(&h2_rx_buf) {
                    h2_rx_buf.drain(..used);
                    if ftype == 0x04 && (flags & 0x01) == 0 {
                        let mut reply = Vec::with_capacity(176);
                        push_h2_frame(&mut reply, 0x04, 0x01, 0, &[]);
                        if !connect_sent {
                            let hdr_block = build_connect_headers_block();
                            push_h2_frame(&mut reply, 0x01, 0x04 /* END_HEADERS */, 1, &hdr_block);
                            connect_sent = true;
                        }
                        if let Err(e) = tls.write_all(&reply).and_then(|_| tls.flush()) {
                            append_masque_log(&format!("HTTP/2 CONNECT send failed: {e}"));
                            break 'response;
                        }
                    } else if ftype == 0x06 && (flags & 0x01) == 0 && payload.len() == 8 {
                        let mut pong = Vec::with_capacity(17);
                        push_h2_frame(&mut pong, 0x06, 0x01, 0, &payload);
                        let _ = tls.write_all(&pong).and_then(|_| tls.flush());
                    } else if ftype == 0x01 && sid == 1 {
                        connected_h2 = masque_connect_accepted(flags, &payload);
                        if !connected_h2 {
                            append_masque_log("HTTP/2 CONNECT was not accepted");
                        }
                        break 'response;
                    } else if ftype == 0x07 || (ftype == 0x03 && sid == 1) {
                        let err_code = if ftype == 0x03 && payload.len() >= 4 {
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        } else if ftype == 0x07 && payload.len() >= 8 {
                            u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]])
                        } else {
                            0
                        };
                        append_masque_log(&format!(
                            "HTTP/2 server rejected CONNECT stream (ftype=0x{ftype:02x}, code=0x{err_code:08x})"
                        ));
                        break 'response;
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => {
                append_masque_log(&format!("HTTP/2 handshake read error: {e}"));
                break;
            }
        }
    }
    if !connected_h2 {
        if !connect_sent {
            append_masque_log("HTTP/2 server SETTINGS did not arrive before deadline");
        }
        MASQUE_STOP_EVENT.store(0, Ordering::SeqCst);
        let _ = CloseHandle(sock_ev);
        let _ = CloseHandle(stop_ev);
        set_masque_status(SERVICE_STOPPED, 0, ERROR_PROCESS_ABORTED_CODE);
        return;
    }

    let w_name = to_wide("LARP-MASQUE");
    let w_type = to_wide("LARP MASQUE");
    let adapter = (wt.create_adapter)(PCWSTR(w_name.as_ptr()), PCWSTR(w_type.as_ptr()), std::ptr::null());
    if adapter.is_null() {
        append_masque_log("WintunCreateAdapter failed");
        MASQUE_STOP_EVENT.store(0, Ordering::SeqCst);
        let _ = CloseHandle(sock_ev);
        let _ = CloseHandle(stop_ev);
        set_masque_status(SERVICE_STOPPED, 0, ERROR_PROCESS_ABORTED_CODE);
        return;
    }
    let session = (wt.start_session)(adapter, WINTUN_RING_CAPACITY);
    if session.is_null() {
        (wt.close_adapter)(adapter);
        MASQUE_STOP_EVENT.store(0, Ordering::SeqCst);
        let _ = CloseHandle(sock_ev);
        let _ = CloseHandle(stop_ev);
        set_masque_status(SERVICE_STOPPED, 0, ERROR_PROCESS_ABORTED_CODE);
        return;
    }

    let mut luid = NET_LUID_LH::default();
    (wt.get_adapter_luid)(adapter, &mut luid);
    let bypass = setup_masque_adapter_net(luid, v4_ip, v6_ip, ep_ip);

    let wt_ev = (wt.get_read_wait_event)(session);
    let rustls::StreamOwned { mut conn, mut sock } = tls;
    let raw_sock = sock.as_raw_socket() as usize;
    let _ = sock.set_read_timeout(None);
    let _ = sock.set_write_timeout(None);
    let _ = sock.set_nonblocking(true);
    let _ = WSAEventSelect(
        SOCKET(raw_sock),
        WSAEVENT(sock_ev.0 as isize),
        (FD_READ | FD_WRITE | FD_CLOSE) as i32,
    );

    append_masque_log(&format!("MASQUE :443 tunnel UP via {ep_ip}"));
    set_masque_status(SERVICE_RUNNING, 0, 0);

    let mut capsule_rx_buf = Vec::<u8>::with_capacity(8192);
    let mut cap_buf = Vec::<u8>::with_capacity(2048);
    let mut tx_frame_buf = Vec::<u8>::with_capacity(4096);
    let mut unacked_win_bytes: u32 = 0;

    fn flush_tls_nonblocking(conn: &mut ClientConnection, sock: &mut TcpStream) -> Result<(), ()> {
        while conn.wants_write() {
            match conn.write_tls(sock) {
                Ok(0) => return Err(()),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(_) => return Err(()),
            }
        }
        Ok(())
    }

    'pump: loop {
        // Reset socket readiness BEFORE draining write & read queues so edge-triggered FD_READ/FD_WRITE never get lost.
        let _ = ResetEvent(sock_ev);
        if flush_tls_nonblocking(&mut conn, &mut sock).is_err() {
            break 'pump;
        }

        // 1. Drain outbound packets from Wintun -> HTTP/2 DATA capsules (respecting TCP write backpressure)
        while !conn.wants_write() {
            let mut pkt_sz: u32 = 0;
            let pkt_ptr = (wt.receive_packet)(session, &mut pkt_sz);
            if pkt_ptr.is_null() {
                break;
            }
            let slice = std::slice::from_raw_parts_mut(pkt_ptr, pkt_sz as usize);
            cap_buf.clear();
            let ok_ip = prepare_outgoing_ip(slice).is_ok();
            if ok_ip {
                encode_datagram_capsule(slice, &mut cap_buf);
            }
            (wt.release_receive_packet)(session, pkt_ptr);

            if ok_ip {
                tx_frame_buf.clear();
                push_h2_frame(&mut tx_frame_buf, 0x00, 0x00, 1, &cap_buf);
                if conn.writer().write_all(&tx_frame_buf).is_err()
                    || flush_tls_nonblocking(&mut conn, &mut sock).is_err()
                {
                    break 'pump;
                }
            }
        }

        // 2. Drain inbound encrypted TLS records -> HTTP/2 frames -> Wintun send ring
        let mut net_tmp = [0u8; 8192];
        loop {
            match conn.read_tls(&mut sock) {
                Ok(0) => break 'pump,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        break 'pump;
                    }
                    loop {
                        match conn.reader().read(&mut net_tmp) {
                            Ok(0) => break 'pump,
                            Ok(n) => {
                                h2_rx_buf.extend_from_slice(&net_tmp[..n]);
                                while let Some((ftype, flags, sid, payload, used)) = try_pop_h2_frame(&h2_rx_buf) {
                                    h2_rx_buf.drain(..used);
                                    match ftype {
                                        0x00 if sid == 1 => {
                                            unacked_win_bytes = unacked_win_bytes.saturating_add(payload.len() as u32);
                                            capsule_rx_buf.extend_from_slice(&payload);
                                            while let Some((ctype, ip_pkt, c_used)) =
                                                decode_datagram_capsule(&capsule_rx_buf)
                                            {
                                                if ctype == 0 && validate_incoming_ip(ip_pkt) {
                                                    let dst_ptr = (wt.allocate_send_packet)(
                                                        session,
                                                        ip_pkt.len() as u32,
                                                    );
                                                    if !dst_ptr.is_null() {
                                                        std::ptr::copy_nonoverlapping(
                                                            ip_pkt.as_ptr(),
                                                            dst_ptr,
                                                            ip_pkt.len(),
                                                        );
                                                        (wt.send_packet)(session, dst_ptr);
                                                    }
                                                }
                                                capsule_rx_buf.drain(..c_used);
                                            }
                                        }
                                        0x06 if (flags & 0x01) == 0 && payload.len() == 8 => {
                                            let mut pong = Vec::with_capacity(17);
                                            push_h2_frame(&mut pong, 0x06, 0x01, 0, &payload);
                                            if conn.writer().write_all(&pong).is_err() {
                                                break 'pump;
                                            }
                                        }
                                        0x07 | 0x03 if sid == 0 || sid == 1 => {
                                            break 'pump;
                                        }
                                        _ => {}
                                    }
                                }
                                if unacked_win_bytes >= 512 * 1024 {
                                    let inc = unacked_win_bytes.to_be_bytes();
                                    let mut wu = Vec::with_capacity(26);
                                    push_h2_frame(&mut wu, 0x08, 0, 0, &inc);
                                    push_h2_frame(&mut wu, 0x08, 0, 1, &inc);
                                    if conn.writer().write_all(&wu).is_err() {
                                        break 'pump;
                                    }
                                    unacked_win_bytes = 0;
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => break 'pump,
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break 'pump,
            }
        }
        if flush_tls_nonblocking(&mut conn, &mut sock).is_err() {
            break 'pump;
        }

        let handles = [stop_ev, wt_ev, sock_ev];
        let wait = WaitForMultipleObjects(&handles, false, INFINITE);
        if wait == WAIT_OBJECT_0 {
            break 'pump;
        }
    }

    if let Some(row) = bypass {
        let _ = DeleteIpForwardEntry2(&row);
    }
    cleanup_masque_dns(luid);
    (wt.end_session)(session);
    (wt.close_adapter)(adapter);
    MASQUE_STOP_EVENT.store(0, Ordering::SeqCst);
    let _ = CloseHandle(sock_ev);
    let _ = CloseHandle(stop_ev);
    set_masque_status(SERVICE_STOPPED, 0, 0);
}

/// Hosts Cloudflare WARP MASQUE :443 fallback over Wintun under Windows SCM.
pub fn run_masque_service() -> i32 {
    unsafe {
        let mut svc_buf = to_wide("LarpMasqueTunnel$warp");
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(svc_buf.as_mut_ptr()),
                lpServiceProc: Some(masque_service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        if let Err(e) = StartServiceCtrlDispatcherW(table.as_ptr()) {
            append_masque_log(&format!("StartServiceCtrlDispatcherW failed: {e}"));
            return 1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_requires_an_open_http_200_response() {
        assert!(masque_connect_accepted(0x04, &[0x88]));
        assert!(masque_connect_accepted(0x04, &[0x08, 3, b'2', b'0', b'0']));
        assert!(!masque_connect_accepted(0x04, &[0x8e]));
        assert!(!masque_connect_accepted(0x05, &[0x88]));
        assert!(!masque_connect_accepted(0x00, &[0x88]));
        assert!(!masque_connect_accepted(0x0c, &[10, 0x88]));
    }

    #[test]
    fn varint_and_datagram_capsule_roundtrip() {
        let pkt = vec![0x45, 0x00, 0x00, 0x20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        let mut framed = Vec::new();
        encode_datagram_capsule(&pkt, &mut framed);
        let (ctype, inner, used) = decode_datagram_capsule(&framed).expect("valid capsule");
        assert_eq!(ctype, 0);
        assert_eq!(inner, pkt.as_slice());
        assert_eq!(used, framed.len());
    }

    #[test]
    fn ipv4_ttl_decrement_preserves_header_checksum() {
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[198, 51, 100, 1]);
        assert_eq!(prepare_outgoing_ip(&mut pkt), Ok(4));
        assert_eq!(pkt[8], 63);
        let mut sum: u32 = (0..20)
            .step_by(2)
            .map(|i| u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32)
            .sum();
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        assert_eq!(sum as u16, 0xFFFF);
    }

    #[test]
    fn h2_frame_roundtrip_and_spki_extraction() {
        let mut raw = Vec::new();
        let block = build_connect_headers_block();
        push_h2_frame(&mut raw, 0x01, 0x04, 1, &block);
        let (ftype, flags, sid, pl, used) = try_pop_h2_frame(&raw).expect("valid h2 frame");
        assert_eq!(ftype, 0x01);
        assert_eq!(flags, 0x04);
        assert_eq!(sid, 1);
        assert_eq!(pl, block);
        assert_eq!(used, raw.len());

        // Self-signed P-256 cert -> extract SPKI and match against rcgen KeyPair::public_key_der
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let spki = extract_x509_spki_der(cert.der()).expect("extract spki");
        assert_eq!(spki, kp.public_key_der());
    }

    #[test]
    fn h2_client_preface_omits_early_connect_stream() {
        let bytes = build_h2_client_preface_frames();
        assert!(bytes.starts_with(H2_CLIENT_PREFACE));
        let after = &bytes[H2_CLIENT_PREFACE.len()..];
        let (ft1, fl1, sid1, pl1, used1) = try_pop_h2_frame(after).expect("settings frame");
        assert_eq!((ft1, fl1, sid1), (0x04, 0x00, 0));
        assert_eq!(pl1.len(), 6);
        assert_eq!(&pl1[0..2], &[0x00, 0x04]);
        let (ft2, fl2, sid2, pl2, used2) = try_pop_h2_frame(&after[used1..]).expect("window update");
        assert_eq!((ft2, fl2, sid2), (0x08, 0x00, 0));
        assert_eq!(pl2.len(), 4);
        assert_eq!(used1 + used2, after.len());
    }

    #[test]
    fn connect_headers_use_plain_h2_connect_for_cloudflare_masque() {
        let block = build_connect_headers_block();
        let has_bytes = |needle: &[u8]| block.windows(needle.len()).any(|w| w == needle);
        assert!(has_bytes(b":method"));
        assert!(has_bytes(b"CONNECT"));
        assert!(has_bytes(b":authority"));
        assert!(has_bytes(b"cloudflareaccess.com:443"));
        assert!(has_bytes(b"cf-connect-proto"));
        assert!(has_bytes(b"cf-connect-ip"));
        assert!(!has_bytes(b":protocol"));
        assert!(!has_bytes(b":scheme"));
        assert!(!has_bytes(b":path"));
    }
}
