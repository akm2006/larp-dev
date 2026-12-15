use crate::config::{local_timestamp, to_wide, PROGRAMDATA_DIR, PROGRAMDATA_WG_DLL};
use crate::ovpn_svc::is_valid_tunnel_name;
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Mutex;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, BOOL, HANDLE, HMODULE, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, GetAdaptersAddresses, GetBestRoute2, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, IN_ADDR, IPPROTO_TCP, IpDadStatePreferred, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_INET,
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
use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject, INFINITE};

#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache() -> BOOL;
}

const WIREGUARD_INTERFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
const WIREGUARD_INTERFACE_REPLACE_PEERS: u32 = 1 << 3;

const WIREGUARD_PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
const WIREGUARD_PEER_HAS_PRESHARED_KEY: u32 = 1 << 1;
const WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE: u32 = 1 << 2;
const WIREGUARD_PEER_HAS_ENDPOINT: u32 = 1 << 3;
const WIREGUARD_PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;

const WIREGUARD_ADAPTER_STATE_DOWN: i32 = 0;
const WIREGUARD_ADAPTER_STATE_UP: i32 = 1;

type WgAdapterHandle = *mut c_void;

type FnCreateAdapter = unsafe extern "system" fn(
    name: PCWSTR,
    tunnel_type: PCWSTR,
    requested_guid: *const GUID,
) -> WgAdapterHandle;
type FnCloseAdapter = unsafe extern "system" fn(adapter: WgAdapterHandle);
type FnGetAdapterLuid = unsafe extern "system" fn(adapter: WgAdapterHandle, luid: *mut NET_LUID_LH);
type FnSetAdapterState = unsafe extern "system" fn(adapter: WgAdapterHandle, state: i32) -> BOOL;
type FnSetConfiguration = unsafe extern "system" fn(
    adapter: WgAdapterHandle,
    config: *const WgInterface,
    bytes: u32,
) -> BOOL;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub union WgAddressUnion {
    pub v4: IN_ADDR,
    pub v6: IN6_ADDR,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct WgAllowedIp {
    pub address: WgAddressUnion,
    pub address_family: ADDRESS_FAMILY,
    pub cidr: u8,
    pub flags: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct WgPeer {
    pub flags: u32,
    pub reserved: u32,
    pub public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    pub persistent_keepalive: u16,
    pub endpoint: SOCKADDR_INET,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_handshake: u64,
    pub allowed_ips_count: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct WgInterface {
    pub flags: u32,
    pub listen_port: u16,
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub peers_count: u32,
}

struct WireGuardApi {
    module: HMODULE,
    create_adapter: FnCreateAdapter,
    close_adapter: FnCloseAdapter,
    get_adapter_luid: FnGetAdapterLuid,
    set_adapter_state: FnSetAdapterState,
    set_configuration: FnSetConfiguration,
}

impl Drop for WireGuardApi {
    fn drop(&mut self) {
        if !self.module.0.is_null() {
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

unsafe fn load_sym<T>(module: HMODULE, name: &[u8]) -> Result<T, String> {
    let proc = GetProcAddress(module, windows::core::PCSTR(name.as_ptr()));
    let Some(p) = proc else {
        let label = std::str::from_utf8(name).unwrap_or("?").trim_end_matches('\0');
        return Err(format!("Missing export {label} in wireguard.dll"));
    };
    Ok(std::mem::transmute_copy(&p))
}

impl WireGuardApi {
    fn load(dll_path: &Path) -> Result<Self, String> {
        let wide = to_wide(&dll_path.to_string_lossy());
        unsafe {
            let module = LoadLibraryExW(
                PCWSTR(wide.as_ptr()),
                HANDLE::default(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
            .map_err(|e| format!("LoadLibraryExW({}) failed: {e}", dll_path.display()))?;

            let create_adapter = load_sym(module, b"WireGuardCreateAdapter\0")?;
            let close_adapter = load_sym(module, b"WireGuardCloseAdapter\0")?;
            let get_adapter_luid = load_sym(module, b"WireGuardGetAdapterLUID\0")?;
            let set_adapter_state = load_sym(module, b"WireGuardSetAdapterState\0")?;
            let set_configuration = load_sym(module, b"WireGuardSetConfiguration\0")?;

            Ok(Self {
                module,
                create_adapter,
                close_adapter,
                get_adapter_luid,
                set_adapter_state,
                set_configuration,
            })
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CidrIp {
    pub addr: IpAddr,
    pub prefix: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeWgConfig {
    pub private_key: [u8; 32],
    pub addresses: Vec<CidrIp>,
    pub dns_servers: Vec<IpAddr>,
    pub mtu: Option<u32>,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint_raw: String,
    pub allowed_ips: Vec<CidrIp>,
    pub persistent_keepalive: u16,
}

pub fn decode_base64_32(input: &str) -> Result<[u8; 32], String> {
    let raw = decode_base64(input.trim())?;
    if raw.len() != 32 {
        return Err(format!("Expected 32-byte key, got {} bytes", raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn decode_base64(s: &str) -> Result<Vec<u8>, String> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 || clean.is_empty() {
        return Err("Invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let a = val(chunk[0]).ok_or_else(|| "Invalid base64 char".to_string())?;
        let b = val(chunk[1]).ok_or_else(|| "Invalid base64 char".to_string())?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or_else(|| "Invalid base64 char".to_string())?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).ok_or_else(|| "Invalid base64 char".to_string())?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((bytes.len() + 2) / 3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn parse_cidr(token: &str) -> Result<CidrIp, String> {
    let t = token.trim();
    if let Some((ip_s, pfx_s)) = t.split_once('/') {
        let addr: IpAddr = ip_s
            .trim()
            .parse()
            .map_err(|e| format!("Invalid CIDR IP '{ip_s}': {e}"))?;
        let prefix: u8 = pfx_s
            .trim()
            .parse()
            .map_err(|e| format!("Invalid CIDR prefix '{pfx_s}': {e}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("Prefix {prefix} exceeds max {max}"));
        }
        Ok(CidrIp { addr, prefix })
    } else {
        let addr: IpAddr = t
            .parse()
            .map_err(|e| format!("Invalid IP '{t}': {e}"))?;
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        Ok(CidrIp { addr, prefix })
    }
}

pub fn parse_wg_conf(text: &str) -> Result<NativeWgConfig, String> {
    let mut section = String::new();
    let mut priv_key: Option<[u8; 32]> = None;
    let mut addresses = Vec::new();
    let mut dns_servers = Vec::new();
    let mut mtu: Option<u32> = None;
    let mut peer_pub: Option<[u8; 32]> = None;
    let mut psk: Option<[u8; 32]> = None;
    let mut endpoint = String::new();
    let mut allowed_ips = Vec::new();
    let mut keepalive: u16 = 25;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match (section.as_str(), key.as_str()) {
            ("interface", "privatekey") => priv_key = Some(decode_base64_32(val)?),
            ("interface", "address") => {
                for item in val.split(',').filter(|s| !s.trim().is_empty()) {
                    addresses.push(parse_cidr(item)?);
                }
            }
            ("interface", "dns") => {
                for item in val.split(',').filter(|s| !s.trim().is_empty()) {
                    if let Ok(ip) = item.trim().parse::<IpAddr>() {
                        dns_servers.push(ip);
                    }
                }
            }
            ("interface", "mtu") => {
                mtu = val.parse::<u32>().ok().filter(|&m| (576..=9000).contains(&m));
            }
            ("peer", "publickey") => peer_pub = Some(decode_base64_32(val)?),
            ("peer", "presharedkey") => psk = Some(decode_base64_32(val)?),
            ("peer", "endpoint") => endpoint = val.to_string(),
            ("peer", "allowedips") => {
                for item in val.split(',').filter(|s| !s.trim().is_empty()) {
                    allowed_ips.push(parse_cidr(item)?);
                }
            }
            ("peer", "persistentkeepalive") => {
                if let Ok(k) = val.parse::<u16>() {
                    keepalive = k;
                }
            }
            _ => {}
        }
    }

    if allowed_ips.is_empty() {
        allowed_ips.push(CidrIp {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
        });
    }

    Ok(NativeWgConfig {
        private_key: priv_key.ok_or_else(|| "Missing PrivateKey".to_string())?,
        addresses,
        dns_servers,
        mtu,
        peer_public_key: peer_pub.ok_or_else(|| "Missing Peer PublicKey".to_string())?,
        preshared_key: psk,
        endpoint_raw: {
            crate::setup::extract_endpoint_host_port(&endpoint)?;
            endpoint
        },
        allowed_ips,
        persistent_keepalive: keepalive,
    })
}

fn ipv4_to_in_addr(v4: Ipv4Addr) -> IN_ADDR {
    let o = v4.octets();
    let mut addr = IN_ADDR::default();
    addr.S_un.S_addr = u32::from_ne_bytes(o);
    addr
}

fn ipv6_to_in6_addr(v6: Ipv6Addr) -> IN6_ADDR {
    let mut addr = IN6_ADDR::default();
    addr.u.Byte = v6.octets();
    addr
}

fn socket_addr_to_sockaddr_inet(sa: SocketAddr) -> SOCKADDR_INET {
    let mut out = SOCKADDR_INET::default();
    match sa {
        SocketAddr::V4(v4) => {
            out.si_family = AF_INET;
            out.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: v4.port().to_be(),
                sin_addr: ipv4_to_in_addr(*v4.ip()),
                sin_zero: [0; 8],
            };
        }
        SocketAddr::V6(v6) => {
            out.si_family = AF_INET6;
            out.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: ipv6_to_in6_addr(*v6.ip()),
                ..Default::default()
            };
        }
    }
    out
}

fn build_config_blob(cfg: &NativeWgConfig, endpoint: SocketAddr) -> Vec<u8> {
    let iface = WgInterface {
        flags: WIREGUARD_INTERFACE_HAS_PRIVATE_KEY | WIREGUARD_INTERFACE_REPLACE_PEERS,
        listen_port: 0,
        private_key: cfg.private_key,
        public_key: [0u8; 32],
        peers_count: 1,
    };

    let mut peer_flags = WIREGUARD_PEER_HAS_PUBLIC_KEY
        | WIREGUARD_PEER_HAS_ENDPOINT
        | WIREGUARD_PEER_REPLACE_ALLOWED_IPS
        | WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE;
    let psk = if let Some(k) = cfg.preshared_key {
        peer_flags |= WIREGUARD_PEER_HAS_PRESHARED_KEY;
        k
    } else {
        [0u8; 32]
    };

    let peer = WgPeer {
        flags: peer_flags,
        reserved: 0,
        public_key: cfg.peer_public_key,
        preshared_key: psk,
        persistent_keepalive: cfg.persistent_keepalive,
        endpoint: socket_addr_to_sockaddr_inet(endpoint),
        tx_bytes: 0,
        rx_bytes: 0,
        last_handshake: 0,
        allowed_ips_count: cfg.allowed_ips.len() as u32,
    };

    let total = std::mem::size_of::<WgInterface>()
        + std::mem::size_of::<WgPeer>()
        + cfg.allowed_ips.len() * std::mem::size_of::<WgAllowedIp>();
    let mut buf = Vec::with_capacity(total);

    unsafe {
        let iface_bytes = std::slice::from_raw_parts(
            (&iface as *const WgInterface) as *const u8,
            std::mem::size_of::<WgInterface>(),
        );
        buf.extend_from_slice(iface_bytes);

        let peer_bytes = std::slice::from_raw_parts(
            (&peer as *const WgPeer) as *const u8,
            std::mem::size_of::<WgPeer>(),
        );
        buf.extend_from_slice(peer_bytes);

        for aip in &cfg.allowed_ips {
            let mut item = WgAllowedIp {
                address: WgAddressUnion {
                    v6: IN6_ADDR::default(),
                },
                address_family: if aip.addr.is_ipv4() { AF_INET } else { AF_INET6 },
                cidr: aip.prefix,
                flags: 0,
            };
            match aip.addr {
                IpAddr::V4(v4) => item.address.v4 = ipv4_to_in_addr(v4),
                IpAddr::V6(v6) => item.address.v6 = ipv6_to_in6_addr(v6),
            }
            let item_bytes = std::slice::from_raw_parts(
                (&item as *const WgAllowedIp) as *const u8,
                std::mem::size_of::<WgAllowedIp>(),
            );
            buf.extend_from_slice(item_bytes);
        }
    }
    buf
}

fn format_guid(g: &GUID) -> String {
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

fn set_adapter_dns(guid: &GUID, dns: &[IpAddr]) {
    let gstr = format_guid(guid);
    let v4_dns: Vec<String> = dns
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4.to_string()),
            _ => None,
        })
        .collect();
    let v6_dns: Vec<String> = dns
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V6(v6) => Some(v6.to_string()),
            _ => None,
        })
        .collect();

    for (sub_root, list) in [
        (
            format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{gstr}"),
            v4_dns,
        ),
        (
            format!(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{gstr}"),
            v6_dns,
        ),
    ] {
        unsafe {
            let wsub = to_wide(&sub_root);
            let mut hkey = HKEY::default();
            if RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wsub.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            )
            .is_ok()
            {
                let wname = to_wide("NameServer");
                if list.is_empty() {
                    let _ = RegDeleteValueW(hkey, PCWSTR(wname.as_ptr()));
                } else {
                    let joined = to_wide(&list.join(","));
                    let bytes = std::slice::from_raw_parts(
                        joined.as_ptr() as *const u8,
                        joined.len() * std::mem::size_of::<u16>(),
                    );
                    let _ = RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), 0, REG_SZ, Some(bytes));
                }
                let _ = RegCloseKey(hkey);
            }
        }
    }
    unsafe {
        let _ = DnsFlushResolverCache();
    }
}

fn clear_adapter_dns(guid: &GUID) {
    let gstr = format_guid(guid);
    for sub in [
        format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{gstr}"),
        format!(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{gstr}"),
    ] {
        unsafe {
            let wsub = to_wide(&sub);
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wsub.as_ptr()),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
            .is_ok()
            {
                let wname = to_wide("NameServer");
                let _ = RegDeleteValueW(hkey, PCWSTR(wname.as_ptr()));
                let _ = RegCloseKey(hkey);
            }
        }
    }
    unsafe {
        let _ = DnsFlushResolverCache();
    }
}

fn make_prefix_dest(ip: IpAddr, prefix: u8) -> windows::Win32::NetworkManagement::IpHelper::IP_ADDRESS_PREFIX {
    let mut dst = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v4) => {
            let mut addr = v4;
            if prefix == 0 {
                addr = Ipv4Addr::UNSPECIFIED;
            }
            dst.si_family = AF_INET;
            dst.Ipv4.sin_family = AF_INET;
            dst.Ipv4.sin_addr = ipv4_to_in_addr(addr);
        }
        IpAddr::V6(v6) => {
            let mut addr = v6;
            if prefix == 0 {
                addr = Ipv6Addr::UNSPECIFIED;
            }
            dst.si_family = AF_INET6;
            dst.Ipv6.sin6_family = AF_INET6;
            dst.Ipv6.sin6_addr = ipv6_to_in6_addr(addr);
        }
    }
    windows::Win32::NetworkManagement::IpHelper::IP_ADDRESS_PREFIX {
        Prefix: dst,
        PrefixLength: prefix,
    }
}

fn configure_luid_ip_and_routes(
    luid: NET_LUID_LH,
    cfg: &NativeWgConfig,
    endpoint: SocketAddr,
    secondary: bool,
) -> Result<Option<MIB_IPFORWARD_ROW2>, String> {
    unsafe {
        let mut has_v4 = false;
        let mut has_v6 = false;
        for addr in &cfg.addresses {
            let mut row = MIB_UNICASTIPADDRESS_ROW::default();
            InitializeUnicastIpAddressEntry(&mut row);
            row.InterfaceLuid = luid;
            row.OnLinkPrefixLength = addr.prefix;
            row.DadState = IpDadStatePreferred;
            row.SkipAsSource = secondary.into();
            match addr.addr {
                IpAddr::V4(v4) => {
                    has_v4 = true;
                    row.Address.si_family = AF_INET;
                    row.Address.Ipv4.sin_family = AF_INET;
                    row.Address.Ipv4.sin_addr = ipv4_to_in_addr(v4);
                }
                IpAddr::V6(v6) => {
                    has_v6 = true;
                    row.Address.si_family = AF_INET6;
                    row.Address.Ipv6.sin6_family = AF_INET6;
                    row.Address.Ipv6.sin6_addr = ipv6_to_in6_addr(v6);
                }
            }
            let status = CreateUnicastIpAddressEntry(&row);
            if status != NO_ERROR {
                return Err(format!("Tunnel address setup failed: Windows error {}", status.0));
            }
        }

        let metric = if secondary { 500 } else { 0 };
        let mtu = cfg.mtu.unwrap_or(1420);
        for fam in [
            has_v4.then_some(AF_INET),
            has_v6.then_some(AF_INET6),
        ]
        .into_iter()
        .flatten()
        {
            let mut if_row = MIB_IPINTERFACE_ROW::default();
            InitializeIpInterfaceEntry(&mut if_row);
            if_row.Family = fam;
            if_row.InterfaceLuid = luid;
            if GetIpInterfaceEntry(&mut if_row).is_ok() {
                if_row.UseAutomaticMetric = false.into();
                if_row.Metric = metric;
                if_row.NlMtu = mtu;
                if !secondary {
                    if_row.SitePrefixLength = 0;
                }
                let _ = SetIpInterfaceEntry(&mut if_row);
            }
        }

        // In full-tunnel mode, add an explicit physical bypass route to the VPN endpoint BEFORE adding 0.0.0.0/0
        let mut bypass_row: Option<MIB_IPFORWARD_ROW2> = None;
        if !secondary {
            let mut dst = SOCKADDR_INET::default();
            match endpoint.ip() {
                IpAddr::V4(v4) => {
                    dst.si_family = AF_INET;
                    dst.Ipv4.sin_family = AF_INET;
                    dst.Ipv4.sin_addr = ipv4_to_in_addr(v4);
                }
                IpAddr::V6(v6) => {
                    dst.si_family = AF_INET6;
                    dst.Ipv6.sin6_family = AF_INET6;
                    dst.Ipv6.sin6_addr = ipv6_to_in6_addr(v6);
                }
            }
            let mut best_route = MIB_IPFORWARD_ROW2::default();
            let mut best_src = SOCKADDR_INET::default();
            if GetBestRoute2(
                None,
                0,
                None,
                &dst,
                0,
                &mut best_route,
                &mut best_src,
            )
            .is_ok()
            {
                let mut host_route = MIB_IPFORWARD_ROW2::default();
                InitializeIpForwardEntry(&mut host_route);
                host_route.InterfaceLuid = best_route.InterfaceLuid;
                host_route.InterfaceIndex = best_route.InterfaceIndex;
                host_route.DestinationPrefix = make_prefix_dest(
                    endpoint.ip(),
                    if endpoint.is_ipv4() { 32 } else { 128 },
                );
                host_route.NextHop = best_route.NextHop;
                host_route.Metric = 1;
                if CreateIpForwardEntry2(&host_route).is_ok() {
                    bypass_row = Some(host_route);
                }
            }

            let mut guid = GUID::default();
            if ConvertInterfaceLuidToGuid(&luid, &mut guid) == NO_ERROR {
                set_adapter_dns(&guid, &cfg.dns_servers);
            }
        }

        // Add tunnel routes
        for aip in &cfg.allowed_ips {
            let mut r = MIB_IPFORWARD_ROW2::default();
            InitializeIpForwardEntry(&mut r);
            r.InterfaceLuid = luid;
            r.DestinationPrefix = make_prefix_dest(aip.addr, aip.prefix);
            r.NextHop.si_family = if aip.addr.is_ipv4() { AF_INET } else { AF_INET6 };
            r.Metric = if secondary { 500 } else { 0 };
            let status = CreateIpForwardEntry2(&r);
            // Windows may already have added the exact connected route.
            if status != NO_ERROR && status.0 != 5010 {
                if let Some(bypass) = bypass_row.as_ref() {
                    let _ = DeleteIpForwardEntry2(bypass);
                }
                return Err(format!("Tunnel route setup failed: Windows error {}", status.0));
            }
        }

        Ok(bypass_row)
    }
}

/// Source addresses and interface indexes for an Adaptive tunnel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdapterBinding {
    pub v4: Option<(u32, Ipv4Addr)>,
    pub v6: Option<(u32, Ipv6Addr)>,
}

fn extract_adapter_binding(cur: &IP_ADAPTER_ADDRESSES_LH) -> Option<AdapterBinding> {
    let if_v4 = unsafe { cur.Anonymous1.Anonymous.IfIndex };
    let if_v6 = cur.Ipv6IfIndex;
    let mut binding = AdapterBinding::default();
    let mut address = cur.FirstUnicastAddress;
    while let Some(entry) = unsafe { address.as_ref() } {
        let socket = entry.Address.lpSockaddr;
        if entry.DadState == IpDadStatePreferred && !socket.is_null() {
            let len = entry.Address.iSockaddrLength as usize;
            unsafe {
                match (*socket).sa_family {
                    AF_INET if if_v4 != 0 && len >= size_of::<SOCKADDR_IN>() => {
                        let addr = (*socket.cast::<SOCKADDR_IN>()).sin_addr;
                        let ip = Ipv4Addr::from(addr.S_un.S_addr.to_ne_bytes());
                        if !ip.is_unspecified() && !ip.is_link_local() {
                            binding.v4 = Some((if_v4, ip));
                        }
                    }
                    AF_INET6 if if_v6 != 0 && len >= size_of::<SOCKADDR_IN6>() => {
                        let addr = (*socket.cast::<SOCKADDR_IN6>()).sin6_addr;
                        let ip = Ipv6Addr::from(addr.u.Byte);
                        if !ip.is_unspecified() && !ip.is_unicast_link_local() {
                            binding.v6 = Some((if_v6, ip));
                        }
                    }
                    _ => (),
                }
            }
        }
        address = entry.Next;
    }
    (binding.v4.is_some() || binding.v6.is_some()).then_some(binding)
}

fn find_adapter_binding(matcher: impl Fn(&IP_ADAPTER_ADDRESSES_LH) -> bool) -> Option<AdapterBinding> {
    unsafe {
        let mut size: u32 = 16384;
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let ret = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        );
        if ret == 111 /* ERROR_BUFFER_OVERFLOW */ {
            buf.resize((size as usize).div_ceil(8), 0);
            let ret2 = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            );
            if ret2 != 0 {
                return None;
            }
        } else if ret != 0 {
            return None;
        }

        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            let cur = &*ptr;
            if matcher(cur) {
                if let Some(binding) = extract_adapter_binding(cur) {
                    return Some(binding);
                }
            }
            ptr = cur.Next;
        }
        None
    }
}

pub fn adapter_binding_by_name(friendly_name: &str) -> Option<AdapterBinding> {
    find_adapter_binding(|cur| unsafe {
        !cur.FriendlyName.0.is_null()
            && cur
                .FriendlyName
                .to_string()
                .unwrap_or_default()
                .eq_ignore_ascii_case(friendly_name)
    })
}

pub fn adapter_binding_by_description_prefix(prefix: &str) -> Option<AdapterBinding> {
    let needle = prefix.to_ascii_lowercase();
    find_adapter_binding(|cur| unsafe {
        if cur.OperStatus.0 != 1 {
            return false;
        }
        let desc = if cur.Description.0.is_null() {
            String::new()
        } else {
            cur.Description.to_string().unwrap_or_default()
        };
        let friendly = if cur.FriendlyName.0.is_null() {
            String::new()
        } else {
            cur.FriendlyName.to_string().unwrap_or_default()
        };
        desc.to_ascii_lowercase().contains(&needle)
            || friendly.to_ascii_lowercase().contains(&needle)
    })
}

// ============================================================================
// SCM WireGuardNT Host Service
// ============================================================================

static WG_STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
static WG_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static WG_SERVICE_PARAMS: Mutex<(String, bool)> = Mutex::new((String::new(), false));

fn append_wg_log(msg: &str) {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("setup.log"))
    {
        let _ = writeln!(f, "[{}] [wgnt-svc] {msg}", local_timestamp());
    }
}

unsafe fn set_wg_status(state: SERVICE_STATUS_CURRENT_STATE, wait_hint_ms: u32, exit_code: u32) {
    let raw = WG_STATUS_HANDLE.load(Ordering::SeqCst);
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

unsafe extern "system" fn wg_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_wg_status(SERVICE_STOP_PENDING, 5000, 0);
            let ev = WG_STOP_EVENT.load(Ordering::SeqCst);
            if ev != 0 {
                let _ = SetEvent(HANDLE(ev as *mut c_void));
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

unsafe extern "system" fn wg_service_main(_argc: u32, _argv: *mut PWSTR) {
    let (tunnel_name, secondary) = WG_SERVICE_PARAMS.lock().unwrap().clone();
    let svc_name = if secondary {
        format!("LarpWgTunnel${tunnel_name}_sec")
    } else {
        format!("LarpWgTunnel${tunnel_name}")
    };
    let w_svc = to_wide(&svc_name);
    let Ok(h_stat) =
        RegisterServiceCtrlHandlerExW(PCWSTR(w_svc.as_ptr()), Some(wg_ctrl_handler), None)
    else {
        return;
    };
    WG_STATUS_HANDLE.store(h_stat.0 as isize, Ordering::SeqCst);
    set_wg_status(SERVICE_START_PENDING, 5000, 0);

    let dll_path = Path::new(PROGRAMDATA_WG_DLL);
    if !dll_path.is_file() {
        append_wg_log("wireguard.dll missing in ACL-locked C:\\ProgramData\\LARP");
        set_wg_status(SERVICE_STOPPED, 0, 2);
        return;
    }
    let api = match WireGuardApi::load(dll_path) {
        Ok(a) => a,
        Err(e) => {
            append_wg_log(&e);
            set_wg_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };

    let conf_path = PathBuf::from(PROGRAMDATA_DIR).join(format!("{tunnel_name}.conf"));
    let conf_raw = match fs::read_to_string(&conf_path) {
        Ok(s) => s,
        Err(e) => {
            append_wg_log(&format!("Failed reading {}: {e}", conf_path.display()));
            set_wg_status(SERVICE_STOPPED, 0, 2);
            return;
        }
    };
    let cfg = match parse_wg_conf(&conf_raw) {
        Ok(c) => c,
        Err(e) => {
            append_wg_log(&format!("Config parse error: {e}"));
            set_wg_status(SERVICE_STOPPED, 0, 13);
            return;
        }
    };

    let resolved = cfg.endpoint_raw.to_socket_addrs().ok().and_then(|mut addrs| {
        let first = addrs.next()?;
        if tunnel_name == "larp_warp" && first.is_ipv6() {
            addrs.find(SocketAddr::is_ipv4).or(Some(first))
        } else {
            Some(first)
        }
    });
    let endpoint: SocketAddr = match resolved {
        Some(sa) => sa,
        None => {
            append_wg_log(&format!("Failed resolving endpoint {}", cfg.endpoint_raw));
            set_wg_status(SERVICE_STOPPED, 0, 11001);
            return;
        }
    };

    let ev = match CreateEventW(None, true, false, PCWSTR::null()) {
        Ok(h) => h,
        Err(_) => {
            set_wg_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };
    WG_STOP_EVENT.store(ev.0 as isize, Ordering::SeqCst);

    let adapter_name = if secondary {
        format!("LARP-{tunnel_name}-sec")
    } else {
        format!("LARP-{tunnel_name}")
    };
    let w_name = to_wide(&adapter_name);
    let w_type = to_wide("LARP WireGuard");
    let adapter = (api.create_adapter)(PCWSTR(w_name.as_ptr()), PCWSTR(w_type.as_ptr()), std::ptr::null());
    if adapter.is_null() {
        append_wg_log(&format!("WireGuardCreateAdapter({adapter_name}) failed"));
        let _ = CloseHandle(ev);
        set_wg_status(SERVICE_STOPPED, 0, 5);
        return;
    }

    let mut luid = NET_LUID_LH::default();
    (api.get_adapter_luid)(adapter, &mut luid);

    let blob = build_config_blob(&cfg, endpoint);
    let ok_cfg = (api.set_configuration)(adapter, blob.as_ptr() as *const WgInterface, blob.len() as u32);
    let ok_up = ok_cfg.as_bool() && (api.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_UP).as_bool();
    if !ok_up {
        append_wg_log(&format!("WireGuard configuration/up failed for {adapter_name}"));
        (api.close_adapter)(adapter);
        let _ = CloseHandle(ev);
        set_wg_status(SERVICE_STOPPED, 0, 5);
        return;
    }

    let bypass_row = match configure_luid_ip_and_routes(luid, &cfg, endpoint, secondary) {
        Ok(b) => b,
        Err(e) => {
            append_wg_log(&format!("IP/route setup failed: {e}"));
            let _ = (api.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_DOWN);
            (api.close_adapter)(adapter);
            let _ = CloseHandle(ev);
            set_wg_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };

    append_wg_log(&format!(
        "Adapter {adapter_name} UP (endpoint={}, secondary={secondary})",
        endpoint
    ));
    set_wg_status(SERVICE_RUNNING, 0, 0);

    // Zero CPU wait until SCM stop/shutdown
    let _ = WaitForSingleObject(ev, INFINITE);

    if let Some(row) = bypass_row {
        let _ = DeleteIpForwardEntry2(&row);
    }
    if !secondary {
        let mut guid = GUID::default();
        if ConvertInterfaceLuidToGuid(&luid, &mut guid) == NO_ERROR {
            clear_adapter_dns(&guid);
        }
    }
    let _ = (api.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_DOWN);
    (api.close_adapter)(adapter);
    let _ = CloseHandle(ev);
    WG_STOP_EVENT.store(0, Ordering::SeqCst);
    set_wg_status(SERVICE_STOPPED, 0, 0);
}

/// Hosts an embedded WireGuardNT adapter under Windows SCM (zero external wireguard.exe).
pub fn run_wg_service(tunnel_name: &str, secondary: bool) -> i32 {
    if !is_valid_tunnel_name(tunnel_name) {
        append_wg_log(&format!("Rejected invalid tunnel name: {tunnel_name}"));
        return 1;
    }
    *WG_SERVICE_PARAMS.lock().unwrap() = (tunnel_name.to_string(), secondary);
    unsafe {
        let svc_name = if secondary {
            format!("LarpWgTunnel${tunnel_name}_sec")
        } else {
            format!("LarpWgTunnel${tunnel_name}")
        };
        let mut svc_buf = to_wide(&svc_name);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(svc_buf.as_mut_ptr()),
                lpServiceProc: Some(wg_service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        if let Err(e) = StartServiceCtrlDispatcherW(table.as_ptr()) {
            append_wg_log(&format!("StartServiceCtrlDispatcherW failed: {e}"));
            return 1;
        }
    }
    let _ = IPPROTO_TCP;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_struct_sizes_match_wireguard_h() {
        assert_eq!(std::mem::size_of::<WgAllowedIp>(), 24);
        assert_eq!(std::mem::size_of::<WgPeer>(), 136);
        assert_eq!(std::mem::size_of::<WgInterface>(), 80);
    }

    #[test]
    fn base64_key_roundtrip() {
        let raw = [0x42u8; 32];
        let b64 = encode_base64(&raw);
        let dec = decode_base64_32(&b64).expect("valid key");
        assert_eq!(dec, raw);
        assert!(decode_base64_32("AAAA").is_err());
    }

    #[test]
    fn parses_wireguard_conf_v4_v6_dns_mtu() {
        let sample = "[Interface]\n\
                      PrivateKey = QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\n\
                      Address = 172.16.0.2/32, 2606:4700:110::2/128\n\
                      DNS = 1.1.1.1, 2606:4700:4700::1111\n\
                      MTU = 1280\n\
                      [Peer]\n\
                      PublicKey = Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=\n\
                      AllowedIPs = 0.0.0.0/0, ::/0\n\
                      Endpoint = 198.51.100.10:2408\n\
                      PersistentKeepalive = 25\n";
        let cfg = parse_wg_conf(sample).expect("valid conf");
        assert_eq!(cfg.addresses.len(), 2);
        assert_eq!(cfg.dns_servers.len(), 2);
        assert_eq!(cfg.mtu, Some(1280));
        assert_eq!(cfg.allowed_ips.len(), 2);
        assert_eq!(cfg.endpoint_raw, "198.51.100.10:2408");
        assert_eq!(cfg.persistent_keepalive, 25);
    }

    #[test]
    fn wireguard_dll_exports_match_exact_case() {
        let required = [
            "WireGuardCreateAdapter",
            "WireGuardCloseAdapter",
            "WireGuardGetAdapterLUID",
            "WireGuardSetAdapterState",
            "WireGuardSetConfiguration",
        ];
        let dll = Path::new("drivers/amd64/wireguard.dll");
        if dll.is_file() {
            let bytes = fs::read(dll).expect("read wireguard.dll");
            let ascii = String::from_utf8_lossy(&bytes);
            for sym in required {
                assert!(ascii.contains(sym), "missing exact export {sym} in wireguard.dll");
            }
        }
    }
}
