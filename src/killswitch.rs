use crate::config::{local_timestamp, to_wide, PROGRAMDATA_DIR, SVC_KILLSWITCH};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, NO_ERROR};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmSubLayerAdd0, FWPM_CONDITION_FLAGS, FWPM_CONDITION_INTERFACE_TYPE, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_NONE, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_EMPTY,
    FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT16, FWP_UINT32, FWP_UINT8,
    FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject, INFINITE};

const KS_STATE_FILE: &str = "killswitch.state";
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_TUNNEL: u32 = 131;

static KS_STOP_REQ: AtomicBool = AtomicBool::new(false);
static KS_STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
static KS_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);

const LARP_KS_SUBLAYER_GUID: GUID = GUID::from_u128(0x9b5a6842_3d81_48b0_a453_112233445566);

pub fn killswitch_state_path() -> PathBuf {
    PathBuf::from(PROGRAMDATA_DIR).join(KS_STATE_FILE)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KillSwitchRules {
    pub allow_warp: bool,
    pub endpoints: Vec<IpAddr>,
}

pub fn serialize_killswitch_state(rules: &KillSwitchRules) -> String {
    let mut out = String::from("# LARP WFP KillSwitch Allowlist\n");
    out.push_str(&format!(
        "allow_warp={}\n",
        if rules.allow_warp { 1 } else { 0 }
    ));
    for ip in &rules.endpoints {
        out.push_str(&format!("endpoint={ip}\n"));
    }
    out
}

pub fn parse_killswitch_state(raw: &str) -> KillSwitchRules {
    let mut rules = KillSwitchRules::default();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            match k.trim() {
                "allow_warp" => rules.allow_warp = v.trim() == "1",
                "endpoint" => {
                    if let Ok(ip) = IpAddr::from_str(v.trim()) {
                        if !rules.endpoints.contains(&ip) {
                            rules.endpoints.push(ip);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    rules
}

fn append_ks_log(msg: &str) {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("setup.log"))
    {
        let _ = writeln!(f, "[{}] [killswitch] {msg}", local_timestamp());
    }
}

unsafe fn set_ks_status(state: SERVICE_STATUS_CURRENT_STATE, wait_hint_ms: u32, exit_code: u32) {
    let raw = KS_STATUS_HANDLE.load(Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let handle = SERVICE_STATUS_HANDLE(raw as *mut core::ffi::c_void);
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

unsafe extern "system" fn ks_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            KS_STOP_REQ.store(true, Ordering::SeqCst);
            let ev = KS_STOP_EVENT.load(Ordering::SeqCst);
            if ev != 0 {
                let _ = SetEvent(HANDLE(ev as *mut core::ffi::c_void));
            }
            set_ks_status(SERVICE_STOP_PENDING, 4000, 0);
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

unsafe fn add_filter(
    engine: HANDLE,
    layer: GUID,
    name: &str,
    permit: bool,
    conds: &mut [FWPM_FILTER_CONDITION0],
) -> u32 {
    let mut w_name = to_wide(name);
    let mut filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(w_name.as_mut_ptr()),
            description: PWSTR::null(),
        },
        flags: FWPM_FILTER_FLAG_NONE,
        layerKey: layer,
        subLayerKey: LARP_KS_SUBLAYER_GUID,
        numFilterConditions: conds.len() as u32,
        filterCondition: if conds.is_empty() {
            std::ptr::null_mut()
        } else {
            conds.as_mut_ptr()
        },
        ..Default::default()
    };
    filter.weight.r#type = FWP_EMPTY;
    filter.action.r#type = if permit {
        FWP_ACTION_PERMIT
    } else {
        FWP_ACTION_BLOCK
    };
    FwpmFilterAdd0(engine, &filter, None, None)
}

fn ipv4_mask_from_prefix(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

unsafe fn add_v4_cidr_permit(engine: HANDLE, name: &str, ip: Ipv4Addr, prefix: u8) {
    let mut mask_val = FWP_V4_ADDR_AND_MASK {
        addr: u32::from_be_bytes(ip.octets()),
        mask: ipv4_mask_from_prefix(prefix),
    };
    let mut cond = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        ..Default::default()
    };
    cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
    cond.conditionValue.Anonymous.v4AddrMask = &mut mask_val;
    let rc = add_filter(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V4, name, true, &mut [cond]);
    if rc != 0 {
        append_ks_log(&format!("add_v4_cidr_permit({name}) rc=0x{rc:08x}"));
    }
}

unsafe fn add_v6_cidr_permit(engine: HANDLE, name: &str, ip: Ipv6Addr, prefix: u8) {
    let mut mask_val = FWP_V6_ADDR_AND_MASK {
        addr: ip.octets(),
        prefixLength: prefix,
    };
    let mut cond = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        ..Default::default()
    };
    cond.conditionValue.r#type = FWP_V6_ADDR_MASK;
    cond.conditionValue.Anonymous.v6AddrMask = &mut mask_val;
    let rc = add_filter(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V6, name, true, &mut [cond]);
    if rc != 0 {
        append_ks_log(&format!("add_v6_cidr_permit({name}) rc=0x{rc:08x}"));
    }
}

unsafe fn add_loopback_permits(engine: HANDLE) {
    for (layer, name) in [
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "LARP Loopback V4"),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "LARP Loopback V6"),
    ] {
        let mut cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_ALL_SET,
            ..Default::default()
        };
        cond.conditionValue.r#type = FWP_UINT32;
        cond.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        let _ = add_filter(engine, layer, name, true, &mut [cond]);
    }
}

unsafe fn add_interface_type_permits(engine: HANDLE, if_type: u32, label: &str) {
    for (layer, tag) in [
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "V4"),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "V6"),
    ] {
        let mut cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_INTERFACE_TYPE,
            matchType: FWP_MATCH_EQUAL,
            ..Default::default()
        };
        cond.conditionValue.r#type = FWP_UINT32;
        cond.conditionValue.Anonymous.uint32 = if_type;
        let rc = add_filter(
            engine,
            layer,
            &format!("LARP Tunnel IfType {label} {tag}"),
            true,
            &mut [cond],
        );
        if rc != 0 {
            append_ks_log(&format!("iftype {if_type} {tag} rc=0x{rc:08x}"));
        }
    }
}

unsafe fn add_dhcp_permits(engine: HANDLE) {
    for (layer, ports) in [
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, [67u16, 68u16]),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, [546u16, 547u16]),
    ] {
        for port in ports {
            let mut c_proto = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                ..Default::default()
            };
            c_proto.conditionValue.r#type = FWP_UINT8;
            c_proto.conditionValue.Anonymous.uint8 = 17; // IPPROTO_UDP

            let mut c_port = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                ..Default::default()
            };
            c_port.conditionValue.r#type = FWP_UINT16;
            c_port.conditionValue.Anonymous.uint16 = port;

            let _ = add_filter(
                engine,
                layer,
                &format!("LARP DHCP UDP {port}"),
                true,
                &mut [c_proto, c_port],
            );
        }
    }
}

unsafe fn install_dynamic_killswitch_filters(engine: HANDLE, rules: &KillSwitchRules) -> bool {
    let mut w_sl = to_wide("LARP Dynamic KillSwitch SubLayer");
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: LARP_KS_SUBLAYER_GUID,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(w_sl.as_mut_ptr()),
            description: PWSTR::null(),
        },
        weight: u16::MAX,
        ..Default::default()
    };
    let sl_rc = FwpmSubLayerAdd0(engine, &sublayer, None);
    if sl_rc != 0 {
        append_ks_log(&format!("FwpmSubLayerAdd0 failed rc=0x{sl_rc:08x}"));
        return false;
    }

    // Permit Loopback + LAN/Link-Local/Multicast + DHCP + Virtual Tunnel Adapters + VPN/WARP Endpoints
    add_loopback_permits(engine);
    add_dhcp_permits(engine);

    add_v4_cidr_permit(engine, "LARP LAN 10/8", Ipv4Addr::new(10, 0, 0, 0), 8);
    add_v4_cidr_permit(engine, "LARP LAN 172.16/12", Ipv4Addr::new(172, 16, 0, 0), 12);
    add_v4_cidr_permit(engine, "LARP LAN 192.168/16", Ipv4Addr::new(192, 168, 0, 0), 16);
    add_v4_cidr_permit(engine, "LARP LinkLocal V4", Ipv4Addr::new(169, 254, 0, 0), 16);
    add_v4_cidr_permit(engine, "LARP Multicast V4", Ipv4Addr::new(224, 0, 0, 0), 4);

    add_v6_cidr_permit(engine, "LARP LinkLocal V6", Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10);
    add_v6_cidr_permit(engine, "LARP ULA V6", Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7);
    add_v6_cidr_permit(engine, "LARP Multicast V6", Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8);

    add_interface_type_permits(engine, IF_TYPE_PROP_VIRTUAL, "PropVirtual");
    add_interface_type_permits(engine, IF_TYPE_TUNNEL, "Tunnel");

    if rules.allow_warp {
        // Cloudflare WARP MASQUE/WG ingress (162.159.192.0/21, 188.114.96.0/22) & client bootstrap API (162.159.137.0/24)
        add_v4_cidr_permit(engine, "LARP WARP Ingress V4", Ipv4Addr::new(162, 159, 192, 0), 21);
        add_v4_cidr_permit(engine, "LARP WARP Anycast Alt V4", Ipv4Addr::new(188, 114, 96, 0), 22);
        add_v4_cidr_permit(engine, "LARP WARP ClientCfg V4", Ipv4Addr::new(162, 159, 137, 0), 24);
        add_v6_cidr_permit(
            engine,
            "LARP WARP Ingress V6",
            Ipv6Addr::new(0x2606, 0x4700, 0x00d0, 0, 0, 0, 0, 0),
            44,
        );
    }

    for (idx, ip) in rules.endpoints.iter().enumerate() {
        match ip {
            IpAddr::V4(v4) => add_v4_cidr_permit(engine, &format!("LARP VPN EP {idx}"), *v4, 32),
            IpAddr::V6(v6) => add_v6_cidr_permit(engine, &format!("LARP VPN EP {idx}"), *v6, 128),
        }
    }

    // Block all other outbound internet connections on physical adapters
    let rc4 = add_filter(
        engine,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        "LARP KillSwitch Block Non-Tunnel V4",
        false,
        &mut [],
    );
    let rc6 = add_filter(
        engine,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        "LARP KillSwitch Block Non-Tunnel V6",
        false,
        &mut [],
    );
    if rc4 != 0 || rc6 != 0 {
        append_ks_log(&format!("Block filter error v4=0x{rc4:08x} v6=0x{rc6:08x}"));
        return false;
    }

    true
}

unsafe extern "system" fn ks_service_main(
    _argc: u32,
    _argv: *mut PWSTR,
) {
    let w_svc = to_wide(SVC_KILLSWITCH);
    let Ok(h_stat) =
        RegisterServiceCtrlHandlerExW(PCWSTR(w_svc.as_ptr()), Some(ks_ctrl_handler), None)
    else {
        return;
    };
    KS_STATUS_HANDLE.store(h_stat.0 as isize, Ordering::SeqCst);
    set_ks_status(SERVICE_START_PENDING, 4000, 0);

    let rules = fs::read_to_string(killswitch_state_path())
        .map(|s| parse_killswitch_state(&s))
        .unwrap_or_default();

    let mut w_sess_name = to_wide("LARP Dynamic KillSwitch Session");
    let session = FWPM_SESSION0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(w_sess_name.as_mut_ptr()),
            description: PWSTR::null(),
        },
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        ..Default::default()
    };

    let mut engine = HANDLE::default();
    let open_rc = FwpmEngineOpen0(
        PCWSTR::null(),
        RPC_C_AUTHN_WINNT,
        None,
        Some(&session),
        &mut engine,
    );
    if open_rc != 0 || engine.is_invalid() {
        append_ks_log(&format!("FwpmEngineOpen0 failed rc=0x{open_rc:08x}"));
        set_ks_status(SERVICE_STOPPED, 0, open_rc);
        return;
    }

    if !install_dynamic_killswitch_filters(engine, &rules) {
        let _ = FwpmEngineClose0(engine);
        set_ks_status(SERVICE_STOPPED, 0, 5);
        return;
    }

    let Ok(stop_ev) = CreateEventW(None, true, false, PCWSTR::null()) else {
        let _ = FwpmEngineClose0(engine);
        set_ks_status(SERVICE_STOPPED, 0, 5);
        return;
    };
    KS_STOP_EVENT.store(stop_ev.0 as isize, Ordering::SeqCst);

    set_ks_status(SERVICE_RUNNING, 0, 0);
    append_ks_log(&format!(
        "Dynamic WFP killswitch engaged (allow_warp={}, endpoints={})",
        rules.allow_warp,
        rules.endpoints.len()
    ));

    if !KS_STOP_REQ.load(Ordering::SeqCst) {
        let _ = WaitForSingleObject(stop_ev, INFINITE);
    }

    KS_STOP_EVENT.store(0, Ordering::SeqCst);
    let _ = CloseHandle(stop_ev);
    let _ = FwpmEngineClose0(engine);
    append_ks_log("Dynamic WFP killswitch released");
    set_ks_status(SERVICE_STOPPED, 0, 0);
}

/// Hosts the crash-safe dynamic WFP Kill Switch service (`FWPM_SESSION_FLAG_DYNAMIC`).
pub fn run_killswitch_service() -> i32 {
    KS_STOP_REQ.store(false, Ordering::SeqCst);
    unsafe {
        let mut svc_buf = to_wide(SVC_KILLSWITCH);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(svc_buf.as_mut_ptr()),
                lpServiceProc: Some(ks_service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        if let Err(e) = StartServiceCtrlDispatcherW(table.as_ptr()) {
            append_ks_log(&format!("StartServiceCtrlDispatcherW failed: {e}"));
            return 1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_and_validates_killswitch_state() {
        let rules = KillSwitchRules {
            allow_warp: true,
            endpoints: vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            ],
        };
        let raw = serialize_killswitch_state(&rules);
        let parsed = parse_killswitch_state(&format!("{raw}endpoint=not_an_ip\nendpoint=198.51.100.10\n"));
        assert_eq!(parsed, rules);
    }

    #[test]
    fn computes_ipv4_subnet_masks() {
        assert_eq!(ipv4_mask_from_prefix(0), 0);
        assert_eq!(ipv4_mask_from_prefix(8), 0xFF00_0000);
        assert_eq!(ipv4_mask_from_prefix(12), 0xFFF0_0000);
        assert_eq!(ipv4_mask_from_prefix(16), 0xFFFF_0000);
        assert_eq!(ipv4_mask_from_prefix(32), 0xFFFF_FFFF);
    }
}
