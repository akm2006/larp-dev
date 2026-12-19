use crate::config::{local_timestamp, openvpn_exe_path, to_wide, PROGRAMDATA_DIR};
use crate::netutil::lock_or_recover;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, NO_ERROR};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static OVPN_STOP_REQ: AtomicBool = AtomicBool::new(false);
static OVPN_STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
static OVPN_SECONDARY: AtomicBool = AtomicBool::new(false);
static OVPN_TUNNEL_NAME: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static OVPN_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);

pub fn is_valid_tunnel_name(name: &str) -> bool {
    name.starts_with("larp_")
        && name.len() <= 40
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn append_svc_log(msg: &str) {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("setup.log"))
    {
        let _ = writeln!(f, "[{}] [ovpn-svc] {msg}", local_timestamp());
    }
}

unsafe fn set_ovpn_status(state: SERVICE_STATUS_CURRENT_STATE, wait_hint_ms: u32, exit_code: u32) {
    let raw = OVPN_STATUS_HANDLE.load(Ordering::SeqCst);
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

unsafe extern "system" fn ovpn_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            OVPN_STOP_REQ.store(true, Ordering::SeqCst);
            let ev = OVPN_STOP_EVENT.load(Ordering::SeqCst);
            if ev != 0 {
                let _ = SetEvent(HANDLE(ev as *mut core::ffi::c_void));
            }
            set_ovpn_status(SERVICE_STOP_PENDING, 8000, 0);
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

unsafe extern "system" fn ovpn_service_main(
    _argc: u32,
    _argv: *mut windows::core::PWSTR,
) {
    let tunnel_name = lock_or_recover(&OVPN_TUNNEL_NAME).clone();
    let secondary = OVPN_SECONDARY.load(Ordering::SeqCst);
    let svc_name = if secondary {
        format!("LarpOvpnTunnel${tunnel_name}_sec")
    } else {
        format!("LarpOvpnTunnel${tunnel_name}")
    };
    let w_svc = to_wide(&svc_name);
    let Ok(h_stat) =
        RegisterServiceCtrlHandlerExW(PCWSTR(w_svc.as_ptr()), Some(ovpn_ctrl_handler), None)
    else {
        return;
    };
    OVPN_STATUS_HANDLE.store(h_stat.0 as isize, Ordering::SeqCst);
    set_ovpn_status(SERVICE_START_PENDING, 5000, 0);

    let Some(ovpn_exe) = openvpn_exe_path() else {
        append_svc_log("openvpn.exe not found in Program Files");
        set_ovpn_status(SERVICE_STOPPED, 0, 2);
        return;
    };

    let conf_path = PathBuf::from(PROGRAMDATA_DIR).join(format!("{tunnel_name}.ovpn"));
    if !conf_path.is_file() {
        append_svc_log(&format!("Config missing: {}", conf_path.display()));
        set_ovpn_status(SERVICE_STOPPED, 0, 2);
        return;
    }

    let event_name = if secondary {
        format!("Global\\LarpOvpnExit_{tunnel_name}_sec")
    } else {
        format!("Global\\LarpOvpnExit_{tunnel_name}")
    };
    let w_event = to_wide(&event_name);
    let exit_ev = match CreateEventW(None, true, false, PCWSTR(w_event.as_ptr())) {
        Ok(h) => h,
        Err(e) => {
            append_svc_log(&format!("CreateEventW failed: {e}"));
            set_ovpn_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };
    let stop_ev = match CreateEventW(None, true, false, PCWSTR::null()) {
        Ok(h) => h,
        Err(e) => {
            append_svc_log(&format!("CreateEventW(stop) failed: {e}"));
            let _ = CloseHandle(exit_ev);
            set_ovpn_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };
    OVPN_STOP_EVENT.store(stop_ev.0 as isize, Ordering::SeqCst);

    let ovpn_log = PathBuf::from(PROGRAMDATA_DIR).join(if secondary {
        format!("{tunnel_name}_sec.ovpn.log")
    } else {
        format!("{tunnel_name}.ovpn.log")
    });
    append_svc_log(&format!(
        "Spawning headless {} for {tunnel_name} (secondary={secondary})",
        ovpn_exe.display()
    ));
    let mut cmd = Command::new(&ovpn_exe);
    cmd.args([
        "--config",
        &conf_path.to_string_lossy(),
        "--log",
        &ovpn_log.to_string_lossy(),
        "--service",
        &event_name,
        "1",
    ]);
    if secondary {
        cmd.args([
            "--pull-filter",
            "ignore",
            "redirect-gateway",
            "--pull-filter",
            "ignore",
            "route-ipv6",
            "--pull-filter",
            "ignore",
            "dhcp-option",
            "--route-metric",
            "9999",
            "--route",
            "0.0.0.0",
            "0.0.0.0",
            "vpn_gateway",
            "9999",
        ]);
    } else {
        cmd.arg("--block-outside-dns");
    }
    cmd.creation_flags(CREATE_NO_WINDOW)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            append_svc_log(&format!("Failed spawning openvpn.exe: {e}"));
            OVPN_STOP_EVENT.store(0, Ordering::SeqCst);
            let _ = CloseHandle(stop_ev);
            let _ = CloseHandle(exit_ev);
            set_ovpn_status(SERVICE_STOPPED, 0, 5);
            return;
        }
    };

    set_ovpn_status(SERVICE_RUNNING, 0, 0);
    let mut exit_code: u32 = 0;

    if !OVPN_STOP_REQ.load(Ordering::SeqCst) {
        let handles = [stop_ev, HANDLE(child.as_raw_handle())];
        let _ = WaitForMultipleObjects(&handles, false, INFINITE);
    }

    if OVPN_STOP_REQ.load(Ordering::SeqCst) {
        let _ = SetEvent(exit_ev);
        let _ = WaitForSingleObject(HANDLE(child.as_raw_handle()), 6000);
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
            let _ = child.wait();
        }
    } else {
        match child.wait() {
            Ok(st) if !st.success() => {
                exit_code = st.code().unwrap_or(1) as u32;
                append_svc_log(&format!("{tunnel_name} exited unexpectedly: {st}"));
            }
            Ok(_) => {}
            Err(_) => exit_code = 1,
        }
    }

    OVPN_STOP_EVENT.store(0, Ordering::SeqCst);
    let _ = CloseHandle(stop_ev);
    let _ = CloseHandle(HANDLE(exit_ev.0));
    set_ovpn_status(SERVICE_STOPPED, 0, exit_code);
}

/// Hosts an OpenVPN tunnel process under Windows SCM from ACL-locked ProgramData.
pub fn run_ovpn_service(tunnel_name: &str, secondary: bool) -> i32 {
    if !is_valid_tunnel_name(tunnel_name) {
        append_svc_log(&format!("Rejected invalid tunnel name: {tunnel_name}"));
        return 1;
    }
    *lock_or_recover(&OVPN_TUNNEL_NAME) = tunnel_name.to_string();
    OVPN_SECONDARY.store(secondary, Ordering::SeqCst);
    OVPN_STOP_REQ.store(false, Ordering::SeqCst);
    OVPN_STOP_EVENT.store(0, Ordering::SeqCst);

    unsafe {
        let svc_name = if secondary {
            format!("LarpOvpnTunnel${tunnel_name}_sec")
        } else {
            format!("LarpOvpnTunnel${tunnel_name}")
        };
        let mut svc_buf = to_wide(&svc_name);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: windows::core::PWSTR(svc_buf.as_mut_ptr()),
                lpServiceProc: Some(ovpn_service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        if let Err(e) = StartServiceCtrlDispatcherW(table.as_ptr()) {
            append_svc_log(&format!("StartServiceCtrlDispatcherW failed: {e}"));
            return 1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ovpn_tunnel_names_strictly() {
        assert!(is_valid_tunnel_name("larp_jpfree12"));
        assert!(is_valid_tunnel_name("larp_wg_1"));
        assert!(!is_valid_tunnel_name("proton"));
        assert!(!is_valid_tunnel_name("larp_../evil"));
        assert!(!is_valid_tunnel_name("larp_name with spaces"));
        assert!(!is_valid_tunnel_name(&format!("larp_{}", "a".repeat(40))));
    }
}
