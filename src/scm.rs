use crate::config::to_wide;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL, HWND, LPARAM, WPARAM};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MibAddInstance, MibDeleteInstance, NotifyUnicastIpAddressChange,
    MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::Networking::WinSock::ADDRESS_FAMILY;
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
const WRITE_DAC_ACCESS: u32 = 0x0004_0000;
const SERVICE_MARKED_FOR_DELETE: u32 = 1072;
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    NotifyServiceStatusChangeW, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceObjectSecurity, QUERY_SERVICE_CONFIGW,
    QueryServiceStatus, SetServiceObjectSecurity, StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP,
    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_NOTIFY_2W, SERVICE_NOTIFY_DELETE_PENDING, SERVICE_NOTIFY_RUNNING,
    SERVICE_NOTIFY_STATUS_CHANGE, SERVICE_NOTIFY_STOPPED, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS, ENUM_SERVICE_TYPE,
    SERVICE_ERROR,
};
use windows::Win32::System::Threading::{SleepEx, INFINITE};
use windows::Win32::UI::WindowsAndMessaging::PostMessageW;

pub const SVC_STATE_DELETED: u32 = 0xFFFF_FFFE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SvcState {
    Stopped,
    Running,
    Pending,
    Missing,
}

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn format_win32_err(action: &str, target: &str, e: &windows::core::Error) -> String {
    let code = e.code().0 as u32;
    match code {
        0x80070005 => format!("{action}({target}): access denied (re-import config or run LARP setup)"),
        0x80070424 => format!("{action}({target}): service not installed"),
        _ => format!("{action}({target}) failed: {e}"),
    }
}

pub fn query_state(service_name: &str) -> SvcState {
    unsafe {
        let Ok(scm_raw) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return SvcState::Missing;
        };
        let scm = ScHandle(scm_raw);
        let wide = to_wide(service_name);
        let Ok(svc_raw) = OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) else {
            return SvcState::Missing;
        };
        let svc = ScHandle(svc_raw);
        let mut status = SERVICE_STATUS::default();
        if QueryServiceStatus(svc.0, &mut status).is_ok() {
            match status.dwCurrentState {
                SERVICE_RUNNING => SvcState::Running,
                SERVICE_STOPPED => SvcState::Stopped,
                SERVICE_START_PENDING | SERVICE_STOP_PENDING => SvcState::Pending,
                _ => SvcState::Pending,
            }
        } else {
            SvcState::Missing
        }
    }
}

pub fn start_service_and_wait(service_name: &str, timeout: Duration) -> Result<(), String> {
    start_service_with_optional_arg(service_name, None, timeout)
}

pub fn start_service_with_arg_and_wait(
    service_name: &str,
    arg: &str,
    timeout: Duration,
) -> Result<(), String> {
    start_service_with_optional_arg(service_name, Some(arg), timeout)
}

fn start_service_with_optional_arg(
    service_name: &str,
    arg: Option<&str>,
    timeout: Duration,
) -> Result<(), String> {
    unsafe {
        let scm = ScHandle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .map_err(|e| format!("OpenSCManager failed: {e}"))?,
        );
        let wide = to_wide(service_name);
        let svc = ScHandle(
            OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), SERVICE_START | SERVICE_QUERY_STATUS)
                .map_err(|e| format_win32_err("OpenService", service_name, &e))?,
        );

        let mut status = SERVICE_STATUS::default();
        if QueryServiceStatus(svc.0, &mut status).is_ok() && status.dwCurrentState == SERVICE_RUNNING
        {
            return Ok(());
        }

        let wide_arg = arg.map(to_wide);
        let arg_vec = wide_arg.as_ref().map(|w| [PCWSTR(w.as_ptr())]);
        let start_res = match arg_vec.as_ref() {
            Some(v) => StartServiceW(svc.0, Some(v)),
            None => StartServiceW(svc.0, None),
        };
        if let Err(e) = start_res {
            if e.code().0 as u32 != 0x80070420 {
                return Err(format_win32_err("StartService", service_name, &e));
            }
        }

        let start = Instant::now();
        loop {
            if QueryServiceStatus(svc.0, &mut status).is_ok() {
                if status.dwCurrentState == SERVICE_RUNNING {
                    return Ok(());
                }
                if status.dwCurrentState == SERVICE_STOPPED {
                    if status.dwWin32ExitCode != 0 {
                        return Err(format!(
                            "{service_name} exited with error code {}",
                            status.dwWin32ExitCode
                        ));
                    }
                    if start.elapsed() > Duration::from_secs(2) {
                        return Err(format!("{service_name} stopped immediately after start"));
                    }
                }
            }
            if start.elapsed() >= timeout {
                return Err(format!("Timed out waiting for {service_name} to start"));
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }
}

pub fn stop_service_and_wait(service_name: &str, timeout: Duration) -> Result<(), String> {
    unsafe {
        let scm = ScHandle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .map_err(|e| format!("OpenSCManager failed: {e}"))?,
        );
        let wide = to_wide(service_name);
        let svc = ScHandle(
            OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), SERVICE_STOP | SERVICE_QUERY_STATUS)
                .map_err(|e| format_win32_err("OpenService", service_name, &e))?,
        );

        let mut status = SERVICE_STATUS::default();
        let start = Instant::now();
        let mut stop_sent = false;
        loop {
            if QueryServiceStatus(svc.0, &mut status).is_ok() {
                if status.dwCurrentState == SERVICE_STOPPED {
                    return Ok(());
                }
                let pending = status.dwCurrentState == SERVICE_START_PENDING
                    || status.dwCurrentState == SERVICE_STOP_PENDING;
                if !pending && !stop_sent {
                    match ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) {
                        Ok(()) => {
                            stop_sent = true;
                            if status.dwCurrentState == SERVICE_STOPPED {
                                return Ok(());
                            }
                        }
                        Err(e) => {
                            let code = e.code().0 as u32;
                            if code == 0x80070426 {
                                return Ok(());
                            } else if code != 0x80070425 && code != 0x8007041D {
                                return Err(format_win32_err("StopService", service_name, &e));
                            }
                        }
                    }
                }
            }
            if start.elapsed() >= timeout {
                return Err(format!("Timed out waiting for {service_name} to stop"));
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }
}

pub fn get_service_sddl(service_name: &str) -> Result<String, String> {
    unsafe {
        let scm = ScHandle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .map_err(|e| format!("OpenSCManager failed: {e}"))?,
        );
        let wide = to_wide(service_name);
        let svc = ScHandle(
            OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), READ_CONTROL_ACCESS)
                .map_err(|e| format_win32_err("OpenService(READ_CONTROL)", service_name, &e))?,
        );

        let mut needed: u32 = 0;
        let _ = QueryServiceObjectSecurity(
            svc.0,
            DACL_SECURITY_INFORMATION.0,
            PSECURITY_DESCRIPTOR::default(),
            0,
            &mut needed,
        );
        if needed == 0 {
            return Err(format!("QueryServiceObjectSecurity({service_name}) returned 0 bytes"));
        }

        let mut buf = vec![0u8; needed as usize];
        QueryServiceObjectSecurity(
            svc.0,
            DACL_SECURITY_INFORMATION.0,
            PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as *mut _),
            needed,
            &mut needed,
        )
        .map_err(|e| format_win32_err("QueryServiceObjectSecurity", service_name, &e))?;

        let mut sddl_ptr = PWSTR::null();
        let mut sddl_len: u32 = 0;
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as *mut _),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl_ptr,
            Some(&mut sddl_len),
        )
        .map_err(|e| format!("ConvertSDToStringSD failed: {e}"))?;

        let sddl = sddl_ptr.to_string().unwrap_or_default();
        let _ = LocalFree(HLOCAL(sddl_ptr.0 as *mut _));
        Ok(sddl)
    }
}

pub fn set_service_sddl(service_name: &str, sddl: &str) -> Result<(), String> {
    unsafe {
        let scm = ScHandle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .map_err(|e| format!("OpenSCManager failed: {e}"))?,
        );
        let wide_svc = to_wide(service_name);
        let svc = ScHandle(
            OpenServiceW(scm.0, PCWSTR(wide_svc.as_ptr()), WRITE_DAC_ACCESS)
                .map_err(|e| format_win32_err("OpenService(WRITE_DAC)", service_name, &e))?,
        );

        let wide_sddl = to_wide(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let mut sd_size: u32 = 0;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide_sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            Some(&mut sd_size),
        )
        .map_err(|e| format!("ConvertStringSDToSD failed: {e}"))?;

        let res = SetServiceObjectSecurity(svc.0, DACL_SECURITY_INFORMATION, sd)
            .map_err(|e| format_win32_err("SetServiceObjectSecurity", service_name, &e));
        let _ = LocalFree(HLOCAL(sd.0));
        res
    }
}

/// Inserts a non-admin `(A;;LCRPWPLORC;;;{user_sid})` ACE into the `D:` DACL if not present.
pub fn grant_user_service_control_sddl(base_sddl: &str, user_sid: &str) -> Result<String, String> {
    let ace = format!("(A;;LCRPWPLORC;;;{user_sid})");
    if base_sddl.contains(&ace) {
        return Ok(base_sddl.to_string());
    }
    let Some(d_pos) = base_sddl.find("D:") else {
        return Err(format!("Unexpected service SDDL without D:: {base_sddl}"));
    };
    let after_d = d_pos + 2;
    let tail = &base_sddl[after_d..];
    // Preserve leading DACL flags (e.g. AR, AI, P) before the first '(' ACE or S: SACL
    let insert_rel = tail
        .find('(')
        .or_else(|| tail.find("S:"))
        .unwrap_or(tail.len());
    let split_at = after_d + insert_rel;
    let mut out = String::with_capacity(base_sddl.len() + ace.len());
    out.push_str(&base_sddl[..split_at]);
    out.push_str(&ace);
    out.push_str(&base_sddl[split_at..]);
    Ok(out)
}

struct WatchCtx {
    hwnd_raw: isize,
    msg_id: u32,
    tag: usize,
    last_state: u32,
    notification_status: Option<u32>,
}

unsafe extern "system" fn scm_notify_callback(param: *const core::ffi::c_void) {
    if param.is_null() {
        return;
    }
    let notify = &*(param as *const SERVICE_NOTIFY_2W);
    if notify.pContext.is_null() {
        return;
    }
    let ctx = &mut *(notify.pContext as *mut WatchCtx);
    let status = notify.dwNotificationStatus;
    ctx.notification_status = Some(status);
    let deleting = status == SERVICE_MARKED_FOR_DELETE
        || (status == 0 && notify.dwNotificationTriggered & SERVICE_NOTIFY_DELETE_PENDING.0 != 0);
    if status != 0 && !deleting {
        return;
    }
    let new_state = if deleting { SVC_STATE_DELETED } else { notify.ServiceStatus.dwCurrentState.0 };
    if new_state != ctx.last_state {
        ctx.last_state = new_state;
        let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
        let _ = PostMessageW(hwnd, ctx.msg_id, WPARAM(ctx.tag), LPARAM(new_state as isize));
    }
}

/// Verifies an existing service points to `expected_bin_path` and runs under `LocalSystem`.
pub fn service_matches_expected(service_name: &str, expected_bin_path: &str) -> bool {
    unsafe {
        let Ok(scm_raw) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return false;
        };
        let scm = ScHandle(scm_raw);
        let w_name = to_wide(service_name);
        let Ok(svc_raw) = OpenServiceW(scm.0, PCWSTR(w_name.as_ptr()), SERVICE_QUERY_CONFIG) else {
            return false;
        };
        let svc = ScHandle(svc_raw);
        let mut needed = 0;
        let _ = QueryServiceConfigW(svc.0, None, 0, &mut needed);
        if needed == 0 || needed > 8192 {
            return false;
        }
        let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        if QueryServiceConfigW(svc.0, Some(config), needed, &mut needed).is_err() {
            return false;
        }
        let existing_command = (*config).lpBinaryPathName.to_string().unwrap_or_default();
        let account = (*config).lpServiceStartName.to_string().unwrap_or_default();
        existing_command.eq_ignore_ascii_case(expected_bin_path)
            && account.eq_ignore_ascii_case("LocalSystem")
    }
}

pub fn set_service_demand_start(service_name: &str) -> Result<(), String> {
    unsafe {
        let scm = ScHandle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .map_err(|e| format!("OpenSCManager failed: {e}"))?,
        );
        let w_name = to_wide(service_name);
        let svc = ScHandle(
            OpenServiceW(scm.0, PCWSTR(w_name.as_ptr()), SERVICE_CHANGE_CONFIG)
                .map_err(|e| format_win32_err("OpenService(CHANGE_CONFIG)", service_name, &e))?,
        );
        ChangeServiceConfigW(
            svc.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_DEMAND_START,
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
        .map_err(|e| format_win32_err("ChangeServiceConfigW(DEMAND)", service_name, &e))
    }
}

/// Creates or updates a Win32 demand-start service pointing to `bin_path` and grants `user_sid` start/stop DACL.
pub fn create_or_update_demand_service(
    service_name: &str,
    display_name: &str,
    bin_path: &str,
    user_sid: &str,
) -> Result<(), String> {
    unsafe {
        let scm = ScHandle(
            OpenSCManagerW(
                PCWSTR::null(),
                PCWSTR::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
            )
            .map_err(|e| format!("OpenSCManager(CREATE_SERVICE) failed: {e}"))?,
        );
        let w_name = to_wide(service_name);
        let w_disp = to_wide(display_name);
        let w_bin = to_wide(bin_path);

        let svc_res = CreateServiceW(
            scm.0,
            PCWSTR(w_name.as_ptr()),
            PCWSTR(w_disp.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(w_bin.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        );

        let _svc = match svc_res {
            Ok(h) => ScHandle(h),
            Err(e) => {
                // ERROR_SERVICE_EXISTS = 0x80070431
                if e.code().0 as u32 == 0x80070431 {
                    let existing = ScHandle(
                        OpenServiceW(
                            scm.0,
                            PCWSTR(w_name.as_ptr()),
                            SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG,
                        )
                        .map_err(|e2| format_win32_err("OpenService(CHANGE_CONFIG)", service_name, &e2))?,
                    );
                    let mut needed = 0;
                    let _ = QueryServiceConfigW(existing.0, None, 0, &mut needed);
                    if needed == 0 || needed > 8192 {
                        return Err(format!("Could not determine the existing service identity for {service_name}"));
                    }
                    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
                    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
                    QueryServiceConfigW(existing.0, Some(config), needed, &mut needed)
                        .map_err(|e| format_win32_err("QueryServiceConfig", service_name, &e))?;
                    let existing_command = (*config).lpBinaryPathName.to_string()
                        .map_err(|e| format!("Invalid existing service command: {e}"))?;
                    let account = (*config).lpServiceStartName.to_string()
                        .map_err(|e| format!("Invalid existing service account: {e}"))?;
                    if !existing_command.eq_ignore_ascii_case(bin_path)
                        || !account.eq_ignore_ascii_case("LocalSystem")
                    {
                        return Err(format!("Existing service {service_name} has an unexpected image or account"));
                    }
                    ChangeServiceConfigW(
                        existing.0,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_DEMAND_START,
                        SERVICE_ERROR_NORMAL,
                        PCWSTR(w_bin.as_ptr()),
                        PCWSTR::null(),
                        None,
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR(w_disp.as_ptr()),
                    )
                    .map_err(|e2| format_win32_err("ChangeServiceConfigW", service_name, &e2))?;
                    existing
                } else {
                    return Err(format_win32_err("CreateServiceW", service_name, &e));
                }
            }
        };
    }

    let base_sddl = get_service_sddl(service_name)?;
    let new_sddl = grant_user_service_control_sddl(&base_sddl, user_sid)?;
    set_service_sddl(service_name, &new_sddl)
}

/// Stops and deletes a Windows service if it exists.
pub fn delete_service_if_exists(service_name: &str) -> Result<(), String> {
    unsafe {
        let scm = ScHandle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .map_err(|e| format!("OpenSCManager failed: {e}"))?,
        );
        let w_name = to_wide(service_name);
        const DELETE_ACCESS: u32 = 0x0001_0000;
        let svc_raw = match OpenServiceW(scm.0, PCWSTR(w_name.as_ptr()), DELETE_ACCESS) {
            Ok(service) => service,
            Err(error) if matches!(error.code().0 as u32, 0x80070424 | 0x80070430) => return Ok(()),
            Err(error) => return Err(format_win32_err("OpenService(DELETE)", service_name, &error)),
        };
        let svc = ScHandle(svc_raw);
        stop_service_and_wait(service_name, Duration::from_secs(10))?;
        let res = DeleteService(svc.0)
            .map_err(|e| format_win32_err("DeleteService", service_name, &e));
        // Ignore ERROR_SERVICE_MARKED_FOR_DELETE (0x80070430)
        match res {
            Ok(()) => Ok(()),
            Err(msg) if msg.contains("0x80070430") => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Spawns a spin-loop-free, 0%-CPU watcher thread using NotifyServiceStatusChangeW.
/// Exits cleanly and emits `SVC_STATE_DELETED` if the watched service is uninstalled.
pub fn spawn_service_watcher(
    service_name: impl Into<String>,
    hwnd_raw: isize,
    msg_id: u32,
    tag: usize,
    shutdown: Arc<AtomicBool>,
    active_flag: Option<Arc<AtomicBool>>,
) {
    let service_name = service_name.into();
    std::thread::spawn(move || unsafe {
        let mut ctx = Box::new(WatchCtx {
            hwnd_raw,
            msg_id,
            tag,
            last_state: 0,
            notification_status: None,
        });

        while !shutdown.load(Ordering::Relaxed) {
            let Ok(scm_raw) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
                std::thread::sleep(Duration::from_secs(5));
                continue;
            };
            let _scm = ScHandle(scm_raw);
            let wide = to_wide(&service_name);
            let Ok(svc_raw) = OpenServiceW(scm_raw, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) else {
                if query_state(&service_name) == SvcState::Missing {
                    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
                    let _ = PostMessageW(hwnd, msg_id, WPARAM(tag), LPARAM(SVC_STATE_DELETED as isize));
                    if let Some(ref fl) = active_flag {
                        fl.store(false, Ordering::SeqCst);
                    }
                    return;
                }
                for _ in 0..30 {
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                continue;
            };
            let _svc = ScHandle(svc_raw);

            while !shutdown.load(Ordering::Relaxed) {
                let mut status = SERVICE_STATUS::default();
                if QueryServiceStatus(svc_raw, &mut status).is_err() {
                    if query_state(&service_name) == SvcState::Missing {
                        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
                        let _ = PostMessageW(
                            hwnd,
                            msg_id,
                            WPARAM(tag),
                            LPARAM(SVC_STATE_DELETED as isize),
                        );
                        if let Some(ref fl) = active_flag {
                            fl.store(false, Ordering::SeqCst);
                        }
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    break;
                }
                let cur = status.dwCurrentState.0;
                ctx.last_state = cur;

                let transition = if cur == SERVICE_RUNNING.0 {
                    SERVICE_NOTIFY_STOPPED
                } else {
                    SERVICE_NOTIFY_RUNNING
                };
                let mask = transition | SERVICE_NOTIFY_DELETE_PENDING;
                ctx.notification_status = None;

                let notify = SERVICE_NOTIFY_2W {
                    dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
                    pfnNotifyCallback: Some(scm_notify_callback),
                    pContext: &mut *ctx as *mut WatchCtx as *mut core::ffi::c_void,
                    ..Default::default()
                };

                let rc = NotifyServiceStatusChangeW(svc_raw, mask, &notify);
                if rc != 0 {
                    if rc == SERVICE_MARKED_FOR_DELETE || query_state(&service_name) == SvcState::Missing {
                        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
                        let _ = PostMessageW(
                            hwnd,
                            msg_id,
                            WPARAM(tag),
                            LPARAM(SVC_STATE_DELETED as isize),
                        );
                        if let Some(ref fl) = active_flag {
                            fl.store(false, Ordering::SeqCst);
                        }
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    break;
                }
                while ctx.notification_status.is_none() {
                    SleepEx(INFINITE, true);
                }
                if ctx.last_state == SVC_STATE_DELETED {
                    // Exit the watcher so its service handle cannot keep a
                    // stopped, delete-pending tunnel registered with SCM.
                    if let Some(ref fl) = active_flag {
                        fl.store(false, Ordering::SeqCst);
                    }
                    return;
                }
                if ctx.notification_status.is_some_and(|status| status != 0) {
                    break;
                }
            }
        }
        if let Some(ref fl) = active_flag {
            fl.store(false, Ordering::SeqCst);
        }
    });
}

struct NetWatchCtx {
    hwnd_raw: isize,
    msg_id: u32,
}

unsafe extern "system" fn ip_change_callback(
    caller_context: *const core::ffi::c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    notification_type: MIB_NOTIFICATION_TYPE,
) {
    if caller_context.is_null() {
        return;
    }
    if notification_type != MibAddInstance && notification_type != MibDeleteInstance {
        return;
    }
    let ctx = &*(caller_context as *const NetWatchCtx);
    let hwnd = HWND(ctx.hwnd_raw as *mut core::ffi::c_void);
    let _ = PostMessageW(hwnd, ctx.msg_id, WPARAM(0), LPARAM(0));
}

pub struct NetWatcher {
    handle: HANDLE,
    ctx_ptr: *mut NetWatchCtx,
}

impl Drop for NetWatcher {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_invalid() {
                let _ = CancelMibChangeNotify2(self.handle);
            }
            if !self.ctx_ptr.is_null() {
                drop(Box::from_raw(self.ctx_ptr));
                self.ctx_ptr = std::ptr::null_mut();
            }
        }
    }
}

pub fn register_network_watcher(hwnd_raw: isize, msg_id: u32) -> Option<NetWatcher> {
    unsafe {
        let ctx_ptr = Box::into_raw(Box::new(NetWatchCtx { hwnd_raw, msg_id }));
        let mut handle = HANDLE::default();
        let rc = NotifyUnicastIpAddressChange(
            ADDRESS_FAMILY(0),
            Some(ip_change_callback),
            Some(ctx_ptr as *const core::ffi::c_void),
            false,
            &mut handle,
        );
        if rc.0 == 0 && !handle.is_invalid() {
            Some(NetWatcher { handle, ctx_ptr })
        } else {
            drop(Box::from_raw(ctx_ptr));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patches_service_sddl_cleanly_and_idempotently() {
        let base = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)";
        let sid = "S-1-5-21-100-200-300-1001";
        let once = grant_user_service_control_sddl(base, sid).expect("ok");
        assert!(once.contains("(A;;LCRPWPLORC;;;S-1-5-21-100-200-300-1001)"));
        assert!(once.contains("(A;;CCLCSWRPWPDTLOCRRC;;;SY)"));
        let twice = grant_user_service_control_sddl(&once, sid).expect("idempotent");
        assert_eq!(once, twice);
    }

    #[test]
    fn preserves_dacl_flags_before_first_ace() {
        let base = "D:PAI(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";
        let sid = "S-1-5-21-111-222-333-1001";
        let out = grant_user_service_control_sddl(base, sid).unwrap();
        assert!(out.starts_with("D:PAI(A;;LCRPWPLORC;;;S-1-5-21-111-222-333-1001)(A;;"));
    }

    #[test]
    fn validates_service_identity_returns_false_when_missing() {
        assert!(!service_matches_expected(
            "LarpNonExistentAuditService_99999",
            r#""C:\ProgramData\LARP\larp-svc.exe" --wg-service larp_test"#
        ));
        assert!(set_service_demand_start("LarpNonExistentAuditService_99999").is_err());
    }
}
