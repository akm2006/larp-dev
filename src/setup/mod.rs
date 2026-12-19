use crate::adaptive::restore_system_pac;
use crate::config::{
    amneziawg_exe_path, app_data_dir, local_timestamp, openvpn_exe_path,
    remove_openvpn_gui_autorun, set_autostart, to_wide, warp_cli_path, wireguard_dll_path,
    wireguard_exe_path, wintun_dll_path, WarpBackendStatus, APP_VERSION, PROGRAMDATA_DIR,
    PROGRAMDATA_SVC_EXE, PROGRAMDATA_SINGBOX_EXE, PROGRAMDATA_WG_DLL, PROGRAMDATA_WINTUN_DLL,
    SVC_AMNEZIAWG_MANAGER, SVC_CF_WARP, SVC_KILLSWITCH, SVC_MASQUE_WARP, SVC_NATIVE_WARP,
    SVC_NATIVE_WARP_SEC, SVC_OPENVPN_INTERACTIVE, SVC_OPENVPN_LEGACY, SVC_SINGBOX,
};
use crate::killswitch::{
    killswitch_state_path, run_killswitch_service, serialize_killswitch_state, KillSwitchRules,
};
use crate::masque::run_masque_service;
use crate::ovpn_svc::{is_valid_tunnel_name, run_ovpn_service};
use crate::singbox::{run_singbox_service, singbox_userdir_path};
use crate::rules::{adaptive_rules_path, AdaptiveConfig};
use crate::pool::{
    load_vpn_pool_from, resolve_endpoint_addrs, save_vpn_pool_to, vpn_pool_path, TunnelEngine,
    VpnServer,
};
use crate::scm::{
    create_or_update_demand_service, delete_service_if_exists, get_service_sddl,
    grant_user_service_control_sddl, query_state, set_service_demand_start, set_service_sddl,
    start_service_and_wait, stop_service_and_wait, SvcState,
};
use crate::warp_native::{
    current_native_warp_endpoint, is_native_warp_provisioned, load_warp_account,
    provision_native_warp, rank_warp_endpoints, select_diverse_warp_candidates,
    set_native_warp_endpoint, warp_wg_conf_path,
};
use crate::wgnt::run_wg_service;
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Write};
use std::os::windows::fs::MetadataExt;
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, LocalFree, HANDLE, HLOCAL, HMODULE, HWND, LPARAM, WPARAM,
};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_DISABLE_REDIRECTS,
    WINHTTP_FLAG_SECURE, WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_LOCATION, WINHTTP_QUERY_STATUS_CODE,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
    SERVICE_START, SERVICE_STOP,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetExitCodeProcess, OpenProcessToken};
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_ALLOWMULTISELECT, OFN_DONTADDTORECENT, OFN_EXPLORER,
    OFN_FILEMUSTEXIST, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::Win32::UI::Shell::{
    SHChangeNotify, ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS,
    SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, MessageBoxW, PostMessageW, RegisterWindowMessageW, SendMessageW,
    MB_ICONINFORMATION, MB_OK, SW_HIDE, SW_SHOWNORMAL, WM_COPYDATA,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WARP_SDDL_BACKUP: &str = "cloudflarewarp-sddl.bak";
const WARP_GUI_RUN_BACKUP: &str = "warp-gui-run.bak";
pub const COPYDATA_STAGED_FILES_MAGIC: usize = 0x4C41_5250; // "LARP"


mod download;
mod engines;
mod registry;
mod sanitize;

pub use download::*;
pub use engines::*;
pub use registry::*;
pub use sanitize::*;

#[derive(Clone, Debug)]
pub enum CliStartupAction {
    Exit(i32),
    OpenManagerWithFiles(Vec<PathBuf>),
}


/// Parses a Win32 `GetOpenFileNameW` UTF-16 result buffer (single file OR folder + NUL-separated names).
fn parse_open_filename_buffer(buf: &[u16]) -> Vec<PathBuf> {
    let mut parts = Vec::new();
    let mut start = 0;
    while start < buf.len() {
        let Some(rel_end) = buf[start..].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let s = String::from_utf16_lossy(&buf[start..start + rel_end]);
        parts.push(s);
        start += rel_end + 1;
    }

    if parts.is_empty() {
        Vec::new()
    } else if parts.len() == 1 {
        vec![PathBuf::from(&parts[0])]
    } else {
        let dir = Path::new(&parts[0]);
        parts[1..].iter().map(|name| dir.join(name)).collect()
    }
}

pub fn pick_conf_files(hwnd: HWND) -> Vec<PathBuf> {
    let filter: Vec<u16> =
        "VPN Configs (*.conf;*.wg;*.ovpn;*.zip)\0*.conf;*.wg;*.ovpn;*.zip\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
    let title = to_wide("Select WireGuard, OpenVPN, AmneziaWG, or ZIP Config(s)");
    let mut file_buf = vec![0u16; 16384];

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_ALLOWMULTISELECT
            | OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_DONTADDTORECENT,
        ..Default::default()
    };

    unsafe {
        if GetOpenFileNameW(&mut ofn).as_bool() {
            parse_open_filename_buffer(&file_buf)
        } else {
            Vec::new()
        }
    }
}

pub fn pick_single_open_file(hwnd: HWND, title: &str, filter_pairs: &str) -> Option<PathBuf> {
    let filter: Vec<u16> = filter_pairs.encode_utf16().collect();
    let wtitle = to_wide(title);
    let mut file_buf = vec![0u16; 4096];
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(wtitle.as_ptr()),
        Flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_DONTADDTORECENT,
        ..Default::default()
    };
    unsafe {
        GetOpenFileNameW(&mut ofn)
            .as_bool()
            .then(|| parse_open_filename_buffer(&file_buf).into_iter().next())
            .flatten()
    }
}

pub fn pick_single_save_file(
    hwnd: HWND,
    title: &str,
    filter_pairs: &str,
    default_ext: &str,
    default_name: &str,
) -> Option<PathBuf> {
    let filter: Vec<u16> = filter_pairs.encode_utf16().collect();
    let wtitle = to_wide(title);
    let wext = to_wide(default_ext);
    let mut file_buf = vec![0u16; 4096];
    for (dst, src) in file_buf.iter_mut().zip(default_name.encode_utf16()) {
        *dst = src;
    }
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(wtitle.as_ptr()),
        lpstrDefExt: PCWSTR(wext.as_ptr()),
        Flags: OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_DONTADDTORECENT,
        ..Default::default()
    };
    unsafe {
        GetSaveFileNameW(&mut ofn)
            .as_bool()
            .then(|| parse_open_filename_buffer(&file_buf).into_iter().next())
            .flatten()
    }
}

/// Quotes an argument accurately per Win32 CommandLineToArgvW backslash/quote rules.
pub fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            backslashes = 0;
            out.push('"');
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn open_url(hwnd: HWND, url: &str) {
    let op = to_wide("open");
    let target = to_wide(url);
    unsafe {
        let _ = ShellExecuteW(
            hwnd,
            PCWSTR(op.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}


pub fn has_flag(flag: &str) -> bool {
    std::env::args().skip(1).any(|a| a == flag)
}

pub fn launch_elevated_self(hwnd: HWND, args: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let op = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = to_wide(args);
    unsafe {
        let h = ShellExecuteW(
            hwnd,
            PCWSTR(op.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR::null(),
            SW_HIDE,
        );
        if (h.0 as isize) <= 32 {
            Err(format!("UAC elevation cancelled or failed (code {:?})", h.0))
        } else {
            Ok(())
        }
    }
}

pub(crate) struct SetupProcess(HANDLE);

impl SetupProcess {
    pub(crate) fn exit_code(&self) -> Result<Option<u32>, String> {
        let mut status = 0;
        unsafe { GetExitCodeProcess(self.0, &mut status) }.map_err(|error| error.to_string())?;
        Ok((status != 259).then_some(status))
    }
}

impl Drop for SetupProcess {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

pub(crate) fn launch_tracked_setup(hwnd: HWND, args: &str) -> Result<SetupProcess, String> {
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let file = to_wide(&exe.to_string_lossy());
    let verb = to_wide("runas");
    let parameters = to_wide(args);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut info) }.map_err(|error| error.to_string())?;
    if info.hProcess.is_invalid() {
        return Err("Windows did not return a setup process handle".to_string());
    }
    Ok(SetupProcess(info.hProcess))
}

fn run_hidden(program: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed launching {}: {e}", program.display()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format!(
            "{} exited {}: {}{}",
            program.display(),
            out.status,
            stderr.trim(),
            stdout.trim()
        ))
    }
}

fn ensure_locked_programdata_dir() -> Result<PathBuf, String> {
    let dir = PathBuf::from(PROGRAMDATA_DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating {}: {e}", dir.display()))?;
    let meta = fs::symlink_metadata(&dir).map_err(|e| format!("Could not inspect {}: {e}", dir.display()))?;
    if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
        return Err("LARP service data must be a real local directory".to_string());
    }
    // Localized-safe SIDs: *S-1-5-18 (SYSTEM), *S-1-5-32-544 (Administrators)
    let _ = run_hidden(
        Path::new("icacls.exe"),
        &[
            PROGRAMDATA_DIR,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ],
    )?;
    Ok(dir)
}

pub(crate) fn replace_protected_file(dst: &Path, bytes: &[u8]) -> Result<(), String> {
    if fs::symlink_metadata(dst).is_ok_and(|meta| meta.file_attributes() & 0x400 != 0) {
        return Err(format!("Refusing to replace a reparse point at {}", dst.display()));
    }
    let tmp = dst.with_extension(format!("{}.staged", std::process::id()));
    let mut file = fs::OpenOptions::new().create_new(true).write(true).open(&tmp)
        .map_err(|error| format!("Could not stage {}: {error}", dst.display()))?;
    let write = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = write.and_then(|()| fs::rename(&tmp, dst)) {
        let _ = fs::remove_file(tmp);
        return Err(format!("Could not replace {}: {error}", dst.display()));
    }
    Ok(())
}

fn sync_file_atomically(src: &Path, dst: &Path) -> Result<(), String> {
    if src == dst { return Ok(()); }
    let bytes = fs::read(src).map_err(|error| format!("Could not read {}: {error}", src.display()))?;
    if fs::symlink_metadata(dst).is_ok_and(|meta| meta.file_attributes() & 0x400 != 0) {
        return Err(format!("Refusing to update a reparse point at {}", dst.display()));
    }
    if fs::read(dst).is_ok_and(|current| current == bytes) { return Ok(()); }
    replace_protected_file(dst, &bytes)
}


/// Processes CLI & Explorer-open arguments BEFORE single-instance mutex so services/imports/handoffs work anytime.
pub fn try_handle_cli() -> Option<CliStartupAction> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    let mut import_paths: Vec<String> = Vec::new();
    let mut remove_id: Option<String> = None;
    let mut rename_pair: Option<(String, String)> = None;
    let mut enable_warp = false;
    let mut install_warp = false;
    let mut provision_warp = false;
    let mut renew_warp = false;
    let mut warp_license: Option<String> = None;
    let mut rescan_warp = false;
    let mut sync_service_host = false;
    let mut upgrade_native = false;
    let mut install_ovpn_headless = false;
    let mut install_awg_headless = false;
    let mut install_singbox = false;
    let mut optimize_ovpn = false;
    let mut optimize_awg = false;
    let mut disable_warp = false;
    let mut enable_killswitch = false;
    let mut disable_killswitch = false;
    let mut sync_killswitch_state = false;
    let mut uninstall = false;
    let mut force_mtu = false;
    let mut show_wizard = false;
    let mut show_flyout = false;
    let mut ovpn_service: Option<String> = None;
    let mut ovpn_service_sec: Option<String> = None;
    let mut wg_service: Option<String> = None;
    let mut wg_service_sec: Option<String> = None;
    let mut masque_service = false;
    let mut killswitch_service = false;
    let mut singbox_service = false;
    let mut ovpn_auth_file: Option<PathBuf> = None;
    let mut user_sid: Option<String> = None;
    let mut pool_path: Option<PathBuf> = None;
    let mut rules_path: Option<PathBuf> = None;
    let mut open_files: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ovpn-service" => {
                if let Some(name) = args.get(i + 1) {
                    ovpn_service = Some(name.clone());
                    i += 2;
                    continue;
                }
            }
            "--ovpn-service-sec" => {
                if let Some(name) = args.get(i + 1) {
                    ovpn_service_sec = Some(name.clone());
                    i += 2;
                    continue;
                }
            }
            "--wg-service" => {
                if let Some(name) = args.get(i + 1) {
                    wg_service = Some(name.clone());
                    i += 2;
                    continue;
                }
            }
            "--wg-service-sec" => {
                if let Some(name) = args.get(i + 1) {
                    wg_service_sec = Some(name.clone());
                    i += 2;
                    continue;
                }
            }
            "--masque-service" => masque_service = true,
            "--killswitch-service" => killswitch_service = true,
            "--singbox-service" => singbox_service = true,
            "--version" | "-V" => {
                use std::io::Write;
                let _ = writeln!(std::io::stdout(), "larp {APP_VERSION}");
                return Some(CliStartupAction::Exit(0));
            }
            "--help" | "-h" => {
                use std::io::Write;
                let _ = writeln!(
                    std::io::stdout(),
                    "LARP {APP_VERSION} — Lightweight Adaptive Routing Panel\n\
                     Usage:\n  larp.exe                              Start tray app\n  \
                     larp.exe <profile.ovpn|.conf|.zip>    Open & stage VPN file(s)\n  \
                     larp.exe --wizard                     Open LARP Manager\n  \
                     larp.exe --import <path>...           Import .conf/.wg/.ovpn/.zip\n  \
                     larp.exe --remove <id>                Remove an imported tunnel\n  \
                     larp.exe --provision-warp             Self-enroll zero-bloat Native WARP\n  \
                     larp.exe --rescan-warp                Re-scan fastest Cloudflare Anycast IP\n  \
                     larp.exe --install-warp               Install & tame official Cloudflare WARP\n  \
                     larp.exe --enable-warp                Grant non-admin control of CloudflareWARP\n  \
                     larp.exe --disable-warp               Restore CloudflareWARP permissions\n  \
                     larp.exe --enable-killswitch          Provision dynamic WFP kill switch service\n  \
                     larp.exe --disable-killswitch         Remove WFP kill switch service\n  \
                     larp.exe --register-assoc             Register .ovpn/.wg/.conf Explorer handlers\n  \
                     larp.exe --uninstall                  Remove LARP-managed services & autostart\n\
                     Options:\n  --user-sid <SID>  --pool-path <file>  --mtu-1280  --ovpn-auth-file <file>"
                );
                return Some(CliStartupAction::Exit(0));
            }
            "--register-assoc" => {
                let code = match register_file_associations(true, false) {
                    Ok(()) => 0,
                    Err(_) => 1,
                };
                return Some(CliStartupAction::Exit(code));
            }
            "--unregister-assoc" => {
                unregister_file_associations();
                return Some(CliStartupAction::Exit(0));
            }
            "--wizard" => show_wizard = true,
            "--flyout" => show_flyout = true,
            "--import" => {
                i += 1;
                while i < args.len() && !args[i].starts_with("--") {
                    import_paths.push(args[i].clone());
                    i += 1;
                }
                continue;
            }
            "--remove" => {
                if let Some(v) = args.get(i + 1) {
                    remove_id = Some(v.clone());
                    i += 2;
                    continue;
                }
            }
            "--rename" => {
                if let (Some(id), Some(lbl)) = (args.get(i + 1), args.get(i + 2)) {
                    rename_pair = Some((id.clone(), lbl.clone()));
                    i += 3;
                    continue;
                }
            }
            "--ovpn-auth-file" => {
                if let Some(v) = args.get(i + 1) {
                    ovpn_auth_file = Some(PathBuf::from(v));
                    i += 2;
                    continue;
                }
            }
            "--user-sid" => {
                if let Some(v) = args.get(i + 1) {
                    user_sid = Some(v.clone());
                    i += 2;
                    continue;
                }
            }
            "--pool-path" => {
                if let Some(v) = args.get(i + 1) {
                    pool_path = Some(PathBuf::from(v));
                    i += 2;
                    continue;
                }
            }
            "--rules-path" => {
                if let Some(v) = args.get(i + 1) {
                    rules_path = Some(PathBuf::from(v));
                    i += 2;
                    continue;
                }
            }
            "--mtu-1280" => force_mtu = true,
            "--enable-warp" => enable_warp = true,
            "--provision-warp" => provision_warp = true,
            "--renew-native-warp" => {
                provision_warp = true;
                renew_warp = true;
            }
            "--warp-license" => {
                if let Some(v) = args.get(i + 1) {
                    warp_license = Some(v.clone());
                    i += 2;
                    continue;
                }
            }
            "--rescan-warp" => rescan_warp = true,
            "--sync-service-host" => sync_service_host = true,
            "--sync-killswitch-state" => sync_killswitch_state = true,
            "--upgrade-native-pool" => upgrade_native = true,
            "--install-ovpn-headless" => install_ovpn_headless = true,
            "--install-awg-headless" => install_awg_headless = true,
            "--install-singbox" => install_singbox = true,
            "--optimize-ovpn" => optimize_ovpn = true,
            "--optimize-awg" => optimize_awg = true,
            "--install-warp" => install_warp = true,
            "--disable-warp" => disable_warp = true,
            "--enable-killswitch" => enable_killswitch = true,
            "--disable-killswitch" => disable_killswitch = true,
            "--uninstall" => uninstall = true,
            arg if !arg.starts_with("--") => {
                let p = PathBuf::from(arg);
                if p.is_file() {
                    open_files.push(p);
                }
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(ref tunnel_name) = ovpn_service {
        return Some(CliStartupAction::Exit(run_ovpn_service(tunnel_name, false)));
    }
    if let Some(ref tunnel_name) = ovpn_service_sec {
        return Some(CliStartupAction::Exit(run_ovpn_service(tunnel_name, true)));
    }
    if let Some(ref tunnel_name) = wg_service {
        return Some(CliStartupAction::Exit(run_wg_service(tunnel_name, false)));
    }
    if let Some(ref tunnel_name) = wg_service_sec {
        return Some(CliStartupAction::Exit(run_wg_service(tunnel_name, true)));
    }
    if masque_service {
        return Some(CliStartupAction::Exit(run_masque_service()));
    }
    if killswitch_service {
        return Some(CliStartupAction::Exit(run_killswitch_service()));
    }
    if singbox_service {
        return Some(CliStartupAction::Exit(run_singbox_service()));
    }

    if !open_files.is_empty()
        && import_paths.is_empty()
        && !install_warp
        && !enable_warp
        && !disable_warp
        && !enable_killswitch
        && !disable_killswitch
        && !uninstall
        && remove_id.is_none()
    {
        let mut valid_files = Vec::new();
        for p in &open_files {
            if is_valid_vpn_profile_file(p).unwrap_or(false) {
                valid_files.push(p.clone());
            }
        }
        if valid_files.is_empty() {
            unsafe {
                let title = to_wide("LARP — Not a VPN Profile");
                let msg = to_wide(
                    "The selected file does not appear to be a WireGuard, AmneziaWG, or OpenVPN profile.",
                );
                let _ = MessageBoxW(
                    HWND::default(),
                    PCWSTR(msg.as_ptr()),
                    PCWSTR(title.as_ptr()),
                    MB_OK | MB_ICONINFORMATION,
                );
            }
            return Some(CliStartupAction::Exit(0));
        }
        if forward_paths_to_running_larp(&valid_files) {
            return Some(CliStartupAction::Exit(0));
        }
        return Some(CliStartupAction::OpenManagerWithFiles(valid_files));
    }

    if (show_wizard || show_flyout)
        && import_paths.is_empty()
        && !install_warp
        && !enable_warp
        && !disable_warp
        && !enable_killswitch
        && !disable_killswitch
        && !uninstall
        && remove_id.is_none()
    {
        unsafe {
            let class_name = to_wide("LarpTrayWindowClass");
            if let Ok(existing) = FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) {
                if !existing.0.is_null() {
                    let msg_name = to_wide(if show_flyout {
                        "LARP_ShowFlyout"
                    } else {
                        "LARP_ShowWizard"
                    });
                    let msg = RegisterWindowMessageW(PCWSTR(msg_name.as_ptr()));
                    if msg != 0 {
                        let _ = PostMessageW(existing, msg, WPARAM(0), LPARAM(0));
                    }
                    return Some(CliStartupAction::Exit(0));
                }
            }
        }
        return None;
    }

    let resolved_pool = pool_path.unwrap_or_else(|| {
        let _ = app_data_dir();
        vpn_pool_path()
    });
    let resolved_sid = user_sid.or_else(|| current_user_sid().ok());

    let res: Result<(), String> = if !import_paths.is_empty()
        || enable_warp
        || install_warp
        || provision_warp
        || enable_killswitch
    {
        let Some(ref sid) = resolved_sid else {
            append_setup_log("CLI setup error: Missing --user-sid and could not detect caller SID");
            return Some(CliStartupAction::Exit(1));
        };
        let mut combined = Ok(());
        if provision_warp {
            combined = run_provision_warp(sid, warp_license.as_deref(), renew_warp);
        } else if install_warp {
            combined = run_install_warp(sid);
        } else if enable_warp {
            combined = run_enable_warp(sid);
        }
        if combined.is_ok() && !import_paths.is_empty() {
            combined = run_import(
                &import_paths,
                sid,
                &resolved_pool,
                force_mtu,
                ovpn_auth_file.as_deref(),
            );
        }
        if combined.is_ok() && enable_killswitch {
            combined = run_enable_killswitch(sid, &resolved_pool, rules_path.as_deref());
        }
        combined
    } else if upgrade_native {
        match resolved_sid.as_deref() {
            Some(sid) => upgrade_native_pool(sid, &resolved_pool),
            None => Err("User SID unavailable for profile upgrade".to_string()),
        }
    } else if rescan_warp {
        run_rescan_warp()
    } else if sync_service_host {
        run_sync_service_host(&resolved_pool)
    } else if sync_killswitch_state {
        run_sync_killswitch_state(&resolved_pool, rules_path.as_deref())
    } else if install_ovpn_headless {
        run_install_ovpn_headless()
    } else if install_awg_headless {
        run_install_awg_headless()
    } else if install_singbox {
        match resolved_sid.as_deref() {
            Some(sid) => {
                let user_dir = rules_path
                    .as_deref()
                    .and_then(|p| p.parent())
                    .or_else(|| resolved_pool.parent())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(app_data_dir);
                run_install_singbox(sid, &user_dir, &resolved_pool)
            }
            None => Err("User SID unavailable for sing-box install".to_string()),
        }
    } else if optimize_ovpn {
        run_optimize_ovpn()
    } else if optimize_awg {
        run_optimize_awg()
    } else if let Some(ref id) = remove_id {
        run_remove(id, &resolved_pool)
    } else if let Some((ref id, ref lbl)) = rename_pair {
        run_rename(id, lbl, &resolved_pool)
    } else if disable_warp {
        run_disable_warp()
    } else if disable_killswitch {
        run_disable_killswitch()
    } else if uninstall {
        run_uninstall(&resolved_pool)
    } else {
        return None;
    };

    match res {
        Ok(()) => {
            let _ = set_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(LAST_SETUP_ERR_VAL), "");
            Some(CliStartupAction::Exit(0))
        }
        Err(e) => {
            let short: String = e.chars().take(220).collect();
            let _ = set_reg_sz(HKEY_LOCAL_MACHINE, HKLM_LARP_KEY, Some(LAST_SETUP_ERR_VAL), &short);
            append_setup_log(&format!("CLI setup error: {e}"));
            eprintln!("LARP setup error: {e}");
            Some(CliStartupAction::Exit(1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_requires_the_managed_service_name_for_the_profile() {
        let mut pool = crate::pool::parse_vpn_pool(
            "sample|LarpWgTunnel$larp_sample|Sample|US|192.0.2.20|native_wg|51820:udp",
        );
        let profile = pool.first_mut().unwrap();
        assert_eq!(managed_tunnel_name(profile).as_deref(), Ok("larp_sample"));
        profile.service_name = "WireGuardTunnel$larp_sample".to_owned();
        assert!(managed_tunnel_name(profile).is_err());
        profile.id = "..\\unrelated".to_owned();
        assert!(managed_tunnel_name(profile).is_err());
    }

    #[test]
    fn validates_user_sids_strictly() {
        assert!(is_valid_user_sid(
            "S-1-5-21-1000000001-2000000002-3000000003-1001"
        ));
        assert!(!is_valid_user_sid("S-1-5-18"));
        assert!(!is_valid_user_sid("S-1-5-21-1-2-3-1001)(A;;GA;;;WD)"));
        assert!(!is_valid_user_sid("S-1-5-21-1-2-3"));
        assert!(!is_valid_user_sid("WD"));
    }

    #[test]
    fn infers_real_iso_countries_never_wg_or_ov() {
        assert_eq!(infer_country_code("WG-US-01"), "US");
        assert_eq!(infer_country_code("Singapore server"), "SG");
        assert_eq!(infer_country_code("tokyo-free-12.protonvpn"), "JP");
        assert_eq!(infer_country_code("OVPN-node-9"), "VPN");
        assert_eq!(make_safe_id("ProtonVPN-SG-FREE-11"), "sgfree11");
        assert_eq!(make_safe_id("ProtonVPN-SG-FREE-21"), "sgfree21");
    }

    #[test]
    fn parses_official_proton_vpn_conf_label_and_strips_saveconfig_comments() {
        let conf = "[Interface]\n\
                    # Key for MyLaptop\n\
                    # Bouncing = 4\n\
                    # NetShield = 1\n\
                    # Moderate NAT = off\n\
                    # NAT-PMP (Port Forwarding) = off\n\
                    # VPN Accelerator = on\n\
                    SaveConfig = true\n\
                    PrivateKey = AAAA=\n\
                    Address = 10.2.0.2/32\n\
                    DNS = 10.2.0.1\n\n\
                    [Peer]\n\
                    # SG-FREE#21\n\
                    PublicKey = BBBB=\n\
                    AllowedIPs = 0.0.0.0/0\n\
                    Endpoint = 198.51.100.75:51820 # official port\n";
        let p = sanitize_wireguard_conf(conf, "wg-SG-FREE-21", true).expect("valid proton conf");
        assert_eq!(p.label, "SG-FREE#21");
        assert_eq!(p.country, "SG");
        assert_eq!(p.endpoint_host, "198.51.100.75");
        assert_eq!(p.endpoint_port, 51820);
        assert!(p.sanitized_text.contains("MTU = 1280"));
        assert!(!p.sanitized_text.contains("SaveConfig"));
        assert!(!p.sanitized_text.contains("# official port"));
    }

    #[test]
    fn sanitizes_valid_wireguard_and_injects_mtu() {
        let conf = "# Proton SG-FREE#11\n\
                    [Interface]\nPrivateKey = AAAA=\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\
                    [Peer]\nPublicKey = BBBB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.10:51820\n";
        let p = sanitize_wireguard_conf(conf, "sg-free-11", true).expect("valid conf");
        assert_eq!(p.engine, TunnelEngine::WireGuard);
        assert_eq!(p.endpoint_host, "198.51.100.10");
        assert_eq!(p.country, "SG");
        assert!(p.sanitized_text.contains("MTU = 1280"));
    }

    #[test]
    fn detects_amneziawg_and_ipv6_endpoint() {
        let conf = "[Interface]\nPrivateKey = AAAA=\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nH1 = 123\n\
                    [Peer]\nPublicKey = BBBB=\nEndpoint = [2001:db8::1]:51820\n";
        let p = sanitize_wireguard_conf(conf, "de_awg", false).expect("valid awg");
        assert_eq!(p.engine, TunnelEngine::AmneziaWg);
        assert_eq!(p.endpoint_host, "2001:db8::1");
        assert_eq!(p.endpoint_port, 51820);
        assert!(!p.sanitized_text.contains("MTU = 1280"));
    }

    #[test]
    fn blocks_command_execution_directives_in_conf() {
        for bad in ["PreUp", "PostUp", "PreDown", "PostDown", "postup"] {
            let conf = format!(
                "[Interface]\nPrivateKey = AAAA=\n{bad} = cmd /c calc.exe\n\
                 [Peer]\nPublicKey = BBBB=\nEndpoint = 1.2.3.4:51820\n"
            );
            let err = sanitize_wireguard_conf(&conf, "evil", false).unwrap_err();
            assert!(err.contains("Security check blocked"), "unexpected err: {err}");
        }
    }

    #[test]
    fn sanitizes_openvpn_conf_with_inline_certs_and_auth() {
        let ovpn = "client\n\
                    dev tun\n\
                    proto udp\n\
                    remote 203.0.113.20 1194\n\
                    auth-user-pass\n\
                    <ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n";
        assert!(ovpn_needs_auth(ovpn));
        let (parsed, needs_auth) = sanitize_openvpn_conf(
            ovpn,
            "jp-free-12.protonvpn.udp",
            Some(r"C:\ProgramData\LARP\larp_jpfree12.auth"),
        )
        .expect("valid ovpn");
        assert!(needs_auth);
        assert_eq!(parsed.engine, TunnelEngine::OpenVpn);
        assert_eq!(parsed.country, "JP");
        assert_eq!(parsed.endpoint_host, "203.0.113.20");
        assert_eq!(parsed.endpoint_port, 1194);
        assert!(!parsed.proto_tcp);
        assert!(parsed.sanitized_text.contains("block-outside-dns"));
        assert!(parsed
            .sanitized_text
            .contains(r#"auth-user-pass "C:\\ProgramData\\LARP\\larp_jpfree12.auth""#));
    }

    #[test]
    fn blocks_dangerous_ovpn_directives_and_zip_slip() {
        let evil = "client\nremote 1.2.3.4 443 tcp\nscript-security 2\nup calc.exe\n";
        let err = sanitize_openvpn_conf(evil, "bad", None).unwrap_err();
        assert!(err.contains("Security check blocked"));

        assert!(is_safe_zip_entry_name("sg-free-11.conf"));
        assert!(is_safe_zip_entry_name("proton/jp.ovpn"));
        assert!(!is_safe_zip_entry_name("../../Windows/evil.conf"));
        assert!(!is_safe_zip_entry_name("C:\\evil.conf"));
        assert!(!is_safe_zip_entry_name("readme.txt"));
    }

    #[test]
    fn parses_single_and_multi_select_open_filename_buffers() {
        let single: Vec<u16> = "C:\\Users\\test\\wg.conf\0\0".encode_utf16().collect();
        assert_eq!(
            parse_open_filename_buffer(&single),
            vec![PathBuf::from(r"C:\Users\test\wg.conf")]
        );

        let multi: Vec<u16> = "C:\\Configs\0sg1.conf\0jp1.conf\0\0".encode_utf16().collect();
        assert_eq!(
            parse_open_filename_buffer(&multi),
            vec![
                PathBuf::from(r"C:\Configs\sg1.conf"),
                PathBuf::from(r"C:\Configs\jp1.conf"),
            ]
        );
    }

    #[test]
    fn rejects_oversized_control_chars_and_quotes_win_args() {
        let huge = "a".repeat(70_000);
        assert!(sanitize_wireguard_conf(&huge, "big", false).is_err());

        let ctrl = "[Interface]\nPrivateKey = AA\x07\n[Peer]\nPublicKey = BB\nEndpoint = 1.1.1.1:51820\n";
        assert!(sanitize_wireguard_conf(ctrl, "ctrl", false).is_err());

        assert_eq!(quote_win_arg("plain.conf"), "plain.conf");
        assert_eq!(quote_win_arg(r"C:\My Configs\"), r#""C:\My Configs\\""#);
        assert_eq!(quote_win_arg(r#"a"b"#), r#""a\"b""#);
    }

    #[test]
    fn rejects_malformed_configs_and_whitespace_endpoints() {
        let ws_ep = "[Interface]\nPrivateKey = A=\n[Peer]\nPublicKey = B=\nEndpoint = 1.2.3.4:51820 extra\n";
        assert!(sanitize_wireguard_conf(ws_ep, "bad", false).is_err());

        let no_priv = "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = B=\nEndpoint = 1.2.3.4:51820\n";
        assert!(sanitize_wireguard_conf(no_priv, "bad", false).is_err());

        assert!(extract_endpoint_host("[2001:db8::1:51820").is_err());
        assert!(extract_endpoint_host("vpn.example.com").is_err());
        assert_eq!(
            extract_endpoint_host("vpn.example.com:51820").as_deref(),
            Ok("vpn.example.com")
        );
    }

    #[test]
    fn builds_headless_winget_commands_and_validates_msi_guids() {
        let ovpn = winget_install_command("OpenVPNTechnologies.OpenVPN").unwrap();
        assert!(ovpn.contains("ADDLOCAL=OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6"));
        assert!(!ovpn.contains("OpenVPN.GUI"));
        assert!(!ovpn.contains("OpenVPN.Service"));

        let awg = winget_install_command("Amnezia.AmneziaWG").unwrap();
        assert!(awg.contains("DO_NOT_LAUNCH=1 /qn /norestart"));
        assert!(winget_install_command("Evil.Package").is_err());

        assert!(is_valid_msi_guid("{076142F8-FC05-4567-B85D-064A32E6745E}"));
        assert!(is_valid_msi_guid("{076142f8-fc05-4567-b85d-064a32e6745e}"));
        assert!(!is_valid_msi_guid("076142F8-FC05-4567-B85D-064A32E6745E"));
        assert!(!is_valid_msi_guid("{076142F8-FC05-4567-B85D-064A32E6745E} && calc"));

        assert!(is_openvpn_uninstall_entry(
            "OpenVPN 2.7.1001",
            r"MsiExec.exe /X{076142F8-FC05-4567-B85D-064A32E6745E}"
        ));
        assert!(!is_openvpn_uninstall_entry(
            "OpenVPN Connect",
            r"C:\Program Files\OpenVPN Connect\uninstall.exe"
        ));
        assert!(!is_openvpn_uninstall_entry(
            "Other VPN",
            r"MsiExec.exe /X{076142F8-FC05-4567-B85D-064A32E6745E}"
        ));
    }

    #[test]
    fn parses_https_urls_and_enforces_host_allowlist() {
        assert_eq!(
            parse_https_url("https://SWUPDATE.OpenVPN.org:8443/community/releases/test.msi"),
            Ok((
                "swupdate.openvpn.org".to_string(),
                8443,
                "/community/releases/test.msi".to_string()
            ))
        );
        assert!(parse_https_url("http://swupdate.openvpn.org/test.msi").is_err());
        assert!(parse_https_url("https://user@github.com/file").is_err());
        assert!(parse_https_url("https://github.com/a b").is_err());
        assert!(is_host_allowed("swupdate.openvpn.net", OVPN_ALLOWED_HOSTS));
        assert!(!is_host_allowed("evil.example.com", OVPN_ALLOWED_HOSTS));
        assert!(is_host_allowed(
            "release-assets.githubusercontent.com",
            AWG_ALLOWED_HOSTS
        ));
    }

    #[test]
    fn extracts_latest_openvpn_msi_and_amneziawg_asset_with_sha256() {
        let html = r#"
            <a href="https://swupdate.openvpn.org/community/releases/OpenVPN-2.6.14-I001-amd64.msi">old</a>
            <a href="https://swupdate.openvpn.net/community/releases/OpenVPN-2.7.10-I001-amd64.msi">new</a>
            <a href="https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.9-I002-amd64.msi">mid</a>
        "#;
        assert_eq!(
            extract_latest_openvpn_msi_url(html).as_deref(),
            Some("https://swupdate.openvpn.net/community/releases/OpenVPN-2.7.10-I001-amd64.msi")
        );

        let gh_json = r#"{
            "tag_name": "3.1.0",
            "assets": [
                {
                    "name": "amneziawg-arm64-3.1.0.msi",
                    "digest": "sha256:3aec023884944890fac151f9cd4be3e92d39f9987c49da248837529c006ea2aa",
                    "browser_download_url": "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/download/3.1.0/amneziawg-arm64-3.1.0.msi"
                },
                {
                    "name": "amneziawg-amd64-3.1.0.msi",
                    "digest": "sha256:A1B48EA8699CD347832A3691D832004574EF8AD65BCF887611AC8ACB99B7DE8B",
                    "browser_download_url": "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/download/3.1.0/amneziawg-amd64-3.1.0.msi"
                }
            ]
        }"#;
        let (url, digest) =
            extract_latest_amneziawg_msi_asset(gh_json).expect("amd64 asset expected");
        assert_eq!(
            url,
            "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/download/3.1.0/amneziawg-amd64-3.1.0.msi"
        );
        assert_eq!(
            digest.as_deref(),
            Some("a1b48ea8699cd347832a3691d832004574ef8ad65bcf887611ac8acb99b7de8b")
        );
    }

    #[test]
    fn computes_rfc6234_sha256_vectors() {
        assert_eq!(
            sha256_bytes_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let a1000 = vec![b'a'; 1000];
        assert_eq!(
            sha256_bytes_hex(&a1000),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn verifies_authenticode_on_embedded_signed_binary_and_rejects_unsigned_file() {
        let signed = Path::new(env!("CARGO_MANIFEST_DIR")).join(r"drivers\amd64\wireguard.dll");
        verify_authenticode_signature(&signed).expect("embedded Authenticode signature should pass");
        let tmp = std::env::temp_dir().join("larp_unsigned_trust_test.bin");
        let _guard = TempFileGuard(tmp.clone());
        fs::write(&tmp, b"not a signed PE or MSI").unwrap();
        assert!(verify_authenticode_signature(&tmp).is_err());
    }

    #[test]
    fn extracts_latest_singbox_amd64_zip_and_skips_legacy_win7() {
        let sample = r#"{
            "assets": [
                {
                    "name": "sing-box-1.14.10-windows-amd64-legacy-windows-7.zip",
                    "browser_download_url": "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64-legacy-windows-7.zip",
                    "digest": "sha256:0615b6a7a621676277ffefa463b6819ae23f531a4ac05ac71232a73b633ec043"
                },
                {
                    "name": "sing-box-1.14.10-windows-amd64.zip",
                    "browser_download_url": "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip",
                    "digest": "sha256:d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77"
                }
            ]
        }"#;
        let (url, sha) = extract_latest_singbox_zip_asset(sample).expect("should find zip asset");
        assert!(url.ends_with("sing-box-1.14.10-windows-amd64.zip"));
        assert!(!url.contains("legacy-windows-7"));
        assert_eq!(
            sha.as_deref(),
            Some("d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77")
        );
        let listing = "sing-box-1.14.10-windows-amd64/LICENSE\n../sing-box.exe\n/sing-box.exe\nsing-box-1.14.10-windows-amd64/sing-box.exe\n";
        assert_eq!(
            find_singbox_exe_entry(listing).as_deref(),
            Some("sing-box-1.14.10-windows-amd64/sing-box.exe")
        );
        assert_eq!(find_singbox_exe_entry("../sing-box.exe\n/sing-box.exe\n"), None);
    }

    #[test]
    #[ignore = "requires live Internet connectivity to upstream release servers"]
    fn live_fetches_and_verifies_upstream_msis() {
        let html = winhttp_get_text(OVPN_DOWNLOAD_PAGE_URL, OVPN_ALLOWED_HOSTS, 2 * 1024 * 1024)
            .expect("openvpn downloads html");
        let ovpn_url = extract_latest_openvpn_msi_url(&html).expect("openvpn msi url");
        let ovpn_tmp = std::env::temp_dir().join("larp_live_ovpn_test.msi");
        let _g1 = TempFileGuard(ovpn_tmp.clone());
        winhttp_download_file(&ovpn_url, OVPN_ALLOWED_HOSTS, &ovpn_tmp, 64 * 1024 * 1024)
            .expect("openvpn msi download");
        assert!(fs::metadata(&ovpn_tmp).unwrap().len() > 1_000_000);
        verify_authenticode_signature(&ovpn_tmp).expect("openvpn msi authenticode");

        let json = winhttp_get_text(AWG_RELEASES_API_URL, AWG_ALLOWED_HOSTS, 2 * 1024 * 1024)
            .expect("amneziawg github api json");
        let (awg_url, expected_sha) =
            extract_latest_amneziawg_msi_asset(&json).expect("amneziawg asset");
        let awg_tmp = std::env::temp_dir().join("larp_live_awg_test.msi");
        let _g2 = TempFileGuard(awg_tmp.clone());
        winhttp_download_file(&awg_url, AWG_ALLOWED_HOSTS, &awg_tmp, 64 * 1024 * 1024)
            .expect("amneziawg msi download");
        assert!(fs::metadata(&awg_tmp).unwrap().len() > 1_000_000);
        if let Some(expected) = expected_sha {
            let actual = sha256_file_hex(&awg_tmp).expect("sha256");
            assert_eq!(actual, expected);
        } else {
            verify_authenticode_signature(&awg_tmp).expect("amneziawg msi authenticode");
        }
    }

    #[test]
    fn derives_adaptive_rules_path_next_to_pool_when_omitted() {
        let pool = Path::new(r"C:\Users\Alice\AppData\Local\LARP\vpn_pool.ini");
        assert_eq!(
            derive_rules_path_for_pool(pool, None),
            Some(PathBuf::from(r"C:\Users\Alice\AppData\Local\LARP\adaptive_rules.ini"))
        );
        let explicit = Path::new(r"D:\Custom\rules.ini");
        assert_eq!(
            derive_rules_path_for_pool(pool, Some(explicit)),
            Some(PathBuf::from(r"D:\Custom\rules.ini"))
        );
    }

    #[test]
    fn classifies_warp_backend_status_by_transport() {
        use crate::config::WarpTransport;

        // Auto picks any ready backend even if native is locked or missing.
        assert_eq!(
            classify_warp_backend_status(WarpTransport::Auto, true, false, false, false, true, true),
            WarpBackendStatus::Ready
        );
        assert_eq!(
            classify_warp_backend_status(WarpTransport::Auto, true, false, true, false, false, false),
            WarpBackendStatus::Locked
        );
        assert_eq!(
            classify_warp_backend_status(WarpTransport::Auto, false, false, false, false, false, false),
            WarpBackendStatus::NotInstalled
        );
        assert_eq!(
            classify_warp_backend_status(WarpTransport::Auto, false, false, true, true, false, false),
            WarpBackendStatus::Ready
        );

        // Specific transports report only their selected backend.
        assert_eq!(
            classify_warp_backend_status(WarpTransport::KernelWg, true, false, true, true, true, true),
            WarpBackendStatus::Locked
        );
        assert_eq!(
            classify_warp_backend_status(WarpTransport::KernelWg, false, false, true, true, true, true),
            WarpBackendStatus::NotInstalled
        );
        assert_eq!(
            classify_warp_backend_status(WarpTransport::Masque443, true, true, true, false, true, true),
            WarpBackendStatus::Locked
        );
        assert_eq!(
            classify_warp_backend_status(WarpTransport::OfficialSvc, true, true, true, true, true, false),
            WarpBackendStatus::Locked
        );
        assert_eq!(
            classify_warp_backend_status(WarpTransport::OfficialSvc, true, true, true, true, true, true),
            WarpBackendStatus::Ready
        );
    }
}
