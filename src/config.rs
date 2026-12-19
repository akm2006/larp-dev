use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemInformation::GetLocalTime;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SVC_CF_WARP: &str = "CloudflareWARP";
pub const SVC_NATIVE_WARP: &str = "LarpWgTunnel$larp_warp";
pub const SVC_NATIVE_WARP_SEC: &str = "LarpWgTunnel$larp_warp_sec";
pub const SVC_MASQUE_WARP: &str = "LarpMasqueTunnel$warp";
pub const SVC_KILLSWITCH: &str = "LarpKillSwitch";
pub const SVC_SINGBOX: &str = "LarpSingBox";
pub const SVC_OPENVPN_LEGACY: &str = "OpenVPNService";
pub const SVC_OPENVPN_INTERACTIVE: &str = "OpenVPNServiceInteractive";
pub const SVC_AMNEZIAWG_MANAGER: &str = "AmneziaWGManager";
const SVC_WIREGUARD_MANAGER: &str = "WireGuardManager";
const OVPN_GUI_RUN_VALUE: &str = "OpenVPN-GUI";
pub const PROGRAMDATA_DIR: &str = r"C:\ProgramData\LARP";
pub const PROGRAMDATA_SVC_EXE: &str = r"C:\ProgramData\LARP\larp-svc.exe";
pub const PROGRAMDATA_WG_DLL: &str = r"C:\ProgramData\LARP\wireguard.dll";
pub const PROGRAMDATA_WINTUN_DLL: &str = r"C:\ProgramData\LARP\wintun.dll";
pub const PROGRAMDATA_SINGBOX_EXE: &str = r"C:\ProgramData\LARP\sing-box.exe";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Warp,
    Vpn,
    Adaptive,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Normal => "normal",
            Mode::Warp => "warp",
            Mode::Vpn => "vpn",
            Mode::Adaptive => "adaptive",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "warp" => Mode::Warp,
            "vpn" => Mode::Vpn,
            "adaptive" | "tri" => Mode::Adaptive,
            _ => Mode::Normal,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Mode::Normal => "Normal Internet",
            Mode::Warp => "Cloudflare WARP",
            Mode::Vpn => "VPN",
            Mode::Adaptive => "Smart Routing",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Mode::Normal => "Normal",
            Mode::Warp => "WARP",
            Mode::Vpn => "VPN",
            Mode::Adaptive => "Smart",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarpTransport {
    Auto,
    KernelWg,
    Masque443,
    OfficialSvc,
}

impl WarpTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            WarpTransport::Auto => "auto",
            WarpTransport::KernelWg => "kernel_wg",
            WarpTransport::Masque443 => "masque_443",
            WarpTransport::OfficialSvc => "official",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "kernel_wg" | "wg" | "wgnt" => WarpTransport::KernelWg,
            "masque_443" | "masque" => WarpTransport::Masque443,
            "official" => WarpTransport::OfficialSvc,
            _ => WarpTransport::Auto,
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            WarpTransport::Auto => "Auto (Fastest)",
            WarpTransport::KernelWg => "WireGuard",
            WarpTransport::Masque443 => "HTTPS (:443)",
            WarpTransport::OfficialSvc => "Official App",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarpBackendStatus {
    Ready,
    Locked,
    NotInstalled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupMode {
    Normal,
    Warp,
    Vpn,
    Adaptive,
    Last,
}

impl StartupMode {
    pub fn as_str(self) -> &'static str {
        match self {
            StartupMode::Normal => "normal",
            StartupMode::Warp => "warp",
            StartupMode::Vpn => "vpn",
            StartupMode::Adaptive => "adaptive",
            StartupMode::Last => "last",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "warp" => StartupMode::Warp,
            "vpn" => StartupMode::Vpn,
            "adaptive" => StartupMode::Adaptive,
            "last" => StartupMode::Last,
            _ => StartupMode::Normal,
        }
    }

    pub fn resolve(self, last_mode: Mode) -> Mode {
        match self {
            StartupMode::Normal => Mode::Normal,
            StartupMode::Warp => Mode::Warp,
            StartupMode::Vpn => Mode::Vpn,
            StartupMode::Adaptive => Mode::Adaptive,
            StartupMode::Last => last_mode,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    System,
    Dark,
    Light,
}

impl ThemeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ThemeMode::System => "system",
            ThemeMode::Dark => "dark",
            ThemeMode::Light => "light",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "dark" => ThemeMode::Dark,
            "light" => ThemeMode::Light,
            _ => ThemeMode::System,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppConfig {
    pub startup_mode: StartupMode,
    pub last_mode: Mode,
    pub vpn_selection: String,
    pub theme: ThemeMode,
    pub notifications: bool,
    pub wifi_autoprotect: bool,
    pub wifi_protect_mode: Mode,
    pub trusted_ssids: Vec<String>,
    pub hotkey_enabled: bool,
    pub kill_switch: bool,
    pub warp_transport: WarpTransport,
    pub setup_completed: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            startup_mode: StartupMode::Normal,
            last_mode: Mode::Normal,
            vpn_selection: "auto".to_string(),
            theme: ThemeMode::System,
            notifications: true,
            wifi_autoprotect: false,
            wifi_protect_mode: Mode::Warp,
            trusted_ssids: Vec::new(),
            hotkey_enabled: false,
            kill_switch: false,
            warp_transport: WarpTransport::Auto,
            setup_completed: false,
        }
    }
}

fn escape_ssid(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match *b {
            b'%' => out.push_str("%25"),
            b',' => out.push_str("%2C"),
            b'\n' => out.push_str("%0A"),
            b'\r' => out.push_str("%0D"),
            _ => out.push(*b as char),
        }
    }
    out
}

fn unescape_ssid(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn app_data_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".to_string());
    let dir = PathBuf::from(base).join("LARP");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn config_path() -> PathBuf {
    app_data_dir().join("config.ini")
}

pub fn log_path() -> PathBuf {
    app_data_dir().join("larp.log")
}

pub fn wireguard_exe_path() -> Option<PathBuf> {
    let p = PathBuf::from(r"C:\Program Files\WireGuard\wireguard.exe");
    p.is_file().then_some(p)
}

pub fn amneziawg_exe_path() -> Option<PathBuf> {
    let p = PathBuf::from(r"C:\Program Files\AmneziaWG\amneziawg.exe");
    p.is_file().then_some(p)
}

pub fn warp_cli_path() -> Option<PathBuf> {
    let p = PathBuf::from(r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe");
    p.is_file().then_some(p)
}

pub fn openvpn_exe_path() -> Option<PathBuf> {
    for candidate in [
        r"C:\Program Files\OpenVPN\bin\openvpn.exe",
        r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn openvpn_gui_exe_path() -> Option<PathBuf> {
    for candidate in [
        r"C:\Program Files\OpenVPN\bin\openvpn-gui.exe",
        r"C:\Program Files (x86)\OpenVPN\bin\openvpn-gui.exe",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OvpnEngineState {
    NotInstalled,
    GuiBloatPresent,
    HeadlessReady,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AwgEngineState {
    NotInstalled,
    ManagerBloatPresent,
    HeadlessReady,
}

fn classify_ovpn_state(
    exe_present: bool,
    gui_exe_present: bool,
    ovpn_svc_present: bool,
    ovpn_interactive_present: bool,
    autorun_present: bool,
) -> OvpnEngineState {
    if !exe_present {
        OvpnEngineState::NotInstalled
    } else if gui_exe_present || ovpn_svc_present || ovpn_interactive_present || autorun_present {
        OvpnEngineState::GuiBloatPresent
    } else {
        OvpnEngineState::HeadlessReady
    }
}

fn classify_awg_state(exe_present: bool, manager_svc_present: bool) -> AwgEngineState {
    if !exe_present {
        AwgEngineState::NotInstalled
    } else if manager_svc_present {
        AwgEngineState::ManagerBloatPresent
    } else {
        AwgEngineState::HeadlessReady
    }
}

fn is_openvpn_gui_autorun_present() -> bool {
    unsafe {
        let mut hkey = HKEY::default();
        let subkey = to_wide(RUN_KEY);
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return false;
        }
        let val_name = to_wide(OVPN_GUI_RUN_VALUE);
        let exists =
            RegQueryValueExW(hkey, PCWSTR(val_name.as_ptr()), None, None, None, None).is_ok();
        let _ = RegCloseKey(hkey);
        exists
    }
}

pub fn remove_openvpn_gui_autorun() -> bool {
    unsafe {
        let mut hkey = HKEY::default();
        let subkey = to_wide(RUN_KEY);
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ | KEY_SET_VALUE,
            &mut hkey,
        )
        .is_err()
        {
            return true;
        }
        let val_name = to_wide(OVPN_GUI_RUN_VALUE);
        let exists =
            RegQueryValueExW(hkey, PCWSTR(val_name.as_ptr()), None, None, None, None).is_ok();
        let ok = if exists {
            RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr())).is_ok()
        } else {
            true
        };
        let _ = RegCloseKey(hkey);
        ok
    }
}

pub fn ovpn_engine_state() -> OvpnEngineState {
    use crate::scm::{query_state, SvcState};
    classify_ovpn_state(
        openvpn_exe_path().is_some(),
        openvpn_gui_exe_path().is_some(),
        query_state(SVC_OPENVPN_LEGACY) != SvcState::Missing,
        query_state(SVC_OPENVPN_INTERACTIVE) != SvcState::Missing,
        is_openvpn_gui_autorun_present(),
    )
}

pub fn awg_engine_state() -> AwgEngineState {
    use crate::scm::{query_state, SvcState};
    classify_awg_state(
        amneziawg_exe_path().is_some(),
        query_state(SVC_AMNEZIAWG_MANAGER) != SvcState::Missing,
    )
}

pub fn detect_legacy_idle_services() -> Vec<&'static str> {
    use crate::scm::{query_state, SvcState};
    [
        SVC_OPENVPN_LEGACY,
        SVC_OPENVPN_INTERACTIVE,
        SVC_AMNEZIAWG_MANAGER,
        SVC_WIREGUARD_MANAGER,
    ]
    .into_iter()
    .filter(|svc| query_state(svc) == SvcState::Running)
    .collect()
}

fn find_bundled_driver_dll(name: &str) -> Option<PathBuf> {
    let pd = PathBuf::from(PROGRAMDATA_DIR).join(name);
    if pd.is_file() {
        return Some(pd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let bundled = dir.join("drivers").join("amd64").join(name);
            if bundled.is_file() {
                return Some(bundled);
            }
            let flat = dir.join(name);
            if flat.is_file() {
                return Some(flat);
            }
        }
    }
    None
}

pub fn wireguard_dll_path() -> Option<PathBuf> {
    find_bundled_driver_dll("wireguard.dll")
}

pub fn wintun_dll_path() -> Option<PathBuf> {
    find_bundled_driver_dll("wintun.dll")
}

pub fn singbox_exe_path() -> Option<PathBuf> {
    let p = PathBuf::from(PROGRAMDATA_SINGBOX_EXE);
    p.is_file().then_some(p)
}

pub fn is_singbox_ready() -> bool {
    singbox_exe_path().is_some()
        && std::path::Path::new(PROGRAMDATA_WINTUN_DLL).is_file()
        && crate::scm::query_state(SVC_SINGBOX) != crate::scm::SvcState::Missing
}

impl AppConfig {
    pub fn parse(content: &str) -> Self {
        let mut cfg = Self::default();
        let mut saw_setup_completed = false;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                match k.trim() {
                    "startup_mode" => cfg.startup_mode = StartupMode::from_str(v),
                    "last_mode" => cfg.last_mode = Mode::from_str(v),
                    "vpn_selection" => {
                        let s = v.trim();
                        if !s.is_empty() {
                            cfg.vpn_selection = s.to_string();
                        }
                    }
                    "theme" => cfg.theme = ThemeMode::from_str(v),
                    "notifications" => cfg.notifications = v.trim() != "0",
                    "wifi_autoprotect" => cfg.wifi_autoprotect = v.trim() == "1",
                    "wifi_protect_mode" => {
                        let m = Mode::from_str(v);
                        cfg.wifi_protect_mode = match m {
                            Mode::Vpn => Mode::Vpn,
                            _ => Mode::Warp,
                        };
                    }
                    "trusted_ssids" => {
                        cfg.trusted_ssids = v
                            .split(',')
                            .map(|part| unescape_ssid(part.trim()))
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    "hotkey_enabled" => cfg.hotkey_enabled = v.trim() == "1",
                    "kill_switch" => cfg.kill_switch = v.trim() == "1",
                    "warp_transport" => cfg.warp_transport = WarpTransport::from_str(v),
                    "setup_completed" => {
                        saw_setup_completed = true;
                        cfg.setup_completed = v.trim() == "1";
                    }
                    _ => {}
                }
            }
        }
        // Existing pre-v1.2 configs without setup_completed are treated as already set up
        if !saw_setup_completed && !content.trim().is_empty() {
            cfg.setup_completed = true;
        }
        cfg
    }

    pub fn serialize(&self) -> String {
        let ssids: Vec<String> = self
            .trusted_ssids
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| escape_ssid(s))
            .collect();
        format!(
            "startup_mode={}\nlast_mode={}\nvpn_selection={}\ntheme={}\nnotifications={}\nwifi_autoprotect={}\nwifi_protect_mode={}\ntrusted_ssids={}\nhotkey_enabled={}\nkill_switch={}\nwarp_transport={}\nsetup_completed={}\n",
            self.startup_mode.as_str(),
            self.last_mode.as_str(),
            self.vpn_selection,
            self.theme.as_str(),
            if self.notifications { 1 } else { 0 },
            if self.wifi_autoprotect { 1 } else { 0 },
            match self.wifi_protect_mode {
                Mode::Vpn => "vpn",
                _ => "warp",
            },
            ssids.join(","),
            if self.hotkey_enabled { 1 } else { 0 },
            if self.kill_switch { 1 } else { 0 },
            self.warp_transport.as_str(),
            if self.setup_completed { 1 } else { 0 }
        )
    }

    pub fn load() -> Self {
        match fs::read_to_string(config_path()) {
            Ok(content) => Self::parse(&content),
            Err(_) => Self::default(),
        }
    }

    /// Atomic config write via temp file + rename so a crash never corrupts config.ini.
    pub fn save(&self) {
        let dst = config_path();
        let tmp = dst.with_extension("ini.tmp");
        let text = self.serialize();
        if fs::write(&tmp, &text).is_ok() && fs::rename(&tmp, &dst).is_err() {
            let _ = fs::write(&dst, &text);
            let _ = fs::remove_file(&tmp);
        }
    }
}

static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn local_timestamp() -> String {
    unsafe {
        let st = GetLocalTime();
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
}

pub fn local_hhmm() -> String {
    unsafe {
        let st = GetLocalTime();
        format!("{:02}:{:02}", st.wHour, st.wMinute)
    }
}

pub fn log_line(msg: &str) {
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = log_path();
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > 262_144 {
            let old = path.with_extension("log.old");
            let _ = fs::remove_file(&old);
            let _ = fs::rename(&path, &old);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[{}] {}", local_timestamp(), msg);
    }
}

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

const PERSONALIZE_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

fn read_personalize_dword(value_name: &str) -> Option<u32> {
    unsafe {
        let mut hkey = HKEY::default();
        let subkey = to_wide(PERSONALIZE_KEY);
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return None;
        }
        let val_name = to_wide(value_name);
        let mut val: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        let mut kind = REG_DWORD;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut kind),
            Some(&mut val as *mut u32 as *mut u8),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        ok.then_some(val)
    }
}

pub fn is_system_apps_light_theme() -> bool {
    read_personalize_dword("AppsUseLightTheme") == Some(1)
}

pub fn is_system_taskbar_light_theme() -> bool {
    read_personalize_dword("SystemUsesLightTheme") == Some(1)
}

const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const APPROVED_RUN_KEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
const VALUE_NAME: &str = "LARP";

fn is_startup_approved_disabled() -> bool {
    unsafe {
        let mut hkey = HKEY::default();
        let subkey = to_wide(APPROVED_RUN_KEY);
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return false;
        }
        let val_name = to_wide(VALUE_NAME);
        let mut buf = [0u8; 16];
        let mut len = buf.len() as u32;
        let disabled = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            None,
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
        .is_ok()
            && len >= 1
            && (buf[0] & 1) == 1;
        let _ = RegCloseKey(hkey);
        disabled
    }
}

fn parse_autostart_exe_path(raw: &str) -> &str {
    let trimmed = raw.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = after_quote.find('"') {
            return after_quote[..end_quote].trim();
        }
        return after_quote.trim();
    }
    if let Some(pos) = trimmed.find(|c: char| c.is_whitespace()) {
        // Keep full path if it itself exists? Pure helper checks common unquoted exe+args split.
        // If no args are present, trimmed has no whitespace and is returned whole.
        return trimmed[..pos].trim();
    }
    trimmed
}

pub fn is_autostart_enabled() -> bool {
    if is_startup_approved_disabled() {
        return false;
    }
    unsafe {
        let mut hkey = HKEY::default();
        let subkey = to_wide(RUN_KEY);
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return false;
        }
        let val_name = to_wide(VALUE_NAME);
        let mut byte_len: u32 = 0;
        let mut val_type = REG_VALUE_TYPE::default();
        let valid = if RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut byte_len),
        )
        .is_ok()
            && byte_len >= 2
            && (val_type == REG_SZ || val_type == REG_EXPAND_SZ)
        {
            let mut wbuf = vec![0u16; (byte_len as usize).div_ceil(2)];
            let mut actual_len = (wbuf.len() * std::mem::size_of::<u16>()) as u32;
            if RegQueryValueExW(
                hkey,
                PCWSTR(val_name.as_ptr()),
                None,
                None,
                Some(wbuf.as_mut_ptr() as *mut u8),
                Some(&mut actual_len),
            )
            .is_ok()
            {
                let u16_len = (actual_len as usize / 2).min(wbuf.len());
                let raw = String::from_utf16_lossy(&wbuf[..u16_len]);
                let exe = parse_autostart_exe_path(&raw);
                !exe.is_empty() && std::path::Path::new(exe).is_file()
            } else {
                false
            }
        } else {
            false
        };
        let _ = RegCloseKey(hkey);
        valid
    }
}

pub fn set_autostart(enabled: bool) -> bool {
    unsafe {
        let mut hkey = HKEY::default();
        let subkey = to_wide(RUN_KEY);
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
        .is_err()
        {
            return false;
        }
        let val_name = to_wide(VALUE_NAME);
        let ok = if enabled {
            if let Ok(exe) = std::env::current_exe() {
                let cmd = format!("\"{}\"", exe.display());
                let wide = to_wide(&cmd);
                let bytes = std::slice::from_raw_parts(
                    wide.as_ptr() as *const u8,
                    wide.len() * std::mem::size_of::<u16>(),
                );
                let set_ok =
                    RegSetValueExW(hkey, PCWSTR(val_name.as_ptr()), 0, REG_SZ, Some(bytes)).is_ok();
                if set_ok {
                    let mut ahkey = HKEY::default();
                    let asub = to_wide(APPROVED_RUN_KEY);
                    if RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(asub.as_ptr()),
                        0,
                        PCWSTR::null(),
                        REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE,
                        None,
                        &mut ahkey,
                        None,
                    )
                    .is_ok()
                    {
                        let enabled_val: [u8; 12] = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                        let _ = RegSetValueExW(
                            ahkey,
                            PCWSTR(val_name.as_ptr()),
                            0,
                            REG_BINARY,
                            Some(&enabled_val),
                        );
                        let _ = RegCloseKey(ahkey);
                    }
                }
                set_ok
            } else {
                false
            }
        } else {
            RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr())).is_ok()
        };
        let _ = RegCloseKey(hkey);
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_escaped_ssids() {
        let v1_raw = "# v1.0 config\nstartup_mode=last\nlast_mode=vpn\nwarp_engine=masque\nnotifications=0\n";
        let cfg = AppConfig::parse(v1_raw);
        assert_eq!(cfg.startup_mode, StartupMode::Last);
        assert_eq!(cfg.last_mode, Mode::Vpn);
        assert_eq!(cfg.vpn_selection, "auto");
        assert_eq!(cfg.theme, ThemeMode::System);
        assert!(!cfg.notifications);
        assert!(!cfg.wifi_autoprotect);
        assert_eq!(cfg.wifi_protect_mode, Mode::Warp);
        assert!(cfg.trusted_ssids.is_empty());
        assert!(!cfg.hotkey_enabled);
        assert!(!cfg.kill_switch);
        assert!(cfg.setup_completed);
        assert!(!AppConfig::default().setup_completed);

        let mut cfg2 = cfg.clone();
        cfg2.vpn_selection = "jp1".to_string();
        cfg2.theme = ThemeMode::Dark;
        cfg2.wifi_autoprotect = true;
        cfg2.wifi_protect_mode = Mode::Vpn;
        cfg2.hotkey_enabled = true;
        cfg2.kill_switch = true;
        cfg2.trusted_ssids = vec![
            "Home, Wi-Fi".to_string(),
            "Office 100%".to_string(),
            "Cafe\nNet".to_string(),
        ];
        assert_eq!(AppConfig::parse(&cfg2.serialize()), cfg2);
    }

    #[test]
    fn startup_mode_resolution() {
        assert_eq!(StartupMode::Normal.resolve(Mode::Warp), Mode::Normal);
        assert_eq!(StartupMode::Last.resolve(Mode::Vpn), Mode::Vpn);
        assert_eq!(StartupMode::Warp.resolve(Mode::Normal), Mode::Warp);
    }

    #[test]
    fn parses_theme_modes_and_ignores_unknown_keys() {
        let raw = "theme=light\nunknown_future_key=foo\nstartup_mode=bogus\n";
        let cfg = AppConfig::parse(raw);
        assert_eq!(cfg.theme, ThemeMode::Light);
        assert_eq!(cfg.startup_mode, StartupMode::Normal);
    }

    #[test]
    fn classifies_openvpn_and_amneziawg_headless_states() {
        assert_eq!(
            classify_ovpn_state(false, true, true, true, true),
            OvpnEngineState::NotInstalled
        );
        assert_eq!(
            classify_ovpn_state(true, false, false, false, false),
            OvpnEngineState::HeadlessReady
        );
        assert_eq!(
            classify_ovpn_state(true, true, false, false, false),
            OvpnEngineState::GuiBloatPresent
        );
        assert_eq!(
            classify_ovpn_state(true, false, true, false, false),
            OvpnEngineState::GuiBloatPresent
        );
        assert_eq!(
            classify_ovpn_state(true, false, false, true, false),
            OvpnEngineState::GuiBloatPresent
        );
        assert_eq!(
            classify_ovpn_state(true, false, false, false, true),
            OvpnEngineState::GuiBloatPresent
        );

        assert_eq!(classify_awg_state(false, true), AwgEngineState::NotInstalled);
        assert_eq!(classify_awg_state(true, true), AwgEngineState::ManagerBloatPresent);
        assert_eq!(classify_awg_state(true, false), AwgEngineState::HeadlessReady);
    }

    #[test]
    fn parses_autostart_exe_paths() {
        assert_eq!(
            parse_autostart_exe_path("\"C:\\Program Files\\LARP\\larp.exe\"\0"),
            "C:\\Program Files\\LARP\\larp.exe"
        );
        assert_eq!(
            parse_autostart_exe_path("  \"C:\\Users\\User\\AppData\\Local\\LARP\\larp.exe\" --minimized  \0\0"),
            "C:\\Users\\User\\AppData\\Local\\LARP\\larp.exe"
        );
        assert_eq!(
            parse_autostart_exe_path("C:\\LARP\\larp.exe\0"),
            "C:\\LARP\\larp.exe"
        );
        assert_eq!(
            parse_autostart_exe_path("C:\\LARP\\larp.exe --tray"),
            "C:\\LARP\\larp.exe"
        );
        assert_eq!(parse_autostart_exe_path("  \0\0  "), "");
    }
}
