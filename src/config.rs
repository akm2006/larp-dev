use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::SystemInformation::GetLocalTime;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SVC_CF_WARP: &str = "CloudflareWARP";
pub const SVC_WG_WARP: &str = "WireGuardTunnel$npmwarp";
pub const PROGRAMDATA_DIR: &str = r"C:\ProgramData\LARP";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Warp,
    Vpn,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Normal => "normal",
            Mode::Warp => "warp",
            Mode::Vpn => "vpn",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "warp" => Mode::Warp,
            "vpn" => Mode::Vpn,
            _ => Mode::Normal,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Mode::Normal => "Normal Internet",
            Mode::Warp => "Cloudflare WARP",
            Mode::Vpn => "VPN Pool",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Mode::Normal => "Normal",
            Mode::Warp => "WARP",
            Mode::Vpn => "VPN",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarpEngine {
    Masque,
    WireGuard,
}

impl WarpEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            WarpEngine::Masque => "masque",
            WarpEngine::WireGuard => "wireguard",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "wireguard" | "wg" => WarpEngine::WireGuard,
            _ => WarpEngine::Masque,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupMode {
    Normal,
    Warp,
    Vpn,
    Last,
}

impl StartupMode {
    pub fn as_str(self) -> &'static str {
        match self {
            StartupMode::Normal => "normal",
            StartupMode::Warp => "warp",
            StartupMode::Vpn => "vpn",
            StartupMode::Last => "last",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "warp" => StartupMode::Warp,
            "vpn" => StartupMode::Vpn,
            "last" => StartupMode::Last,
            _ => StartupMode::Normal,
        }
    }

    pub fn resolve(self, last_mode: Mode) -> Mode {
        match self {
            StartupMode::Normal => Mode::Normal,
            StartupMode::Warp => Mode::Warp,
            StartupMode::Vpn => Mode::Vpn,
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
    pub warp_engine: WarpEngine,
    pub vpn_selection: String,
    pub theme: ThemeMode,
    pub notifications: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            startup_mode: StartupMode::Normal,
            last_mode: Mode::Normal,
            warp_engine: WarpEngine::Masque,
            vpn_selection: "auto".to_string(),
            theme: ThemeMode::System,
            notifications: true,
        }
    }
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

impl AppConfig {
    pub fn parse(content: &str) -> Self {
        let mut cfg = Self::default();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                match k.trim() {
                    "startup_mode" => cfg.startup_mode = StartupMode::from_str(v),
                    "last_mode" => cfg.last_mode = Mode::from_str(v),
                    "warp_engine" => cfg.warp_engine = WarpEngine::from_str(v),
                    "vpn_selection" => {
                        let s = v.trim();
                        if !s.is_empty() {
                            cfg.vpn_selection = s.to_string();
                        }
                    }
                    "theme" => cfg.theme = ThemeMode::from_str(v),
                    "notifications" => cfg.notifications = v.trim() != "0",
                    _ => {}
                }
            }
        }
        cfg
    }

    pub fn serialize(&self) -> String {
        format!(
            "startup_mode={}\nlast_mode={}\nwarp_engine={}\nvpn_selection={}\ntheme={}\nnotifications={}\n",
            self.startup_mode.as_str(),
            self.last_mode.as_str(),
            self.warp_engine.as_str(),
            self.vpn_selection,
            self.theme.as_str(),
            if self.notifications { 1 } else { 0 }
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
        let exists =
            RegQueryValueExW(hkey, PCWSTR(val_name.as_ptr()), None, None, None, None).is_ok();
        let _ = RegCloseKey(hkey);
        exists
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
    fn config_roundtrip_and_compat() {
        let old_raw = "# old config\nstartup_mode=last\nlast_mode=vpn\nnotifications=0\n";
        let cfg = AppConfig::parse(old_raw);
        assert_eq!(cfg.startup_mode, StartupMode::Last);
        assert_eq!(cfg.last_mode, Mode::Vpn);
        assert_eq!(cfg.warp_engine, WarpEngine::Masque);
        assert_eq!(cfg.vpn_selection, "auto");
        assert_eq!(cfg.theme, ThemeMode::System);
        assert!(!cfg.notifications);

        let mut cfg2 = cfg.clone();
        cfg2.warp_engine = WarpEngine::WireGuard;
        cfg2.vpn_selection = "jp1".to_string();
        cfg2.theme = ThemeMode::Dark;
        assert_eq!(AppConfig::parse(&cfg2.serialize()), cfg2);

        cfg2.theme = ThemeMode::Light;
        assert_eq!(AppConfig::parse(&cfg2.serialize()), cfg2);
    }

    #[test]
    fn startup_mode_resolution() {
        assert_eq!(StartupMode::Normal.resolve(Mode::Warp), Mode::Normal);
        assert_eq!(StartupMode::Last.resolve(Mode::Vpn), Mode::Vpn);
        assert_eq!(StartupMode::Warp.resolve(Mode::Normal), Mode::Warp);
    }
}
