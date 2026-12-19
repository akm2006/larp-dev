use crate::config::to_wide;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::UI::Shell::ExtractIconExW;
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, HICON};

const UNINSTALL_PATHS: &[(HKEY, &str)] = &[
    (
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
];

const APP_PATHS_HIVES: &[(HKEY, &str)] = &[
    (
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
    ),
    (
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
    ),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledApp {
    pub name: String,
    pub exe_path: String,
    pub exe_name: String,
}

#[derive(Clone, Debug)]
struct CandidateApp {
    name: String,
    exe_path: String,
    exe_name: String,
    priority: u8,
}

/// Extracts the primary application icon (`HICON`) embedded in an `.exe` file.
/// Caller owns the returned handle and must free it with `DestroyIcon`.
pub fn extract_app_icon(exe_path: &str) -> Option<HICON> {
    let norm = normalize_slashes(exe_path);
    if !Path::new(&norm).is_file() {
        return None;
    }
    let wide = to_wide(&norm);
    unsafe {
        let mut large = HICON::default();
        let mut small = HICON::default();
        let count = ExtractIconExW(
            PCWSTR(wide.as_ptr()),
            0,
            Some(&mut large),
            Some(&mut small),
            1,
        );
        if count == 0 {
            return None;
        }
        if !large.is_invalid() {
            if !small.is_invalid() {
                let _ = DestroyIcon(small);
            }
            Some(large)
        } else if !small.is_invalid() {
            Some(small)
        } else {
            None
        }
    }
}

/// Discovers installed Windows desktop applications using pure Win32 Registry APIs
/// and Start Menu shortcut resolution (zero PowerShell/WMI spawns).
pub fn discover_installed_apps() -> Vec<InstalledApp> {
    let mut found: HashMap<String, CandidateApp> = HashMap::new();

    for (root, subkey) in APP_PATHS_HIVES {
        collect_app_paths(*root, subkey, &mut found);
    }
    collect_start_menu_shortcuts(&mut found);
    for (root, subkey) in UNINSTALL_PATHS {
        collect_uninstall_entries(*root, subkey, &mut found);
    }

    let mut apps: Vec<InstalledApp> = found
        .into_values()
        .map(|c| InstalledApp {
            name: c.name,
            exe_path: c.exe_path,
            exe_name: c.exe_name,
        })
        .collect();

    apps.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| {
                a.exe_name
                    .to_ascii_lowercase()
                    .cmp(&b.exe_name.to_ascii_lowercase())
            })
    });
    apps
}

/// Returns a short user-friendly folder hint for displaying under an app name.
pub fn short_app_folder_hint(exe_path: &str) -> String {
    let normalized = normalize_slashes(exe_path);
    let path = Path::new(&normalized);
    let Some(parent) = path.parent() else {
        return normalized;
    };
    let parent_str = parent.to_string_lossy();
    let lower = parent_str.to_ascii_lowercase();
    for prefix in [
        r"c:\program files (x86)\",
        r"c:\program files\",
    ] {
        if lower.starts_with(prefix) {
            return parent_str[prefix.len()..].to_string();
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let lp = format!("{}\\", normalize_slashes(&local).trim_end_matches('\\'));
        if lower.starts_with(&lp.to_ascii_lowercase()) && parent_str.len() > lp.len() {
            return format!("Local\\{}", &parent_str[lp.len()..]);
        }
    }
    if let Some(name) = parent.file_name().and_then(|s| s.to_str()) {
        if !name.is_empty() {
            return name.to_string();
        }
    }
    parent_str.into_owned()
}

pub fn normalize_slashes(raw: &str) -> String {
    let replaced = raw.trim().replace('/', "\\");
    let mut out = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for (idx, ch) in replaced.char_indices() {
        if ch == '\\' {
            if idx == 0 || !prev_slash {
                out.push(ch);
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

pub fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(rel_end) = input[i + 1..].find('%') {
                let var_name = &input[i + 1..i + 1 + rel_end];
                if !var_name.is_empty() && !var_name.contains([' ', '\\', '/']) {
                    if let Ok(val) = std::env::var(var_name) {
                        out.push_str(&val);
                        i += rel_end + 2;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Cleans a Registry `DisplayIcon` or `App Paths` value into a normalized `.exe` path.
pub fn clean_icon_exe_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split_once('"')
            .map(|(inside, _)| inside)
            .unwrap_or(rest)
    } else {
        // Strip trailing icon index like `,0` or `,-101`
        match trimmed.rsplit_once(',') {
            Some((left, right)) => {
                let r = right.trim();
                if !r.is_empty() && r.chars().all(|c| c.is_ascii_digit() || c == '-') {
                    left.trim()
                } else {
                    trimmed
                }
            }
            None => trimmed,
        }
    };
    let expanded = expand_env_vars(unquoted);
    let normalized = normalize_slashes(&expanded);
    let cleaned = normalized.trim().trim_matches('"').to_string();
    if cleaned.len() < 5 {
        return None;
    }
    if !cleaned.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    // Reject paths containing command-line args appended outside quotes
    if cleaned.contains(" -") || cleaned.contains(" /") {
        if let Some(pos) = cleaned.to_ascii_lowercase().find(".exe") {
            let cut = &cleaned[..pos + 4];
            return Some(cut.to_string());
        }
    }
    Some(cleaned)
}

pub fn is_excluded_app_exe(exe_path: &str) -> bool {
    let norm = normalize_slashes(exe_path);
    let lower = norm.to_ascii_lowercase();

    for blocked_dir in [
        r"\windows\system32\",
        r"\windows\syswow64\",
        r"\windows\winsxs\",
        r"\windows\servicing\",
        r"\program files\windowsapps\",
        r"\appdata\local\larp\",
        r"\programdata\larp\",
    ] {
        if lower.contains(blocked_dir) {
            return true;
        }
    }

    let Some(file_name) = Path::new(&lower).file_name().and_then(|s| s.to_str()) else {
        return true;
    };
    if !file_name.ends_with(".exe") {
        return true;
    }

    if matches!(
        file_name,
        "larp.exe"
            | "larp-svc.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "conhost.exe"
            | "explorer.exe"
            | "regedit.exe"
            | "msiexec.exe"
            | "rundll32.exe"
            | "iexplore.exe"
            | "iediagcmd.exe"
            | "idle.exe"
            | "pythonw.exe"
    ) {
        return true;
    }

    for noise in [
        "unins",
        "uninstall",
        "setup",
        "installer",
        "updater",
        "update.exe",
        "crashpad",
        "crashhandler",
        "crashreporter",
        "helper",
        "redist",
        "vc_redist",
        "askpass",
        "elevat",
        "squirrel",
        "bootstrap",
        "daemon",
        "service",
        "agent",
        "broker",
        "watchdog",
        "launcher_helper",
    ] {
        if file_name.contains(noise) {
            return true;
        }
    }

    false
}

fn insert_candidate(map: &mut HashMap<String, CandidateApp>, name: String, exe_path: String, priority: u8) {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return;
    }
    let normalized = normalize_slashes(&exe_path);
    if is_excluded_app_exe(&normalized) {
        return;
    }
    let path_obj = Path::new(&normalized);
    if !path_obj.is_file() {
        return;
    }
    let Some(exe_name) = path_obj
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_string())
    else {
        return;
    };
    let key = normalized.to_ascii_lowercase();
    match map.get(&key) {
        Some(existing) if existing.priority > priority => {}
        Some(existing)
            if existing.priority == priority && existing.name.len() >= trimmed_name.len() => {}
        _ => {
            map.insert(
                key,
                CandidateApp {
                    name: trimmed_name.to_string(),
                    exe_path: normalized,
                    exe_name,
                    priority,
                },
            );
        }
    }
}

fn pretty_stem_name(exe_path: &str) -> String {
    let stem = Path::new(exe_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("App");
    let mut chars = stem.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => "App".to_string(),
    }
}

fn pick_exe_from_install_dir(dir: &str, display_name: &str) -> Option<String> {
    let expanded = expand_env_vars(dir);
    let cleaned = normalize_slashes(expanded.trim().trim_matches('"'));
    let path = Path::new(&cleaned);
    if !path.is_dir() {
        return None;
    }
    let rd = fs::read_dir(path).ok()?;
    let words: Vec<String> = display_name
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 3)
        .map(|w| w.to_string())
        .collect();

    let mut best_match: Option<(u64, String)> = None;
    let mut largest: Option<(u64, String)> = None;

    for entry in rd.take(64).flatten() {
        let ep = entry.path();
        if !ep.is_file() {
            continue;
        }
        let Some(ext) = ep.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("exe") {
            continue;
        }
        let ep_str = normalize_slashes(&ep.to_string_lossy());
        if is_excluded_app_exe(&ep_str) {
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let stem_low = ep
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let name_hits = !stem_low.is_empty()
            && (stem_low == display_name.to_ascii_lowercase().replace(' ', "")
                || words.iter().any(|w| stem_low.contains(w)));
        if name_hits {
            if best_match.as_ref().map(|(s, _)| size > *s).unwrap_or(true) {
                best_match = Some((size, ep_str.clone()));
            }
        }
        if largest.as_ref().map(|(s, _)| size > *s).unwrap_or(true) {
            largest = Some((size, ep_str));
        }
    }

    best_match.or(largest).map(|(_, p)| p)
}

unsafe fn reg_read_string(hkey: HKEY, value_name: Option<&str>) -> Option<String> {
    let wide_name = value_name.map(to_wide);
    let name_ptr = match &wide_name {
        Some(w) => PCWSTR(w.as_ptr()),
        None => PCWSTR::null(),
    };
    let mut vtype = REG_VALUE_TYPE(0);
    let mut byte_len: u32 = 0;
    if RegQueryValueExW(hkey, name_ptr, None, Some(&mut vtype), None, Some(&mut byte_len))
        != ERROR_SUCCESS
        || byte_len < 2
    {
        return None;
    }
    if vtype != REG_SZ && vtype != REG_EXPAND_SZ {
        return None;
    }
    // Guard against absurdly large registry blobs
    if byte_len > 8192 {
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    if RegQueryValueExW(
        hkey,
        name_ptr,
        None,
        Some(&mut vtype),
        Some(buf.as_mut_ptr()),
        Some(&mut byte_len),
    ) != ERROR_SUCCESS
    {
        return None;
    }
    let u16_len = (byte_len as usize) / 2;
    let mut words = Vec::with_capacity(u16_len);
    for chunk in buf[..u16_len * 2].chunks_exact(2) {
        let w = u16::from_le_bytes([chunk[0], chunk[1]]);
        if w == 0 {
            break;
        }
        words.push(w);
    }
    let s = String::from_utf16_lossy(&words);
    if vtype == REG_EXPAND_SZ {
        Some(expand_env_vars(&s))
    } else {
        Some(s)
    }
}

unsafe fn reg_read_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let wide_name = to_wide(value_name);
    let mut vtype = REG_VALUE_TYPE(0);
    let mut val: u32 = 0;
    let mut byte_len: u32 = 4;
    if RegQueryValueExW(
        hkey,
        PCWSTR(wide_name.as_ptr()),
        None,
        Some(&mut vtype),
        Some((&mut val as *mut u32).cast::<u8>()),
        Some(&mut byte_len),
    ) != ERROR_SUCCESS
        || vtype != REG_DWORD
        || byte_len != 4
    {
        return None;
    }
    Some(val)
}

fn collect_uninstall_entries(root: HKEY, subkey: &str, out: &mut HashMap<String, CandidateApp>) {
    unsafe {
        let wide_root = to_wide(subkey);
        let mut hparent = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(wide_root.as_ptr()), 0, KEY_READ, &mut hparent)
            != ERROR_SUCCESS
        {
            return;
        }

        let mut idx = 0u32;
        let mut name_buf = [0u16; 256];
        loop {
            let mut name_len = name_buf.len() as u32;
            let st = RegEnumKeyExW(
                hparent,
                idx,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            );
            if st != ERROR_SUCCESS {
                break;
            }
            idx = idx.saturating_add(1);
            if idx > 1500 {
                break;
            }
            let child_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let child_wide = to_wide(&child_name);
            let mut hchild = HKEY::default();
            if RegOpenKeyExW(hparent, PCWSTR(child_wide.as_ptr()), 0, KEY_READ, &mut hchild)
                != ERROR_SUCCESS
            {
                continue;
            }

            if reg_read_dword(hchild, "SystemComponent") == Some(1) {
                let _ = RegCloseKey(hchild);
                continue;
            }
            if reg_read_string(hchild, Some("ParentKeyName"))
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
            {
                let _ = RegCloseKey(hchild);
                continue;
            }
            let Some(display_name) = reg_read_string(hchild, Some("DisplayName")) else {
                let _ = RegCloseKey(hchild);
                continue;
            };
            let display_name = display_name.trim().to_string();
            if display_name.is_empty() {
                let _ = RegCloseKey(hchild);
                continue;
            }

            let mut resolved_exe = reg_read_string(hchild, Some("DisplayIcon"))
                .and_then(|v| clean_icon_exe_path(&v))
                .filter(|p| !is_excluded_app_exe(p) && Path::new(p).is_file());

            if resolved_exe.is_none() {
                if let Some(install_loc) = reg_read_string(hchild, Some("InstallLocation")) {
                    resolved_exe = pick_exe_from_install_dir(&install_loc, &display_name);
                }
            }

            let _ = RegCloseKey(hchild);
            if let Some(exe) = resolved_exe {
                insert_candidate(out, display_name, exe, 3);
            }
        }

        let _ = RegCloseKey(hparent);
    }
}

fn collect_app_paths(root: HKEY, subkey: &str, out: &mut HashMap<String, CandidateApp>) {
    unsafe {
        let wide_root = to_wide(subkey);
        let mut hparent = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(wide_root.as_ptr()), 0, KEY_READ, &mut hparent)
            != ERROR_SUCCESS
        {
            return;
        }

        let mut idx = 0u32;
        let mut name_buf = [0u16; 256];
        loop {
            let mut name_len = name_buf.len() as u32;
            let st = RegEnumKeyExW(
                hparent,
                idx,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            );
            if st != ERROR_SUCCESS {
                break;
            }
            idx = idx.saturating_add(1);
            if idx > 800 {
                break;
            }
            let child_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let child_wide = to_wide(&child_name);
            let mut hchild = HKEY::default();
            if RegOpenKeyExW(hparent, PCWSTR(child_wide.as_ptr()), 0, KEY_READ, &mut hchild)
                != ERROR_SUCCESS
            {
                continue;
            }
            let raw_default = reg_read_string(hchild, None);
            let _ = RegCloseKey(hchild);
            if let Some(exe) = raw_default.and_then(|v| clean_icon_exe_path(&v)) {
                let name = pretty_stem_name(&exe);
                insert_candidate(out, name, exe, 1);
            }
        }

        let _ = RegCloseKey(hparent);
    }
}

fn walk_lnk_files(dir: &Path, depth: u8, budget: &mut usize, out: &mut Vec<PathBuf>) {
    if depth > 3 || *budget == 0 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let path = entry.path();
        if path.is_dir() {
            walk_lnk_files(&path, depth + 1, budget, out);
        } else if path
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| e.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false)
        {
            out.push(path);
        }
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_cstr(bytes: &[u8], off: usize) -> Option<String> {
    let tail = bytes.get(off..)?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

fn read_cwstr(bytes: &[u8], off: usize) -> Option<String> {
    let tail = bytes.get(off..)?;
    let mut words = Vec::new();
    for chunk in tail.chunks_exact(2) {
        let w = u16::from_le_bytes([chunk[0], chunk[1]]);
        if w == 0 {
            break;
        }
        words.push(w);
    }
    if words.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&words))
}

/// Parses an MS-SHLLINK (`.lnk`) binary payload in pure safe Rust to extract
/// `LocalBasePathUnicode` / `LocalBasePath` without COM or extra Cargo features.
fn parse_lnk_target_path(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 76 {
        return None;
    }
    // HeaderSize == 0x4C (76)
    if read_u32_le(bytes, 0)? != 0x0000_004C {
        return None;
    }
    let link_flags = read_u32_le(bytes, 0x14)?;
    let has_target_id_list = (link_flags & 0x01) != 0;
    let has_link_info = (link_flags & 0x02) != 0;
    if !has_link_info {
        return None;
    }
    let mut cursor = 76usize;
    if has_target_id_list {
        let id_list_size = read_u16_le(bytes, cursor)? as usize;
        cursor = cursor.checked_add(2)?.checked_add(id_list_size)?;
    }
    let link_info_size = read_u32_le(bytes, cursor)? as usize;
    let link_info_hdr_size = read_u32_le(bytes, cursor + 4)? as usize;
    let link_info_flags = read_u32_le(bytes, cursor + 8)?;
    let info_end = cursor.checked_add(link_info_size)?;
    if info_end > bytes.len() || (link_info_flags & 0x01) == 0 {
        return None;
    }
    // Prefer LocalBasePathUnicode when LinkInfoHeaderSize >= 0x24
    if link_info_hdr_size >= 0x24 {
        let off = read_u32_le(bytes, cursor + 0x1C)? as usize;
        if off > 0 && cursor.checked_add(off).map(|p| p < info_end).unwrap_or(false) {
            if let Some(s) = read_cwstr(&bytes[..info_end], cursor + off) {
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
        }
    }
    let local_base_off = read_u32_le(bytes, cursor + 0x10)? as usize;
    if local_base_off > 0 && cursor.checked_add(local_base_off).map(|p| p < info_end).unwrap_or(false) {
        return read_cstr(&bytes[..info_end], cursor + local_base_off);
    }
    None
}

fn collect_start_menu_shortcuts(out: &mut HashMap<String, CandidateApp>) {
    let mut roots = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        roots.push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(progdata) = std::env::var("PROGRAMDATA") {
        roots.push(PathBuf::from(progdata).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    let mut lnk_files = Vec::new();
    let mut budget = 400usize;
    for r in roots {
        walk_lnk_files(&r, 0, &mut budget, &mut lnk_files);
    }
    for lnk in lnk_files {
        let meta_len = fs::metadata(&lnk).map(|m| m.len()).unwrap_or(0);
        if meta_len < 76 || meta_len > 256 * 1024 {
            continue;
        }
        let Ok(bytes) = fs::read(&lnk) else {
            continue;
        };
        let Some(raw_target) = parse_lnk_target_path(&bytes) else {
            continue;
        };
        let Some(exe) = clean_icon_exe_path(&raw_target) else {
            continue;
        };
        let display = lnk
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if display.is_empty() {
            continue;
        }
        insert_candidate(out, display, exe, 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_registry_display_icon_paths() {
        assert_eq!(
            clean_icon_exe_path(r#""C:\Program Files\Google\Chrome\Application\chrome.exe",0"#),
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string())
        );
        assert_eq!(
            clean_icon_exe_path(r"C:\Program Files\App\app.exe,-101"),
            Some(r"C:\Program Files\App\app.exe".to_string())
        );
        assert_eq!(
            clean_icon_exe_path(r"C:/Program Files/Lenovo/LSB.exe"),
            Some(r"C:\Program Files\Lenovo\LSB.exe".to_string())
        );
        assert_eq!(
            clean_icon_exe_path(r"C:\Program Files\App\icon.ico"),
            None
        );
        std::env::set_var("LARP_TEST_APP_DIR", r"C:\Apps");
        assert_eq!(
            clean_icon_exe_path(r"%LARP_TEST_APP_DIR%\Demo\demo.exe,0"),
            Some(r"C:\Apps\Demo\demo.exe".to_string())
        );
    }

    #[test]
    fn filters_installers_helpers_and_system_binaries() {
        assert!(!is_excluded_app_exe(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        ));
        assert!(!is_excluded_app_exe(
            r"C:\Program Files\Mozilla Firefox\firefox.exe"
        ));
        assert!(!is_excluded_app_exe(
            r"C:\Program Files\qBittorrent\qbittorrent.exe"
        ));
        assert!(!is_excluded_app_exe(
            r"C:\Program Files\Docker\Docker\Docker Desktop.exe"
        ));

        assert!(is_excluded_app_exe(r"C:\Program Files\Foo\unins000.exe"));
        assert!(is_excluded_app_exe(
            r"C:\Program Files\Docker\Docker\Docker Desktop Installer.exe"
        ));
        assert!(is_excluded_app_exe(
            r"C:\Windows\System32\licensemanagershellext.exe"
        ));
        assert!(is_excluded_app_exe(
            r"C:\Program Files\WindowsApps\Anthropic.Claude\claude-ssh-askpass.exe"
        ));
        assert!(is_excluded_app_exe(
            r"C:\Users\akash\AppData\Local\LARP\larp.exe"
        ));
        assert!(is_excluded_app_exe(
            r"C:\ProgramData\LARP\larp-svc.exe"
        ));
    }

    #[test]
    fn formats_folder_hints_compactly() {
        assert_eq!(
            short_app_folder_hint(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            r"Google\Chrome\Application"
        );
        assert_eq!(
            short_app_folder_hint(r"C:\Program Files (x86)\Steam\steam.exe"),
            r"Steam"
        );
    }

    #[test]
    fn parses_ms_shllink_local_base_path() {
        let mut buf = vec![0u8; 76];
        buf[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        buf[0x14..0x18].copy_from_slice(&0x03u32.to_le_bytes()); // HasTargetIDList | HasLinkInfo
        buf.extend_from_slice(&4u16.to_le_bytes()); // IDListSize = 4
        buf.extend_from_slice(&[0u8; 4]);
        let path_bytes = b"C:\\Apps\\Demo\\demo.exe\0";
        let info_hdr_size = 0x1Cu32;
        let info_size = info_hdr_size + path_bytes.len() as u32;
        buf.extend_from_slice(&info_size.to_le_bytes());
        buf.extend_from_slice(&info_hdr_size.to_le_bytes());
        buf.extend_from_slice(&0x01u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        buf.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
        buf.extend_from_slice(&info_hdr_size.to_le_bytes()); // LocalBasePathOffset
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(path_bytes);
        assert_eq!(
            parse_lnk_target_path(&buf),
            Some(r"C:\Apps\Demo\demo.exe".to_string())
        );
    }
}
