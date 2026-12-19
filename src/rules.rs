use crate::config::app_data_dir;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdaptivePlane {
    Direct,
    DpiDirect,
    Warp,
    Vpn,
}

impl AdaptivePlane {
    pub fn as_str(self) -> &'static str {
        match self {
            AdaptivePlane::Direct => "direct",
            AdaptivePlane::DpiDirect => "dpi",
            AdaptivePlane::Warp => "warp",
            AdaptivePlane::Vpn => "vpn",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "dpi" | "dpi_direct" | "shield" => AdaptivePlane::DpiDirect,
            "warp" | "cloudflare" => AdaptivePlane::Warp,
            "vpn" => AdaptivePlane::Vpn,
            _ => AdaptivePlane::Direct,
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            AdaptivePlane::Direct => "Direct",
            AdaptivePlane::DpiDirect => "ISP Bypass",
            AdaptivePlane::Warp => "WARP",
            AdaptivePlane::Vpn => "VPN",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdaptivePreset {
    Off,
    PrivacyFirst,
    SpeedFirst,
    CustomOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulePack {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub plane: AdaptivePlane,
    pub domains: &'static [&'static str],
}

pub const BUILTIN_PACKS: &[RulePack] = &[
    RulePack {
        id: "local_lan",
        name: "Local Devices",
        description: "Routers, printers & localhost stay direct",
        plane: AdaptivePlane::Direct,
        domains: &[
            "localhost",
            "local",
            "home.arpa",
            "lan",
            "msftconnecttest.com",
            "msftncsi.com",
        ],
    },
    RulePack {
        id: "india_banking",
        name: "Banking & UPI (India)",
        description: "Banks, UPI, IRCTC, DigiLocker & tax sites stay direct",
        plane: AdaptivePlane::Direct,
        domains: &[
            "hdfcbank.com",
            "sbi.co.in",
            "onlinesbi.sbi",
            "icicibank.com",
            "axisbank.com",
            "kotak.com",
            "npci.org.in",
            "upi.org.in",
            "phonepe.com",
            "paytm.com",
            "irctc.co.in",
            "incometax.gov.in",
            "parivahan.gov.in",
            "uidai.gov.in",
            "digilocker.gov.in",
            "gst.gov.in",
        ],
    },
    RulePack {
        id: "global_banking",
        name: "Payments & Cards",
        description: "PayPal, Stripe, Wise & Razorpay bypass VPN",
        plane: AdaptivePlane::Direct,
        domains: &[
            "paypal.com",
            "stripe.com",
            "wise.com",
            "revolut.com",
            "razorpay.com",
            "cashfree.com",
        ],
    },
    RulePack {
        id: "streaming_ott",
        name: "Streaming & OTT",
        description: "Hotstar, JioCinema, Netflix & Prime stay direct",
        plane: AdaptivePlane::Direct,
        domains: &[
            "hotstar.com",
            "jiocinema.com",
            "sonyliv.com",
            "zee5.com",
            "netflix.com",
            "nflxvideo.net",
            "primevideo.com",
            "aiv-cdn.net",
        ],
    },
    RulePack {
        id: "gaming",
        name: "Gaming",
        description: "Steam, Riot, Epic & Battle.net stay lowest ping",
        plane: AdaptivePlane::Direct,
        domains: &[
            "steampowered.com",
            "steamcommunity.com",
            "riotgames.com",
            "valorant.com",
            "epicgames.com",
            "battlenet.com",
            "faceit.com",
        ],
    },
    RulePack {
        id: "dev_privacy",
        name: "AI & Dev Tools",
        description: "ChatGPT, Claude, GitHub & Reddit use WARP",
        plane: AdaptivePlane::Warp,
        domains: &[
            "github.com",
            "githubusercontent.com",
            "gitlab.com",
            "stackoverflow.com",
            "reddit.com",
            "redd.it",
            "openai.com",
            "chatgpt.com",
            "claude.ai",
            "huggingface.co",
            "npmjs.org",
            "crates.io",
            "pypi.org",
        ],
    },
    RulePack {
        id: "geo_unblock",
        name: "Foreign-IP Sites",
        description: "Sites that need a VPN exit IP",
        plane: AdaptivePlane::Vpn,
        domains: &["archive.is", "archive.ph", "archive.today"],
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainRule {
    pub pattern: String,
    pub plane: AdaptivePlane,
    pub target_vpn: Option<String>,
}

impl DomainRule {
    pub fn plane_label(&self) -> String {
        if self.plane == AdaptivePlane::Vpn {
            if let Some(ref target) = self.target_vpn {
                let disp = if target.len() <= 3 && target.bytes().all(|b| b.is_ascii_alphabetic()) {
                    target.to_ascii_uppercase()
                } else {
                    target.clone()
                };
                return format!("VPN ({disp})");
            }
        }
        self.plane.short_label().to_string()
    }
}

pub fn normalize_vpn_target(raw: &str) -> Option<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if !clean.is_empty()
        && clean.len() <= 32
        && clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(clean)
    } else {
        None
    }
}

fn parse_plane_spec(raw: &str) -> (AdaptivePlane, Option<String>) {
    let trimmed = raw.trim();
    if let Some(target) = trimmed
        .strip_prefix("vpn:")
        .or_else(|| trimmed.strip_prefix("VPN:"))
    {
        return (AdaptivePlane::Vpn, normalize_vpn_target(target));
    }
    (AdaptivePlane::from_str(trimmed), None)
}

fn serialize_plane_spec(plane: AdaptivePlane, target_vpn: Option<&str>) -> String {
    if plane == AdaptivePlane::Vpn {
        if let Some(t) = target_vpn.and_then(normalize_vpn_target) {
            return format!("vpn:{t}");
        }
    }
    plane.as_str().to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteDecision {
    pub plane: AdaptivePlane,
    pub target_vpn: Option<String>,
    pub source: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRule {
    pub exe_path: String,
    pub plane: AdaptivePlane,
    pub target_vpn: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveConfig {
    pub enabled: bool,
    pub tun_mode: bool,
    pub default_plane: AdaptivePlane,
    pub dpi_shield_on_direct: bool,
    pub local_proxy_port: u16,
    pub enabled_packs: Vec<String>,
    pub custom_rules: Vec<DomainRule>,
    pub app_rules: Vec<AppRule>,
    pub locked_apps: Vec<String>,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tun_mode: false,
            default_plane: AdaptivePlane::Warp,
            dpi_shield_on_direct: false,
            local_proxy_port: 0,
            enabled_packs: vec![
                "local_lan".to_string(),
                "india_banking".to_string(),
                "global_banking".to_string(),
                "streaming_ott".to_string(),
                "gaming".to_string(),
            ],
            custom_rules: Vec::new(),
            app_rules: Vec::new(),
            locked_apps: Vec::new(),
        }
    }
}

pub fn adaptive_rules_path() -> PathBuf {
    app_data_dir().join("adaptive_rules.ini")
}

fn parse_cidr_v4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, pref_s) = s.split_once('/')?;
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let pref: u8 = pref_s.parse().ok()?;
    (pref <= 32).then_some((ip, pref))
}

fn parse_cidr_v6(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip_s, pref_s) = s.split_once('/')?;
    let ip: Ipv6Addr = ip_s.trim_matches(['[', ']']).parse().ok()?;
    let pref: u8 = pref_s.parse().ok()?;
    (pref <= 128).then_some((ip, pref))
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn ipv6_in_cidr(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    };
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

fn ipv4_mask_string(prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    Ipv4Addr::from(mask)
}

pub fn normalize_domain_pattern(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        s = rest.to_string();
    }
    if let Some((net, pref)) = parse_cidr_v4(&s) {
        return Some(format!("{net}/{pref}"));
    }
    if let Some((net, pref)) = parse_cidr_v6(&s) {
        return Some(format!("{net}/{pref}"));
    }
    if let Ok(ip) = s.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    while let Some(stripped) = s.strip_prefix("*.") {
        s = stripped.to_string();
    }
    let trimmed = s.trim_matches('.').to_string();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(trimmed)
}

/// Canonicalizes a user-typed or recently-observed host before saving a pin rule so
/// `www.example.com` pins `example.com` cleanly (matching both apex and `www.`), while
/// preserving deeper subdomains (`api.example.com`), IPs, CIDRs, and `www.com`.
pub fn canonical_pin_pattern(raw: &str) -> Option<String> {
    let norm = normalize_domain_pattern(raw)?;
    if let Some(rest) = norm.strip_prefix("www.") {
        if rest.contains('.') {
            return Some(rest.to_string());
        }
    }
    Some(norm)
}

impl AdaptiveConfig {
    pub fn apply_preset(&mut self, preset: AdaptivePreset) {
        match preset {
            AdaptivePreset::Off => {
                self.enabled = false;
            }
            AdaptivePreset::PrivacyFirst => {
                self.enabled = true;
                self.default_plane = AdaptivePlane::Warp;
                self.enabled_packs = vec![
                    "local_lan".into(),
                    "india_banking".into(),
                    "global_banking".into(),
                    "streaming_ott".into(),
                    "gaming".into(),
                ];
            }
            AdaptivePreset::SpeedFirst => {
                self.enabled = true;
                self.default_plane = if self.dpi_shield_on_direct {
                    AdaptivePlane::DpiDirect
                } else {
                    AdaptivePlane::Direct
                };
                self.enabled_packs = vec![
                    "local_lan".into(),
                    "india_banking".into(),
                    "global_banking".into(),
                    "streaming_ott".into(),
                    "gaming".into(),
                    "dev_privacy".into(),
                ];
            }
            AdaptivePreset::CustomOnly => {
                self.enabled = true;
                self.default_plane = AdaptivePlane::Direct;
                self.enabled_packs = vec!["local_lan".into()];
            }
        }
    }

    pub fn detected_preset(&self) -> Option<AdaptivePreset> {
        if !self.enabled {
            return Some(AdaptivePreset::Off);
        }
        let has = |id: &str| self.enabled_packs.iter().any(|p| p == id);
        if self.default_plane == AdaptivePlane::Warp
            && has("india_banking")
            && has("streaming_ott")
        {
            Some(AdaptivePreset::PrivacyFirst)
        } else if matches!(
            self.default_plane,
            AdaptivePlane::Direct | AdaptivePlane::DpiDirect
        ) && has("dev_privacy")
        {
            Some(AdaptivePreset::SpeedFirst)
        } else if matches!(
            self.default_plane,
            AdaptivePlane::Direct | AdaptivePlane::DpiDirect
        ) && self.enabled_packs.len() <= 1
        {
            Some(AdaptivePreset::CustomOnly)
        } else {
            None
        }
    }

    fn lane_assignments(&self, plane: AdaptivePlane) -> usize {
        usize::from(self.default_plane == plane)
            + self.custom_rules.iter().filter(|rule| rule.plane == plane).count()
            + self.app_rules.iter().filter(|rule| rule.plane == plane).count()
            + BUILTIN_PACKS.iter()
                .filter(|pack| self.is_pack_enabled(pack.id) && pack.plane == plane)
                .count()
    }

    #[cfg(test)]
    pub fn app_rule_for(&self, exe_path: &str) -> Option<&AppRule> {
        let norm = crate::apps::normalize_slashes(exe_path);
        self.app_rules
            .iter()
            .find(|r| crate::apps::normalize_slashes(&r.exe_path).eq_ignore_ascii_case(&norm))
    }

    pub fn set_app_rule(
        &mut self,
        exe_path: &str,
        plane: Option<AdaptivePlane>,
        target_vpn: Option<String>,
    ) -> bool {
        let norm = crate::apps::normalize_slashes(exe_path);
        if norm.is_empty() {
            return false;
        }
        let mut cleared_lock = false;
        let pos = self
            .app_rules
            .iter()
            .position(|r| crate::apps::normalize_slashes(&r.exe_path).eq_ignore_ascii_case(&norm));
        match plane {
            None => {
                if let Some(i) = pos {
                    self.app_rules.remove(i);
                }
            }
            Some(p) => {
                if matches!(p, AdaptivePlane::Direct | AdaptivePlane::DpiDirect) {
                    let before = self.locked_apps.len();
                    self.locked_apps.retain(|existing| {
                        !crate::apps::normalize_slashes(existing).eq_ignore_ascii_case(&norm)
                    });
                    cleared_lock = self.locked_apps.len() < before;
                }
                let target = if p == AdaptivePlane::Vpn {
                    target_vpn.as_deref().and_then(normalize_vpn_target)
                } else {
                    None
                };
                if let Some(i) = pos {
                    self.app_rules[i].exe_path = norm;
                    self.app_rules[i].plane = p;
                    self.app_rules[i].target_vpn = target;
                } else {
                    self.app_rules.push(AppRule {
                        exe_path: norm,
                        plane: p,
                        target_vpn: target,
                    });
                }
            }
        }
        cleared_lock
    }

    /// Toggles per-app Leak Lock for `exe_path`, returning `(now_locked, cleared_direct)`.
    /// Locking an app with a conflicting `Direct`/`DpiDirect` route clears that route so
    /// the app is never both forced Direct and firewall-blocked on Direct ISP.
    pub fn toggle_app_lock(&mut self, exe_path: &str) -> (bool, bool) {
        let norm = crate::apps::normalize_slashes(exe_path);
        if norm.is_empty() {
            return (false, false);
        }
        if let Some(pos) = self
            .locked_apps
            .iter()
            .position(|existing| crate::apps::normalize_slashes(existing).eq_ignore_ascii_case(&norm))
        {
            self.locked_apps.remove(pos);
            return (false, false);
        }
        self.locked_apps.push(norm.clone());
        let before = self.app_rules.len();
        self.app_rules.retain(|r| {
            !(crate::apps::normalize_slashes(&r.exe_path).eq_ignore_ascii_case(&norm)
                && matches!(r.plane, AdaptivePlane::Direct | AdaptivePlane::DpiDirect))
        });
        let cleared_direct = self.app_rules.len() < before;
        (true, cleared_direct)
    }

    pub fn needs_lane(&self, plane: AdaptivePlane) -> bool {
        self.lane_assignments(plane) != 0
    }

    pub fn adds_lane_assignments(&self, previous: &Self, plane: AdaptivePlane) -> bool {
        self.enabled
            && self.lane_assignments(plane)
                > if previous.enabled { previous.lane_assignments(plane) } else { 0 }
    }

    pub fn is_pack_enabled(&self, id: &str) -> bool {
        self.enabled_packs.iter().any(|p| p == id)
    }

    pub fn toggle_pack(&mut self, id: &str) {
        if let Some(pos) = self.enabled_packs.iter().position(|p| p == id) {
            self.enabled_packs.remove(pos);
        } else {
            self.enabled_packs.push(id.to_string());
        }
    }

    pub fn referenced_vpn_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.custom_rules {
            if r.plane == AdaptivePlane::Vpn {
                if let Some(ref t) = r.target_vpn {
                    if !out.contains(t) {
                        out.push(t.clone());
                    }
                }
            }
        }
        for r in &self.app_rules {
            if r.plane == AdaptivePlane::Vpn {
                if let Some(ref t) = r.target_vpn {
                    if !out.contains(t) {
                        out.push(t.clone());
                    }
                }
            }
        }
        out
    }

    pub fn import_plain_rulelist(&mut self, text: &str, fallback_plane: AdaptivePlane) -> usize {
        let mut added = 0usize;
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            if self.custom_rules.len() >= 2000 {
                break;
            }
            let (pat_raw, (plane, target_vpn)) = if let Some((left, right)) = t.split_once('|') {
                (left, parse_plane_spec(right))
            } else {
                (t, (fallback_plane, None))
            };
            let Some(pattern) = normalize_domain_pattern(pat_raw) else {
                continue;
            };
            if let Some(existing) = self.custom_rules.iter_mut().find(|r| r.pattern == pattern) {
                existing.plane = plane;
                existing.target_vpn = target_vpn;
            } else {
                self.custom_rules.push(DomainRule {
                    pattern,
                    plane,
                    target_vpn,
                });
                added += 1;
            }
        }
        added
    }

    pub fn export_plain_rulelist(&self) -> String {
        let mut out = String::from("# LARP Adaptive Rules Export\n# Format: domain-or-cidr|direct|dpi|warp|vpn|vpn:<region>\n");
        for r in &self.custom_rules {
            out.push_str(&format!(
                "{}|{}\n",
                r.pattern,
                serialize_plane_spec(r.plane, r.target_vpn.as_deref())
            ));
        }
        out
    }

    pub fn parse(text: &str) -> Self {
        let mut cfg = Self::default();
        let mut saw_packs = false;
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            let Some((k, v)) = t.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "enabled" => cfg.enabled = val == "1" || val.eq_ignore_ascii_case("true"),
                "tun_mode" => cfg.tun_mode = val == "1" || val.eq_ignore_ascii_case("true"),
                "default_plane" => cfg.default_plane = AdaptivePlane::from_str(val),
                "dpi_shield_on_direct" => {
                    cfg.dpi_shield_on_direct = val == "1" || val.eq_ignore_ascii_case("true");
                }
                "local_proxy_port" => {
                    if let Ok(port) = val.parse::<u16>() {
                        if port == 0 || port >= 1024 {
                            cfg.local_proxy_port = port;
                        }
                    }
                }
                "enabled_packs" => {
                    saw_packs = true;
                    cfg.enabled_packs = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect();
                }
                "rule" => {
                    if let Some((pat_raw, plane_raw)) = val.split_once('|') {
                        if let Some(pat) = normalize_domain_pattern(pat_raw) {
                            let (plane, target_vpn) = parse_plane_spec(plane_raw);
                            cfg.custom_rules.push(DomainRule {
                                pattern: pat,
                                plane,
                                target_vpn,
                            });
                        }
                    }
                }
                "app_rule" => {
                    if let Some((path_raw, plane_raw)) = val.split_once('|') {
                        let cleaned = crate::apps::normalize_slashes(path_raw);
                        if !cleaned.is_empty()
                            && cleaned.len() <= 260
                            && !cleaned.bytes().any(|b| b.is_ascii_control())
                        {
                            let (plane, target_vpn) = parse_plane_spec(plane_raw);
                            cfg.set_app_rule(&cleaned, Some(plane), target_vpn);
                        }
                    }
                }
                "lock_app" => {
                    if !val.is_empty()
                        && val.len() <= 260
                        && !val.bytes().any(|b| b.is_ascii_control())
                        && !cfg.locked_apps.iter().any(|p| p.eq_ignore_ascii_case(val))
                    {
                        cfg.locked_apps.push(val.to_string());
                    }
                }
                _ => {}
            }
        }
        if !saw_packs && text.trim().is_empty() {
            return Self::default();
        }
        // Self-heal contradictory Direct route + Leak Lock entries from older files.
        let direct_apps: Vec<String> = cfg
            .app_rules
            .iter()
            .filter(|r| matches!(r.plane, AdaptivePlane::Direct | AdaptivePlane::DpiDirect))
            .map(|r| crate::apps::normalize_slashes(&r.exe_path).to_ascii_lowercase())
            .collect();
        if !direct_apps.is_empty() {
            cfg.locked_apps.retain(|p| {
                let low = crate::apps::normalize_slashes(p).to_ascii_lowercase();
                !direct_apps.iter().any(|d| d == &low)
            });
        }
        cfg
    }

    pub fn serialize(&self) -> String {
        let mut out = format!(
            "enabled={}\ndefault_plane={}\ndpi_shield_on_direct={}\nenabled_packs={}\n",
            if self.enabled { "1" } else { "0" },
            self.default_plane.as_str(),
            if self.dpi_shield_on_direct { "1" } else { "0" },
            self.enabled_packs.join(",")
        );
        if self.tun_mode {
            out.push_str("tun_mode=1\n");
        }
        if self.local_proxy_port >= 1024 {
            out.push_str(&format!("local_proxy_port={}\n", self.local_proxy_port));
        }
        for r in &self.custom_rules {
            out.push_str(&format!(
                "rule={}|{}\n",
                r.pattern,
                serialize_plane_spec(r.plane, r.target_vpn.as_deref())
            ));
        }
        for r in &self.app_rules {
            out.push_str(&format!(
                "app_rule={}|{}\n",
                r.exe_path,
                serialize_plane_spec(r.plane, r.target_vpn.as_deref())
            ));
        }
        for app in &self.locked_apps {
            out.push_str(&format!("lock_app={app}\n"));
        }
        out
    }

    pub fn load() -> Self {
        let p = adaptive_rules_path();
        if let Ok(text) = fs::read_to_string(&p) {
            Self::parse(&text)
        } else {
            Self::default()
        }
    }

    pub fn save(&self) -> Result<(), String> {
        crate::setup::replace_protected_file(&adaptive_rules_path(), self.serialize().as_bytes())
    }
}

fn is_local_or_private_host(host: &str) -> bool {
    let h = host.trim().trim_matches('[').trim_matches(']').to_ascii_lowercase();
    if h.is_empty()
        || (!h.contains('.') && !h.contains(':'))
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".home.arpa")
        || h.ends_with(".lan")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 0x40)
            }
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
    }
    false
}

fn domain_matches(host: &str, pattern: &str) -> bool {
    host == pattern
        || (host.len() > pattern.len()
            && host.ends_with(pattern)
            && host.as_bytes()[host.len() - pattern.len() - 1] == b'.')
}

fn custom_rule_specificity(clean_host: &str, host_ip: Option<IpAddr>, pattern: &str) -> Option<usize> {
    if let Some(ip) = host_ip {
        match ip {
            IpAddr::V4(v4) => {
                if let Some((net, pref)) = parse_cidr_v4(pattern) {
                    return ipv4_in_cidr(v4, net, pref).then_some(1000 + pref as usize);
                }
                if let Ok(exact) = pattern.parse::<Ipv4Addr>() {
                    return (exact == v4).then_some(1032);
                }
            }
            IpAddr::V6(v6) => {
                if let Some((net, pref)) = parse_cidr_v6(pattern) {
                    return ipv6_in_cidr(v6, net, pref).then_some(1000 + pref as usize);
                }
                if let Ok(exact) = pattern.trim_matches(['[', ']']).parse::<Ipv6Addr>() {
                    return (exact == v6).then_some(1128);
                }
            }
        }
    }
    domain_matches(clean_host, pattern).then_some(pattern.len())
}

/// Resolves full Adaptive decision (plane, optional pinned VPN region/id, rule source).
pub fn resolve_route(host: &str, cfg: &AdaptiveConfig) -> RouteDecision {
    let clean = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if is_local_or_private_host(&clean) {
        return RouteDecision {
            plane: AdaptivePlane::Direct,
            target_vpn: None,
            source: "local",
        };
    }

    let host_ip = clean.parse::<IpAddr>().ok();

    // 1. User custom rules win (highest CIDR specificity / longest domain suffix first)
    let mut best_custom: Option<(usize, AdaptivePlane, Option<String>)> = None;
    for r in &cfg.custom_rules {
        if let Some(score) = custom_rule_specificity(&clean, host_ip, &r.pattern) {
            if best_custom.as_ref().is_none_or(|(len, _, _)| score > *len) {
                best_custom = Some((score, r.plane, r.target_vpn.clone()));
            }
        }
    }
    if let Some((_, plane, target_vpn)) = best_custom {
        return RouteDecision {
            plane,
            target_vpn,
            source: "custom",
        };
    }

    // 2. Enabled built-in packs (longest matching suffix)
    let mut best_pack: Option<(usize, AdaptivePlane)> = None;
    for pack in BUILTIN_PACKS {
        if !cfg.is_pack_enabled(pack.id) {
            continue;
        }
        for &dom in pack.domains {
            if domain_matches(&clean, dom)
                && best_pack.is_none_or(|(len, _)| dom.len() > len) {
                    best_pack = Some((dom.len(), pack.plane));
                }
        }
    }
    if let Some((_, plane)) = best_pack {
        return RouteDecision {
            plane,
            target_vpn: None,
            source: "pack",
        };
    }

    let plane = if cfg.default_plane == AdaptivePlane::Direct && cfg.dpi_shield_on_direct {
        AdaptivePlane::DpiDirect
    } else {
        cfg.default_plane
    };
    RouteDecision {
        plane,
        target_vpn: None,
        source: "default",
    }
}

/// Resolves which Adaptive Plane handles `host` (Local/Private -> Custom rules -> Enabled Packs -> Default).
#[cfg(test)]
fn resolve_domain_plane(host: &str, cfg: &AdaptiveConfig) -> AdaptivePlane {
    resolve_route(host, cfg).plane
}

/// Generates a non-blocking Windows/Chromium/Firefox PAC script routing matched traffic to LARP's splicer and returning `DIRECT` with 0 hops for Direct rules.
pub fn generate_pac_script(cfg: &AdaptiveConfig, proxy_port: u16) -> String {
    let mut pack_rules: Vec<_> = BUILTIN_PACKS
        .iter()
        .filter(|pack| cfg.is_pack_enabled(pack.id))
        .flat_map(|pack| pack.domains.iter().map(move |&domain| (domain, pack.plane)))
        .collect();
    pack_rules.sort_by_key(|(domain, _)| std::cmp::Reverse(domain.len()));
    let mut custom: Vec<_> = cfg.custom_rules.iter().collect();
    custom.sort_by_key(|rule| std::cmp::Reverse(rule.pattern.len()));

    let proxy = format!("PROXY 127.0.0.1:{proxy_port}");
    let mut js = String::with_capacity(2048);
    js.push_str(concat!(
        "function _m(h, d) { return h === d || (h.length > d.length && h.slice(-d.length - 1) === '.' + d); }\n",
        "function FindProxyForURL(url, host) {\n",
        "  var h = (host || '').toLowerCase().replace(/^\\[|\\]$|\\.+$/g, '');\n",
        "  if (!h || (h.indexOf(':') < 0 && isPlainHostName(h))) return 'DIRECT';\n",
        "  if (_m(h, 'localhost') || /(?:\\.local|\\.home\\.arpa|\\.lan)$/.test(h)) return 'DIRECT';\n",
        "  if (/^(?:0\\.0\\.0\\.0|255\\.255\\.255\\.255|(?:(?:127|10)\\.|192\\.168\\.|169\\.254\\.|172\\.(?:1[6-9]|2[0-9]|3[01])\\.|100\\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.)[0-9.]+)$/.test(h)) return 'DIRECT';\n",
        "  if (/^(?:::1?|(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]*)$/.test(h)) return 'DIRECT';\n",
    ));
    for (pattern, plane) in custom
        .into_iter()
        .map(|rule| (rule.pattern.as_str(), rule.plane))
        .chain(pack_rules)
    {
        let action = if plane == AdaptivePlane::Direct { "DIRECT" } else { &proxy };
        if let Some((net, pref)) = parse_cidr_v4(pattern) {
            let mask = ipv4_mask_string(pref);
            js.push_str(&format!("  if (isInNet(h, '{net}', '{mask}')) return '{action}';\n"));
        } else if !pattern.contains('/') && !pattern.contains(':') {
            js.push_str(&format!("  if (_m(h, '{pattern}')) return '{action}';\n"));
        }
    }

    let default = if cfg.default_plane == AdaptivePlane::Direct && !cfg.dpi_shield_on_direct {
        "DIRECT"
    } else {
        &proxy
    };
    js.push_str(&format!("  return '{default}';\n}}\n"));
    js
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_new_tunnel_assignments_and_allows_existing_rules_to_be_repaired() {
        let current = AdaptiveConfig { enabled: true, default_plane: AdaptivePlane::Vpn, ..Default::default() };
        let mut next = current.clone();
        next.custom_rules.push(DomainRule { pattern: "example.org".into(), plane: AdaptivePlane::Vpn, target_vpn: None });
        assert!(next.adds_lane_assignments(&current, AdaptivePlane::Vpn));
        next.default_plane = AdaptivePlane::Direct;
        next.custom_rules.clear();
        assert!(!next.adds_lane_assignments(&current, AdaptivePlane::Vpn));
        let disabled = AdaptiveConfig { enabled: false, ..current.clone() };
        assert!(current.adds_lane_assignments(&disabled, AdaptivePlane::Vpn));
        assert!(!disabled.adds_lane_assignments(&current, AdaptivePlane::Vpn));
    }

    #[test]
    fn resolves_local_banking_custom_and_default_lanes() {
        let mut cfg = AdaptiveConfig::default();
        cfg.apply_preset(AdaptivePreset::PrivacyFirst);
        cfg.custom_rules.push(DomainRule {
            pattern: "archive.org".into(),
            plane: AdaptivePlane::Vpn,
            target_vpn: None,
        });
        cfg.custom_rules.push(DomainRule {
            pattern: "api.hdfcbank.com".into(),
            plane: AdaptivePlane::Warp,
            target_vpn: None,
        });

        assert_eq!(resolve_domain_plane("localhost", &cfg), AdaptivePlane::Direct);
        assert_eq!(resolve_domain_plane("192.168.1.1", &cfg), AdaptivePlane::Direct);
        assert_eq!(
            resolve_domain_plane("netbanking.hdfcbank.com", &cfg),
            AdaptivePlane::Direct
        );
        // More specific custom override beats pack suffix
        assert_eq!(
            resolve_domain_plane("api.hdfcbank.com", &cfg),
            AdaptivePlane::Warp
        );
        assert_eq!(resolve_domain_plane("archive.org", &cfg), AdaptivePlane::Vpn);
        assert_eq!(resolve_domain_plane("example.com", &cfg), AdaptivePlane::Warp);

        // Speed-First defaults unmatched sites to Direct (or DPI Shield when enabled)
        cfg.dpi_shield_on_direct = true;
        cfg.apply_preset(AdaptivePreset::SpeedFirst);
        assert_eq!(
            resolve_domain_plane("example.com", &cfg),
            AdaptivePlane::DpiDirect
        );
        assert_eq!(
            resolve_domain_plane("gist.github.com", &cfg),
            AdaptivePlane::Warp
        );
    }

    #[test]
    fn roundtrips_adaptive_config_and_generates_pac() {
        let mut cfg = AdaptiveConfig {
            enabled: true,
            dpi_shield_on_direct: true,
            ..Default::default()
        };
        cfg.custom_rules.push(DomainRule {
            pattern: "openai.com".into(),
            plane: AdaptivePlane::Vpn,
            target_vpn: None,
        });
        let raw = cfg.serialize();
        let parsed = AdaptiveConfig::parse(&raw);
        assert_eq!(parsed, cfg);

        let pac = generate_pac_script(&cfg, 45678);
        assert!(pac.contains("PROXY 127.0.0.1:45678"));
        assert!(!pac.contains("; DIRECT"));
        assert_eq!(resolve_domain_plane("2606:4700:4700::1111", &AdaptiveConfig::default()), AdaptivePlane::Warp);
        assert!(pac.contains("hdfcbank.com"));
        assert!(pac.contains("openai.com"));
    }

    #[test]
    fn supports_cidr_pinned_vpn_port_locked_apps_and_rulelist_import() {
        let mut cfg = AdaptiveConfig {
            enabled: true,
            local_proxy_port: 10808,
            ..Default::default()
        };
        cfg.locked_apps.push(r"C:\Program Files\qBittorrent\qbittorrent.exe".into());
        let added = cfg.import_plain_rulelist(
            "# comment\nnicovideo.jp|vpn:jp\n198.51.100.0/24|vpn:sg\n2001:db8::/32|warp\nexample.org\n",
            AdaptivePlane::Direct,
        );
        assert_eq!(added, 4);
        assert_eq!(cfg.referenced_vpn_targets(), vec!["jp".to_string(), "sg".to_string()]);

        let d1 = resolve_route("www.nicovideo.jp", &cfg);
        assert_eq!(d1.plane, AdaptivePlane::Vpn);
        assert_eq!(d1.target_vpn.as_deref(), Some("jp"));

        let d2 = resolve_route("198.51.100.42", &cfg);
        assert_eq!(d2.plane, AdaptivePlane::Vpn);
        assert_eq!(d2.target_vpn.as_deref(), Some("sg"));

        let d3 = resolve_route("2001:db8::1", &cfg);
        assert_eq!(d3.plane, AdaptivePlane::Warp);

        let rt = AdaptiveConfig::parse(&cfg.serialize());
        assert_eq!(rt, cfg);

        let pac = generate_pac_script(&cfg, 10808);
        assert!(pac.contains("isInNet(h, '198.51.100.0', '255.255.255.0')"));

        assert_eq!(canonical_pin_pattern("www.instagram.com").as_deref(), Some("instagram.com"));
        assert_eq!(canonical_pin_pattern("https://www.speedtest.net/result").as_deref(), Some("speedtest.net"));
        assert_eq!(canonical_pin_pattern("api.openai.com").as_deref(), Some("api.openai.com"));
        assert_eq!(canonical_pin_pattern("1.1.1.0/24").as_deref(), Some("1.1.1.0/24"));
        assert_eq!(canonical_pin_pattern("www.com").as_deref(), Some("www.com"));
    }

    #[test]
    fn roundtrips_tun_mode_and_per_app_rules() {
        let mut cfg = AdaptiveConfig {
            enabled: true,
            tun_mode: true,
            default_plane: AdaptivePlane::Direct,
            ..Default::default()
        };
        cfg.enabled_packs.clear();
        cfg.set_app_rule(
            r"C:/Program Files/qBittorrent/qbittorrent.exe",
            Some(AdaptivePlane::Vpn),
            Some("sg".to_string()),
        );
        cfg.set_app_rule(
            r"C:\Program Files\Discord\Discord.exe",
            Some(AdaptivePlane::Warp),
            None,
        );
        assert!(cfg.needs_lane(AdaptivePlane::Vpn));
        assert!(cfg.needs_lane(AdaptivePlane::Warp));
        assert_eq!(cfg.referenced_vpn_targets(), vec!["sg".to_string()]);
        assert_eq!(
            cfg.app_rule_for(r"c:\program files\qbittorrent\qbittorrent.exe")
                .map(|r| r.plane),
            Some(AdaptivePlane::Vpn)
        );

        let rt = AdaptiveConfig::parse(&cfg.serialize());
        assert_eq!(rt, cfg);

        cfg.set_app_rule(r"C:\Program Files\Discord\Discord.exe", None, None);
        assert!(!cfg.needs_lane(AdaptivePlane::Warp));
    }

    #[test]
    fn enforces_direct_and_leak_lock_mutual_exclusion() {
        let app = r"C:\Program Files\NVIDIA Corporation\NVIDIA App\CEF\NVIDIA App.exe";
        let mut cfg = AdaptiveConfig::default();

        // Locking a Direct app clears Direct route back to Auto
        assert!(!cfg.set_app_rule(app, Some(AdaptivePlane::Direct), None));
        let (locked, cleared_direct) = cfg.toggle_app_lock(app);
        assert!(locked);
        assert!(cleared_direct);
        assert!(cfg.app_rule_for(app).is_none());
        assert_eq!(cfg.locked_apps.len(), 1);

        // Setting Direct clears Leak Lock
        assert!(cfg.set_app_rule(app, Some(AdaptivePlane::Direct), None));
        assert!(cfg.locked_apps.is_empty());
        assert_eq!(cfg.app_rule_for(app).map(|r| r.plane), Some(AdaptivePlane::Direct));

        // WARP & VPN can coexist with Leak Lock
        assert!(!cfg.set_app_rule(app, Some(AdaptivePlane::Warp), None));
        let (locked_warp, cleared_warp) = cfg.toggle_app_lock(app);
        assert!(locked_warp);
        assert!(!cleared_warp);
        assert_eq!(cfg.app_rule_for(app).map(|r| r.plane), Some(AdaptivePlane::Warp));
        assert_eq!(cfg.locked_apps.len(), 1);

        // Parsing contradictory legacy ini self-heals by dropping Leak Lock on Direct app
        let raw = format!("enabled=1\napp_rule={app}|direct\nlock_app={app}\n");
        let parsed = AdaptiveConfig::parse(&raw);
        assert_eq!(parsed.app_rule_for(app).map(|r| r.plane), Some(AdaptivePlane::Direct));
        assert!(parsed.locked_apps.is_empty());
    }
}
