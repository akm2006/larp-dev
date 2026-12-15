use crate::config::app_data_dir;
use std::fs;
use std::net::IpAddr;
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
            AdaptivePlane::DpiDirect => "DPI Shield",
            AdaptivePlane::Warp => "WARP",
            AdaptivePlane::Vpn => "VPN",
        }
    }

    pub fn next(self) -> Self {
        match self {
            AdaptivePlane::Direct => AdaptivePlane::DpiDirect,
            AdaptivePlane::DpiDirect => AdaptivePlane::Warp,
            AdaptivePlane::Warp => AdaptivePlane::Vpn,
            AdaptivePlane::Vpn => AdaptivePlane::Direct,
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
        name: "Local Network & Dev",
        description: "localhost, .local, LAN routers & Windows connectivity probes",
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
        name: "India Banking, UPI & Gov",
        description: "Banks, UPI, IRCTC, DigiLocker & tax portals stay Direct (never blocked)",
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
        name: "Payments & Gateways",
        description: "PayPal, Stripe, Wise, Razorpay & Cashfree bypass tunnels cleanly",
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
        name: "OTT & Streaming",
        description: "Hotstar, JioCinema, Netflix, Prime Video stay on native ISP speed",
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
        name: "Gaming & Anti-Cheat",
        description: "Steam, Riot, Epic & Battle.net stay at lowest Direct latency",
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
        name: "Dev, AI & Throttled Sites",
        description: "GitHub, Reddit, ChatGPT, Claude, crates/npm/PyPI route via WARP",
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
        name: "Strict Foreign-IP Sites",
        description: "Sites requiring a conventional Proton/VPN exit IP",
        plane: AdaptivePlane::Vpn,
        domains: &["archive.is", "archive.ph", "archive.today"],
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainRule {
    pub pattern: String,
    pub plane: AdaptivePlane,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveConfig {
    pub enabled: bool,
    pub default_plane: AdaptivePlane,
    pub dpi_shield_on_direct: bool,
    pub enabled_packs: Vec<String>,
    pub custom_rules: Vec<DomainRule>,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_plane: AdaptivePlane::Warp,
            dpi_shield_on_direct: false,
            enabled_packs: vec![
                "local_lan".to_string(),
                "india_banking".to_string(),
                "global_banking".to_string(),
                "streaming_ott".to_string(),
                "gaming".to_string(),
            ],
            custom_rules: Vec::new(),
        }
    }
}

pub fn adaptive_rules_path() -> PathBuf {
    app_data_dir().join("adaptive_rules.ini")
}

pub fn normalize_domain_pattern(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        s = rest.to_string();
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
            + BUILTIN_PACKS.iter()
                .filter(|pack| self.is_pack_enabled(pack.id) && pack.plane == plane)
                .count()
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
                "default_plane" => cfg.default_plane = AdaptivePlane::from_str(val),
                "dpi_shield_on_direct" => {
                    cfg.dpi_shield_on_direct = val == "1" || val.eq_ignore_ascii_case("true");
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
                            cfg.custom_rules.push(DomainRule {
                                pattern: pat,
                                plane: AdaptivePlane::from_str(plane_raw),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        if !saw_packs && text.trim().is_empty() {
            return Self::default();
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
        for r in &self.custom_rules {
            out.push_str(&format!("rule={}|{}\n", r.pattern, r.plane.as_str()));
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

pub fn is_local_or_private_host(host: &str) -> bool {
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

/// Resolves which Adaptive Plane handles `host` (Local/Private -> Custom rules -> Enabled Packs -> Default).
pub fn resolve_domain_plane(host: &str, cfg: &AdaptiveConfig) -> AdaptivePlane {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if is_local_or_private_host(&clean) {
        return AdaptivePlane::Direct;
    }

    // 1. User custom rules win (longest suffix first)
    let mut best_custom: Option<(usize, AdaptivePlane)> = None;
    for r in &cfg.custom_rules {
        if domain_matches(&clean, &r.pattern) {
            if best_custom.map_or(true, |(len, _)| r.pattern.len() > len) {
                best_custom = Some((r.pattern.len(), r.plane));
            }
        }
    }
    if let Some((_, p)) = best_custom {
        return p;
    }

    // 2. Enabled built-in packs (longest matching suffix)
    let mut best_pack: Option<(usize, AdaptivePlane)> = None;
    for pack in BUILTIN_PACKS {
        if !cfg.is_pack_enabled(pack.id) {
            continue;
        }
        for &dom in pack.domains {
            if domain_matches(&clean, dom) {
                if best_pack.map_or(true, |(len, _)| dom.len() > len) {
                    best_pack = Some((dom.len(), pack.plane));
                }
            }
        }
    }
    if let Some((_, p)) = best_pack {
        return p;
    }

    if cfg.default_plane == AdaptivePlane::Direct && cfg.dpi_shield_on_direct {
        AdaptivePlane::DpiDirect
    } else {
        cfg.default_plane
    }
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
        js.push_str(&format!("  if (_m(h, '{pattern}')) return '{action}';\n"));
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
        next.custom_rules.push(DomainRule { pattern: "example.org".into(), plane: AdaptivePlane::Vpn });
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
        });
        cfg.custom_rules.push(DomainRule {
            pattern: "api.hdfcbank.com".into(),
            plane: AdaptivePlane::Warp,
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
        let mut cfg = AdaptiveConfig::default();
        cfg.enabled = true;
        cfg.dpi_shield_on_direct = true;
        cfg.custom_rules.push(DomainRule {
            pattern: "openai.com".into(),
            plane: AdaptivePlane::Vpn,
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
}
