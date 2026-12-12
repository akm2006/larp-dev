# LARP — Lightweight Adaptive Routing Panel

> **Pretend to be anywhere — without pretending 500 MB of RAM is lightweight.**

<p align="center">
  <img src="assets/larp-logo.svg" width="160" alt="LARP Logo" />
</p>

**LARP** is a tiny (~350 KB), zero-bloat native Win32 Rust system tray utility for Windows 11 that gives you one-click switching between:

- **Normal Internet** — Direct ISP connection with **zero** VPN engines or background daemons running (`~3.5 MB` RAM, `0.00 s` idle CPU).
- **Cloudflare WARP** — Headless official MASQUE routing (no Flutter GUI!) or WireGuard fallback.
- **VPN Pool (WireGuard / AmneziaWG)** — Multi-server **Smart Pool** with parallel ICMP RTT pre-flight checks, jitter-aware scoring, and automatic failover across Proton, Mullvad, IVPN, self-hosted, or any standard `.conf`.

---

## Benchmarks (Windows 11 x64)

| Metric | Official Cloudflare WARP GUI | LARP (Direct Idle) | LARP (Headless WARP MASQUE) |
|---|---:|---:|---:|
| Idle Private RAM | ~490–510 MB | **~3.5 MB** | **~95 MB total** (daemon only) |
| Idle CPU (10 s delta) | background chatter | **0.00 s** | **0.00 s** |
| Binary Size | ~150+ MB suite | **< 450 KB** | **< 450 KB** |
| Daily UAC Prompts | — | **0** | **0** |

---

## Features (Phase A)

- **Zero-Script Setup:** Built-in self-elevating importer (`Preferences -> Add VPN Config(s)...`) and `--import` / `--enable-warp` CLI. Prompted once for setup, daily switching runs strictly as a standard non-admin user via scoped Windows Service DACLs (`LCRPWPLORC`).
- **Strict `.conf` Security Sanitizer:** Rejects `PreUp`, `PostUp`, `PreDown`, and `PostDown` directives before locking configs into `C:\ProgramData\LARP\` (`*S-1-5-18` + `*S-1-5-32-544` only).
- **Smart Pool Pre-Flight & Failover:** Concurrently pings pool endpoints with `IcmpSendEcho` (~750 ms worst-case), ranks by RTT + jitter + packet loss, activates the fastest healthy tunnel, and verifies real egress via HTTPS before clearing the switching state.
- **Event-Driven Architecture:** Zero polling loops — reacts instantaneously via `NotifyServiceStatusChangeW`, `NotifyUnicastIpAddressChange`, `WM_POWERBROADCAST`, `WM_SETTINGCHANGE`, and `WM_DPICHANGED`.
- **Adaptive Windows 11 Theme:** Follow Windows, Dark, or Light popup menus plus taskbar-contrast-aware 4×4 supersampled Chameleon status icons.

---

## CLI Usage

```powershell
# Launch the tray UI
larp.exe

# Import one or more WireGuard / AmneziaWG configs (self-elevates or run as Admin)
larp.exe --import C:\path\to\configs\ --user-sid <SID> [--mtu-1280]

# Remove an imported tunnel
larp.exe --remove <id>

# Grant non-admin start/stop permission on official CloudflareWARP (reversible)
larp.exe --enable-warp --user-sid <SID>
larp.exe --disable-warp

# Remove all LARP-managed tunnel services and restore WARP DACL backup
larp.exe --uninstall
```

---

## Security Model

- Runs continuously under your **standard non-admin user token**.
- Never disables UAC, Windows Defender, or Windows Firewall.
- Private keys stay inside ACL-locked `C:\ProgramData\LARP\` and are never written to `%LOCALAPPDATA%\LARP\` or logs.
- Dynamic leak check flags an error only when active VPN egress matches your recorded direct ISP IP (`last_direct_ip`).
