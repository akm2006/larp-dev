# LARP — Lightweight Adaptive Routing Panel

> **Pretend to be anywhere — without pretending 500 MB of RAM is lightweight.**

<p align="center">
  <img src="assets/larp-logo.svg" width="160" alt="LARP Logo" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Windows-11%20x64-0078D4?style=flat-square&logo=windows" alt="Windows 11 x64" />
  <img src="https://img.shields.io/badge/Rust-Win32%20Native-DEA584?style=flat-square&logo=rust" alt="Rust Win32" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/Version-v1.3.0-blue?style=flat-square" alt="v1.3.0" />
</p>

**LARP** is a tiny (~500 KiB), zero-bloat native Win32 Rust system tray utility for Windows 11 with a sub-pixel anti-aliased **Fluent Design 2** interface for one-click switching between:

- **Normal Internet** — Direct ISP connection with **zero** VPN engines or background daemons running (`~3.85 MB` RAM, `0.00 s` idle CPU).
- **Cloudflare WARP** — Headless official MASQUE routing (automatic first-run device registration, zero 500 MB Flutter GUI) or WireGuard fallback.
- **VPN Pool (WireGuard & AmneziaWG)** — Multi-server **Smart Pool** with parallel ICMP RTT pre-flight checks, DDNS hostname resolution, jitter-aware scoring, and automatic failover across Proton, Mullvad, IVPN, AmneziaWG, or any self-hosted `.conf`.

---

## Quick Start (Recommended)

1. Download and run **`LARP-Setup-x64.exe`** from [Releases](https://github.com/akm2006/larp/releases/latest) (or run the portable `larp.exe --wizard`).
2. The built-in **First-Run Setup Wizard** guides you through:
   - Detecting (or 1-click installing via `winget`) **Cloudflare WARP** and **WireGuard for Windows**.
   - Unlocking headless WARP (`~490 MB` RAM savings) and importing your `.conf` files via drag-and-drop in **one single UAC prompt**.
3. Left-click the taskbar **Chameleon** icon anytime to open the live-updating **Fluent 2 Tray Flyout** (switching status animates and resolves in real time without closing/reopening), or right-click for the classic native menu. Switching takes **0 UAC prompts** and consumes **~3.85 MB idle RAM**.

---

## Benchmarks (Windows 11 x64)

| Metric | Official Cloudflare WARP GUI | LARP (Direct Idle) | LARP (Headless WARP MASQUE) |
|---|---:|---:|---:|
| Idle Private RAM | ~490–510 MB | **~3.85 MB** | **~95 MB total** (daemon only) |
| Idle CPU (10 s delta) | background chatter | **0.00 s** | **0.00 s** |
| Binary Size | ~150+ MB suite | **~500 KiB** | **~500 KiB** |
| Daily UAC Prompts | — | **0** | **0** |

---

## Features

- **Live-Updating Fluent 2 Tray Flyout:** Left-click panel anchored above the taskbar with an indeterminate progress bar during switching, 1-click IP copy, inline VPN server picker + `Next server`, keyboard shortcuts (`1`/`2`/`3` modes, `R`/`F5` verify, `N` next server, `C` copy IP, `Esc` close), and classic Win32 context menu on right-click.
- **Native First-Run Setup Wizard:** Built-in 3-step Windows 11 Settings-style wizard (`Setup` in the flyout, `Preferences -> Setup Wizard...`, or `larp.exe --wizard`) with live engine detection, 1-click `winget` install triggers, drag-and-drop `.conf` staging, and single-UAC provisioning.
- **Zero-Script Daily Operation & Post-Switch DNS Flush:** Automatic `DnsFlushResolverCache` on tunnel transitions prevents stale VPN CDN responses; daily mode switching uses scoped Windows Service DACLs (`LCRPWPLORC`).
- **Strict `.conf` Security Sanitizer:** Blocks `PreUp`/`PostUp`/`PreDown`/`PostDown`, control characters, and oversized configs before locking profiles in `C:\ProgramData\LARP\`.
- **Smart Pool Pre-Flight, DDNS & Stall Recovery:** Resolves hostnames and pings pool nodes in parallel (`IcmpSendEcho`), ranks by RTT + jitter + packet loss, offers on-demand `Probe Servers Now`, shows live session uptime, and automatically recovers stale UDP NAT tunnels after sleep.
- **Trusted Wi-Fi Auto-Protect & Captive Portal Guard:** Event-driven `wlanapi.dll` notifications (`0%` idle CPU) auto-protect untrusted Wi-Fi networks, wait cleanly behind hotel/airport login splash pages, and respect manual overrides (`Trust Current Wi-Fi`).
- **Full AmneziaWG Support:** Automatically detects AmneziaWG `.conf` directives (`Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4`, `I1`–`I5`) and displays a subtle cyan indicator dot when active.
- **Adaptive Windows 11 Theme, System Accent & DPI:** Reads the live Windows 11 System Accent Color, adapts Chameleon icons to dark/light taskbars, supports an optional global hotkey (`Ctrl+Alt+Shift+V`), and provides privacy-sanitized `Copy Diagnostics`.

---

## CLI Usage

```powershell
# Launch the tray app
larp.exe

# Open the live Tray Flyout or Setup Wizard (focuses existing instance)
larp.exe --flyout
larp.exe --wizard

# Import WireGuard / AmneziaWG configs (self-elevates or run as Admin)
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

## Security & Release Roadmap

See [SECURITY.md](SECURITY.md) for the privilege-separation model, `.conf` sanitization guarantees, SignPath Foundation OSS signing plan, and `installer/winget/README.md` for WinGet packaging.
