# Changelog

All notable changes to LARP are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-19

### Added
- **Built-in WireGuardNT & Cloudflare WARP/MASQUE:** Embedded `wireguard.dll` tunnel host and native Rust TLS/HTTP2 MASQUE (`:443`) client over Wintun, eliminating the mandatory 120 MB Cloudflare WARP MSI and external WireGuard GUI.
- **Smart Routing (`Websites` · `Apps` · `Advanced`):**
  - Local HTTP/SOCKS5 proxy + Windows PAC routing with curated category packs, custom domain/CIDR overrides, region pinning, live rule tester, and optional TLS ClientHello split (ISP Bypass).
  - First-class installed desktop app discovery (Registry + App Paths + `.lnk` parser) with native `.exe` icons, per-app **Leak Lock** firewall enforcement, and mutual exclusion between `Direct` routing and `Leak Lock`.
  - Optional headless **`sing-box` TUN** plugin (`LarpSingBox`) for full-device per-app TCP/UDP routing (`0 MB` when off, `~30 MB` while active).
- **Verified Headless Engine Pipeline:** On-demand WinHTTP downloads with host allowlists, SHA-256 verification, and Authenticode (`WinVerifyTrust`) checks for OpenVPN 2.7 DCO, AmneziaWG, `sing-box`, and Wintun.
- **Fluent 2 Manager & Accessibility Polish:** Click-to-open **`ⓘ` info popovers** across all 5 Manager tabs, Fluent dropdown selectors, active VPN server badges, and full mode-switching parity between Tray Flyout and Manager.
- **Codebase Hardening & Modularization:** Decomposed monoliths into focused modules (`orchestrator.rs`, `tray_menu.rs`, `netutil.rs`, `wizard/*`, `setup/*`), poison-recovering locks, strict `sing-box` DNS/route precedence, OpenVPN loopback SOCKS5 bridge, atomic state writes, and zero `clippy --all-targets -- -D warnings` issues (105 passing unit tests).

### Changed
- Event-driven `NotifyServiceStatusChangeW` SCM watchers replace polling loops.
- `sing-box.json` is written ephemerally in ACL-locked `C:\ProgramData\LARP\` and deleted immediately on stop.
- Updated `installer/larp.iss` uninstall detection to include `LarpSingBox`.

## [1.4.0] - 2026-12-13

### Added
- OpenVPN DCO and `.zip` bundle import support with native credential prompt.
- Explorer file associations for `.ovpn`, `.wg`, and unowned `.conf` files.
- Crash-safe Dynamic WFP Kill Switch (`LarpKillSwitch`), Quick Pause (5/15/30 min), and unified LARP Manager window.
- Clear tray/UI status reporting when an external VPN or WARP engine is uninstalled.

## [1.3.0] - 2026-12-12

### Added
- First-Run Setup Wizard with drag-and-drop staging and single-UAC batch provisioning.
- Fluent 2 Tray Flyout with live progress animation, IP copy, and inline VPN server picker.
- Procedural Chameleon tray icons, Windows 11 system accent color support, and privacy-sanitized diagnostics.
- Initial multi-server Smart Pool RTT pre-flight checks, DDNS resolution, Wi-Fi Auto-Protect, and captive portal guard.
