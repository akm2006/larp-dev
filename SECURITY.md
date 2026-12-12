# Security Policy & Architecture

## Threat Model & Privilege Separation

**LARP** executes continuously under a **standard non-admin user token** with zero persistent elevated helper services or background root daemons.

- **One-Time Scoped Elevation:** UAC elevation (`ShellExecuteW("runas")`) is requested *only* during setup operations (`--import`, `--remove`, `--enable-warp`, `--disable-warp`, `--uninstall`).
- **Least-Privilege Service DACLs:** Imported tunnel services (`WireGuardTunnel$larp_*`, `AmneziaWGTunnel$larp_*`) and optional headless `CloudflareWARP` grant *only* `LCRPWPLORC` (Query Config, Query Status, Enumerate Dependents, Start, Stop, Read Control) to the strictly validated daily caller SID (`^S-1-5-21(-\d+){4,}$`) — never write/config/delete rights and never `Everyone` / `Authenticated Users`.
- **No Conf Hook Execution:** WireGuard `.conf` command directives (`PreUp`, `PostUp`, `PreDown`, `PostDown`) and ASCII control characters are rejected before installation into ACL-locked `C:\ProgramData\LARP\` (`*S-1-5-18` + `*S-1-5-32-544` only). Files exceeding `64 KiB` are rejected.
- **No Unattended Tampering:** LARP never disables UAC, Windows Defender, or Windows Firewall, and never weakens system security baselines.

## Privacy-Sanitized Bug Reports

Use `Preferences -> Copy Diagnostics (Sanitized)` when filing issues. LARP automatically strips IPv4 addresses, IPv6 addresses, VPN endpoints, and Wi-Fi SSIDs (`<REDACTED_IP>`, `<REDACTED_IPV6>`, `<REDACTED_SSID>`).

## Code Signing Roadmap

Official release builds are reproducible via `.github/workflows/release.yml` with published `SHA256SUMS.txt` checksums. We plan to enroll in **SignPath Foundation** free OSS OV code signing prior to `winget` submission so Windows SmartScreen verifies releases cleanly.

## Reporting a Vulnerability

Please do **not** post exploit details publicly in issues. Report security vulnerabilities privately via GitHub Security Advisories on this repository.
