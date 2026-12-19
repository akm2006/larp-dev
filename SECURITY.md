# Security Policy & Architecture

## Threat Model & Privilege Separation

The **LARP** tray UI and Smart Router execute continuously under a **standard non-admin user token**. Privileged operations run only through scoped, demand-start Windows services whose host binary (`larp-svc.exe`) and configs live inside an ACL-locked directory (`C:\ProgramData\LARP\`, restricted to `SYSTEM` and `Administrators`).

- **One-Time Scoped Elevation:** UAC elevation (`ShellExecuteW("runas")`) is requested *only* during setup operations (`--import`, `--remove`, `--rename`, `--enable-warp`, `--disable-warp`, `--install-*`, `--enable-killswitch`, `--disable-killswitch`, `--sync-service-host`, `--uninstall`).
- **Least-Privilege Service DACLs:** Managed services (`LarpWgTunnel$*`, `LarpMasqueTunnel$warp`, `LarpOvpnTunnel$*`, `LarpKillSwitch`, `LarpSingBox`) and optional official `CloudflareWARP` grant *only* `LCRPWPLORC` (Query Config, Query Status, Enumerate Dependents, Start, Stop, Read Control) to the strictly validated daily caller SID (`^S-1-5-21(-\d+){4,}$`) — never write/config/delete rights and never `Everyone` or `Authenticated Users`.
- **Crash-Safe Dynamic WFP Kill Switch & App Leak Lock:** `LarpKillSwitch` uses a dynamic Windows Filtering Platform session (`FWPM_SESSION_FLAG_DYNAMIC`), so if the service ever crashes or stops, Windows automatically removes its filters rather than permanently blackholing network access.
- **Strict Config & Archive Sanitization:**
  - WireGuard/AmneziaWG `.conf` command hooks (`PreUp`, `PostUp`, `PreDown`, `PostDown`), ASCII control characters, malformed endpoints, and files exceeding `64 KiB` are rejected.
  - OpenVPN `.ovpn` dangerous directives (`script-security`, `up`, `down`, `plugin`, etc.) are blocked prior to installation.
  - `.zip` profile imports and downloaded plugin archives validate relative paths against ZIP-slip / directory traversal.
- **Ephemeral Secrets Handling:**
  - `LarpSingBox` generates `singbox.json` atomically at start inside ACL-locked `C:\ProgramData\LARP\` and deletes it immediately when stopped.
  - Private keys, pre-shared keys, and access tokens are never written to `larp.log` or diagnostics output.
- **Verified Optional Engine Downloads:** Optional headless installers (OpenVPN, AmneziaWG, `sing-box`, Wintun) use HTTPS with strict host allowlists, SHA-256 verification, and Windows Authenticode (`WinVerifyTrust`) checks before execution.
- **Atomic State Writes:** `config.ini`, `vpn_pool.ini`, `adaptive_rules.ini`, and `killswitch.state` are written via temp-file + atomic rename so crashes cannot corrupt configuration state.
- **No Unattended Security Weakening:** LARP never disables UAC, Windows Defender, or Windows Firewall.

## Privacy-Sanitized Bug Reports

Use **`Copy Diagnostics`** in *LARP Manager → Advanced* (or `Preferences → Copy Diagnostics` in the tray menu) when filing issues. LARP automatically redacts IPv4 addresses, IPv6 addresses, VPN endpoints, and Wi-Fi SSIDs (`<REDACTED_IP>`, `<REDACTED_IPV6>`, `<REDACTED_SSID>`).

## Code Signing Roadmap

Official release builds are produced reproducibly via `.github/workflows/release.yml` with published `SHA256SUMS.txt` checksums. We plan to enroll in **SignPath Foundation** free OSS code signing prior to `winget` submission so Windows SmartScreen verifies releases cleanly.

## Reporting a Vulnerability

Please do **not** post exploit details, private keys, or live user configs in public issues. Report security vulnerabilities privately via **GitHub Security Advisories** on this repository.
