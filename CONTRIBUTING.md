# Contributing to LARP

Thank you for helping keep **LARP** fast, safe, and lightweight.

## Prerequisites

- **OS:** Windows 10/11 (x64)
- **Rust:** Stable toolchain (`x86_64-pc-windows-msvc`) with `clippy`
- **Windows SDK:** Provides `rc.exe` for embedding `assets/larp.ico`, `assets/larp.manifest`, and `VERSIONINFO`
- **Optional:** [Inno Setup 6](https://jrsoftware.org/isinfo.php) to compile `installer/larp.iss`

## Local Verification

Before opening a pull request, run all checks against the locked dependency graph:

```powershell
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

Please keep `Cargo.toml` and `Cargo.lock` untouched unless a dependency change is discussed and justified.

## Code Guidelines

- **Zero background bloat:** Avoid polling loops, external `powershell.exe` / `sc.exe` spawns, and always-on helper daemons. Prefer native Win32 APIs and event-driven watchers.
- **Lock resilience:** Use `crate::netutil::{lock_or_recover, rw_read, rw_write}` instead of raw `.lock().unwrap()` / `.read().unwrap()` / `.write().unwrap()` in production code.
- **Privilege safety:** Never bypass SID validation, `.conf`/`.ovpn` sanitizers, ZIP-slip checks, or Authenticode/SHA-256 verification.
- **GDI & Handle hygiene:** Every `HFONT`, `HBRUSH`, `HICON`, `HANDLE`, and `Box::into_raw` must have a matching cleanup path on early returns and `Drop`/`WM_NCDESTROY`.
- **Clean diffs:** Keep commits focused, add unit tests for behavioral fixes, and never commit `dist/`, `target/`, `.conf`/`.ovpn` files, logs, or personal IPs/paths.

## Module Overview

- `src/main.rs` — Entry point, tray icon, theme/DPI, `WndProc`, message loop.
- `src/orchestrator.rs` — Switching, verification, failover, kill switch sync, SCM watcher worker.
- `src/tray_menu.rs` & `src/flyout.rs` — Context menus, flyout snapshot, left-click Fluent 2 flyout.
- `src/wizard/` — LARP Manager & Setup Wizard (`mod.rs`, `paint.rs`, `actions.rs`, `dialogs.rs`, `info.rs`).
- `src/setup/` — CLI dispatch, sanitizers, verified WinHTTP downloads, elevated engine setup, registry helpers.
- `src/adaptive.rs`, `src/rules.rs`, `src/singbox.rs` — Browser Smart Routing proxy/PAC, rules engine, and optional `sing-box` TUN host.
- `src/wgnt.rs`, `src/masque.rs`, `src/ovpn_svc.rs`, `src/killswitch.rs` — Tunnel and WFP service hosts.
- `src/apps.rs` — Installed desktop app discovery, `.lnk` parser, and `.exe` icon extraction.
- `src/netutil.rs` — Shared lock recovery, Win32 address, JSON escaping, and endpoint parsing helpers.

## Reporting Issues

Use the GitHub issue templates and include **Copy Diagnostics** output (which automatically redacts IPs and Wi-Fi SSIDs). For security issues, follow [SECURITY.md](SECURITY.md).
