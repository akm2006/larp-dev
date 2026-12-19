use crate::config::{log_line, warp_cli_path, SVC_CF_WARP};
use crate::scm::{query_state, start_service_and_wait, stop_service_and_wait, SvcState};
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarpCliState {
    Connected,
    Connecting,
    Disconnected,
    Unknown,
}

fn run_warp_cli(args: &[&str], timeout: Duration) -> Result<String, String> {
    let cli = warp_cli_path().ok_or_else(|| "Cloudflare WARP is not installed".to_string())?;
    let mut child = Command::new(cli)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to launch warp-cli: {e}"))?;

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("warp-cli {:?} timed out", args));
                }
                std::thread::sleep(Duration::from_millis(60));
            }
            Err(e) => return Err(format!("warp-cli wait failed: {e}")),
        }
    };

    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut out);
    }
    let mut err = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut err);
    }

    if status.success() {
        Ok(out)
    } else {
        let msg = if !err.trim().is_empty() {
            err.trim().to_string()
        } else {
            out.trim().to_string()
        };
        Err(format!("warp-cli {:?} exited {}: {}", args, status, msg))
    }
}

fn parse_warp_status(output: &str) -> WarpCliState {
    for line in output.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if lower.starts_with("status update:") {
            if lower.contains("disconnected") {
                return WarpCliState::Disconnected;
            }
            if lower.contains("connecting") {
                return WarpCliState::Connecting;
            }
            if lower.contains("connected") {
                return WarpCliState::Connected;
            }
        }
    }
    WarpCliState::Unknown
}

pub fn query_warp_status() -> Result<WarpCliState, String> {
    let out = run_warp_cli(&["status"], Duration::from_secs(4))?;
    Ok(parse_warp_status(&out))
}

fn needs_warp_registration(output: &str) -> bool {
    let low = output.to_ascii_lowercase();
    low.contains("registration missing")
        || low.contains("not registered")
        || low.contains("no registration")
        || low.contains("missing registration")
}

fn ensure_warp_registered() -> Result<(), String> {
    if let Ok(out) = run_warp_cli(&["--accept-tos", "registration", "show"], Duration::from_secs(5)) {
        if !needs_warp_registration(&out) && !out.trim().is_empty() {
            return Ok(());
        }
    }
    // Fresh headless Cloudflare WARP install: register device & set full WARP tunnel mode automatically
    run_warp_cli(&["--accept-tos", "registration", "new"], Duration::from_secs(12))?;
    let _ = run_warp_cli(&["--accept-tos", "mode", "warp"], Duration::from_secs(5));
    Ok(())
}

fn is_access_denied_err(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    low.contains("access denied") || low.contains("access is denied") || low.contains("0x80070005")
}

/// Resolves the result of stopping the official CloudflareWARP service.
/// Returns `Ok(true)` when the service stopped cleanly, `Ok(false)` when stopping
/// was denied by the service DACL but the tunnel itself is confirmed disconnected
/// (safe to leave idle), or `Err(...)` otherwise.
fn resolve_official_warp_stop_result(
    stop_res: Result<(), String>,
    cli_state_after: Option<WarpCliState>,
) -> Result<bool, String> {
    match stop_res {
        Ok(()) => Ok(true),
        Err(e) if is_access_denied_err(&e) => {
            if cli_state_after == Some(WarpCliState::Disconnected) {
                Ok(false)
            } else {
                Err("WARP_LOCKED".to_string())
            }
        }
        Err(e) => Err(e),
    }
}

pub fn connect_official_warp(cancel_gen: &AtomicU64, my_gen: u64) -> Result<(), String> {
    if warp_cli_path().is_none() || query_state(SVC_CF_WARP) == SvcState::Missing {
        return Err("Cloudflare WARP is not installed".to_string());
    }
    if cancel_gen.load(Ordering::SeqCst) != my_gen {
        return Err("CANCELLED".to_string());
    }

    if query_state(SVC_CF_WARP) != SvcState::Running {
        start_service_and_wait(SVC_CF_WARP, Duration::from_secs(12)).map_err(|e| {
            if is_access_denied_err(&e) {
                "WARP_LOCKED".to_string()
            } else {
                e
            }
        })?;
    }

    let ipc_start = Instant::now();
    let mut current = WarpCliState::Unknown;
    let mut status_raw = String::new();
    while ipc_start.elapsed() < Duration::from_secs(6) {
        if cancel_gen.load(Ordering::SeqCst) != my_gen {
            return Err("CANCELLED".to_string());
        }
        if let Ok(out) = run_warp_cli(&["status"], Duration::from_secs(4)) {
            let st = parse_warp_status(&out);
            status_raw = out;
            current = st;
            if st != WarpCliState::Unknown {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    if cancel_gen.load(Ordering::SeqCst) != my_gen {
        return Err("CANCELLED".to_string());
    }
    if current == WarpCliState::Connected {
        return Ok(());
    }

    if needs_warp_registration(&status_raw) {
        ensure_warp_registered()?;
    }
    if cancel_gen.load(Ordering::SeqCst) != my_gen {
        return Err("CANCELLED".to_string());
    }

    if current != WarpCliState::Connecting {
        if let Err(e) = run_warp_cli(&["--accept-tos", "connect"], Duration::from_secs(6)) {
            if needs_warp_registration(&e) {
                ensure_warp_registered()?;
                run_warp_cli(&["--accept-tos", "connect"], Duration::from_secs(6))?;
            } else {
                return Err(e);
            }
        }
    }

    let wait_start = Instant::now();
    while wait_start.elapsed() < Duration::from_secs(20) {
        if cancel_gen.load(Ordering::SeqCst) != my_gen {
            return Err("CANCELLED".to_string());
        }
        if let Ok(st) = query_warp_status() {
            if st == WarpCliState::Connected {
                return Ok(());
            }
        }
        let svc_st = query_state(SVC_CF_WARP);
        if svc_st == SvcState::Missing {
            return Err("Cloudflare WARP was uninstalled".to_string());
        }
        if svc_st == SvcState::Stopped {
            return Err("CloudflareWARP service stopped while connecting".to_string());
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    Err("Timed out waiting for Cloudflare WARP tunnel to connect".to_string())
}

pub fn disconnect_and_stop_official_warp() -> Result<(), String> {
    let st = query_state(SVC_CF_WARP);
    if st == SvcState::Stopped || st == SvcState::Missing {
        return Ok(());
    }

    let mut cli_st = query_warp_status().ok();
    if cli_st != Some(WarpCliState::Disconnected) {
        let _ = run_warp_cli(&["disconnect"], Duration::from_secs(5));
        let wait_start = Instant::now();
        while wait_start.elapsed() < Duration::from_secs(4) {
            if let Ok(next_st) = query_warp_status() {
                cli_st = Some(next_st);
                if next_st == WarpCliState::Disconnected {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    let stop_res = stop_service_and_wait(SVC_CF_WARP, Duration::from_secs(12));
    let state_after = match &stop_res {
        Err(e) if is_access_denied_err(e) => query_warp_status().ok().or(cli_st),
        _ => cli_st,
    };
    match resolve_official_warp_stop_result(stop_res, state_after)? {
        true => Ok(()),
        false => {
            log_line("CloudflareWARP tunnel is disconnected; leaving idle service running (service stop requires admin unlock)");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_warp_cli_statuses() {
        assert_eq!(
            parse_warp_status("Status update: Connected\nSuccess"),
            WarpCliState::Connected
        );
        assert_eq!(
            parse_warp_status("Status update: Connecting\nReason: Happy Eyeballs"),
            WarpCliState::Connecting
        );
        assert_eq!(
            parse_warp_status("Status update: Disconnected\nReason: Manual Disconnection"),
            WarpCliState::Disconnected
        );
        assert_eq!(
            parse_warp_status("Error: Unable to connect to CloudflareWARP daemon"),
            WarpCliState::Unknown
        );
        assert!(needs_warp_registration(
            "Status update: Disconnected\nReason: Registration Missing"
        ));
        assert!(!needs_warp_registration("Status update: Connected"));
    }

    #[test]
    fn resolves_official_warp_stop_when_service_is_locked() {
        assert!(is_access_denied_err("Access is denied. (0x80070005)"));
        assert!(is_access_denied_err("ACCESS DENIED"));
        assert!(is_access_denied_err("OpenServiceW failed: 0x80070005"));
        assert!(!is_access_denied_err("Service stop timed out"));

        assert_eq!(
            resolve_official_warp_stop_result(Ok(()), Some(WarpCliState::Disconnected)),
            Ok(true)
        );
        assert_eq!(
            resolve_official_warp_stop_result(
                Err("Access is denied.".to_string()),
                Some(WarpCliState::Disconnected)
            ),
            Ok(false)
        );
        assert_eq!(
            resolve_official_warp_stop_result(
                Err("open service failed: access denied (0x80070005)".to_string()),
                Some(WarpCliState::Connected)
            ),
            Err("WARP_LOCKED".to_string())
        );
        assert_eq!(
            resolve_official_warp_stop_result(
                Err("Access is denied.".to_string()),
                Some(WarpCliState::Connecting)
            ),
            Err("WARP_LOCKED".to_string())
        );
        assert_eq!(
            resolve_official_warp_stop_result(Err("Access is denied.".to_string()), None),
            Err("WARP_LOCKED".to_string())
        );
        assert_eq!(
            resolve_official_warp_stop_result(
                Err("Service stop timed out".to_string()),
                Some(WarpCliState::Disconnected)
            ),
            Err("Service stop timed out".to_string())
        );
    }
}
