use crate::config::{warp_cli_path, SVC_CF_WARP};
use crate::scm::{query_state, start_service_and_wait, stop_service_and_wait, SvcState};
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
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

pub fn parse_warp_status(output: &str) -> WarpCliState {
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

pub fn connect_official_warp() -> Result<(), String> {
    start_service_and_wait(SVC_CF_WARP, Duration::from_secs(12)).map_err(|e| {
        if e.contains("access denied") {
            "Access denied for CloudflareWARP — click Preferences -> Enable Headless WARP once"
                .to_string()
        } else {
            e
        }
    })?;

    let ipc_start = Instant::now();
    let mut current = WarpCliState::Unknown;
    while ipc_start.elapsed() < Duration::from_secs(6) {
        if let Ok(st) = query_warp_status() {
            current = st;
            if st != WarpCliState::Unknown {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(350));
    }

    if current == WarpCliState::Connected {
        return Ok(());
    }

    if current != WarpCliState::Connecting {
        run_warp_cli(&["connect"], Duration::from_secs(6))?;
    }

    let wait_start = Instant::now();
    while wait_start.elapsed() < Duration::from_secs(20) {
        if let Ok(st) = query_warp_status() {
            if st == WarpCliState::Connected {
                return Ok(());
            }
        }
        if query_state(SVC_CF_WARP) == SvcState::Stopped {
            return Err("CloudflareWARP service stopped while connecting".to_string());
        }
        std::thread::sleep(Duration::from_millis(450));
    }

    Err("Timed out waiting for Cloudflare WARP tunnel to connect".to_string())
}

pub fn disconnect_and_stop_official_warp() -> Result<(), String> {
    let st = query_state(SVC_CF_WARP);
    if st == SvcState::Stopped || st == SvcState::Missing {
        return Ok(());
    }

    if let Ok(cli_st) = query_warp_status() {
        if cli_st != WarpCliState::Disconnected {
            let _ = run_warp_cli(&["disconnect"], Duration::from_secs(5));
            let wait_start = Instant::now();
            while wait_start.elapsed() < Duration::from_secs(4) {
                if let Ok(WarpCliState::Disconnected) = query_warp_status() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }

    stop_service_and_wait(SVC_CF_WARP, Duration::from_secs(12)).map_err(|e| {
        if e.contains("access denied") {
            "Access denied stopping CloudflareWARP — click Preferences -> Enable Headless WARP once"
                .to_string()
        } else {
            e
        }
    })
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
    }
}
