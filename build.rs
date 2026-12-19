use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(rc) = env::var("RC") {
        let p = PathBuf::from(rc);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(kits_bin) {
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("rc.exe"))
            .filter(|p| p.is_file())
            .collect();
        candidates.sort();
        if let Some(best) = candidates.pop() {
            return Some(best);
        }
    }

    None
}

fn main() {
    println!("cargo:rerun-if-changed=assets/larp.rc");
    println!("cargo:rerun-if-changed=assets/larp.ico");
    println!("cargo:rerun-if-changed=assets/larp.manifest");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let ico = Path::new("assets/larp.ico");
    if !ico.is_file() {
        println!("cargo:warning=assets/larp.ico missing; skipping Windows resource embedding");
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=rc.exe not found; skipping Windows resource embedding");
        return;
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_path = out_dir.join("larp.res");

    let status = Command::new(&rc_exe)
        .args([
            "/nologo",
            "/c",
            "65001",
            "/fo",
            res_path.to_str().expect("res_path utf8"),
            "assets/larp.rc",
        ])
        .status()
        .expect("failed to execute rc.exe");

    if !status.success() {
        panic!("rc.exe failed with status {status}");
    }

    println!(
        "cargo:rustc-link-arg-bins={}",
        res_path.to_str().expect("res_path utf8")
    );
}
