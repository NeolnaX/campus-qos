use std::env;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask must live in workspace root")
        .to_path_buf()
}

fn build_ebpf(release: bool) -> Result<(), String> {
    let root = workspace_root();
    let ebpf_dir = root.join("qos-ebpf");
    let toolchain = env::var("EBPF_TOOLCHAIN").unwrap_or_else(|_| "nightly-2025-12-01".to_string());
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&ebpf_dir)
        .env("RUSTFLAGS", "-C target-cpu=v3")
        .args([
            &format!("+{toolchain}"),
            "build",
            "--target=bpfel-unknown-none",
            "-Z",
            "build-std=core",
        ]);
    if release {
        cmd.arg("--release");
    }
    let st = cmd.status().map_err(|e| format!("spawn failed: {e}"))?;
    if !st.success() {
        return Err(format!("qos-ebpf build exited with {st}"));
    }
    if release {
        let built = ebpf_dir.join("target/bpfel-unknown-none/release/qos-ebpf");
        let openwrt_dir = root.join("openwrt/campus-qos/files");
        if built.exists() && openwrt_dir.exists() {
            let _ = std::fs::copy(&built, openwrt_dir.join("qos-ebpf"));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let release = args.iter().any(|a| a == "--release");
    let sub = args.first().map(String::as_str).unwrap_or("build-ebpf");
    let res = match sub {
        "build-ebpf" => build_ebpf(release),
        other => Err(format!("unknown subcommand: {other}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask error: {e}");
            ExitCode::FAILURE
        }
    }
}
