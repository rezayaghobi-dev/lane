use crate::cgroup;
use crate::config::Config;
use crate::net;
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub fn config_path(cfg: &Config) -> PathBuf {
    Path::new(&cfg.run_dir).join("lane-xray.json")
}

fn pid_path(cfg: &Config) -> PathBuf {
    Path::new(&cfg.run_dir).join("lane-xray.pid")
}

fn write_config(cfg: &Config) -> Result<PathBuf> {
    let socks: std::net::SocketAddr = cfg
        .socks
        .parse()
        .context("config socks is not an IP:port")?;
    let value = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "lane-redirect",
            "listen": "127.0.0.1",
            "port": cfg.redirect_port,
            "protocol": "dokodemo-door",
            "settings": {"network": "tcp", "followRedirect": true},
            "streamSettings": {"sockopt": {"tproxy": "redirect"}},
            "sniffing": {"enabled": true, "destOverride": ["http", "tls"]}
        }],
        "outbounds": [{
            "tag": "socks-out",
            "protocol": "socks",
            "settings": {"servers": [{
                "address": socks.ip().to_string(),
                "port": socks.port()
            }]}
        }]
    });
    let path = config_path(cfg);
    fs::write(&path, serde_json::to_vec_pretty(&value)?)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

fn pid_is_ours(pid: u32, cfg: &Config) -> bool {
    let args = crate::procfs::cmdline(pid).join(" ");
    args.contains(&config_path(cfg).to_string_lossy().to_string())
}

fn find_ours(cfg: &Config) -> Vec<u32> {
    let mut out = Vec::new();
    let dir = match fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return out,
    };
    for entry in dir.flatten() {
        let pid: u32 = match entry.file_name().to_string_lossy().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if pid_is_ours(pid, cfg) {
            out.push(pid);
        }
    }
    out
}

pub fn stop(cfg: &Config) {
    let mut pids = find_ours(cfg);
    if let Ok(text) = fs::read_to_string(pid_path(cfg)) {
        if let Ok(pid) = text.trim().parse::<u32>() {
            if pid_is_ours(pid, cfg) {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    pids.dedup();
    for pid in &pids {
        unsafe {
            libc::kill(*pid as i32, libc::SIGTERM);
        }
    }
    if !pids.is_empty() {
        std::thread::sleep(Duration::from_millis(150));
    }
    for pid in &pids {
        if Path::new(&format!("/proc/{pid}")).exists() {
            unsafe {
                libc::kill(*pid as i32, libc::SIGKILL);
            }
        }
    }
    let _ = fs::remove_file(pid_path(cfg));
}

pub fn health(cfg: &Config) -> bool {
    net::tcp_up(&cfg.redirect_addr(), 150)
}

pub async fn ensure(cfg: &Config, uid: u32, gid: u32) -> Result<()> {
    if health(cfg) {
        return Ok(());
    }
    stop(cfg);

    let bin = Path::new(&cfg.xray_bin);
    if !bin.exists() {
        bail!("xray binary not found at {}", cfg.xray_bin);
    }
    let conf = write_config(cfg)?;
    let asset = bin
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let mut child = Command::new(bin)
        .arg("run")
        .arg("-c")
        .arg(&conf)
        .env("XRAY_LOCATION_ASSET", asset)
        .current_dir(&cfg.run_dir)
        .uid(uid)
        .gid(gid)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("starting {}", cfg.xray_bin))?;

    let _ = fs::write(pid_path(cfg), child.id().to_string());
    let _ = cgroup::move_pid(child.id(), "infra");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if health(cfg) {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let _ = fs::remove_file(pid_path(cfg));
            bail!("lane xray exited early ({status}); check `{0} run -test -c {1}`", cfg.xray_bin, config_path(cfg).display());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = child.kill();
    let _ = fs::remove_file(pid_path(cfg));
    bail!(
        "lane xray did not listen on {} within 3s",
        cfg.redirect_addr()
    );
}
