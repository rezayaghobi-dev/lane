use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

pub const ROOT: &str = "/sys/fs/cgroup/lane.slice";
pub const CG_V2RAY: &str = "lane.slice/lane-v2ray";
pub const CG_OPENVPN: &str = "lane.slice/lane-openvpn";
pub const CG_DIRECT: &str = "lane.slice/lane-direct";
pub const CG_INFRA: &str = "lane.slice/lane-infra";
pub const CG_PARKED: &str = "lane.slice/lane-parked";

pub const ALL_CGROUPS: [&str; 5] = [
    "lane-v2ray",
    "lane-openvpn",
    "lane-direct",
    "lane-infra",
    "lane-parked",
];

pub fn ensure() -> Result<()> {
    fs::create_dir_all(ROOT).with_context(|| format!("creating {ROOT}"))?;
    for name in ALL_CGROUPS {
        let path = Path::new(ROOT).join(name);
        fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))?;
    }
    Ok(())
}

pub fn path(lane: &str) -> String {
    format!("{ROOT}/lane-{lane}")
}

pub fn move_pid(pid: u32, lane: &str) -> Result<()> {
    let p = format!("{}/cgroup.procs", path(lane));
    fs::write(&p, format!("{pid}\n")).with_context(|| format!("moving pid {pid} to {p}"))?;
    Ok(())
}

pub fn pids(lane: &str) -> Vec<u32> {
    let p = format!("{}/cgroup.procs", path(lane));
    fs::read_to_string(p)
        .map(|s| {
            s.lines()
                .filter_map(|l| l.trim().parse::<u32>().ok())
                .collect()
        })
        .unwrap_or_default()
}

pub fn lane_of_pid(pid: u32) -> Option<&'static str> {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for (lane, cg) in [
        ("v2ray", CG_V2RAY),
        ("openvpn", CG_OPENVPN),
        ("direct", CG_DIRECT),
    ] {
        if text.contains(&format!("{cg}")) {
            return Some(lane);
        }
    }
    None
}

pub fn park_all() {
    for lane in crate::LANES {
        for pid in pids(lane) {
            let _ = move_pid(pid, "parked");
        }
    }
}

pub fn remove_empty() {
    for name in ALL_CGROUPS {
        let _ = fs::remove_dir(Path::new(ROOT).join(name));
    }
    let _ = fs::remove_dir(ROOT);
}
