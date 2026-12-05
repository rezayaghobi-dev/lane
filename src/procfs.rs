use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub uid: u32,
}

fn read_stat(pid: u32) -> Option<(u32, String)> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let l = text.find('(')?;
    let r = text.rfind(')')?;
    let comm = text.get(l + 1..r)?.to_string();
    let rest = text.get(r + 1..)?.trim_start();
    let mut it = rest.split_whitespace();
    let _state = it.next()?;
    let ppid = it.next()?.parse::<u32>().ok()?;
    Some((ppid, comm))
}

pub fn uid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

pub fn list() -> Vec<Proc> {
    let mut out = Vec::new();
    let dir = match fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return out,
    };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let pid: u32 = match name.to_string_lossy().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if let Some((ppid, comm)) = read_stat(pid) {
            let uid = uid(pid).unwrap_or(0);
            out.push(Proc {
                pid,
                ppid,
                comm,
                uid,
            });
        }
    }
    out
}

pub fn descendants(all: &[Proc], roots: &[u32]) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    let exists: HashSet<u32> = all.iter().map(|p| p.pid).collect();
    for p in all {
        children.entry(p.ppid).or_default().push(p.pid);
    }
    let mut seen = HashSet::new();
    let mut q = VecDeque::new();
    for r in roots {
        if exists.contains(r) {
            q.push_back(*r);
        }
    }
    while let Some(pid) = q.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        if let Some(kids) = children.get(&pid) {
            for k in kids {
                if !seen.contains(k) {
                    q.push_back(*k);
                }
            }
        }
    }
    seen.into_iter().collect()
}

fn exe_name(pid: u32) -> Option<String> {
    let path = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    path.file_name().map(|n| n.to_string_lossy().to_string())
}

pub fn find(all: &[Proc], target: &str) -> Vec<u32> {
    if let Ok(pid) = target.parse::<u32>() {
        if all.iter().any(|p| p.pid == pid) {
            return vec![pid];
        }
        return Vec::new();
    }
    let mut out: Vec<u32> = all
        .iter()
        .filter(|p| p.comm.eq_ignore_ascii_case(target))
        .map(|p| p.pid)
        .collect();
    if out.is_empty() {
        out = all
            .iter()
            .filter(|p| exe_name(p.pid).map(|e| e.eq_ignore_ascii_case(target)) == Some(true))
            .map(|p| p.pid)
            .collect();
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn socket_kinds() -> HashMap<u64, (bool, bool)> {
    let mut map: HashMap<u64, (bool, bool)> = HashMap::new();
    for (path, tcp) in [
        ("/proc/net/tcp", true),
        ("/proc/net/tcp6", true),
        ("/proc/net/udp", false),
        ("/proc/net/udp6", false),
    ] {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            if tcp && f[3] == "0A" {
                continue;
            }
            let inode: u64 = match f[9].parse() {
                Ok(i) => i,
                Err(_) => continue,
            };
            let e = map.entry(inode).or_insert((false, false));
            if tcp {
                e.0 = true;
            } else {
                e.1 = true;
            }
        }
    }
    map
}

pub fn net_counts() -> HashMap<u32, (usize, usize)> {
    let kinds = socket_kinds();
    if kinds.is_empty() {
        return HashMap::new();
    }
    let mut out: HashMap<u32, (usize, usize)> = HashMap::new();
    for proc in list() {
        let fd_dir = Path::new("/proc").join(proc.pid.to_string()).join("fd");
        let entries = match fs::read_dir(fd_dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let link = match fs::read_link(entry.path()) {
                Ok(l) => l,
                Err(_) => continue,
            };
            let s = link.to_string_lossy();
            let inode = match s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                Some(v) => v.parse::<u64>().ok(),
                None => None,
            };
            if let Some((tcp, udp)) = inode.and_then(|i| kinds.get(&i)) {
                let e = out.entry(proc.pid).or_insert((0, 0));
                if *tcp {
                    e.0 += 1;
                }
                if *udp {
                    e.1 += 1;
                }
            }
        }
    }
    out
}

pub fn cmdline(pid: u32) -> Vec<String> {
    let bytes = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect()
}
