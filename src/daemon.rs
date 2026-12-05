use crate::config::Config;
use crate::net::Link;
use crate::proto::{
    LaneCount, LinkStatus, ProcRow, Request, Response, Status, V2rayStatus,
};
use crate::route::{TABLE_DIRECT, TABLE_OPENVPN};
use crate::{cgroup, dns, is_lane, net, nft, procfs, route, util, xray};
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

struct Shared {
    cfg: Config,
    uid: u32,
    gid: u32,
    active: AtomicBool,
    idle: AtomicBool,
    arm_lock: Mutex<()>,
    warnings: Mutex<Vec<String>>,
    last_xray_attempt: Mutex<Instant>,
    last_nft_key: Mutex<String>,
    dns: Option<dns::DnsHandle>,
    domain_rules: usize,
}

pub async fn run() -> Result<()> {
    let cfg_path =
        std::env::var("LANE_CONFIG").unwrap_or_else(|_| "/etc/lane/config.toml".to_string());
    let cfg = Config::load(&cfg_path)?;
    fs::create_dir_all(&cfg.run_dir)
        .with_context(|| format!("creating run dir {}", cfg.run_dir))?;

    // Bind first so a second daemon can never wipe the first one's rules.
    let listener = bind_socket(&cfg).await?;
    let (uid, gid) = resolve_user(&cfg.user)?;
    let idle = Path::new(&cfg.idle_path()).exists();

    cleanup(&cfg);
    cgroup::ensure()?;

    let domain_rules = cfg.domain_rules.len();
    let dns_handle = match dns::start(&cfg) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("laned: DNS layer not started: {e:#}");
            None
        }
    };

    let shared = Arc::new(Shared {
        cfg,
        uid,
        gid,
        active: AtomicBool::new(false),
        idle: AtomicBool::new(idle),
        arm_lock: Mutex::new(()),
        warnings: Mutex::new(Vec::new()),
        last_xray_attempt: Mutex::new(Instant::now() - Duration::from_secs(10)),
        last_nft_key: Mutex::new(String::new()),
        dns: dns_handle,
        domain_rules,
    });

    if idle {
        eprintln!("laned: idle marker present; not arming until the next lane set/run");
    } else if let Err(e) = arm(&shared).await {
        eprintln!("laned: initial arm failed: {e:#}");
        *shared.warnings.lock().await = vec![format!("lane is not armed: {e:#}")];
    }

    let reconcile = tokio::spawn(reconcile_loop(shared.clone()));

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let s = shared.clone();
                        tokio::spawn(async move { handle_conn(stream, s).await });
                    }
                    Err(e) => eprintln!("laned: accept failed: {e}"),
                }
            }
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        }
    }

    reconcile.abort();
    cleanup(&shared.cfg);
    let _ = fs::remove_file(shared.cfg.socket_path());
    eprintln!("laned: stopped; lane artifacts removed");
    Ok(())
}

fn resolve_user(user: &str) -> Result<(u32, u32)> {
    let uid = util::stdout("id", &["-u", user])?
        .trim()
        .parse::<u32>()
        .with_context(|| format!("parsing uid for {user}"))?;
    let gid = util::stdout("id", &["-g", user])?
        .trim()
        .parse::<u32>()
        .with_context(|| format!("parsing gid for {user}"))?;
    Ok((uid, gid))
}

fn group_gid(name: &str) -> Option<u32> {
    let c = CString::new(name).ok()?;
    unsafe {
        let g = libc::getgrnam(c.as_ptr());
        if g.is_null() {
            None
        } else {
            Some((*g).gr_gid)
        }
    }
}

fn set_socket_perms(path: &str) -> Result<()> {
    let c = CString::new(path)?;
    if let Some(gid) = group_gid("lane") {
        unsafe {
            libc::chown(c.as_ptr(), 0, gid);
        }
    } else {
        eprintln!("laned: group 'lane' missing; socket is root-only (run install.sh)");
    }
    unsafe {
        libc::chmod(c.as_ptr(), 0o660);
    }
    Ok(())
}

async fn bind_socket(cfg: &Config) -> Result<UnixListener> {
    let path = Path::new(&cfg.socket);
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            bail!("another laned is already listening on {}", cfg.socket);
        }
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("binding Unix socket {}", cfg.socket))?;
    set_socket_perms(&cfg.socket)?;
    Ok(listener)
}

fn cleanup(cfg: &Config) {
    nft::cleanup();
    route::cleanup();
    xray::stop(cfg);
    let _ = fs::remove_file(Path::new(&cfg.run_dir).join("lane.nft"));
}

async fn arm(shared: &Arc<Shared>) -> Result<()> {
    let _guard = shared.arm_lock.lock().await;
    if shared.active.load(Ordering::Relaxed) && !shared.idle.load(Ordering::Relaxed) {
        return Ok(());
    }

    cgroup::ensure()?;
    // Start the redirect before detection so its health is reflected in warnings.
    let xray_result = xray::ensure(&shared.cfg, shared.uid, shared.gid).await;
    let discovery = net::detect(&shared.cfg)?;

    // Routes and fail-closed tables must exist before any packet is marked.
    route::apply(&discovery)?;
    let dns_port = shared
        .dns
        .as_ref()
        .filter(|d| d.up())
        .map(|d| d.addr.port());
    nft::apply(
        &shared.cfg.run_dir,
        shared.cfg.redirect_port,
        Some(&discovery.direct),
        Some(&discovery.openvpn),
        dns_port,
    )?;
    *shared.last_nft_key.lock().await = nft_key(&discovery, dns_port.is_some());

    shared.active.store(true, Ordering::Relaxed);
    shared.idle.store(false, Ordering::Relaxed);
    let _ = fs::remove_file(shared.cfg.idle_path());

    let mut warnings = discovery.warnings.clone();
    if let Err(e) = xray_result {
        warnings.push(format!("v2ray redirect unavailable: {e:#}"));
    }
    if shared.domain_rules > 0 && shared.dns.as_ref().map(|d| d.up()) != Some(true) {
        warnings.push("domain rules are configured but the DNS layer is down".to_string());
    }
    warnings.sort();
    warnings.dedup();
    *shared.warnings.lock().await = warnings;
    Ok(())
}

async fn ensure_active(shared: &Arc<Shared>) -> Result<()> {
    if shared.active.load(Ordering::Relaxed) && !shared.idle.load(Ordering::Relaxed) {
        return Ok(());
    }
    arm(shared).await
}

async fn ensure_lane_ready(shared: &Arc<Shared>, lane: &str) -> Result<()> {
    let d = net::detect(&shared.cfg)?;
    match lane {
        "openvpn" => {
            if !d.openvpn.up {
                bail!("openvpn lane is not ready: {}", d.openvpn.detail);
            }
        }
        "direct" => {
            if !d.direct.up {
                bail!("direct lane is not ready: {}", d.direct.detail);
            }
        }
        "v2ray" => {
            if !d.v2ray_socks_up {
                bail!(
                    "v2ray SOCKS {} is down; is v2rayN running?",
                    shared.cfg.socks
                );
            }
            xray::ensure(&shared.cfg, shared.uid, shared.gid).await?;
        }
        _ => bail!("unknown lane '{lane}'"),
    }
    Ok(())
}

async fn do_set(
    shared: &Arc<Shared>,
    peer_uid: u32,
    target: &str,
    lane: &str,
) -> Result<(String, usize)> {
    if !is_lane(lane) {
        bail!("unknown lane '{lane}' (use v2ray, openvpn or direct)");
    }
    ensure_active(shared).await?;
    ensure_lane_ready(shared, lane).await?;

    let all = procfs::list();
    let roots = procfs::find(&all, target);
    if roots.is_empty() {
        bail!("no running process matches '{target}'");
    }

    let owned: Vec<u32> = roots
        .into_iter()
        .filter(|pid| peer_uid == 0 || procfs::uid(*pid) == Some(peer_uid))
        .collect();
    if owned.is_empty() {
        bail!("target is not owned by your user");
    }

    let order = procfs::descendants(&all, &owned);
    let mut moved = 0usize;
    let mut skipped = 0usize;
    // Leaves first, then the roots; new children inherit the root's cgroup.
    for pid in order.iter().rev() {
        if peer_uid != 0 && procfs::uid(*pid) != Some(peer_uid) {
            skipped += 1;
            continue;
        }
        match cgroup::move_pid(*pid, lane) {
            Ok(()) => moved += 1,
            Err(_) => skipped += 1,
        }
    }
    if moved == 0 {
        bail!("could not move any process (skipped {skipped})");
    }
    let extra = if skipped > 0 {
        format!(" ({skipped} skipped)")
    } else {
        String::new()
    };
    Ok((
        format!(
            "moved {moved} process(es) to {lane}{extra}. Existing connections keep their old path; restart the app for all connections."
        ),
        moved,
    ))
}

async fn do_adopt(
    shared: &Arc<Shared>,
    peer_uid: u32,
    peer_pid: Option<u32>,
    lane: &str,
) -> Result<(String, usize)> {
    if !is_lane(lane) {
        bail!("unknown lane '{lane}' (use v2ray, openvpn or direct)");
    }
    let pid = peer_pid.context("could not determine the client pid")?;
    if peer_uid != 0 && procfs::uid(pid) != Some(peer_uid) {
        bail!("refusing to move a process you do not own");
    }
    ensure_active(shared).await?;
    ensure_lane_ready(shared, lane).await?;
    cgroup::move_pid(pid, lane)?;
    Ok((format!("pid {pid} is on lane {lane}"), 1))
}

async fn do_reset(shared: &Arc<Shared>) -> Result<String> {
    // Serialize with arm/reconcile and mark idle first, so nothing re-applies
    // between the cleanup steps.
    let _guard = shared.arm_lock.lock().await;
    shared.idle.store(true, Ordering::Relaxed);
    shared.active.store(false, Ordering::Relaxed);
    nft::cleanup();
    route::cleanup();
    cgroup::park_all();
    xray::stop(&shared.cfg);
    fs::write(shared.cfg.idle_path(), b"1\n")
        .with_context(|| format!("writing {}", shared.cfg.idle_path()))?;
    let _ = fs::remove_file(Path::new(&shared.cfg.run_dir).join("lane.nft"));
    Ok("reset complete: removed the lane nft table, ip rules, route tables and lane xray; lane is idle. The next set/run re-arms it.".to_string())
}

fn link_status(l: &Link) -> LinkStatus {
    LinkStatus {
        up: l.up,
        dev: l.dev.clone(),
        addr: l.addr.clone().map(|a| match l.prefix {
            Some(p) => format!("{a}/{p}"),
            None => a,
        }),
        gateway: l.gateway.clone(),
        table: l.table,
        detail: l.detail.clone(),
    }
}

fn nft_key(d: &net::Discovery, dns_up: bool) -> String {
    format!(
        "{}:{}:{}:{}:{}",
        d.direct.dev.as_deref().unwrap_or("-"),
        d.direct.addr.as_deref().unwrap_or("-"),
        d.openvpn.dev.as_deref().unwrap_or("-"),
        d.openvpn.addr.as_deref().unwrap_or("-"),
        dns_up
    )
}

fn empty_discovery(e: &anyhow::Error) -> net::Discovery {
    net::Discovery {
        direct: Link::down(TABLE_DIRECT, format!("discovery failed: {e}")),
        openvpn: Link::down(TABLE_OPENVPN, format!("discovery failed: {e}")),
        v2ray_socks_up: false,
        v2ray_redirect_up: false,
        global_tun: None,
        warnings: vec![format!("network discovery failed: {e:#}")],
    }
}

async fn snapshot(shared: &Arc<Shared>) -> Status {
    let discovery = net::detect(&shared.cfg).unwrap_or_else(|e| empty_discovery(&e));
    let mut warnings = discovery.warnings.clone();
    warnings.extend(shared.warnings.lock().await.iter().cloned());

    let active = shared.active.load(Ordering::Relaxed);
    let idle = shared.idle.load(Ordering::Relaxed);
    let dns_up = shared.dns.as_ref().map(|d| d.up()).unwrap_or(false);
    if shared.domain_rules > 0 && !dns_up {
        warnings.push("domain rules are configured but the DNS layer is down".to_string());
    }
    if idle {
        warnings.push("lane is idle after reset; the next set/run re-arms it".to_string());
    } else if !active {
        warnings.push("lane is not armed; check `lane status` warnings and the laned journal".to_string());
    }

    warnings.sort();
    warnings.dedup();

    let lanes = crate::LANES
        .iter()
        .map(|lane| LaneCount {
            lane: (*lane).to_string(),
            procs: cgroup::pids(lane).len(),
        })
        .collect();

    let rules = if active {
        format!(
            "direct mark 0x1a0e03 -> table 300; openvpn mark 0x1a0e02 -> table 200; v2ray tcp redirect -> {}",
            shared.cfg.redirect_addr()
        )
    } else {
        "none (idle)".to_string()
    };

    Status {
        active,
        idle,
        direct: link_status(&discovery.direct),
        openvpn: link_status(&discovery.openvpn),
        v2ray: V2rayStatus {
            socks_up: discovery.v2ray_socks_up,
            redirect_up: discovery.v2ray_redirect_up,
            socks: shared.cfg.socks.clone(),
            redirect: shared.cfg.redirect_addr(),
        },
        global_tun: discovery.global_tun,
        dns_up,
        dns_addr: shared
            .dns
            .as_ref()
            .map(|d| d.addr.to_string())
            .unwrap_or_default(),
        domain_rules: shared.domain_rules,
        lanes,
        warnings,
        rules,
    }
}

fn ps_rows() -> Vec<ProcRow> {
    let counts = procfs::net_counts();
    let mut rows: Vec<ProcRow> = procfs::list()
        .into_iter()
        .filter_map(|p| {
            let (tcp, udp) = *counts.get(&p.pid)?;
            if tcp == 0 && udp == 0 {
                return None;
            }
            let lane = cgroup::lane_of_pid(p.pid).unwrap_or("system").to_string();
            Some(ProcRow {
                pid: p.pid,
                name: p.comm,
                lane,
                tcp,
                udp,
            })
        })
        .collect();
    rows.sort_by(|a, b| {
        a.lane
            .cmp(&b.lane)
            .then(a.name.cmp(&b.name))
            .then(a.pid.cmp(&b.pid))
    });
    rows
}

async fn handle_request(
    shared: &Arc<Shared>,
    peer_uid: u32,
    peer_pid: Option<u32>,
    req: Request,
) -> Result<Response> {
    match req {
        Request::Status => Ok(Response::Status {
            status: snapshot(shared).await,
        }),
        Request::Ps => Ok(Response::Ps { procs: ps_rows() }),
        Request::Set { target, lane } => {
            let (message, moved) = do_set(shared, peer_uid, &target, &lane).await?;
            Ok(Response::Ok {
                message,
                moved: Some(moved),
            })
        }
        Request::Adopt { lane } => {
            let (message, moved) = do_adopt(shared, peer_uid, peer_pid, &lane).await?;
            Ok(Response::Ok {
                message,
                moved: Some(moved),
            })
        }
        Request::Reset => {
            let message = do_reset(shared).await?;
            Ok(Response::Ok {
                message,
                moved: None,
            })
        }
    }
}

async fn handle_conn(stream: UnixStream, shared: Arc<Shared>) {
    let cred = match stream.peer_cred() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("laned: peer_cred failed: {e}");
            return;
        }
    };
    let peer_uid = cred.uid();
    let peer_pid = cred.pid().map(|p| p as u32);

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).await.is_err() {
        return;
    }
    if line.len() > 64 * 1024 {
        let _ = write_response(reader.get_mut(), Response::Err {
            error: "request too large".to_string(),
        })
        .await;
        return;
    }
    let req: Request = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_response(reader.get_mut(), Response::Err {
                error: format!("bad request: {e}"),
            })
            .await;
            return;
        }
    };
    let response = match handle_request(&shared, peer_uid, peer_pid, req).await {
        Ok(r) => r,
        Err(e) => Response::Err {
            error: format!("{e:#}"),
        },
    };
    let _ = write_response(reader.get_mut(), response).await;
}

async fn write_response(stream: &mut UnixStream, response: Response) -> std::io::Result<()> {
    let mut out = serde_json::to_vec(&response).map_err(std::io::Error::other)?;
    out.push(b'\n');
    stream.write_all(&out).await?;
    stream.flush().await
}

async fn reconcile_loop(shared: Arc<Shared>) {
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _guard = shared.arm_lock.lock().await;
        if shared.idle.load(Ordering::Relaxed) || !shared.active.load(Ordering::Relaxed) {
            continue;
        }
        let _ = cgroup::ensure();

        let mut warnings = Vec::new();
        match net::detect(&shared.cfg) {
            Ok(d) => {
                if let Err(e) = route::apply(&d) {
                    warnings.push(format!("route reconcile failed: {e:#}"));
                }
                let dns_port = shared
                    .dns
                    .as_ref()
                    .filter(|x| x.up())
                    .map(|x| x.addr.port());
                let key = nft_key(&d, dns_port.is_some());
                let changed = { *shared.last_nft_key.lock().await != key };
                if changed || !nft::table_exists() {
                    match nft::apply(
                        &shared.cfg.run_dir,
                        shared.cfg.redirect_port,
                        Some(&d.direct),
                        Some(&d.openvpn),
                        dns_port,
                    ) {
                        Ok(()) => *shared.last_nft_key.lock().await = key,
                        Err(e) => warnings.push(format!("nft reconcile failed: {e:#}")),
                    }
                }
            }
            Err(e) => warnings.push(format!("network discovery failed: {e:#}")),
        }

        if !xray::health(&shared.cfg) {
            let should_try = {
                let last = shared.last_xray_attempt.lock().await;
                last.elapsed() >= Duration::from_secs(5)
            };
            if should_try {
                *shared.last_xray_attempt.lock().await = Instant::now();
                if let Err(e) = xray::ensure(&shared.cfg, shared.uid, shared.gid).await {
                    warnings.push(format!("v2ray redirect restart failed: {e:#}"));
                }
            }
        }

        if !warnings.is_empty() {
            eprintln!("laned: {}", warnings.join("; "));
        }
        *shared.warnings.lock().await = warnings;
    }
}
