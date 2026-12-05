use crate::config::{Config, DomainRule};
use crate::util;
use anyhow::{bail, Context, Result};
use socket2::{Domain, Socket, Type};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MARK_OPENVPN: u32 = 0x1a0e02;
pub const MARK_DIRECT: u32 = 0x1a0e03;

pub struct DnsHandle {
    pub addr: SocketAddr,
    pub alive: Arc<AtomicBool>,
}

impl DnsHandle {
    pub fn up(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
}

struct Ctx {
    rules: Vec<DomainRule>,
    default_upstream: SocketAddr,
    openvpn_upstream: Option<SocketAddr>,
    direct_upstream: Option<SocketAddr>,
    sets_lock: Mutex<()>,
}

pub fn start(cfg: &Config) -> Result<Option<DnsHandle>> {
    if !cfg.dns.enabled || cfg.domain_rules.is_empty() {
        return Ok(None);
    }
    let addr: SocketAddr = cfg
        .dns
        .listen
        .parse()
        .context("dns.listen must be IP:port")?;
    if !addr.ip().is_loopback() {
        bail!("dns.listen must be a loopback address");
    }
    let default_upstream = cfg
        .dns
        .upstream
        .parse()
        .context("dns.upstream must be IP:port")?;
    let openvpn_upstream = cfg
        .dns
        .openvpn_upstream
        .as_ref()
        .map(|s| s.parse::<SocketAddr>())
        .transpose()
        .context("dns.openvpn_upstream must be IP:port")?;
    let direct_upstream = cfg
        .dns
        .direct_upstream
        .as_ref()
        .map(|s| s.parse::<SocketAddr>())
        .transpose()
        .context("dns.direct_upstream must be IP:port")?;

    let udp = UdpSocket::bind(addr).with_context(|| format!("binding DNS UDP {addr}"))?;
    let tcp = TcpListener::bind(addr).with_context(|| format!("binding DNS TCP {addr}"))?;

    let ctx = Arc::new(Ctx {
        rules: cfg.domain_rules.clone(),
        default_upstream,
        openvpn_upstream,
        direct_upstream,
        sets_lock: Mutex::new(()),
    });
    let alive = Arc::new(AtomicBool::new(true));

    {
        let ctx = ctx.clone();
        let alive = alive.clone();
        std::thread::spawn(move || udp_loop(udp, ctx, alive));
    }
    {
        let ctx = ctx.clone();
        let alive = alive.clone();
        std::thread::spawn(move || tcp_loop(tcp, ctx, alive));
    }

    Ok(Some(DnsHandle { addr, alive }))
}

fn udp_loop(sock: UdpSocket, ctx: Arc<Ctx>, alive: Arc<AtomicBool>) {
    let mut buf = [0u8; 4096];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let response = handle_query(&buf[..n], false, &ctx);
                let _ = sock.send_to(&response, peer);
            }
            Err(_) => {
                if !alive.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
    }
    alive.store(false, Ordering::Relaxed);
}

fn tcp_loop(listener: TcpListener, ctx: Arc<Ctx>, alive: Arc<AtomicBool>) {
    for stream in listener.incoming() {
        if !alive.load(Ordering::Relaxed) {
            break;
        }
        if let Ok(stream) = stream {
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let _ = handle_tcp(stream, &ctx);
            });
        }
    }
    alive.store(false, Ordering::Relaxed);
}

fn handle_tcp(mut stream: TcpStream, ctx: &Ctx) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    loop {
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).is_err() {
            return Ok(());
        }
        let n = u16::from_be_bytes(len) as usize;
        if n == 0 {
            return Ok(());
        }
        let mut query = vec![0u8; n];
        stream.read_exact(&mut query)?;
        let response = handle_query(&query, true, ctx);
        stream.write_all(&(response.len() as u16).to_be_bytes())?;
        stream.write_all(&response)?;
        stream.flush()?;
    }
}

fn handle_query(query: &[u8], tcp: bool, ctx: &Ctx) -> Vec<u8> {
    let qname = match question_name(query) {
        Some(n) => n,
        None => return servfail(query),
    };
    let rule = match_rule(&qname, &ctx.rules);
    let lane = rule.map(|r| r.lane.as_str());
    let (upstream, mark) = match lane {
        Some("openvpn") => (
            ctx.openvpn_upstream.unwrap_or(ctx.default_upstream),
            MARK_OPENVPN,
        ),
        Some("direct") => (
            ctx.direct_upstream.unwrap_or(ctx.default_upstream),
            MARK_DIRECT,
        ),
        _ => (ctx.default_upstream, 0),
    };
    let mark = if upstream.ip().is_loopback() { 0 } else { mark };

    let response = if tcp {
        forward_tcp(query, upstream, mark)
    } else {
        forward_udp(query, upstream, mark)
    };
    let response = match response {
        Ok(r) => r,
        Err(_) => return servfail(query),
    };

    if let Some(lane) = lane {
        let (ips, ttl) = parse_a_records(&response);
        add_ips(ctx, lane, &ips, ttl);
    }
    response
}

fn upstream_socket(kind: Type, mark: u32) -> Result<Socket> {
    let socket = Socket::new(Domain::IPV4, kind, None)?;
    if mark != 0 {
        socket.set_mark(mark)?;
    }
    Ok(socket)
}

fn forward_udp(query: &[u8], upstream: SocketAddr, mark: u32) -> Result<Vec<u8>> {
    let socket = upstream_socket(Type::DGRAM, mark)?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())?;
    socket.connect(&upstream.into())?;
    let udp: UdpSocket = socket.into();
    udp.send(query)?;
    let mut buf = [0u8; 4096];
    let n = udp.recv(&mut buf)?;
    Ok(buf[..n].to_vec())
}

fn forward_tcp(query: &[u8], upstream: SocketAddr, mark: u32) -> Result<Vec<u8>> {
    let socket = upstream_socket(Type::STREAM, mark)?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    socket.connect(&upstream.into())?;
    let mut stream: TcpStream = socket.into();
    stream.write_all(&(query.len() as u16).to_be_bytes())?;
    stream.write_all(query)?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let n = u16::from_be_bytes(len) as usize;
    let mut response = vec![0u8; n];
    stream.read_exact(&mut response)?;
    Ok(response)
}

fn add_ips(ctx: &Ctx, lane: &str, ips: &[Ipv4Addr], ttl: u32) {
    let set = match lane {
        "openvpn" => "openvpn_domains",
        "direct" => "direct_domains",
        "v2ray" => "v2ray_domains",
        _ => return,
    };
    if ips.is_empty() {
        return;
    }
    let ttl = ttl.clamp(30, 3600);
    let _guard = ctx.sets_lock.lock();
    for ip in ips {
        let spec = format!("{{ {ip} timeout {ttl}s }}");
        let _ = util::try_run("nft", &["add", "element", "inet", "lane", set, &spec]);
    }
}

fn match_rule<'a>(name: &str, rules: &'a [DomainRule]) -> Option<&'a DomainRule> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    for rule in rules {
        let pattern = rule.pattern.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if name == suffix || name.ends_with(&format!(".{suffix}")) {
                return Some(rule);
            }
        } else if name == pattern {
            return Some(rule);
        }
    }
    None
}

fn question_name(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 || u16::from_be_bytes([buf[4], buf[5]]) == 0 {
        return None;
    }
    let (name, pos) = parse_name(buf, 12)?;
    if pos + 4 > buf.len() {
        return None;
    }
    Some(name)
}

fn parse_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end = start;
    let mut jumped = false;
    let mut hops = 0;
    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            pos += 1;
            if !jumped {
                end = pos;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | buf[pos + 1] as usize;
            if !jumped {
                end = pos + 2;
            }
            pos = ptr;
            jumped = true;
            hops += 1;
            if hops > 20 {
                return None;
            }
            continue;
        }
        let l = len as usize;
        if l > 63 || pos + 1 + l > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..pos + 1 + l]).to_string());
        pos += 1 + l;
        if !jumped {
            end = pos;
        }
    }
    Some((labels.join("."), end))
}

fn parse_a_records(buf: &[u8]) -> (Vec<Ipv4Addr>, u32) {
    let mut out = Vec::new();
    if buf.len() < 12 {
        return (out, 300);
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        match parse_name(buf, pos) {
            Some((_, p)) => pos = p + 4,
            None => return (out, 300),
        }
        if pos > buf.len() {
            return (out, 300);
        }
    }
    let mut ttl = 3600;
    for _ in 0..an {
        let (_, p) = match parse_name(buf, pos) {
            Some(v) => v,
            None => break,
        };
        pos = p;
        if pos + 10 > buf.len() {
            break;
        }
        let typ = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rec_ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if typ == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ));
            ttl = ttl.min(rec_ttl);
        }
        pos += rdlen;
    }
    out.sort_unstable();
    out.dedup();
    (out, ttl)
}

fn servfail(query: &[u8]) -> Vec<u8> {
    let end = question_end(query).unwrap_or(12.min(query.len()));
    let mut out = query[..end].to_vec();
    if out.len() >= 12 {
        out[2] |= 0x80;
        out[3] = (out[3] & 0xF0) | 0x02;
        out[6..12].fill(0);
    }
    out
}

fn question_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 12 {
        return None;
    }
    let (_, pos) = parse_name(buf, 12)?;
    let end = pos + 4;
    if end <= buf.len() {
        Some(end)
    } else {
        None
    }
}
