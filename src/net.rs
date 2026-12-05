use crate::config::Config;
use crate::route::{TABLE_DIRECT, TABLE_OPENVPN};
use crate::util;
use anyhow::{Context, Result};
use serde_json::Value;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr4 {
    pub local: String,
    pub prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub up: bool,
    pub addrs: Vec<Addr4>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub dev: String,
    pub gateway: Option<String>,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub up: bool,
    pub dev: Option<String>,
    pub addr: Option<String>,
    pub prefix: Option<u8>,
    pub gateway: Option<String>,
    pub table: u16,
    pub detail: String,
}

impl Link {
    pub fn down(table: u16, detail: impl Into<String>) -> Self {
        Self {
            up: false,
            dev: None,
            addr: None,
            prefix: None,
            gateway: None,
            table,
            detail: detail.into(),
        }
    }

    pub fn ready(&self) -> bool {
        self.up && self.dev.is_some() && self.addr.is_some() && self.gateway.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub direct: Link,
    pub openvpn: Link,
    pub v2ray_socks_up: bool,
    pub v2ray_redirect_up: bool,
    pub global_tun: Option<String>,
    pub warnings: Vec<String>,
}

pub fn addr_show() -> Result<Vec<Iface>> {
    let v = util::json("ip", &["-j", "addr", "show"])?;
    let arr = v.as_array().context("ip addr JSON is not an array")?;
    let mut out = Vec::new();
    for item in arr {
        let name = match item.get("ifname").and_then(Value::as_str) {
            Some(n) => n.to_string(),
            None => continue,
        };
        let up = item
            .get("flags")
            .and_then(Value::as_array)
            .map(|flags| flags.iter().any(|f| f.as_str() == Some("UP")))
            .unwrap_or(false);
        let mut addrs = Vec::new();
        if let Some(info) = item.get("addr_info").and_then(Value::as_array) {
            for a in info {
                if a.get("family").and_then(Value::as_str) != Some("inet") {
                    continue;
                }
                let local = match a.get("local").and_then(Value::as_str) {
                    Some(v) => v.to_string(),
                    None => continue,
                };
                let prefix = a
                    .get("prefixlen")
                    .and_then(Value::as_u64)
                    .unwrap_or(32) as u8;
                addrs.push(Addr4 { local, prefix });
            }
        }
        out.push(Iface { name, up, addrs });
    }
    Ok(out)
}

pub fn default_routes() -> Result<Vec<DefaultRoute>> {
    let v = util::json("ip", &["-j", "route", "show", "default"])?;
    let arr = match v.as_array() {
        Some(a) => a,
        None => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for item in arr {
        if item.get("dst").and_then(Value::as_str) != Some("default") {
            continue;
        }
        let dev = match item.get("dev").and_then(Value::as_str) {
            Some(d) => d.to_string(),
            None => continue,
        };
        out.push(DefaultRoute {
            dev,
            gateway: item
                .get("gateway")
                .and_then(Value::as_str)
                .map(str::to_string),
            metric: item.get("metric").and_then(Value::as_u64).unwrap_or(0) as u32,
        });
    }
    Ok(out)
}

fn is_virtual(name: &str) -> bool {
    name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("singbox")
        || name.starts_with("docker")
        || name.starts_with("br-")
        || name.starts_with("veth")
        || name.starts_with("virbr")
        || name.starts_with("wg")
        || name == "lo"
}

fn openvpn_candidate(cfg: &Config, ifaces: &[Iface], defs: &[DefaultRoute]) -> Option<Iface> {
    if cfg.openvpn_dev != "auto" {
        return ifaces.iter().find(|i| i.name == cfg.openvpn_dev).cloned();
    }
    let mut candidates: Vec<&Iface> = ifaces
        .iter()
        .filter(|i| {
            i.up
                && (i.name.starts_with("tun") || i.name.starts_with("tap"))
                && !i.name.contains("singbox")
        })
        .collect();
    candidates.sort_by_key(|i| {
        let has_default = defs.iter().any(|d| d.dev == i.name);
        (!has_default, i.name.clone())
    });
    candidates.first().map(|i| (*i).clone())
}

fn direct_candidate(cfg: &Config, ifaces: &[Iface], defs: &[DefaultRoute]) -> Option<Iface> {
    if cfg.direct_dev != "auto" {
        return ifaces.iter().find(|i| i.name == cfg.direct_dev).cloned();
    }
    let mut physical: Vec<&DefaultRoute> = defs
        .iter()
        .filter(|d| !is_virtual(&d.dev))
        .collect();
    physical.sort_by_key(|d| d.metric);
    if let Some(d) = physical.first() {
        if let Some(i) = ifaces.iter().find(|i| i.name == d.dev && i.up) {
            return Some(i.clone());
        }
    }
    ifaces
        .iter()
        .find(|i| i.up && !is_virtual(&i.name) && !i.addrs.is_empty())
        .cloned()
}

fn make_link(_cfg: &Config, table: u16, iface: Option<Iface>, defs: &[DefaultRoute], gateway_override: Option<&String>, src_override: Option<&String>, label: &str) -> Link {
    let iface = match iface {
        Some(i) => i,
        None => return Link::down(table, format!("no {label} interface found")),
    };
    let addr = src_override
        .cloned()
        .or_else(|| iface.addrs.first().map(|a| a.local.clone()));
    let prefix = iface.addrs.first().map(|a| a.prefix);
    let gateway = gateway_override
        .cloned()
        .or_else(|| defs.iter().find(|d| d.dev == iface.name).and_then(|d| d.gateway.clone()));
    let up = iface.up && addr.is_some() && gateway.is_some();
    let detail = if !iface.up {
        format!("{} is down", iface.name)
    } else if addr.is_none() {
        format!("{} has no IPv4 address", iface.name)
    } else if gateway.is_none() {
        format!("{} has no IPv4 default gateway", iface.name)
    } else {
        format!(
            "{} {}/{} gw {}",
            iface.name,
            addr.clone().unwrap_or_default(),
            prefix.unwrap_or(0),
            gateway.clone().unwrap_or_default()
        )
    };
    Link {
        up,
        dev: Some(iface.name),
        addr,
        prefix,
        gateway,
        table,
        detail,
    }
}

pub fn tcp_up(addr: &str, timeout_ms: u64) -> bool {
    let sock = match addr.parse::<SocketAddr>() {
        Ok(s) => s,
        Err(_) => match addr.to_socket_addrs() {
            Ok(mut it) => match it.next() {
                Some(s) => s,
                None => return false,
            },
            Err(_) => return false,
        },
    };
    TcpStream::connect_timeout(&sock, Duration::from_millis(timeout_ms)).is_ok()
}

pub fn rule_text() -> String {
    util::stdout("ip", &["rule"]).unwrap_or_default()
}

pub fn detect(cfg: &Config) -> Result<Discovery> {
    let ifaces = addr_show()?;
    let defs = default_routes()?;
    let mut warnings = Vec::new();

    let ovpn_iface = openvpn_candidate(cfg, &ifaces, &defs);
    let ovpn = make_link(
        cfg,
        TABLE_OPENVPN,
        ovpn_iface,
        &defs,
        cfg.openvpn_gateway.as_ref(),
        None,
        "openvpn",
    );

    let direct_iface = direct_candidate(cfg, &ifaces, &defs);
    let direct = make_link(
        cfg,
        TABLE_DIRECT,
        direct_iface,
        &defs,
        cfg.direct_gateway.as_ref(),
        cfg.direct_src.as_ref(),
        "direct",
    );

    if !ovpn.up {
        warnings.push(format!("openvpn lane unavailable: {}", ovpn.detail));
    }
    if !direct.up {
        warnings.push(format!("direct lane unavailable: {}", direct.detail));
    }

    let socks_up = tcp_up(&cfg.socks, 250);
    let redirect_up = tcp_up(&cfg.redirect_addr(), 150);
    if !socks_up {
        warnings.push(format!("v2ray SOCKS {} is down (is v2rayN running?)", cfg.socks));
    }
    if !redirect_up {
        warnings.push(format!(
            "lane v2ray redirect {} is down",
            cfg.redirect_addr()
        ));
    }

    let rules = rule_text();
    let global_tun = if ifaces.iter().any(|i| i.name == "singbox_tun")
        || rules.contains("singbox_tun")
        || rules.contains("lookup 2022")
    {
        Some("v2rayN TUN (singbox_tun)".to_string())
    } else {
        None
    };

    Ok(Discovery {
        direct,
        openvpn: ovpn,
        v2ray_socks_up: socks_up,
        v2ray_redirect_up: redirect_up,
        global_tun,
        warnings,
    })
}

pub fn ipv4_network(local: &str, prefix: u8) -> Option<String> {
    let octets: Vec<u8> = local
        .split('.')
        .map(|p| p.parse::<u8>().ok())
        .collect::<Option<Vec<_>>>()?;
    if octets.len() != 4 || prefix > 32 {
        return None;
    }
    let ip = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let net = ip & mask;
    let b = net.to_be_bytes();
    Some(format!("{}.{}.{}.{}/{}", b[0], b[1], b[2], b[3], prefix))
}
