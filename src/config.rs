use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::fs;

#[derive(Debug, Clone, Deserialize)]
pub struct DomainRule {
    pub pattern: String,
    pub lane: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsConfig {
    #[serde(default = "d_dns_enabled")]
    pub enabled: bool,
    #[serde(default = "d_dns_listen")]
    pub listen: String,
    #[serde(default = "d_dns_upstream")]
    pub upstream: String,
    pub openvpn_upstream: Option<String>,
    pub direct_upstream: Option<String>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: d_dns_listen(),
            upstream: d_dns_upstream(),
            openvpn_upstream: None,
            direct_upstream: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub user: String,
    #[serde(default = "d_socks")]
    pub socks: String,
    pub xray_bin: String,
    #[serde(default = "d_redirect_port")]
    pub redirect_port: u16,
    #[serde(default = "d_auto")]
    pub openvpn_dev: String,
    #[serde(default = "d_auto")]
    pub direct_dev: String,
    pub openvpn_gateway: Option<String>,
    pub direct_gateway: Option<String>,
    pub direct_src: Option<String>,
    #[serde(default = "d_socket")]
    pub socket: String,
    #[serde(default = "d_run_dir")]
    pub run_dir: String,
    #[serde(default)]
    pub domain_rules: Vec<DomainRule>,
    #[serde(default)]
    pub dns: DnsConfig,
}

fn d_socks() -> String {
    "127.0.0.1:10808".to_string()
}
fn d_redirect_port() -> u16 {
    12346
}
fn d_auto() -> String {
    "auto".to_string()
}
fn d_socket() -> String {
    "/run/lane/laned.sock".to_string()
}
fn d_run_dir() -> String {
    "/run/lane".to_string()
}
fn d_dns_enabled() -> bool {
    true
}
fn d_dns_listen() -> String {
    "127.0.0.1:15353".to_string()
}
fn d_dns_upstream() -> String {
    "127.0.0.53:53".to_string()
}

impl Config {
    pub fn load(path: &str) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading config {path} (run install.sh first?)"))?;
        let cfg: Config = toml::from_str(&text).with_context(|| format!("parsing config {path}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.user.trim().is_empty() {
            bail!("config: user must not be empty");
        }
        if self.xray_bin.trim().is_empty() {
            bail!("config: xray_bin must not be empty");
        }
        if self.redirect_port == 0 {
            bail!("config: redirect_port must not be 0");
        }
        if self.socks.parse::<std::net::SocketAddr>().is_err() {
            bail!("config: socks must be an IP:port address");
        }
        if !self.socket.starts_with('/') {
            bail!("config: socket must be an absolute path");
        }
        if !self.run_dir.starts_with('/') {
            bail!("config: run_dir must be an absolute path");
        }

        for rule in &self.domain_rules {
            if rule.pattern.trim().is_empty() {
                bail!("config: domain rule pattern must not be empty");
            }
            if !crate::is_lane(&rule.lane) {
                bail!(
                    "config: domain rule {} has unknown lane {}",
                    rule.pattern,
                    rule.lane
                );
            }
        }

        let listen: std::net::SocketAddr = self
            .dns
            .listen
            .parse()
            .context("config: dns.listen must be IP:port")?;
        if !listen.ip().is_loopback() {
            bail!("config: dns.listen must be a loopback address");
        }
        self.dns
            .upstream
            .parse::<std::net::SocketAddr>()
            .context("config: dns.upstream must be IP:port")?;
        if let Some(up) = &self.dns.openvpn_upstream {
            up.parse::<std::net::SocketAddr>()
                .context("config: dns.openvpn_upstream must be IP:port")?;
        }
        if let Some(up) = &self.dns.direct_upstream {
            up.parse::<std::net::SocketAddr>()
                .context("config: dns.direct_upstream must be IP:port")?;
        }
        Ok(())
    }

    pub fn redirect_addr(&self) -> String {
        format!("127.0.0.1:{}", self.redirect_port)
    }

    pub fn idle_path(&self) -> String {
        format!("{}/idle", self.run_dir)
    }

    pub fn socket_path(&self) -> &str {
        &self.socket
    }
}
