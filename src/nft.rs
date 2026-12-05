use crate::cgroup::{CG_DIRECT, CG_OPENVPN, CG_V2RAY};
use crate::net::Link;
use crate::util;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

const TABLE: &str = "inet lane";

fn snat_line(mark: u32, link: &Link) -> Option<String> {
    if !link.ready() {
        return None;
    }
    Some(format!(
        "    meta mark 0x{mark:x} oifname \"{}\" snat ip to {}\n",
        link.dev.as_deref()?,
        link.addr.as_deref()?
    ))
}

fn ruleset(port: u16, direct: Option<&Link>, openvpn: Option<&Link>, dns_port: Option<u16>) -> String {
    let mut snat = String::new();
    if let Some(line) = direct.and_then(|l| snat_line(0x1a0e03, l)) {
        snat.push_str(&line);
    }
    if let Some(line) = openvpn.and_then(|l| snat_line(0x1a0e02, l)) {
        snat.push_str(&line);
    }

    let dns_rules = match dns_port {
        Some(p) => format!(
            r#"    socket cgroupv2 level 2 "system.slice/laned.service" return
    socket cgroupv2 level 2 "system.slice/systemd-resolved.service" return
    socket cgroupv2 level 2 "lane.slice/lane-infra" return
    meta l4proto {{ tcp, udp }} th dport 53 redirect to :{p}
"#
        ),
        None => String::new(),
    };

    format!(
        r#"table inet lane {{
  set openvpn_domains {{ type ipv4_addr; flags timeout; }}
  set direct_domains {{ type ipv4_addr; flags timeout; }}
  set v2ray_domains {{ type ipv4_addr; flags timeout; }}

  chain out_mark {{
    type route hook output priority mangle; policy accept;
    socket cgroupv2 level 2 "{CG_DIRECT}" meta nfproto ipv4 meta mark set 0x1a0e03
    socket cgroupv2 level 2 "{CG_OPENVPN}" meta nfproto ipv4 meta mark set 0x1a0e02
    ip daddr @openvpn_domains meta mark set 0x1a0e02
    ip daddr @direct_domains meta mark set 0x1a0e03
  }}
  chain out_redirect {{
    type nat hook output priority dstnat; policy accept;
{dns_rules}    ip daddr @v2ray_domains meta nfproto ipv4 meta l4proto tcp ip daddr != 127.0.0.0/8 redirect to :{port}
    socket cgroupv2 level 2 "{CG_V2RAY}" meta nfproto ipv4 meta l4proto tcp ip daddr != 127.0.0.0/8 ip daddr != @direct_domains ip daddr != @openvpn_domains redirect to :{port}
  }}
  chain out_snat {{
    type nat hook postrouting priority srcnat; policy accept;
{snat}  }}
  chain out_filter {{
    type filter hook output priority filter; policy accept;
    socket cgroupv2 level 2 "{CG_DIRECT}" meta nfproto ipv6 drop
    socket cgroupv2 level 2 "{CG_OPENVPN}" meta nfproto ipv6 drop
  }}
}}
"#
    )
}

pub fn table_exists() -> bool {
    util::try_run("nft", &["list", "table", "inet", "lane"])
}

pub fn apply(
    run_dir: &str,
    port: u16,
    direct: Option<&Link>,
    openvpn: Option<&Link>,
    dns_port: Option<u16>,
) -> Result<()> {
    fs::create_dir_all(run_dir).with_context(|| format!("creating {run_dir}"))?;
    let path = Path::new(run_dir).join("lane.nft");
    let mut script = String::new();
    if table_exists() {
        script.push_str("delete table inet lane\n");
    }
    script.push_str(&ruleset(port, direct, openvpn, dns_port));
    fs::write(&path, script).with_context(|| format!("writing {}", path.display()))?;
    let out = util::run("nft", &["-f", path.to_str().unwrap_or_default()])?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("nft apply failed: {}", err.trim());
    }
    Ok(())
}

pub fn cleanup() {
    let _ = util::try_run("nft", &["delete", "table", "inet", "lane"]);
}

pub fn table_name() -> &'static str {
    TABLE
}
