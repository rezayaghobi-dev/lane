use crate::net::{ipv4_network, Discovery, Link};
use crate::util;
use anyhow::Result;

pub const TABLE_OPENVPN: u16 = 200;
pub const TABLE_DIRECT: u16 = 300;

pub const MARK_OPENVPN: u32 = 0x1a0e02;
pub const MARK_DIRECT: u32 = 0x1a0e03;

pub const PREF_OPENVPN: u32 = 101;
pub const PREF_DIRECT: u32 = 100;

const REAL_METRIC: u32 = 100;
const FAIL_METRIC: u32 = 1000;

fn table_str(table: u16) -> String {
    table.to_string()
}

fn ensure_unreachable(table: u16) -> Result<()> {
    util::check(
        "ip",
        &[
            "-4",
            "route",
            "replace",
            "unreachable",
            "default",
            "metric",
            &FAIL_METRIC.to_string(),
            "table",
            &table_str(table),
        ],
    )
}

fn ensure_rule(pref: u32, mark: u32, table: u16) -> Result<()> {
    let rules = util::stdout("ip", &["-4", "rule"]).unwrap_or_default();
    let needle = format!("fwmark 0x{mark:x} lookup {table}");
    if rules.contains(&needle) {
        return Ok(());
    }
    util::check(
        "ip",
        &[
            "-4",
            "rule",
            "add",
            "pref",
            &pref.to_string(),
            "fwmark",
            &format!("0x{mark:x}"),
            "lookup",
            &table_str(table),
        ],
    )
}

fn remove_real_default(table: u16) {
    let _ = util::try_run(
        "ip",
        &[
            "-4",
            "route",
            "del",
            "default",
            "metric",
            &REAL_METRIC.to_string(),
            "table",
            &table_str(table),
        ],
    );
}

fn apply_direct(link: &Link) -> Result<()> {
    if !link.ready() {
        remove_real_default(TABLE_DIRECT);
        return Ok(());
    }
    let dev = link.dev.as_deref().unwrap_or_default();
    let addr = link.addr.as_deref().unwrap_or_default();
    let gateway = link.gateway.as_deref().unwrap_or_default();
    util::check(
        "ip",
        &[
            "-4",
            "route",
            "replace",
            "default",
            "via",
            gateway,
            "dev",
            dev,
            "src",
            addr,
            "metric",
            &REAL_METRIC.to_string(),
            "table",
            &table_str(TABLE_DIRECT),
        ],
    )?;
    if let (Some(prefix), Some(net)) = (link.prefix, ipv4_network(addr, link.prefix.unwrap_or(32))) {
        if prefix < 32 {
            util::check(
                "ip",
                &[
                    "-4",
                    "route",
                    "replace",
                    &net,
                    "dev",
                    dev,
                    "src",
                    addr,
                    "table",
                    &table_str(TABLE_DIRECT),
                ],
            )?;
        }
    }
    Ok(())
}

fn apply_openvpn(link: &Link) -> Result<()> {
    if !link.ready() {
        remove_real_default(TABLE_OPENVPN);
        return Ok(());
    }
    let dev = link.dev.as_deref().unwrap_or_default();
    let addr = link.addr.as_deref().unwrap_or_default();
    let gateway = link.gateway.as_deref().unwrap_or_default();
    util::check(
        "ip",
        &[
            "-4",
            "route",
            "replace",
            "default",
            "via",
            gateway,
            "dev",
            dev,
            "src",
            addr,
            "metric",
            &REAL_METRIC.to_string(),
            "table",
            &table_str(TABLE_OPENVPN),
        ],
    )?;
    if let (Some(prefix), Some(net)) = (link.prefix, ipv4_network(addr, link.prefix.unwrap_or(32))) {
        if prefix < 32 {
            util::check(
                "ip",
                &[
                    "-4",
                    "route",
                    "replace",
                    &net,
                    "dev",
                    dev,
                    "table",
                    &table_str(TABLE_OPENVPN),
                ],
            )?;
        }
    }
    Ok(())
}

pub fn apply(discovery: &Discovery) -> Result<()> {
    // Fail closed first: an empty table must never fall through to main.
    ensure_unreachable(TABLE_DIRECT)?;
    ensure_unreachable(TABLE_OPENVPN)?;
    ensure_rule(PREF_DIRECT, MARK_DIRECT, TABLE_DIRECT)?;
    ensure_rule(PREF_OPENVPN, MARK_OPENVPN, TABLE_OPENVPN)?;
    apply_direct(&discovery.direct)?;
    apply_openvpn(&discovery.openvpn)?;
    Ok(())
}

pub fn cleanup() {
    for (pref, mark, table) in [
        (PREF_DIRECT, MARK_DIRECT, TABLE_DIRECT),
        (PREF_OPENVPN, MARK_OPENVPN, TABLE_OPENVPN),
    ] {
        let _ = util::try_run(
            "ip",
            &[
                "-4",
                "rule",
                "del",
                "pref",
                &pref.to_string(),
                "fwmark",
                &format!("0x{mark:x}"),
                "lookup",
                &table_str(table),
            ],
        );
        let _ = util::try_run(
            "ip",
            &["-4", "route", "flush", "table", &table_str(table)],
        );
    }
}
