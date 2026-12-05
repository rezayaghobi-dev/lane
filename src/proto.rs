use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkStatus {
    pub up: bool,
    pub dev: Option<String>,
    pub addr: Option<String>,
    pub gateway: Option<String>,
    pub table: u16,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V2rayStatus {
    pub socks_up: bool,
    pub redirect_up: bool,
    pub socks: String,
    pub redirect: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaneCount {
    pub lane: String,
    pub procs: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub active: bool,
    pub idle: bool,
    pub direct: LinkStatus,
    pub openvpn: LinkStatus,
    pub v2ray: V2rayStatus,
    pub global_tun: Option<String>,
    pub dns_up: bool,
    pub dns_addr: String,
    pub domain_rules: usize,
    pub lanes: Vec<LaneCount>,
    pub warnings: Vec<String>,
    pub rules: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcRow {
    pub pid: u32,
    pub name: String,
    pub lane: String,
    pub tcp: usize,
    pub udp: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    Ps,
    Set { target: String, lane: String },
    Adopt { lane: String },
    Reset,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    Status { status: Status },
    Ps { procs: Vec<ProcRow> },
    Ok { message: String, moved: Option<usize> },
    Err { error: String },
}
