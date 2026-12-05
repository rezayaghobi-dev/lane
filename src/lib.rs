pub mod cgroup;
pub mod config;
pub mod daemon;
pub mod dns;
pub mod net;
pub mod nft;
pub mod procfs;
pub mod proto;
pub mod route;
pub mod util;
pub mod xray;

pub const LANES: [&str; 3] = ["v2ray", "openvpn", "direct"];

pub fn is_lane(name: &str) -> bool {
    LANES.contains(&name)
}
