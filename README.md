# lane

Per-application network routing for Linux Mint. Keeps v2rayN (xray) and
OpenVPN connected at the same time and lets each application choose its path.

`lane` does not implement a tunnel and does not edit v2rayN or OpenVPN
configs. It only adds policy above what is already running:

| lane | mechanism | routing |
|---|---|---|
| `direct` | nft mark `0x1a0e03` | table 300, default via the physical gateway |
| `openvpn` | nft mark `0x1a0e02` | table 200, default via `tun0` |
| `v2ray` | nft NAT redirect to a lane-owned xray `dokodemo-door` | that xray forwards to v2rayN's SOCKS `127.0.0.1:10808` |

Processes are placed in root-level cgroups:

```
/sys/fs/cgroup/lane.slice/lane-v2ray
/sys/fs/cgroup/lane.slice/lane-openvpn
/sys/fs/cgroup/lane.slice/lane-direct
```

nftables matches `socket cgroupv2 level 2 "lane.slice/lane-..."`. The kernel
associates a socket with its cgroup **when the socket is created**. Moving an
already-running process therefore only affects **new** connections; existing
connections keep their old path. Restart the app to move all of it.

Unassigned traffic is left alone. On this machine v2rayN's TUN mode stays the
global default, so lane only overrides applications you explicitly assign.

Domain rules (optional) can override the lane for destinations resolved through
the lane DNS layer; see below.

## Install

```sh
sudo ./install.sh
```

The optional GTK panel is built when `libgtk-3-dev` (GTK 3) is present; it is
skipped otherwise.

Then open a new login (the installer adds you to the `lane` group), or test in
the current shell with `sg lane -c 'lane status'`.

Config: `/etc/lane/config.toml` (root-owned). Runtime: `/run/lane/`.

## Use

```sh
lane status
lane ps
lane set chrome v2ray
lane set 12345 direct
lane run openvpn -- curl -4 -s https://api.ipify.org
lane reset
```

## Panel

`lane-panel` is a small GTK window over the same daemon socket: links and
warnings at the top, a process list (PID, name, lane, TCP/UDP sockets) below,
and buttons to move the selected process to `v2ray`, `openvpn` or `direct`.
It refreshes every 3 seconds, and `Reset` removes the lane rules after a
confirmation. Start it from the application menu or with `lane-panel`.

Build it directly with `cargo build --release --features panel`; it talks to
`/run/lane/laned.sock` (or `$LANE_SOCKET`) and needs membership in the `lane`
group, like the CLI. Remember that moving a process only affects new sockets.

`lane reset` removes the nft table, ip rules, route tables and the lane xray,
parks lane processes in an inert cgroup, and leaves the daemon idle. The next
`lane set`/`lane run` re-arms it. `lane reset` does **not** touch v2rayN's TUN
or any OpenVPN config. The DNS listener stays bound while the daemon runs, but
with the nft redirect removed while idle it receives no traffic.

## Domain rules and DNS

Optional. Add rules and a DNS layer to `/etc/lane/config.toml`:

```toml
[[domain_rules]]
pattern = "*.nadindev.ir"
lane = "openvpn"

[[domain_rules]]
pattern = "*.rezayaghobi.ir"
lane = "direct"

[dns]
enabled = true
listen = "127.0.0.1:15353"
upstream = "127.0.0.53:53"
openvpn_upstream = "10.11.12.1:53"
direct_upstream = "10.1.1.1:53"
```

The daemon starts a small DNS proxy. nft redirects local UDP and TCP port 53 to
it (except laned, systemd-resolved and lane-infra), so applications keep using
their normal resolver. For each query the proxy:

1. matches the first `domain_rules` entry; `*.example.com` matches both
   `example.com` and every subdomain;
2. forwards through that lane's upstream (`openvpn_upstream` /
   `direct_upstream`, otherwise `upstream`);
3. adds the returned IPv4 addresses to `openvpn_domains`, `direct_domains` or
   `v2ray_domains`, with the answer TTL clamped to 30s-1h.

The nft rules read those sets **after** the cgroup rules, so a domain rule wins
over the application's lane. For example, a `v2ray` app that connects to
`nadindev.ir` uses OpenVPN for that destination. Addresses expire with the TTL,
so short-lived DNS answers are refreshed automatically.

Limits: only IPv4/A records are tracked. Apps using DoH/DoT, proxy DNS, cached
answers, or hardcoded IPs bypass the domain layer. Domain rules affect new
connections; existing connections keep their path.

## Safety

- Route tables 200/300 always contain an `unreachable default` fallback, so a
  dead tunnel cannot fall through to another path.
- `lane` owns only `table inet lane`, ip rules at pref 100/101, and tables
  200/300. It never edits `main`.
- On startup the daemon removes stale lane artifacts before applying anything.
  On SIGTERM it removes them again.
- The daemon is root, but the lane xray runs as the configured user and the
  Unix socket is `root:lane 0660`.

## Current limitations (v1)

- IPv4 only. Direct/OpenVPN lane IPv6 is dropped (fail closed) so apps fall
  back to IPv4; unassigned IPv6 follows the system default.
- v2ray lane handles TCP. UDP/QUIC follows the system default for now.
- Domain rules only see DNS answers that pass through the lane proxy: IPv4/A
  only, and DoH/DoT, cached answers and hardcoded IPs bypass them.
- `*.domain` matches the apex too; the first matching rule wins.
- v2ray lane inherits xray's own routing rules (v2rayN currently sends
  `nadindev.ir` direct inside xray).
- `lane set` does not restart the app; only new sockets move. Restart is a
  separate follow-up.

## Layout

```
src/config.rs     root-owned config
src/net.rs        interface/default-route discovery
src/route.rs      marks, ip rules, tables 200/300
src/nft.rs        table inet lane
src/cgroup.rs     lane.slice cgroups
src/xray.rs       lane-owned dokodemo-door redirector
src/dns.rs        lane DNS proxy and domain-rule match
src/daemon.rs     laned: arm/reset/reconcile/socket
src/bin/lane.rs   CLI
src/bin/lane-panel.rs  GTK panel (feature `panel`)
desktop/lane-panel.desktop  application launcher
```
