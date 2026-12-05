use lane::proto::{LinkStatus, Request, Response, Status};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

fn socket_path() -> String {
    std::env::var("LANE_SOCKET").unwrap_or_else(|_| "/run/lane/laned.sock".to_string())
}

fn request(req: &Request) -> Result<Response, String> {
    let path = socket_path();
    let mut stream = UnixStream::connect(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => format!(
            "laned is not running (no socket at {path}); start it with: sudo systemctl start laned"
        ),
        std::io::ErrorKind::PermissionDenied => {
            format!("permission denied on {path}; add your user to the 'lane' group and re-login")
        }
        _ => format!("connecting to {path}: {e}"),
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
    stream
        .write_all(format!("{line}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut out = String::new();
    reader.read_line(&mut out).map_err(|e| e.to_string())?;
    serde_json::from_str(out.trim()).map_err(|e| format!("bad response from laned: {e}"))
}

fn fail(msg: String) -> ! {
    eprintln!("lane: {msg}");
    std::process::exit(1);
}

fn print_link(name: &str, l: &LinkStatus) {
    let state = if l.up { "up" } else { "down" };
    let dev = l.dev.as_deref().unwrap_or("-");
    let addr = l.addr.as_deref().unwrap_or("-");
    let gw = l.gateway.as_deref().unwrap_or("-");
    println!(
        "{:<8} {:<5} {:<7} {:<20} gw {:<15} table {}",
        name, state, dev, addr, gw, l.table
    );
    if !l.up {
        println!("         {}", l.detail);
    }
}

fn print_status(s: &Status) {
    let state = if s.idle {
        "idle"
    } else if s.active {
        "active"
    } else {
        "not armed"
    };
    println!("lane: {state}");
    print_link("openvpn", &s.openvpn);
    print_link("direct", &s.direct);
    println!(
        "{:<8} {:<5} socks {} ({})  redirect {} ({})",
        "v2ray",
        if s.v2ray.socks_up && s.v2ray.redirect_up {
            "up"
        } else {
            "down"
        },
        s.v2ray.socks,
        if s.v2ray.socks_up { "ok" } else { "down" },
        s.v2ray.redirect,
        if s.v2ray.redirect_up { "ok" } else { "down" }
    );
    if let Some(tun) = &s.global_tun {
        println!("global   {tun}; unassigned traffic is unchanged");
    }
    if s.domain_rules > 0 {
        println!(
            "dns      {} ({}), {} domain rule(s)",
            s.dns_addr,
            if s.dns_up { "up" } else { "down" },
            s.domain_rules
        );
    }
    let lanes = s
        .lanes
        .iter()
        .map(|l| format!("{}={}", l.lane, l.procs))
        .collect::<Vec<_>>()
        .join("  ");
    println!("lanes    {lanes}");
    println!("rules    {}", s.rules);
    for w in &s.warnings {
        println!("warning  {w}");
    }
}

fn print_ps(procs: &[lane::proto::ProcRow]) {
    if procs.is_empty() {
        println!("no processes with network sockets");
        return;
    }
    println!("{:<7} {:<20} {:<10} {:>4} {:>4}", "PID", "NAME", "LANE", "TCP", "UDP");
    for p in procs {
        println!(
            "{:<7} {:<20} {:<10} {:>4} {:>4}",
            p.pid, p.name, p.lane, p.tcp, p.udp
        );
    }
}

fn usage() -> ! {
    eprintln!(
        "lane - per-application network routing

usage:
  lane status
  lane ps
  lane set <app|pid> <v2ray|openvpn|direct>
  lane run <v2ray|openvpn|direct> -- <command> [args...]
  lane reset

The daemon must be running (systemctl start laned). lane reset leaves it idle;
the next set/run re-arms it."
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    match cmd {
        "status" => match request(&Request::Status) {
            Ok(Response::Status { status }) => print_status(&status),
            Ok(Response::Err { error }) => fail(error),
            Ok(_) => fail("unexpected response".into()),
            Err(e) => fail(e),
        },
        "ps" => match request(&Request::Ps) {
            Ok(Response::Ps { procs }) => print_ps(&procs),
            Ok(Response::Err { error }) => fail(error),
            Ok(_) => fail("unexpected response".into()),
            Err(e) => fail(e),
        },
        "set" => {
            if args.len() != 3 {
                usage();
            }
            let req = Request::Set {
                target: args[1].clone(),
                lane: args[2].clone(),
            };
            match request(&req) {
                Ok(Response::Ok { message, .. }) => println!("{message}"),
                Ok(Response::Err { error }) => fail(error),
                Ok(_) => fail("unexpected response".into()),
                Err(e) => fail(e),
            }
        }
        "run" => {
            if args.len() < 4 {
                usage();
            }
            let lane = &args[1];
            let sep = args.iter().position(|a| a == "--");
            let sep = match sep {
                Some(i) if i > 1 => i,
                _ => usage(),
            };
            let command = &args[sep + 1..];
            if command.is_empty() {
                usage();
            }
            match request(&Request::Adopt {
                lane: lane.clone(),
            }) {
                Ok(Response::Ok { .. }) => {}
                Ok(Response::Err { error }) => fail(error),
                Ok(_) => fail("unexpected response".into()),
                Err(e) => fail(e),
            }
            let err = Command::new(&command[0]).args(&command[1..]).exec();
            fail(format!("exec {}: {err}", command[0]));
        }
        "reset" => match request(&Request::Reset) {
            Ok(Response::Ok { message, .. }) => println!("{message}"),
            Ok(Response::Err { error }) => fail(error),
            Ok(_) => fail("unexpected response".into()),
            Err(e) => fail(e),
        },
        "-h" | "--help" | "help" => usage(),
        _ => usage(),
    }
}
