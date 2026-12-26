mod analysis;
mod desktop;
mod diagnostics;
mod html;
mod linux;
mod ownership;
mod server;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand, ValueEnum};
use diagnostics::*;
use linux::*;
use serde_json::json;
use std::{
    io::{self, IsTerminal, Write},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tabled::{builder::Builder, settings::Style};

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Table,
    Json,
    Html,
}

#[derive(Clone, Copy, ValueEnum)]
enum Target {
    Host,
    Docker,
}

#[derive(Parser)]
#[command(name = "uni", version, about = "Read-only Linux network inspection")]
struct Cli {
    #[command(subcommand)]
    command: Option<Action>,
    #[arg(long, global = true, value_enum, default_value = "table")]
    format: Format,
}

#[derive(Subcommand)]
enum Action {
    /// Print a compact server summary (default). No web listener is started.
    #[command(alias = "cli")]
    Terminal {
        #[arg(long)]
        live: bool,
        #[arg(long,default_value_t=3,value_parser=clap::value_parser!(u64).range(1..=3600))]
        interval: u64,
    },
    /// Print a private live dashboard URL and an SSH forwarding command.
    #[command(alias = "server", alias = "web")]
    Serve {
        /// Preferred loopback port. Linux chooses a free port by default or if busy.
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Fail if the requested port is busy instead of switching ports.
        #[arg(long, requires = "port")]
        strict_port: bool,
        /// SSH login or alias for the printed example. No SSH connection is made.
        #[arg(long, default_value = "user@server")]
        ssh_target: String,
    },
    Overview,
    Interfaces,
    Connections {
        #[arg(long)]
        live: bool,
        #[arg(long)]
        process: Option<String>,
        /// Match a systemd service or scope, container name or ID.
        #[arg(long)]
        service: Option<String>,
        /// Match an exact visible owner PID.
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        interface: Option<String>,
        #[arg(long)]
        destination: Option<std::net::IpAddr>,
    },
    Ports {
        /// Exclude loopback binds. Does not establish external reachability.
        #[arg(long)]
        external: bool,
    },
    Sockets,
    Routes,
    Dns {
        /// Explicitly request one DNS lookup using the configured resolver.
        #[arg(long)]
        lookup: Option<String>,
        #[arg(long,requires="lookup",value_parser=["A","AAAA","MX","NS","TXT","CNAME","SOA","SRV","PTR"])]
        record: Option<String>,
    },
    /// Read metadata from a local PCAP or PCAPNG file without opening a live interface.
    Capture {
        #[arg(long)]
        read: std::path::PathBuf,
        #[arg(long, default_value_t=500,value_parser=clap::value_parser!(u16).range(1..=5000))]
        limit: u16,
        #[arg(long)]
        source: Option<std::net::IpAddr>,
        #[arg(long)]
        destination: Option<std::net::IpAddr>,
    },
    Vpn,
    Firewall,
    Containers,
    /// TCP and UDP sockets held by visible container processes.
    Workloads,
    Namespaces,
    Topology,
    Diagnose {
        #[arg(long, value_enum, default_value = "host")]
        target: Target,
    },
    Security,
    Report,
    /// Launch one background dashboard and return the prompt.
    #[command(alias = "gui")]
    Start {
        /// Skip administrator authorization.
        #[arg(long)]
        limited: bool,
        /// Print the private URL instead of opening a browser.
        #[arg(long)]
        no_browser: bool,
    },
    /// Open the existing session in a browser.
    Open,
    /// Show the private session link.
    Url,
    /// Check whether the dashboard is running.
    Status,
    /// Shut down the current user's dashboard and collector.
    Stop,
    #[command(hide = true)]
    Background {
        #[arg(long)]
        elevated: bool,
    },
    #[command(hide = true)]
    Collector,
    Tui,
    #[command(hide = true)]
    Inet,
}

fn snapshot(action: &Action) -> Result<Rows> {
    Ok(match action {
        Action::Inet => sockets(false)?,
        Action::Overview => {
            let data = sockets(false)?;
            let links = interfaces()?;
            vec![
                json!({"Connections":data.iter().filter(|r|r["Remote"]!="—").count(),
                "Interfaces":links.len(),"TCP listeners":data.iter().filter(|r|r["State"]=="LISTEN").count(),
                "UDP binds":data.iter().filter(|r|r["State"]=="BOUND").count(),"Indicators":security(&data).len()}),
            ]
        }
        Action::Interfaces => interfaces()?,
        Action::Sockets => sockets(true)?,
        Action::Connections {
            process,
            service,
            pid,
            port,
            protocol,
            interface,
            destination,
            ..
        } => sockets(false)?
            .into_iter()
            .filter(|r| {
                let Ok(peer) = string(&r["Remote"]).parse::<std::net::SocketAddr>() else {
                    return false;
                };
                process.as_ref().is_none_or(|p| {
                    string(&r["Process"])
                        .to_lowercase()
                        .contains(&p.to_lowercase())
                }) && service.as_ref().is_none_or(|s| {
                    ["Service / scope", "Container"]
                        .iter()
                        .any(|k| string(&r[*k]).to_lowercase().contains(&s.to_lowercase()))
                }) && pid.is_none_or(|p| {
                    string(&r["PID"])
                        .split(", ")
                        .any(|x| x.parse::<u32>() == Ok(p))
                }) && port.is_none_or(|p| p == peer.port() || r["Port"] == p)
                    && protocol
                        .as_ref()
                        .is_none_or(|p| p.eq_ignore_ascii_case(&string(&r["Protocol"])))
                    && interface
                        .as_ref()
                        .is_none_or(|i| string(&r["Interface"]).split(", ").any(|v| v == i))
                    && destination.is_none_or(|ip| ip == peer.ip())
            })
            .collect(),
        Action::Ports { external } => sockets(false)?
            .into_iter()
            .filter(|r| listener(r) && (!external || r["Scope"] != "Loopback"))
            .collect(),
        Action::Routes => routes()?,
        Action::Dns { lookup: None, .. } => dns()?,
        Action::Dns {
            lookup: Some(name),
            record,
        } => analysis::lookup(name, record.as_deref().unwrap_or("A"))?,
        Action::Capture {
            read,
            limit,
            source,
            destination,
        } => analysis::capture(read, *limit, *source, *destination)?,
        Action::Vpn => vpn()?,
        Action::Firewall => firewall(),
        Action::Containers => docker()?,
        Action::Workloads => workloads()?,
        Action::Namespaces => namespaces()?,
        Action::Topology => topology()?,
        Action::Diagnose { target } => diagnose(matches!(target, Target::Docker)),
        Action::Security => security(&sockets(false)?),
        _ => bail!("not a snapshot command"),
    })
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn show(rows: &Rows) {
    let Some(first) = rows.first() else {
        println!("No records");
        return;
    };
    let keys = first
        .as_object()
        .unwrap()
        .keys()
        .filter(|k| {
            first.get("Attribution").is_none()
                || matches!(
                    k.as_str(),
                    "Process"
                        | "PID"
                        | "Protocol"
                        | "State"
                        | "Local"
                        | "Remote"
                        | "Service / scope"
                        | "Container"
                        | "Attribution"
                        | "Path"
                        | "Type"
                )
                || (*k == "Earlier owner" && rows.iter().any(|r| r["Attribution"] == "Prior match"))
        })
        .collect::<Vec<_>>();
    let mut table = Builder::default();
    table.push_record(keys.iter().copied());
    for row in rows {
        table.push_record(keys.iter().map(|k| clean(&string(&row[*k]))));
    }
    println!("{}", table.build().with(Style::modern()));
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| clean(s.trim()))
        .unwrap_or_else(|_| "Linux".into())
}

fn terminal(format: Format, live: bool, interval: u64) -> Result<()> {
    loop {
        let sockets = sockets(false)?;
        let established = sockets
            .iter()
            .filter(|r| r["State"] == "ESTABLISHED")
            .count();
        let tcp = sockets.iter().filter(|r| r["State"] == "LISTEN").count();
        let udp = sockets.iter().filter(|r| r["State"] == "BOUND").count();
        let wildcard = sockets
            .iter()
            .filter(|r| r["State"] == "LISTEN" && r["Scope"] == "Wildcard")
            .count();
        let checks = diagnose(false);
        let host = hostname();
        if matches!(format, Format::Json) {
            println!(
                "{}",
                json!({"host":host,"established_tcp":established,"tcp_listeners":tcp,"udp_binds":udp,
            "wildcard_tcp":wildcard,"checks":checks})
            );
        } else {
            if live && io::stdout().is_terminal() {
                print!("\x1b[2J\x1b[H")
            }
            println!("UNI  /  {host}  /  read only");
            println!("TCP connected  {established}     TCP listening  {tcp}     UDP bound  {udp}");
            println!("\nHost checks");
            for row in checks {
                println!(
                    "  {:<9} {:<23} {}",
                    string(&row["State"]),
                    string(&row["Check"]),
                    clean(&string(&row["Evidence"]))
                );
                if row["State"] != "Observed" {
                    println!("            {}", clean(&string(&row["Next step"])))
                }
            }
            println!("\n{wildcard} TCP listeners bind to all addresses in their IP family.");
            println!("Firewall rules may restrict access. Run uni security for details.");
            println!("uni tui  ·  interactive menu       uni serve  ·  browser dashboard");
            if live {
                println!("Refresh every {interval}s  ·  Ctrl+C to stop")
            }
        }
        if !live {
            return Ok(());
        }
        thread::sleep(Duration::from_secs(interval));
    }
}

fn report(format: Format) {
    let mut result = json!({"schema":1,"started_unix":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        "scope":"Current network namespace, visible owners only","sections":{}});
    for (name, action) in [
        ("interfaces", Action::Interfaces),
        ("routes", Action::Routes),
        ("inet", Action::Inet),
        ("workloads", Action::Workloads),
        ("unix", Action::Sockets),
        (
            "dns",
            Action::Dns {
                lookup: None,
                record: None,
            },
        ),
        ("vpn", Action::Vpn),
        ("namespaces", Action::Namespaces),
        ("containers", Action::Containers),
        ("firewall", Action::Firewall),
        (
            "diagnostics",
            Action::Diagnose {
                target: Target::Host,
            },
        ),
    ] {
        if matches!(format, Format::Table) {
            println!("\n{name}")
        }
        match snapshot(&action) {
            Ok(rows) => {
                if matches!(format, Format::Table) {
                    show(&rows)
                }
                result["sections"][name] = json!({"data":rows});
                if name == "inet" {
                    let alerts = security(&rows);
                    if matches!(format, Format::Table) {
                        println!("\nIndicators");
                        show(&alerts)
                    }
                    result["sections"]["security"] = json!({"data":alerts});
                }
            }
            Err(e) => {
                if matches!(format, Format::Table) {
                    println!("{}", clean(&e.to_string()))
                }
                result["sections"][name] = json!({"error":e.to_string()});
            }
        }
    }
    if matches!(format, Format::Html) {
        html::render(&result)
    } else if matches!(format, Format::Json) {
        println!("{result}")
    }
}

fn tui() -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("TUI requires an interactive terminal")
    }
    let mut action = Action::Overview;
    loop {
        println!("\x1b[2J\x1b[HUNI   /   Local Linux    •    read only");
        match snapshot(&action) {
            Ok(rows) => show(&rows),
            Err(e) => println!("{}", clean(&e.to_string())),
        }
        print!("[o]verview  [i]nterfaces  [p]orts  [r]outes  [d]iagnose  [s]ecurity  [q]uit  Enter refresh > ");
        io::stdout().flush()?;
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            break;
        }
        action = match line.trim() {
            "o" => Action::Overview,
            "i" => Action::Interfaces,
            "p" => Action::Ports { external: false },
            "r" => Action::Routes,
            "d" => Action::Diagnose {
                target: Target::Host,
            },
            "s" => Action::Security,
            "q" => break,
            _ => continue,
        };
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let desktop_session = io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && std::env::var_os("SSH_CONNECTION").is_none()
        && (std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some());
    let command =
        cli.command
            .unwrap_or(if desktop_session && matches!(cli.format, Format::Table) {
                Action::Start {
                    limited: false,
                    no_browser: false,
                }
            } else {
                Action::Terminal {
                    live: false,
                    interval: 3,
                }
            });
    if matches!(cli.format, Format::Html) && !matches!(command, Action::Report) {
        bail!("Use uni report --format html for an offline dashboard")
    }
    match command {
        Action::Serve {
            port,
            strict_port,
            ssh_target,
        } => {
            if strict_port && port == 0 {
                bail!("--strict-port requires a nonzero --port")
            }
            server::serve(port, strict_port, &ssh_target, false, false)?
        }
        Action::Terminal { live, interval } => terminal(cli.format, live, interval)?,
        Action::Start {
            limited,
            no_browser,
        } => desktop::start(limited, no_browser)?,
        Action::Stop => desktop::manage("stop")?,
        Action::Status => desktop::manage("status")?,
        Action::Url => desktop::manage("url")?,
        Action::Open => desktop::open()?,
        Action::Collector => desktop::helper()?,
        Action::Background { elevated } => server::serve(0, false, "user@server", true, elevated)?,
        Action::Tui => tui()?,
        Action::Report => report(cli.format),
        ref action => {
            let live = matches!(action, Action::Connections { live: true, .. });
            loop {
                let rows = match snapshot(action) {
                    Ok(rows) => rows,
                    Err(e) if matches!(cli.format, Format::Json) => {
                        println!("{}", json!({"error":e.to_string()}));
                        std::process::exit(1);
                    }
                    Err(e) => bail!("{}", clean(&e.to_string())),
                };
                match cli.format {
                    Format::Html => unreachable!(),
                    Format::Json => println!("{}", json!(rows)),
                    Format::Table => {
                        if live && io::stdout().is_terminal() {
                            print!("\x1b[2J\x1b[H")
                        }
                        show(&rows);
                    }
                }
                if !live {
                    break;
                }
                thread::sleep(Duration::from_secs(3));
            }
        }
    }
    Ok(())
}
