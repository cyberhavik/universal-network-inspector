use crate::ownership::{self, Owner};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    process::Command,
};

pub type Rows = Vec<Value>;

pub fn run(tool: &str, args: &[&str]) -> Result<String> {
    let result = Command::new("timeout")
        .args(["-k", "1", "3", tool])
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", "/nonexistent")
        .output()
        .context("Install coreutils for the timeout command")?;
    if !result.status.success() {
        let err = String::from_utf8_lossy(&result.stderr);
        let reason = match result.status.code() {
            Some(124 | 137) => "collector timed out",
            Some(127) => "tool not installed",
            _ => err
                .lines()
                .find(|s| !s.is_empty())
                .unwrap_or("collector failed"),
        };
        bail!("{tool}: {}", reason.chars().take(250).collect::<String>());
    }
    Ok(String::from_utf8_lossy(&result.stdout).into_owned())
}

pub fn string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "—".into(),
        other => other.to_string(),
    }
}

pub fn interfaces() -> Result<Rows> {
    let source: Rows = serde_json::from_str(&run("ip", &["-j", "-s", "-d", "addr"])?)?;
    let mut rows = vec![];
    for link in source {
        let name = string(&link["ifname"]);
        let path = std::path::Path::new("/sys/class/net").join(&name);
        let driver = fs::read_link(path.join("device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()));
        let kind = link["linkinfo"]["info_kind"].as_str().unwrap_or_else(|| {
            if path.join("wireless").exists() {
                "wifi"
            } else {
                link["link_type"].as_str().unwrap_or("unknown")
            }
        });
        let addresses = link["addr_info"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|a| format!("{}/{}", string(&a["local"]), a["prefixlen"]))
            .collect::<Vec<_>>();
        rows.push(json!({"Interface":name, "State":link["operstate"], "Type":kind,
            "Addresses":addresses.join(", "), "MTU":link["mtu"], "MAC":string(&link["address"]),
            "Driver":driver.as_deref().unwrap_or("—"), "Bridge":string(&link["master"]),
            "RX bytes":link["stats64"]["rx"]["bytes"], "TX bytes":link["stats64"]["tx"]["bytes"],
            "RX drops":link["stats64"]["rx"]["dropped"], "TX drops":link["stats64"]["tx"]["dropped"]}));
    }
    Ok(rows)
}

pub fn routes() -> Result<Rows> {
    let mut rows = vec![];
    for (flag, family) in [("-4", "IPv4"), ("-6", "IPv6")] {
        let routes: Rows =
            serde_json::from_str(&run("ip", &["-j", flag, "route", "show", "table", "all"])?)?;
        for r in routes {
            rows.push(json!({"Family":family,"Destination":r["dst"],"Gateway":string(&r["gateway"]),
                "Interface":string(&r["dev"]),"Metric":string(&r["metric"]),
                "Table":if r["table"].is_null() {"main".to_owned()} else {string(&r["table"])},"Type":r["type"].as_str().unwrap_or("unicast"),
                "Source":string(&r["prefsrc"]), "Protocol":string(&r["protocol"]),"Next hops":string(&r["nexthops"])}));
        }
    }
    Ok(rows)
}

// A socket can be inherited by several processes. Keep all visible owners.
type Owners = HashMap<String, BTreeMap<u32, Arc<Owner>>>;
fn owners() -> Result<Owners> {
    let users = ownership::accounts();
    let mut map = HashMap::new();
    for proc in fs::read_dir("/proc")?.flatten() {
        let Ok(pid) = proc.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(proc.path().join("fd")) else {
            continue;
        };
        let mut comm = None;
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let name = target.to_string_lossy();
            if let Some(inode) = name
                .strip_prefix("socket:[")
                .and_then(|v| v.strip_suffix(']'))
            {
                let process =
                    comm.get_or_insert_with(|| Arc::new(Owner::read(&proc.path(), &users)));
                map.entry(inode.to_owned())
                    .or_insert_with(BTreeMap::new)
                    .insert(pid, process.clone());
            }
        }
    }
    Ok(map)
}

fn endpoint(raw: &str) -> Result<SocketAddr> {
    let (addr, port) = raw.split_once(':').context("missing port")?;
    let mut bytes = Vec::new();
    for word in addr.as_bytes().chunks(8) {
        bytes.extend(u32::from_str_radix(std::str::from_utf8(word)?, 16)?.to_ne_bytes());
    }
    let ip = match bytes.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap()),
        16 => IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap()),
        _ => bail!("invalid address"),
    };
    Ok(SocketAddr::new(ip, u16::from_str_radix(port, 16)?))
}

fn scope(ip: IpAddr) -> &'static str {
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        "Loopback"
    } else if ip.is_unspecified() {
        "Wildcard"
    } else {
        "Specific"
    }
}

pub fn sockets(unix: bool) -> Result<Rows> {
    let owners = owners()?;
    let names = container_names(&owners);
    let links = if unix {
        vec![]
    } else {
        interfaces().unwrap_or_default()
    };
    let ns = fs::read_link("/proc/self/ns/net")?.display().to_string();
    read_table(unix, &owners, &names, &links, &ns, "self", false)
}

fn container_names(owners: &Owners) -> HashMap<String, String> {
    if owners
        .values()
        .any(|group| group.values().any(|o| o.docker()))
    {
        ownership::docker_names()
    } else {
        HashMap::new()
    }
}

// Read namespace tables through procfs. Never enter a container or execute its code.
pub fn workloads() -> Result<Rows> {
    let owners = owners()?;
    let names = container_names(&owners);
    let mut namespaces = BTreeMap::new();
    let mut seen = std::collections::HashSet::new();
    for group in owners.values() {
        for (pid, owner) in group {
            if owner.in_container() && seen.insert(*pid) {
                let Ok(link) = fs::read_link(format!("/proc/{pid}/ns/net")) else {
                    continue;
                };
                namespaces
                    .entry(link.display().to_string())
                    .or_insert(pid.to_string());
            }
        }
    }
    let mut rows = vec![];
    for (ns, pid) in namespaces {
        let batch = read_table(false, &owners, &names, &[], &ns, &pid, true)?;
        if fs::read_link(format!("/proc/{pid}/ns/net")).is_ok_and(|v| v.to_string_lossy() == ns) {
            rows.extend(batch);
        }
    }
    Ok(rows)
}

fn read_table(
    unix: bool,
    owners: &Owners,
    names: &HashMap<String, String>,
    links: &[Value],
    ns: &str,
    pid_path: &str,
    containers_only: bool,
) -> Result<Rows> {
    let mut rows = vec![];
    let files: &[&str] = if unix {
        &["unix"]
    } else {
        &["tcp", "tcp6", "udp", "udp6"]
    };
    for file in files {
        let raw = match fs::read(format!("/proc/{pid_path}/net/{file}")) {
            Err(e) if e.kind() == ErrorKind::NotFound && file.ends_with('6') => continue,
            data => data?,
        };
        for line in String::from_utf8_lossy(&raw).lines().skip(1) {
            let f: Vec<_> = line.split_whitespace().collect();
            let inode = *f
                .get(if unix { 6 } else { 9 })
                .context("invalid socket row")?;
            if containers_only
                && !owners
                    .get(inode)
                    .is_some_and(|g| g.values().any(|o| o.in_container()))
            {
                continue;
            }
            let mut process = "Unknown".into();
            let mut pid = "—".into();
            if let Some(group) = owners.get(inode) {
                process = group
                    .values()
                    .map(|o| o.name.clone())
                    .collect::<Vec<_>>()
                    .join(", ");
                pid = group
                    .keys()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
            }
            if unix {
                let kind = match f[4] {
                    "0001" => "STREAM",
                    "0002" => "DGRAM",
                    "0005" => "SEQPACKET",
                    v => v,
                };
                let path = if f.len() > 7 {
                    let mut rest = line;
                    for _ in 0..7 {
                        rest = rest
                            .trim_start()
                            .split_once(char::is_whitespace)
                            .map(|(_, tail)| tail)
                            .unwrap_or("");
                    }
                    rest.trim_start().to_owned()
                } else {
                    "Unnamed".into()
                };
                let mut row = json!({"Process":process,"PID":pid,"Type":kind,"Path":path,"Inode":inode,"Namespace":ns});
                ownership::annotate(&mut row, owners.get(inode), names);
                rows.push(row);
                continue;
            }
            let local = endpoint(f[1])?;
            let peer = endpoint(f[2])?;
            let tcp = file.starts_with("tcp");
            let state = if tcp {
                [
                    "UNKNOWN",
                    "ESTABLISHED",
                    "SYN_SENT",
                    "SYN_RECV",
                    "FIN_WAIT1",
                    "FIN_WAIT2",
                    "TIME_WAIT",
                    "CLOSE",
                    "CLOSE_WAIT",
                    "LAST_ACK",
                    "LISTEN",
                    "CLOSING",
                    "NEW_SYN_RECV",
                ]
                .get(usize::from_str_radix(f[3], 16)?)
                .copied()
                .unwrap_or("UNKNOWN")
            } else if peer.port() == 0 {
                "BOUND"
            } else {
                "CONNECTED"
            };
            let ip = local.ip().to_canonical().to_string();
            let matching = links
                .iter()
                .filter(|l| {
                    string(&l["Addresses"])
                        .split(", ")
                        .any(|a| a.split('/').next() == Some(ip.as_str()))
                })
                .map(|l| string(&l["Interface"]))
                .collect::<Vec<_>>();
            let mut row = json!({"Process":process,"PID":pid,"Protocol":if tcp {"TCP"} else {"UDP"},
                "Local":local.to_string(),"Remote":if peer.port()==0 {"—".into()} else {peer.to_string()},
                "State":state, "Scope":scope(local.ip()),"Interface":if matching.is_empty() {"—".into()} else {matching.join(", ")},
                "Family":if local.is_ipv4() {"IPv4"} else {"IPv6"},"Port":local.port(),
                "UID":f[7],"Inode":inode,"Namespace":ns});
            ownership::annotate(&mut row, owners.get(inode), names);
            rows.push(row);
        }
    }
    if !unix {
        ownership::remember(&mut rows)
    }
    Ok(rows)
}

pub fn dns() -> Result<Rows> {
    let conf = fs::read_to_string("/etc/resolv.conf")?;
    let mut rows = vec![];
    for line in conf.lines() {
        let mut words = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .split_whitespace();
        if let Some(key) = words.next() {
            rows.push(json!({"Directive":key,"Value":words.collect::<Vec<_>>().join(" "),"Source":"/etc/resolv.conf"}));
        }
    }
    Ok(rows)
}

pub fn vpn() -> Result<Rows> {
    let mut rows = vec![];
    for line in run(
        "nmcli",
        &[
            "-t",
            "-e",
            "no",
            "-f",
            "TYPE,DEVICE,NAME",
            "connection",
            "show",
            "--active",
        ],
    )?
    .lines()
    {
        let f: Vec<_> = line.splitn(3, ':').collect();
        if f.len() == 3 && matches!(f[0], "vpn" | "wireguard" | "tun" | "ip-tunnel") {
            rows.push(json!({"Profile":f[2],"Type":f[0],"Device":f[1],"State":"ACTIVE"}));
        }
    }
    Ok(rows)
}

pub fn docker() -> Result<Rows> {
    let host = "unix:///run/docker.sock";
    let ids = run("docker", &["--host", host, "network", "ls", "-q"])?;
    if ids.trim().is_empty() {
        return Ok(vec![]);
    }
    let mut args = vec!["--host", host, "network", "inspect"];
    args.extend(ids.split_whitespace());
    let networks: Rows = serde_json::from_str(&run("docker", &args)?)?;
    let mut rows = vec![];
    for n in networks {
        let members = n["Containers"]
            .as_object()
            .into_iter()
            .flat_map(|c| c.values())
            .map(|c| format!("{} {}", string(&c["Name"]), string(&c["IPv4Address"])))
            .collect::<Vec<_>>();
        let ips = n["IPAM"]["Config"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| string(&c["Subnet"]))
            .collect::<Vec<_>>();
        let bridge = n["Options"]["com.docker.network.bridge.name"]
            .as_str()
            .map(String::from)
            .or_else(|| {
                (n["Driver"] == "bridge").then(|| {
                    format!(
                        "br-{}",
                        string(&n["Id"]).chars().take(12).collect::<String>()
                    )
                })
            });
        rows.push(
            json!({"Network":n["Name"],"Driver":n["Driver"],"Scope":n["Scope"],
            "Subnet":ips.join(", "),"Containers":members.join(", "),"Internal":n["Internal"],
            "Bridge name":bridge.unwrap_or_else(||"—".into())}),
        );
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(target_endian = "little")]
    fn proc_addresses() {
        assert_eq!(
            endpoint("0100007F:01BB").unwrap().to_string(),
            "127.0.0.1:443"
        );
        assert_eq!(
            endpoint("00000000000000000000000001000000:0035")
                .unwrap()
                .to_string(),
            "[::1]:53"
        );
    }
    #[test]
    fn scopes() {
        for ip in ["::1", "127.3.0.2", "::ffff:127.0.0.1"] {
            assert_eq!(scope(ip.parse().unwrap()), "Loopback")
        }
        assert_eq!(scope("::".parse().unwrap()), "Wildcard");
        assert_eq!(scope("10.0.0.1".parse().unwrap()), "Specific");
    }
}

pub fn namespaces() -> Result<Rows> {
    let data: Value = serde_json::from_str(&run(
        "lsns",
        &["-t", "net", "-J", "-o", "NS,NPROCS,PID,USER"],
    )?)?;
    Ok(data["namespaces"]
        .as_array()
        .context("missing namespaces")?
        .iter()
        .map(|v| {
            json!({"Namespace":format!("net:[{}]",v["ns"]),"Visible processes":v["nprocs"],
               "Example PID":v["pid"],"User":v["user"]})
        })
        .collect())
}

pub fn firewall() -> Rows {
    let mut rows = vec![];
    for (tool, args) in [
        ("nft", &["-a", "list", "ruleset"][..]),
        ("iptables-save", &[]),
        ("ip6tables-save", &[]),
        ("iptables-legacy-save", &[]),
        ("ip6tables-legacy-save", &[]),
        ("firewall-cmd", &["--list-all-zones"]),
        ("firewall-cmd", &["--list-all-policies"]),
        ("firewall-cmd", &["--direct", "--get-all-rules"]),
        ("firewall-cmd", &["--permanent", "--list-all-zones"]),
        ("firewall-cmd", &["--permanent", "--list-all-policies"]),
        (
            "firewall-cmd",
            &["--permanent", "--direct", "--get-all-rules"],
        ),
        ("ufw", &["status", "verbose"]),
    ] {
        let backend = if tool == "firewall-cmd" {
            let scope = if args.contains(&"--permanent") {
                "saved"
            } else {
                "live"
            };
            let kind = if args.contains(&"--direct") {
                "direct"
            } else if args.contains(&"--list-all-policies") {
                "policies"
            } else {
                "zones"
            };
            format!("firewalld {scope} {kind}")
        } else {
            tool.to_owned()
        };
        match run(tool,args) {
            Ok(text) if !text.trim().is_empty() => {
                for (i,line) in text.lines().enumerate() {
                    rows.push(json!({"Backend":backend,"State":"Observed","Line":i+1,"Rule or output":line}));
                }
            }
            Ok(_) => rows.push(json!({"Backend":backend,"State":"Empty","Line":0,"Rule or output":"No output"})),
            Err(e) => rows.push(json!({"Backend":backend,"State":"Unavailable","Line":0,"Rule or output":e.to_string()})),
        }
    }
    rows
}
