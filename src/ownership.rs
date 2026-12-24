// Socket metadata comes from /proc, never from a port-number lookup.
use crate::linux::{run, string, Rows};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    path::Path,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Default)]
pub struct Owner {
    pub name: String,
    account: String,
    exe: String,
    parent: String,
    unit: String,
    container: String,
    cgroup: String,
    runtime: String,
}

fn workload(path: &str) -> (String, String, String) {
    let parts: Vec<_> = path.split('/').collect();
    let mut unit = String::new();
    let mut runtime = String::new();
    let mut container = String::new();
    for (i, part) in parts.iter().enumerate().rev() {
        let base = part.trim_end_matches(".scope");
        for (prefix, kind) in [
            ("docker-", "Docker"),
            ("libpod-", "Podman"),
            ("cri-containerd-", "containerd"),
            ("crio-", "CRI-O"),
        ] {
            let id = base.strip_prefix(prefix).or_else(|| {
                (i > 0 && parts[i - 1] == "docker" && kind == "Docker").then_some(base)
            });
            if let Some(id) =
                id.filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                runtime = kind.into();
                container = id.into();
                break;
            }
        }
        if !container.is_empty() {
            break;
        }
        if unit.is_empty() && (part.ends_with(".service") || part.ends_with(".scope")) {
            unit = part.to_string();
        }
    }
    (unit, runtime, container)
}

pub fn accounts() -> HashMap<String, String> {
    fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            Some((fields.nth(1)?.to_owned(), name.to_owned()))
        })
        .collect()
}

impl Owner {
    pub fn read(path: &Path, users: &HashMap<String, String>) -> Self {
        let read = |name: &str| fs::read_to_string(path.join(name)).unwrap_or_default();
        let status = read("status");
        let field = |key: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .unwrap_or("")
                .split_whitespace()
        };
        let uid = field("Uid:").nth(1).unwrap_or("");
        let account = users
            .get(uid)
            .map(|n| format!("{n} ({uid})"))
            .unwrap_or_else(|| uid.into());
        let parent = field("PPid:")
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|p| *p != 0)
            .map(|pid| {
                format!(
                    "{} ({pid})",
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .unwrap_or_else(|_| "Unknown".into())
                        .trim_end()
                )
            })
            .unwrap_or_default();
        let groups = read("cgroup");
        let cgroup = groups
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .or_else(|| {
                groups
                    .lines()
                    .filter_map(|l| l.splitn(3, ':').nth(2))
                    .max_by_key(|s| s.len())
            })
            .unwrap_or("")
            .to_string();
        let (unit, runtime, container) = workload(&cgroup);
        let name = read("comm").trim_end().to_owned();
        Self {
            name: if name.is_empty() {
                "Unknown".into()
            } else {
                name
            },
            account,
            exe: fs::read_link(path.join("exe"))
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            parent,
            unit,
            container,
            cgroup,
            runtime,
        }
    }
    pub fn in_container(&self) -> bool {
        !self.container.is_empty()
    }
    pub fn docker(&self) -> bool {
        self.runtime == "Docker"
    }
    pub fn fields(&self, names: &HashMap<String, String>) -> [String; 6] {
        let container = if self.container.is_empty() {
            String::new()
        } else {
            let name = if self.docker() {
                names.get(&self.container).map(String::as_str).unwrap_or("")
            } else {
                ""
            };
            format!("{} {} [{}]", self.runtime, name, &self.container[..12])
        };
        [
            self.unit.clone(),
            container,
            self.account.clone(),
            self.parent.clone(),
            self.exe.clone(),
            self.cgroup.clone(),
        ]
    }
}

pub fn docker_names() -> HashMap<String, String> {
    run(
        "docker",
        &[
            "--host",
            "unix:///run/docker.sock",
            "ps",
            "--no-trunc",
            "--format",
            "{{.ID}}\t{{.Names}}\t{{.Label \"com.docker.compose.service\"}}",
        ],
    )
    .unwrap_or_default()
    .lines()
    .filter_map(|l| {
        let mut parts = l.split('\t');
        let id = parts.next()?;
        let name = parts.next()?;
        let label = parts.next().unwrap_or("");
        Some((
            id.into(),
            if label.is_empty() {
                name.into()
            } else {
                format!("{name} · Compose {label}")
            },
        ))
    })
    .collect()
}

pub const FIELDS: [&str; 6] = [
    "Service / scope",
    "Container",
    "Account",
    "Parent",
    "Executable",
    "Cgroup",
];
pub fn annotate(
    row: &mut Value,
    owners: Option<&std::collections::BTreeMap<u32, std::sync::Arc<Owner>>>,
    names: &HashMap<String, String>,
) {
    let list = owners
        .into_iter()
        .flat_map(|g| g.iter())
        .collect::<Vec<_>>();
    let fields = list
        .iter()
        .map(|(_, o)| o.fields(names))
        .collect::<Vec<_>>();
    for (i, key) in FIELDS.iter().enumerate() {
        let mut entries = Vec::new();
        for (index, vals) in fields.iter().enumerate() {
            if vals[i].is_empty() {
                continue;
            }
            entries.push(if list.len() > 1 {
                format!("{}: {}", list[index].0, vals[i])
            } else {
                vals[i].clone()
            });
        }
        row[*key] = json!(if entries.is_empty() {
            "—".to_owned()
        } else {
            entries.join(" · ")
        });
    }
    row["Attribution"] = json!(if !list.is_empty() {
        "Live"
    } else if row["State"] == "TIME_WAIT" {
        "Closed"
    } else {
        "Unresolved"
    });
    if row["State"] == "TIME_WAIT" {
        row["Process"] = json!("Closed");
        row["UID"] = json!("—");
    }
    row["Earlier owner"] = json!("—");
    row["Last observed"] = json!("—");
}

// A matching tuple is evidence of a previous observation, never proof of current ownership.
struct Sample {
    time: Instant,
    stamp: u64,
    label: String,
}
#[derive(Default)]
struct History {
    entries: HashMap<String, Sample>,
}
impl History {
    fn apply(&mut self, rows: &mut Rows, now: Instant, limit: usize) {
        self.entries
            .retain(|_, s| now.saturating_duration_since(s.time) < Duration::from_secs(75));
        for r in rows {
            if r["Protocol"] != "TCP" || r["Remote"] == "—" {
                continue;
            }
            let key = format!(
                "{}|{}|{}|{}",
                r["Namespace"], r["Family"], r["Local"], r["Remote"]
            );
            if r["State"] == "TIME_WAIT" {
                if let Some(s) = self.entries.get(&key) {
                    r["Earlier owner"] = json!(s.label);
                    r["Last observed"] = json!(s.stamp);
                    r["Attribution"] = json!("Prior match");
                }
                continue;
            }
            if r["Attribution"] != "Live" {
                if r["State"] == "SYN_SENT" || r["State"] == "ESTABLISHED" {
                    self.entries.remove(&key);
                }
                continue;
            }
            if self.entries.len() >= limit && !self.entries.contains_key(&key) {
                continue;
            }
            let mut label = format!("{} (PID {})", string(&r["Process"]), string(&r["PID"]));
            for field in ["Service / scope", "Container", "Account"] {
                if r[field] != "—" && !r[field].is_null() {
                    label.push_str(" · ");
                    label.push_str(&string(&r[field]));
                }
            }
            self.entries.insert(
                key,
                Sample {
                    time: now,
                    stamp: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                    label: label.chars().take(512).collect(),
                },
            );
        }
    }
}
pub fn remember(rows: &mut Rows) {
    static CACHE: LazyLock<Mutex<History>> = LazyLock::new(Default::default);
    if let Ok(mut h) = CACHE.lock() {
        h.apply(rows, Instant::now(), 8192)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unit_and_runtime() {
        assert_eq!(workload("/system.slice/sshd.service").0, "sshd.service");
        assert_eq!(
            workload("/user@1000.service/app.slice/edit.scope").0,
            "edit.scope"
        );
        let id = "f".repeat(64);
        for path in [
            format!("/docker/{id}"),
            format!("/system.slice/docker-{id}.scope"),
        ] {
            let (unit, runtime, cid) = workload(&path);
            assert!(unit.is_empty());
            let o = Owner {
                runtime,
                container: cid,
                ..Default::default()
            };
            assert_eq!(
                o.fields(&HashMap::from([(id.clone(), "web".into())]))[1],
                "Docker web [ffffffffffff]"
            );
        }
        assert_eq!(workload("/libpod-short.scope").1, "");
        assert_eq!(workload(&format!("/libpod-{id}.scope")).1, "Podman");
    }
    #[test]
    fn closed_socket_is_never_a_live_owner() {
        let mut history = History::default();
        let now = Instant::now();
        let mut rows = vec![
            json!({"Protocol":"TCP","State":"ESTABLISHED","Local":"127.0.0.1:1234","Remote":"127.0.0.1:443","Process":"web","PID":"7","Attribution":"Live","Namespace":"a","Family":"IPv4"}),
        ];
        history.apply(&mut rows, now, 1);
        let closed = json!({"Protocol":"TCP","Local":"127.0.0.1:1234","Remote":"127.0.0.1:443","State":"TIME_WAIT","Namespace":"a","Family":"IPv4","Attribution":"Closed","PID":"—"});
        rows = vec![closed.clone(), closed.clone(), closed.clone()];
        rows[1]["Namespace"] = json!("b");
        rows[2]["Local"] = json!("127.0.0.1:1235");
        history.apply(&mut rows, now, 1);
        assert_eq!(rows[0]["Earlier owner"], "web (PID 7)");
        assert_eq!(rows[0]["PID"], "—");
        assert_eq!(rows[1]["Attribution"], "Closed");
        assert_eq!(rows[2]["Attribution"], "Closed");
        rows = vec![closed];
        history.apply(&mut rows, now + Duration::from_secs(76), 1);
        assert_eq!(rows[0]["Attribution"], "Closed");
    }
}
