use crate::linux::*;
use serde_json::{json, Value};
use std::fs;

fn check(name: &str, state: &str, evidence: &str, action: &str) -> Value {
    json!({"Check":name,"State":state,"Evidence":evidence,"Next step":action})
}

pub fn listener(r: &Value) -> bool {
    r["State"] == "LISTEN" || r["State"] == "BOUND"
}

pub fn security(data: &Rows) -> Rows {
    let mut findings = vec![];
    for row in data.iter().filter(|r| listener(r)) {
        let mut evidence = format!(
            "{} (PID {}) · {} {} · {}",
            string(&row["Process"]),
            string(&row["PID"]),
            string(&row["Protocol"]),
            string(&row["Local"]),
            string(&row["Family"])
        );
        for field in ["Service / scope", "Container", "Account"] {
            if row[field] != "—" && !row[field].is_null() {
                evidence.push_str(" · ");
                evidence.push_str(&string(&row[field]));
            }
        }
        if row["Scope"] == "Wildcard" && row["State"] == "LISTEN" {
            findings.push(check(
                "Wildcard TCP listener",
                "Review",
                &evidence,
                "Confirm the intended bind address and inbound policy. Reachability is unverified.",
            ));
        }
        if row["Process"] == "Unknown" && row["State"] == "LISTEN" {
            findings.push(check(
                "Owner unavailable",
                "Unknown",
                &evidence,
                "Check service inventory. Linux permissions or a closed socket can hide ownership.",
            ));
        }
    }
    findings
}

fn defaults(routes: &Rows) -> Value {
    let found = routes
        .iter()
        .filter(|r| r["Destination"] == "default" && r["Type"] == "unicast")
        .map(|r| {
            format!(
                "{} via {} on {} ({})",
                string(&r["Family"]),
                string(&r["Gateway"]),
                string(&r["Interface"]),
                string(&r["Table"])
            )
        })
        .collect::<Vec<_>>();
    if found.is_empty() {
        check(
            "Default route",
            "Review",
            "No unicast default route found",
            "Off-subnet traffic may have no path. Check specific routes and policy rules.",
        )
    } else {
        check(
            "Default route",
            "Observed",
            &found.join(", "),
            "Check route selection for the affected destination.",
        )
    }
}

pub fn diagnose(docker_target: bool) -> Rows {
    let mut checks = vec![];
    match interfaces() {
        Ok(links) => {
            let up = links
                .iter()
                .filter(|r| r["Interface"] != "lo" && r["State"] == "UP" && r["Addresses"] != "")
                .map(|r| string(&r["Interface"]))
                .collect::<Vec<_>>();
            checks.push(if up.is_empty() {
                check(
                    "Addressed link",
                    "Review",
                    "No non-loopback link reports UP with an address",
                    "Inspect link carrier and address assignment. Tunnel state may be UNKNOWN.",
                )
            } else {
                check(
                    "Addressed link",
                    "Observed",
                    &up.join(", "),
                    "Confirm the intended interface is present.",
                )
            });
        }
        Err(e) => checks.push(check(
            "Addressed link",
            "Unknown",
            &e.to_string(),
            "Check iproute2 availability.",
        )),
    }
    checks.push(match routes() {
        Ok(routes) => defaults(&routes),
        Err(e) => check(
            "Default route",
            "Unknown",
            &e.to_string(),
            "Check iproute2 and namespace visibility.",
        ),
    });
    checks.push(match dns() {
        Ok(rows) => {
            let servers = rows
                .iter()
                .filter(|r| r["Directive"] == "nameserver")
                .map(|r| string(&r["Value"]))
                .filter(|v| {
                    v.split('%')
                        .next()
                        .unwrap_or("")
                        .parse::<std::net::IpAddr>()
                        .is_ok()
                })
                .collect::<Vec<_>>();
            if servers.is_empty() {
                check(
                    "Resolver configuration",
                    "Review",
                    "No valid nameserver in /etc/resolv.conf",
                    "Inspect the local resolver and name service configuration.",
                )
            } else {
                check(
                    "Resolver configuration",
                    "Observed",
                    &servers.join(", "),
                    "Resolver reachability was not tested.",
                )
            }
        }
        Err(e) => check(
            "Resolver configuration",
            "Unknown",
            &e.to_string(),
            "Inspect /etc/resolv.conf.",
        ),
    });
    if docker_target {
        match docker() {
            Ok(rows) => {
                let bridges = rows
                    .iter()
                    .filter(|r| r["Driver"] == "bridge" && r["Internal"] == false)
                    .map(|r| format!("{} ({})", string(&r["Network"]), string(&r["Subnet"])))
                    .collect::<Vec<_>>();
                checks.push(if bridges.is_empty() {
                    check(
                        "Docker bridge",
                        "Review",
                        "No non-internal bridge reported",
                        "Confirm the expected network driver.",
                    )
                } else {
                    check(
                        "Docker bridge",
                        "Observed",
                        &bridges.join(", "),
                        "Verify the affected container is attached.",
                    )
                });
            }
            Err(e) => checks.push(check(
                "Docker networks",
                "Unknown",
                &e.to_string(),
                "Verify the local daemon is available.",
            )),
        }
        checks.push(match fs::read_to_string("/proc/sys/net/ipv4/ip_forward").as_deref().map(str::trim) {
            Ok("0")=>check("IPv4 forwarding","Review","net.ipv4.ip_forward = 0",
                "Disabled forwarding can prevent routed bridge egress. Confirm the intended forwarding policy."),
            Ok("1")=>check("IPv4 forwarding","Observed","net.ipv4.ip_forward = 1","Review forwarding policy and NAT."),
            _=>check("IPv4 forwarding","Unknown","Kernel setting unavailable","Check namespace visibility."),
        });
        checks.push(match run("nft", &["list", "ruleset"]) {
            Ok(s)
                if s.lines()
                    .any(|line| line.split_whitespace().any(|w| w == "masquerade")) =>
            {
                check(
                    "NAT",
                    "Observed",
                    "Masquerade expression present in nft output",
                    "Verify the source subnet, chain and egress interface match.",
                )
            }
            Ok(_) => check(
                "NAT",
                "Review",
                "No masquerade expression visible in nft output",
                "Check other NAT backends and routed configurations before inferring a cause.",
            ),
            Err(e) => check(
                "NAT",
                "Unknown",
                &e.to_string(),
                "NAT coverage cannot be established with current permissions.",
            ),
        });
    }
    checks
}

pub fn topology() -> anyhow::Result<Rows> {
    let mut edges = vec![];
    for r in sockets(false)? {
        if r["Remote"] != "—" || listener(&r) {
            edges.push(json!({"From":format!("{} ({})",string(&r["Process"]),string(&r["PID"])),
                "Relationship":r["State"],"Local endpoint":r["Local"],"To":r["Remote"],"Interface":r["Interface"]}));
        }
    }
    for r in routes()? {
        if r["Destination"] == "default" {
            edges.push(json!({"From":r["Interface"],"Relationship":"default route","Local endpoint":r["Source"],
                            "To":r["Gateway"],"Interface":r["Interface"]}));
        }
    }
    Ok(edges)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_route_requires_review() {
        assert_eq!(
            defaults(&vec![json!({"Destination":"default","Type":"blackhole"})])["State"],
            "Review"
        );
        assert_eq!(
            defaults(&vec![json!({"Destination":"default","Type":"unicast"})])["State"],
            "Observed"
        );
    }
    #[test]
    fn wildcard_scope_does_not_prove_exposure() {
        let data = vec![
            json!({"State":"LISTEN","Scope":"Loopback","Process":"app"}),
            json!({"State":"LISTEN","Scope":"Wildcard","Process":"app"}),
            json!({"State":"BOUND","Scope":"Wildcard","Process":"app"}),
        ];
        let findings = security(&data);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["State"], "Review");
    }
}
