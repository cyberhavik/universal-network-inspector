use crate::linux::{run, Rows};
use anyhow::{ensure, Result};
use serde_json::json;
use std::{net::IpAddr, path::Path};

pub fn lookup(name: &str, record: &str) -> Result<Rows> {
    let host = name.strip_suffix('.').unwrap_or(name);
    ensure!(
        host.len() <= 253
            && host.split('.').all(|s| !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')),
        "expected an ASCII DNS name"
    );
    let output = run(
        "dig",
        &[
            "-r",
            "+time=2",
            "+tries=1",
            "+noall",
            "+comments",
            "+answer",
            "+stats",
            "-q",
            name,
            "-t",
            record,
        ],
    )?;
    Ok(output.lines().filter(|s|!s.trim().is_empty()).map(|line|json!({
        "Type":if line.contains("status:") {"Status"} else if line.starts_with(';') {"Metadata"} else {"Answer"},
        "Result":line
    })).collect())
}

pub fn capture(
    path: &Path,
    limit: u16,
    source: Option<IpAddr>,
    destination: Option<IpAddr>,
) -> Result<Rows> {
    ensure!(path.is_file(), "expected an existing regular capture file");
    let file = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("expected a UTF-8 filename"))?;
    let count = limit.to_string();
    let mut args = vec![
        "-n",
        "-r",
        file,
        "-c",
        &count,
        "-T",
        "fields",
        "-E",
        "occurrence=f",
    ];
    for field in [
        "frame.number",
        "frame.time_relative",
        "ip.src",
        "ipv6.src",
        "ip.dst",
        "ipv6.dst",
        "_ws.col.Protocol",
        "frame.len",
        "tcp.analysis.retransmission",
        "tcp.srcport",
        "udp.srcport",
        "tcp.dstport",
        "udp.dstport",
    ] {
        args.extend(["-e", field]);
    }
    let text = run("tshark", &args)?;
    let mut rows = vec![];
    for line in text.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        ensure!(fields.len() == 13, "unexpected tshark record layout");
        let pick = |i: usize| {
            if fields[i].is_empty() {
                fields[i + 1]
            } else {
                fields[i]
            }
        };
        let (src, dst) = (pick(2), pick(4));
        if source.is_some_and(|ip| src.parse::<IpAddr>().ok() != Some(ip))
            || destination.is_some_and(|ip| dst.parse::<IpAddr>().ok() != Some(ip))
        {
            continue;
        }
        rows.push(
            json!({"Frame":fields[0],"Seconds":fields[1],"Source":src,"Source port":pick(9),
            "Destination":dst,"Destination port":pick(11),"Protocol":fields[6],"Bytes":fields[7],
            "Retransmission indicated":!fields[8].is_empty()}),
        );
    }
    Ok(rows)
}

#[test]
fn reject_invalid_lookup_names() {
    for name in ["-f", "@server", "a..b", "foo/bar", "", "example +trace"] {
        assert!(lookup(name, "A").is_err());
    }
}
