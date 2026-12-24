// Standalone reports contain no scripts, external resources or bearer tokens.
use crate::{hostname, linux::string};
use serde_json::Value;

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn cell(v: &Value) -> String {
    escape(&string(v))
}

pub fn render(report: &Value) {
    let sections = &report["sections"];
    let date = crate::linux::run(
        "date",
        &[
            "-u",
            "-d",
            &format!("@{}", report["started_unix"]),
            "+%Y-%m-%d %H:%M:%S UTC",
        ],
    )
    .unwrap_or_else(|_| format!("Unix time {}", report["started_unix"]));
    println!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none';form-action 'none'">
<title>UNI · Network snapshot</title><style>{}</style><main>
<header>UNIVERSAL NETWORK INSPECTOR &nbsp; / &nbsp; OFFLINE SNAPSHOT</header>
<h1>{}</h1><p>{} · Read-only inspection · Sensitive host data</p><section>"#,
        include_str!("../report.css"),
        escape(&hostname()),
        escape(date.trim())
    );
    let inet = sections["inet"]["data"].as_array();
    let metrics = [
        (
            "Established TCP",
            inet.map(|r| r.iter().filter(|s| s["State"] == "ESTABLISHED").count()),
        ),
        (
            "TCP listeners",
            inet.map(|r| r.iter().filter(|s| s["State"] == "LISTEN").count()),
        ),
        (
            "Interfaces",
            sections["interfaces"]["data"].as_array().map(Vec::len),
        ),
        (
            "Review indicators",
            sections["security"]["data"].as_array().map(Vec::len),
        ),
    ];
    for (name, n) in metrics {
        println!(
            "<article>{name}<strong>{}</strong></article>",
            n.map(|i| i.to_string()).unwrap_or_else(|| "—".into())
        );
    }
    println!("</section><h2>Host checks</h2><p>Observed means a setting was found. Review flags a possible issue. Unknown means evidence was unavailable. These checks do not contact external hosts.</p>");
    if let Some(checks) = sections["diagnostics"]["data"].as_array() {
        for check in checks {
            println!(
                "<article><b>{} · {}</b><div>{}</div><small>{}</small></article>",
                cell(&check["Check"]),
                cell(&check["State"]),
                cell(&check["Evidence"]),
                cell(&check["Next step"])
            );
        }
    } else {
        println!("<article>Host checks unavailable</article>")
    }
    println!("<h2>Inspection details</h2><p>Expand a section to see the underlying records. A listener does not establish external reachability. Missing ownership may reflect Linux permissions.</p>");
    for (key, title) in [
        ("security", "Security indicators"),
        ("inet", "Internet sockets and process owners"),
        ("workloads", "Container sockets"),
        ("interfaces", "Interfaces"),
        ("routes", "Routes"),
        ("dns", "DNS settings"),
        ("vpn", "VPN profiles"),
        ("containers", "Docker networks"),
        ("namespaces", "Network namespaces"),
        ("firewall", "Firewall output"),
        ("unix", "Unix sockets"),
    ] {
        let section = &sections[key];
        let Some(rows) = section["data"].as_array() else {
            println!(
                "<article><b>{title} · Unavailable</b><div>{}</div></article>",
                cell(&section["error"])
            );
            continue;
        };
        let missing = rows
            .iter()
            .filter(|row| row["State"] == "Unavailable")
            .count();
        let note = if missing > 0 {
            format!(" · {missing} sources unavailable")
        } else {
            String::new()
        };
        println!(
            "<details><summary>{title} · {} rows{note}</summary>",
            rows.len()
        );
        if let Some(first) = rows.first().and_then(Value::as_object) {
            println!("<div class='scroll'><table><thead><tr>");
            for k in first.keys() {
                print!("<th>{}</th>", escape(k))
            }
            println!("</tr></thead><tbody>");
            for row in rows {
                print!("<tr>");
                for k in first.keys() {
                    print!("<td>{}</td>", cell(&row[k]))
                }
                println!("</tr>");
            }
            println!("</tbody></table></div>");
        } else {
            println!("<p>No records returned.</p>")
        }
        println!("</details>");
    }
    println!("</main></html>");
}

#[test]
fn untrusted_labels_are_text() {
    assert_eq!(escape("<script>&\"'"), "&lt;script&gt;&amp;&quot;&#39;");
}
