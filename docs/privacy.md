<p align="center">
  <a href="../README.md">🏠 Home</a> &nbsp;·&nbsp; <a href="how-it-works.md">🧭 How it works</a> &nbsp;·&nbsp; <a href="installation.md">🐧 Install</a> &nbsp;·&nbsp; <a href="commands.md">⌨️ Commands</a> &nbsp;·&nbsp; <a href="investigations.md">🔎 Investigate</a><br>
  <a href="servers.md">🖥️ Servers</a> &nbsp;·&nbsp; <kbd><strong>🔐 Privacy</strong></kbd> &nbsp;·&nbsp; <a href="maintenance.md">🛠️ Maintenance</a> &nbsp;·&nbsp; <a href="../CONTRIBUTING.md">🤝 Contribute</a>
</p>

# 🔐 Privacy and administrator access

## Local data

Normal inspection does not upload host data or send telemetry. Terminal commands such as `uni cli` and `uni firewall` do not start a web service. The dashboard serves its own assets on IPv4 loopback. Reports and exports are saved wherever you choose, so avoid synced directories for private data. Do not use SSH forwarding if you require the display to stay on this computer. The optional `uni dns --lookup` command sends the requested DNS name to the configured resolver. Plain `uni dns` reads local configuration.

## What runs as root?

```mermaid
flowchart LR
  A["Regular user"] --> B["Local dashboard"]
  B --> C{"Administrator access approved?"}
  C -->|No| D["Visible user data"]
  C -->|Yes| E["Read-only helper"]
  E -->|Fixed requests over pipes| F["Protected Linux metadata"]
  D --> G["Local session"]
  F --> G
```

The desktop launcher requests administrator authorization via sudo from a terminal or polkit from the desktop menu. Only the read-only helper runs as root. It accepts fixed inspection requests over pipes for sockets, security, topology, namespaces, firewall and Docker diagnostics. The HTTP service remains unprivileged. If authorization fails, the app shows limited access. Restart to request authorization again. Do not make the binary setuid or grant passwordless sudo to a user-writable executable.

## Coverage and safety

- The Rust CLI reads procfs and sysfs, invokes local tools with bounded timeouts, and emits JSON for the dashboard. The dashboard samples aggregate non-loopback counters from /proc/net/dev. Virtual links can count traffic more than once. The chart retains up to a minute of overview samples in the tab. Automatic polling pauses in hidden tabs and while details are open.
- A snapshot can miss short-lived sockets. The host views use the current network namespace. Container sockets sample additional visible namespaces. Visible FD owners may be incomplete. Interface names are inferred from local address matches. They do not establish which route a packet used. A dash can mean a wildcard bind or unavailable data. Per-connection byte totals and historical changes are not tracked.
- Optional local tools are nmcli, lsns, nft, iptables-save, ip6tables-save, firewall-cmd, ufw, docker, dig and tshark. NetworkManager covers active managed profiles only. Docker uses /run/docker.sock. Custom Docker bridge names can differ from the inferred name. Avoid granting Docker socket access for inspection. It can provide root-equivalent control.
- Inspect trusted capture files with an updated TShark. Packet metadata and reports can reveal network addresses, process names, configuration and service relationships. There is no live DNS interception, packet recording or automatic remediation.
- The web dashboard binds to IPv4 loopback, validates Host and uses a per-launch bearer token. The private link can appear in terminal output and browser arguments. Session storage retains the key in the tab. Restarting invalidates the key. Use only a private SSH tunnel for remote access. Do not expose the listener on a public network, share the link or run it as root. This is a single-operator tool with no multi-user authentication or audit log.

## Before sharing diagnostics

Remove session links, usernames, private addresses, hostnames, container IDs and paths. Avoid posting raw firewall exports or real packet captures. Follow the [security reporting guide](../SECURITY.md).
