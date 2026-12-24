<p align="center">
  <kbd><strong>🏠 Home</strong></kbd> &nbsp;·&nbsp; <a href="docs/how-it-works.md">🧭 How it works</a> &nbsp;·&nbsp; <a href="docs/installation.md">🐧 Install</a> &nbsp;·&nbsp; <a href="docs/commands.md">⌨️ Commands</a> &nbsp;·&nbsp; <a href="docs/investigations.md">🔎 Investigate</a><br>
  <a href="docs/servers.md">🖥️ Servers</a> &nbsp;·&nbsp; <a href="docs/privacy.md">🔐 Privacy</a> &nbsp;·&nbsp; <a href="docs/maintenance.md">🛠️ Maintenance</a> &nbsp;·&nbsp; <a href="CONTRIBUTING.md">🤝 Contribute</a>
</p>

<p align="center">
  <img src="docs/banner.svg" width="100%" alt="Universal Network Inspector for Linux">
</p>

<p align="center">
  <strong>Find the process behind a connection, trace it to a service, and inspect the rules that apply to its traffic.</strong>
</p>
<p align="center">
  <a href="https://github.com/cyberhavik/universal-network-inspector/releases/tag/v1.0.0"><strong>📦 v1.0.0</strong></a> &nbsp; · &nbsp; 🦀 Rust &nbsp; · &nbsp; 🐧 Linux &nbsp; · &nbsp; <a href="LICENSE">MIT license</a>
</p>

## 🚀 Install

Run this command as your regular Linux user. It downloads the [portable installer](https://github.com/cyberhavik/universal-network-inspector/releases/download/v1.0.0/uni-install.sh) for **x86-64, ARM64, ARMv7 hard-float and i686**. No compiler or Python environment is required.

```sh
curl -fsSL https://github.com/cyberhavik/universal-network-inspector/releases/download/v1.0.0/uni-install.sh | sh -s -- --add-path
```

Open a new terminal and run `uni cli` for a summary or `uni start --limited` for the dashboard.

**Installing for everyone?** Follow the [verified system-wide installation](docs/installation.md#system-wide-installation) to check the download before using sudo. The same file works offline.

## 🔍 What can I find out?

| Question | First command | What to look for |
| --- | --- | --- |
| Which app is talking to port 443? | `uni connections --port 443` | Process, PID, local and remote endpoints, service and container |
| Which services listen beyond localhost? | `uni ports --external` | Wildcard binds and specific interface addresses |
| Why might a Docker bridge have no egress? | `uni diagnose --target docker` | Bridge membership, forwarding and NAT evidence |
| What does my firewall actually contain? | `uni firewall` | Kernel rules alongside live and saved firewalld settings |
| Can I inspect a server over SSH? | `uni serve --port 0` | A private URL and a matching SSH tunnel command |

## 🖥️ Dashboard

![UNI dashboard showing traffic, socket states and connections grouped by process and service](docs/dashboard.png)

*Illustrative data. Select a connection to inspect its executable, parent process and Linux account. Use **Stop UNI** or `uni stop` to end the session.*

## 🧭 How it works

```mermaid
flowchart LR
  A["Linux sockets"] --> C["Match socket inodes to open file descriptors"]
  B["Processes and cgroups"] --> C
  C --> D["UNI on your machine"]
  E["Routes, DNS and firewall policies"] --> D
  D --> F["Terminal"]
  D --> G["Local dashboard"]
  D --> H["JSON or offline HTML"]
```

UNI collects snapshots on your machine. It has no account requirement or telemetry. A short-lived connection can disappear between samples. [See how UNI distinguishes a live owner from an earlier match.](docs/how-it-works.md)

## 📚 Guides

| Guide | What you’ll learn |
| --- | --- |
| 🐧 [Installation](docs/installation.md) | Verify a release, install system-wide, or build from source. |
| ⌨️ [Commands](docs/commands.md) | Filter sockets, follow changes and save a report. |
| 🔎 [Investigations](docs/investigations.md) | Interpret TIME_WAIT, compare policies and investigate Docker networking. |
| 🖥️ [Remote servers](docs/servers.md) | Use an SSH tunnel or bring back a private HTML snapshot. |
| 🔐 [Privacy and privileges](docs/privacy.md) | Understand what runs as root and when data can leave the host. |
| 🛠️ [Maintenance](docs/maintenance.md) | Update, troubleshoot, test or uninstall UNI. |

[🤝 Contribute](CONTRIBUTING.md) · [🛡️ Report a security issue](SECURITY.md) · [📦 Release notes](https://github.com/cyberhavik/universal-network-inspector/releases/tag/v1.0.0) · [⚖️ MIT](LICENSE)
