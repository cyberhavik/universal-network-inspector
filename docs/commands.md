<p align="center">
  <a href="../README.md">🏠 Home</a> &nbsp;·&nbsp; <a href="how-it-works.md">🧭 How it works</a> &nbsp;·&nbsp; <a href="installation.md">🐧 Install</a> &nbsp;·&nbsp; <kbd><strong>⌨️ Commands</strong></kbd> &nbsp;·&nbsp; <a href="investigations.md">🔎 Investigate</a><br>
  <a href="servers.md">🖥️ Servers</a> &nbsp;·&nbsp; <a href="privacy.md">🔐 Privacy</a> &nbsp;·&nbsp; <a href="maintenance.md">🛠️ Maintenance</a> &nbsp;·&nbsp; <a href="../CONTRIBUTING.md">🤝 Contribute</a>
</p>

# ⌨️ Command reference

Start with `uni cli` for a one-time summary. Use `uni --help` or `uni connections --help` to see the flags supported by your installed build.

## Daily inspection

| Task | Command |
| --- | --- |
| Follow host activity every five seconds | `uni terminal --live --interval 5` |
| Open the terminal menu | `uni tui` |
| Count connections, listeners and indicators | `uni overview` |
| Find a process or systemd unit | `uni connections --process firefox` or `uni connections --service nginx` |
| Filter by PID, destination and port | `uni connections --pid 123 --destination 192.0.2.5 --port 443` |
| Watch TCP connections on one interface | `uni connections --protocol tcp --interface eth0 --live` |
| Inspect listeners and bound UDP sockets | `uni ports` or `uni ports --external` |
| List interface addresses and routes | `uni interfaces` and `uni routes` |
| Check VPN profiles and firewall sources | `uni vpn` and `uni firewall` |
| Match Docker networks to visible sockets | `uni containers` and `uni workloads` |
| Review configuration and listening services | `uni diagnose` and `uni security` |
| Check bridge prerequisites | `uni diagnose --target docker` |

## Other commands

| Command | Scope |
| --- | --- |
| `uni sockets` | Unix domain socket types, owners, paths and inodes |
| `uni namespaces` | Network namespaces visible to lsns, with example processes |
| `uni topology` | Process/socket relationships and default routes. The dashboard offers clickable relationship rows |
| `uni dns` | Local resolv.conf directives. Dashboard DNS also shows port 53 sockets |
| `uni dns --lookup example.org --record AAAA` | Explicitly sends a DNS query through dig and displays status, answers and timing. Skip for offline operation |
| `uni capture --read trace.pcapng --limit 500 --source 192.0.2.1` | Offline TShark frame metadata with optional source and destination filters. Reads the first 1–5,000 frames before filtering. Offline analysis only |
| `uni tui` | Basic keyboard menu. Enter a letter and press Return |
| `uni --help` | Full command list. Data commands accept `--format json` |

## Dashboard controls

- Run `uni` from a local desktop terminal, `uni start` or `uni gui` to launch once. The prompt returns immediately after authorization and startup. Repeating the command preserves the running session. Use `uni open` to open a new tab if you closed the old one.
- Run `uni status` to check the listener and access level. Use `uni url` to retrieve the private link. Do not share it.
- Click **Stop UNI** and confirm, or run `uni stop`. Closing the tab alone leaves the app running.
- Use `uni start --limited` to skip authorization or `uni start --no-browser` to print a private link. The foreground `uni serve` command runs with the current user's permissions. Bare `uni` in SSH or noninteractive use prints a summary. `uni cli` always prints one.

## Export for automation

```sh
uni connections --live --format json
(umask 077 && uni report --format json > "uni-$(date +%s).json")
(umask 077 && uni report --format html > "uni-$(date +%s).html")
```

Live connections print one JSON array per sample. Reports collect sections sequentially. Check for section errors and unavailable backends before treating an empty result as evidence. Browser exports include all filtered rows, across pages.
