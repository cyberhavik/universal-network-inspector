<p align="center">
  <a href="../README.md">🏠 Home</a> &nbsp;·&nbsp; <a href="how-it-works.md">🧭 How it works</a> &nbsp;·&nbsp; <a href="installation.md">🐧 Install</a> &nbsp;·&nbsp; <a href="commands.md">⌨️ Commands</a> &nbsp;·&nbsp; <kbd><strong>🔎 Investigate</strong></kbd><br>
  <a href="servers.md">🖥️ Servers</a> &nbsp;·&nbsp; <a href="privacy.md">🔐 Privacy</a> &nbsp;·&nbsp; <a href="maintenance.md">🛠️ Maintenance</a> &nbsp;·&nbsp; <a href="../CONTRIBUTING.md">🤝 Contribute</a>
</p>

# 🔎 Investigate a network problem

## Which service is listening?

Run `uni ports --external`. A wildcard bind includes all local addresses in its IP family. Reachability also depends on routing, firewall policy and upstream controls. In **Ports**, select the row and compare the executable, service and account with the intended deployment.

## Why did the PID disappear?

Start `uni connections --live` before reproducing the request. A **TIME_WAIT** entry keeps TCP endpoint information after close. UNI can show an earlier observation for 75 seconds. If no sample saw a live owner, the PID remains unknown. [Follow the ownership decision tree](how-it-works.md).

## Why can’t a Docker container reach its destination?

```mermaid
flowchart TD
  A["uni containers"] --> B{"Expected network and attachment?"}
  B -->|No| C["Review network choice and container membership"]
  B -->|Yes| D["uni diagnose --target docker"]
  D --> E{"Host routes and forwarding visible?"}
  E -->|No| F["Check namespace, permissions and host routing"]
  E -->|Yes| G["Inspect NAT and forwarding policy for the subnet"]
  G --> H["Verify the affected path separately"]
```

A visible masquerade expression may apply to another subnet. Missing permission to read nftables leaves NAT coverage unknown. The diagnostic does not enter the container or send a connectivity probe.

## Compare firewall policies

The Firewall view opens in **Policy entries**. Each entry links to the original source text by backend and line number. The parser recognizes common single-line rules, chain defaults and nonempty settings. Complex multiline expressions can be missed or split. The entry count includes overlapping live and saved configurations. Use **Raw output** for exact line order, blank lines and unrecognized syntax. Empty, missing and inaccessible backends appear separately. Select a backend to inspect its status. JSON export follows the current mode and filters.

The Firewall view groups nftables rules with handles, IPv4/IPv6 iptables and legacy output, live and saved firewalld zones, policies and direct rules, plus UFW status. Sources may overlap. Missing tools, disabled backends, capabilities, SELinux and namespace boundaries can limit results even for administrators. The dashboard refreshes firewall output every 30 seconds or on manual refresh.

## DNS failures

Run `uni dns` to inspect resolver configuration. A loopback resolver can hide upstream servers. If a network query is appropriate, use `uni dns --lookup example.org --record AAAA` to inspect the answer and timing. A configured resolver alone does not demonstrate reachability.
