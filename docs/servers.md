<p align="center">
  <a href="../README.md">🏠 Home</a> &nbsp;·&nbsp; <a href="how-it-works.md">🧭 How it works</a> &nbsp;·&nbsp; <a href="installation.md">🐧 Install</a> &nbsp;·&nbsp; <a href="commands.md">⌨️ Commands</a> &nbsp;·&nbsp; <a href="investigations.md">🔎 Investigate</a><br>
  <kbd><strong>🖥️ Servers</strong></kbd> &nbsp;·&nbsp; <a href="privacy.md">🔐 Privacy</a> &nbsp;·&nbsp; <a href="maintenance.md">🛠️ Maintenance</a> &nbsp;·&nbsp; <a href="../CONTRIBUTING.md">🤝 Contribute</a>
</p>

# 🖥️ Use UNI on an SSH server

For terminal-only inspection, run `uni cli` after login. A live dashboard needs a second terminal on your own computer.

```mermaid
sequenceDiagram
    participant B as Local browser
    participant L as Local SSH client
    participant S as Server SSH daemon
    participant U as UNI on server loopback
    L->>S: Open authenticated SSH tunnel
    B->>L: Open private loopback URL
    L->>S: Forward request through tunnel
    S->>U: Connect to the same loopback port
    U-->>S: Return local snapshot
    S-->>L: Encrypted response
    L-->>B: Display dashboard
```

## Open the dashboard

1. Install UNI on the server as described in [Installation](installation.md). Log in with SSH.
2. Run `uni serve --ssh-target user@server`. Substitute your login or SSH alias. The option only changes the printed example.
3. Keep UNI running. Run the printed SSH command on your own computer. Both ends use the same port for Host validation. If the SSH client reports a busy local port, restart `uni serve` and use the new command and URL. The server cannot check ports on your computer.
4. Open the entire printed URL, including its private fragment, in your local browser. End the session and tunnel with <kbd>Ctrl</kbd> + <kbd>C</kbd> in their terminals.

Never expose the dashboard on a public interface. If forwarding is disabled, use the terminal or an [offline report](commands.md#export-for-automation). If data must stay on the server, avoid copying reports or opening a remote browser.

## Sharing a host with other services

`uni start` and `uni serve` ask Linux to allocate a free loopback port at startup. Use `uni status` to see the address and `uni url` to retrieve the private link. A running session keeps its port until stopped.

- `uni serve --port 8765` prefers 8765. If another listener owns it, UNI prints a warning and uses a free port. Use the URL and SSH command it prints.
- `uni serve --port 8765 --strict-port` fails if 8765 is busy. Use this for fixed forwarding rules or scripts that depend on that port.

A port shown in the Ports view may belong to another process. For example, an SSH tunnel can own 127.0.0.1:5601 locally while Docker publishes 127.0.0.1:5601 on a VM. These are separate hosts. Check the local owner with `ss -ltnp` and compare it with `uni status` before stopping anything.
