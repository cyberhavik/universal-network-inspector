<p align="center">
  <a href="../README.md">🏠 Home</a> &nbsp;·&nbsp; <kbd><strong>🧭 How it works</strong></kbd> &nbsp;·&nbsp; <a href="installation.md">🐧 Install</a> &nbsp;·&nbsp; <a href="commands.md">⌨️ Commands</a> &nbsp;·&nbsp; <a href="investigations.md">🔎 Investigate</a><br>
  <a href="servers.md">🖥️ Servers</a> &nbsp;·&nbsp; <a href="privacy.md">🔐 Privacy</a> &nbsp;·&nbsp; <a href="maintenance.md">🛠️ Maintenance</a> &nbsp;·&nbsp; <a href="../CONTRIBUTING.md">🤝 Contribute</a>
</p>

# 🧭 How UNI identifies a connection

Suppose a connection to port 443 appears in your terminal. The port tells you where traffic goes. To find the local owner, UNI needs a link between the kernel socket and a process.

```mermaid
flowchart TD
    A["Read the local and remote endpoints"] --> B{"Does the socket still have an inode?"}
    B -->|Yes| C{"Visible process file descriptor matches?"}
    C -->|Yes| D["Live owner · PID and executable"]
    D --> E["Read account, parent and cgroup"]
    E --> F["Show service, scope or container when identifiable"]
    C -->|No| G["Unresolved · visibility or timing gap"]
    B -->|TIME_WAIT| H{"Recent matching endpoints and namespace?"}
    H -->|Yes| I["Prior match · earlier owner and time"]
    H -->|No| J["Closed · no current owner"]
    B -->|Other state| G
```

## Identify a socket owner

Open **Connections**, **Ports** or **Sockets**. Select a row for the executable, effective account, parent, service or scope, cgroup and network namespace. Click the PID button to isolate matching rows in the current view. Search by service, container, address or exact PID with `pid:123`. In the terminal use `uni connections --pid 123`, `uni connections --service nginx` or `uni connections --live --format json`.

- **Live** means a visible file descriptor referenced the socket inode at sampling time. Inherited sockets can have several holders. A parent process or systemd scope is context and does not prove who initiated a request. Local usernames come from /etc/passwd. Other identities appear as numeric IDs.
- **Closed** means TCP is in TIME_WAIT. The kernel retains endpoints after the socket is released. Inode 0 cannot be traced to a current process. A zero UID on these records is suppressed because it does not establish root ownership.
- **Prior match** shows a previously observed process and timestamp separately. UNI matches the namespace, TCP family, local and remote addresses and ports. Reuse is possible. Evidence expires after 75 seconds, with up to 8,192 entries in process memory. Sampling happens on socket queries. Keep the dashboard open or run a live CLI session before reproducing a short connection. Restarts and separate CLI invocations do not share history.
- **Unresolved** means no visible owner matched. A process may have exited, permissions may limit visibility, or the kernel may manage the socket.

Use **Container sockets** or `uni workloads` for sockets held by visible Docker, Podman, containerd and CRI-O processes. UNI reads Linux cgroup identifiers and the network tables of representative PIDs without entering namespaces. A recognized full container ID is required. Local Docker daemon access enables name and Compose service resolution. Network namespaces with inaccessible PIDs or unrecognized cgroups may be absent. A published host port or proxy process alone does not prove backend ownership. No command lines or environment variables are collected for attribution. Reports may contain sensitive account names, executable paths and container metadata.

## 📈 How to read the traffic chart

The dashboard samples interface byte counters in `/proc/net/dev`. It subtracts successive readings and divides by elapsed time. The chart keeps up to a minute of samples and excludes loopback. A packet crossing both a bridge and a virtual interface can be counted twice. The graph cannot attribute bytes to one PID.

## 🧩 Where the code lives

| Component | Responsibility |
| --- | --- |
| [Linux collectors](../src/linux.rs) | Socket tables, interface data, Docker networks and firewall output |
| [Ownership](../src/ownership.rs) | Process context, cgroups and bounded in-memory history |
| [Diagnostics](../src/diagnostics.rs) | Observations, investigation steps and topology relationships |
| [Desktop launcher](../src/desktop.rs) | Session control and administrator helper |
| [Local server](../src/server.rs) | Authenticated API and embedded web assets |
| [Firewall parser](../firewall.js) | Source status, line numbers and policy summaries |
