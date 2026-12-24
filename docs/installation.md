<p align="center">
  <a href="../README.md">🏠 Home</a> &nbsp;·&nbsp; <a href="how-it-works.md">🧭 How it works</a> &nbsp;·&nbsp; <kbd><strong>🐧 Install</strong></kbd> &nbsp;·&nbsp; <a href="commands.md">⌨️ Commands</a> &nbsp;·&nbsp; <a href="investigations.md">🔎 Investigate</a><br>
  <a href="servers.md">🖥️ Servers</a> &nbsp;·&nbsp; <a href="privacy.md">🔐 Privacy</a> &nbsp;·&nbsp; <a href="maintenance.md">🛠️ Maintenance</a> &nbsp;·&nbsp; <a href="../CONTRIBUTING.md">🤝 Contribute</a>
</p>

# 🐧 Install UNI on Linux

The v1.0.0 installer contains all four Linux builds. It chooses one locally and checks its checksum and version before replacing an existing UNI executable. Installation starts no background service.

| Machine architecture from `uname -m` | Binary |
| --- | --- |
| `x86_64`, `amd64` | 64-bit Intel or AMD |
| `aarch64`, `arm64` | 64-bit ARM |
| `armv7l`, `armv8l` | 32-bit ARM hard-float |
| `i686` | 32-bit Intel-compatible |

The x86-64 build was tested on Fedora. The other three were exercised with QEMU user-mode emulation. Distribution-specific security policies and optional tools can affect visibility.

## 📥 Download and verify

Download the [installer](https://github.com/cyberhavik/universal-network-inspector/releases/download/v1.0.0/uni-install.sh) and [SHA-256 file](https://github.com/cyberhavik/universal-network-inspector/releases/download/v1.0.0/uni-install.sh.sha256) together, or run these commands in a trusted directory.

```sh
curl -fLO https://github.com/cyberhavik/universal-network-inspector/releases/download/v1.0.0/uni-install.sh
curl -fLO https://github.com/cyberhavik/universal-network-inspector/releases/download/v1.0.0/uni-install.sh.sha256
sha256sum -c uni-install.sh.sha256
```

Continue only when the checksum passes. A checksum from the same release detects corruption. It does not authenticate the publisher independently.

## Personal installation

```sh
sh uni-install.sh --add-path
```

The command installs to `~/.local/bin/uni`. If needed, it adds that directory to Bash, Zsh, Fish or a supported profile shell. Omit `--add-path` to keep your shell files unchanged. Use `"$HOME/.local/bin/uni" cli` immediately or open a new terminal and run `uni cli`.

## System-wide installation

From the directory containing both verified files, run

```sh
sha256sum -c uni-install.sh.sha256 && sudo sh uni-install.sh --system
```

UNI installs a root-owned executable at `/usr/local/bin/uni` with mode 0755, a menu entry, icon and license under `/usr/local/share`. It leaves sudoers unchanged. Run `/usr/local/bin/uni start` as your normal desktop user. If you have both versions installed, `command -v uni` shows which is first on PATH.

## 🧰 Prerequisites

The installer needs a POSIX shell, gzip, base64, sha256sum, grep and basic Unix utilities. The destination must permit executing files. Offline machines can receive both files by a trusted transfer. The same verification steps apply.

| Feature | Local dependency |
| --- | --- |
| Socket inspection | Linux procfs and visible process descriptors |
| Interfaces and routes | iproute2, sysfs and timeout |
| Desktop launch | setsid and xdg-open |
| Administrator checks | sudo in a terminal or polkit from the app menu |
| VPN and namespaces | nmcli and lsns |
| Firewall | Available nftables, iptables, firewalld and UFW tools |
| Container names and networks | Docker CLI and access to the local Docker daemon |
| Explicit DNS lookup and offline capture | dig and TShark respectively |

## Build from source

Use current stable Rust and Cargo, a C linker and GNU coreutils. For a user installation from the source tree run `./install.sh --add-path`. To run directly from the project directory, use the commands below.

```sh
cargo build --locked --release
./uni cli
./uni serve
```

Rebuild after editing source or web assets. The launcher builds the release binary if absent. The first build needs the Cargo dependencies cached or available for download. With cached dependencies use `cargo build --offline --locked --release`. The native desktop launcher uses setsid and xdg-open. Python is only used for tests and the legacy server.
