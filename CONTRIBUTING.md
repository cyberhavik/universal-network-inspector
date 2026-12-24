<p align="center">
  <a href="README.md">🏠 Home</a> &nbsp;·&nbsp; <a href="docs/how-it-works.md">🧭 How it works</a> &nbsp;·&nbsp; <a href="docs/installation.md">🐧 Install</a> &nbsp;·&nbsp; <a href="docs/commands.md">⌨️ Commands</a> &nbsp;·&nbsp; <a href="docs/investigations.md">🔎 Investigate</a><br>
  <a href="docs/servers.md">🖥️ Servers</a> &nbsp;·&nbsp; <a href="docs/privacy.md">🔐 Privacy</a> &nbsp;·&nbsp; <a href="docs/maintenance.md">🛠️ Maintenance</a> &nbsp;·&nbsp; <kbd><strong>🤝 Contribute</strong></kbd>
</p>

# Contributing to UNI

Contributions to the Linux project are welcome. For an issue, include your distribution, CPU architecture, UNI version, command, expected behavior and a redacted example. Follow [security guidance](SECURITY.md) for sensitive reports.

Use current stable Rust and Cargo. Run the checks listed in [the README](docs/maintenance.md#verification) and include tests for changes. Use synthetic data instead of real network captures or host reports. Keep collectors read-only, label permission gaps and avoid inferring process ownership or network exposure from a port number alone.

For installer changes, test in a temporary home directory as a regular user. Check fresh installs, upgrades, PATH setup and failure without overwriting an existing command. The installer tests use the generated package and never need root.

Submit focused pull requests and describe which architectures you tested directly or through emulation. Contributions are under the project's MIT license.
