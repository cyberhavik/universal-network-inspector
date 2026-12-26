<p align="center">
  <a href="../README.md">🏠 Home</a> &nbsp;·&nbsp; <a href="how-it-works.md">🧭 How it works</a> &nbsp;·&nbsp; <a href="installation.md">🐧 Install</a> &nbsp;·&nbsp; <a href="commands.md">⌨️ Commands</a> &nbsp;·&nbsp; <a href="investigations.md">🔎 Investigate</a><br>
  <a href="servers.md">🖥️ Servers</a> &nbsp;·&nbsp; <a href="privacy.md">🔐 Privacy</a> &nbsp;·&nbsp; <kbd><strong>🛠️ Maintenance</strong></kbd> &nbsp;·&nbsp; <a href="../CONTRIBUTING.md">🤝 Contribute</a>
</p>

# 🛠️ Maintenance and testing

## Update

Verify the new release and rerun the [installer](installation.md) in the same mode. Stop the old session with `uni stop` and start the new one with `uni start`. Confirm the selected binary with `command -v uni` and `uni --version`.

## Troubleshooting

| Symptom | Next step |
| --- | --- |
| Command not found | Open a new shell or run `~/.local/bin/uni cli` directly. |
| Dashboard already running | Use `uni open` for another tab or `uni status` for the access level. |
| Administrator prompt fails | Cancel it and use `uni start --limited`. Check that your account is authorized before retrying. |
| Listener port busy | Run `uni serve` for automatic selection. For a conflict on the SSH client, see [Servers](servers.md#sharing-a-host-with-other-services). |
| Firewall source unavailable | Select the source for its error. Compare missing tools with permission failures. |
| No container sockets | Check process visibility, cgroups and the current workload before concluding there are no containers. |

## Uninstall

Run `uni stop` first. Check `command -v uni` and remove only the files from the installation you intend to uninstall.

| File | User install | System install |
| --- | --- | --- |
| Executable | `~/.local/bin/uni` | `/usr/local/bin/uni` |
| Application entry | `$data/applications/uni.desktop` | `/usr/local/share/applications/uni.desktop` |
| Icon | `$data/icons/hicolor/scalable/apps/uni.svg` | `/usr/local/share/icons/hicolor/scalable/apps/uni.svg` |
| License | `$data/uni/LICENSE` | `/usr/local/share/uni/LICENSE` |

For user installs, `$data` means `$XDG_DATA_HOME` or `~/.local/share` by default. Keep the shared PATH entry if other programs use it. Reports you saved remain under your control.

## Verification

```sh
cargo test --locked
cargo build --locked
python3 -m unittest -v
node --check app.js
node --test tests/firewall-parser.cjs
```

The black-box tests use a temporary loopback socket and synthetic offline capture. The packet test skips if TShark is absent. GitHub Actions configuration is included for Linux. For the optional browser check, build a release binary and run `node tests/firewall.cjs` with Firefox and puppeteer-core available. Use FIREFOX to override the browser path.

## Build a portable release

The [packaging workflow](../.github/workflows/release.yml) builds four static Linux binaries and tests the installer. For a local build, use stable Rust via rustup, Python 3 and binutils. Install the four musl targets listed in the workflow, then run `./packaging/build-linux.sh` followed by `python3 tests/install.py -v`. Generated assets stay under `dist/`.
