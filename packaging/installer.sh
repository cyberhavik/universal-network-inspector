#!/bin/sh
# This file is shared by source builds and the portable, self-contained installer.
set -eu

die() { printf 'UNI: %s\n' "$*" >&2; exit 1; }

prepare_uni_install() {
    original_path=$PATH
    # Only the prebuilt bundle supports system installation. Use trusted utilities
    # and fixed destinations. Never use the caller's home or XDG paths as root.
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
    [ "$(uname -s)" = Linux ] || die "This release supports Linux."
    system=no
    add_path=no
    case ${1:-} in
        --system) system=yes; shift ;;
        --add-path) add_path=yes; shift ;;
    esac
    [ "$#" = 0 ] || die "Usage: sh uni-install.sh [--system | --add-path]"
    if [ "$system" = yes ]; then
        [ "$(id -u)" = 0 ] || die "For a system installation run sudo sh uni-install.sh --system"
        umask 022
        unset CDPATH BASH_ENV ENV
        bin=/usr/local/bin
        data=/usr/local/share
        for dir in /usr/local "$bin" "$data" "$data/applications" "$data/icons" "$data/icons/hicolor" "$data/icons/hicolor/scalable" "$data/icons/hicolor/scalable/apps" "$data/uni"; do
            [ ! -L "$dir" ] || die "Refusing a symlink in the system path: $dir"
            if [ -e "$dir" ]; then
                [ -d "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] || die "Expected a root-owned directory at $dir"
                mode=$(stat -c %a "$dir")
                [ $((0$mode & 022)) -eq 0 ] || die "Group or world writable system directory: $dir"
            fi
        done
    else
        [ "$(id -u)" != 0 ] || die "Use --system for a root install or run without sudo."
        PATH=$original_path
        case ${HOME:-} in /*) ;; *) die "Set HOME to an absolute path." ;; esac
        SHELL=${SHELL:-/bin/sh}
        bin=$HOME/.local/bin
        data=${XDG_DATA_HOME:-$HOME/.local/share}
    fi
    for util in mktemp sha256sum chmod mkdir mv grep cat; do
        command -v "$util" >/dev/null || die "Missing $util. Install coreutils and grep."
    done
    case $data in /*) ;; *) die "XDG_DATA_HOME must be absolute." ;; esac
    app=$data/applications/uni.desktop
    icon=$data/icons/hicolor/scalable/apps/uni.svg
    if [ "$system" = yes ]; then
        for item in "$app" "$icon" "$data/uni/LICENSE" "$bin/uni"; do
            [ ! -L "$item" ] || die "Refusing to overwrite a system symlink: $item"
            if [ -e "$item" ]; then
                [ -f "$item" ] && [ "$(stat -c %u "$item")" = 0 ] || die "Unexpected destination: $item"
            fi
        done
    fi
    mkdir -p "$bin"
    if [ -L "$bin/uni" ] || [ -d "$bin/uni" ]; then
        die "A conflicting path exists at $bin/uni. Move it before installing."
    fi
    if [ -e "$bin/uni" ] && ! grep -aFq 'Read-only Linux network inspection' "$bin/uni"; then
        die "Another program already uses $bin/uni. Nothing was replaced."
    fi
    if [ -e "$app" ] && ! grep -q '^Name=Universal Network Inspector$' "$app"; then
        die "A different application owns $app."
    fi
    stage=$(mktemp -d "$bin/.uni-install.XXXXXXXX")
    trap 'rm -f "$stage/uni" "$stage/uni.svg" "$stage/uni.desktop" "$stage/license"; rmdir "$stage"' EXIT
    trap 'exit 1' HUP INT TERM
}

install_uni() {
    actual=$(sha256sum "$stage/uni")
    [ "${actual%% *}" = "$1" ] || die "Checksum mismatch. The existing installation is unchanged."
    chmod 755 "$stage/uni"
    version=$("$stage/uni" --version) || die "Cannot execute this build. Check your CPU and home directory execute permissions."
    case "$version" in "uni "*) ;; *) die "Unexpected version response." ;; esac
    mkdir -p "$data/applications" "$data/icons/hicolor/scalable/apps" "$data/uni"
    # Avoid interpreting desktop field codes or shell quoting in unusual home paths.
    case "$bin" in
        *[\"\`\$%\\]*|*'
'*) echo "Skipping desktop entry because of special characters in HOME." ;;
        *)
            cat > "$stage/uni.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Universal Network Inspector
Comment=Inspect local connections, firewall rules and network health
Exec="$bin/uni" start
Icon=uni
Terminal=false
Categories=System;Monitor;
Keywords=UNI;Firewall;Network;Sockets;
EOF
            chmod 644 "$stage/uni.desktop" "$stage/uni.svg"
            mv -f "$stage/uni.svg" "$icon"
            mv -f "$stage/uni.desktop" "$app" ;;
    esac
    chmod 644 "$stage/license"
    mv -f "$stage/license" "$data/uni/LICENSE"
    mv -f "$stage/uni" "$bin/uni"
    printf 'Installed %s in %s\n' "$version" "$bin"
    if [ "$system" = yes ]; then
        printf 'System-wide installation complete. Run as your regular user:\n  /usr/local/bin/uni cli\n  /usr/local/bin/uni start\n'
        printf 'For privileged CLI output use sudo /usr/local/bin/uni firewall. No service was started.\n'
        return
    fi
    case ":${PATH:-}:" in
      *:"$bin":*) ;;
      *)
        if [ "$add_path" = yes ]; then
            case "${SHELL##*/}" in
              bash) rc=$HOME/.bashrc ;;
              zsh) rc=${ZDOTDIR:-$HOME}/.zshrc ;;
              fish) rc=${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/uni-path.fish; mkdir -p "$(dirname "$rc")" ;;
              sh|dash|ash|ksh) rc=$HOME/.profile ;;
              *) rc= ;;
            esac
            if [ -n "$rc" ] && ! grep -Fq '# UNI user commands' "$rc" 2>/dev/null; then
                if [ "${SHELL##*/}" = fish ]; then
                    printf '\n# UNI user commands\nfish_add_path "$HOME/.local/bin"\n' >> "$rc"
                else
                    printf '\n# UNI user commands\ncase ":$PATH:" in *:"$HOME/.local/bin":*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac\n' >> "$rc"
                fi
                printf 'Added ~/.local/bin to %s. Open a new terminal for the short command.\n' "$rc"
            fi
        fi
        printf 'Use ~/.local/bin/uni cli now. Add ~/.local/bin to PATH if needed.\n' ;;
    esac
    if [ "$(command -v uni || :)" = "$bin/uni" ]; then
        printf 'Terminal: uni cli\nLive terminal: uni terminal --live\nDashboard: uni start --limited\n'
    else
        printf 'Full command: "%s/uni" cli\n' "$bin"
    fi
    for tool in ip timeout setsid xdg-open; do
        if ! command -v "$tool" >/dev/null; then
            case "$tool" in
                ip) printf 'Optional: install iproute2 (iproute on Fedora) for interfaces and routes.\n' ;;
                timeout) printf 'Optional: install coreutils for tool-based checks.\n' ;;
                setsid) printf 'Optional: install util-linux for background mode. Foreground mode uses uni serve.\n' ;;
                xdg-open) printf 'Optional: install xdg-utils to launch a browser automatically.\n' ;;
            esac
        fi
    done
}
