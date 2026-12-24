#!/bin/sh
set -eu
[ "$(id -u)" != 0 ] || { echo "Build as a regular user. For root installation use the verified portable uni-install.sh --system bundle." >&2; exit 1; }
cd "$(dirname "$0")"
. ./packaging/installer.sh
prepare_uni_install "$@"
command -v cargo >/dev/null || die "Building source requires Rust and Cargo. Use the portable uni-install.sh release instead."
cargo build --locked --release
cp target/release/uni "$stage/uni"
cp uni.svg "$stage/uni.svg"
cp LICENSE "$stage/license"
hash=$(sha256sum target/release/uni)
install_uni "${hash%% *}"
