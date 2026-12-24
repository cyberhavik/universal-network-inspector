#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf i686-unknown-linux-musl; do
    arch=${target%%-*}
    RUSTFLAGS="-C linker=rust-lld -C strip=symbols --remap-path-prefix=$HOME=/builder" \
        cargo build --locked --release --target "$target"
    binary=target/$target/release/uni
    if readelf -d "$binary" | grep -q '(NEEDED)'; then
        echo "Unexpected shared library dependency on $target" >&2
        exit 1
    fi
    mkdir -p "dist/linux-$arch"
    install -m755 "$binary" "dist/linux-$arch/uni"
done
python3 packaging/bundle.py
