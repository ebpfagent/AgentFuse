#!/bin/sh
set -eu
cd "$(dirname "$0")/../ebpfagent-rust"
. ../scripts/rust.sh
[ "$(id -u)" -ne 0 ] || fail "run as a regular user"
[ "$(uname -s)" = Linux ] || fail "Linux required"
case "$#:${1-}" in
    0:) ;;
    1:--ubuntu)
        sudo apt-get update
        sudo apt-get install -y build-essential pkg-config ca-certificates curl python3 libssl-dev
        if ! command -v rustup >/dev/null; then
            tmp=$(mktemp)
            trap 'rm -f "$tmp"' EXIT
            curl --proto '=https' --tlsv1.2 -fsS https://sh.rustup.rs -o "$tmp"
            sh "$tmp" -y --profile minimal --default-toolchain none --no-modify-path
        fi ;;
    *) fail "usage: ./setup.sh rust [--ubuntu]" ;;
esac
command -v rustup >/dev/null || fail 'install rustup or use --ubuntu'
rustup toolchain install "$channel" --no-self-update --profile minimal --component rust-src,rustfmt,clippy
if [ "$(bpf-linker --version 2>/dev/null || true)" != "bpf-linker $linker" ]; then
    (unset CARGO_TARGET_DIR; cargo install --locked --version "=$linker" bpf-linker)
fi
cargo fetch --locked --target bpfel-unknown-none
cargo fetch --locked --target "$(rustc -vV | awk '/^host:/ {print $2}')"
exec ../scripts/doctor.sh rust
