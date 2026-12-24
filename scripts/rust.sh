# Shared settings for scripts/*-rust.sh. Run from the Rust workspace.
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
channel=$(awk -F '"' '/^channel =/ {print $2}' rust-toolchain.toml)
linker=0.10.3
export CARGO_TARGET_DIR="$PWD/target"
fail() { echo "Rust: $*" >&2; exit 1; }
export RUSTUP_TOOLCHAIN="$channel"
