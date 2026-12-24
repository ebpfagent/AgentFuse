#!/bin/sh
# Default: use PATH. Opt in to a checksummed user-local Go toolchain, never sudo.
set -eu
cd "$(dirname "$0")/.."
export GOWORK=off GOTOOLCHAIN=local
install_go() {
    version=1.26.12
    case "$(uname -s)/$(uname -m)" in
        Linux/x86_64) arch=amd64; digest=625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f ;;
        Linux/aarch64) arch=arm64; digest=f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428 ;;
        *) echo 'Installer supports Linux amd64/arm64 only.' >&2; exit 1 ;;
    esac
    dest="$HOME/.local/opt/go$version"
    if [ ! -x "$dest/bin/go" ]; then
        if [ -e "$dest" ] || [ -L "$dest" ]; then
            echo "Refusing to overwrite $dest" >&2
            exit 1
        fi
        mkdir -p "$HOME/.local/opt"
        tmp=$(mktemp -d "$HOME/.local/opt/go-install.XXXXXXXX")
        trap 'rm -rf -- "$tmp"' EXIT
        if [ -n "${GO_TARBALL:-}" ]; then
            cp "$GO_TARBALL" "$tmp/go.tar.gz"
        else
            curl -fSL --proto '=https' --proto-redir '=https' --retry 2 \
                "https://go.dev/dl/go$version.linux-$arch.tar.gz" -o "$tmp/go.tar.gz"
        fi
        (cd "$tmp" && printf '%s  go.tar.gz\n' "$digest" | sha256sum -c -)
        tar -C "$tmp" -xzf "$tmp/go.tar.gz"
        mv -T "$tmp/go" "$dest"
    fi
    export PATH="$dest/bin:$PATH"
    [ "$(go env GOVERSION)" = "go$version" ] || { echo "Unexpected Go version in $dest" >&2; exit 1; }
    printf 'For subsequent commands: export PATH="$HOME/.local/opt/go%s/bin:$PATH"\n' "$version"
}
case "$#:${1-}" in
    0:) ;;
    1:--install-go) install_go ;;
    *) echo 'usage: scripts/setup-go.sh [--install-go]' >&2; exit 2 ;;
esac
./scripts/doctor.sh go
cd ebpfagent-go
go mod download
go mod verify
