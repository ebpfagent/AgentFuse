#!/bin/sh
# Check native Go build and race prerequisites without installing anything.
set -eu
fail() { printf 'doctor: %s\n' "$*" >&2; exit 1; }
case "${1-go}" in
    rust) shift; exec "$(dirname "$0")/doctor-rust.sh" "$@" ;;
    go) ;;
    *) echo 'usage: scripts/doctor.sh [go|rust]' >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo 'usage: scripts/doctor.sh [go|rust]' >&2; exit 2; }
cd "$(dirname "$0")/../ebpfagent-go"
export GOWORK=off GOTOOLCHAIN=local
for tool in go make awk sort; do
    command -v "$tool" >/dev/null || fail "missing $tool (see docs/environment.md)"
done
for f in go.mod go.sum config/config.yml config/wallet.example.yml; do
    [ -r "$f" ] || fail "cannot read ebpfagent-go/$f"
done
minimum=$(awk '$1 == "go" { print $2; exit }' go.mod)
[ -n "$minimum" ] || fail 'go.mod has no Go version'
version=$(go env GOVERSION)
case "$version" in
    go[0-9]*beta*|go[0-9]*rc*) fail "use a stable Go release >= $minimum" ;;
    go[0-9]*) ;;
    *) fail "unsupported Go version: $version" ;;
esac
first=$(printf '%s\n' "$minimum" "${version#go}" | sort -V | head -n 1)
[ "$first" = "$minimum" ] || fail "need Go >= $minimum, found $version"
target="$(go env GOOS)/$(go env GOARCH)"
host="$(go env GOHOSTOS)/$(go env GOHOSTARCH)"
[ "$target" = "$host" ] || fail "native tests need GOOS/GOARCH=$host, found $target"
case "$target" in
    linux/amd64|linux/arm64) ;;
    *) fail "unvalidated competition platform: $target (see docs/environment.md)" ;;
esac
cc=$(CGO_ENABLED=1 go env CC)
command -v "${cc%% *}" >/dev/null || fail "missing C compiler for -race: $cc"
# Compile a minimal C program to check the linker and libc headers as well.
tmp=$(mktemp -d)
trap 'rm -f "$tmp/probe"; rmdir "$tmp"' EXIT
printf '#include <stdlib.h>\nint main(void) { return EXIT_SUCCESS; }\n' | $cc -x c -o "$tmp/probe" -
printf 'OK: %s (minimum %s), %s, CC=%s, Go module and example configs present\n' "$version" "$minimum" "$target" "$cc"
