#!/bin/sh
# Build every main package present in this checkout, including optional local CLIs.
set -eu
[ "$#" -eq 0 ] || { echo "usage: scripts/build-go.sh" >&2; exit 2; }
cd "$(dirname "$0")/../ebpfagent-go"
export GOWORK=off GOTOOLCHAIN=local
mkdir -p ../build/go
go mod verify
go build -mod=readonly -trimpath -buildvcs=false -o ../build/go/ ./...
# Keep the executable name used in the project README and macOS packaging.
mv -f ../build/go/ebpfagent-go ../build/go/ebpfagent
printf 'Go executables: %s/build/go/\n' "$(cd .. && pwd)"
