#!/bin/sh
set -eu
cd "$(dirname "$0")/../ebpfagent-rust"
. ../scripts/rust.sh
[ "$#" -eq 0 ] || fail "usage: scripts/build.sh rust"
../scripts/doctor.sh rust
exec bash ci/check.sh build
