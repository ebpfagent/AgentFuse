#!/usr/bin/env bash
# Run only in a disposable Linux VM with reviewed source, outside the Docker runner.
set -euo pipefail
cd "$(dirname "$0")/.."
if (( EUID == 0 )); then echo "Run as an ordinary user with sudo access." >&2; exit 2; fi
export GOWORK=off
. ../scripts/rust.sh
bash ci/check.sh check
bash ci/check.sh build
client="$PWD/target/guard-ci"
(cd ../ebpfagent-go && go version && go build -mod=readonly -o "$client" .)
sudo -v
for mode in network freeze behavior; do
    flags=()
    if [[ "$mode" != network ]]; then flags+=("--$mode"); fi
    sudo python3 -E -B tests/guard_smoke.py "$client" "${flags[@]}" 2>&1 | tee "target/guard-$mode.log"
    grep -q '^PASS child_binding ' "target/guard-$mode.log"
    grep -q '^PASS task_reclaimed ' "target/guard-$mode.log"
done
grep -q '^PASS wallet_guard_network_only ' target/guard-network.log
grep -q '^PASS wallet_guard_freeze ' target/guard-freeze.log
grep -q '^PASS mismatch_no_block' target/guard-behavior.log
grep -q '^PASS live_behavior' target/guard-behavior.log
grep -q '^PASS behavior_zero_spend ' target/guard-behavior.log
echo "PASS Rust + Go VM integration"
