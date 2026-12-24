#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
. ../scripts/rust.sh
case "${1:-}" in
  check)
    cargo fmt --all -- --check
    cargo clippy --locked -p agentfuse-collector -p xtask --all-targets -- -D warnings
    mkdir -p target
    cargo test --locked -p agentfuse-collector -p xtask 2>&1 | tee target/rust-tests.log
    grep -Eq 'test result: ok\. [1-9][0-9]* passed' target/rust-tests.log
    ;;
  build)
    bpf-linker --version
    cargo run --locked -p xtask -- build
    for file in task agentfuse-collector usage_summary usage_watch bench_report; do
      test -x "target/release/$file"
    done
    for file in agentfuse-ebpf agentfuse-task-ebpf; do
      test -s "target/bpfel-unknown-none/release/$file"
    done
    target/release/task doctor
    ;;
  *)
    echo "usage: bash ci/check.sh check|build" >&2
    exit 2
    ;;
esac
