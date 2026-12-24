#!/bin/sh
set -eu
cd "$(dirname "$0")/../ebpfagent-rust"
. ../scripts/rust.sh
[ "$#" -eq 0 ] || fail "usage: scripts/doctor.sh rust"
[ "$(uname -s)" = Linux ] || fail "Linux required"
for tool in rustup cargo rustc cc make bash bpf-linker; do
    command -v "$tool" >/dev/null || fail "$tool missing; run ./setup.sh rust"
done
rustup toolchain list | grep -q "^$channel-" || fail "install $channel with ./setup.sh rust"
components=$(rustup component list --installed --toolchain "$RUSTUP_TOOLCHAIN") || fail "$channel missing"
for part in rust-src rustfmt clippy; do
    echo "$components" | grep -Eq "^$part(-|$)" || fail "missing $part"
done
[ "$(bpf-linker --version)" = "bpf-linker $linker" ] || fail "need bpf-linker $linker"
echo "Build: $channel, $(rustc -V), bpf-linker $linker"
echo "Runtime hints only (no BPF load): $(uname -rm)"
for path in /sys/kernel/btf/vmlinux /sys/fs/cgroup/cgroup.controllers /sys/kernel/tracing/events/syscalls; do
    [ -r "$path" ] || echo "WARN: missing or not visible to current user: $path"
done
if [ -r /sys/fs/cgroup/cgroup.controllers ]; then
    echo "Controllers: $(cat /sys/fs/cgroup/cgroup.controllers)"
    for item in cpu memory pids; do
        grep -qw "$item" /sys/fs/cgroup/cgroup.controllers || echo "WARN: missing $item"
    done
fi
if [ -r "/boot/config-$(uname -r)" ]; then
    for key in BPF BPF_SYSCALL CGROUPS CGROUP_BPF BPF_EVENTS DEBUG_INFO_BTF; do
        grep -qx "CONFIG_$key=y" "/boot/config-$(uname -r)" || echo "WARN: check CONFIG_$key"
    done
else
    echo "WARN: kernel config unavailable, BPF features unconfirmed"
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3,9))' || echo 'WARN: runtime tests require Python >=3.9'
