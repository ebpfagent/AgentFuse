"""Loopback isolation and paired TCP measurements for the Rust task supervisor."""
import argparse
import json
import os
from pathlib import Path
import platform
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack, contextmanager
from statistics import median
from runtime_smoke import BIN, OBJ, control, eventually

HOST = "127.0.0.1"
SCRIPT = str(Path(__file__).resolve())


def worker(mode, port, size):
    if mode == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            end = time.monotonic() + 8
            while time.monotonic() < end:
                try:
                    sock.sendto(b"x" * 256, (HOST, port))
                except OSError:
                    pass
                time.sleep(.01)
        return
    with socket.create_connection((HOST, port), timeout=10) as sock:
        block = b"x" * 65536
        sock.sendall(block)
        assert sock.recv(1) == b"G"
        start = time.process_time_ns()
        for _ in range(size * 16):
            sock.sendall(block)
        assert sock.recv(1) == b"D"
        sock.sendall((time.process_time_ns() - start).to_bytes(8, "big"))


@contextmanager
def launch(mode, port, size, guarded):
    uid, gid = int(os.getenv("SUDO_UID", os.getuid())), int(os.getenv("SUDO_GID", os.getgid()))
    if not uid or not gid:
        raise RuntimeError("Use a regular account for the workload")
    cmd = [sys.executable, SCRIPT, "--worker", mode, str(port), str(size)]
    task = "bench-" + uuid.uuid4().hex[:16]
    opts = {}
    if guarded:
        cmd = [str(BIN), "run", task, str(OBJ), "1000000000000", "60000",
               str(uid), str(gid), "--"] + cmd
    elif os.geteuid() == 0:
        opts = dict(user=uid, group=gid, extra_groups=[])
    with tempfile.TemporaryFile(mode="w+") as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=log, **opts)
        try:
            if guarded:
                def ready():
                    if proc.poll() is not None:
                        raise RuntimeError("supervisor startup failed")
                    return Path(f"/run/agentfuse/{task}.sock").exists()
                eventually(ready)
            try:
                yield task, proc
            finally:
                if guarded and proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=18)
            assert proc.returncode == 0
            if guarded:
                assert not Path(f"/run/agentfuse/{task}.sock").exists()
                assert not Path(f"/sys/fs/cgroup/agentfuse/{task}").exists()
        except BaseException:
            log.seek(0)
            print(log.read(), file=sys.stderr)
            raise


def drain(sock):
    count = 0
    while True:
        try:
            sock.recv(512)
            count += 1
        except BlockingIOError:
            return count


def isolation():
    with ExitStack() as stack:
        receivers = []
        tasks = []
        for _ in range(2):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((HOST, 0))
            sock.setblocking(False)
            receivers.append(sock)
            task, _proc = stack.enter_context(launch("udp", sock.getsockname()[1], 0, True))
            tasks.append(task)
        for sock in receivers:
            eventually(lambda: drain(sock) > 0)
        bindings = [control(t, "status")["binding"] for t in tasks]
        assert [b["target"] for b in bindings] == tasks
        assert bindings[0]["cgroup_inode"] != bindings[1]["cgroup_inode"]
        samples = []
        for i in (0, 1):
            target, peer = tasks[i], tasks[1-i]
            before = control(target, "status")["dropped_packets"]
            peer_before = control(peer, "status")["dropped_packets"]
            begin = time.monotonic_ns()
            assert control(target, "trip")["blocked"]
            ack_ms = (time.monotonic_ns() - begin) / 1e6
            eventually(lambda: control(target, "status")["dropped_packets"] > before)
            for sock in receivers:
                drain(sock)
            time.sleep(.4)
            assert drain(receivers[i]) == 0, "blocked task still delivered UDP data"
            delivered = drain(receivers[1-i])
            assert delivered > 0, "peer traffic stopped"
            state = control(peer, "status")
            assert not state["blocked"] and state["dropped_packets"] == peer_before
            dropped = control(target, "status")["dropped_packets"] - before
            assert not control(target, "resume")["blocked"]
            eventually(lambda: drain(receivers[i]) > 0)
            samples.append(dict(blocked_index=i, peer_received=delivered,
                                dropped=dropped, trip_ack_ms=round(ack_ms, 3)))
    print(json.dumps(dict(test="isolation", samples=samples)), flush=True)
    print("PASS concurrent_isolation", flush=True)


def receive(conn, length):
    while length:
        data = conn.recv(min(length, 262144))
        if not data:
            raise RuntimeError("short TCP transfer")
        length -= len(data)


def sample(guarded, size):
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        listener.listen()
        listener.settimeout(10)
        with launch("tcp", listener.getsockname()[1], size, guarded) as (task, proc):
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(10)
                receive(conn, 65536)
                start = time.monotonic_ns()
                conn.sendall(b"G")
                receive(conn, size * 1048576)
                elapsed = time.monotonic_ns() - start
                conn.sendall(b"D")
                cpu = int.from_bytes(conn.recv(8, socket.MSG_WAITALL), "big")
                assert cpu > 0 and elapsed > 0
            if guarded:
                eventually(lambda: control(task, "status")["leader_exited"])
                state = control(task, "status")
                assert state["allowed_bytes"] >= size * 1048576 and not state["blocked"]
                assert state["dropped_packets"] == 0
            else:
                assert proc.wait(timeout=5) == 0
    return dict(guarded=guarded, mib_s=round(size * 1e9 / elapsed, 2),
                sender_cpu_ms=round(cpu / 1e6, 3), elapsed_ms=round(elapsed / 1e6, 3))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline-only", action="store_true")
    parser.add_argument("--rounds", type=int, default=5, choices=range(1, 21))
    parser.add_argument("--mib", type=int, default=64, choices=[8, 32, 64, 128, 256])
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    if not args.baseline_only:
        if os.geteuid() or not os.getenv("SUDO_UID"):
            raise SystemExit("Run with sudo from a regular account")
        isolation()
    rows = []
    for i in range(args.rounds):
        order = [False] if args.baseline_only else [bool(i % 2), not bool(i % 2)]
        for guarded in order:
            rows.append(dict(round=i+1, **sample(guarded, args.mib)))
    result = dict(kernel=platform.release(), mib=args.mib, samples=rows)
    for flag, name in [(False, "baseline"), (True, "guarded")]:
        group = [r for r in rows if r["guarded"] == flag]
        if group:
            result[name] = {k: median(r[k] for r in group) for k in ("mib_s", "sender_cpu_ms")}
    if not args.baseline_only:
        result["throughput_change_pct"] = round(100 * (result["guarded"]["mib_s"] /
                                                        result["baseline"]["mib_s"] - 1), 2)
    print(json.dumps(result), flush=True)
    print("PASS baseline" if args.baseline_only else "PASS paired_tcp", flush=True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        worker(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    else:
        main()
