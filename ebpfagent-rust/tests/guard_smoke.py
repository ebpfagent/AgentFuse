"""Exercise the Go wallet and Rust network guard with local traffic only."""
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone

from runtime_smoke import BIN, OBJ, control, eventually


def main():
    uid = int(os.environ.get("SUDO_UID", "0"))
    gid = int(os.environ.get("SUDO_GID", "0"))
    ctl = pwd.getpwnam("nobody")
    behavior = sys.argv[2:] == ["--behavior"]
    freeze = sys.argv[2:] == ["--freeze"]
    if not __debug__ or os.geteuid() or uid in (0, ctl.pw_uid) or not gid or not (len(sys.argv) == 2 or freeze or behavior):
        raise SystemExit("Run sudo python3 tests/guard_smoke.py PATH_TO_GO_BINARY [--freeze | --behavior]")
    task = "guard-" + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        base = Path(tmp)
        data = base / "data"
        data.mkdir(mode=0o700)
        os.chown(data, ctl.pw_uid, ctl.pw_gid)
        for src, name in [(sys.argv[1], "client"), (BIN, "task")]:
            shutil.copyfile(src, base / name)
            (base / name).chmod(0o755)
        base.chmod(0o711)

        def run(*args, stdin="", pass_fds=()):
            result = subprocess.run(args, cwd=base, user=ctl.pw_uid, group=ctl.pw_gid,
                                    extra_groups=[], env={"HOME": str(data), "PATH": "/usr/bin:/bin"},
                                    pass_fds=pass_fds, input=stdin, text=True, capture_output=True, timeout=5)
            assert result.returncode == 0, (args, result.stderr, result.stdout)
            return result.stdout

        def wallet(mode, stdin=""):
            flags = ["-mode", "guard"] if mode in ("validate", "doctor") else []
            return run("./client", "wallet", mode, *flags, "-config", "guard.yml", stdin=stdin)

        def usage(seq, amount):
            return json.dumps(dict(schema_version=2, type="priced_usage", scope="rust-integration",
                                   currency="USD", source_instance=task, sequence=seq,
                                   occurred_at=datetime.now(timezone.utc).isoformat(),
                                   attempt_id=f"test-{seq}", amount_micros=amount)) + "\n"

        server.bind(("127.0.0.1", 0))
        server.settimeout(2)
        port = server.getsockname()[1]
        worker = """import socket, time, sys, os
f = os.open("/dev/null", os.O_WRONLY)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.monotonic() + 12
while time.monotonic() < end:
    try:
        os.write(f, b"test")
        s.sendto(b"guard", ("127.0.0.1", int(sys.argv[1])))
    except OSError:
        pass
    time.sleep(.025)
"""
        leader = "import subprocess,sys; subprocess.run([sys.executable, *sys.argv[1:]], check=True)"
        proc = subprocess.Popen([BIN, "run", task, OBJ, "1000000000", "60000", str(uid), str(gid),
                                 "--", sys.executable, "-c", leader, "-c", worker, str(port)],
                                env={"AGENTFUSE_CONTROL_UID": str(ctl.pw_uid), "PATH": "/usr/bin:/bin"})
        pending = False
        collector = None
        try:
            assert server.recv(32) == b"guard"
            options = [] if freeze else ["--network-only"]
            fields = run("./task", "probe", task, "--yaml", *options)
            assert f"freeze_on_trip: {str(freeze).lower()}" in fields, fields
            binding = control(task, "status")["binding"]
            cg = Path(binding["cgroup"])
            assert binding["target"] == task and binding["cgroup_inode"] == cg.stat().st_ino

            def frozen():
                return "frozen 1" in (cg / "cgroup.events").read_text().splitlines()

            # The sender is the child of the task leader, not the supervisor.
            leader_pid = int(Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text().split()[-1])
            sender = int(Path(f"/proc/{leader_pid}/task/{leader_pid}/children").read_text().strip())
            assert str(sender) in (cg / "cgroup.procs").read_text().split()
            events = tempfile.TemporaryFile(mode="w+")
            binary = BIN.with_name("agentfuse-collector")
            obj = OBJ.with_name("agentfuse-ebpf")
            wrong = subprocess.run([binary, obj, "--pid", str(os.getpid()), "--task-id", task],
                                   capture_output=True, text=True, timeout=3)
            assert wrong.returncode and "does not belong" in wrong.stderr and not wrong.stdout
            collector = subprocess.Popen([binary, obj, *(["--guard-events", "--all-processes"] if behavior else ["--pid", str(sender)]), "--task-id", task, "--action", "log"], stdout=events)
            eventually(lambda: os.fstat(events.fileno()).st_size > 0)
            row = json.loads(os.pread(events.fileno(), 4096, 0).splitlines()[0])
            assert row["task_id"] == task and row["kind"] == "process_event" and row["tgid"] == sender
            assert row["process_start_boottime_ns"] > 0
            assert row["boot_id"] == binding["boot_id"]
            assert row["cgroup_id"] == binding["cgroup_inode"]
            print("PASS child_binding", task, sender, row["cgroup_id"], flush=True)
            if behavior:
                eventually(lambda: os.fstat(events.fileno()).st_size > 14000)
            collector.terminate()
            collector.wait(timeout=4)
            events.seek(0)
            if behavior:
                rows = [json.loads(line) for line in events]
                assert sum(r.get("event_type") == "write" for r in rows) >= 5
            events.close()
            config = base / "guard.yml"

            def configure(daily):
                config.write_text(f"""scope: rust-integration
currency: USD
limit_micros: 10000000
warn_micros: 7500000
daily_limit_micros: {daily}
timezone: Asia/Shanghai
ledger: ./data/wallet.db
{fields}""")
                if behavior:
                    with config.open("a") as output:
                        output.write("behavior_block_rules: [io.requests]\n")
                config.chmod(0o644)

            configure(3000000)
            wallet("validate")
            wallet("doctor")
            if behavior:
                registered = json.loads(subprocess.check_output([BIN, "binding", task, "120"]))["task_bindings"][0]
                assert registered["cgroup_id"] == binding["cgroup_inode"]

                def analyze(inode, live=False):
                    analysis = base / "analysis.yml"
                    analysis.write_text(f"""pipeline: {{protocol: jsonl_v2, log_format: json}}
detect: {{max_total_io: 5, resource_window: 10s}}
allow: {{min_alert_severity: low}}
task_bindings: {json.dumps([dict(registered, cgroup_id=inode)])}
""")
                    analysis.chmod(0o644)
                    if live:
                        # Keep both inputs open until Rust confirms the kernel block.
                        with subprocess.Popen([binary, obj, "--task-id", task, "--all-processes",
                                               "--guard-events"], stdout=subprocess.PIPE) as source:
                            fd = source.stdout.fileno()
                            try:
                                with subprocess.Popen(
                                    ["./client", "wallet", "guard", "-config", "guard.yml",
                                     "-analysis-config", "analysis.yml", "-events-fd", str(fd)],
                                    cwd=base, user=ctl.pw_uid, group=ctl.pw_gid, extra_groups=[],
                                    env={"HOME": str(data), "PATH": "/usr/bin:/bin"},
                                    pass_fds=(fd,), stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE) as guard:
                                    try:
                                        eventually(lambda: control(task, "status")["blocked"])
                                        print("PASS live_behavior", flush=True)
                                    finally:
                                        source.terminate()
                                        source.wait(timeout=3)
                                        try:
                                            out, err = guard.communicate(timeout=4)
                                        except subprocess.TimeoutExpired:
                                            guard.kill()
                                            raise
                                        assert guard.returncode == 0, (out, err)
                            finally:
                                if source.poll() is None:
                                    source.terminate()
                        return
                    with tempfile.TemporaryFile(mode="w+") as stream:
                        for record in rows:
                            stream.write(json.dumps(record) + "\n")
                        stream.seek(0)
                        fd = stream.fileno()
                        return run("./client", "wallet", "guard", "-config", "guard.yml",
                                   "-analysis-config", "analysis.yml", "-events-fd", str(fd),
                                   pass_fds=(fd,))

                analyze(binding["cgroup_inode"] + 1)
                assert not control(task, "status")["blocked"]
                print("PASS mismatch_no_block", flush=True)
                pending = True
                analyze(binding["cgroup_inode"], live=True)
                incidents = wallet("incidents")
                assert "behavior/io.requests" in incidents, incidents
                assert json.loads(wallet("status"))["spent_micros"] == 0
            else:
                wallet("guard", usage(1, 100000))
                assert not control(task, "status")["blocked"]
                pending = True
                wallet("guard", usage(2, 3100000))
            if freeze:
                eventually(frozen)
            else:
                eventually(lambda: control(task, "status")["dropped_packets"] > 0)
            assert frozen() == freeze
            status = control(task, "status")
            assert status["blocked"] and status["control_hold"] and not status["local_hold"]
            assert "block_verified" in wallet("incidents")
            server.setblocking(False)
            try:
                while server.recv(32):
                    pass
            except BlockingIOError:
                pass
            server.settimeout(.25)
            try:
                server.recv(32)
                raise AssertionError("traffic reached receiver while blocked")
            except TimeoutError:
                pass
            dropped = control(task, "status")["dropped_packets"]
            if not freeze:
                assert dropped > status["dropped_packets"]
            assert frozen() == freeze
            if not behavior:
                configure(4000000)
            wallet("resume")
            assert not control(task, "status")["blocked"] and not frozen()
            pending = False
            server.settimeout(2)
            assert server.recv(32) == b"guard"
            assert "resolved" in wallet("incidents")
        finally:
            if collector is not None and collector.poll() is None:
                collector.terminate()
                collector.wait(timeout=4)
            if pending and proc.poll() is None and control(task, "status")["control_hold"]:
                configure(4000000)
                wallet("resume")
            proc.terminate()
            proc.wait(timeout=16)
        assert proc.returncode == 0
        sockets = [Path("/run/agentfuse") / (task + ".sock"), Path(binding["control_socket"])]
        eventually(lambda: not cg.exists() and not any(path.exists() for path in sockets))
        print("PASS task_reclaimed", task)
        print("PASS behavior_zero_spend" if behavior else "PASS wallet_guard_freeze" if freeze else "PASS wallet_guard_network_only", dropped, "drops")


if __name__ == "__main__":
    main()
