"""Local-only privileged integration test; no paid API or external network.
Run after build: sudo python3 tests/runtime_smoke.py
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone

BLOCK = "ensure_egress_blocked"
ALLOW = "ensure_egress_allowed"
FREEZE = "ensure_target_frozen"
THAW = "ensure_target_thawed"

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target/release/task"
OBJ = ROOT / "target/bpfel-unknown-none/release/agentfuse-task-ebpf"


def worker(mode, port):
    if mode == "file":
        with tempfile.TemporaryFile() as f:
            end = time.monotonic() + 2
            while time.monotonic() < end:
                f.seek(0)
                f.write(b"x" * 1048576)
                f.flush()
                time.sleep(.02)
    else:
        # Network sockets are created by a descendant, not the task leader.
        code = '''import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
end=time.monotonic()+8
while time.monotonic()<end:
 try: s.sendto(b'x'*1024,('127.0.0.1',PORT))
 except OSError: pass
 time.sleep(.02)
'''.replace("PORT", str(port))
        subprocess.run([sys.executable, "-c", code], check=True)


def control(task, op):
    result = subprocess.run([str(BIN), op, task], text=True, capture_output=True, check=True)
    return json.loads(result.stdout)


def wire(task, incident="incident", phase="block", actions=None):
    frame = {"schema_version": 2, "target": task,
             "deadline": (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat().replace("+00:00", "Z")}
    if actions is None:
        frame.update(type="capabilities", command_id="probe")
    else:
        frame.update(type="ensure", actions=actions,
                     command_id=f"{incident}/{phase}/" + "+".join(actions))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        s.connect(f"/run/agentfuse/{task}.sock")
        s.sendall(json.dumps(frame).encode() + b"\n")
        # Match Go: wait for the response WITHOUT closing the write half.
        with s.makefile("rb") as reader:
            reply = json.loads(reader.readline(4096))
    assert reply["schema_version"] == 2
    assert reply["command_id"] == frame["command_id"] and reply["target"] == task
    assert set(reply) == {"schema_version", "command_id", "target",
                          "capabilities" if actions is None else "actions"}
    return reply


def confirmed(reply):
    return all(a["state"] == "applied" for a in reply["actions"])


def eventually(fn, seconds=4):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if fn():
            return
        time.sleep(.05)
    raise AssertionError("condition timed out")


def case(mode, server, uid, gid):
    task = f"smoke-{uuid.uuid4().hex[:12]}-{mode}"
    port = server.getsockname()[1]
    limit = 4096 if mode == "auto" else 1000000000
    with tempfile.TemporaryFile(mode="w+") as log:
        p = subprocess.Popen([str(BIN), "run", task, str(OBJ), str(limit), "60000",
                              str(uid), str(gid), "--", sys.executable,
                              str(Path(__file__).resolve()), "--worker", mode, str(port)],
                             stdout=log, stderr=log)
        try:
            def ready():
                if p.poll() is not None:
                    log.seek(0)
                    raise AssertionError(log.read())
                return Path(f"/run/agentfuse/{task}.sock").exists()
            eventually(ready)
            if mode == "file":
                eventually(lambda: control(task, "status")["leader_exited"])
                assert control(task, "status")["allowed_bytes"] == 0
            else:
                eventually(lambda: control(task, "status")["allowed_bytes"] > 0)
                assert not control(task, "shutdown")["ok"], "live task must remain protected"
                if mode == "wire":
                    assert set(wire(task)["capabilities"]) == {BLOCK, ALLOW, FREEZE, THAW}
                    assert confirmed(wire(task, actions=[BLOCK]))
                elif mode == "auto":
                    eventually(lambda: control(task, "status")["blocked"])
                else:
                    assert control(task, "trip")["blocked"]
                eventually(lambda: control(task, "status")["dropped_packets"] > 0)
                # A sender outside the task must still reach the same endpoint.
                server.setblocking(False)
                try:
                    while True:
                        server.recv(65536)
                except BlockingIOError:
                    pass
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outside:
                    outside.sendto(b"outside", ("127.0.0.1", port))
                server.settimeout(2)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    if server.recv(65536) == b"outside":
                        break
                else:
                    raise AssertionError("unrelated sender affected")
                if mode == "manual":
                    old = control(task, "status")["allowed_bytes"]
                    assert not control(task, "resume")["blocked"]
                    eventually(lambda: control(task, "status")["allowed_bytes"] > old)
                elif mode == "wire":
                    assert confirmed(wire(task, actions=[BLOCK, FREEZE]))
                    events = Path(f"/sys/fs/cgroup/agentfuse/{task}/cgroup.events")
                    assert "frozen 1" in events.read_text()
                    # Legacy local resume must not remove the Go-owned hold.
                    assert control(task, "resume")["blocked"]
                    assert confirmed(wire(task, phase="resume", actions=[THAW, ALLOW]))
                    assert "frozen 0" in events.read_text()
                    assert confirmed(wire(task, phase="resume", actions=[THAW, ALLOW]))
                    assert confirmed(wire(task, incident="new", actions=[BLOCK]))
                    assert not confirmed(wire(task, phase="resume", actions=[THAW, ALLOW]))
                    assert control(task, "status")["blocked"]
                    assert confirmed(wire(task, incident="new", phase="resume", actions=[ALLOW]))
                    old = control(task, "status")["allowed_bytes"]
                    eventually(lambda: control(task, "status")["allowed_bytes"] > old)
        finally:
            # Workers are finite. Never detach protection from a live worker.
            if p.poll() is None:
                if mode == "wire":
                    # Best effort only; if recovery fails we leave protection attached.
                    for incident in ("incident", "new"):
                        try:
                            wire(task, incident=incident, phase="resume", actions=[THAW, ALLOW])
                        except (OSError, ValueError, AssertionError):
                            pass
                eventually(lambda: control(task, "status")["leader_exited"], 12)
                assert control(task, "shutdown")["ok"]
                p.wait(timeout=3)
            assert p.returncode == 0
        # Report success only after the supervisor and cgroup have been cleaned up.
        print(f"PASS {mode}", flush=True)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        worker(sys.argv[2], int(sys.argv[3]))
        return
    uid, gid = int(os.environ.get("SUDO_UID", "0")), int(os.environ.get("SUDO_GID", "0"))
    if os.geteuid() != 0 or uid == 0 or gid == 0:
        raise SystemExit("Run using sudo from a non-root Linux account.")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        for mode in ("file", "manual", "auto", "wire"):
            case(mode, server, uid, gid)


if __name__ == "__main__":
    main()
