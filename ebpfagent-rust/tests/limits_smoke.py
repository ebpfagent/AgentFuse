"""Check per-task quotas without exhausting host memory."""
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

from runtime_smoke import BIN, OBJ, eventually


def workload():
    # pids.max=1 includes this single-threaded worker.
    try:
        pid = os.fork()
    except OSError as exc:
        if exc.errno != errno.EAGAIN:
            raise
    else:
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
        raise RuntimeError("unexpected fork success")
    end = time.monotonic() + 3
    while time.monotonic() < end:
        pass
    time.sleep(2)


def main():
    task = "limits-" + uuid.uuid4().hex[:12]
    cg = Path("/sys/fs/cgroup/agentfuse") / task
    env = dict(os.environ, AGENTFUSE_CPU_MAX_PCT="25",
               AGENTFUSE_MEM_MAX_MIB="128", AGENTFUSE_PIDS_MAX="1")
    uid = os.getenv("SUDO_UID", "65534")
    gid = os.getenv("SUDO_GID", "65534")
    proc = subprocess.Popen([BIN, "run", task, OBJ, "10000000", "60000", uid, gid,
                             "--", sys.executable, str(Path(__file__).resolve()), "--worker"],
                            env=env)

    def observed():
        if proc.poll() is not None:
            raise RuntimeError(f"supervisor stopped with {proc.returncode}")
        rows = json.loads(subprocess.check_output([BIN, "list", "--json"], timeout=3))
        row = next((r for r in rows if r["task_id"] == task), {})
        limits = row.get("resources", {}).get("limits", {})
        if not limits.get("cpu_throttled_periods") or not limits.get("pids_denied"):
            return False
        assert row["blocked"] is False
        assert limits["memory_max_bytes"] == 128 * 1024 * 1024
        assert limits["pids_current"] == 1
        assert limits["oom_kills"] == 0
        print(json.dumps(limits))
        return True

    try:
        eventually(observed, seconds=5)
        for name, expected in [("cpu.max", "25000 100000"), ("memory.max", "134217728"),
                               ("pids.max", "1")]:
            assert (cg / name).read_text().strip() == expected, name
    finally:
        if proc.poll() is None:
            proc.terminate()
        assert proc.wait(timeout=12) == 0

    logs = subprocess.check_output([BIN, "logs", task], timeout=3)
    events = [json.loads(line) for line in logs.splitlines()]
    for name in ("cpu_throttled", "pids_denied"):
        assert any(e["event"] == name and e["resources"]["delta"] > 0 for e in events)
    assert not cg.exists()
    print("PASS task_limits")


if __name__ == "__main__":
    if "--worker" in sys.argv:
        workload()
    else:
        main()
