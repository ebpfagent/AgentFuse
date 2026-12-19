"""Exercise CPU and memory alerts with a bounded local workload."""
import json
import os
import subprocess
import sys
import uuid

from runtime_smoke import BIN, OBJ, eventually

WORKER = """
import mmap, time
with mmap.mmap(-1, 48 * 1024 * 1024) as buf:
    for i in range(0, len(buf), 4096):
        buf[i] = 1
    end = time.monotonic() + 4
    while time.monotonic() < end:
        pass
time.sleep(5)
"""


def main():
    task = "resources-" + uuid.uuid4().hex[:12]
    env = dict(os.environ, AGENTFUSE_CPU_WARN_PCT="10", AGENTFUSE_MEM_WARN_MIB="32")
    uid = os.getenv("SUDO_UID", "65534")
    gid = os.getenv("SUDO_GID", "65534")
    proc = subprocess.Popen([BIN, "run", task, OBJ, "10000000", "60000", uid, gid,
                             "--", sys.executable, "-c", WORKER], env=env)

    def matches(active):
        if proc.poll() is not None:
            raise RuntimeError(f"supervisor exited early with {proc.returncode}")
        rows = json.loads(subprocess.check_output([BIN, "list", "--json"], timeout=3))
        row = next((r for r in rows if r["task_id"] == task), {})
        metrics = row.get("resources", {})
        assert row.get("blocked") is not True, row
        if metrics.get("cpu_alert") is active and metrics.get("memory_alert") is active:
            assert row["blocked"] is False
            print(json.dumps(metrics))
            return True
        return False

    try:
        eventually(lambda: matches(True), seconds=5)
        eventually(lambda: matches(False), seconds=8)
    finally:
        if proc.poll() is None:
            proc.terminate()
        assert proc.wait(timeout=15) == 0

    data = subprocess.check_output([BIN, "logs", task], timeout=3)
    events = [json.loads(line) for line in data.splitlines()]
    for source in ("cpu", "memory"):
        records = [r for r in events if r["source"] == source]
        assert [r["event"] for r in records] == ["resource_high", "resource_recovered"], records
        assert all(r["blocked"] is False and r["resources"] for r in records)
    print("PASS task_resources")


if __name__ == "__main__":
    main()
