"""Check that a descendant outliving its leader contributes to the final totals."""
import json
import os
import subprocess
import sys
import uuid

from runtime_smoke import BIN, OBJ, eventually


WORKER = """
import os, socket, time
if os.fork():
    os._exit(7)
time.sleep(1.2)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.sendto(b'x' * 128, ('127.0.0.1', 49152))
"""


def main():
    task = "history-" + uuid.uuid4().hex[:12]
    uid = os.getenv("SUDO_UID", "65534")
    gid = os.getenv("SUDO_GID", "65534")

    def history():
        data = subprocess.check_output([BIN, "history", task], timeout=3)
        return [json.loads(line) for line in data.splitlines()]

    proc = subprocess.Popen([BIN, "run", task, OBJ, "10000000", "60000", uid, gid,
                             "--", sys.executable, "-c", WORKER])
    try:
        eventually(history, seconds=7)
        row, = history()
        assert row["task_id"] == task and row["leader_exit_code"] == 7, row
        assert row["leader_signal"] is None and row["duration_ms"] >= 1000, row
        assert row["allowed_packets"] >= 1 and row["allowed_bytes"] >= 128, row
        assert row["cpu_usage_usec"] > 0, row
    finally:
        if proc.poll() is None:
            proc.terminate()
        assert proc.wait(timeout=10) == 0
    assert history() == [row]
    print(json.dumps(row))
    print("PASS task_history")


if __name__ == "__main__":
    main()
