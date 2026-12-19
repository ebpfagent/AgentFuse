"""Verify the task dashboard against a finite, unprivileged workload."""
import json
import os
from pathlib import Path
import subprocess
import uuid

from runtime_smoke import BIN, OBJ, control, eventually, wire, confirmed, BLOCK, ALLOW


def main():
    task = "monitor-" + uuid.uuid4().hex[:12]

    def query(*args):
        return subprocess.check_output([BIN, *args], text=True, timeout=3)

    def current():
        rows = json.loads(query("list", "--json"))
        return next((r for r in rows if r["task_id"] == task), {})

    proc = subprocess.Popen([BIN, "run", task, OBJ, "1000000", "60000",
                             os.getenv("SUDO_UID", "65534"), os.getenv("SUDO_GID", "65534"),
                             "--", "/bin/sleep", "7"])
    try:
        eventually(lambda: current().get("state") == "running")
        assert control(task, "trip")["blocked"]
        eventually(lambda: current().get("state") == "blocked")
        assert task in query("watch")
        assert not control(task, "resume")["blocked"]
        eventually(lambda: current().get("state") == "running")
        assert confirmed(wire(task, actions=[BLOCK]))
        eventually(lambda: current().get("control_hold"))
        assert confirmed(wire(task, phase="resume", actions=[ALLOW]))
        eventually(lambda: current().get("state") == "running")
    finally:
        if proc.poll() is None:
            proc.terminate()
        assert proc.wait(timeout=12) == 0
    assert not current()
    assert not Path(f"/run/agentfuse/{task}.snapshot").exists()
    events = [json.loads(line) for line in query("logs", task).splitlines()]
    assert all(e["ok"] and e["task_id"] == task for e in events)
    assert [(e["source"], e["event"], e["blocked"]) for e in events] == [
        ("lifecycle", "start", False), ("local", "trip", True),
        ("local", "resume", False), ("control_v2", "trip", True),
        ("control_v2", "resume", False), ("lifecycle", "supervisor_exit", None)]
    print("PASS task_monitor")


if __name__ == "__main__":
    main()
