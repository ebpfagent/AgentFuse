"""Exercise supervisor loss with a short-lived, network-free child."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid
from runtime_smoke import BIN, OBJ, control, eventually


def main():
    uid = int(os.getenv("SUDO_UID", "0"))
    gid = int(os.getenv("SUDO_GID", "0"))
    if os.geteuid() or not uid or not gid or not __debug__:
        raise SystemExit("Run with sudo from a regular account, without -O")
    task = "orphan-" + uuid.uuid4().hex[:16]
    paths = [Path("/run/agentfuse") / (task + suffix) for suffix in (".sock", ".lock")]
    paths.append(Path("/sys/fs/cgroup/agentfuse") / task)
    journal = Path("/var/lib/agentfuse") / (task + ".json")

    def scan():
        output = subprocess.check_output([BIN, "recoveries"], timeout=4)
        return [r["state"] for r in json.loads(output) if r["task_id"] == task]

    def refuse():
        result = subprocess.run([str(BIN), "cleanup", task], capture_output=True, timeout=3)
        assert result.returncode != 0 and all(p.exists() for p in paths), result.stderr

    with tempfile.TemporaryFile(mode="w+") as log:
        proc = subprocess.Popen([str(BIN), "run", task, str(OBJ), "10000000", "60000",
                                 str(uid), str(gid), "--", "/bin/sleep", "6"],
                                stdout=log, stderr=log)
        try:
            eventually(paths[0].exists)
            assert control(task, "status")["ok"]
            state = control(task, "inspect")
            assert state["supervisor_lock_held"] and state["populated"]
            refuse()
            assert scan() == ["locked"]
            original = journal.read_bytes()
            proc.kill()
            proc.wait(timeout=3)
            state = control(task, "inspect")
            assert scan() == ["orphan_running"]
            assert not state["supervisor_lock_held"] and state["populated"]
            refuse()
            eventually(lambda: control(task, "inspect")["cleanup_eligible"], seconds=10)
            assert scan() == ["cleanup_candidate"]
            assert control(task, "cleanup")["cleaned"]
            assert not any(p.exists() for p in paths)
            assert scan() == []
            assert original == journal.read_bytes()
        except BaseException:
            log.seek(0)
            print(log.read())
            print("Task ID:", task)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=12)
    print("PASS orphan_cleanup")


if __name__ == "__main__":
    main()
