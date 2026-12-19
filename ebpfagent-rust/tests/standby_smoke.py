"""Validate fail-closed handover on loopback with a finite UDP sender."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from runtime_smoke import BIN, OBJ, control, eventually
from task_bench import drain


def case(mode, uid, gid):
    task = "standby-" + uuid.uuid4().hex[:12]
    endpoint = Path("/run/agentfuse") / (task + ".sock")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, tempfile.TemporaryFile(mode="w+") as log:
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        proc = subprocess.Popen(
            [str(BIN), "run", task, str(OBJ), "1000000000", "60000", str(uid), str(gid),
             "--", sys.executable, str(Path(__file__).with_name("task_bench.py").resolve()),
             "--worker", "udp", str(sock.getsockname()[1]), "0"],
            env=dict(os.environ, AGENTFUSE_STANDBY="1"), stdout=log, stderr=log)
        try:
            eventually(endpoint.exists)
            eventually(lambda: drain(sock) > 0)
            assert control(task, "status")["standby_enabled"]
            if mode == "normal":
                proc.terminate()
                proc.wait(timeout=13)
                assert proc.returncode == 0 and not endpoint.exists()
            else:
                if mode == "blocked":
                    assert control(task, "trip")["blocked"]
                    eventually(lambda: control(task, "status")["dropped_packets"] > 0)
                    drain(sock)
                proc.kill()
                proc.wait(timeout=3)
                eventually(lambda: control(task, "inspect")["standby_block_confirmed"], seconds=3)
                if mode == "open":
                    time.sleep(.1)
                    drain(sock)
                time.sleep(.6)
                assert control(task, "inspect")["populated"]
                assert drain(sock) == 0, "UDP data reached receiver during takeover"
                eventually(lambda: control(task, "inspect")["cleanup_eligible"], seconds=12)
                assert control(task, "cleanup")["cleaned"]
                assert not endpoint.exists()
            print("PASS standby_" + mode, flush=True)
        except BaseException:
            log.seek(0)
            print(log.read(), task, file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=14)


if __name__ == "__main__":
    uid, gid = int(os.getenv("SUDO_UID", "0")), int(os.getenv("SUDO_GID", "0"))
    if not __debug__ or os.geteuid() or not uid or not gid:
        raise SystemExit("Run with sudo from a regular user, without -O")
    for scenario in ("open", "blocked", "normal"):
        case(scenario, uid, gid)
