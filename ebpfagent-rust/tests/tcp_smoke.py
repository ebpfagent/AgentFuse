"""TCP established-connection isolation test for the Rust executor.
Run: sudo python3 tests/tcp_smoke.py [--ipv6]
"""
import json
import os
from pathlib import Path
import platform
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from runtime_smoke import BIN, OBJ, control, eventually


def worker(host, port):
    # A single connection is created inside the protected cgroup; no reconnects.
    with socket.create_connection((host, port), timeout=3) as conn:
        conn.settimeout(.5)
        end = time.monotonic() + 16
        while time.monotonic() < end:
            conn.sendall(b"task\n")
            time.sleep(.03)


class Receiver(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, host, family):
        self.address_family = family
        self.lock = threading.Lock()
        self.records = []
        self.serial = 0
        super().__init__((host, 0), Handler)

    def snapshot(self, label):
        with self.lock:
            return [cid for cid, value in self.records if value == label]


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        with self.server.lock:
            self.server.serial += 1
            cid = self.server.serial
        for line in self.rfile:
            with self.server.lock:
                self.server.records.append((cid, line.strip()))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        worker(sys.argv[2], int(sys.argv[3]))
        return
    uid = int(os.environ.get("SUDO_UID", "0"))
    gid = int(os.environ.get("SUDO_GID", "0"))
    if os.geteuid() != 0 or not uid or not gid:
        raise SystemExit("Run using sudo from a non-root Linux account.")
    ipv6 = "--ipv6" in sys.argv
    host = "::1" if ipv6 else "127.0.0.1"
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    task = "tcp-" + uuid.uuid4().hex[:16]
    with Receiver(host, family) as server, tempfile.TemporaryFile(mode="w+") as log:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        proc = subprocess.Popen([str(BIN), "run", task, str(OBJ), "1000000000", "60000",
                                 str(uid), str(gid), "--", sys.executable,
                                 str(Path(__file__).resolve()), "--worker", host, str(port)],
                                stdout=log, stderr=log)
        report = None
        try:
            def ready():
                if proc.poll() is not None:
                    raise RuntimeError("supervisor exited before readiness")
                return Path(f"/run/agentfuse/{task}.sock").exists()
            eventually(ready)
            eventually(lambda: len(server.snapshot(b"task")) >= 5)
            connection_id = server.snapshot(b"task")[0]
            assert control(task, "trip")["blocked"]
            eventually(lambda: control(task, "status")["dropped_packets"] > 0)
            # Allow packets sent before the trip to reach the receiver.
            time.sleep(.5)
            count = len(server.snapshot(b"task"))
            time.sleep(.6)
            assert len(server.snapshot(b"task")) == count, "payload arrived during block interval"
            with socket.create_connection((host, port), timeout=2) as outside:
                outside.sendall(b"outside\n")
            eventually(lambda: bool(server.snapshot(b"outside")))
            before = control(task, "status")
            started = time.monotonic()
            assert not control(task, "resume")["blocked"]
            eventually(lambda: len(server.snapshot(b"task")) > count, seconds=6)
            elapsed = time.monotonic() - started
            ids = set(server.snapshot(b"task"))
            assert ids == {connection_id}, "recovery used a different TCP connection"
            report = {"test": "tcp_ipv6" if ipv6 else "tcp_ipv4", "kernel": platform.release(),
                      "received_before_resume": count, "dropped_packets": before["dropped_packets"],
                      "resume_observation_seconds": round(elapsed, 4), "same_connection": True}
        except BaseException:
            log.flush()
            log.seek(0)
            print(log.read(), file=sys.stderr)
            raise
        finally:
            # Finite worker; do not detach while protected processes remain live.
            try:
                if proc.poll() is None:
                    control(task, "resume")
                    eventually(lambda: control(task, "status")["leader_exited"], seconds=20)
                    assert control(task, "shutdown")["ok"]
                    proc.wait(timeout=3)
                assert proc.returncode == 0, "supervisor failed"
            finally:
                server.shutdown()
                thread.join(timeout=2)
        print(json.dumps(report), flush=True)
        print("PASS " + report["test"], flush=True)


if __name__ == "__main__":
    main()
