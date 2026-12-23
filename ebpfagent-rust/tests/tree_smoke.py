"""Two live task trees. Optional --codex PATH runs the CLI offline as the task UID."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

from runtime_smoke import BIN, OBJ, control

LEADER = """
import os,sys,subprocess
print(os.getpid(), flush=True)
if sys.stdin.readline().strip() != 'start':
    sys.exit(1)
if len(sys.argv)>1:
    subprocess.run([sys.argv[1], '--version'], check=True, timeout=6)
if os.fork():
    os._exit(0)
import time,socket
time.sleep(.25)
s=socket.socket(socket.AF_INET6)
s.connect_ex(('::1', 49783))
os.write(1, ('child %s\\n'%os.getpid()).encode())
time.sleep(.3)
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--codex", type=Path)
    args = parser.parse_args()
    uid = os.environ.get("SUDO_UID", "65534")
    gid = os.environ.get("SUDO_GID", "65534")
    tasks = []
    assert os.geteuid() == 0 and int(uid) > 0
    try:
        for index in range(2):
            name = "tree-" + uuid.uuid4().hex[:10]
            cpu, mem, pids = (25, 128, 4) if index == 0 else (70, 512, 128)
            extra = [args.codex.resolve()] if index and args.codex else []
            proc = subprocess.Popen([BIN, "run", name, OBJ, "100000000", "60000", uid, gid,
                                     "--", sys.executable, "-c", LEADER, *extra],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                    env=dict(PATH="/usr/bin:/bin", HOME="/nonexistent",
                                             AGENTFUSE_CPU_MAX_PCT=str(cpu), AGENTFUSE_MEM_MAX_MIB=str(mem),
                                             AGENTFUSE_PIDS_MAX=str(pids)))
            item = dict(name=name, proc=proc)
            tasks.append(item)
            item["leader"] = int(proc.stdout.readline())
            cg = Path("/sys/fs/cgroup/agentfuse") / name
            assert int((cg / "pids.max").read_text()) == pids
            assert int((cg / "memory.max").read_text()) == mem * 1048576
            quota, period = map(int, (cg / "cpu.max").read_text().split())
            assert quota * 100 == cpu * period
            b = json.loads(subprocess.check_output([BIN, "binding", name]))["task_bindings"][0]
            assert b["task_id"] == name and b["cgroup_id"] == cg.stat().st_ino
            item["binding"] = b
            item["out"] = tempfile.TemporaryFile(mode="w+")
            col = subprocess.Popen([BIN.with_name("agentfuse-collector"), OBJ.with_name("agentfuse-ebpf"),
                                    "--task-id", name, "--all-processes", "--guard-events"],
                                   stdout=item["out"], stderr=subprocess.PIPE, text=True)
            item["col"] = col
            ready = col.stderr.readline()
            assert '"collector_ready"' in ready, ready + (col.stderr.read() if col.poll() is not None else "")
        for item in tasks:
            item["proc"].stdin.write("start\n")
            item["proc"].stdin.close()
        for item in tasks:
            col, name = item["col"], item["name"]
            assert col.wait(timeout=12) == 0, col.stderr.read()
            summary = json.loads(col.stderr.read().splitlines()[-1])
            assert summary["ring_drops"] == summary["identity_rejected"] == 0, summary
            assert subprocess.run([BIN, "binding", name], capture_output=True).returncode != 0
            streams = defaultdict(list)
            item["out"].seek(0)
            for row in map(json.loads, item["out"]):
                assert row["task_id"] == name and row["cgroup_id"] == item["binding"]["cgroup_id"]
                streams[row["tgid"]].append(row)
            assert len(streams) >= 2 and item["leader"] in streams, summary
            assert len({r[0]["stream_id"] for r in streams.values()}) == len(streams)
            assert any(r.get("dst_port") == 49783 and pid != item["leader"]
                       for pid, rows in streams.items() for r in rows)
            for rows in streams.values():
                assert len({(r["stream_id"], r["process_start_boottime_ns"]) for r in rows}) == 1
                assert [r["sequence"] for r in rows] == list(range(1, len(rows)+1))
                assert rows[-1]["kind"] == "process_exit", (summary, rows[-1])
            if args.codex and item is tasks[1]:
                version = item["proc"].stdout.readline().strip()
                assert "codex" in version and any(r.get("event_type") == "execve"
                                                for rows in streams.values() for r in rows), version
                print("PASS offline_cli", version)
            print(name, summary)
        print("PASS task_trees")
    finally:
        for item in tasks:
            proc = item["proc"]
            proc.stdin.close()
            if "col" in item and item["col"].poll() is None:
                item["col"].terminate()
                item["col"].wait(timeout=4)
            if proc.poll() is None:
                control(item["name"], "shutdown")
                proc.wait(timeout=12)


if __name__ == "__main__":
    main()
