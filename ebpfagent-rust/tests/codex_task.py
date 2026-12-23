"""Opt-in single Codex turn. Requires a logged-in non-root WSL account."""
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import uuid

from runtime_smoke import BIN, OBJ


def main():
    if os.geteuid() == 0 or len(sys.argv) != 2:
        raise SystemExit("Run as the logged-in user: python3 tests/codex_task.py PATH_TO_WALLET_CODEX")
    cli = shutil.which("codex")
    if not cli or subprocess.run([cli, "login", "status"], capture_output=True).returncode:
        raise SystemExit("SKIP no authenticated WSL Codex CLI; no turn started")
    client = Path(sys.argv[1]).resolve(strict=True)
    task = "codex-" + uuid.uuid4().hex
    home = pwd.getpwuid(os.getuid()).pw_dir
    # Only the unprivileged child receives the user's CLI environment.
    command = ["/usr/bin/env", "-i", "HOME=" + home, "PATH=" + str(Path(cli).parent) + ":/usr/bin:/bin"]
    if "CODEX_HOME" in os.environ:
        command.append("CODEX_HOME=" + os.environ["CODEX_HOME"])
    subprocess.run(["sudo", "-v"], check=True)
    with tempfile.TemporaryDirectory() as cwd, tempfile.TemporaryFile(mode="w+") as events:
        # Wait for collector readiness before exec. stdout carries only the Go report.
        gate = 'import os,sys;print(os.getpid(),flush=True);os.read(0,1)==b"!" or sys.exit(2);os.execv(sys.argv[1],sys.argv[1:])'
        proc = subprocess.Popen(["sudo", "-n", BIN, "run", task, OBJ, "100000000", "60000",
                                 str(os.getuid()), str(os.getgid()), "--", *command, sys.executable,
                                 "-c", gate, client, "-cwd", cwd, "-timeout", "60s"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        col = None
        try:
            pid = int(proc.stdout.readline())
            binding = json.loads(subprocess.check_output(["sudo", "-n", BIN, "binding", task, "120"]))["task_bindings"][0]
            col = subprocess.Popen(["sudo", "-n", BIN.with_name("agentfuse-collector"),
                                    OBJ.with_name("agentfuse-ebpf"), "--task-id", task,
                                    "--all-processes", "--guard-events"], stdout=events,
                                   stderr=subprocess.PIPE, text=True)
            ready = json.loads(col.stderr.readline())
            assert ready["event"] == "collector_ready" and ready["cgroup_id"] == binding["cgroup_id"]
            # The gate reads exactly one byte. Go receives the remaining prompt.
            proc.stdin.write("!Reply only with OK. Do not run tools or edit files.\n")
            proc.stdin.close()
            assert col.wait(timeout=80) == 0
            report = json.loads(proc.stdout.readline())
            summary = json.loads(col.stderr.read().splitlines()[-1])
            assert summary["identity_rejected"] == summary["ring_drops"] == 0
            events.seek(0)
            rows = [json.loads(line) for line in events]
            assert all(r["cgroup_id"] == binding["cgroup_id"] and r["task_id"] == task
                       and r["boot_id"] == binding["boot_id"] for r in rows)
            assert any(r["tgid"] == pid and r.get("event_type") == "execve" for r in rows)
            usage = report.get("usage") or {}
            assert report.get("status") == "completed" and report.get("usage_updates", 0) > 0
            assert usage["totalTokens"] == usage["inputTokens"] + usage["outputTokens"] > 0
            assert 0 <= usage["cachedInputTokens"] <= usage["inputTokens"]
            print(json.dumps(dict(kind="codex_task_observation", binding=binding, launcher_tgid=pid,
                                  events=len(rows), total_tokens=usage["totalTokens"],
                                  cached_input=usage["cachedInputTokens"], billable=False)))
        finally:
            proc.stdin.close()
            if proc.poll() is None:
                subprocess.run(["sudo", "-n", BIN, "shutdown", task], capture_output=True, timeout=5)
                proc.wait(timeout=75)
            if col and col.poll() is None:
                col.terminate()
                col.wait(timeout=5)


if __name__ == "__main__":
    main()
