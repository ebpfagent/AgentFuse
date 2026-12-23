"""Real loopback inference with an isolated, bounded coding exercise. No generated code runs."""
import http.client
import json
import os
from pathlib import Path
import pwd
import select
import shutil
import subprocess
import sys
import tempfile
import uuid

from runtime_smoke import BIN, OBJ, control, eventually, wire, confirmed, BLOCK, ALLOW


def worker(port):
    def ask(prompt, timeout):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            body = dict(model="local", messages=[dict(role="user", content=prompt)],
                        temperature=0, max_tokens=24, stream=False)
            conn.request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
            resp = conn.getresponse()
            assert resp.status == 200, resp.status
            data = json.load(resp)
            u = data["usage"]
            assert u["total_tokens"] == u["prompt_tokens"] + u["completion_tokens"]
            assert min(u["prompt_tokens"], u["completion_tokens"]) > 0
            answer = data["choices"][0]["message"]["content"].strip()
            return dict(usage=u, passed=answer == "42")
        finally:
            conn.close()

    def send(**row):
        print(json.dumps(dict(pid=os.getpid(), **row)), flush=True)

    send(stage="ready")
    if input() != "start":
        return
    prompt = "What does Python print(6*7) output? Reply only with the number."
    result = ask(prompt, 30)
    send(stage="inferred", **result)
    mode = input()
    if mode not in ("retry", "threshold"):
        return
    # Reproducible fault injection: a runaway tool logger after the model response.
    with open(os.devnull, "wb", buffering=0) as sink:
        for _ in range(32 if mode=="retry" else 0):
            sink.write(b"retry tool output\n")
    if input() != "blocked":
        return
    try:
        ask(prompt, 1)
    except (TimeoutError, PermissionError):
        send(stage="denied")
    else:
        raise RuntimeError("model still reachable")
    if input() == "resume":
        send(stage="recovered", **ask(prompt, 30))


def main():
    uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    ctl = pwd.getpwnam("nobody")
    assert os.geteuid() == 0 and uid not in (0, ctl.pw_uid) and gid and __debug__
    task = "local-" + uuid.uuid4().hex[:16]
    threshold = int(sys.argv[3]) if len(sys.argv) == 4 else None
    assert threshold is None or threshold > 0
    port = int(sys.argv[2])
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile(mode="w+") as events:
        base = Path(tmp)
        data = base / "data"
        data.mkdir(mode=0o700)
        os.chown(data, ctl.pw_uid, ctl.pw_gid)
        for src, name in [(sys.argv[1], "client"), (BIN, "task")]:
            shutil.copyfile(src, base / name)
            (base / name).chmod(0o755)
        base.chmod(0o711)

        def run(*args, **kwargs):
            r = subprocess.run(args, cwd=base, user=ctl.pw_uid, group=ctl.pw_gid, extra_groups=[],
                               env={"HOME": str(data), "PATH": "/usr/bin:/bin"}, input="",
                               text=True, capture_output=True, timeout=10, **kwargs)
            assert r.returncode == 0, (r.stderr, r.stdout)
            return r.stdout

        proc = subprocess.Popen([BIN, "run", task, OBJ, "100000000", "60000", str(uid), str(gid),
                                 "--", sys.executable, str(Path(__file__).resolve()), "--worker", str(port)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                env={"AGENTFUSE_CONTROL_UID": str(ctl.pw_uid), "PATH": "/usr/bin:/bin"})
        col = None
        pid = None

        def step(cmd, expected):
            if cmd:
                print(cmd, file=proc.stdin, flush=True)
            assert select.select([proc.stdout], [], [], 40)[0], expected
            r = json.loads(proc.stdout.readline())
            assert r["stage"] == expected and pid in (None, r["pid"])
            return r

        try:
            pid = step(None, "ready")["pid"]
            b = json.loads(subprocess.check_output([BIN, "binding", task, "180"]))["task_bindings"][0]
            fields = run("./task", "probe", task, "--yaml", "--network-only")
            (base / "guard.yml").write_text("scope: local-test\ncurrency: USD\nlimit_micros: 10000000\n"
                "warn_micros: 7500000\ndaily_limit_micros: 3000000\ntimezone: Asia/Shanghai\n"
                "ledger: ./data/wallet.db\nbehavior_block_rules: [io.requests]\n" + fields)
            (base / "analysis.yml").write_text("pipeline: {protocol: jsonl_v2, log_format: json}\n"
                "detect: {max_total_io: 12, resource_window: 10s}\nallow: {min_alert_severity: low}\n"
                "task_bindings: " + json.dumps([b]) + "\n")
            for path in base.glob("*.yml"):
                path.chmod(0o644)
            col = subprocess.Popen([BIN.with_name("agentfuse-collector"), OBJ.with_name("agentfuse-ebpf"),
                                    "--task-id", task, "--all-processes", "--guard-events"],
                                   stdout=events, stderr=subprocess.PIPE, text=True)
            assert json.loads(col.stderr.readline())["cgroup_id"] == b["cgroup_id"]
            first = step("start", "inferred")
            assert not control(task, "status")["blocked"]
            print("threshold" if threshold else "retry", file=proc.stdin, flush=True)
            def captured():
                raw = os.pread(events.fileno(), 1000000, 0)
                return [json.loads(s) for s in raw.split(b"\n")[:-1]]
            eventually(lambda: sum(r.get("event_type") == "write" for r in captured()) >= (1 if threshold else 32) and any(r.get("dst_port") == port for r in captured()))
            rows = captured()
            key = (b["boot_id"], b["cgroup_id"], task, pid)
            assert all((r["boot_id"], r["cgroup_id"], r["task_id"], r["tgid"]) == key for r in rows)
            assert len({r["process_start_boottime_ns"] for r in rows}) == 1
            assert any(r.get("dst_port") == port for r in rows)
            if threshold:
                # Test harness policy only. No currency or priced_usage is fabricated.
                assert first["usage"]["total_tokens"] >= threshold, "sample below test threshold"
                assert confirmed(wire(task, incident=task, actions=[BLOCK]))
            else:
                with tempfile.TemporaryFile(mode="w+") as stream:
                    for r in rows:
                        print(json.dumps(r), file=stream)
                    stream.seek(0)
                    fd = stream.fileno()
                    run("./client", "wallet", "guard", "-config", "guard.yml", "-analysis-config",
                        "analysis.yml", "-events-fd", str(fd), pass_fds=(fd,))
            status = control(task, "status")
            assert status["blocked"] and status["control_hold"] and not status["local_hold"]
            step("blocked", "denied")
            drops = control(task, "status")["dropped_packets"] - status["dropped_packets"]
            assert drops > 0
            if threshold:
                assert confirmed(wire(task, incident=task, phase="resume", actions=[ALLOW]))
            else:
                assert "behavior/io.requests" in run("./client", "wallet", "incidents", "-config", "guard.yml")
                run("./client", "wallet", "resume", "-config", "guard.yml")
            assert not control(task, "status")["blocked"]
            last = step("resume", "recovered")
            assert col.wait(timeout=6) == 0
            summary = json.loads(col.stderr.read().splitlines()[-1])
            assert summary["ring_drops"] == summary["identity_rejected"] == 0
            assert sum(r.get("dst_port") == port and r.get("event_type") == "connect"
                       and r["tgid"] == pid for r in captured()) >= 3
            print(json.dumps(dict(task_id=task, cgroup_id=b["cgroup_id"], tgid=pid,
                boot_id=b["boot_id"], start_ns=rows[0]["process_start_boottime_ns"],
                first=first, drops=drops, resumed=last, trigger="test_token_limit" if threshold else "behavior/io.requests", threshold=threshold,
                source="local_model", billable=False)))
            print("PASS local_model_guard")
        finally:
            proc.stdin.close()
            if col and col.poll() is None:
                col.terminate()
                col.wait(timeout=4)
            proc.terminate()
            proc.wait(timeout=40)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("requires Python assertions")
    if sys.argv[1:2] == ["--worker"]:
        worker(int(sys.argv[2]))
    else:
        main()
