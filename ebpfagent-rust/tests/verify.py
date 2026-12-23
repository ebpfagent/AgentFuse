"""Run from a regular account. Only runtime cases use sudo."""
import argparse
import datetime
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
BUILD = [
    ("format", "cargo fmt --all -- --check"),
    ("unit", "cargo test --locked -p agentfuse-collector"),
    ("clippy", "cargo clippy --locked -p agentfuse-collector --all-targets -- -D warnings"),
    ("build", "cargo run --locked -p xtask -- build"),
    ("doctor", "target/release/task doctor"),
]
CASES = [
    ("runtime_smoke", "file manual auto wire"),
    ("tcp_smoke", "tcp_ipv4"),
    ("tcp_smoke --ipv6", "tcp_ipv6"),
    ("identity_smoke", "process_identity"),
    ("tree_smoke", "task_trees"),
    ("access_smoke", "control_probe delegated_access"),
    ("monitor_smoke", "task_monitor"),
    ("resources_smoke", "task_resources"),
    ("limits_smoke", "task_limits"),
    ("history_smoke", "task_history"),
    ("shutdown_smoke", "deferred_shutdown"),
    ("orphan_smoke", "orphan_cleanup"),
    ("standby_smoke", "standby_open standby_blocked standby_normal"),
    ("task_bench", "concurrent_isolation paired_tcp"),
]


def version(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL,
                                       timeout=15).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def classify(code, output, required):
    lines = set(output.splitlines())
    missing = [key for key in required if "PASS " + key not in lines]
    return ("FAIL" if code or missing else "PASS"), missing


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-only", action="store_true")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run as a regular user. Runtime checks request sudo separately.")
    os.chdir(ROOT)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = ROOT / "target" / "verification" / (stamp + "-" + str(os.getpid()))
    folder.mkdir(mode=0o700, parents=True)
    print(folder, flush=True)
    rows = []
    report = dict(revision=version("git", "rev-parse", "HEAD"),
                  changes=version("git", "status", "--short", "--", "."),
                  kernel=platform.release(), arch=platform.machine(),
                  rust=version("rustc", "--version"), python=platform.python_version(),
                  started_utc=stamp, cases=rows)

    def save():
        tmp = folder / "report.tmp"
        tmp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        tmp.replace(folder / "report.json")
        lines = ["# AgentFuse Rust 验证记录", "",
                 "提交 " + str(report["revision"]), "",
                 "内核 " + report["kernel"] + " / " + report["arch"], "",
                 "状态 " + report["status"], "",
                 "| 检查项 | 结果 | 耗时（秒） |", "|---|---|---:|"]
        env = report.get("environment", {})
        lines[2:2] = ["系统 " + str(env.get("distribution", "未检测")), "",
                      "Rust 单元测试通过数 " + str(report.get("unit_passed", "未统计")), "",
                      "构建警告详见 build.log。" if report.get("build_warning") else "", ""]
        for row in rows:
            lines.append("| {} | {} | {} |".format(row["name"], row["status"], row["seconds"]))
        (folder / "report.md").write_text("\n".join(lines) + "\n")

    def run(name, cmd, required=(), skip=None):
        start = time.monotonic()
        result = dict(name=name, command=cmd, status="SKIP", seconds=0)
        rows.append(result)
        if skip:
            result["reason"] = skip
        else:
            print("RUN", name, flush=True)
            try:
                cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, errors="replace", timeout=180 if required else 900)
                code, output = cp.returncode, cp.stdout
            except subprocess.TimeoutExpired as exc:
                code, output = 124, (exc.stdout or b"").decode(errors="replace") + "\nTimeout"
            except OSError as exc:
                code, output = 127, str(exc)
            result["status"], result["missing"] = classify(code, output, required)
            result["code"] = code
            result["seconds"] = round(time.monotonic() - start, 3)
            (folder / (name + ".log")).write_text(output)
            if name == "unit" and code == 0:
                report["unit_passed"] = sum(map(int, re.findall(r"test result: ok\. (\d+) passed", output)))
                if not report["unit_passed"]:
                    result["status"] = "FAIL"
            if name == "build":
                report["build_warning"] = "warning:" in output
            if name == "doctor" and code == 0:
                report["environment"] = json.loads(output)
            if result["status"] == "FAIL":
                print(output[-1500:], result["missing"], flush=True)
        print(result["status"], name, flush=True)
        save()
        return result["status"] == "PASS"

    report["status"] = "RUNNING"
    save()
    try:
        passed = {}
        for name, cmd in BUILD:
            reason = "build failed" if name == "doctor" and not passed["build"] else None
            passed[name] = run(name, cmd.split(), skip=reason)
        skip = "build-only" if args.build_only else None
        if not skip and not passed["build"]:
            skip = "build failed"
        if not skip and (not shutil.which("sudo") or subprocess.call(["sudo", "-v"])):
            skip = "sudo unavailable"
        for case, required in CASES:
            script, *flags = case.split()
            name = script + ("_ipv6" if flags else "")
            cmd = ["sudo", "-n", "python3", "-B", "tests/" + script + ".py", *flags]
            run(name, cmd, required.split(), skip)
        failed = any(r["status"] == "FAIL" for r in rows)
        report["status"] = "FAIL" if failed else ("PARTIAL" if skip else "PASS")
    finally:
        if report["status"] == "RUNNING":
            report["status"] = "INTERRUPTED"
        save()
    print(report["status"], folder / "report.md")
    return int(failed or (skip is not None and not args.build_only))


if __name__ == "__main__":
    sys.exit(main())
