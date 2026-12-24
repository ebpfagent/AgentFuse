use anyhow::{bail, Context, Result};
use std::process::Command;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let action = args.next().unwrap_or_else(|| "build".to_string());
    let forwarded: Vec<String> = args.collect();

    match action.as_str() {
        "build-ebpf" => build_ebpf(),
        "build-user" => build_user(),
        "test" => test_policy(),
        "build" => {
            build_ebpf()?;
            build_user()
        }
        "run" => {
            build_ebpf()?;
            build_user()?;
            run_user(&forwarded)
        }
        other => bail!("unknown xtask command: {other}"),
    }
}

// 内核目标没有宿主机的标准库，用当前工具链的 rust-src 编译 core。
fn build_ebpf() -> Result<()> {
    run(
        Command::new("cargo").args([
            "build",
            "--locked",
            "-p",
            "agentfuse-ebpf",
            "--release",
            "--target",
            "bpfel-unknown-none",
            "-Z",
            "build-std=core",
        ]),
        "eBPF build",
    )
}

fn build_user() -> Result<()> {
    run(
        Command::new("cargo").args([
            "build",
            "--locked",
            "--release",
            "-p",
            "agentfuse-collector",
        ]),
        "collector build",
    )
}

fn test_policy() -> Result<()> {
    run(
        Command::new("cargo").args(["test", "--locked", "-p", "agentfuse-collector"]),
        "policy tests",
    )
}

fn run_user(forwarded: &[String]) -> Result<()> {
    // 构建以普通用户身份完成，加载探针时才通过 sudo 启动采集器。
    let mut command = Command::new("sudo");
    command.args([
        "-E",
        "target/release/agentfuse-collector",
        "target/bpfel-unknown-none/release/agentfuse-ebpf",
    ]);
    command.args(forwarded);
    run(&mut command, "collector run")
}

fn run(command: &mut Command, label: &str) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("failed to start {label}"))?;
    if !status.success() {
        bail!("{label} failed with status {status}");
    }
    Ok(())
}
