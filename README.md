# AgentFuse

AgentFuse 面向 Coding Agent 的资源消耗监控与控制场景，由 Go 业务模块和 Rust 系统执行器组成。

| 目录 | 职责 |
|---|---|
| ebpfagent-go/ | Go 业务模块 |
| ebpfagent-rust/ | 任务隔离、网络统计、熔断与控制执行 |

## Rust 模块

Rust 执行器基于 Aya/eBPF 和 cgroup v2，为新建任务提供独立的出站网络统计与控制，并通过本地 socket 接收控制命令。

```bash
cd ebpfagent-rust
cargo run --locked -p xtask -- build
cargo test --locked -p agentfuse-collector
sudo python3 tests/runtime_smoke.py
```

环境准备、使用方法和适用范围见 [Rust 说明](ebpfagent-rust/README.md)。接口见 [控制协议](ebpfagent-rust/CONTROL_PROTOCOL.md)，验证结果见 [验证记录](ebpfagent-rust/VALIDATION.md)。

当前 Rust 已完成编译和单元测试验证，完整内核运行验收及 Go 实际联调仍待完成。原系统调用采集工程的历史实现保留在 Git 提交记录中。
