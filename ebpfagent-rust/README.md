# AgentFuse / ebpfagent-rust（Rust 任务防护原型）

在原 Rust/Aya 项目基础上另建的工程，未覆盖原始源码。当前推荐入口是 `task`。旧的 `agentfuse-collector` / syscall 探针保留作研究对照，其 write 事件可能包含文件写入，不能作为准确网络统计。

## 当前实现

新增 Go v1/v2 JSON 控制协议、冻结/解冻和持久事故记录，详见 [控制协议说明](CONTROL_PROTOCOL.md)。旧文本控制接口仍可用。

- 每个任务独立 cgroup v2；启动命令在 exec 前归组，后续子进程继承。
- Rust eBPF cgroup egress 程序统计允许/丢弃的网络字节与包数。
- Rust 用户态约每 25ms 汇总计数，按近似固定窗口字节阈值自动熔断。
- 手动 trip / resume；通过更新内核 map 丢弃/恢复该任务的出站 IP 包。
- 本地 Unix socket 控制与 JSON 回执，供后续 Go 网关对接。
- 普通用户身份运行任务，移除附加组并设置 no_new_privs。该方式不是完整安全沙箱。

不从 HTTPS 推断 Token，不把网络字节当费用。当前没有实现模型降级、上下文清理、Go 网关联调，也未证明在 openEuler 上可运行。

## 工程导航

| 文件 | 用途 |
|---|---|
| agentfuse-ebpf/src/task.rs | 新版 cgroup 网络统计与丢包程序 |
| agentfuse-collector/src/bin/task.rs | 启动、窗口策略、控制接口、状态查询 |
| tests/runtime_smoke.py | 本地文件写入、子进程流量、熔断、恢复和任务外流量测试 |
| VALIDATION.md | 本次真实验证结果和待验收项 |
| agentfuse-ebpf/src/main.rs、agentfuse-collector/src/main.rs | 保留的旧 syscall 方案 |

## 构建

需要 Linux、cgroup v2、内核 BPF/cgroup BPF 支持，Rust nightly + rust-src，以及 bpf-linker。Windows 请进入 WSL Linux 终端；目标 openEuler 需另行实测。

```bash
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
cargo test --locked -p agentfuse-collector
cargo run --locked -p xtask -- build
./target/release/task doctor
```

Cargo.lock 已包含在工程中；nightly 尚未固定日期，首次正式验收应记录工具链和内核版本。doctor 只做基础检查，不能代替实际加载验证。

## 本地验收（不调用收费 API）

构建完成后，从普通 Linux 用户的终端执行：

```bash
sudo python3 tests/runtime_smoke.py
```

预期依次输出 PASS file / manual / auto / wire，并正常退出。脚本启动有限时长的本地工作负载，只使用 127.0.0.1 UDP；拒绝直接用 root 登录运行，因为需要 SUDO_UID / SUDO_GID 来降低被测任务权限。它会新建 smoke-* 任务，结束后关闭监督程序并清理空 cgroup。失败时应保留错误日志；若任务仍活跃，脚本不会强行卸载保护。

当前会话尚未运行这项需要 sudo 密码的内核实测。编译成功不代表已通过内核 verifier 或端到端验收。

## 手动使用

在普通用户终端先记录 UID/GID，再启动任务。例如每 10 秒约 1MiB 出站流量上限：

```bash
TASK_UID=$(id -u)
TASK_GID=$(id -g)
sudo ./target/release/task run demo \
  target/bpfel-unknown-none/release/agentfuse-task-ebpf \
  1048576 10000 "$TASK_UID" "$TASK_GID" -- /usr/bin/sleep 30
```

在另一终端控制：

```bash
sudo ./target/release/task status demo
sudo ./target/release/task trip demo
sudo ./target/release/task resume demo
# 等整个任务及子进程退出后：
sudo ./target/release/task shutdown demo
```

UID/GID 必须非 0。监督程序会在主进程退出后继续运行，避免遗漏仍存活的子进程。shutdown 在整个 cgroup 清空前拒绝退出。每个 ID 只能有一个实例；残留 cgroup/socket 应先核查归属和进程，不要直接删除正在使用的目录。

## Go 接口约定 v1

Unix stream socket：`/run/agentfuse/<task_id>.sock`。目录 0700、socket 0600，目前仅 root 可控制；Go 后续需要通过受限的特权服务接入，不建议为了对接而让整个 API 网关以 root 运行。

连接后发送 UTF-8 文本 `status`、`trip`、`resume` 或 `shutdown`，可附换行；随后关闭写半边（Go UnixConn.CloseWrite），再读取一行 JSON。每连接一个命令，输入帧含换行最多 4096 字节，服务端读取超时 200ms。响应含 version、ok、error、task_id、blocked、allowed_bytes/packets、dropped_bytes/packets、leader_exited。调用方必须检查 ok；命令成功不保证远端请求已撤销。

Go 达到 Token/费用阈值时发送 trip；Rust 更新内核 map 后回复 blocked=true。resume 只恢复网络并重置本轮预算，不负责 Agent 业务自愈。累计网络计数不会清零。

## 必须在答辩中说明的边界

1. 统计的是 cgroup egress 的 skb 长度，含协议开销与重传；不等于应用负载、成功送达量或 Token。文件 write 不直接进入这个网络钩子。
2. 保护该任务所有出站 IP 流量，而非仅大模型 API。现有连接的后续包也受控制，但已发出的请求无法追回，账单可能继续结算。
3. 窗口由用户态采样，非严格实时配额或真正滑动窗口；采样、调度和控制请求会造成超额。边界处先检查再清零，可能保守触发。
4. 正常新建任务及其子进程在覆盖范围；继承的外部 socket、外部代发代理、特权进程主动逃逸不在保证范围。项目不承诺“绝对不可绕过”。
5. 当前 BPF 链接没有持久化。监督程序崩溃/被杀/机器重启后保护可能解除（fail-open），任务不会自动终止。生产化前须加入服务生命周期管理和故障测试。
6. 网络熔断只阻断出站，不阻断全部入站，也不执行 SIGKILL。Go v2 可另行请求冻结/解冻计算。测试应使用可自然结束的任务。
7. 性能、并发任务、IPv6、真实 Coding Agent、openEuler 适配及 Go 联调仍待验证，不应作为已完成成果申报。
