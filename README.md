# AgentFuse

AgentFuse 面向 Coding Agent 的资源消耗监控与控制场景，由 Go 业务模块和 Rust 系统执行器组成。

| 目录 | 职责 |
|---|---|
| ebpfagent-go/ | Go 业务模块 |
| ebpfagent-rust/ | 任务隔离、网络统计、熔断与控制执行 |

## Rust 任务防护

执行器将每个任务及其子进程放入独立的 cgroup v2。网络流量达到设定的熔断条件时，eBPF 丢弃该任务后续的出站数据包，其他任务继续运行。管理员可查看实时状态、解除本地限制，并在任务结束后查询资源消耗和退出结果。

| 使用场景 | 入口 |
|---|---|
| 构建、启动与资源策略 | [Rust 使用说明](ebpfagent-rust/README.md) |
| 为控制用户生成配置、核对任务身份 | [控制协议与接入](ebpfagent-rust/CONTROL_PROTOCOL.md#控制端接入检查) |
| 按进程实例关联事件 | [进程事件协议](ebpfagent-rust/PROCESS_EVENTS.md) |
| 复现实验与核对数据 | [验证记录](ebpfagent-rust/VALIDATION.md) |

准备好 Rust nightly、rust-src、Clippy、rustfmt 和 bpf-linker 后，从仓库根目录执行以下命令。构建使用普通用户权限，运行测试时按提示输入 sudo 密码。

```bash
cd ebpfagent-rust
python3 tests/verify.py
```

## Rust 系统架构

Rust 模块由内核态 eBPF 程序、用户态任务监督程序和控制协议模块组成。任务在启动命令执行前加入独立 cgroup v2，后续子进程继承归属。每个任务加载独立的网络控制程序和统计映射，使流量策略以任务为单位执行。

```text
被保护任务及子进程
        │ 出站 IP 数据包
        ▼
cgroup egress / eBPF
        ├── 读取 BLOCK 映射，决定放行或丢弃
        └── 更新每 CPU 字节数、数据包计数
                         │
                         ▼
                  Rust 任务监督程序
                         ├── 周期读取统计量
                         ├── 评估流量窗口阈值
                         └── 接收本地控制请求
                                      │
                                      ▼
                         更新网络策略或 cgroup 冻结状态
```

### 模块划分

| 模块 | 实现职责 |
|---|---|
| agentfuse-ebpf/src/task.rs | 出站数据包放行/丢弃及每 CPU 计数 |
| agentfuse-collector/src/bin/task.rs | cgroup 创建、任务启动、统计轮询、控制入口和退出清理 |
| agentfuse-collector/src/control.rs | Go v1/v2 协议、目标校验、事故归属、恢复与重复请求处理 |
| xtask/ | eBPF 及用户态构建 |
| tests/runtime_smoke.py | 本地流量与控制流程的运行验证 |

进程事件采集器按指定 TGID 和进程创建时间关联系统调用。当前任务防护以 `task` 为入口，网络统计来自 cgroup egress，不依赖应用语言或 SDK 的事件上报。

### 流量统计与熔断

eBPF 使用每 CPU 计数器记录允许字节、允许包数、丢弃字节和丢弃包数。用户态约每 25 ms 汇总一次统计量，按配置的近似固定窗口与字节阈值判断是否触发熔断。触发后更新 BLOCK 映射，后续出站数据包由内核钩子执行丢弃。

统计单位为 skb 长度，包含协议开销和重传；它不等于 Token、费用或远端实际接收量。用户态轮询存在调度延迟，触发前可能产生额外流量。Token 和费用阈值通过业务控制接口对接。

### 资源与运行记录

`task watch` 显示各任务的网络计数、CPU 使用率、内存占用和告警状态。可分别设置 CPU 与内存告警阈值，以及 CPU、内存和线程数上限。告警只记录状态变化，硬上限由内核执行。`task logs` 查询控制与触限记录，`task history` 查询已结束任务的统计摘要。

### 任务启动与权限

监督程序需要 root 权限管理 cgroup 和加载 eBPF。被保护命令在 exec 前加入任务 cgroup，再切换到指定的非 root UID/GID，移除附加组并设置 no_new_privs。管理端点仅接受 root 连接。设置 `AGENTFUSE_CONTROL_UID` 后，执行器为指定普通用户创建独立的 JSON 控制端点，并检查连接方 UID。控制用户与任务用户必须分开。

任务主进程退出后，监督程序继续管理仍存活的子进程。只有整个 cgroup 清空后才允许 shutdown。持久记录保留任务 ID 与绑定信息，新任务使用新的 ID，防止同名目标被误认为原任务。

### 控制与恢复

文本接口提供 status、trip、resume、shutdown。Go JSON 协议支持能力查询、网络阻断、冻结、解冻和网络恢复。冻结动作写入 cgroup.freeze，并等待 cgroup.events 确认状态；网络动作更新内核映射并读回确认。

本地流量限制与远端事故限制分别管理。文本 resume 只解除本地限制，不能解除仍由远端事故持有的限制。远端恢复请求检查事故归属、目标绑定和截止时间，避免旧事故的恢复操作解除新事故的保护。

控制记录包括任务绑定、事故归属及命令。执行器支持运行期间的重复命令与部分失败重试；日志容量接近上限时保留活跃事故的恢复空间。网络放行后核验失败时会尝试重新阻断，该补偿操作本身仍可能失败。

### 运行示例

完成前述构建后，在 `ebpfagent-rust/` 目录执行：

```bash
TASK_UID=$(id -u)
TASK_GID=$(id -g)
TASK_ID=demo-$(date +%s)
sudo ./target/release/task run "$TASK_ID" \
  target/bpfel-unknown-none/release/agentfuse-task-ebpf \
  1048576 10000 "$TASK_UID" "$TASK_GID" -- /usr/bin/sleep 30
```

示例配置 10 秒窗口、1 MiB 出站流量阈值；sleep 仅演示任务生命周期。另一终端使用实际任务 ID 执行以下命令：

```bash
read -r -p "任务 ID: " TASK_ID
sudo ./target/release/task status "$TASK_ID"
sudo ./target/release/task trip "$TASK_ID"
sudo ./target/release/task resume "$TASK_ID"
# 任务及子进程全部退出后执行
sudo ./target/release/task shutdown "$TASK_ID"
```

### 验证结果

2026 年 12 月 21 日，Rust 提交 `8382b22` 在 Ubuntu 24.04.4 LTS / WSL2 上通过全部 18 项检查。单元测试计为其中一项。

| 项目 | 实测结果 |
|---|---|
| 工程检查 | 格式检查、61 项单元测试、Clippy 严格检查、Release 构建和环境检测均通过 |
| 网络与控制 | 文件写入对照、手动与自动熔断、JSON 控制及 IPv4、IPv6 原连接恢复均通过 |
| 进程与权限 | 多线程进程身份识别、授权访问及非授权访问拒绝均通过 |
| 资源与故障 | 实时监控、告警、限额、历史记录、延迟关闭、异常清理和备用接管均通过 |
| 并发与性能 | 双任务隔离通过，完成五轮本机 TCP 配对测试 |

控制动作由测试客户端发起。Go 业务客户端的预算触发与恢复、真实 Coding Agent 工作负载仍需单独验证。各组数据及复测命令见[验证记录](ebpfagent-rust/VALIDATION.md)。

### 适用范围

当前保护范围为执行器启动的普通任务及其子进程的出站 IP 流量。外部代理代发、继承的外部 socket 和特权进程主动逃逸尚未形成覆盖结论。已发送请求无法撤回，远端费用可能继续结算。

默认配置下，监督程序异常退出可能解除网络保护。启用 `AGENTFUSE_STANDBY=1` 后，备用进程在主监督程序退出时接管并阻断出站流量，直至任务组清空。接管期间控制接口不可用，冻结状态需人工处理。该机制不覆盖主机重启或两个监督进程同时退出。

---

## Go 侧：行为安全监测

Go 侧接收 Rust 侧 eBPF 探针输出的聚合事件流，从**安全异常**、**资源滥用**和**逻辑行为**三个维度对 AI Agent 进程进行多层次的异常检测与告警。

## 检测能力

### 安全异常检测（单事件，Solver）

| 检测器 | 说明 | 严重度 |
|---|---|---|
| `ShellDetect` | 检测非预期的 shell 进程执行（反弹 shell 等） | Low |
| `FileExecution` | 检测无文件执行（`memfd_create` + `fexecve`） | High |
| `PtraceDetect` | 检测非授权的调试器附加（`PTRACE_ATTACH`） | Medium |
| `PreloadDetect` | 检测 `/etc/ld.so.preload` 的写入/篡改 | High |
| `PrivilegeEsc` | 检测权限提升行为（core_pattern 等敏感路径写入） | Critical |
| `ProcAccess` | 检测非法进程内存访问（`/proc/<pid>/mem`） | High |
| `ProcInject` | 检测进程注入（`/proc/<pid>/mem` 写入） | Critical |
| `SudoOver` | 检测非包管理器外的 `sudo` 越权操作 | Low |
| `SensitiveFile` | 检测敏感文件访问（`/etc/shadow`、SSH key 等） | High |
| `WorkspaceViolation` | 检测工作区外文件操作（路径穿越） | Low |
| `EmptyFileIO` | 检测空文件 I/O（可能是隐蔽写入） | Low |

### 逻辑行为检测（多事件，Dealwith）

| 检测器 | 说明 | 类别 |
|---|---|---|
| `NetWorker` | 检测 API 调用频率异常（网络连接数超阈值） | 资源 |
| `Waste` | 检测重复 prompt/死循环（系统调用模式重复超阈值） | 资源 |
| `IOWaste` | 检测 I/O 操作异常（文件读写次数/总量超阈值） | 资源 |
| `GoalAnchor` | 目标锚定：检测 agent 行为是否偏离预期目标 | 逻辑 |
| `InfoVerifier` | 信息校验：检测 agent 是否隐瞒/伪造信息 | 逻辑 |
| `PrematureTermDetector` | 沉默检测：agent 长时间无响应视为异常终止 | 逻辑 |

## 编译

```bash
go mod tidy
go build -o ebpfagent .
```

## 配置

编辑 `config/config.yml`：

```yaml
agent:
  id: "agent-01"           # 本机 agent 标识
  cleanup_minutes: 15      # 状态清理周期（分钟）

detect:
  max_api_calls: 100       # 最大 API 调用次数
  max_io_counts: 50        # 最大 I/O 操作次数
  max_total_io: 100        # 最大 I/O 总量
  max_same_prompt: 5       # 最大重复 Prompt 次数
  max_total_loops: 100     # 最大循环次数
  resource_window: "10s"   # 资源检测时间窗口
  logic_window: "10s"      # 逻辑检测时间窗口

allow:
  shell_processes: [...]   # 白名单 shell 进程
  debuggers: [...]         # 白名单调试器
  package_managers: [...]  # 白名单包管理器
  workspace: "/home/ebpfagent/workspace"  # 合法工作区路径
  temp_dirs: ["/tmp", "/var/tmp", "/dev/shm"]  # 临时目录
  min_alert_severity: "low"      # 最低告警等级 (info/low/medium/high/critical)
  silence_threshold_sec: 30      # 沉默检测阈值（秒）
  max_deviations: 3              # 最大行为偏离次数
```

## 运行

eBPF Agent 从 stdin 接收 Rust 侧 collector 输出的 JSON 聚合事件流：

```bash
# 配合 eBPF 探针使用
sudo -E target/release/zhy-collector target/bpfel-unknown-none/release/zhy-ebpf | ./ebpfagent

# 或从文件回放
cat events.json | ./ebpfagent
```

## 告警输出

检测到异常时，输出包含两部分：

**结构化日志**（供日志采集系统消费）：

```
[ALERT][security][high] first_time_ns=1719000000000000000 agent=agent-01 pid=12345 syscall=openat path=/etc/shadow reason=访问敏感文件
```

**可读文本块**（供运维人员查看）：

```
------------------------------------------------
告警类型: security
严重程度: high
首次时间: 1719000000000000000 ns
Agent进程: agent-01 (PID: 12345)
系统调用: openat
累计次数: 1
操作路径: /etc/shadow
异常描述: 访问敏感文件
```

## 多机部署

默认使用内存存储（适合单机）。多机部署时切换到 Redis 后端，实现跨节点的 agent 状态共享：

1. 确保 Redis 可访问
2. 在 `config/config.yml` 中配置 Redis 连接：

```yaml
redis:
  addr: "10.0.0.1:6379"
  passwd: "your_password"
  db: 0
```

3. 在 `main.go` 中切换后端（注释掉 `maprepo.New()`，取消注释 Redis 初始化代码）。
