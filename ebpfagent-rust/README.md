# AgentFuse Rust 执行器

AgentFuse 面向 Coding Agent 的异常资源消耗场景，采用用户态策略与内核网络控制相结合的方式，对指定任务执行流量监测、网络熔断和恢复。Rust 模块负责任务隔离与控制执行，Token 和费用等业务数据由 Go 模块处理。

[构建、环境与验收](docs/DELIVERY.md) · [历史回归结果](VALIDATION.md) · [控制端接入](CONTROL_PROTOCOL.md#控制端接入检查) · [进程事件字段](PROCESS_EVENTS.md)

## 架构与功能

任务启动前加入独立的 cgroup v2，子进程继承任务归属。eBPF 程序挂载于 cgroup egress，统计允许与丢弃的网络字节和数据包；用户态监督程序以约 25 ms 的轮询间隔读取统计量，执行近似固定窗口的流量阈值策略。

控制接口支持手动熔断、恢复，以及 Go v1/v2 JSON 命令。v2 提供能力查询、网络阻断、冻结、解冻和网络放行。执行器检查目标绑定、命令截止时间与事故归属，并记录控制意图和结果。本地流量限制与远端预算限制分别管理，恢复操作不能解除另一来源仍持有的保护。

## 工程结构

| 路径 | 功能 |
|---|---|
| agentfuse-ebpf/src/task.rs | cgroup 出站流量统计和丢包控制 |
| agentfuse-collector/src/bin/task.rs | 任务启动、策略执行、控制接口 |
| agentfuse-collector/src/control.rs | 协议解析、事故状态与命令校验 |
| tests/runtime_smoke.py | 本地运行验证 |
| xtask/ | 内核程序与用户态构建入口 |

工程同时保留 syscall 采集路径用于对照；当前任务防护入口为 `task`。syscall write 事件包括文件写入，不能直接用于准确的网络流量统计。

## 构建环境

开发与已有验证环境为 Ubuntu/WSL、x86_64。运行依赖 cgroup v2、内核 BPF/cgroup BPF 支持、Rust nightly、rust-src 和 bpf-linker。完整回归使用 rustfmt、Clippy 和 Python 3.9 及以上版本。任务监督程序需要 root 权限，被保护进程以指定的非 root UID/GID 运行。

从仓库根目录执行。已有 rustup 和系统依赖时，第一行可改成 `make rust-setup`。

```bash
./setup.sh rust --ubuntu
make rust-check
```

脚本使用 nightly-2026-06-28、rust-src、rustfmt、Clippy 和 bpf-linker 0.10.3。独立构建用 `./build.sh rust`。以下示例回到 `ebpfagent-rust/` 目录执行。内核测试、权限和跨语言联调见[验收说明](docs/DELIVERY.md)。

## 使用方法

以下示例启动一个持续 30 秒的任务，配置 10 秒窗口、1 MiB 出站流量阈值。sleep 用于演示任务生命周期，不产生测试流量。

```bash
TASK_UID=$(id -u)
TASK_GID=$(id -g)
TASK_ID=demo-$(date +%s)
sudo ./target/release/task run "$TASK_ID" \
  target/bpfel-unknown-none/release/agentfuse-task-ebpf \
  1048576 10000 "$TASK_UID" "$TASK_GID" -- /usr/bin/sleep 30
```

在另一终端用实际任务 ID 执行 `task status ID`、`task trip ID`、`task resume ID`。任务及其子进程全部退出后，执行 `sudo ./target/release/task shutdown ID` 关闭监督程序。控制命令需要 sudo。

任务日志保存在 `/var/lib/agentfuse/`。同一 ID 不允许重新绑定新任务，后续运行应使用新 ID。主进程退出后，监督程序继续保护仍存活的子进程。

## 接口与测试

控制 socket 为 `/run/agentfuse/<任务ID>.sock`，当前只接受 UID 0 的客户端。文本控制命令与 Go JSON 协议共用此入口；JSON 按行分帧，详细字段、动作顺序及恢复规则见 [控制协议](CONTROL_PROTOCOL.md)。

```bash
cargo test --locked -p agentfuse-collector
sudo python3 tests/runtime_smoke.py
```

运行脚本使用本机 UDP 流量，依次检查 file、manual、auto、wire 四个场景，清理成功后输出对应 PASS。它不访问大模型 API。已完成与待完成的验证见 [验证记录](VALIDATION.md)。

## 适用范围与限制

- 流量计数采用 skb 长度，包含协议开销及重传，不等于应用负载、成功送达量或 Token 用量。
- 网络策略作用于任务的出站 IP 流量。已发出的请求无法撤回。IPv4 和 IPv6 本机测试均观察到原 TCP 连接在解除阻断后恢复传输。
- 用户态轮询和调度存在延迟，窗口阈值不构成严格实时配额，触发前可能产生额外流量。
- 当前覆盖由执行器启动的普通任务及其子进程。继承的外部 socket、外部代理代发和特权进程主动逃逸不在已验证范围内。
- BPF 链接尚未持久化。监督程序异常退出后网络保护可能解除，冻结状态可能遗留；跨重启接管尚未实现。
- 网络熔断控制出站流量；冻结与解冻是独立动作。模型降级与上下文清理由上层应用决定。

## 监督程序停止行为

SIGINT/SIGTERM 请求延迟退出，不主动终止任务。监督程序在 cgroup 中仍有任务时继续维护网络策略和控制接口，全部任务退出后清理资源。status 返回 shutdown_pending 标识待退出状态。被保护任务处于独立进程组，不接收监督程序所在终端的 Ctrl+C。

冻结任务需先显式解冻或结束，否则监督程序会持续等待。主进程异常退出时的处理见[备用接管](#主监督程序异常退出时的网络保护)。

## 普通用户控制接入

通过 AGENTFUSE_CONTROL_UID 为独立控制用户开放任务专用 JSON 接口。身份配置、Go 配置字段及任务对应关系见 [联调接入](CONTROL_PROTOCOL.md#控制权限与任务绑定)。

## 进程事件身份

事件采集器使用进程创建时间区分 PID 实例，通过 pidfd 确认进程退出并执行信号动作。Go 字段定义及接入规则见 [进程事件协议 v2](PROCESS_EVENTS.md)。该协议与 task 控制协议独立。

## 采集器运行统计

进程退出、Ctrl+C 或 SIGTERM 触发正常停止时，采集器向标准错误流输出一条 collector_summary。使用 stream_id 关联同次运行的标准输出。统计字段不进入 Go 事件流。

| 字段 | 统计范围 |
|---|---|
| emitted | 已输出的 process_event 数量，不含告警及退出通知 |
| ring_drops | 各 CPU 上内核环形缓冲区写入失败次数之和 |
| invalid_frames | 用户态拒绝的长度异常记录数 |
| identity_rejected | TGID 或创建时间校验未通过的记录数 |
| after_exit | 读取时已确认目标退出而跳过的记录数 |
| reason | process_exit、interrupted 或 sigterm |

每批最多处理 256 条记录，随后重新检查退出通知和数据就绪状态。停止时未消费的记录、探针读取身份前的失败和下游接收失败不在 ring_drops 统计范围内。该值为零不能证明全程无丢失。

## 监督程序异常退出后的资源处理

每个新任务在 /run/agentfuse 下建立独立锁文件，监督程序在任务生命周期内持有排他锁。管理端点失联时，可通过本地文件检查状态。

```bash
read -r -p "任务 ID: " TASK_ID
sudo ./target/release/task inspect "$TASK_ID"
# 确认 cleanup_eligible 为 true 后执行
sudo ./target/release/task cleanup "$TASK_ID"
```

inspect 返回监督锁占用状态 supervisor_lock_held、任务及后代存活状态 populated、冻结状态 frozen 和清理前置条件 cleanup_eligible。journal_blocked 与 journal_frozen 仅表示最后保存的记录，无法证明当前内核防护仍在生效。

cleanup 取得排他锁并核验任务 ID、系统启动标识及 cgroup 设备号和 inode。尚有进程、冻结未解除或身份不一致时拒绝清理。仅移除已知控制端点、空目录和锁文件，保留审计日志，不复用任务 ID。旧版本缺少锁文件或启动中断导致日志缺失时，不支持自动清理。检查与清理均要求 root 权限。

监督程序异常退出可能解除网络保护。此功能用于回收遗留资源，不会自动重挂探针、解冻或终止任务。运行 sudo python3 tests/orphan_smoke.py 可使用独立的短时 sleep 任务复现监督程序强制退出，检查拒绝提前清理、任务结束后回收及日志保留。

## 主监督程序异常退出时的网络保护

启动 task run 时可通过环境变量 AGENTFUSE_STANDBY=1 启用备用进程。默认关闭。备用进程在工作负载启动前继承内核链接、控制映射和任务锁。主监督程序正常停止时，任务组清空后通知备用进程退出并回收资源。

主监督程序异常退出导致本地通信通道关闭。备用进程将出站策略设为阻断并读取确认，保留内核链接直至任务组清空。使用 task inspect ID 查询 standby_block_confirmed。该标记表示备用进程已确认写入，不能作为实时网络探测结果。此前允许联网的任务在故障检测和策略写入之间仍可能发送数据。已发出的请求不能撤回。

接管期间管理接口及 Go 控制服务不可用。备用进程不主动解冻、不放行，也不重启原任务。冻结或长期运行的任务需管理员处理。任务结束后可执行 task cleanup ID 回收遗留资源。该机制不覆盖两个监督进程同时退出、主程序卡死或主机重启。

在 Rust 工程目录执行 sudo python3 tests/standby_smoke.py。测试使用有限时长的本地 UDP 发送任务，依次验证联网状态下故障接管、已阻断状态下故障接管和正常退出。管理进程只对本次启动的测试监督程序注入故障。

## 任务监控与审计

在执行器所在的主机上，以管理员权限查看任务。以下命令在 Rust 工程目录运行。

~~~sh
sudo target/release/task list
sudo target/release/task list --json
sudo target/release/task watch
sudo target/release/task logs
sudo target/release/task logs demo
~~~

将 demo 换成任务 ID。交互终端每秒刷新一次，输入 R 回车立即刷新，输入 Q 回车退出。输出重定向时只打印一次。退出看板不会停止任务。

ALLOWED_B 和 DROPPED_PKT 分别为任务启动以来放行的字节数和丢弃的包数。LIMIT_B 是每个 WINDOW_MS 时间窗口的字节预算。判断当前出站限制时查看 BLOCKED，冻结状态可与网络限制同时存在。JSON 输出中的 local_hold 和 control_hold 分别表示本地限制与控制端限制。

监督进程每 500 毫秒更新一次快照。任务锁已释放、快照缺失、所属 cgroup 不匹配或快照超过 2.5 秒未更新时，列表显示 unavailable，缺失的计数用短横线表示。standby 表示任务锁仍被占用且存在备用进程写入的阻断标记。empty 表示任务组已空，draining 表示监督进程正在等待任务结束。

审计文件位于 /var/lib/agentfuse/events.jsonl，每行记录一次操作。ts_ms 为 Unix 毫秒时间戳，source 标识操作来源，ok 表示操作结果，blocked 表示操作后的出站限制状态。多动作控制请求共用整次请求的结果与最终网络状态。日志不保存命令原文。查询只扫描文件末尾 256 KiB，logs 最多返回 50 条匹配记录，watch 显示最近 6 条。日志写入失败时监督进程向标准错误输出告警，继续执行网络策略。长期运行时需配置日志轮转。

运行 sudo python3 tests/monitor_smoke.py 可核对本地与控制协议触发的熔断、恢复、快照清理和审计顺序。

### CPU 与内存告警

执行器每 500 毫秒读取任务 cgroup 的 cpu.stat 和 memory.current，统计范围包括任务及其子进程。CPU% 按两次采样间的 CPU 时间增量与实际经过时间计算，单核满载为 100%，多核并行可超过 100%。MEM_MiB 反映 cgroup 当前计入的内存，包含文件缓存等开销。首次采样尚无 CPU 增量，缺失值显示为短横线。

告警默认关闭。启动任务时可单独设置 CPU 或内存阈值，取值为正整数。以下示例以单核 80% 和 512 MiB 为阈值，任务运行 30 秒。

~~~sh
sudo env AGENTFUSE_CPU_WARN_PCT=80 AGENTFUSE_MEM_WARN_MIB=512 \
  target/release/task run demo target/bpfel-unknown-none/release/agentfuse-task-ebpf \
  10000000 60000 "$(id -u)" "$(id -g)" -- /bin/sleep 30
~~~

从普通用户终端启动示例，在另一终端运行 sudo target/release/task watch。连续三个样本达到或超过阈值时，ALERT 列显示 CPU、MEM 或 CPU+MEM，日志记录 resource_high。连续三个样本低于阈值的 90% 时记录 resource_recovered。缺失样本中断连续计数。告警仅用于观察，不执行熔断、冻结或终止操作。

task list --json 的 resources 对象提供 cpu_usage_usec、cpu_pct、memory_bytes、cpu_warn_pct、memory_warn_bytes、cpu_alert 和 memory_alert。告警未配置或指标不可用时，对应告警字段为 null。资源日志以 source 区分 cpu 和 memory，同时保存触发时的指标与阈值。

如果任务缺少 memory.current，执行器会尝试在 /sys/fs/cgroup/agentfuse/cgroup.subtree_control 启用 memory 控制器。该设置对本目录下的子任务持续生效。若仍不可用，未配置内存告警的任务继续运行，显式要求内存告警的任务则在启动负载前报错。

运行 sudo python3 tests/resources_smoke.py 可验证负载升高与回落时的告警顺序、重复告警抑制和出站状态。测试使用本地计算和 48 MiB 临时内存映射。

### 按任务限制资源

在启动任务时设置以下环境变量。各项独立生效，只接受正整数。留空请直接省略对应变量，任务仍受父 cgroup 的限制。

| 变量 | 内核配置 | 含义 |
| --- | --- | --- |
| AGENTFUSE_CPU_MAX_PCT | cpu.max | 每 100 毫秒的 CPU 时间配额，100 代表一个逻辑核，150 代表一个半核 |
| AGENTFUSE_MEM_MAX_MIB | memory.max | 任务组内存上限，单位 MiB。未单独限制交换空间 |
| AGENTFUSE_PIDS_MAX | pids.max | 同时存在的线程总数，包括主进程、子进程及其线程 |

从普通用户终端执行以下示例，为任务分配半核、256 MiB 内存和 32 个线程名额。

~~~sh
sudo env AGENTFUSE_CPU_MAX_PCT=50 AGENTFUSE_MEM_MAX_MIB=256 AGENTFUSE_PIDS_MAX=32 \
  target/release/task run limited target/bpfel-unknown-none/release/agentfuse-task-ebpf \
  10000000 60000 "$(id -u)" "$(id -g)" -- /bin/sleep 30
~~~

执行器仅在 AgentFuse 父目录按需启用控制器，任务结束后保留控制器。上限写入各任务的 cgroup 并在启动负载前读回核对，任何一项设置失败都会取消本次启动。CPU 配额用尽后内核暂缓调度。内存达到上限时内核尝试回收，回收不足时可能终止组内进程。线程名额耗尽时创建请求可能返回 EAGAIN。设置告警时可将告警阈值设在资源上限以下。

通过 task list --json 查看 resources.limits。每 500 毫秒采样一次，监督程序正常退出前再读取一次。未配置或不可读的计数显示为 null。task logs 的 cpu_throttled、memory_limit、oom_kill、pids_denied 分别记录限速周期、内存触限、组内进程被 OOM 终止和创建被拒。resources.delta 为本次新增计数。内存触限与 OOM 终止分别计数，单凭 oom_kill 无法判断是否由本任务上限引起。

运行 sudo python3 tests/limits_smoke.py 核对三项内核配置、CPU 限速和进程创建被拒的审计记录。测试不主动触发 OOM。

### 任务运行摘要

主进程退出且任务组首次清空后，监督程序将本次运行的统计结果追加到 /var/lib/agentfuse/history.jsonl。实时快照清理后仍可按任务 ID 查询。命令默认扫描文件末尾 256 KiB，按写入顺序返回最近 50 条匹配记录，每行一个 JSON 对象。

~~~sh
sudo target/release/task history
sudo target/release/task history demo
~~~

结合 boot_id、cgroup_inode 和 started_ms 区分同名任务。duration_ms 使用单调时钟，覆盖主进程退出后仍在运行的子进程。leader_exit_code 和 leader_signal 仅描述主进程。allowed_bytes、dropped_bytes 和对应的包计数统计整个任务组的出站流量。

cpu_usage_usec 是累计 CPU 时间。sampled_cpu_peak_pct 与 sampled_memory_peak_bytes 来自周期采样，短时峰值可能落在采样间隔内。memory_peak_bytes 来自内核 memory.peak。无法取得的指标为 null。limits 保存配置的上限及最终触限计数。

监督程序异常退出可能导致摘要缺失。文件写入失败时向标准错误输出告警。运行 sudo python3 tests/history_smoke.py 可验证主进程提前退出后的子进程流量统计及摘要去重。测试中的主进程按设计返回 7。

## 回归测试与环境核对

在 Rust 工程目录以普通用户运行以下命令。构建完成后按提示输入 sudo 密码。

~~~bash
python3 tests/verify.py
~~~

脚本依次执行格式检查、单元测试、Clippy、内核和用户态构建、环境检测及 13 组运行测试。运行测试覆盖本机网络、进程身份、控制权限、监控、资源策略、历史记录、退出与接管、并发隔离及吞吐量对照。性能数据仅作本机对照。脚本同时检查退出码及各组预期的 PASS 标记。运行测试使用独立任务 ID，故障测试仅终止其创建的监督程序。

每次运行在 target/verification 下生成独立目录，包含 report.md、report.json 和各项日志。PASS 表示全部检查通过，PARTIAL 表示有项目未执行，FAIL 表示检查失败。仅构建时使用 python3 tests/verify.py --build-only，运行测试标为 SKIP。完整运行时缺少 sudo 授权将返回非零退出码。

### Ubuntu / WSL2 环境检查

在 Ubuntu 终端运行 target/release/task doctor 检查系统、架构、字节序、cgroup v2、CPU、内存及进程数控制器、内核 BTF 和跟踪事件目录。当前构建目标为小端 bpfel。普通用户看不到 tracefs 时，使用 sudo target/release/task doctor 复核。环境字段仅反映当前权限下的可见性。内核加载、挂载和进程身份采集以实际运行报告为准。

### 故障巡检

~~~bash
sudo target/release/task recoveries
~~~

命令只读扫描任务组及生命周期锁。locked 表示锁被占用，standby 表示同时存在接管标记。orphan_running 与 orphan_frozen 表示监督锁已释放，但任务仍有进程或仍被冻结。unverified 表示无法核实任务身份。上述状态均不允许清理。

对 cleanup_candidate 项使用 sudo target/release/task inspect ID 复核，再按需执行 sudo target/release/task cleanup ID。清理时重新校验任务身份、生命周期锁、进程和冻结状态，保留审计记录。巡检不自动解冻、恢复网络或重建 eBPF 链接。

## 整任务联调与真实用量

[任务登记和进程树采集](PROCESS_EVENTS.md#整任务采集)支持同一任务内的多个进程。以下命令分别验证并发任务隔离、实时行为告警到内核阻断及显式恢复。第二项需要队友编译的 Go 主程序，测试只用本机流量。

~~~bash
sudo python3 tests/tree_smoke.py
sudo python3 tests/guard_smoke.py /path/to/ebpfagent-go --behavior
~~~

通过 Go 的 wallet-codex 回放已有会话时，以普通用户运行。只汇总已完成且有采样的轮次，有计数缺口或不一致时返回错误。结果包含缓存输入，禁止将历史汇总作为实时任务的 priced_usage。不要提交会话原文。

~~~bash
/path/to/wallet-codex -replay "$ROLLOUT" | target/release/usage_summary
~~~

仅在 WSL 内 Codex 已登录、愿意使用一次模型额度时运行以下命令。它会创建独立任务和临时工作目录，在采集就绪后发起一次简短请求，核对 Go 用量与启动进程事件。该观察只关联这次启动的任务，不证明每条系统调用的计费归属，也不触发扣费。

~~~bash
python3 tests/codex_task.py /path/to/wallet-codex
~~~

## 追踪 Codex 增量与复现实验

用普通用户指定单个正在写入的 Codex rollout JSONL 路径。启动时已有的完整行只建立基线。若文件为空，第一条有效计数作为基线，不回填。之后每 250 ms 检查追加内容，只输出完整的 token_count 累计差值。重复计数不输出，计数倒退、检测到截断或文件被替换时退出。重启重新建立基线，不补停机期间的记录。缓存输入已包含在输入中，推理 Token 不再额外相加。每条增量可能覆盖多个步骤，不能证明某笔请求或 WSL 任务归属。

~~~bash
target/release/usage_watch "$ROLLOUT" --once
target/release/usage_watch "$ROLLOUT"
~~~

## 本地模型闭环

本实验只走回环网络，不需要云端凭据。模型、推理服务和 Go 可执行文件自行准备，不入库。实测使用 llama-cpp-python 0.3.16 自带 llama.cpp 构建的 llama-server 与 Qwen2.5-0.5B-Instruct Q4_K_M GGUF。以普通用户在独立终端启动服务：

~~~bash
target/local-agent/build/bin/llama-server -m target/local-agent/model.gguf --host 127.0.0.1 --port 18080 -t 4 -c 2048 -np 1
~~~

在 Rust 目录用另一个终端执行。第一个参数为包含 Wallet Guard 的 Go 主程序。不要启用 Python 优化模式。

~~~bash
sudo python3 tests/local_agent.py target/guard-integration-go4 18080
sudo python3 tests/local_agent.py target/guard-integration-go4 18080 25
~~~

受控 Python 客户端发起一次代码求值问答，不执行生成内容。核验同一个任务的 boot_id、cgroup、TGID、进程启动时间和模型端口。第一组人为注入 32 次工具日志写入，Go 通过事件批次检测 io.requests 并执行网络控制。第二组不注入写入，由测试驱动读取本地模型实际返回的 total_tokens，达到指定阈值时直接调用 Rust 控制协议 v2，低于阈值时测试报错。阈值组不经过 Go 计价，不能当作线上预算结算。两组都验证第二次连接失败、内核丢包增加、显式恢复及同一进程第三次成功推理。被拦截的请求不产生用量记录。客户端自报仅适用于受控实验，不接受为生产计费凭证。每次仅针对独立的临时任务，脚本结束后停止本地推理服务即可。
