use agentfuse_collector::task_binding;
use anyhow::{bail, Context, Result};
#[path = "../control.rs"]
mod control;
#[path = "../control_endpoint.rs"]
mod control_endpoint;
#[path = "../history.rs"]
mod history;
#[path = "../lifecycle.rs"]
mod lifecycle;
#[path = "../limits.rs"]
mod limits;
#[path = "../monitor.rs"]
mod monitor;
#[path = "../probe.rs"]
mod probe;
#[path = "../resources.rs"]
mod resources;
#[path = "../standby.rs"]
mod standby;
use aya::{
    maps::{Array, MapData, PerCpuArray},
    programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType},
    Ebpf,
};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
const BASE: &str = "/sys/fs/cgroup/agentfuse";
const RUN: &str = "/run/agentfuse";
const STATE: &str = "/var/lib/agentfuse";
static STOP_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
extern "C" fn request_stop(_: libc::c_int) {
    // 信号处理函数仅设置原子标志；清理在主循环中执行。
    STOP_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
}
fn install_stop_handlers() -> Result<()> {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = request_stop as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    Ok(())
}

struct Kernel<'a> {
    map: &'a mut Array<MapData, u32>,
    cg: &'a PathBuf,
    identity: (u64, u64),
    local: bool,
}
impl control::Backend for Kernel<'_> {
    fn verify_target(&self) -> Result<()> {
        let m = fs::metadata(self.cg)?;
        if (m.dev(), m.ino()) != self.identity {
            bail!("cgroup identity changed")
        }
        Ok(())
    }
    fn supports_freeze(&self) -> bool {
        self.cg.join("cgroup.freeze").exists()
    }
    fn block(&mut self, value: bool) -> Result<()> {
        // 远端解除阻断时，本地流量限制可能仍在生效。读回值也按两者的并集检查。
        self.map.set(0, u32::from(value || self.local), 0)?;
        if self.map.get(&0, 0)? != u32::from(value || self.local) {
            bail!("map verification failed")
        }
        Ok(())
    }
    fn frozen(&self) -> Result<bool> {
        if !self.supports_freeze() {
            return Ok(false);
        }
        // Include a pending request, not just the asynchronously reached state.
        Ok(fs::read_to_string(self.cg.join("cgroup.freeze"))?.trim() == "1")
    }
    fn freeze(&mut self, value: bool) -> Result<()> {
        fs::write(self.cg.join("cgroup.freeze"), if value { "1" } else { "0" })?;
        let start = Instant::now();
        loop {
            let expected = if value { "frozen 1" } else { "frozen 0" };
            if fs::read_to_string(self.cg.join("cgroup.events"))?
                .lines()
                .any(|s| s == expected)
            {
                return Ok(());
            }
            if start.elapsed() > Duration::from_millis(300) {
                bail!("freeze effect unconfirmed")
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn local_hold(&self) -> bool {
        self.local
    }
    fn blocked(&self) -> Result<bool> {
        Ok(self.map.get(&0, 0)? != 0)
    }
}

// Polling windows are approximate: bytes observed at a boundary are checked
// before reset, so a burst cannot disappear between two samples.
struct Budget {
    baseline: u64,
    since: Duration,
    window: Duration,
    limit: u64,
}
impl Budget {
    fn reset(&mut self, total: u64, now: Duration) {
        self.baseline = total;
        self.since = now;
    }
    fn exceeded(&mut self, total: u64, now: Duration) -> bool {
        let exceeded = total.saturating_sub(self.baseline) > self.limit;
        if now.saturating_sub(self.since) >= self.window {
            self.reset(total, now);
        }
        exceeded
    }
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.first().is_some_and(|s| s == "probe") {
        return probe::cli(&a);
    }
    if matches!(
        a.first().map(String::as_str),
        Some("list" | "watch" | "logs" | "history")
    ) {
        return monitor::cli(&a);
    }
    if a.as_slice() == ["recoveries"] {
        return lifecycle::recoveries();
    }
    if a.as_slice() == ["doctor"] {
        let os = fs::read_to_string("/etc/os-release").unwrap_or_default();
        let name = os
            .lines()
            .find_map(|s| s.strip_prefix("PRETTY_NAME="))
            .map(|s| s.trim_matches('"'));
        let controllers =
            fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").unwrap_or_default();
        let available: Vec<_> = controllers.split_whitespace().collect();
        let missing: Vec<_> = ["cpu", "memory", "pids"]
            .into_iter()
            .filter(|v| !available.contains(v))
            .collect();
        println!(
            "{}",
            json!({"distribution":name,"controllers":available,"missing_controllers":missing,
            "kernel_btf":Path::new("/sys/kernel/btf/vmlinux").is_file(),
            "tracefs_visible":(["/sys/kernel/tracing/events","/sys/kernel/debug/tracing/events"].iter().any(|p|Path::new(p).is_dir())),
            "little_endian":cfg!(target_endian="little"),"cgroup_v2":std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),"root":unsafe{libc::geteuid()}==0,"platform":std::env::consts::ARCH})
        );
        return Ok(());
    }
    if a.len() < 2 || !valid_id(&a[1]) {
        bail!("usage: task run ID OBJECT MAX_BYTES WINDOW_MS UID GID -- COMMAND... | task status/trip/resume/shutdown ID | task binding ID [TTL_SECONDS] | task doctor | task recoveries | task list [--json] | task watch | task logs [ID] | task history [ID] | task probe ID [--yaml] [--network-only]")
    }
    if a[0] == "binding" {
        if a.len() > 3 {
            bail!("usage: task binding ID [TTL_SECONDS]")
        }
        let ttl = a.get(2).map(|x| x.parse()).transpose()?.unwrap_or(300);
        println!("{}", task_binding::Binding::active(&a[1])?.export(ttl)?);
        return Ok(());
    }
    if matches!(a[0].as_str(), "inspect" | "cleanup") {
        if a.len() != 2 {
            bail!("usage: task inspect|cleanup ID");
        }
        return lifecycle::inspect(&a[1], a[0] == "cleanup");
    }
    let socket = PathBuf::from(RUN).join(format!("{}.sock", a[1]));
    if a[0] != "run" {
        if !["status", "trip", "resume", "shutdown"].contains(&a[0].as_str()) {
            bail!("unknown command")
        }
        let mut s = UnixStream::connect(socket)?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.write_all(a[0].as_bytes())?;
        s.shutdown(std::net::Shutdown::Write)?;
        let mut out = String::new();
        s.read_to_string(&mut out)?;
        println!("{out}");
        return Ok(());
    }
    if a.len() < 9 || a[7] != "--" {
        bail!("run ID OBJECT MAX_BYTES WINDOW_MS UID GID -- COMMAND...")
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("run requires root")
    }
    let budget: u64 = a[3].parse()?;
    let window: u64 = a[4].parse()?;
    let uid: u32 = a[5].parse()?;
    let gid: u32 = a[6].parse()?;
    if budget == 0 || window < 100 || uid == 0 || uid == u32::MAX || gid == 0 || gid == u32::MAX {
        bail!("budget>0, window>=100ms and non-root UID/GID required")
    }
    fs::create_dir_all(BASE)?;
    fs::create_dir_all(RUN)?;
    fs::set_permissions(RUN, fs::Permissions::from_mode(0o700))?;
    let cg = PathBuf::from(BASE).join(&a[1]);
    let _lease = lifecycle::acquire(&a[1])?;
    if let Err(e) = fs::create_dir(&cg) {
        lifecycle::release(&a[1])?;
        return Err(e).context("task ID already exists; inspect it before reuse");
    }
    let result = run(&a, &cg, &socket, budget, window, uid, gid);
    monitor::audit(&a[1], "supervisor_exit", "lifecycle", result.is_ok(), None);
    // 仅清理本次创建的空 cgroup；仍有成员的 cgroup 保留。
    match fs::remove_dir(&cg) {
        Ok(()) => lifecycle::release(&a[1])?,
        Err(e) if result.is_ok() => return Err(e).context("failed to remove task cgroup"),
        Err(e) => eprintln!("task resources retained: {e}"),
    }
    result
}
fn run(
    a: &[String],
    cg: &PathBuf,
    socket: &PathBuf,
    budget: u64,
    window: u64,
    uid: u32,
    gid: u32,
) -> Result<()> {
    let controller_uid = std::env::var("AGENTFUSE_CONTROL_UID")
        .ok()
        .map(|s| s.parse::<u32>())
        .transpose()?;
    if let Some(value) = controller_uid {
        control_endpoint::validate_uid(value, uid)?;
    }
    let mut resources = resources::Resources::prepare(cg)?;
    let mut bpf = Ebpf::load_file(&a[2])?;
    let mut block = Array::<_, u32>::try_from(bpf.take_map("BLOCK").context("BLOCK missing")?)?;
    let counts =
        PerCpuArray::<_, u64>::try_from(bpf.take_map("COUNTERS").context("COUNTERS missing")?)?;
    block.set(0, 0, 0)?;
    let p: &mut CgroupSkb = bpf
        .program_mut("task_egress")
        .context("program missing")?
        .try_into()?;
    p.load()?;
    p.attach(
        File::open(cg)?,
        CgroupSkbAttachType::Egress,
        CgroupAttachMode::Single,
    )?;
    let meta = fs::metadata(cg)?;
    let identity = (meta.dev(), meta.ino());
    fs::create_dir_all(STATE)?;
    fs::set_permissions(STATE, fs::Permissions::from_mode(0o700))?;
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot_id = boot_id.trim();
    let binding = format!("{}:{}:{}", boot_id, identity.0, identity.1);
    let mut controller = control::Controller::create(
        &a[1],
        binding,
        PathBuf::from(STATE).join(format!("{}.json", a[1])),
    )?;
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    let _socket_guard = SocketGuard(socket.clone());
    listener.set_nonblocking(true)?;
    let endpoint = controller_uid
        .map(|value| control_endpoint::Endpoint::create(&a[1], value))
        .transpose()?;
    let mut start = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut start) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let valid_from = start.tv_sec as u64 * 1_000_000_000 + start.tv_nsec as u64;
    let binding_info = json!({"valid_from_monotonic_ns":valid_from,"boot_id":boot_id,"target":a[1],"task_uid":uid,"cgroup":cg,"cgroup_device":identity.0,"cgroup_inode":identity.1,"control_socket":endpoint.as_ref().map(|e|e.path.to_string_lossy().to_string()),"control_uid":controller_uid,"control_peer_uid":0,"control_version":2});
    eprintln!("{}", json!({"event":"task_binding","binding":binding_info}));
    let procs = OpenOptions::new()
        .write(true)
        .open(cg.join("cgroup.procs"))?;
    let fd = procs.as_raw_fd();
    install_stop_handlers()?;
    let standby = match std::env::var("AGENTFUSE_STANDBY").as_deref() {
        Ok("1") => Some(standby::Standby::start(&a[1], cg, &mut block)?),
        Ok("0") | Err(std::env::VarError::NotPresent) => None,
        _ => bail!("AGENTFUSE_STANDBY must be 0 or 1"),
    };
    let mut cmd = Command::new(&a[8]);
    // 独立进程组避免终端 Ctrl+C 同时中断被保护任务。
    cmd.process_group(0);
    cmd.args(&a[9..]);
    // 子进程在 exec 前加入任务 cgroup，使后续新建 socket 归属该任务。
    // pre_exec 中仅使用 async-signal-safe 系统调用。
    unsafe {
        cmd.pre_exec(move || {
            if libc::write(fd, b"0".as_ptr().cast(), 1) != 1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(guard) = standby {
                guard.finish()?;
            }
            return Err(e.into());
        }
    };
    let mut local_hold = false;
    let clock = Instant::now();
    let mut meter = Budget {
        baseline: 0,
        since: Duration::ZERO,
        window: Duration::from_millis(window),
        limit: budget,
    };
    monitor::audit(&a[1], "start", "lifecycle", true, Some(false));
    let mut history = history::Run::start();
    let mut next_snapshot = Duration::ZERO;
    let read_totals = || -> Result<[u64; 4]> {
        let mut totals = [0u64; 4];
        for (i, total) in totals.iter_mut().enumerate() {
            *total = counts
                .get(&(i as u32), 0)?
                .iter()
                .fold(0u64, |s, v| s.saturating_add(*v));
        }
        Ok(totals)
    };
    let mut leader_exit = None;
    let mut shutdown_pending = false;
    eprintln!(
        "task {} started pid={} (stdout/stderr belong to child)",
        a[1],
        child.id()
    );
    loop {
        if leader_exit.is_none() {
            leader_exit = child.try_wait()?;
        }
        if STOP_REQUESTED.load(std::sync::atomic::Ordering::Relaxed) && !shutdown_pending {
            shutdown_pending = true;
            eprintln!(
                "{}",
                json!({"event":"shutdown_deferred","task_id":a[1],"reason":"waiting_for_task_exit"})
            );
        }
        // 主进程退出后，后台子进程仍可能发包。等组内进程全部退出再结算。
        let completed = if history.pending() && leader_exit.is_some() && !populated(cg)? {
            leader_exit
        } else {
            None
        };
        if !history.pending() && shutdown_pending && !populated(cg)? {
            break;
        }
        let totals = read_totals()?;
        let blocked = block.get(&0, 0)? != 0;
        // 只用已放行的字节计量，丢弃的重传包不再占用额度。
        if !blocked && meter.exceeded(totals[0], clock.elapsed()) {
            block.set(0, 1, 0)?;
            local_hold = true;
            monitor::audit(&a[1], "trip", "network_byte_budget", true, Some(true));
            next_snapshot = Duration::ZERO;
            eprintln!(
                "{}",
                json!({"event":"trip","task_id":a[1],"reason":"network_byte_budget","allowed_bytes":totals[0]})
            );
        }
        let metrics = resources.update(&a[1], cg, clock.elapsed(), blocked || local_hold);
        if history.pending() {
            history.observe(metrics);
        }
        if let Some(status) = completed {
            let limits = resources
                .limits
                .sample(&a[1], cg, Some(blocked || local_hold));
            history.finish(cg, status, clock.elapsed(), totals, limits);
            if shutdown_pending && !populated(cg)? {
                break;
            }
        }
        let metrics = resources.snapshot();
        if clock.elapsed() >= next_snapshot {
            let row = json!({"resources":metrics,"cgroup_inode":identity.1,"allowed_bytes":totals[0],"allowed_packets":totals[1],"dropped_bytes":totals[2],"dropped_packets":totals[3],"local_hold":local_hold,"control_hold":controller.has_hold(),"blocked":blocked||local_hold,"shutdown_pending":shutdown_pending,"limit_bytes":budget,"window_ms":window,"standby_enabled":standby.is_some(),"leader_exited":leader_exit.is_some()});
            if let Err(e) = monitor::publish(&a[1], row) {
                eprintln!("snapshot failed: {e}");
            }
            next_snapshot = clock.elapsed() + Duration::from_millis(500);
        }
        let accepted = match listener.accept() {
            Ok((s, _)) => Ok((s, false)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => match &endpoint {
                Some(ep) => ep.listener.accept().map(|(s, _)| (s, true)),
                None => Err(e),
            },
            Err(e) => Err(e),
        };
        match accepted {
            Ok((mut s, delegated)) => {
                let expected_uid = if delegated {
                    endpoint.as_ref().expect("delegated endpoint").uid
                } else {
                    0
                };
                if control_endpoint::peer_uid(&s).ok() != Some(expected_uid) {
                    continue;
                }
                s.set_read_timeout(Some(Duration::from_millis(200)))?;
                s.set_write_timeout(Some(Duration::from_millis(200)))?;
                let buf = match control::read_frame(&mut s) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("invalid control frame: {e}");
                        continue;
                    }
                };
                let op = std::str::from_utf8(&buf).unwrap_or("").trim();
                if op.starts_with('{') {
                    let was_blocked = block.get(&0, 0)? != 0;
                    let mut backend = Kernel {
                        map: &mut block,
                        cg,
                        identity,
                        local: local_hold,
                    };
                    match controller.handle(&buf, &mut backend) {
                        Ok(reply) => {
                            monitor::remote(&a[1], &reply, block.get(&0, 0).ok().map(|v| v != 0));
                            if reply.get("actions").is_some() || reply.get("state").is_some() {
                                next_snapshot = Duration::ZERO;
                            }
                            let _ = writeln!(s, "{reply}");
                        }
                        Err(e) => {
                            monitor::audit(&a[1], "rejected", "control", false, None);
                            eprintln!("control request rejected: {e}");
                        }
                    }
                    // A successful remote recovery begins a fresh local window.
                    if was_blocked && block.get(&0, 0)? == 0 {
                        meter.reset(totals[0], clock.elapsed());
                    }
                    continue;
                }
                // 授权控制入口仅接受 JSON，不能操作本地管理命令。
                if delegated {
                    continue;
                }
                let result: Result<()> = match op {
                    "trip" => block
                        .set(0, 1, 0)
                        .map(|_| local_hold = true)
                        .map_err(Into::into),
                    "resume" => block
                        .set(0, u32::from(controller.has_hold()), 0)
                        .map(|_| {
                            local_hold = false;
                            meter.reset(totals[0], clock.elapsed());
                        })
                        .map_err(Into::into),
                    "status" => Ok(()),
                    "shutdown" => {
                        // cgroup 中全部进程退出后才允许关闭监督程序。
                        if populated(cg)? {
                            Err(anyhow::anyhow!(
                                "task still populated; stop task before shutdown"
                            ))
                        } else {
                            Ok(())
                        }
                    }
                    _ => Err(anyhow::anyhow!("unknown command")),
                };
                let reply = json!({"version":1,"ok":result.is_ok(),"error":result.err().map(|e|e.to_string()),"task_id":a[1],"standby_enabled":standby.is_some(),"binding":binding_info,"blocked":block.get(&0,0)?!=0,"shutdown_pending":shutdown_pending,"local_hold":local_hold,"control_hold":controller.has_hold(),"allowed_bytes":totals[0],"allowed_packets":totals[1],"dropped_bytes":totals[2],"dropped_packets":totals[3],"leader_exited":leader_exit.is_some()});
                let _ = writeln!(s, "{reply}");
                if matches!(op, "trip" | "resume" | "shutdown") {
                    monitor::audit(
                        &a[1],
                        op,
                        "local",
                        reply["ok"] == true,
                        reply["blocked"].as_bool(),
                    );
                    next_snapshot = Duration::ZERO;
                }
                if op == "shutdown" && !populated(cg)? {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.into()),
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if history.pending() {
        let status = match leader_exit {
            Some(s) => s,
            None => child.wait()?,
        };
        let limits = resources
            .limits
            .sample(&a[1], cg, block.get(&0, 0).ok().map(|v| v != 0));
        history.finish(cg, status, clock.elapsed(), read_totals()?, limits);
    }
    if let Some(guard) = standby {
        guard.finish()?;
    }
    Ok(())
}
fn populated(cg: &Path) -> Result<bool> {
    lifecycle::flag(&fs::read_to_string(cg.join("cgroup.events"))?, "populated")
}
struct SocketGuard(PathBuf);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn meter() -> Budget {
        Budget {
            baseline: 0,
            since: Duration::ZERO,
            window: Duration::from_secs(1),
            limit: 100,
        }
    }
    #[test]
    fn boundary_burst_is_not_discarded() {
        assert!(meter().exceeded(101, Duration::from_secs(1)));
    }
    #[test]
    fn exact_limit_and_window_reset() {
        let mut m = meter();
        assert!(!m.exceeded(100, Duration::from_secs(1)));
        assert!(!m.exceeded(200, Duration::from_millis(1500)));
        assert!(m.exceeded(201, Duration::from_millis(1600)));
    }
    #[test]
    fn resume_discards_previous_usage() {
        let mut m = meter();
        assert!(m.exceeded(500, Duration::from_millis(10)));
        m.reset(500, Duration::from_millis(20));
        assert!(!m.exceeded(501, Duration::from_millis(30)));
    }
    #[test]
    fn rejects_path_escape() {
        for id in ["", "..", "a/b", "a.sock", "a b"] {
            assert!(!valid_id(id))
        }
        assert!(valid_id("task-12_A"));
    }
}
