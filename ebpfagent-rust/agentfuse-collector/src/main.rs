mod policy;
mod process_identity;
mod task_stream;

use std::{
    convert::TryInto,
    mem::{size_of, MaybeUninit},
    net::Ipv4Addr,
    ptr,
};

use anyhow::{anyhow, bail, Context, Result};
use aya::{
    maps::{Array, HashMap as AyaHashMap, RingBuf},
    programs::TracePoint,
    Ebpf,
};
use policy::{EventKind, PolicyConfig, PolicyEngine, PolicyEvent, TriggerReason};
use serde::Serialize;
use tokio::io::unix::AsyncFd;

const EVENT_EXECVE: u32 = 1;
const EVENT_CONNECT: u32 = 2;
const EVENT_WRITE: u32 = 3;
const EVENT_SENDTO: u32 = 4;
const EVENT_EXIT: u32 = 5;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct AgentFuseEvent {
    event_type: u32,
    pid: u32,
    tgid: u32,
    _pad0: u32,
    timestamp_ns: u64,
    process_start_boottime_ns: u64,
    cgroup_id: u64,
    bytes: u64,
    comm: [u8; 16],
    fd: i32,
    sockaddr_family: u16,
    dst_port_be: u16,
    dst_ip_be: u32,
    _reserved: u32,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum FuseAction {
    Log,
    Stop,
    Terminate,
}

impl FuseAction {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "log" => Ok(Self::Log),
            "stop" => Ok(Self::Stop),
            "terminate" => Ok(Self::Terminate),
            other => bail!("unknown action '{other}', expected log|stop|terminate"),
        }
    }
}

#[derive(Debug)]
struct Cli {
    ebpf_path: String,
    task_id: Option<String>,
    guard_events: bool,
    pid: u32,
    window_sec: u64,
    max_events: u64,
    max_bytes: u64,
    active_ttl_sec: u64,
    cooldown_sec: u64,
    api_ports: Vec<u16>,
    action: FuseAction,
}

#[derive(Serialize)]
struct FuseAlert {
    #[serde(skip_serializing_if = "Option::is_none")]
    task_id: Option<String>,
    cgroup_id: u64,
    sequence: u64,
    schema_version: u32,
    stream_id: String,
    boot_id: String,
    tgid: u32,
    process_start_boottime_ns: u64,
    kind: &'static str,
    pid: u32,
    action: FuseAction,
    reason: &'static str,
    window_events: u64,
    window_bytes: u64,
    timestamp_ns: u64,
}

fn task_inode(id: &str, pid: u32) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    if id.is_empty()
        || id.len() > 48
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, 45 | 95))
    {
        bail!("invalid task ID");
    }
    let cg = std::path::Path::new("/sys/fs/cgroup/agentfuse").join(id);
    let inode = cg.metadata()?.ino();
    let members = std::fs::read_to_string(cg.join("cgroup.procs"))?;
    if !members.lines().any(|line| line.parse::<u32>() == Ok(pid)) || cg.metadata()?.ino() != inode
    {
        bail!("process does not belong to the requested task");
    }
    Ok(inode)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = parse_args()?;
    let group = if cli.pid == 0 {
        Some(agentfuse_collector::task_binding::Binding::active(
            cli.task_id.as_deref().context("missing task")?,
        )?)
    } else {
        None
    };
    let process = if group.is_none() {
        Some(process_identity::ProcessHandle::open(cli.pid)?)
    } else {
        None
    };
    let task_cgroup = cli
        .task_id
        .as_deref()
        .filter(|_| group.is_none())
        .map(|id| task_inode(id, cli.pid))
        .transpose()?;
    if task_cgroup.is_some() && process.as_ref().context("missing process")?.exited()? {
        bail!("process exited during task binding");
    }
    let layout = process_identity::offsets(&std::fs::read("/sys/kernel/btf/vmlinux")?)?;
    let mut bpf = Ebpf::load_file(&cli.ebpf_path)
        .with_context(|| format!("failed to load eBPF object: {}", cli.ebpf_path))?;

    let mut identity_config = Array::<_, u64>::try_from(
        bpf.take_map("IDENTITY_CONFIG")
            .context("IDENTITY_CONFIG missing; rebuild eBPF object")?,
    )?;
    identity_config.set(0, layout.0 as u64, 0)?;
    identity_config.set(1, layout.1 as u64, 0)?;
    let tick_ns = 1_000_000_000 / process_identity::ticks_per_second()?;
    identity_config.set(2, tick_ns, 0)?;

    use std::os::unix::fs::MetadataExt;
    let ns = std::fs::metadata("/proc/self/ns/pid")?;
    if group.is_none() {
        let target_ns = std::fs::metadata(format!("/proc/{}/ns/pid", cli.pid))?;
        if (ns.dev(), ns.ino()) != (target_ns.dev(), target_ns.ino()) {
            bail!("collector and target must share a PID namespace");
        }
    }
    identity_config.set(3, ns.dev(), 0)?;
    identity_config.set(4, ns.ino(), 0)?;

    bind_tracepoint(
        &mut bpf,
        "agentfuse_tp_connect",
        "syscalls",
        "sys_enter_connect",
    )?;
    bind_tracepoint(
        &mut bpf,
        "agentfuse_tp_write",
        "syscalls",
        "sys_enter_write",
    )?;
    bind_tracepoint(&mut bpf, "agentfuse_tp_exit", "sched", "sched_process_exit")?;
    try_bind_tracepoint(
        &mut bpf,
        "agentfuse_tp_sendto",
        "syscalls",
        "sys_enter_sendto",
    );
    try_bind_tracepoint(
        &mut bpf,
        "agentfuse_tp_execve",
        "syscalls",
        "sys_enter_execve",
    );

    let drops = aya::maps::PerCpuArray::<_, u64>::try_from(
        bpf.take_map("RING_DROPS")
            .context("RING_DROPS missing; rebuild eBPF object")?,
    )?;
    let events_map = bpf
        .take_map("EVENTS")
        .ok_or_else(|| anyhow!("EVENTS ring buffer not found"))?;
    let ring_buf = RingBuf::try_from(events_map)?;
    // SAFETY: RingBuf owns a stable file descriptor for the entire AsyncFd lifetime.
    let mut async_ring = unsafe { AsyncFd::register(ring_buf)? };

    if let Some(binding) = group {
        if !binding.live()? {
            bail!("task ended during attachment")
        }
        identity_config.set(5, binding.inode, 0)?;
        return task_stream::run(&cli, binding, async_ring, drops, tick_ns).await;
    }
    let process = process.context("missing process")?;
    let target_map = bpf
        .take_map("TARGET_PIDS")
        .ok_or_else(|| anyhow!("TARGET_PIDS map not found"))?;
    let mut target_pids: AyaHashMap<_, u32, u64> = AyaHashMap::try_from(target_map)?;
    target_pids.insert(cli.pid, process.start_ticks, 0)?;
    if process.exited()? {
        bail!("target exited during probe attachment");
    }

    let mut policy = PolicyEngine::new(PolicyConfig {
        window_ns: seconds_to_ns(cli.window_sec),
        max_events: cli.max_events,
        max_bytes: cli.max_bytes,
        active_ttl_ns: seconds_to_ns(cli.active_ttl_sec),
        cooldown_ns: seconds_to_ns(cli.cooldown_sec),
        api_ports: cli.api_ports.clone(),
    });

    eprintln!(
        "[agentfuse] monitoring pid={} ports={:?} window={}s max_events={} max_bytes={} action={:?}",
        cli.pid, cli.api_ports, cli.window_sec, cli.max_events, cli.max_bytes, cli.action
    );

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    let mut lifetime = tokio::time::interval(std::time::Duration::from_millis(100));
    let stream_id = std::fs::read_to_string("/proc/sys/kernel/random/uuid")?
        .trim()
        .to_string();
    eprintln!(
        "{}",
        serde_json::json!({"event":"collector_ready","pid_namespace":ns.ino(),"tgid":cli.pid,"process_start_ticks":process.start_ticks,"stream_id":stream_id})
    );
    let mut observed_start = None;
    let mut invalid_frames = 0u64;
    let mut identity_rejected = 0u64;
    let mut after_exit = 0u64;
    let mut terminated = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut reason = "interrupted";
    let mut sequence = 0u64;
    let mut emitted = 0u64;
    loop {
        tokio::select! {
            _ = terminated.recv() => {
                reason = "sigterm";
                break;
            }
            _ = lifetime.tick() => {
                if process.exited()? {
                    reason = "process_exit";
                    if let Some(start) = observed_start { policy.retire(cli.pid, start); }
                    sequence += 1;
                    let mut exit = serde_json::json!({"schema_version":2,"kind":"process_exit","sequence":sequence,"stream_id":stream_id,"boot_id":process.boot_id,"tgid":cli.pid,"process_start_boottime_ns":observed_start,"process_start_ticks":process.start_ticks,"source":"pidfd","timestamp_source":"userspace_observation"});
                    if let Some(id) = &cli.task_id {
                        exit["task_id"] = serde_json::json!(id);
                    }
                    println!("{exit}");
                    break;
                }
            }
            _ = &mut ctrl_c => {
                eprintln!("[agentfuse] received Ctrl-C, exiting");
                break;
            }
            readiness = async_ring.readable_mut() => {
                let mut guard = readiness?;
                let ring = guard.get_inner_mut();
                // 限制单次读取量，持续写入时仍能处理退出通知。
                for _ in 0..256 {
                    let Some(raw) = ring.next() else {
                        guard.clear_ready();
                        break;
                    };
                    let Some(event) = decode_event(&raw) else { invalid_frames += 1; continue };
                    if process.exited()? { after_exit += 1; continue; }
                    if event.tgid != cli.pid || event.process_start_boottime_ns == 0 || event.process_start_boottime_ns / (1_000_000_000 / process.ticks_per_second) != process.start_ticks { identity_rejected += 1; continue; }
                    if task_cgroup.is_some_and(|id| id != event.cgroup_id) {
                        identity_rejected += 1;
                        continue;
                    }
                    if observed_start.is_some_and(|start| start != event.process_start_boottime_ns) { bail!("process identity changed; refusing mixed instances"); }
                    observed_start = Some(event.process_start_boottime_ns);
                    sequence += 1;
                    emitted += 1;
                    emit_event(&cli,&event,&stream_id,sequence,&process.boot_id);
                    if let Some(trigger) = policy.observe(to_policy_event(&event)) {
                        let reason = match trigger.reason {
                            TriggerReason::EventRate => "event_rate",
                            TriggerReason::ByteVolume => "byte_volume",
                            TriggerReason::EventRateAndByteVolume => "event_rate_and_byte_volume",
                        };
                        sequence += 1;
                        let alert = FuseAlert {
                            task_id: cli.task_id.clone(),
                            cgroup_id: event.cgroup_id,
                            sequence,
                            schema_version:2,
                            stream_id:stream_id.clone(),
                            boot_id:process.boot_id.clone(),
                            tgid:trigger.tgid,
                            process_start_boottime_ns:trigger.process_start_boottime_ns,
                            kind: "fuse_triggered",
                            pid: trigger.tgid,
                            action: cli.action,
                            reason,
                            window_events: trigger.window_events,
                            window_bytes: trigger.window_bytes,
                            timestamp_ns: event.timestamp_ns,
                        };
                        println!("{}", serde_json::to_string(&alert)?);
                        apply_action(cli.action, &process)?;
                    }
                }
            }
        }
    }

    target_pids.remove(&cli.pid)?;
    let total = |index: u32| -> Result<u64> {
        Ok(drops
            .get(&index, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add))
    };
    let ring_drops = total(0)?;
    eprintln!(
        "{}",
        serde_json::json!({
            "event":"collector_summary","target_hits":total(1)?,"start_reads":total(2)?,"start_matches":total(3)?, "stream_id":stream_id, "reason": reason,
            "emitted":emitted, "ring_drops":ring_drops, "invalid_frames":invalid_frames,
            "identity_rejected":identity_rejected, "after_exit":after_exit
        })
    );
    Ok(())
}

fn emit_event(cli: &Cli, event: &AgentFuseEvent, stream_id: &str, sequence: u64, boot_id: &str) {
    let event_kind = match event.event_type {
        1 => "execve_enter",
        2 => "connect_enter",
        3 => "write_enter",
        4 => "sendto_enter",
        5 => "thread_exit",
        _ => "unknown",
    };
    let event_kind = if cli.guard_events {
        event_kind.strip_suffix("_enter").unwrap_or(event_kind)
    } else {
        event_kind
    };
    let comm_end = event
        .comm
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(event.comm.len());
    let mut row = serde_json::json!({"schema_version":2,"kind":"process_event","stream_id":stream_id,"sequence":sequence,"boot_id":boot_id,"tgid":event.tgid,"tid":event.pid,"process_start_boottime_ns":event.process_start_boottime_ns,"event_monotonic_ns":event.timestamp_ns,"cgroup_id":event.cgroup_id,"comm":String::from_utf8_lossy(&event.comm[..comm_end]),"event_type":event_kind,"requested_bytes":event.bytes,"fd":event.fd,"dst_port":u16::from_be(event.dst_port_be)});
    if let Some(id) = &cli.task_id {
        row["task_id"] = serde_json::json!(id);
    }
    println!("{row}");
}
fn parse_args() -> Result<Cli> {
    let mut args = std::env::args().skip(1);
    let ebpf_path = args
        .next()
        .ok_or_else(|| anyhow!("usage: agentfuse-collector <ebpf-object> (--pid <PID> | --all-processes --task-id <ID>) [options]"))?;

    let mut all = false;
    let mut pid = None;
    let mut task_id = None;
    let mut guard_events = false;
    let mut window_sec = 10;
    let mut max_events = 120;
    let mut max_bytes = 8 * 1024 * 1024;
    let mut active_ttl_sec = 120;
    let mut cooldown_sec = 30;
    let mut api_ports = vec![443];
    let mut action = FuseAction::Log;

    while let Some(flag) = args.next() {
        let value = || anyhow!("missing value for {flag}");
        match flag.as_str() {
            "--all-processes" => all = true,
            "--guard-events" => guard_events = true,
            "--task-id" if task_id.is_none() => task_id = Some(args.next().ok_or_else(value)?),
            "--pid" => pid = Some(args.next().ok_or_else(value)?.parse()?),
            "--window-sec" => window_sec = args.next().ok_or_else(value)?.parse()?,
            "--max-events" => max_events = args.next().ok_or_else(value)?.parse()?,
            "--max-bytes" => max_bytes = args.next().ok_or_else(value)?.parse()?,
            "--active-ttl-sec" => active_ttl_sec = args.next().ok_or_else(value)?.parse()?,
            "--cooldown-sec" => cooldown_sec = args.next().ok_or_else(value)?.parse()?,
            "--api-ports" => {
                let raw = args.next().ok_or_else(value)?;
                api_ports = raw
                    .split(',')
                    .map(str::parse)
                    .collect::<std::result::Result<Vec<u16>, _>>()?;
            }
            "--action" => action = FuseAction::parse(&args.next().ok_or_else(value)?)?,
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => bail!("unknown option: {other}"),
        }
    }

    if all && (pid.is_some() || task_id.is_none() || !matches!(action, FuseAction::Log)) {
        bail!("--all-processes requires --task-id, log only, without --pid")
    }
    if pid == Some(0) {
        bail!("invalid TGID")
    }
    Ok(Cli {
        ebpf_path,
        task_id,
        guard_events,
        pid: if all {
            0
        } else {
            pid.context("--pid or --all-processes is required")?
        },
        window_sec,
        max_events,
        max_bytes,
        active_ttl_sec,
        cooldown_sec,
        api_ports,
        action,
    })
}

fn print_help() {
    println!(
        "agentfuse-collector <ebpf-object> (--pid <PID> | --all-processes --task-id <ID>)\n\
         Options:\n\
           --guard-events          use syscall names for Go behavior rules
\n           --task-id <ID>         require membership in this task cgroup
\n           --window-sec <N>       sliding window in seconds (default 10)\n\
           --max-events <N>       egress events per window (default 120)\n\
           --max-bytes <N>        egress bytes per window (default 8388608)\n\
           --active-ttl-sec <N>   keep a 443 connection active for N seconds (default 120)\n\
           --cooldown-sec <N>     minimum time between triggers (default 30)\n\
           --api-ports <P1,P2>    API destination ports (default 443)\n\
           --action <MODE>        log|stop|terminate (default log)"
    );
}

fn bind_tracepoint(bpf: &mut Ebpf, program: &str, category: &str, name: &str) -> Result<()> {
    let program_obj = bpf
        .program_mut(program)
        .ok_or_else(|| anyhow!("program not found: {program}"))?;
    let tracepoint: &mut TracePoint = program_obj.try_into()?;
    tracepoint.load()?;
    tracepoint.attach(category, name)?;
    Ok(())
}

fn try_bind_tracepoint(bpf: &mut Ebpf, program: &str, category: &str, name: &str) {
    if let Err(error) = bind_tracepoint(bpf, program, category, name) {
        eprintln!("[agentfuse] optional tracepoint {category}/{name} unavailable: {error}");
    }
}

fn decode_event(raw: &[u8]) -> Option<AgentFuseEvent> {
    // 旧版事件的字段布局不同，长度不符时整条丢弃。
    if raw.len() != size_of::<AgentFuseEvent>() {
        return None;
    }
    let mut holder = MaybeUninit::<AgentFuseEvent>::uninit();
    unsafe {
        ptr::copy_nonoverlapping(
            raw.as_ptr(),
            holder.as_mut_ptr() as *mut u8,
            size_of::<AgentFuseEvent>(),
        );
        Some(holder.assume_init())
    }
}

fn to_policy_event(event: &AgentFuseEvent) -> PolicyEvent {
    let kind = match event.event_type {
        EVENT_EXECVE => EventKind::Execve,
        EVENT_CONNECT => EventKind::Connect,
        EVENT_WRITE => EventKind::Write,
        EVENT_SENDTO => EventKind::SendTo,
        EVENT_EXIT => EventKind::Exit,
        _ => EventKind::Unknown,
    };
    let dst_port = (event.dst_port_be != 0).then(|| u16::from_be(event.dst_port_be));
    let _dst_ip =
        (event.dst_ip_be != 0).then(|| Ipv4Addr::from(u32::from_be(event.dst_ip_be)).to_string());
    PolicyEvent {
        kind,
        tgid: event.tgid,
        process_start_boottime_ns: event.process_start_boottime_ns,
        timestamp_ns: event.timestamp_ns,
        bytes: event.bytes,
        dst_port,
    }
}

fn seconds_to_ns(seconds: u64) -> u64 {
    seconds.saturating_mul(1_000_000_000)
}

fn apply_action(action: FuseAction, process: &process_identity::ProcessHandle) -> Result<()> {
    match action {
        FuseAction::Log => Ok(()),
        FuseAction::Stop => process.signal(libc::SIGSTOP),
        FuseAction::Terminate => process.signal(libc::SIGTERM),
    }
}

#[cfg(test)]
mod abi_tests {
    use super::*;
    #[test]
    fn reject_old_event_layout() {
        assert!(decode_event(&[0; 64]).is_none());
        assert_eq!(size_of::<AgentFuseEvent>(), 80);
    }
}
