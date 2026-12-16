mod policy;

use std::{
    convert::TryInto,
    mem::{size_of, MaybeUninit},
    net::Ipv4Addr,
    ptr,
};

use anyhow::{anyhow, bail, Context, Result};
use aya::{
    maps::{HashMap as AyaHashMap, RingBuf},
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
    kind: &'static str,
    pid: u32,
    action: FuseAction,
    reason: &'static str,
    window_events: u64,
    window_bytes: u64,
    timestamp_ns: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = parse_args()?;
    let mut bpf = Ebpf::load_file(&cli.ebpf_path)
        .with_context(|| format!("failed to load eBPF object: {}", cli.ebpf_path))?;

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

    let target_map = bpf
        .take_map("TARGET_PIDS")
        .ok_or_else(|| anyhow!("TARGET_PIDS map not found"))?;
    let mut target_pids: AyaHashMap<_, u32, u8> = AyaHashMap::try_from(target_map)?;
    target_pids.insert(cli.pid, 1, 0)?;

    let events_map = bpf
        .take_map("EVENTS")
        .ok_or_else(|| anyhow!("EVENTS ring buffer not found"))?;
    let ring_buf = RingBuf::try_from(events_map)?;
    // SAFETY: RingBuf owns a stable file descriptor for the entire AsyncFd lifetime.
    let mut async_ring = unsafe { AsyncFd::register(ring_buf)? };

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

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                eprintln!("[agentfuse] received Ctrl-C, exiting");
                break;
            }
            readiness = async_ring.readable_mut() => {
                let mut guard = readiness?;
                let ring = guard.get_inner_mut();
                while let Some(raw) = ring.next() {
                    let Some(event) = decode_event(&raw) else { continue };
                    if let Some(trigger) = policy.observe(to_policy_event(&event)) {
                        let reason = match trigger.reason {
                            TriggerReason::EventRate => "event_rate",
                            TriggerReason::ByteVolume => "byte_volume",
                            TriggerReason::EventRateAndByteVolume => "event_rate_and_byte_volume",
                        };
                        let alert = FuseAlert {
                            kind: "fuse_triggered",
                            pid: trigger.tgid,
                            action: cli.action,
                            reason,
                            window_events: trigger.window_events,
                            window_bytes: trigger.window_bytes,
                            timestamp_ns: event.timestamp_ns,
                        };
                        println!("{}", serde_json::to_string(&alert)?);
                        apply_action(cli.action, trigger.tgid)?;
                    }
                }
                guard.clear_ready();
            }
        }
    }

    Ok(())
}

fn parse_args() -> Result<Cli> {
    let mut args = std::env::args().skip(1);
    let ebpf_path = args
        .next()
        .ok_or_else(|| anyhow!("usage: agentfuse-collector <ebpf-object> --pid <PID> [options]"))?;

    let mut pid = None;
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

    Ok(Cli {
        ebpf_path,
        pid: pid.ok_or_else(|| anyhow!("--pid is required"))?,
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
        "agentfuse-collector <ebpf-object> --pid <PID>\n\
         Options:\n\
           --window-sec <N>       sliding window in seconds (default 10)\n\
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
    if raw.len() < size_of::<AgentFuseEvent>() {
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
        timestamp_ns: event.timestamp_ns,
        bytes: event.bytes,
        dst_port,
    }
}

fn seconds_to_ns(seconds: u64) -> u64 {
    seconds.saturating_mul(1_000_000_000)
}

fn apply_action(action: FuseAction, pid: u32) -> Result<()> {
    match action {
        FuseAction::Log => Ok(()),
        FuseAction::Stop => send_signal(pid, 19, "SIGSTOP"),
        FuseAction::Terminate => send_signal(pid, 15, "SIGTERM"),
    }
}

fn send_signal(pid: u32, signal: i32, name: &str) -> Result<()> {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let rc = unsafe { kill(pid as i32, signal) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to send {name} to pid {pid}"));
    }
    eprintln!("[agentfuse] sent {name} to pid {pid}");
    Ok(())
}
