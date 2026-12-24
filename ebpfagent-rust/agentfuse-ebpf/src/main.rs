#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_task,
        bpf_get_ns_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_user,
    },
    macros::{map, tracepoint},
    maps::{Array, HashMap, RingBuf},
    programs::TracePointContext,
};

const EVENT_EXECVE: u32 = 1;
const EVENT_CONNECT: u32 = 2;
const EVENT_WRITE: u32 = 3;
const EVENT_SENDTO: u32 = 4;
const EVENT_EXIT: u32 = 5;

const AF_INET6: u16 = 10;
const AF_INET: u16 = 2;
const ARG0_OFF: usize = 16;
const ARG1_OFF: usize = 24;
const ARG2_OFF: usize = 32;
const ARG4_OFF: usize = 48;
const ARG5_OFF: usize = 56;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AgentFuseEvent {
    pub event_type: u32,
    pub pid: u32,
    pub tgid: u32,
    pub _pad0: u32,
    pub timestamp_ns: u64,
    pub process_start_boottime_ns: u64,
    pub cgroup_id: u64,
    pub bytes: u64,
    pub comm: [u8; 16],
    pub fd: i32,
    pub sockaddr_family: u16,
    pub dst_port_be: u16,
    pub dst_ip_be: u32,
    pub _reserved: u32,
}

impl AgentFuseEvent {
    #[inline(always)]
    const fn zeroed(event_type: u32) -> Self {
        Self {
            event_type,
            pid: 0,
            tgid: 0,
            _pad0: 0,
            timestamp_ns: 0,
            process_start_boottime_ns: 0,
            cgroup_id: 0,
            bytes: 0,
            comm: [0; 16],
            fd: -1,
            sockaddr_family: 0,
            dst_port_be: 0,
            dst_ip_be: 0,
            _reserved: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(512 * 1024, 0);

// 每个 CPU 单独记录写入失败，避免共享计数器竞争。
#[map]
static RING_DROPS: aya_ebpf::maps::PerCpuArray<u64> =
    aya_ebpf::maps::PerCpuArray::with_max_entries(4, 0);

#[inline(always)]
fn count_stage(index: u32) {
    if let Some(value) = RING_DROPS.get_ptr_mut(index) {
        unsafe {
            *value = (*value).wrapping_add(1);
        }
    }
}

#[inline(always)]
fn publish(event: &AgentFuseEvent) {
    // 写入失败的事件没有进入用户态，单看用户态序号无法发现这类丢失。
    if EVENTS.output(event, 0).is_err() {
        if let Some(count) = RING_DROPS.get_ptr_mut(0) {
            unsafe {
                *count = (*count).wrapping_add(1);
            }
        }
    }
}

// 用户态在启动时写入需要监控的 TGID。未列入该表的进程不会产生事件。
#[map]
static TARGET_PIDS: HashMap<u32, u64> = HashMap::with_max_entries(64, 0);
// group_leader、start_boottime 偏移和每个时钟刻度的纳秒数由用户态写入。
#[map]
static IDENTITY_CONFIG: Array<u64> = Array::with_max_entries(6, 0);

#[used]
#[no_mangle]
#[link_section = "license"]
static LICENSE: [u8; 4] = *b"GPL\0";

#[tracepoint]
pub fn agentfuse_tp_execve(ctx: TracePointContext) -> u32 {
    emit_simple(ctx, EVENT_EXECVE)
}

#[tracepoint]
pub fn agentfuse_tp_connect(ctx: TracePointContext) -> u32 {
    match handle_connect(ctx) {
        Ok(value) => value,
        Err(_) => 0,
    }
}

#[tracepoint]
pub fn agentfuse_tp_write(ctx: TracePointContext) -> u32 {
    match handle_write(ctx, EVENT_WRITE) {
        Ok(value) => value,
        Err(_) => 0,
    }
}

#[tracepoint]
pub fn agentfuse_tp_sendto(ctx: TracePointContext) -> u32 {
    match handle_sendto(ctx) {
        Ok(value) => value,
        Err(_) => 0,
    }
}

#[tracepoint]
pub fn agentfuse_tp_exit(ctx: TracePointContext) -> u32 {
    emit_simple(ctx, EVENT_EXIT)
}

#[inline(always)]
fn emit_simple(_ctx: TracePointContext, event_type: u32) -> u32 {
    if let Some(event) = base_event(event_type) {
        // 此处输出线程退出；整个线程组的结束由用户态 pidfd 确认。
        publish(&event);
    }
    0
}

#[inline(always)]
fn handle_write(ctx: TracePointContext, event_type: u32) -> Result<u32, i64> {
    let mut event = match base_event(event_type) {
        Some(value) => value,
        None => return Ok(0),
    };

    let fd_raw: i64 = unsafe { ctx.read_at(ARG0_OFF)? };
    let count_raw: u64 = unsafe { ctx.read_at(ARG2_OFF)? };
    event.fd = fd_raw as i32;
    event.bytes = count_raw;
    publish(&event);
    Ok(0)
}

#[inline(always)]
fn handle_sendto(ctx: TracePointContext) -> Result<u32, i64> {
    let mut event = match base_event(EVENT_SENDTO) {
        Some(value) => value,
        None => return Ok(0),
    };

    let fd_raw: i64 = unsafe { ctx.read_at(ARG0_OFF)? };
    let len_raw: u64 = unsafe { ctx.read_at(ARG2_OFF)? };
    let sockaddr_raw: u64 = unsafe { ctx.read_at(ARG4_OFF)? };
    let addr_len_raw: u64 = unsafe { ctx.read_at(ARG5_OFF)? };

    event.fd = fd_raw as i32;
    event.bytes = len_raw;
    read_sockaddr(sockaddr_raw, addr_len_raw, &mut event);
    publish(&event);
    Ok(0)
}

#[inline(always)]
fn handle_connect(ctx: TracePointContext) -> Result<u32, i64> {
    let mut event = match base_event(EVENT_CONNECT) {
        Some(value) => value,
        None => return Ok(0),
    };

    let fd_raw: i64 = unsafe { ctx.read_at(ARG0_OFF)? };
    let sockaddr_raw: u64 = unsafe { ctx.read_at(ARG1_OFF)? };
    let addr_len_raw: u64 = unsafe { ctx.read_at(ARG2_OFF)? };
    event.fd = fd_raw as i32;
    read_sockaddr(sockaddr_raw, addr_len_raw, &mut event);

    if matches!(event.sockaddr_family, AF_INET | AF_INET6) {
        publish(&event);
    }
    Ok(0)
}

#[inline(always)]
fn read_sockaddr(raw: u64, len: u64, event: &mut AgentFuseEvent) {
    let ptr = raw as *const SockAddrIn;
    if ptr.is_null() || len < core::mem::size_of::<SockAddrIn>() as u64 {
        return;
    }

    if let Ok(addr) = unsafe { bpf_probe_read_user(ptr) } {
        event.sockaddr_family = addr.sin_family;
        if addr.sin_family == AF_INET6 && len >= 28 {
            event.dst_port_be = addr.sin_port;
        } else if addr.sin_family == AF_INET {
            event.dst_port_be = addr.sin_port;
            event.dst_ip_be = addr.sin_addr;
        }
    }
}

#[inline(always)]
fn base_event(event_type: u32) -> Option<AgentFuseEvent> {
    // Slot 5 is enabled only after all probes are attached.
    let group = *IDENTITY_CONFIG.get(5)?;
    let cg = if group != 0 {
        // 先排除其他任务的事件，再读取进程身份，减少无关探针开销。
        let current = unsafe { bpf_get_current_cgroup_id() };
        if current != group {
            return None;
        }
        current
    } else {
        0
    };
    // /proc 和 pidfd 使用采集器所在 PID 命名空间的编号。
    let mut ns = aya_ebpf::bindings::bpf_pidns_info { pid: 0, tgid: 0 };
    let rc = unsafe {
        bpf_get_ns_current_pid_tgid(
            *IDENTITY_CONFIG.get(3)?,
            *IDENTITY_CONFIG.get(4)?,
            &mut ns,
            core::mem::size_of::<aya_ebpf::bindings::bpf_pidns_info>() as u32,
        )
    };
    if rc != 0 {
        return None;
    }
    let pid = ns.pid;
    let tgid = ns.tgid;
    let expected_ticks = if group == 0 {
        *unsafe { TARGET_PIDS.get(&tgid) }?
    } else {
        0
    };
    count_stage(1);
    let leader_offset = *IDENTITY_CONFIG.get(0)?;
    let start_offset = *IDENTITY_CONFIG.get(1)?;
    let tick_ns = *IDENTITY_CONFIG.get(2)?;
    if tick_ns == 0 || leader_offset > 65536 || start_offset > 65536 {
        return None;
    }
    let task = unsafe { bpf_get_current_task() };
    let leader: u64 = unsafe { bpf_probe_read_kernel((task + leader_offset) as *const u64).ok()? };
    if leader == 0 {
        return None;
    }
    let start: u64 = unsafe { bpf_probe_read_kernel((leader + start_offset) as *const u64).ok()? };
    count_stage(2);
    if start == 0 || (group == 0 && start / tick_ns != expected_ticks) {
        return None;
    }

    count_stage(3);
    let mut event = AgentFuseEvent::zeroed(event_type);
    event.pid = pid;
    event.tgid = tgid;
    event.timestamp_ns = unsafe { bpf_ktime_get_ns() };
    event.process_start_boottime_ns = start;
    event.cgroup_id = if group == 0 {
        unsafe { bpf_get_current_cgroup_id() }
    } else {
        cg
    };
    event.comm = bpf_get_current_comm().unwrap_or([0; 16]);
    Some(event)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
