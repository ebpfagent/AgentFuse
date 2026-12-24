// One stream per process instance. Only the supervisor controls the whole task.
use super::{decode_event, emit_event, process_identity::ProcessHandle, Cli};
use agentfuse_collector::task_binding::Binding;
use anyhow::{bail, Result};
use aya::maps::{MapData, PerCpuArray, RingBuf};
use serde_json::json;
use std::{collections::HashMap, time::Duration};
use tokio::io::unix::AsyncFd;

struct Stream {
    id: String,
    seq: u64,
    handle: Option<ProcessHandle>,
}

impl Stream {
    fn ended(&self, pid: u32) -> Result<bool> {
        if let Some(h) = &self.handle {
            return h.exited();
        }
        // Short-lived children can disappear before pidfd_open.
        Ok(!std::path::Path::new(&format!("/proc/{pid}")).try_exists()?)
    }
}

pub async fn run(
    cli: &Cli,
    b: Binding,
    mut ring: AsyncFd<RingBuf<MapData>>,
    drops: PerCpuArray<MapData, u64>,
    tick: u64,
) -> Result<()> {
    // 同一任务内的进程编号可能复用，启动时间不同的实例各自维护事件序号。
    let mut streams = HashMap::<(u32, u64), Stream>::new();
    let mut timer = tokio::time::interval(Duration::from_millis(100));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    let mut emitted = 0u64;
    let mut exits = 0u64;
    let mut rejected = 0u64;
    let mut ending = false;
    let mut backlog = false;
    let mut final_pass = false;
    eprintln!(
        "{}",
        json!({"event":"collector_ready","task_id":b.id,"cgroup_id":b.inode,"all_processes":true})
    );
    loop {
        let mut sweep = ending;
        tokio::select! {
            _=term.recv()=>break,
            _=&mut interrupt=>break,
            _=timer.tick()=> { sweep=true; ending = !b.live()?; }
            _=tokio::task::yield_now(), if backlog=>{}
            ready=ring.readable_mut()=>{ready?.clear_ready();}
        }
        // Check exits before draining, publish them only after all earlier frames.
        let mut ended = Vec::new();
        if sweep {
            for (&key, s) in &streams {
                if s.ended(key.0)? {
                    ended.push(key);
                }
            }
        }
        let mut drained = false;
        for _ in 0..1024 {
            let Some(raw) = ring.get_mut().next() else {
                drained = true;
                break;
            };
            let Some(e) = decode_event(&raw) else {
                rejected += 1;
                continue;
            };
            let start = e.process_start_boottime_ns;
            if e.cgroup_id != b.inode || start == 0 || e.tgid == 0 || e.timestamp_ns < b.since {
                rejected += 1;
                continue;
            }
            let key = (e.tgid, start);
            if streams.len() >= 4096 && !streams.contains_key(&key) {
                bail!("too many concurrent task streams")
            }
            let s = match streams.entry(key) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    let handle = ProcessHandle::open(e.tgid)
                        .ok()
                        .filter(|h| h.start_ticks == start / tick);
                    v.insert(Stream {
                        id: std::fs::read_to_string("/proc/sys/kernel/random/uuid")?
                            .trim()
                            .into(),
                        seq: 0,
                        handle,
                    })
                }
            };
            s.seq += 1;
            emitted += 1;
            emit_event(cli, &e, &s.id, s.seq, &b.boot);
        }
        backlog = !drained;
        if backlog {
            continue;
        }
        for (pid, start) in ended {
            let s = streams.remove(&(pid, start)).unwrap();
            exits += 1;
            println!(
                "{}",
                json!({"schema_version":2,"kind":"process_exit","task_id":b.id,"cgroup_id":b.inode,"stream_id":s.id,"sequence":s.seq+1,"boot_id":b.boot,"tgid":pid,"process_start_boottime_ns":start,"process_start_ticks":start/tick,"source":if s.handle.is_some(){"pidfd"}else{"proc_missing"},"timestamp_source":"userspace_observation"})
            );
        }
        if ending {
            if final_pass || streams.is_empty() {
                break;
            }
            final_pass = true;
        }
    }
    let lost = drops.get(&0, 0)?.iter().copied().sum::<u64>();
    eprintln!(
        "{}",
        json!({"event":"collector_summary","task_id":b.id,"emitted":emitted,"process_exits":exits,"ring_drops":lost,"identity_rejected":rejected,"remaining_streams":streams.len()})
    );
    Ok(())
}
