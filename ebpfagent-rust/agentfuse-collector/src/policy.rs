use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Execve,
    Connect,
    Write,
    SendTo,
    Exit,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub struct PolicyEvent {
    pub kind: EventKind,
    pub tgid: u32,
    pub process_start_boottime_ns: u64,
    pub timestamp_ns: u64,
    pub bytes: u64,
    pub dst_port: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct PolicyConfig {
    pub window_ns: u64,
    pub max_events: u64,
    pub max_bytes: u64,
    pub active_ttl_ns: u64,
    pub cooldown_ns: u64,
    pub api_ports: Vec<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerReason {
    EventRate,
    ByteVolume,
    EventRateAndByteVolume,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub tgid: u32,
    pub process_start_boottime_ns: u64,
    pub window_events: u64,
    pub window_bytes: u64,
    pub reason: TriggerReason,
}

#[derive(Default, Debug)]
struct PidState {
    window_start_ns: u64,
    events: u64,
    bytes: u64,
    last_api_connect_ns: Option<u64>,
    last_trigger_ns: Option<u64>,
}

pub struct PolicyEngine {
    config: PolicyConfig,
    states: HashMap<(u32, u64), PidState>,
    retired: HashSet<(u32, u64)>,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig) -> Self {
        Self {
            config,
            states: HashMap::new(),
            retired: HashSet::new(),
        }
    }

    // 当前采集器只绑定一个进程；结束标记保留至本次采集结束。
    pub fn retire(&mut self, tgid: u32, start: u64) {
        self.states.remove(&(tgid, start));
        self.retired.insert((tgid, start));
    }
    pub fn observe(&mut self, event: PolicyEvent) -> Option<Trigger> {
        if event.kind == EventKind::Exit {
            // 线程退出不能清除整个进程窗口。
            return None;
        }

        let key = (event.tgid, event.process_start_boottime_ns);
        if event.process_start_boottime_ns == 0 || self.retired.contains(&key) {
            return None;
        }
        let state = self.states.entry(key).or_default();

        if event.kind == EventKind::Connect {
            if event
                .dst_port
                .is_some_and(|port| self.config.api_ports.contains(&port))
            {
                state.last_api_connect_ns = Some(event.timestamp_ns);
                if state.window_start_ns == 0
                    || event.timestamp_ns.saturating_sub(state.window_start_ns)
                        >= self.config.window_ns
                {
                    state.window_start_ns = event.timestamp_ns;
                    state.events = 0;
                    state.bytes = 0;
                }
            }
            return None;
        }

        if !matches!(event.kind, EventKind::Write | EventKind::SendTo) {
            return None;
        }

        let last_connect = state.last_api_connect_ns?;

        // 只在最近一次目标连接的有效期内累计写入；入口事件不保证实际发送成功。
        if event.timestamp_ns.saturating_sub(last_connect) > self.config.active_ttl_ns {
            return None;
        }

        if state.window_start_ns == 0
            || event.timestamp_ns.saturating_sub(state.window_start_ns) >= self.config.window_ns
        {
            state.window_start_ns = event.timestamp_ns;
            state.events = 0;
            state.bytes = 0;
        }

        state.events = state.events.saturating_add(1);
        state.bytes = state.bytes.saturating_add(event.bytes);

        let events_exceeded = self.config.max_events > 0 && state.events > self.config.max_events;
        let bytes_exceeded = self.config.max_bytes > 0 && state.bytes > self.config.max_bytes;
        if !events_exceeded && !bytes_exceeded {
            return None;
        }

        if state
            .last_trigger_ns
            .is_some_and(|last| event.timestamp_ns.saturating_sub(last) < self.config.cooldown_ns)
        {
            return None;
        }

        state.last_trigger_ns = Some(event.timestamp_ns);
        let reason = match (events_exceeded, bytes_exceeded) {
            (true, true) => TriggerReason::EventRateAndByteVolume,
            (true, false) => TriggerReason::EventRate,
            (false, true) => TriggerReason::ByteVolume,
            (false, false) => return None,
        };

        Some(Trigger {
            tgid: event.tgid,
            process_start_boottime_ns: event.process_start_boottime_ns,
            window_events: state.events,
            window_bytes: state.bytes,
            reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> PolicyEngine {
        PolicyEngine::new(PolicyConfig {
            window_ns: 10_000,
            max_events: 2,
            max_bytes: 100,
            active_ttl_ns: 100_000,
            cooldown_ns: 50_000,
            api_ports: vec![443],
        })
    }

    fn event(kind: EventKind, timestamp_ns: u64, bytes: u64) -> PolicyEvent {
        PolicyEvent {
            kind,
            tgid: 7,
            process_start_boottime_ns: 100,
            timestamp_ns,
            bytes,
            dst_port: None,
        }
    }

    #[test]
    fn ignores_writes_before_api_connect() {
        let mut policy = engine();
        assert_eq!(policy.observe(event(EventKind::Write, 1, 1000)), None);
    }

    #[test]
    fn triggers_on_event_rate() {
        let mut policy = engine();
        let mut connect = event(EventKind::Connect, 1, 0);
        connect.dst_port = Some(443);
        policy.observe(connect);
        assert_eq!(policy.observe(event(EventKind::Write, 2, 10)), None);
        assert_eq!(policy.observe(event(EventKind::Write, 3, 10)), None);
        let trigger = policy.observe(event(EventKind::Write, 4, 10)).unwrap();
        assert_eq!(trigger.reason, TriggerReason::EventRate);
    }

    #[test]
    fn triggers_on_byte_volume() {
        let mut policy = engine();
        let mut connect = event(EventKind::Connect, 1, 0);
        connect.dst_port = Some(443);
        policy.observe(connect);
        let trigger = policy.observe(event(EventKind::Write, 2, 101)).unwrap();
        assert_eq!(trigger.reason, TriggerReason::ByteVolume);
    }

    #[test]
    fn resets_after_window() {
        let mut policy = engine();
        let mut connect = event(EventKind::Connect, 1, 0);
        connect.dst_port = Some(443);
        policy.observe(connect);
        policy.observe(event(EventKind::Write, 2, 40));
        policy.observe(event(EventKind::Write, 3, 40));
        assert_eq!(policy.observe(event(EventKind::Write, 20_000, 40)), None);
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    fn engine() -> PolicyEngine {
        PolicyEngine::new(PolicyConfig {
            window_ns: 1000,
            max_events: 0,
            max_bytes: 10,
            active_ttl_ns: 1000,
            cooldown_ns: 0,
            api_ports: vec![443],
        })
    }
    fn event(start: u64, kind: EventKind) -> PolicyEvent {
        PolicyEvent {
            kind,
            tgid: 9,
            process_start_boottime_ns: start,
            timestamp_ns: 100,
            bytes: 20,
            dst_port: Some(443),
        }
    }
    #[test]
    fn reused_pid_has_separate_window() {
        let mut p = engine();
        p.observe(event(1, EventKind::Connect));
        assert!(p.observe(event(2, EventKind::Write)).is_none());
        assert!(p.observe(event(1, EventKind::Write)).is_some());
    }
    #[test]
    fn thread_exit_retains_window() {
        let mut p = engine();
        p.observe(event(1, EventKind::Connect));
        p.observe(event(1, EventKind::Exit));
        assert!(p.observe(event(1, EventKind::Write)).is_some());
    }
    #[test]
    fn retired_instance_cannot_reopen() {
        let mut p = engine();
        p.retire(9, 1);
        p.observe(event(1, EventKind::Connect));
        assert!(p.observe(event(1, EventKind::Write)).is_none());
        p.observe(event(2, EventKind::Connect));
        assert!(p.observe(event(2, EventKind::Write)).is_some());
    }
}
