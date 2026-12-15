use std::collections::HashMap;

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
    states: HashMap<u32, PidState>,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig) -> Self {
        Self {
            config,
            states: HashMap::new(),
        }
    }

    pub fn observe(&mut self, event: PolicyEvent) -> Option<Trigger> {
        if event.kind == EventKind::Exit {
            self.states.remove(&event.tgid);
            return None;
        }

        let state = self.states.entry(event.tgid).or_default();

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

        let Some(last_connect) = state.last_api_connect_ns else {
            return None;
        };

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
