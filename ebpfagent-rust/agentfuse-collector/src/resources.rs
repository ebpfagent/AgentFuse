use super::monitor;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{fs, path::Path, time::Duration};

const PERIOD: Duration = Duration::from_millis(500);

fn threshold(value: Option<&str>, scale: u64) -> Result<Option<u64>> {
    value
        .map(|v| {
            let n = v.parse::<u64>()?;
            ensure!(n > 0, "expected a positive integer");
            n.checked_mul(scale).context("threshold overflow")
        })
        .transpose()
}

pub(super) fn setting(key: &str, scale: u64) -> Result<Option<u64>> {
    let raw = std::env::var_os(key);
    let value = raw
        .as_ref()
        .map(|v| v.to_str().context("invalid encoding"))
        .transpose()?;
    threshold(value, scale).with_context(|| format!("invalid {key}"))
}

pub(super) fn usage(stat: &str) -> Option<u64> {
    stat.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.next()? != "usage_usec" {
            return None;
        }
        fields.next()?.parse().ok()
    })
}

#[derive(Default)]
struct Alert {
    limit: Option<u64>,
    active: bool,
    streak: u8,
}

impl Alert {
    fn sample(&mut self, value: Option<f64>) -> Option<&'static str> {
        let limit = self.limit? as f64;
        // 缺测会打断连续计数，但不能据此解除告警。
        let Some(v) = value else {
            self.streak = 0;
            return None;
        };
        // 连续三次达到阈值才告警，连续三次低于阈值的 90% 才恢复。
        let change = if self.active {
            v < limit * 0.9
        } else {
            v >= limit
        };
        if !change {
            self.streak = 0;
            return None;
        }
        self.streak += 1;
        if self.streak < 3 {
            return None;
        }
        self.streak = 0;
        self.active = !self.active;
        Some(if self.active {
            "resource_high"
        } else {
            "resource_recovered"
        })
    }
    fn visible(&self, available: bool) -> Option<bool> {
        (available && self.limit.is_some()).then_some(self.active)
    }
}

#[derive(Default)]
pub struct Resources {
    pub limits: super::limits::Limits,
    cpu: Alert,
    memory: Alert,
    previous: Option<(Duration, u64)>,
    next: Duration,
    snapshot: Value,
}

impl Resources {
    pub fn prepare(cg: &Path) -> Result<Self> {
        let mut tracker = Self::default();
        tracker.cpu.limit = setting("AGENTFUSE_CPU_WARN_PCT", 1)?;
        tracker.memory.limit = setting("AGENTFUSE_MEM_WARN_MIB", 1 << 20)?;
        tracker.limits = super::limits::Limits::prepare(cg)?;
        if !cg.join("memory.current").exists() {
            let base = cg.parent().context("missing task parent")?;
            if fs::read_to_string(base.join("cgroup.controllers"))
                .is_ok_and(|s| s.split_whitespace().any(|name| name == "memory"))
            {
                if let Err(e) = fs::write(base.join("cgroup.subtree_control"), "+memory") {
                    eprintln!("memory controller unavailable: {e}");
                }
            }
        }
        if fs::read_to_string(cg.join("memory.current")).is_err() {
            ensure!(
                tracker.memory.limit.is_none(),
                "memory warning requested but memory.current unavailable"
            );
            eprintln!("memory.current unavailable");
        }
        if tracker.cpu.limit.is_some() {
            ensure!(
                usage(&fs::read_to_string(cg.join("cpu.stat"))?).is_some(),
                "cpu usage unavailable"
            );
        }
        Ok(tracker)
    }

    fn cpu_percent(&mut self, t: Duration, counter: Option<u64>) -> Option<f64> {
        // 缺测时清空基线，下一次有效读数只用来建立新的采样起点。
        let old = std::mem::replace(&mut self.previous, counter.map(|v| (t, v)));
        let (last, before) = old?;
        let elapsed = t.checked_sub(last)?.as_micros();
        if elapsed == 0 {
            return None;
        }
        // usage_usec 累加组内各核的运行时间，占满两个核时约为 200%。
        Some(counter?.checked_sub(before)? as f64 * 100.0 / elapsed as f64)
    }

    pub fn snapshot(&self) -> &Value {
        &self.snapshot
    }
    pub fn update(&mut self, id: &str, cg: &Path, t: Duration, blocked: bool) -> &Value {
        if t < self.next {
            return &self.snapshot;
        }
        self.next = t + PERIOD;
        let total = fs::read_to_string(cg.join("cpu.stat"))
            .ok()
            .and_then(|s| usage(&s));
        let cpu = self.cpu_percent(t, total);
        let mem = fs::read_to_string(cg.join("memory.current"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let cpu_event = self.cpu.sample(cpu);
        let mem_event = self.memory.sample(mem.map(|v| v as f64));
        self.snapshot = json!({
        "cpu_usage_usec":total,"cpu_pct":cpu,"memory_bytes":mem,
        "cpu_warn_pct":self.cpu.limit,"memory_warn_bytes":self.memory.limit,
        "cpu_alert":self.cpu.visible(cpu.is_some()),"memory_alert":self.memory.visible(mem.is_some())
        });
        if let Some(row) = self.limits.sample(id, cg, Some(blocked)) {
            self.snapshot["limits"] = row;
        }
        for (metric, event) in [("cpu", cpu_event), ("memory", mem_event)] {
            if let Some(event) = event {
                monitor::record(id, event, metric, true, Some(blocked), Some(&self.snapshot));
            }
        }
        &self.snapshot
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpu_uses_elapsed_time_and_all_cores() {
        let mut r = Resources::default();
        assert_eq!(usage("user_usec 10\nusage_usec 125\n"), Some(125));
        assert_eq!(usage("user_usec 10"), None);
        assert_eq!(r.cpu_percent(Duration::ZERO, Some(100)), None);
        assert_eq!(r.cpu_percent(PERIOD, Some(750100)), Some(150.0));
        assert_eq!(r.cpu_percent(PERIOD * 2, Some(0)), None);
        assert_eq!(r.cpu_percent(PERIOD * 3, None), None);
        assert_eq!(r.cpu_percent(PERIOD * 4, Some(200)), None);
    }
    #[test]
    fn alerts_require_consecutive_samples_and_recover_once() {
        let mut a = Alert {
            limit: Some(100),
            ..Default::default()
        };
        for v in [Some(100.), Some(101.), None, Some(120.), Some(120.)] {
            assert_eq!(a.sample(v), None)
        }
        assert_eq!(a.sample(Some(100.)), Some("resource_high"));
        for v in [130., 100., 91., 90., 89., 80.] {
            assert_eq!(a.sample(Some(v)), None)
        }
        assert_eq!(a.sample(Some(80.)), Some("resource_recovered"));
        assert_eq!(a.visible(true), Some(false));
        assert_eq!(a.visible(false), None);
    }
    #[test]
    fn thresholds_are_opt_in_and_checked() {
        assert_eq!(threshold(None, 1).unwrap(), None);
        assert_eq!(threshold(Some("2"), 1 << 20).unwrap(), Some(2097152));
        for v in ["0", "-1", "abc", "18446744073709551615"] {
            assert!(threshold(Some(v), 1 << 20).is_err())
        }
    }
    #[test]
    fn samples_linux_cgroup() {
        let cg = Path::new("/sys/fs/cgroup/agentfuse");
        if !cg.join("cpu.stat").exists() {
            return;
        }
        let mut r = Resources::default();
        let first = r.update("test", cg, Duration::ZERO, false).clone();
        assert!(first["cpu_usage_usec"].is_u64());
        assert_eq!(
            r.update("test", cg, Duration::from_millis(10), false),
            &first
        );
        let second = r.update("test", cg, PERIOD, false);
        assert!(second["cpu_pct"].is_number());
        if cg.join("memory.current").exists() {
            assert!(second["memory_bytes"].is_u64());
        }
    }
}
