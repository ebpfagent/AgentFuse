use super::{monitor, resources::setting};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{fs, path::Path};

#[derive(Default, Debug, PartialEq)]
struct Policy {
    cpu_pct: Option<u64>,
    memory_bytes: Option<u64>,
    pids: Option<u64>,
}

impl Policy {
    fn from_env() -> Result<Self> {
        Ok(Self {
            cpu_pct: setting("AGENTFUSE_CPU_MAX_PCT", 1)?,
            memory_bytes: setting("AGENTFUSE_MEM_MAX_MIB", 1 << 20)?,
            pids: setting("AGENTFUSE_PIDS_MAX", 1)?,
        })
    }
    fn settings(&self) -> Result<Vec<(&'static str, String)>> {
        let mut settings = Vec::new();
        if let Some(pct) = self.cpu_pct {
            // cpu.max 的周期固定为 100000 微秒，每 1% 对应 1000 微秒配额。
            let quota = pct.checked_mul(1000).context("CPU quota overflow")?;
            settings.push(("cpu", format!("{quota} 100000")));
        }
        if let Some(bytes) = self.memory_bytes {
            settings.push(("memory", bytes.to_string()));
        }
        if let Some(n) = self.pids {
            settings.push(("pids", n.to_string()));
        }
        Ok(settings)
    }

    fn apply(&self, cg: &Path) -> Result<()> {
        for (name, value) in self.settings()? {
            let path = cg.join(format!("{name}.max"));
            if !path.try_exists()? {
                let base = cg.parent().context("missing cgroup parent")?;
                fs::write(base.join("cgroup.subtree_control"), format!("+{name}"))
                    .with_context(|| format!("cannot enable {name} controller"))?;
            }
            fs::write(&path, &value)
                .with_context(|| format!("cannot set {name}.max to {value}"))?;
            let current = fs::read_to_string(&path)?;
            ensure!(
                current.trim() == value,
                "{name}.max mismatch: requested {value}, got {}",
                current.trim()
            );
        }
        Ok(())
    }
}

fn counter(stat: &str, key: &str) -> Option<u64> {
    stat.lines().find_map(|s| {
        let mut parts = s.split_whitespace();
        // 按完整字段名匹配，避免把 oom_kill 计入 oom。
        if parts.next()? != key {
            return None;
        }
        parts.next()?.parse().ok()
    })
}

#[derive(Default)]
pub struct Limits {
    policy: Policy,
    last: [u64; 4],
}

impl Limits {
    pub fn prepare(cg: &Path) -> Result<Self> {
        let policy = Policy::from_env()?;
        policy.apply(cg)?;
        Ok(Self {
            policy,
            ..Self::default()
        })
    }

    fn changes(&mut self, values: [Option<u64>; 4]) -> [u64; 4] {
        std::array::from_fn(|i| {
            // 读不到计数时保留上次读数，下次采样再补算这段增量。
            let Some(v) = values[i] else { return 0 };
            let old = std::mem::replace(&mut self.last[i], v);
            v.saturating_sub(old)
        })
    }

    pub fn sample(&mut self, id: &str, cg: &Path, blocked: Option<bool>) -> Option<Value> {
        if self.policy == Policy::default() {
            return None;
        }
        let read = |name: &str| fs::read_to_string(cg.join(name)).ok();
        let cpu = self.policy.cpu_pct.and_then(|_| read("cpu.stat"));
        let mem = self.policy.memory_bytes.and_then(|_| read("memory.events"));
        let pids = self.policy.pids.and_then(|_| read("pids.events"));
        let current = self
            .policy
            .pids
            .and_then(|_| read("pids.current")?.trim().parse::<u64>().ok());
        let values = [
            cpu.as_deref().and_then(|s| counter(s, "nr_throttled")),
            mem.as_deref().and_then(|s| counter(s, "max")),
            mem.as_deref().and_then(|s| counter(s, "oom_kill")),
            pids.as_deref().and_then(|s| counter(s, "max")),
        ];
        let mut row = json!({
        "cpu_max_pct":self.policy.cpu_pct,"memory_max_bytes":self.policy.memory_bytes,"pids_max":self.policy.pids,
        "pids_current":current,"cpu_throttled_periods":values[0],"memory_max_events":values[1],
        "oom_kills":values[2],"pids_denied":values[3]
        });
        let events = [
            ("cpu", "cpu_throttled"),
            ("memory", "memory_limit"),
            ("memory", "oom_kill"),
            ("pids", "pids_denied"),
        ];
        for ((source, event), delta) in events.into_iter().zip(self.changes(values)) {
            if delta > 0 {
                row["delta"] = delta.into();
                monitor::record(id, event, source, true, blocked, Some(&row));
            }
        }
        row.as_object_mut().unwrap().remove("delta");
        Some(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_limits_by_default() {
        let mut l = Limits::default();
        assert!(l.policy.settings().unwrap().is_empty());
        assert!(l
            .sample("unused", Path::new("/no-such-cgroup"), None)
            .is_none());
    }
    #[test]
    fn quota_units_and_overflow() {
        let mut p = Policy {
            cpu_pct: Some(150),
            memory_bytes: Some(67108864),
            pids: Some(8),
        };
        assert_eq!(
            p.settings().unwrap(),
            [
                ("cpu", "150000 100000".into()),
                ("memory", "67108864".into()),
                ("pids", "8".into())
            ]
        );
        p.cpu_pct = Some(u64::MAX);
        assert!(p.settings().is_err());
    }
    #[test]
    fn counter_names_match_exactly() {
        assert_eq!(counter("oom_kill 2\noom 5\n", "oom"), Some(5));
        assert_eq!(counter("max unknown", "max"), None);
        assert_eq!(counter("oom_kill 2", "oom"), None);
    }
    #[test]
    fn sampling_preserves_counts_across_read_failures() {
        let mut l = Limits::default();
        assert_eq!(l.changes([Some(5), None, None, Some(1)]), [5, 0, 0, 1]);
        assert_eq!(l.changes([None, None, None, Some(1)]), [0; 4]);
        assert_eq!(
            l.changes([Some(7), Some(1), Some(1), Some(1)]),
            [2, 1, 1, 0]
        );
        assert_eq!(l.changes([Some(0), None, None, None]), [0; 4]);
    }
    #[test]
    fn apply_only_selected_limits() {
        let dir = std::env::temp_dir().join(format!("agentfuse-policy-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        for name in ["cpu.max", "memory.max", "pids.max"] {
            fs::write(dir.join(name), "max").unwrap();
        }
        let p = Policy {
            pids: Some(9),
            ..Default::default()
        };
        p.apply(&dir).unwrap();
        for (name, value) in [("cpu.max", "max"), ("memory.max", "max"), ("pids.max", "9")] {
            assert_eq!(fs::read_to_string(dir.join(name)).unwrap(), value);
            fs::remove_file(dir.join(name)).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
}
