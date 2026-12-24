use super::{monitor, resources, STATE};
use serde_json::{json, Value};
use std::{fs, os::unix::process::ExitStatusExt, path::Path, process::ExitStatus, time::Duration};

pub struct Run {
    started_ms: u64,
    cpu_peak: Option<f64>,
    mem_peak: Option<u64>,
    finalized: bool,
}

impl Run {
    pub fn start() -> Self {
        Self {
            started_ms: monitor::now(),
            cpu_peak: None,
            mem_peak: None,
            finalized: false,
        }
    }

    // CPU 和内存分别取峰值，两者未必出现在同一次采样。
    pub fn observe(&mut self, metrics: &Value) {
        if let Some(v) = metrics["cpu_pct"].as_f64() {
            self.cpu_peak = Some(self.cpu_peak.unwrap_or(v).max(v));
        }
        if let Some(v) = metrics["memory_bytes"].as_u64() {
            self.mem_peak = Some(self.mem_peak.unwrap_or(v).max(v));
        }
    }

    pub fn pending(&self) -> bool {
        !self.finalized
    }

    pub fn finish(
        &mut self,
        cg: &Path,
        status: ExitStatus,
        elapsed: Duration,
        totals: [u64; 4],
        limits: Option<Value>,
    ) {
        if self.finalized {
            return;
        }
        // 组目录删除后就读不到累计 CPU 时间和内核记录的内存峰值。
        let cpu = fs::read_to_string(cg.join("cpu.stat"))
            .ok()
            .and_then(|s| resources::usage(&s));
        let kernel_peak = fs::read_to_string(cg.join("memory.peak"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let mut row = self.summary(status, elapsed, totals);
        row["task_id"] = json!(cg.file_name().and_then(|s| s.to_str()));
        row["cpu_usage_usec"] = json!(cpu);
        row["memory_peak_bytes"] = json!(kernel_peak);
        row["limits"] = json!(limits);
        use std::os::unix::fs::MetadataExt;
        row["cgroup_inode"] = json!(fs::metadata(cg).ok().map(|m| m.ino()));
        row["boot_id"] = json!(fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_owned()));
        // 追加失败也不重写，避免退出清理时重复追加同一轮记录。
        self.finalized = true;
        match monitor::append(&Path::new(STATE).join("history.jsonl"), &row) {
            Ok(()) => (),
            Err(e) => eprintln!("task history write failed: {e}"),
        }
    }

    fn summary(&self, status: ExitStatus, elapsed: Duration, totals: [u64; 4]) -> Value {
        json!({
            "started_ms":self.started_ms,"finished_ms":monitor::now(),"duration_ms":elapsed.as_millis(),
            "leader_exit_code":status.code(),"leader_signal":status.signal(),
            "sampled_cpu_peak_pct":self.cpu_peak,"sampled_memory_peak_bytes":self.mem_peak,
            "allowed_bytes":totals[0],"allowed_packets":totals[1],
            "dropped_bytes":totals[2],"dropped_packets":totals[3]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_data_and_signal() {
        let r = Run::start().summary(ExitStatus::from_raw(15), Duration::ZERO, [0; 4]);
        assert_eq!(r["leader_signal"], 15);
        for key in [
            "leader_exit_code",
            "sampled_cpu_peak_pct",
            "sampled_memory_peak_bytes",
        ] {
            assert!(r[key].is_null())
        }
    }
    #[test]
    fn peaks_are_independent() {
        let mut run = Run::start();
        run.observe(&json!({"cpu_pct":132.5,"memory_bytes":100}));
        run.observe(&json!({"cpu_pct":2.0,"memory_bytes":512}));
        run.observe(&Value::Null);
        let r = run.summary(
            ExitStatus::from_raw(7 << 8),
            Duration::from_millis(123),
            [1, 2, 3, 4],
        );
        assert_eq!(r["sampled_cpu_peak_pct"], 132.5);
        assert_eq!(r["sampled_memory_peak_bytes"], 512);
        assert_eq!(r["leader_exit_code"], 7);
        assert!(r["leader_signal"].is_null());
        assert_eq!(r["duration_ms"], 123);
        assert_eq!(r["dropped_packets"], 4);
    }
}
