use super::{lifecycle, valid_id, BASE, RUN, STATE};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(super) fn append(path: &Path, row: &Value) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(row)?;
    bytes.push(b'\n');
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    file.write_all(&bytes)
}

pub fn audit(id: &str, event: &str, source: &str, ok: bool, blocked: Option<bool>) {
    record(id, event, source, ok, blocked, None);
}
pub fn record(
    id: &str,
    event: &str,
    source: &str,
    ok: bool,
    blocked: Option<bool>,
    metrics: Option<&Value>,
) {
    let inode = fs::metadata(Path::new(BASE).join(id)).ok().map(|m| m.ino());
    let mut row = json!({"ts_ms":now(),"task_id":id,"cgroup_inode":inode,"event":event,"source":source,"ok":ok,"blocked":blocked});
    if let Some(v) = metrics {
        row["resources"] = v.clone();
    }
    if let Err(e) = append(&Path::new(STATE).join("events.jsonl"), &row) {
        eprintln!("audit write failed: {e}");
    }
}

pub fn remote(id: &str, reply: &Value, blocked: Option<bool>) {
    if let Some(actions) = reply["actions"].as_array() {
        for item in actions.iter().take(4) {
            let name = match item["action"].as_str() {
                Some("ensure_egress_blocked") => "trip",
                Some("ensure_egress_allowed") => "resume",
                Some("ensure_target_frozen") => "freeze",
                Some("ensure_target_thawed") => "thaw",
                _ => "unknown_action",
            };
            audit(id, name, "control_v2", item["state"] == "applied", blocked);
        }
    } else if reply["schema_version"] == 1 {
        audit(
            id,
            "trip",
            "control_v1",
            reply["state"] == "applied",
            blocked,
        );
    }
}

pub fn publish(id: &str, mut row: Value) -> io::Result<()> {
    row["ts_ms"] = now().into();
    // 先写同目录的临时文件，再用 rename 替换，读端不会读到半条 JSON。
    let tmp = Path::new(RUN).join(format!("{id}.snapshot.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    file.write_all(&serde_json::to_vec(&row)?)?;
    fs::rename(tmp, Path::new(RUN).join(format!("{id}.snapshot")))
}

fn fresh(row: &Value, inode: u64, time: u64) -> bool {
    // 用 inode 排除同名旧任务的快照。时间戳晚于当前时间的快照也丢弃。
    row["cgroup_inode"] == inode
        && row["ts_ms"]
            .as_u64()
            .and_then(|t| time.checked_sub(t))
            .is_some_and(|age| age <= 2500)
}

fn tasks(base: &Path, run: &Path) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    if !base.try_exists()? {
        return Ok(rows);
    }
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !valid_id(&id) || !entry.file_type()?.is_dir() {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let events = fs::read_to_string(entry.path().join("cgroup.events")).unwrap_or_default();
        let frozen = lifecycle::flag(&events, "frozen").ok();
        let populated = lifecycle::flag(&events, "populated").ok();
        let held = File::open(run.join(format!("{id}.lock")))
            .is_ok_and(|f| matches!(f.try_lock_shared(), Err(fs::TryLockError::WouldBlock)));
        let standby = held && run.join(format!("{id}.standby")).exists();
        let mut row: Value = fs::read(run.join(format!("{id}.snapshot")))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null);
        let state = if standby {
            row = json!({"blocked":true});
            "standby"
        } else if !held || !fresh(&row, meta.ino(), now()) {
            row = json!({});
            "unavailable"
        } else if frozen == Some(true) {
            "frozen"
        } else if row["blocked"] == true {
            "blocked"
        } else if populated == Some(false) {
            "empty"
        } else if row["shutdown_pending"] == true {
            "draining"
        } else if populated == Some(true) && frozen == Some(false) {
            "running"
        } else {
            "unknown"
        };
        row["task_id"] = id.into();
        row["state"] = state.into();
        row["frozen"] = frozen.into();
        row["populated"] = populated.into();
        row["cgroup_inode"] = meta.ino().into();
        rows.push(row);
    }
    rows.sort_by(|a, b| a["task_id"].as_str().cmp(&b["task_id"].as_str()));
    Ok(rows)
}

fn recent(path: &Path, id: Option<&str>, limit: usize) -> Result<Vec<Value>> {
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    let mut f = File::open(path)?;
    // 只查日志末尾 256 KiB。起点可能落在行中间，解析失败时跳过残行。
    let offset = f.metadata()?.len().saturating_sub(262144);
    f.seek(SeekFrom::Start(offset))?;
    let mut data = Vec::new();
    f.take(262144).read_to_end(&mut data)?;
    // 先按任务筛选，再取最近的 limit 条，最后恢复原来的时间顺序。
    let mut rows: Vec<_> = data
        .split(|b| *b == b'\n')
        .rev()
        .filter_map(|b| serde_json::from_slice::<Value>(b).ok())
        .filter(|v| id.is_none_or(|i| v["task_id"] == i))
        .take(limit)
        .collect();
    rows.reverse();
    Ok(rows)
}

fn display(rows: &[Value]) {
    println!(
        "{:<20} {:<12} {:>8} {:>14} {:>12} {:>11} {:>10} {:>7} {:>9} {:>7}",
        "TASK",
        "STATE",
        "BLOCKED",
        "ALLOWED_B",
        "DROPPED_PKT",
        "LIMIT_B",
        "WINDOW_MS",
        "CPU%",
        "MEM_MiB",
        "ALERT"
    );
    for r in rows {
        let m = &r["resources"];
        let alert = match (m["cpu_alert"] == true, m["memory_alert"] == true) {
            (true, true) => "CPU+MEM",
            (true, false) => "CPU",
            (false, true) => "MEM",
            _ => "-",
        };
        let n = |k: &str| r[k].as_u64().map_or("-".into(), |v| v.to_string());
        println!(
            "{:<20} {:<12} {:>8} {:>14} {:>12} {:>11} {:>10} {:>7} {:>9} {:>7}",
            r["task_id"].as_str().unwrap_or("-"),
            r["state"].as_str().unwrap_or("-"),
            r["blocked"]
                .as_bool()
                .map_or("-", |v| if v { "yes" } else { "no" }),
            n("allowed_bytes"),
            n("dropped_packets"),
            n("limit_bytes"),
            n("window_ms"),
            m["cpu_pct"]
                .as_f64()
                .map_or("-".into(), |v| format!("{v:.1}")),
            m["memory_bytes"]
                .as_u64()
                .map_or("-".into(), |v| format!("{:.1}", v as f64 / 1048576.)),
            alert
        );
    }
}

pub fn cli(args: &[String]) -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "monitor requires root");
    let path = Path::new(STATE).join("events.jsonl");
    let arg = args.get(1).map(String::as_str);
    ensure!(args.len() <= 2, "too many arguments");
    if args[0] == "history" {
        ensure!(arg.is_none_or(valid_id), "usage: task history [ID]");
        for row in recent(&Path::new(STATE).join("history.jsonl"), arg, 50)? {
            println!("{row}")
        }
        return Ok(());
    }
    if args[0] == "logs" {
        ensure!(arg.is_none_or(valid_id), "usage: task logs [ID]");
        for r in recent(&path, arg, 50)? {
            println!("{r}")
        }
        return Ok(());
    }
    let watch = args[0] == "watch";
    ensure!(
        arg.is_none() || (!watch && arg == Some("--json")),
        "usage: task list [--json] | task watch"
    );
    let interactive = watch && io::stdout().is_terminal() && io::stdin().is_terminal();
    let (tx, rx) = std::sync::mpsc::channel();
    if interactive {
        std::thread::spawn(move || {
            for line in io::stdin().lines().map_while(Result::ok) {
                if tx.send(line.trim().eq_ignore_ascii_case("q")).is_err() {
                    break;
                }
            }
        });
    }
    loop {
        let rows = tasks(Path::new(BASE), Path::new(RUN))?;
        if arg.is_some() {
            println!("{}", json!(rows));
            return Ok(());
        }
        if interactive {
            print!("\x1b[2J\x1b[H");
        }
        display(&rows);
        if !watch {
            break;
        }
        println!("\nRecent events");
        for r in recent(&path, None, 6)? {
            println!("{r}")
        }
        if !interactive {
            break;
        }
        println!("R + Enter: refresh    Q + Enter: quit");
        io::stdout().flush()?;
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(true) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_stale_reused_and_future_snapshots() {
        let r = json!({"cgroup_inode":11,"ts_ms":1234});
        assert!(fresh(&r, 11, 1300));
        assert!(!fresh(&r, 12, 1300));
        assert!(!fresh(&r, 11, 1233));
        assert!(!fresh(&r, 11, 4000));
    }
    #[test]
    fn log_tail_filters_before_limiting() {
        let p = std::env::temp_dir().join(format!("agentfuse-test-{}", std::process::id()));
        File::create_new(&p).unwrap();
        for id in ["a", "a", "b"] {
            append(&p, &json!({"task_id":id})).unwrap();
        }
        assert_eq!(
            recent(&p, Some("a"), 1).unwrap(),
            vec![json!({"task_id":"a"})]
        );
        assert_eq!(recent(&p, None, 2).unwrap().len(), 2);
        fs::remove_file(p).unwrap();
    }

    #[test]
    fn list_checks_lease_marker_and_counters() {
        let root = std::env::temp_dir().join(format!("agentfuse-monitor-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let cg = root.join("demo");
        fs::create_dir(&cg).unwrap();
        fs::write(cg.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        let lock = File::create_new(root.join("demo.lock")).unwrap();
        lock.try_lock().unwrap();
        let row = || tasks(&root, &root).unwrap().remove(0);
        assert_eq!(row()["state"], "unavailable");
        let data = json!({"ts_ms":now(),"cgroup_inode":cg.metadata().unwrap().ino(),"blocked":false,"allowed_bytes":41});
        fs::write(root.join("demo.snapshot"), data.to_string()).unwrap();
        assert_eq!(row()["state"], "running");
        assert_eq!(row()["allowed_bytes"], 41);
        fs::write(cg.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        assert_eq!(row()["state"], "frozen");
        fs::write(root.join("demo.standby"), "blocked\n").unwrap();
        assert_eq!(row()["state"], "standby");
        assert!(row()["allowed_bytes"].is_null());
        drop(lock);
        assert_eq!(row()["state"], "unavailable");
        fs::remove_dir_all(root).unwrap();
    }
}
