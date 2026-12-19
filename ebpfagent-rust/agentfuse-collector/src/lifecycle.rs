use super::{BASE, RUN, STATE};
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct Journal {
    target: String,
    binding: String,
    blocked: bool,
    frozen: bool,
}

// 日志通过原子替换更新，锁必须使用独立且稳定的文件。
fn lock_path(id: &str) -> PathBuf {
    Path::new(RUN).join(format!("{id}.lock"))
}

pub fn acquire(id: &str) -> Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(lock_path(id))
        .context("task lock exists; inspect the previous task")?;
    file.try_lock()?;
    Ok(file)
}

pub fn flag(events: &str, name: &str) -> Result<bool> {
    let mut values = events
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(key, _)| *key == name);
    let value = values.next().context("missing cgroup event")?.1;
    ensure!(values.next().is_none(), "duplicate cgroup event");
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => bail!("invalid cgroup event"),
    }
}

fn verify(j: &Journal, id: &str, boot: &str, dev: u64, ino: u64) -> Result<()> {
    ensure!(
        j.target == id && j.binding == format!("{boot}:{dev}:{ino}"),
        "task identity mismatch"
    );
    Ok(())
}

fn check_socket(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(m.file_type().is_socket(), "unexpected endpoint type");
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn eligible(locked: bool, populated: bool, frozen: bool) -> Result<()> {
    ensure!(!locked, "supervisor is still running");
    ensure!(!populated, "task still has processes");
    ensure!(!frozen, "cgroup is frozen");
    Ok(())
}

pub fn inspect(id: &str, cleanup: bool) -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "requires root");
    let cg = Path::new(BASE).join(id);
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path(id))
        .context("no lifecycle lock; automatic cleanup unavailable for older tasks")?;
    let locked = match lock.try_lock() {
        Ok(()) => false,
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(e) => return Err(e.into()),
    };
    let journal: Journal =
        serde_json::from_reader(File::open(Path::new(STATE).join(format!("{id}.json")))?)?;
    let meta = fs::symlink_metadata(&cg)?;
    ensure!(meta.is_dir(), "invalid cgroup path");
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    verify(&journal, id, boot.trim(), meta.dev(), meta.ino())?;
    let events = fs::read_to_string(cg.join("cgroup.events"))?;
    let populated = flag(&events, "populated")?;
    let frozen = flag(&events, "frozen")?;
    let marker = Path::new(RUN).join(format!("{id}.standby"));
    let mut report = json!({"task_id":id,"standby_block_confirmed":locked && marker.exists(),"supervisor_lock_held":locked,"populated":populated,
        "frozen":frozen,"journal_blocked":journal.blocked,"journal_frozen":journal.frozen,
        "cleanup_eligible":eligible(locked,populated,frozen).is_ok(),"cleaned":false});
    if cleanup {
        eligible(locked, populated, frozen)?;
        let socket = Path::new(RUN).join(format!("{id}.sock"));
        let dir = Path::new("/run/agentfuse-control").join(id);
        let delegated = dir.join("control.sock");
        let admin_present = check_socket(&socket)?;
        let mut delegated_present = false;
        if dir.try_exists()? {
            let base = fs::symlink_metadata(dir.parent().unwrap())?;
            ensure!(
                base.is_dir() && base.uid() == 0 && base.mode() & 0o022 == 0,
                "unsafe control root"
            );
            ensure!(
                fs::symlink_metadata(&dir)?.is_dir(),
                "invalid endpoint directory"
            );
            for entry in fs::read_dir(&dir)? {
                ensure!(
                    entry?.path() == delegated,
                    "unexpected content in endpoint directory"
                );
            }
            delegated_present = check_socket(&delegated)?;
        }
        // 保留审计日志。只删除已知端点，不递归清空目录。
        if delegated_present {
            fs::remove_file(delegated)?;
        }
        if dir.try_exists()? {
            fs::remove_dir(dir)?;
        }
        if admin_present {
            fs::remove_file(socket)?;
        }
        if marker.try_exists()? {
            fs::remove_file(&marker)?;
        }
        fs::remove_dir(&cg)?;
        release(id)?;
        report["cleaned"] = json!(true);
        report["cleanup_eligible"] = json!(false);
    }
    println!("{report}");
    Ok(())
}

pub fn release(id: &str) -> Result<()> {
    for suffix in ["snapshot", "snapshot.tmp"] {
        let _ = fs::remove_file(Path::new(RUN).join(format!("{id}.{suffix}")));
    }
    fs::remove_file(lock_path(id))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_uncertain_group_state() {
        for s in ["", "populated 2", "populated 0\npopulated 1"] {
            assert!(flag(s, "populated").is_err());
        }
        assert!(!flag("populated 0\nfrozen 1", "populated").unwrap());
    }
    #[test]
    fn refuse_live_or_frozen_group() {
        for v in 1..8 {
            assert!(eligible(v & 1 != 0, v & 2 != 0, v & 4 != 0).is_err());
        }
        assert!(eligible(false, false, false).is_ok());
    }
    #[test]
    fn reject_replaced_target() {
        let j = Journal {
            target: "a".into(),
            binding: "boot:1:2".into(),
            blocked: false,
            frozen: false,
        };
        assert!(verify(&j, "a", "boot", 1, 2).is_ok());
        assert!(verify(&j, "a", "other", 1, 2).is_err());
        assert!(verify(&j, "a", "boot", 1, 3).is_err());
        assert!(verify(&j, "b", "boot", 1, 2).is_err());
    }
}
