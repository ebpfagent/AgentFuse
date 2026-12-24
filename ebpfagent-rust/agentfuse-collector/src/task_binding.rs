use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::PathBuf,
    time::Duration,
};

pub struct Binding {
    pub id: String,
    pub boot: String,
    pub inode: u64,
    pub since: u64,
    device: u64,
    path: PathBuf,
    socket: PathBuf,
    socket_inode: u64,
}

impl Binding {
    pub fn active(id: &str) -> Result<Self> {
        if id.is_empty()
            || id.len() > 48
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            bail!("invalid task ID")
        }
        let dir = PathBuf::from("/run/agentfuse");
        // 从管理端读取绑定前，先检查目录归属和写权限，防止其他用户替换端点。
        let meta = dir.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            bail!("untrusted runtime directory")
        }
        let socket = dir.join(format!("{id}.sock"));
        let sm = socket.symlink_metadata()?;
        if sm.uid() != 0 || sm.mode() & 0o077 != 0 {
            bail!("untrusted task socket")
        }
        let mut stream = UnixStream::connect(&socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(b"status")?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let status: Value = serde_json::from_reader(stream.take(65536))?;
        let b = &status["binding"];
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_owned();
        let path = PathBuf::from("/sys/fs/cgroup/agentfuse").join(id);
        if status["ok"] != true
            || status["task_id"] != id
            || b["target"] != id
            || b["boot_id"] != boot
            || b["cgroup"] != path.to_string_lossy().as_ref()
        {
            bail!("inconsistent task binding")
        }
        let binding = Self {
            id: id.into(),
            boot,
            path,
            socket,
            socket_inode: sm.ino(),
            inode: b["cgroup_inode"]
                .as_u64()
                .filter(|v| *v > 0)
                .context("missing inode")?,
            device: b["cgroup_device"].as_u64().context("missing device")?,
            since: b["valid_from_monotonic_ns"]
                .as_u64()
                .context("missing start")?,
        };
        if !binding.live()? {
            bail!("inactive task")
        }
        Ok(binding)
    }
    // 任务名可以复用。重新核对组目录和套接字，并确认组内仍有进程。
    pub fn live(&self) -> Result<bool> {
        let check = || -> std::io::Result<bool> {
            let m = self.path.symlink_metadata()?;
            Ok(m.is_dir()
                && (m.dev(), m.ino()) == (self.device, self.inode)
                && self.socket.symlink_metadata()?.ino() == self.socket_inode
                && fs::read_to_string(self.path.join("cgroup.events"))?
                    .lines()
                    .any(|s| s == "populated 1"))
        };
        // 退出清理可能恰好移除了目录或套接字；其他错误交给调用方处理。
        match check() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            r => Ok(r?),
        }
    }

    pub fn export(&self, ttl: u32) -> Result<Value> {
        if !(1..=3600).contains(&ttl) {
            bail!("TTL must be 1..3600 seconds")
        }
        // 导出给 Go 的到期时间用 UTC，与事件里的单调时钟分开计算。
        let expiry = unsafe { libc::time(std::ptr::null_mut()) } + i64::from(ttl);
        let mut tm = std::mem::MaybeUninit::uninit();
        if unsafe { libc::gmtime_r(&expiry, tm.as_mut_ptr()) }.is_null() {
            bail!("invalid expiry")
        }
        let t = unsafe { tm.assume_init() };
        let utc = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            t.tm_year + 1900,
            t.tm_mon + 1,
            t.tm_mday,
            t.tm_hour,
            t.tm_min,
            t.tm_sec
        );
        Ok(
            json!({"task_bindings":[{"task_id":self.id,"target":self.id,"boot_id":self.boot,"cgroup_id":self.inode,"valid_from_monotonic_ns":self.since,"expires_at":utc}]}),
        )
    }
}
