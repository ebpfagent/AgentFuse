use super::{populated, RUN};
use anyhow::{ensure, Result};
use aya::maps::{Array, MapData};
use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

pub struct Standby {
    channel: UnixStream,
    pid: libc::pid_t,
}

impl Standby {
    // task 是单线程程序。必须在启动工作负载之前派生，保留内核链接和任务锁。
    pub fn start(id: &str, cg: &Path, block: &mut Array<MapData, u32>) -> Result<Self> {
        let (parent, mut child) = UnixStream::pair()?;
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if pid == 0 {
            drop(parent);
            let mut byte = [0u8];
            let normal = child.read_exact(&mut byte).is_ok() && byte == [1];
            if !normal {
                // 不使用派生时的策略快照恢复放行，避免覆盖后续事故。
                while block.set(0, 1, 0).is_err() || block.get(&0, 0).ok() != Some(1) {
                    std::thread::sleep(Duration::from_millis(25));
                }
                let marker = Path::new(RUN).join(format!("{id}.standby"));
                let _ = fs::write(&marker, b"blocked\n");
                super::monitor::audit(id, "trip", "standby", true, Some(true));
                while !matches!(populated(cg), Ok(false)) {
                    std::thread::sleep(Duration::from_millis(100));
                }
                let _ = fs::remove_file(marker);
            }
            // 共享的监听端点和任务目录由主监督程序或管理员清理。
            unsafe { libc::_exit(0) }
        }
        drop(child);
        Ok(Self {
            channel: parent,
            pid,
        })
    }

    pub fn finish(mut self) -> Result<()> {
        // 主动通知备用进程正常退出。直接关闭通道会被当作主监督程序异常退出。
        self.channel.write_all(&[1])?;
        let mut status = 0;
        loop {
            let rc = unsafe { libc::waitpid(self.pid, &mut status, 0) };
            if rc >= 0 {
                break;
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e.into());
            }
        }
        ensure!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "standby failed"
        );
        Ok(())
    }
}
