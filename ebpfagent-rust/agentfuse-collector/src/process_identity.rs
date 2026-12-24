use anyhow::{bail, Context, Result};
use std::{
    collections::HashMap,
    fs,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

// 根据当前内核 BTF 解析字段偏移，不复用其他内核的 task_struct 布局。
pub fn offsets(data: &[u8]) -> Result<(u32, u32)> {
    fn word(d: &[u8], p: usize) -> Result<u32> {
        Ok(u32::from_le_bytes(
            d.get(p..p + 4).context("truncated BTF")?.try_into()?,
        ))
    }
    if data.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) {
        bail!("requires little-endian BTF v1")
    }
    let header = word(data, 4)? as usize;
    let start = header
        .checked_add(word(data, 8)? as usize)
        .context("BTF overflow")?;
    let end = start
        .checked_add(word(data, 12)? as usize)
        .context("BTF overflow")?;
    let strings_start = header
        .checked_add(word(data, 16)? as usize)
        .context("BTF overflow")?;
    let strings_end = strings_start
        .checked_add(word(data, 20)? as usize)
        .context("BTF overflow")?;
    let strings = data
        .get(strings_start..strings_end)
        .context("BTF strings out of range")?;
    let types = data.get(start..end).context("BTF types out of range")?;
    let name = |off: u32| -> Result<&str> {
        let tail = strings.get(off as usize..).context("invalid BTF name")?;
        let end = tail
            .iter()
            .position(|b| *b == 0)
            .context("unterminated BTF name")?;
        Ok(std::str::from_utf8(&tail[..end])?)
    };
    let mut p = 0;
    while p < types.len() {
        let n = word(types, p)?;
        let info = word(types, p + 4)?;
        let size = word(types, p + 8)?;
        let kind = (info >> 24) & 31;
        let count = (info & 65535) as usize;
        let extra = match kind {
            1 => 4,
            2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => 0,
            3 => 12,
            4 | 5 => 12 * count,
            6 => 8 * count,
            13 => 8 * count,
            14 | 17 => 4,
            15 | 19 => 12 * count,
            _ => bail!("unsupported BTF kind {kind}"),
        };
        let next = p + 12 + extra;
        if next > types.len() {
            bail!("truncated BTF type")
        }
        if kind == 4 && name(n)? == "task_struct" {
            let mut fields = HashMap::new();
            for i in 0..count {
                let q = p + 12 + i * 12;
                let field = name(word(types, q)?)?;
                let raw = word(types, q + 8)?;
                let bits = if info >> 31 != 0 { raw & 0xffffff } else { raw };
                if field == "group_leader" || field == "start_boottime" {
                    if (info >> 31 != 0 && raw >> 24 != 0) || bits % 8 != 0 || bits / 8 + 8 > size {
                        bail!("invalid identity member")
                    }
                    fields.insert(field, bits / 8);
                }
            }
            return Ok((
                *fields.get("group_leader").context("missing group_leader")?,
                *fields
                    .get("start_boottime")
                    .context("missing start_boottime")?,
            ));
        }
        p = next;
    }
    bail!("task_struct unavailable")
}

pub struct ProcessHandle {
    pub fd: OwnedFd,
    pub start_ticks: u64,
    pub boot_id: String,
    pub ticks_per_second: u64,
}
impl ProcessHandle {
    pub fn open(pid: u32) -> Result<Self> {
        if pid == 0 || pid > i32::MAX as u32 {
            bail!("invalid TGID")
        }
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let mut h = Self {
            fd,
            start_ticks: 0,
            boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .to_string(),
            ticks_per_second: ticks_per_second()?,
        };
        if h.exited()? {
            bail!("target already exited")
        }
        h.start_ticks = parse_stat(&fs::read_to_string(format!("/proc/{pid}/stat"))?)?;
        if h.exited()? {
            bail!("target exited during identity binding")
        }
        Ok(h)
    }
    pub fn exited(&self) -> Result<bool> {
        let mut p = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut p, 1, 0) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if p.revents & libc::POLLNVAL != 0 {
            bail!("invalid pidfd")
        }
        Ok(p.revents & (libc::POLLIN | libc::POLLHUP) != 0)
    }
    pub fn signal(&self, signal: i32) -> Result<()> {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.fd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}
pub fn parse_stat(s: &str) -> Result<u64> {
    // 进程名可含空格和右括号。从最后一个右括号后开始数，第 22 字段的下标为 19。
    let tail = s.rsplit_once(") ").context("invalid proc stat")?.1;
    Ok(tail
        .split_whitespace()
        .nth(19)
        .context("missing starttime")?
        .parse()?)
}
pub fn ticks_per_second() -> Result<u64> {
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 || !1_000_000_000u64.is_multiple_of(hz as u64) {
        bail!("unsupported clock tick frequency")
    }
    Ok(hz as u64)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn comm_with_spaces_and_parentheses() {
        let mut fields = vec!["S"; 20];
        fields[19] = "12345";
        assert_eq!(
            parse_stat(&format!("7 (a ) weird) {}", fields.join(" "))).unwrap(),
            12345
        );
    }
    #[test]
    fn malformed_stat() {
        assert!(parse_stat("7 (x) S").is_err());
    }
    #[test]
    fn malformed_btf() {
        assert!(offsets(&[]).is_err());
        assert!(offsets(&[0; 24]).is_err());
    }
    #[test]
    fn running_kernel_layout() {
        let d = fs::read("/sys/kernel/btf/vmlinux").unwrap();
        let (a, b) = offsets(&d).unwrap();
        assert!(a > 0 && b > 0 && a != b);
    }
    #[test]
    fn pidfd_lifetime() {
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let h = ProcessHandle::open(child.id()).unwrap();
        assert!(!h.exited().unwrap());
        h.signal(libc::SIGTERM).unwrap();
        child.wait().unwrap();
        assert!(h.exited().unwrap());
        assert!(h.signal(libc::SIGTERM).is_err());
    }
}
