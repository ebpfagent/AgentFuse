use anyhow::{bail, Result};
use std::{
    fs,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::PathBuf,
};

pub fn validate_uid(controller: u32, task: u32) -> Result<()> {
    if controller == 0 || controller == u32::MAX || controller == task {
        bail!("controller UID must be non-root and different from task UID")
    }
    Ok(())
}
// 控制权限按内核提供的对端 UID 判断，不采信请求中自报的身份。
pub fn peer_uid(stream: &UnixStream) -> Result<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(cred.uid)
}

pub struct Endpoint {
    pub listener: UnixListener,
    pub uid: u32,
    pub path: PathBuf,
    dir: PathBuf,
}
impl Endpoint {
    pub fn create(id: &str, uid: u32) -> Result<Self> {
        let base = PathBuf::from("/run/agentfuse-control");
        match fs::create_dir(&base) {
            Ok(()) => fs::set_permissions(&base, fs::Permissions::from_mode(0o711))?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let meta = fs::symlink_metadata(&base)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            bail!("unsafe control base directory")
        }
        let dir = base.join(id);
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let path = dir.join("control.sock");
        // 创建期间目录由 root 独占，socket 就绪后再授权给控制用户。
        let result = (|| -> Result<Self> {
            let listener = UnixListener::bind(&path)?;
            listener.set_nonblocking(true)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            std::os::unix::fs::chown(&path, Some(uid), None)?;
            std::os::unix::fs::chown(&dir, Some(uid), None)?;
            Ok(Self {
                listener,
                uid,
                path: path.clone(),
                dir: dir.clone(),
            })
        })();
        if result.is_err() {
            let _ = fs::remove_file(path);
            let _ = fs::remove_dir(dir);
        }
        result
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_controller_identity() {
        for uid in [0, 1000, u32::MAX] {
            assert!(validate_uid(uid, 1000).is_err())
        }
        assert!(validate_uid(1001, 1000).is_ok());
    }
    #[test]
    fn kernel_peer_identity() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), unsafe { libc::geteuid() });
    }
}
