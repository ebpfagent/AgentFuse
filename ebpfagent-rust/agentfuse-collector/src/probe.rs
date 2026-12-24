use super::{
    control::{ALLOW, BLOCK, FREEZE, THAW},
    control_endpoint::peer_uid,
    valid_id,
};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::UnixStream;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    schema_version: u32,
    target: String,
    command_id: String,
    capabilities: Vec<String>,
}

fn validate(raw: &[u8], id: &str, command: &str) -> Result<bool> {
    let reply: Reply = serde_json::from_slice(raw).context("invalid capabilities reply")?;
    ensure!(
        reply.schema_version == 2 && reply.target == id && reply.command_id == command,
        "control reply does not match request"
    );
    // 阻断必须有对应的放行操作。冻结是可选能力，但必须能解冻。
    let has = |name: &str| reply.capabilities.iter().any(|s| s == name);
    ensure!(
        has(BLOCK) && has(ALLOW),
        "missing network block or recovery capability"
    );
    ensure!(
        has(FREEZE) == has(THAW),
        "incomplete freeze/thaw capabilities"
    );
    Ok(has(FREEZE))
}

fn deadline(seconds: i64) -> Result<String> {
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    // gmtime_r writes a complete UTC calendar value on success.
    let seconds: libc::time_t = seconds;
    ensure!(
        !unsafe { libc::gmtime_r(&seconds, tm.as_mut_ptr()) }.is_null(),
        "invalid system time"
    );
    let t = unsafe { tm.assume_init() };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday,
        t.tm_hour,
        t.tm_min,
        t.tm_sec
    ))
}

async fn exchange(socket: &UnixStream, request: &[u8]) -> Result<Vec<u8>> {
    let mut remaining = request;
    while !remaining.is_empty() {
        socket.writable().await?;
        match socket.try_write(remaining) {
            Ok(0) => anyhow::bail!("control socket closed"),
            Ok(n) => remaining = &remaining[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let mut frame = [0u8; 4096];
    let mut pos = 0;
    loop {
        socket.readable().await?;
        match socket.try_read(&mut frame[pos..]) {
            Ok(0) => anyhow::bail!("control reply missing newline"),
            Ok(n) => {
                if let Some(end) = frame[pos..pos + n].iter().position(|b| *b == b'\n') {
                    return Ok(frame[..pos + end].to_vec());
                }
                pos += n;
                ensure!(pos < frame.len(), "control reply exceeds 4096 bytes");
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

async fn probe(id: &str, path: &Path) -> Result<bool> {
    let socket = UnixStream::connect(path)
        .await
        .context("cannot connect to delegated socket")?
        .into_std()?;
    ensure!(peer_uid(&socket)? == 0, "unexpected supervisor UID");
    let socket = UnixStream::from_std(socket)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let command = format!("probe-{}-{}", std::process::id(), now.as_nanos());
    let mut frame = serde_json::to_vec(
        &json!({"schema_version":2,"command_id":command,"target":id,"type":"capabilities","deadline":deadline(now.as_secs() as i64+4)?}),
    )?;
    frame.push(b'\n');
    validate(&exchange(&socket, &frame).await?, id, &command)
}

fn config(id: &str, path: &Path, freeze: bool) -> Value {
    json!({"target":id,"control_socket":path,"control_version":2,"control_peer_uid":0,"freeze_on_trip":freeze})
}

pub fn cli(args: &[String]) -> Result<()> {
    let usage = "usage: task probe ID [--yaml] [--network-only]";
    ensure!(args.len() >= 2 && valid_id(&args[1]), usage);
    let mut yaml = false;
    let mut network_only = false;
    for flag in &args[2..] {
        match flag.as_str() {
            "--yaml" if !yaml => yaml = true,
            "--network-only" if !network_only => network_only = true,
            _ => anyhow::bail!("{usage}"),
        }
    }
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "run probe as the delegated control user"
    );
    let id = &args[1];
    let path = Path::new("/run/agentfuse-control")
        .join(id)
        .join("control.sock");
    let freeze = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(2), probe(id, &path))
                .await
                .context("control probe timed out")?
        })?;
    let row = config(id, &path, freeze && !network_only);
    if yaml {
        for (key, value) in row.as_object().unwrap() {
            println!("{key}: {value}");
        }
    } else {
        println!("{row}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn reply(caps: Value) -> Value {
        json!({"schema_version":2,"target":"demo","command_id":"q","capabilities":caps})
    }
    fn check(v: Value) -> Result<bool> {
        validate(&serde_json::to_vec(&v)?, "demo", "q")
    }
    #[test]
    fn verify_binding() {
        for (key, value) in [
            ("schema_version", json!(1)),
            ("target", json!("other")),
            ("command_id", json!("stale")),
            ("actions", json!([])),
        ] {
            let mut r = reply(json!([BLOCK, ALLOW]));
            r[key] = value;
            assert!(check(r).is_err());
        }
    }
    #[test]
    fn require_reversible_controls() {
        assert!(!check(reply(json!([BLOCK, ALLOW]))).unwrap());
        assert!(check(reply(json!([BLOCK, ALLOW, FREEZE, THAW]))).unwrap());
        for caps in [
            json!([BLOCK]),
            json!([ALLOW]),
            json!([BLOCK, ALLOW, FREEZE]),
            json!([BLOCK, ALLOW, THAW]),
        ] {
            assert!(check(reply(caps)).is_err())
        }
    }
    #[test]
    fn utc_deadline() {
        assert_eq!(deadline(1709164800).unwrap(), "2024-02-29T00:00:00Z");
    }
    #[test]
    fn framed_exchange() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                for (data, ok) in [
                    (b"ok\n".to_vec(), true),
                    (b"no newline".to_vec(), false),
                    (vec![b'a'; 4096], false),
                ] {
                    let (a, b) = UnixStream::pair().unwrap();
                    let server = tokio::spawn(async move {
                        b.readable().await.unwrap();
                        let mut buf = [0; 16];
                        let n = b.try_read(&mut buf).unwrap();
                        assert_eq!(&buf[..n], b"query\n");
                        b.writable().await.unwrap();
                        assert_eq!(b.try_write(&data).unwrap(), data.len());
                    });
                    let result = exchange(&a, b"query\n").await;
                    server.await.unwrap();
                    assert_eq!(result.is_ok(), ok);
                }
            });
    }
}
