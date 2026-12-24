//! Wallet wire v1/v2. The task owns one cgroup for its entire lifetime.
//! Journals are retained: restarting/rebinding an old task ID is deliberately refused.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const BLOCK: &str = "ensure_egress_blocked";
pub const ALLOW: &str = "ensure_egress_allowed";
pub const FREEZE: &str = "ensure_target_frozen";
pub const THAW: &str = "ensure_target_thawed";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V1 {
    schema_version: u32,
    command_id: String,
    target: String,
    action: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2 {
    schema_version: u32,
    command_id: String,
    target: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    actions: Vec<String>,
    deadline: String,
}

/// A newline completes a Go frame; EOF still completes the old text commands.
pub fn read_frame(r: &mut impl Read) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut byte = [0];
        if r.read(&mut byte)? == 0 || byte[0] == b'\n' {
            break;
        }
        if out.len() >= 4095 {
            bail!("frame exceeds 4 KiB")
        }
        out.push(byte[0]);
    }
    if out.is_empty() {
        bail!("empty frame")
    }
    Ok(out)
}

/// Go emits UTC RFC3339Nano. Reject offsets, invalid dates and leap seconds.
fn deadline(s: &str) -> Result<SystemTime> {
    let b = s.as_bytes();
    if b.len() < 20
        || b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
        || b.last() != Some(&b'Z')
    {
        bail!("invalid UTC deadline")
    }
    let n = |a: usize, z: usize| -> Result<i32> {
        let v = b.get(a..z).context("date field")?;
        if !v.iter().all(u8::is_ascii_digit) {
            bail!("invalid digits")
        };
        Ok(std::str::from_utf8(v)?.parse()?)
    };
    let (y, m, d, h, mi, se) = (
        n(0, 4)?,
        n(5, 7)?,
        n(8, 10)?,
        n(11, 13)?,
        n(14, 16)?,
        n(17, 19)?,
    );
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || se > 59
    {
        bail!("date out of range")
    }
    let nanos = if b.len() == 20 {
        0
    } else {
        if b[19] != b'.' || !(22..=30).contains(&b.len()) {
            bail!("invalid fraction")
        }
        let digits = b.len() - 21;
        (n(20, b.len() - 1)? as u32) * 10u32.pow(9 - digits as u32)
    };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = y - 1900;
    tm.tm_mon = m - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = se;
    let seconds = unsafe { libc::timegm(&mut tm) };
    if seconds < 0
        || (
            tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
        ) != (y - 1900, m - 1, d, h, mi, se)
    {
        bail!("invalid calendar date")
    }
    Ok(UNIX_EPOCH + Duration::new(seconds as u64, nanos))
}

pub trait Backend {
    fn verify_target(&self) -> Result<()>;
    fn supports_freeze(&self) -> bool;
    fn block(&mut self, value: bool) -> Result<()>;
    fn freeze(&mut self, value: bool) -> Result<()>;
    fn frozen(&self) -> Result<bool>;
    fn local_hold(&self) -> bool;
    fn blocked(&self) -> Result<bool>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct Fixture {
        dir: PathBuf,
        c: Controller,
        b: Fake,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
    #[derive(Default)]
    struct Fake {
        blocked: bool,
        frozen: bool,
        local: bool,
        bad_target: bool,
        fail_freeze: bool,
        fail_allow: bool,
        calls: Vec<String>,
    }
    impl Backend for Fake {
        fn verify_target(&self) -> Result<()> {
            if self.bad_target {
                bail!("replaced target")
            };
            Ok(())
        }
        fn supports_freeze(&self) -> bool {
            true
        }
        fn block(&mut self, b: bool) -> Result<()> {
            self.calls.push(format!("block:{b}"));
            if !b && self.fail_allow {
                self.blocked = false; // Simulate failure AFTER a side effect.
                bail!("allow failed")
            };
            self.blocked = b;
            Ok(())
        }
        fn freeze(&mut self, b: bool) -> Result<()> {
            self.calls.push(format!("freeze:{b}"));
            if b && self.fail_freeze {
                bail!("freeze timeout")
            };
            self.frozen = b;
            Ok(())
        }
        fn frozen(&self) -> Result<bool> {
            Ok(self.frozen)
        }
        fn blocked(&self) -> Result<bool> {
            Ok(self.blocked)
        }
        fn local_hold(&self) -> bool {
            self.local
        }
    }
    fn fixture() -> Fixture {
        let dir = std::env::temp_dir().join(format!(
            "agentfuse-protocol-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let c =
            Controller::create("test", "boot:dev:inode".into(), dir.join("state.json")).unwrap();
        Fixture {
            dir,
            c,
            b: Fake::default(),
        }
    }
    fn command(owner: &str, phase: &str, actions: &[&str]) -> Value {
        json!({"schema_version":2,"command_id":format!("{owner}/{phase}/{}",actions.join("+")),"target":"test","type":"ensure","actions":actions,"deadline":"2099-01-01T00:00:00.123456789Z"})
    }
    fn send(f: &mut Fixture, v: Value) -> Value {
        f.c.handle(&serde_json::to_vec(&v).unwrap(), &mut f.b)
            .unwrap()
    }
    fn applied(v: &Value) -> bool {
        v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["state"] == "applied")
    }
    #[test]
    fn v1_has_only_go_fields() {
        let mut f = fixture();
        let v = send(
            &mut f,
            json!({"schema_version":1,"command_id":"legacy","target":"test","action":BLOCK}),
        );
        assert_eq!(
            v,
            json!({"schema_version":1,"command_id":"legacy","target":"test","state":"applied"})
        );
        assert!(f.b.blocked);
    }
    #[test]
    fn capabilities_are_wire_compatible() {
        let mut f = fixture();
        let v = send(
            &mut f,
            json!({"schema_version":2,"command_id":"probe","target":"test","type":"capabilities","deadline":"2099-01-01T00:00:00Z"}),
        );
        assert_eq!(v.as_object().unwrap().len(), 4);
        assert_eq!(v["capabilities"], json!([BLOCK, ALLOW, FREEZE, THAW]));
        assert!(f.b.calls.is_empty());
    }
    #[test]
    fn ordered_freeze_recovery_and_lost_ack_replay() {
        let mut f = fixture();
        let block = command("incident", "block", &[BLOCK, FREEZE]);
        assert!(applied(&send(&mut f, block.clone())));
        assert!(applied(&send(&mut f, block)));
        let recovery = command("incident", "resume", &[THAW, ALLOW]);
        assert!(applied(&send(&mut f, recovery.clone())));
        let count = f.b.calls.len();
        assert!(applied(&send(&mut f, recovery)));
        assert_eq!(count, f.b.calls.len());
        assert_eq!(&f.b.calls[count - 2..], &["freeze:false", "block:false"]);
        assert!(!f.b.blocked && !f.b.frozen);
    }
    #[test]
    fn expired_target_and_replaced_target_do_not_act() {
        let mut f = fixture();
        let mut v = command("a", "block", &[BLOCK]);
        v["deadline"] = json!("2000-01-01T00:00:00Z");
        assert!(!applied(&send(&mut f, v)));
        let mut v = command("a", "block", &[BLOCK]);
        v["target"] = json!("other");
        assert!(!applied(&send(&mut f, v)));
        f.b.bad_target = true;
        assert!(!applied(&send(&mut f, command("a", "block", &[BLOCK]))));
        assert!(f.b.calls.is_empty());
    }
    #[test]
    fn old_recovery_cannot_release_new_incident() {
        let mut f = fixture();
        assert!(applied(&send(&mut f, command("a", "block", &[BLOCK]))));
        assert!(applied(&send(&mut f, command("a", "resume", &[ALLOW]))));
        assert!(applied(&send(&mut f, command("b", "block", &[BLOCK]))));
        assert!(!applied(&send(&mut f, command("a", "resume", &[ALLOW]))));
        assert!(f.b.blocked);
    }
    #[test]
    fn local_hold_prevents_remote_recovery() {
        let mut f = fixture();
        send(&mut f, command("a", "block", &[BLOCK]));
        f.b.local = true;
        assert!(!applied(&send(&mut f, command("a", "resume", &[ALLOW]))));
        assert!(f.b.blocked);
    }
    #[test]
    fn partial_freeze_is_not_confirmed_and_retries() {
        let mut f = fixture();
        f.b.fail_freeze = true;
        assert!(!applied(&send(
            &mut f,
            command("a", "block", &[BLOCK, FREEZE])
        )));
        assert!(f.b.blocked);
        f.b.fail_freeze = false;
        assert!(applied(&send(
            &mut f,
            command("a", "block", &[BLOCK, FREEZE])
        )));
    }
    #[test]
    fn partial_recovery_can_retry_after_thaw() {
        let mut f = fixture();
        send(&mut f, command("a", "block", &[BLOCK, FREEZE]));
        f.b.fail_allow = true;
        assert!(!applied(&send(
            &mut f,
            command("a", "resume", &[THAW, ALLOW])
        )));
        assert!(f.b.blocked && !f.b.frozen);
        f.b.fail_allow = false;
        assert!(applied(&send(
            &mut f,
            command("a", "resume", &[THAW, ALLOW])
        )));
    }
    #[test]
    fn wrong_order_and_external_freeze_are_rejected() {
        let mut f = fixture();
        assert!(!applied(&send(
            &mut f,
            command("a", "block", &[FREEZE, BLOCK])
        )));
        assert!(f.b.calls.is_empty());
        f.b.frozen = true;
        assert!(!applied(&send(
            &mut f,
            command("a", "block", &[BLOCK, FREEZE])
        )));
        assert!(f.b.calls.is_empty());
    }
    #[test]
    fn reused_binding_is_refused_and_state_is_durable() {
        let mut f = fixture();
        send(&mut f, command("a", "block", &[BLOCK]));
        let state: State =
            serde_json::from_slice(&fs::read(f.dir.join("state.json")).unwrap()).unwrap();
        assert!(state.blocked);
        assert_eq!(state.owner.as_deref(), Some("a"));
        assert!(
            Controller::create("test", "replacement".into(), f.dir.join("state.json")).is_err()
        );
    }
    #[test]
    fn conflicting_command_id_has_no_effect() {
        let mut f = fixture();
        f.c.execute("id", "a", &[BLOCK.into()], None, &mut f.b)
            .unwrap();
        let n = f.b.calls.len();
        assert!(f
            .c
            .execute("id", "a", &[ALLOW.into()], None, &mut f.b)
            .is_err());
        assert_eq!(n, f.b.calls.len());
    }
    #[test]
    fn journal_failure_disables_recovery() {
        let mut f = fixture();
        send(&mut f, command("a", "block", &[BLOCK]));
        f.c.path = f.dir.join("missing/state.json");
        assert!(!applied(&send(&mut f, command("a", "resume", &[ALLOW]))));
        assert!(f.b.blocked && f.c.has_hold());
    }
    #[test]
    fn journal_capacity_reserves_active_recovery() {
        let mut f = fixture();
        assert!(applied(&send(&mut f, command("active", "block", &[BLOCK]))));
        for i in 0..512 {
            f.c.state
                .commands
                .insert(format!("past-{i}"), vec![BLOCK.into()]);
        }
        assert!(applied(&send(
            &mut f,
            command("active", "resume", &[ALLOW])
        )));
        assert!(!f.b.blocked);
        let count = f.b.calls.len();
        assert!(!applied(&send(&mut f, command("new", "block", &[BLOCK]))));
        assert_eq!(count, f.b.calls.len());
    }
    #[test]
    fn failed_allow_reasserts_block_before_reply() {
        let mut f = fixture();
        send(&mut f, command("active", "block", &[BLOCK]));
        f.b.fail_allow = true;
        assert!(!applied(&send(
            &mut f,
            command("active", "resume", &[ALLOW])
        )));
        assert!(f.b.blocked && f.c.has_hold());
        assert_eq!(f.b.calls.last().unwrap(), "block:true");
    }
    #[test]
    fn rejects_unknown_fields_and_oversized_frames() {
        let mut f = fixture();
        let mut v = command("a", "block", &[BLOCK]);
        v["extra"] = json!(true);
        assert!(f
            .c
            .handle(&serde_json::to_vec(&v).unwrap(), &mut f.b)
            .is_err());
        assert!(read_frame(&mut &vec![b'x'; 4096][..]).is_err());
    }
    #[test]
    fn newline_does_not_require_peer_half_close() {
        use std::os::unix::net::UnixStream;
        let (mut client, mut server) = UnixStream::pair().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        client.write_all(b"{\"hello\":1}\n").unwrap();
        assert_eq!(read_frame(&mut server).unwrap(), b"{\"hello\":1}");
        // client remains open for the reply, as Go does.
        server.write_all(b"ok\n").unwrap();
        assert_eq!(read_frame(&mut client).unwrap(), b"ok");
    }
    #[test]
    fn deadlines_validate_calendar_and_fraction() {
        assert_eq!(
            deadline("1970-01-01T00:00:00.000000001Z").unwrap(),
            UNIX_EPOCH + Duration::from_nanos(1)
        );
        for s in [
            "2025-02-29T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00+00:00",
        ] {
            assert!(deadline(s).is_err(), "{s}");
        }
        assert!(deadline("2024-02-29T00:00:00Z").is_ok());
    }
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    target: String,
    binding: String,
    owner: Option<String>,
    blocked: bool,
    frozen: bool,
    retired: BTreeSet<String>,
    commands: BTreeMap<String, Vec<String>>,
}
pub struct Controller {
    state: State,
    path: PathBuf,
    poisoned: bool,
}
impl Controller {
    pub fn create(target: &str, binding: String, path: PathBuf) -> Result<Self> {
        let state = State {
            target: target.into(),
            binding,
            ..State::default()
        };
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .context("task journal already exists; use a NEW task ID, do not reuse old bindings")?;
        f.write_all(&serde_json::to_vec(&state)?)?;
        f.sync_all()?;
        fs::File::open(path.parent().context("journal parent")?)?.sync_all()?;
        Ok(Self {
            state,
            path,
            poisoned: false,
        })
    }
    pub fn has_hold(&self) -> bool {
        self.poisoned || self.state.blocked || self.state.frozen
    }
    fn save(&mut self) -> Result<()> {
        let result = (|| -> Result<()> {
            let tmp = self.path.with_extension("pending");
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&serde_json::to_vec(&self.state)?)?;
            f.sync_all()?;
            fs::rename(&tmp, &self.path)?;
            fs::File::open(self.path.parent().context("journal parent")?)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true
        }
        result
    }
    pub fn handle(&mut self, raw: &[u8], backend: &mut impl Backend) -> Result<Value> {
        let value: Value = serde_json::from_slice(raw)?;
        match value.get("schema_version").and_then(Value::as_u64) {
            Some(1) => {
                let c: V1 = serde_json::from_slice(raw)?;
                let result = (|| -> Result<()> {
                    self.validate(&c.target, &c.command_id, backend)?;
                    if c.action != BLOCK {
                        bail!("v1 supports block only")
                    }
                    self.execute(
                        &c.command_id,
                        &format!("v1:{}", c.command_id),
                        std::slice::from_ref(&c.action),
                        None,
                        backend,
                    )?;
                    Ok(())
                })();
                if let Err(e) = &result {
                    eprintln!("control v1 rejected: {e}");
                }
                Ok(
                    json!({"schema_version":c.schema_version,"command_id":c.command_id,"target":c.target,"state":if result.is_ok(){"applied"}else{"failed"}}),
                )
            }
            Some(2) => {
                let c: V2 = serde_json::from_slice(raw)?;
                let valid = (|| -> Result<SystemTime> {
                    self.validate(&c.target, &c.command_id, backend)?;
                    let until = deadline(&c.deadline)?;
                    if SystemTime::now() >= until {
                        bail!("expired command")
                    }
                    Ok(until)
                })();
                if c.kind == "capabilities" {
                    valid?;
                    if !c.actions.is_empty() {
                        bail!("capabilities contains actions")
                    }
                    let mut caps = vec![BLOCK, ALLOW];
                    if backend.supports_freeze() {
                        caps.extend([FREEZE, THAW]);
                    }
                    return Ok(
                        json!({"schema_version":c.schema_version,"command_id":c.command_id,"target":c.target,"capabilities":caps}),
                    );
                }
                if c.kind != "ensure" || c.actions.is_empty() || c.actions.len() > 4 {
                    bail!("invalid ensure plan")
                }
                let result = valid.and_then(|until| {
                    let suffix = format!("/{}", c.actions.join("+"));
                    let prefix = c
                        .command_id
                        .strip_suffix(&suffix)
                        .context("command ID must match Go plan suffix")?;
                    let (owner, phase) =
                        prefix.rsplit_once('/').context("incident/phase missing")?;
                    if owner.is_empty() || owner.len() > 128 || owner.contains('/') {
                        bail!("invalid incident")
                    }
                    let allowed = match phase {
                        "block" => vec![vec![BLOCK], vec![BLOCK, FREEZE]],
                        "resume" => vec![vec![ALLOW], vec![THAW, ALLOW]],
                        _ => bail!("invalid phase"),
                    };
                    if !allowed.iter().any(|plan| {
                        plan.iter()
                            .copied()
                            .eq(c.actions.iter().map(String::as_str))
                    }) {
                        bail!("unsafe action order")
                    }
                    self.execute(&c.command_id, owner, &c.actions, Some(until), backend)
                });
                // Conservative whole-plan failure: never confirm a partial plan.
                if let Err(e) = &result {
                    eprintln!("control v2 not confirmed: {e}");
                }
                let state = if result.is_ok() { "applied" } else { "failed" };
                let actions: Vec<_> = c
                    .actions
                    .iter()
                    .map(|a| json!({"action":a,"state":state}))
                    .collect();
                Ok(
                    json!({"schema_version":c.schema_version,"command_id":c.command_id,"target":c.target,"actions":actions}),
                )
            }
            _ => bail!("unsupported protocol version"),
        }
    }
    fn validate(&self, target: &str, id: &str, backend: &impl Backend) -> Result<()> {
        if self.poisoned {
            bail!("journal failure; recovery disabled")
        }
        if target != self.state.target || id.is_empty() || id.len() > 512 {
            bail!("target or command ID mismatch")
        }
        backend.verify_target()
    }
    fn execute(
        &mut self,
        id: &str,
        owner: &str,
        actions: &[String],
        until: Option<SystemTime>,
        backend: &mut impl Backend,
    ) -> Result<()> {
        if self.state.retired.contains(owner) {
            // Lost recovery ACK: only re-confirm while still in that recovered state.
            if self.state.owner.is_none()
                && self.state.commands.get(id) == Some(&actions.to_vec())
                && actions.iter().any(|a| a == ALLOW)
                && !backend.local_hold()
                && !backend.blocked()?
                && !backend.frozen()?
            {
                return Ok(());
            }
            bail!("incident retired; stale command refused")
        }
        if let Some(previous) = self.state.commands.get(id) {
            if previous != actions {
                bail!("conflicting command reuse")
            }
        } else if self.state.commands.len() >= 508 && self.state.owner.is_none() {
            // Reserve space for the active incident's block/freeze and recovery
            // variants. Capacity must never prevent an existing owner recovering.
            bail!("journal capacity reached; new incidents disabled")
        }
        if let Some(active) = &self.state.owner {
            if active != owner {
                bail!("another incident owns protection")
            }
        }
        // 只有持有阻断的事故可以请求恢复，旧事故的重试不能解除新限制。
        let recovery = actions.iter().any(|a| a == ALLOW || a == THAW);
        if recovery && self.state.owner.as_deref() != Some(owner) {
            bail!("no matching active incident")
        }
        if recovery && backend.local_hold() {
            bail!("local safety hold still active")
        }
        if actions.iter().any(|a| a == FREEZE || a == THAW) && !backend.supports_freeze() {
            bail!("freeze unsupported")
        }
        if actions.iter().any(|a| a == FREEZE) && !self.state.frozen && backend.frozen()? {
            bail!("freeze owned externally")
        }
        self.state.commands.insert(id.into(), actions.to_vec());
        self.state.owner = Some(owner.into());
        self.save()?; // Durable ownership before any effect.
        for action in actions {
            if until.is_some_and(|t| SystemTime::now() >= t) {
                bail!("expired before action")
            }
            backend.verify_target()?;
            match action.as_str() {
                BLOCK => {
                    self.state.blocked = true;
                    self.save()?;
                    backend.block(true)?;
                }
                FREEZE => {
                    self.state.frozen = true;
                    self.save()?;
                    backend.freeze(true)?;
                }
                THAW => {
                    if !self.state.frozen && backend.frozen()? {
                        bail!("no owned freeze")
                    };
                    backend.freeze(false)?;
                    self.state.frozen = false;
                    if let Err(e) = self.save() {
                        let _ = backend.block(true);
                        return Err(e);
                    };
                }
                ALLOW => {
                    if self.state.frozen || backend.frozen()? {
                        bail!("target still frozen")
                    };
                    if let Err(e) = backend.block(false) {
                        // A backend can fail after changing the map (e.g. failed
                        // read-back). Reassert protection before reporting failure.
                        let _ = backend.block(true);
                        return Err(e);
                    }
                    self.state.blocked = false;
                    // 此时内核已放行。若恢复状态未能落盘，先尝试重新阻断再返回错误。
                    if let Err(e) = self.save() {
                        let _ = backend.block(true);
                        return Err(e);
                    };
                }
                _ => bail!("unknown action"),
            }
        }
        if recovery {
            self.state.retired.insert(owner.into());
            self.state.owner = None;
            if let Err(e) = self.save() {
                let _ = backend.block(true);
                return Err(e);
            };
        }
        Ok(())
    }
}
