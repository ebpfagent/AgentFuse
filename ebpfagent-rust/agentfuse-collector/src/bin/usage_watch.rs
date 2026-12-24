// Follow one explicitly selected rollout. No transcript text or session IDs leave this process.
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{BufRead, BufReader},
    os::unix::fs::MetadataExt,
    time::Duration,
};

#[derive(Deserialize, Clone, Copy, PartialEq, Debug)]
struct Counts {
    input_tokens: u64,
    cached_input_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
}
impl Counts {
    fn validate(self) -> Result<()> {
        ensure!(
            self.input_tokens.checked_add(self.output_tokens) == Some(self.total_tokens)
                && self.cached_input_tokens <= self.input_tokens,
            "invalid usage counters"
        );
        Ok(())
    }
    fn delta(self, prev: Self) -> Result<Self> {
        let sub = |a: u64, b| {
            a.checked_sub(b)
                .context("usage reset; restart with a new baseline")
        };
        let d = Self {
            input_tokens: sub(self.input_tokens, prev.input_tokens)?,
            cached_input_tokens: sub(self.cached_input_tokens, prev.cached_input_tokens)?,
            output_tokens: sub(self.output_tokens, prev.output_tokens)?,
            total_tokens: sub(self.total_tokens, prev.total_tokens)?,
        };
        d.validate()?;
        Ok(d)
    }
}
#[derive(Default)]
struct Watch {
    last: Option<Counts>,
    seq: u64,
}
impl Watch {
    fn ingest(&mut self, line: &[u8], history: bool) -> Result<Option<Value>> {
        if !line.windows(13).any(|w| w == b"\"token_count\"") {
            return Ok(None);
        }
        let row: Value = serde_json::from_slice(line)?;
        let p = &row["payload"];
        if row["type"] != "event_msg" || p["type"] != "token_count" || p["info"].is_null() {
            return Ok(None);
        }
        let now: Counts = serde_json::from_value(p["info"]["total_token_usage"].clone())?;
        now.validate()?;
        // 历史记录也要更新基线，否则开始监听前的消耗会算到第一条增量里。
        let prev = self.last.replace(now);
        if history || prev == Some(now) {
            return Ok(None);
        }
        let Some(prev) = prev else {
            eprintln!("first counter establishes baseline");
            return Ok(None);
        };
        // 同一份日志的累计值应单调递增，回退时不能继续沿用旧基线。
        let delta = now.delta(prev)?;
        self.seq += 1;
        Ok(Some(
            json!({"kind":"codex_usage_delta","source":"local_rollout","task_id":null,"billable":false,
            "sequence":self.seq,"input_tokens":delta.input_tokens,"cached_input":delta.cached_input_tokens,
            "output_tokens":delta.output_tokens,"total_tokens":delta.total_tokens,
            "uncached_input_plus_output":delta.total_tokens-delta.cached_input_tokens,
            "cumulative_total":now.total_tokens}),
        ))
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 1 || (args.len() == 2 && args[1] == "--once"),
        "usage: usage_watch ROLLOUT.jsonl [--once]"
    );
    let file = File::open(&args[0])?;
    let m = file.metadata()?;
    ensure!(m.is_file(), "expected a regular file");
    let mut reader = BufReader::with_capacity(65536, file);
    let mut watch = Watch::default();
    let mut line = Vec::new();
    let mut offset = 0u64;
    let mut ready = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            let meta = std::fs::metadata(&args[0])?;
            ensure!(
                (meta.dev(), meta.ino()) == (m.dev(), m.ino()) && meta.len() >= offset,
                "rollout replaced or truncated"
            );
            if !ready {
                eprintln!(
                    "{}",
                    json!({"event":"usage_ready","baseline":watch.last.map(|c|c.total_tokens)})
                );
                ready = true;
            }
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }
        let n = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |i| i + 1);
        if line.len() + n > 32 * 1024 * 1024 {
            bail!("oversized rollout line")
        }
        line.extend_from_slice(&buf[..n]);
        reader.consume(n);
        offset += n as u64;
        if line.last() != Some(&b'\n') {
            continue;
        }
        if let Some(row) = watch.ingest(&line, offset <= m.len())? {
            println!("{row}");
            if args.len() == 2 {
                return Ok(());
            }
        }
        line.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(n: u64) -> Vec<u8> {
        serde_json::to_vec(
            &json!({"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{
            "input_tokens":n,"output_tokens":2,"cached_input_tokens":n/2,"total_tokens":n+2}}}}),
        )
        .unwrap()
    }
    #[test]
    fn baseline_duplicate_delta_reset() {
        let mut w = Watch::default();
        assert!(w.ingest(&row(12), true).unwrap().is_none());
        assert!(w.ingest(&row(12), false).unwrap().is_none());
        let r = w.ingest(&row(18), false).unwrap().unwrap();
        assert_eq!(r["total_tokens"], 6);
        assert_eq!(r["uncached_input_plus_output"], 3);
        assert!(r["task_id"].is_null());
        assert!(w.ingest(&row(1), false).is_err());
    }
}
