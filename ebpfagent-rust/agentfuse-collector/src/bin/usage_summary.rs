// Consume the Go wallet-codex replay report, never the raw conversation.
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct Replay {
    completed_turns: u64,
    duplicates: u64,
    counter_gaps: u64,
    turns: Vec<Turn>,
}
#[derive(Deserialize)]
struct Turn {
    status: String,
    samples: u64,
    total_tokens: u64,
    cached_input: u64,
    uncached_input_plus_output: u64,
}

fn summarize(report: Replay) -> Result<Value> {
    if report.counter_gaps != 0 {
        bail!("incomplete token counters")
    }
    let (mut count, mut total, mut cached) = (0u64, 0u64, 0u64);
    // 只汇总已结束且有采样的轮次，未结束的轮次留到下一次回放。
    for t in report.turns {
        if t.status != "task_complete" || t.samples == 0 {
            continue;
        }
        // 缓存输入已包含在总量里，这里只核对分项之和。
        if t.cached_input.checked_add(t.uncached_input_plus_output) != Some(t.total_tokens) {
            bail!("inconsistent token counters")
        }
        total = total
            .checked_add(t.total_tokens)
            .context("token total overflow")?;
        cached = cached
            .checked_add(t.cached_input)
            .context("cached total overflow")?;
        count += 1;
    }
    if count == 0 || count != report.completed_turns {
        bail!("no usable turns or turn count mismatch")
    }
    Ok(
        json!({"kind":"codex_replay_summary","task_id":null,"billable":false,
        "completed_turns":count,"duplicates":report.duplicates,"counter_gaps":report.counter_gaps,
        "total_tokens":total,"cached_input":cached,"uncached_input_plus_output":total-cached}),
    )
}

fn main() -> Result<()> {
    let report = serde_json::from_reader(std::io::stdin().lock())?;
    println!("{}", summarize(report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Replay {
        serde_json::from_value(json!({"completed_turns":1,"duplicates":2,"counter_gaps":0,"turns":[
            {"status":"task_complete","samples":2,"total_tokens":10,"cached_input":7,"uncached_input_plus_output":3},
            {"status":"running","samples":1,"total_tokens":5,"cached_input":0,"uncached_input_plus_output":5}
        ]})).unwrap()
    }
    #[test]
    fn excludes_open_turn_and_never_charges() {
        let r = summarize(sample()).unwrap();
        assert_eq!(r["total_tokens"], 10);
        assert_eq!(r["billable"], false);
        assert!(r["task_id"].is_null());
    }
    #[test]
    fn rejects_gaps_and_bad_totals() {
        let mut r = sample();
        r.counter_gaps = 1;
        assert!(summarize(r).is_err());
        let mut r = sample();
        r.turns[0].cached_input = 8;
        assert!(summarize(r).is_err());
    }
}
