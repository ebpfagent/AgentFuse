use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};

#[derive(Deserialize)]
struct Sample {
    round: u32,
    guarded: bool,
    mib_s: f64,
    sender_cpu_ms: f64,
    elapsed_ms: f64,
}

#[derive(Deserialize)]
struct Run {
    kernel: String,
    mib: u32,
    samples: Vec<Sample>,
}

fn median(mut data: Vec<f64>) -> f64 {
    data.sort_by(f64::total_cmp);
    let n = data.len();
    (data[(n - 1) / 2] + data[n / 2]) / 2.0
}
fn pct(base: f64, guarded: f64) -> f64 {
    100.0 * (guarded / base - 1.0)
}
fn rounded(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn analyze(run: Run) -> Result<serde_json::Value> {
    ensure!(run.mib > 0 && !run.samples.is_empty(), "empty benchmark");
    let mut pairs = BTreeMap::new();
    for s in run.samples {
        ensure!(
            s.round > 0 && s.mib_s > 0.0 && s.elapsed_ms > 0.0 && s.sender_cpu_ms > 0.0,
            "invalid sample"
        );
        // 每轮各留一个基准样本和防护样本，不能按输出顺序推断是否开启防护。
        let slot = &mut pairs.entry(s.round).or_insert([None, None])[usize::from(s.guarded)];
        ensure!(slot.is_none(), "duplicate sample in round {}", s.round);
        *slot = Some(s);
    }
    let mut base = vec![];
    let mut guarded = vec![];
    let mut cpu_a = vec![];
    let mut cpu_b = vec![];
    let mut changes = vec![];
    for (i, (round, [a, b])) in pairs.into_iter().enumerate() {
        ensure!(round as usize == i + 1, "missing round {}", i + 1);
        let a = a.context("missing baseline")?;
        let b = b.context("missing guarded sample")?;
        base.push(a.mib_s);
        guarded.push(b.mib_s);
        cpu_a.push(a.sender_cpu_ms);
        cpu_b.push(b.sender_cpu_ms);
        changes.push(pct(a.mib_s, b.mib_s));
    }
    let a = median(base);
    let b = median(guarded);
    let ca = median(cpu_a);
    let cb = median(cpu_b);
    Ok(
        json!({"kernel":run.kernel,"mib":run.mib,"rounds":changes.len(),
        "baseline_mib_s":a,"guarded_mib_s":b,"throughput_change_pct":rounded(pct(a,b)),
        "sender_cpu_change_pct":rounded(pct(ca,cb)),
        "paired_change_pct":changes.iter().copied().map(rounded).collect::<Vec<_>>(),
        "paired_min_pct":rounded(changes.iter().copied().fold(f64::INFINITY,f64::min)),
        "paired_max_pct":rounded(changes.iter().copied().fold(f64::NEG_INFINITY,f64::max)),
        "paired_median_pct":rounded(median(changes))}),
    )
}

// 每次只读一组完整输出，避免把不同环境的轮次合并。
fn report(input: impl BufRead) -> Result<serde_json::Value> {
    let mut run = None;
    let mut passed = false;
    for line in input.lines() {
        let line = line?;
        if line.trim() == "PASS paired_tcp" {
            ensure!(run.is_some() && !passed, "unexpected PASS");
            passed = true;
        }
        if !line.trim_start().starts_with('{') {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(&line)?;
        if value.get("mib").is_some() {
            ensure!(run.is_none(), "multiple benchmark runs");
            run = Some(serde_json::from_value(value)?);
        }
    }
    ensure!(passed, "missing PASS paired_tcp");
    analyze(run.context("missing TCP samples")?)
}
fn main() -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&report(io::stdin().lock())?)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const LOG: &str = include_str!("../../../tests/fixtures/paired-20261219.log.txt");
    #[test]
    fn recorded_run() {
        let r = report(LOG.as_bytes()).unwrap();
        assert_eq!(r["throughput_change_pct"], 7.71);
        assert_eq!(r["paired_change_pct"].as_array().unwrap().len(), 5);
        assert!(r["paired_min_pct"].as_f64().unwrap() < 0.0);
    }
    #[test]
    fn incomplete_or_repeated_run() {
        assert!(report(LOG.replace("PASS paired_tcp", "").as_bytes()).is_err());
        assert!(report(LOG.repeat(2).as_bytes()).is_err());
    }
    #[test]
    fn duplicate_and_missing_pairs() {
        for missing in [true, false] {
            let mut r: Run = serde_json::from_str(LOG.lines().next().unwrap()).unwrap();
            if missing {
                r.samples.pop();
            } else {
                r.samples[0].guarded = true;
            }
            assert!(analyze(r).is_err());
        }
    }
}
