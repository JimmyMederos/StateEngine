//! Opt-in local measurement through the managed provider and the real CLI.
//! Run with `cargo test --locked -p se --features remote --test codex_host_kill_survival -- --measure-live-output`.
use super::*;
use crate::executable::ExecutableCommand;
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader},
    process::{Child, Stdio},
    sync::mpsc::{self, Receiver},
};

const SAMPLES: usize = double::TIMING_SAMPLES;

pub(super) fn run(mut judge: Fixture) -> Check {
    let _host = host_guard::HostGuard::arm(judge.command(&["down"]), &judge.state, false)?;
    let (project, agent) = judge.init_agent()?;
    judge.ok(&["up"])?;
    let agent = judge.launch(&project, agent)?;
    let turn = judge.turn(&agent.thread, 1)?;
    let target = format!("{project}/{}", agent.id);
    let stdout = std::fs::File::create(judge.root.join("watch.stdout"))?;
    let child = judge
        .command(&["watch", "--target", &target, "--measure"])
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn_executable()?;
    let mut watch = Watch(child);
    let stderr = watch.0.stderr.take().ok_or("watch stderr is absent")?;
    let (send, receive) = mpsc::sync_channel(256);
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            if send.send(line).is_err() {
                break;
            }
        }
    });

    let result = collect(&judge, &agent, &turn, &receive);
    drop(receive);
    drop(watch);
    reader.join().map_err(|_| "watch stderr reader panicked")?;
    result
}

struct Watch(Child);
impl Drop for Watch {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn collect(
    judge: &Fixture,
    agent: &Agent,
    turn: &str,
    lines: &Receiver<std::io::Result<String>>,
) -> Check {
    let mut timing = Timing::default();
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut started = false;
    while timing.samples.len() < SAMPLES {
        let line = match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) => line?,
            Err(error) => {
                timing.report();
                return Err(format!("watch ended before all samples: {error}").into());
            }
        };
        let row: Value = serde_json::from_str(&line)
            .map_err(|error| format!("invalid watch timing row ({error}): {line}"))?;
        if row["boundary"] == "stdout_flushed" {
            timing.page(&row)?;
            if row["snapshot"] == true && !started {
                let request = judge.login.join(format!("timing-{}", agent.thread));
                let staged = request.with_extension("tmp");
                std::fs::write(&staged, turn)?;
                std::fs::rename(staged, request)?;
                started = true;
            }
            if timing.resets != 0 {
                timing.report();
                return Err("watch requested a reset".into());
            }
        } else if started && row["boundary"] == "provisional_flushed" {
            timing.item(&row, turn)?;
        }
    }
    timing.report();
    if timing.gaps != 0 || timing.omitted_pages != 0 || timing.incomplete_pages != 0 {
        return Err("watch reported gaps, omissions or incomplete pages".into());
    }
    Ok(())
}

#[derive(Default)]
struct Timing {
    flush: Option<u64>,
    release: Option<u64>,
    samples: BTreeMap<usize, Sample>,
    gaps: u64,
    resets: usize,
    omitted_pages: usize,
    incomplete_pages: usize,
}

struct Sample {
    emit_to_flush: u64,
    emit_to_release: u64,
    release_to_flush: u64,
    observation_to_flush_estimate: Option<u64>,
}

impl Timing {
    fn page(&mut self, row: &Value) -> Check {
        self.flush = Some(
            row["stdout_flushed_at_us"]
                .as_u64()
                .ok_or("flush clock absent")?,
        );
        self.release = row["clock"]["source_released_at_us"].as_u64();
        self.gaps += row["gap_records"].as_u64().ok_or("gap count absent")?;
        self.resets += usize::from(
            row["reset_required"]
                .as_bool()
                .ok_or("reset field absent")?,
        );
        self.incomplete_pages +=
            usize::from(!row["complete"].as_bool().ok_or("complete field absent")?);
        self.omitted_pages += usize::from(
            row["omitted_records"]["kind"]
                .as_str()
                .ok_or("omission field absent")?
                != "none",
        );
        Ok(())
    }

    fn item(&mut self, row: &Value, turn: &str) -> Check {
        if row["preview_complete"]
            .as_bool()
            .ok_or("preview completeness absent")?
        {
            return Ok(());
        }
        let id = row["item_id"].as_str().ok_or("item id absent")?;
        let (item_turn, item): (String, String) = serde_json::from_str(id)?;
        let Some((index, emitted)) = item
            .strip_prefix("timing-")
            .and_then(|item| item.split_once('-'))
        else {
            return Ok(());
        };
        let index: usize = index.parse()?;
        if item_turn != turn || index >= SAMPLES {
            return Err("timed item belongs to an unexpected turn or index".into());
        }
        let emit = emitted.parse()?;
        let flush = self.flush.ok_or("item came before flush header")?;
        let release = self
            .release
            .ok_or("timed item lacks a native release clock")?;
        let sample = Sample {
            emit_to_flush: flush
                .checked_sub(emit)
                .ok_or("flush clock precedes emission")?,
            emit_to_release: release
                .checked_sub(emit)
                .ok_or("release clock precedes emission")?,
            release_to_flush: flush
                .checked_sub(release)
                .ok_or("flush clock precedes release")?,
            observation_to_flush_estimate: row["producer_to_flush_estimate_us"].as_u64(),
        };
        if self.samples.insert(index, sample).is_some() {
            return Err(format!("duplicate timed item {index}").into());
        }
        Ok(())
    }

    fn report(&self) {
        let mut times: Vec<_> = self.samples.values().map(|s| s.emit_to_flush).collect();
        times.sort_unstable();
        let stage_p95 = |sample: fn(&Sample) -> Option<u64>| {
            let mut values: Vec<_> = self.samples.values().filter_map(sample).collect();
            values.sort_unstable();
            percentile(&values, 95)
        };
        println!(
            "{}",
            json!({
                "boundary": "before_provider_frame_to_cli_stdout_flush",
                "expected": SAMPLES,
                "samples": times.len(),
                "missing": SAMPLES - times.len(),
                "p50_us": percentile(&times, 50),
                "p95_us": percentile(&times, 95),
                "emit_to_release_p95_us": stage_p95(|s| Some(s.emit_to_release)),
                "release_to_flush_p95_us": stage_p95(|s| Some(s.release_to_flush)),
                "observation_to_flush_estimate_p95_us": stage_p95(|s| s.observation_to_flush_estimate),
                "observation_estimates": self.samples.values().filter(|s| s.observation_to_flush_estimate.is_some()).count(),
                "max_us": times.last(),
                "gaps": self.gaps,
                "resets": self.resets,
                "omitted_pages": self.omitted_pages,
                "incomplete_pages": self.incomplete_pages
            })
        );
    }
}

fn percentile(values: &[u64], percent: usize) -> Option<u64> {
    (values.len() * percent)
        .div_ceil(100)
        .checked_sub(1)
        .map(|index| values[index])
}
