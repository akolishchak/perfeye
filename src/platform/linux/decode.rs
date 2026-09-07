use std::collections::{HashMap, HashSet};
use std::io::BufRead;

use serde::Deserialize;

use super::Symbols;
use crate::event::{
    Event, EventConsumer, EventKind, RunEnd, StackKind, StackStatus, StackTiming, WakeReason,
};

#[derive(Deserialize)]
struct Frame {
    ip: u64,
    symbol: Option<String>,
    image: String,
    source: Option<String>,
}

impl Frame {
    fn kernel_function(&self) -> Option<&str> {
        (self.ip >> 63 != 0)
            .then(|| self.symbol.as_deref()?.split('.').next())
            .flatten()
    }
}

#[derive(Deserialize)]
struct Sample {
    time: u64,
    pid: i32,
    tid: u64,
    cpu: u32,
    comm: String,
    #[serde(flatten)]
    kind: SampleKind,
    frames: Vec<Frame>,
}

impl Sample {
    fn has_kernel_function(&self, name: &str) -> bool {
        self.frames
            .iter()
            .any(|frame| frame.kernel_function() == Some(name))
    }

    fn rescheduled_on_user_return(&self) -> bool {
        // NEED_RESCHED on interrupt/syscall return uses __schedule(SM_NONE),
        // so sched_switch reports R, not R+. Require its direct caller;
        // an ancestor alone could also surround a voluntary scheduling call.
        self.frames.windows(2).any(|pair| {
            pair[0].kernel_function() == Some("schedule")
                && matches!(
                    pair[1].kernel_function(),
                    Some(
                        "irqentry_exit_to_user_mode"
                            | "syscall_exit_to_user_mode"
                            | "exit_to_user_mode_loop"
                    )
                )
        })
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum SampleKind {
    Switch {
        prev: u64,
        next: u64,
        reason: String,
    },
    Wake {
        wakee: u64,
        waker: Option<u64>,
        #[serde(default)]
        interrupt: bool,
    },
}

#[derive(Default)]
struct Metadata {
    processes: HashMap<i32, String>,
    thread_process: HashMap<u64, i32>,
}

impl Metadata {
    fn comm(&mut self, record: &str) -> Result<(), String> {
        let (_, value) = record.split_once(": ").ok_or("invalid perf COMM record")?;
        let (name, ids) = value.rsplit_once(':').ok_or("invalid perf COMM identity")?;
        let (pid, tid) = identity(ids, '/')?;
        self.thread_process.insert(tid, pid);
        if i64::from(pid) == tid as i64 {
            self.processes.insert(pid, name.into());
        }
        Ok(())
    }

    fn task(&mut self, record: &str) -> Result<(), String> {
        let ids = record
            .strip_prefix('(')
            .and_then(|value| value.split_once(')'))
            .map(|(ids, _)| ids)
            .ok_or("invalid perf task record")?;
        let (pid, tid) = identity(ids, ':')?;
        // EXIT precedes the final switch. Keep ownership until a later FORK,
        // COMM or valid sample replaces it, including when Linux reuses a TID.
        self.thread_process.insert(tid, pid);
        Ok(())
    }

    fn resolve_process(&mut self, sample: &mut Sample) {
        if sample.pid >= 0 {
            self.thread_process.insert(sample.tid, sample.pid);
        } else {
            sample.pid = self.thread_process.get(&sample.tid).copied().unwrap_or(-1);
        }
    }

    fn event(&self, sample: &Sample, kind: EventKind) -> Event {
        Event {
            timestamp_ns: sample.time,
            thread_id: idle_tid(sample.tid, sample.cpu),
            cpu_id: sample.cpu,
            process_id: sample.pid,
            process_name: if sample.tid == 0 {
                "idle".into()
            } else {
                self.processes.get(&sample.pid).cloned().unwrap_or_default()
            },
            thread_name: sample.comm.clone(),
            kind,
        }
    }
}

fn identity(value: &str, separator: char) -> Result<(i32, u64), String> {
    let (pid, tid) = value
        .trim()
        .split_once(separator)
        .ok_or("invalid perf pid/tid")?;
    Ok((
        pid.parse().map_err(|_| "invalid perf pid")?,
        tid.parse().map_err(|_| "invalid perf tid")?,
    ))
}

// Linux uses tid 0 for a different idle task on each CPU. Preserve that
// distinction in the shared thread map (real Linux tids fit in signed 32 bits).
fn idle_tid(tid: u64, cpu: u32) -> u64 {
    if tid == 0 {
        u64::MAX - u64::from(cpu)
    } else {
        tid
    }
}

pub(super) fn read<C: EventConsumer>(
    input: impl BufRead,
    consumer: &mut C,
    symbols: &mut Symbols,
) -> Result<(), String> {
    let mut metadata = Metadata::default();
    let mut started = false;
    let mut ended = false;
    let mut switches = 0;
    let mut wakes = 0;
    let mut last_time = 0;
    let mut socket_readers = HashSet::new();
    for (line_number, line) in input.lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        let line = line.trim();
        if !line.starts_with('{') && line.contains("PERF_RECORD_LOST") {
            return Err("Linux trace contains lost scheduler events; recapture with a larger perf buffer or a shorter duration".into());
        }
        if !line.starts_with('{')
            && let Some((_, record)) = line.split_once("PERF_RECORD_COMM")
        {
            metadata.comm(record)?;
            continue;
        }
        if !line.starts_with('{')
            && let Some((_, record)) = line
                .split_once("PERF_RECORD_FORK")
                .or_else(|| line.split_once("PERF_RECORD_EXIT"))
        {
            metadata.task(record)?;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if line == "{\"format\":\"perfscan-linux-1\"}" {
            started = true;
            continue;
        }
        if line == "{\"end\":true}" {
            ended = true;
            continue;
        }
        if !started || ended {
            return Err(format!(
                "unexpected perf export at line {}: {line}",
                line_number + 1
            ));
        }
        if line.starts_with("{\"error\":") {
            return Err(format!("Linux trace is incomplete: {line}"));
        }
        let mut sample: Sample = serde_json::from_str(line)
            .map_err(|e| format!("invalid perf sample at line {}: {e}", line_number + 1))?;
        if sample.time < last_time {
            return Err("Linux scheduler samples are out of timestamp order".into());
        }
        last_time = sample.time;
        metadata.resolve_process(&mut sample);
        // Initial COMM records have timestamp zero. Use their names with the
        // sample timestamp so they do not extend the measured trace duration.
        let event = match &sample.kind {
            SampleKind::Switch { prev, next, reason } => {
                if *prev != sample.tid {
                    return Err("sched_switch stack owner differs from outgoing thread".into());
                }
                switches += 1;
                socket_readers.remove(next);
                socket_readers.remove(prev);
                if reason == "blocked" && sample.has_kernel_function("unix_stream_data_wait") {
                    socket_readers.insert(*prev);
                }
                if *prev == 0 {
                    consumer.event(metadata.event(&sample, EventKind::Idle { entered: false }))?;
                }
                let reason = match reason.as_str() {
                    "blocked" => RunEnd::Blocked,
                    "preempted" => RunEnd::Preempted,
                    "runnable" if sample.rescheduled_on_user_return() => RunEnd::Preempted,
                    "runnable" => RunEnd::RunnableOther,
                    _ => return Err(format!("unknown Linux switch reason {reason}")),
                };
                metadata.event(
                    &sample,
                    EventKind::Switch {
                        incoming: idle_tid(*next, sample.cpu),
                        reason,
                        handoff: false,
                    },
                )
            }
            SampleKind::Wake {
                wakee,
                waker,
                interrupt,
            } => {
                wakes += 1;
                if *interrupt && waker.is_some() {
                    return Err("interrupt wake cannot name a causal thread".into());
                }
                if waker.is_some_and(|tid| tid != sample.tid) {
                    return Err("sched_waking stack owner differs from waker".into());
                }
                // Linux's socket wait queue also wakes readers when send space
                // is freed. That notification cannot establish a reply or new
                // request. Require BOTH wait and wake stacks: a blocked writer
                // really can depend on unix_write_space. Keep the wake itself.
                let read_wait = socket_readers.remove(wakee);
                let reason = if *interrupt {
                    Some(WakeReason::InterruptContext)
                } else {
                    (read_wait && sample.has_kernel_function("unix_write_space"))
                        .then_some(WakeReason::ConditionRecheck)
                };
                metadata.event(
                    &sample,
                    EventKind::Wake {
                        wakee: *wakee,
                        waker: *waker,
                        reason,
                    },
                )
            }
        };
        let target = consumer.event(event)?;
        let targets = target.as_slice();
        if matches!(sample.kind, SampleKind::Switch { .. }) && sample.pid > 0 && !targets.is_empty()
        {
            consumer.stack_status(sample.tid, targets, StackStatus::Expected(StackKind::User));
        }
        let mut user = Vec::new();
        let mut kernel = Vec::new();
        for frame in sample.frames {
            if frame.ip == 0 || frame.ip >= u64::MAX - 4095 {
                continue;
            }
            // Native 64-bit Linux: kernel virtual addresses occupy the high
            // half on x86-64 and arm64, including unresolved kernel frames.
            let frames = if frame.ip >> 63 != 0 {
                &mut kernel
            } else {
                &mut user
            };
            frames.push(frame.ip);
            if let Some(name) = frame
                .symbol
                .filter(|name| !name.is_empty() && name != "[unknown]")
            {
                let mut description = format!("{name} (in {})", frame.image);
                if let Some(source) = frame.source.filter(|source| !source.starts_with("??")) {
                    description.push_str(&format!(" ({source})"));
                }
                symbols.entry((sample.pid, frame.ip)).or_insert(description);
            }
        }
        for (kind, frames) in [(StackKind::Kernel, kernel), (StackKind::User, user)] {
            if !frames.is_empty() {
                consumer.stack_status(sample.tid, targets, StackStatus::Header(kind));
                consumer.stack(targets, kind, frames, StackTiming::AtEvent);
            }
        }
        if let SampleKind::Switch { next: 0, .. } = sample.kind {
            consumer.event(Event {
                timestamp_ns: sample.time,
                thread_id: idle_tid(0, sample.cpu),
                cpu_id: sample.cpu,
                process_id: 0,
                process_name: "idle".into(),
                thread_name: String::new(),
                kind: EventKind::Idle { entered: true },
            })?;
        }
    }
    if !started || !ended {
        return Err("perf export did not finish; perf needs Python, libtraceevent and DWARF unwinding support".into());
    }
    if switches == 0 || wakes == 0 {
        return Err(
            "trace needs sched:sched_switch and sched:sched_waking events with call chains".into(),
        );
    }
    Ok(())
}
