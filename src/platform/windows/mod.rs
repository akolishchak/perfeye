//! Portable ETL ingestion; no Windows SDK or Python runtime is required.
mod raw;
mod symbols;
#[cfg(test)]
mod tests;

use crate::event::{
    Event, EventConsumer, EventKind, RunEnd, StackKind, StackStatus, StackTiming, WakeReason,
};
use raw::{Trace, bytes, u32_at, u64_at, utf8, utf16};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};
#[derive(PartialEq)]
struct TraceKey(PathBuf, u64, SystemTime);

impl TraceKey {
    fn read(path: &Path) -> Result<Self, String> {
        let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
        Ok(Self(
            fs::canonicalize(path).map_err(|e| e.to_string())?,
            metadata.len(),
            metadata.modified().map_err(|e| e.to_string())?,
        ))
    }
}

thread_local! {
    static CACHE: RefCell<Option<(TraceKey, PreparedTrace)>> = const { RefCell::new(None) };
}

#[derive(Clone)]
pub struct PreparedTrace(Arc<PreparedData>);

struct PreparedData {
    trace: Trace,
    metadata: Metadata,
    owners: HashMap<(u64, u32), Option<u32>>,
}

impl PreparedTrace {
    pub fn read<C: EventConsumer>(&self, consumer: &mut C) -> Result<(), String> {
        read_prepared(&self.0.trace, &self.0.metadata, &self.0.owners, consumer)
    }

    pub fn symbolicate(
        &self,
        path: &Path,
        requests: &[crate::reader::SymbolRequest],
    ) -> Result<Vec<Option<String>>, String> {
        symbols::symbolicate_trace(path, &self.0.trace, requests)
    }
}

#[derive(Default)]
struct Metadata {
    processes: HashMap<u32, String>,
    threads: HashMap<u32, (u32, String)>,
}

impl Metadata {
    fn read(trace: &Trace) -> Result<Self, String> {
        let mut result = Self::default();
        let mut exited = HashSet::new();
        for &r in &trace.records {
            let p = trace.payload(r);
            match (r.group, r.opcode) {
                (3, 1..=4 | 39) => {
                    if !(4..=5).contains(&r.version) {
                        return Err(format!("unsupported ETL process version {}", r.version));
                    }
                    let pid = u32_at(p, 8)?;
                    // TOKEN_USER contains two native pointers followed by SID.
                    // A null SID is encoded as a single zero DWORD.
                    let name = if u32_at(p, 36)? == 0 {
                        40
                    } else {
                        36 + 16 + 8 + usize::from(bytes(p, 53, 1)?[0]) * 4
                    };
                    result.processes.insert(pid, utf8(p, name)?);
                }
                (5, 1..=4 | 72) => {
                    if (r.opcode == 72 && r.version != 2) || (r.opcode != 72 && r.version != 3) {
                        return Err(format!("unsupported ETL thread version {}", r.version));
                    }
                    let pid = u32_at(p, 0)?;
                    let tid = u32_at(p, 4)?;
                    if r.opcode == 1 && exited.contains(&tid) {
                        return Err(format!(
                            "ETL reuses thread id {tid}; timestamped thread identities are required for this recording"
                        ));
                    }
                    if r.opcode == 2 {
                        exited.insert(tid);
                    }
                    let name = utf16(p, if r.opcode == 72 { 8 } else { 72 })?;
                    let entry = result
                        .threads
                        .entry(tid)
                        .or_insert_with(|| (pid, String::new()));
                    if entry.0 != pid {
                        return Err(format!(
                            "ETL reuses thread id {tid} across processes; this recording cannot be analyzed safely"
                        ));
                    }
                    if !name.is_empty() {
                        entry.1 = name;
                    }
                }
                _ => {}
            }
        }
        Ok(result)
    }

    fn event(&self, ns: u64, cpu: u32, tid: u32, kind: EventKind) -> Event {
        let info = self.threads.get(&tid);
        let pid = info.map_or(-1, |i| i.0 as i32);
        Event {
            timestamp_ns: ns,
            cpu_id: cpu,
            thread_id: thread_id(tid, cpu),
            process_id: pid,
            process_name: self
                .processes
                .get(&(pid as u32))
                .cloned()
                .unwrap_or_default(),
            thread_name: info.map(|i| i.1.clone()).unwrap_or_default(),
            kind,
        }
    }
}

fn thread_id(tid: u32, cpu: u32) -> u64 {
    if tid == 0 {
        u64::MAX - u64::from(cpu)
    } else {
        u64::from(tid)
    }
}

fn run_end(state: u8, wait_reason: u8) -> RunEnd {
    match state {
        // Waiting / terminated: the outgoing thread is no longer runnable.
        4..=6 => RunEnd::Blocked,
        // KWAIT_REASON WrQuantumEnd=30, WrDispatchInt=31, WrPreempted=32,
        // WrYieldExecution=33. Do not call every READY switch a preemption.
        1 | 3 if matches!(wait_reason, 30..=32) => RunEnd::Preempted,
        1 | 3 if wait_reason == 33 => RunEnd::Yielded,
        _ => RunEnd::RunnableOther,
    }
}

pub fn prepare_trace<C: EventConsumer>(
    path: &Path,
    consumer: &mut C,
) -> Result<PreparedTrace, String> {
    let key = TraceKey::read(path)?;
    if let Some(trace) = CACHE.with(|cache| {
        cache
            .borrow()
            .as_ref()
            .filter(|(cached, _)| *cached == key)
            .map(|(_, trace)| trace.clone())
    }) {
        trace.read(consumer)?;
        return Ok(trace);
    }
    let trace = Trace::open(path)?;
    let metadata = Metadata::read(&trace)?;
    let owners = stack_owners(&trace)?;
    let trace = PreparedTrace(Arc::new(PreparedData {
        trace,
        metadata,
        owners,
    }));
    trace.read(consumer)?;
    CACHE.with(|cache| *cache.borrow_mut() = Some((key, trace.clone())));
    Ok(trace)
}

pub fn read_trace<C: EventConsumer>(path: &Path, consumer: &mut C) -> Result<(), String> {
    prepare_trace(path, consumer).map(drop)
}

pub fn symbolicate_trace(
    path: &Path,
    requests: &[crate::reader::SymbolRequest],
) -> Result<Vec<Option<String>>, String> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let key = TraceKey::read(path)?;
    if let Some(result) = CACHE.with(|cache| {
        cache
            .borrow()
            .as_ref()
            .filter(|(cached, _)| *cached == key)
            .map(|(_, trace)| trace.symbolicate(path, requests))
    }) {
        return result;
    }
    symbols::symbolicate_trace(path, &Trace::open(path)?, requests)
}

fn stack_owners(trace: &Trace) -> Result<HashMap<(u64, u32), Option<u32>>, String> {
    let mut owners = HashMap::new();
    for &r in &trace.records {
        if r.group != 24 {
            continue;
        }
        if r.opcode != 32 || r.version != 2 {
            return Err("ETL stack-key/compressed stack records are not supported; record with the supplied WPR profile".into());
        }
        let p = trace.payload(r);
        if p.len() < 24 || !(p.len() - 16).is_multiple_of(8) {
            return Err("invalid ETL stack length".into());
        }
        if u64_at(p, 16)? >> 63 != 0 {
            let owner = u32_at(p, 12)?;
            let entry = owners.entry((u64_at(p, 0)?, r.cpu)).or_insert(Some(owner));
            if *entry != Some(owner) {
                *entry = None;
            }
        }
    }
    Ok(owners)
}

#[cfg(test)]
fn read<C: EventConsumer>(trace: &Trace, consumer: &mut C) -> Result<(), String> {
    let metadata = Metadata::read(trace)?;
    let owners = stack_owners(trace)?;
    read_prepared(trace, &metadata, &owners, consumer)
}

fn read_prepared<C: EventConsumer>(
    trace: &Trace,
    metadata: &Metadata,
    owners: &HashMap<(u64, u32), Option<u32>>,
    consumer: &mut C,
) -> Result<(), String> {
    let first = trace
        .records
        .iter()
        .find(|r| r.group == 5 && matches!(r.opcode, 36 | 50))
        .ok_or("ETL contains no scheduler events")?;
    let first_ns = trace.ns(first.time)?;
    // Rundown can supply names only at the end of a file. Publish metadata
    // before scheduler replay, without extending the measured trace window.
    for &tid in metadata.threads.keys() {
        if tid != 0 {
            consumer.event(metadata.event(first_ns, 0, tid, EventKind::Other))?;
        }
    }
    let mut current = HashMap::<u32, u32>::new();
    let mut exiting_threads = HashSet::new();
    let mut exiting_processes = HashSet::new();
    let mut closed = HashMap::<u64, C::StackTarget>::new();
    let mut pending = HashMap::<(u64, u64), Vec<C::StackTarget>>::new();
    let mut user_pending = HashMap::<u64, Vec<C::StackTarget>>::new();
    let mut switches = 0;
    let mut wakes = 0;
    // Stack headers also identify the execution context of ReadyThread, whose
    // compact event header has no TID. Require agreement with the CPU history.
    for &r in &trace.records {
        let p = trace.payload(r);
        match (r.group, r.opcode) {
            (5, 2) => {
                exiting_threads.insert(u32_at(p, 4)?);
            }
            (3, 2) => {
                if r.time < first.time {
                    continue;
                }
                let pid = u32_at(p, 8)?;
                exiting_processes.insert(pid);
                if !current
                    .values()
                    .any(|tid| metadata.threads.get(tid).is_some_and(|i| i.0 == pid))
                {
                    let mut event =
                        metadata.event(trace.ns(r.time)?, r.cpu, 0, EventKind::ProcessExit);
                    event.process_id = pid as i32;
                    consumer.event(event)?;
                    exiting_processes.remove(&pid);
                }
            }
            (5, 36) => {
                if !(2..=5).contains(&r.version) || p.len() < 24 {
                    return Err("unsupported ETL context-switch layout".into());
                }
                if r.cpu >= trace.cpus {
                    return Err("ETL scheduler CPU is outside the recorded processor set".into());
                }
                let incoming = u32_at(p, 0)?;
                let outgoing = u32_at(p, 4)?;
                if current.get(&r.cpu).is_some_and(|&tid| tid != outgoing) {
                    return Err(
                        "ETL context-switch continuity is broken; scheduler coverage is incomplete"
                            .into(),
                    );
                }
                let ns = trace.ns(r.time)?;
                if outgoing == 0 {
                    consumer.event(metadata.event(
                        ns,
                        r.cpu,
                        0,
                        EventKind::Idle { entered: false },
                    ))?;
                }
                // The incoming thread's stack belongs to ITS previous switch
                // out, possibly on another CPU. Keep that exact opaque handle.
                let previous = closed.remove(&thread_id(incoming, r.cpu));
                let result = consumer.event(metadata.event(
                    ns,
                    r.cpu,
                    outgoing,
                    EventKind::Switch {
                        incoming: thread_id(incoming, r.cpu),
                        reason: run_end(p[14], p[12]),
                        handoff: false,
                    },
                ))?;
                if let Some(target) = result {
                    closed.insert(thread_id(outgoing, r.cpu), target);
                }
                if let Some(target) = previous {
                    // ETW can supply a switch-out stack only once the thread
                    // resumes. Exiting threads never produce that later sample.
                    if metadata
                        .threads
                        .get(&incoming)
                        .is_some_and(|i| !matches!(i.0, 0 | 4))
                    {
                        consumer.stack_status(
                            u64::from(incoming),
                            &[target],
                            StackStatus::Expected(StackKind::User),
                        );
                    }
                    pending
                        .entry((r.time, thread_id(incoming, r.cpu)))
                        .or_default()
                        .push(target);
                }
                current.insert(r.cpu, incoming);
                // ProcessStop precedes the final switch out of exit cleanup.
                // Keep that CPU interval before publishing the lifetime boundary.
                if let Some(&(pid, _)) = metadata.threads.get(&outgoing)
                    && exiting_processes.contains(&pid)
                    && !current
                        .values()
                        .any(|tid| metadata.threads.get(tid).is_some_and(|i| i.0 == pid))
                {
                    consumer.event(metadata.event(ns, r.cpu, outgoing, EventKind::ProcessExit))?;
                    exiting_processes.remove(&pid);
                }
                if incoming == 0 {
                    consumer.event(metadata.event(
                        ns,
                        r.cpu,
                        0,
                        EventKind::Idle { entered: true },
                    ))?;
                }
                switches += 1;
            }
            (5, 50) => {
                if r.version != 2 || p.len() != 8 {
                    return Err("unsupported ETL ReadyThread layout".into());
                }
                let wakee = u32_at(p, 0)?;
                let observed = owners.get(&(r.time, r.cpu)).copied().flatten();
                let context = current.get(&r.cpu).copied();
                if let (Some(stack), Some(running)) = (observed, context)
                    && stack != running
                {
                    return Err("ETL ready stack owner disagrees with the running thread".into());
                }
                let tid = observed.or(context);
                let interrupt = p[6] & 1 != 0;
                let unknown_flags = p[6] & !7 != 0;
                let waker = tid.filter(|&tid| tid != 0 && !interrupt && !unknown_flags);
                let kind = EventKind::Wake {
                    wakee: u64::from(wakee),
                    waker: waker.map(u64::from),
                    reason: if interrupt {
                        Some(WakeReason::InterruptContext)
                    } else if waker.is_some_and(|tid| exiting_threads.contains(&tid)) {
                        Some(WakeReason::ThreadExit)
                    } else {
                        unknown_flags.then_some(WakeReason::Other(u64::from(p[6])))
                    },
                };
                let target = consumer.event(metadata.event(
                    trace.ns(r.time)?,
                    r.cpu,
                    tid.unwrap_or(0),
                    kind,
                ))?;
                if let (Some(tid), Some(target)) = (tid, target) {
                    pending
                        .entry((r.time, thread_id(tid, r.cpu)))
                        .or_default()
                        .push(target);
                }
                wakes += 1;
            }
            (24, 32) => {
                let tid = thread_id(u32_at(p, 12)?, r.cpu);
                let targets = pending.remove(&(u64_at(p, 0)?, tid)).unwrap_or_default();
                let target = if targets.len() == 1 {
                    Some(targets[0])
                } else {
                    // Identical timestamp/TID keys cannot disambiguate distinct
                    // events. Do not silently overwrite or copy a guessed stack.
                    if targets.len() > 1 {
                        consumer.stack_status(tid, &targets, StackStatus::Incomplete);
                    }
                    None
                };
                let mut kernel = Vec::new();
                let mut user = Vec::new();
                for &word in p[16..].as_chunks::<8>().0 {
                    let ip = u64::from_le_bytes(word);
                    if ip != 0 {
                        if ip >> 63 != 0 {
                            kernel.push(ip);
                        } else {
                            user.push(ip);
                        }
                    }
                }
                let kernel_only = user.is_empty();
                let user_only = kernel.is_empty();
                if let Some(target) = target {
                    if !kernel.is_empty() {
                        consumer.stack_status(
                            tid,
                            &[target],
                            StackStatus::Header(StackKind::Kernel),
                        );
                        consumer.stack(&[target], StackKind::Kernel, kernel, StackTiming::AtEvent);
                    }
                    if kernel_only && !matches!(u32_at(p, 8)?, 0 | 4) {
                        user_pending.entry(tid).or_default().push(target);
                    }
                }
                if !user.is_empty() {
                    // ETW defers user unwinding until this thread leaves the
                    // kernel. That fragment completes its pending kernel stacks
                    // (Microsoft TraceLog.EmitStackOnExitFromKernel).
                    let mut targets = if user_only {
                        user_pending.remove(&tid).unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    if let Some(target) = target
                        && !targets.contains(&target)
                    {
                        targets.push(target);
                    }
                    consumer.stack_status(tid, &targets, StackStatus::Header(StackKind::User));
                    consumer.stack(&targets, StackKind::User, user, StackTiming::Deferred);
                }
            }
            _ => {}
        }
    }
    if switches == 0 || wakes == 0 {
        return Err(
            "ETL needs both CSwitch and ReadyThread events; use the supplied WPR profile".into(),
        );
    }
    Ok(())
}
