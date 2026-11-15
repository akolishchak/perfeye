//! Portable ETL ingestion; no Windows SDK or Python runtime is required.
use crate::symbol::Symbol;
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
    sync::{Arc, OnceLock, Weak},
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
    static CACHE: RefCell<Option<(TraceKey, Weak<PreparedData>)>> = const { RefCell::new(None) };
}

#[derive(Clone)]
pub struct PreparedTrace(Arc<PreparedData>);

struct PreparedData {
    trace: Trace,
    images: OnceLock<Result<Vec<symbols::Image>, String>>,
    metadata: Metadata,
    owners: HashMap<(u64, u32), Option<u32>>,
}

impl PreparedTrace {
    pub fn read<C: EventConsumer>(&self, consumer: &mut C) -> Result<(), String> {
        read_prepared(&self.0.trace, &self.0.metadata, &self.0.owners, consumer)
    }

    pub fn symbolicate_with(
        &self,
        path: &Path,
        requests: &[crate::reader::SymbolRequest],
        diagnostic: &mut dyn FnMut(&str),
    ) -> Result<Vec<Option<Symbol>>, String> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let images = self
            .0
            .images
            .get_or_init(|| symbols::images(&self.0.trace))
            .as_ref()
            .map_err(Clone::clone)?;
        symbols::resolve_images(path, images, requests, diagnostic)
    }
}

#[derive(Default)]
struct Metadata {
    processes: HashMap<u32, String>,
    threads: HashMap<u64, (u32, u32, String)>,
    lifetimes: HashMap<u32, Vec<(u64, u64)>>,
}

impl Metadata {
    fn read(trace: &Trace) -> Result<Self, String> {
        let mut result = Self::default();
        let mut next_id = 1_u64 << 32;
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
                    let name = utf16(p, if r.opcode == 72 { 8 } else { 72 })?;
                    let lifetimes = result.lifetimes.entry(tid).or_default();
                    // A start record or changed owner begins another lifetime.
                    // Name and rundown records update the existing lifetime.
                    let reused = lifetimes
                        .last()
                        .is_some_and(|&(_, id)| r.opcode == 1 || result.threads[&id].0 != pid);
                    if lifetimes.is_empty() || reused {
                        let id = if lifetimes.is_empty() {
                            u64::from(tid)
                        } else {
                            // Allocate above the OS's 32-bit TID range to avoid
                            // collisions; retain the native TID for display.
                            let id = next_id;
                            next_id += 1;
                            id
                        };
                        lifetimes.push((r.time, id));
                        result.threads.insert(id, (pid, tid, String::new()));
                    }
                    let entry = result
                        .threads
                        .get_mut(&lifetimes.last().unwrap().1)
                        .unwrap();
                    if !name.is_empty() {
                        entry.2 = name;
                    }
                }
                _ => {}
            }
        }
        Ok(result)
    }

    fn id(&self, tid: u32, cpu: u32, time: u64) -> u64 {
        if tid == 0 {
            // Windows uses TID zero for idle on every CPU; give each CPU its own identity.
            return u64::MAX - u64::from(cpu);
        }
        self.lifetimes
            .get(&tid)
            .map_or(u64::from(tid), |lifetimes| {
                // Scheduler records carry only the native TID. Their timestamps
                // select its lifetime, including events before the first metadata record.
                let index = lifetimes.partition_point(|&(start, _)| start <= time);
                lifetimes[index.saturating_sub(1)].1
            })
    }

    fn event(&self, ns: u64, cpu: u32, id: u64, kind: EventKind) -> Event {
        let info = self.threads.get(&id);
        let pid = info.map_or(-1, |i| i.0 as i32);
        Event {
            timestamp_ns: ns,
            cpu_id: cpu,
            thread_id: id,
            native_thread_id: info.map_or(id, |i| u64::from(i.1)),
            process_id: pid,
            process_name: self
                .processes
                .get(&(pid as u32))
                .cloned()
                .unwrap_or_default(),
            thread_name: info.map(|i| i.2.clone()).unwrap_or_default(),
            kind,
        }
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
            .and_then(|(_, trace)| trace.upgrade().map(PreparedTrace))
    }) {
        trace.read(consumer)?;
        return Ok(trace);
    }
    let trace = Trace::open(path)?;
    let metadata = Metadata::read(&trace)?;
    let owners = stack_owners(&trace)?;
    let trace = PreparedTrace(Arc::new(PreparedData {
        trace,
        images: OnceLock::new(),
        metadata,
        owners,
    }));
    trace.read(consumer)?;
    CACHE.with(|cache| *cache.borrow_mut() = Some((key, Arc::downgrade(&trace.0))));
    Ok(trace)
}

pub fn read_trace<C: EventConsumer>(path: &Path, consumer: &mut C) -> Result<(), String> {
    prepare_trace(path, consumer).map(drop)
}

pub fn symbolicate_trace_with(
    path: &Path,
    requests: &[crate::reader::SymbolRequest],
    diagnostic: &mut dyn FnMut(&str),
) -> Result<Vec<Option<Symbol>>, String> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let key = TraceKey::read(path)?;
    if let Some(result) = CACHE.with(|cache| {
        cache
            .borrow()
            .as_ref()
            .filter(|(cached, _)| *cached == key)
            .and_then(|(_, trace)| trace.upgrade())
            .map(|trace| PreparedTrace(trace).symbolicate_with(path, requests, diagnostic))
    }) {
        return result;
    }
    symbols::symbolicate_trace(path, &Trace::open(path)?, requests, diagnostic)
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
    for &id in metadata.threads.keys() {
        if id != 0 {
            consumer.event(metadata.event(first_ns, 0, id, EventKind::Other))?;
        }
    }
    let mut current = HashMap::<u32, u64>::new();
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
                exiting_threads.insert(metadata.id(u32_at(p, 4)?, r.cpu, r.time));
            }
            (3, 2) => {
                if r.time < first.time {
                    continue;
                }
                let pid = u32_at(p, 8)?;
                exiting_processes.insert(pid);
                if !current
                    .values()
                    .any(|id| metadata.threads.get(id).is_some_and(|i| i.0 == pid))
                {
                    let mut event = metadata.event(
                        trace.ns(r.time)?,
                        r.cpu,
                        metadata.id(0, r.cpu, r.time),
                        EventKind::ProcessExit,
                    );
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
                let incoming_id = metadata.id(incoming, r.cpu, r.time);
                let outgoing_id = metadata.id(outgoing, r.cpu, r.time);
                if current.get(&r.cpu).is_some_and(|&id| id != outgoing_id) {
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
                        outgoing_id,
                        EventKind::Idle { entered: false },
                    ))?;
                }
                // The incoming thread's stack belongs to ITS previous switch
                // out, possibly on another CPU. Keep that exact opaque handle.
                let previous = closed.remove(&incoming_id);
                let result = consumer.event(metadata.event(
                    ns,
                    r.cpu,
                    outgoing_id,
                    EventKind::Switch {
                        incoming: incoming_id,
                        reason: run_end(p[14], p[12]),
                        handoff: false,
                    },
                ))?;
                if let Some(target) = result {
                    closed.insert(outgoing_id, target);
                }
                if let Some(target) = previous {
                    // ETW can supply a switch-out stack only once the thread
                    // resumes. Exiting threads never produce that later sample.
                    if metadata
                        .threads
                        .get(&incoming_id)
                        .is_some_and(|i| !matches!(i.0, 0 | 4))
                    {
                        consumer.stack_status(
                            incoming_id,
                            &[target],
                            StackStatus::Expected(StackKind::User),
                        );
                    }
                    pending
                        .entry((r.time, incoming_id))
                        .or_default()
                        .push(target);
                }
                current.insert(r.cpu, incoming_id);
                // ProcessStop precedes the final switch out of exit cleanup.
                // Keep that CPU interval before publishing the lifetime boundary.
                if let Some(&(pid, _, _)) = metadata.threads.get(&outgoing_id)
                    && exiting_processes.contains(&pid)
                    && !current
                        .values()
                        .any(|id| metadata.threads.get(id).is_some_and(|i| i.0 == pid))
                {
                    consumer.event(metadata.event(
                        ns,
                        r.cpu,
                        outgoing_id,
                        EventKind::ProcessExit,
                    ))?;
                    exiting_processes.remove(&pid);
                }
                if incoming == 0 {
                    consumer.event(metadata.event(
                        ns,
                        r.cpu,
                        incoming_id,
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
                    && metadata.id(stack, r.cpu, r.time) != running
                {
                    return Err("ETL ready stack owner disagrees with the running thread".into());
                }
                let id = observed
                    .map(|tid| metadata.id(tid, r.cpu, r.time))
                    .or(context);
                let interrupt = p[6] & 1 != 0;
                // 0x08 also occurs on direct thread handoffs (KiDirectSwitchThread),
                // including ALPC replies. It does not invalidate the recorded caller.
                let unknown_flags = p[6] & !0x0f != 0;
                let waker = id.filter(|&id| {
                    id != metadata.id(0, r.cpu, r.time) && !interrupt && !unknown_flags
                });
                let kind = EventKind::Wake {
                    wakee: metadata.id(wakee, r.cpu, r.time),
                    waker,
                    reason: if interrupt {
                        Some(WakeReason::InterruptContext)
                    } else if waker.is_some_and(|id| exiting_threads.contains(&id)) {
                        Some(WakeReason::ThreadExit)
                    } else {
                        unknown_flags.then_some(WakeReason::Other(u64::from(p[6])))
                    },
                };
                let target = consumer.event(metadata.event(
                    trace.ns(r.time)?,
                    r.cpu,
                    id.unwrap_or_else(|| metadata.id(0, r.cpu, r.time)),
                    kind,
                ))?;
                if let (Some(id), Some(target)) = (id, target) {
                    pending.entry((r.time, id)).or_default().push(target);
                }
                wakes += 1;
            }
            (24, 32) => {
                let origin = u64_at(p, 0)?;
                let tid = metadata.id(u32_at(p, 12)?, r.cpu, origin);
                let targets = pending.remove(&(origin, tid)).unwrap_or_default();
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
