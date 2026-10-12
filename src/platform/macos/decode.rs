//! Translate kdebug records and correlate kperf packets before analysis.
use std::collections::HashMap;

use super::raw::*;
use crate::event::{Event, EventConsumer, EventKind, RunEnd, StackKind, StackStatus, StackTiming};

#[derive(Clone, Copy)]
struct Trigger<T> {
    thread_id: u64,
    target: Option<T>,
}

struct Pending<T> {
    thread_id: u64,
    targets: Vec<T>,
    remaining: usize,
    frames: Vec<u64>,
    timing: StackTiming,
}

pub struct Decoder<T> {
    triggers: HashMap<u32, Trigger<T>>,
    last_switch: HashMap<u64, T>,
    deferred: HashMap<u64, Vec<T>>,
    packets: HashMap<(u32, StackKind), Pending<T>>,
}

impl<T: Copy + Eq> Default for Decoder<T> {
    fn default() -> Self {
        Self {
            triggers: HashMap::new(),
            last_switch: HashMap::new(),
            deferred: HashMap::new(),
            packets: HashMap::new(),
        }
    }
}

impl<T: Copy + Eq> Decoder<T> {
    pub fn record<C: EventConsumer<StackTarget = T>>(
        &mut self,
        mut raw: RawRecord,
        consumer: &mut C,
    ) -> Result<(), String> {
        let kind = match raw.event_id() {
            id if is_switch(id) => EventKind::Switch {
                incoming: raw.args[1],
                reason: if raw.args[0] & AST_PREEMPTION != 0 {
                    RunEnd::Preempted
                } else if raw.args[0] & AST_YIELD != 0 {
                    RunEnd::Yielded
                } else {
                    RunEnd::RunnableOther
                },
                handoff: id == MACH_STKHANDOFF,
            },
            MACH_MKRUNNABLE => EventKind::Wake {
                wakee: raw.args[0],
                waker: (raw.args[2] == THREAD_AWAKENED).then_some(raw.thread_id),
                reason: Some(raw.wake_reason()),
            },
            MACH_BLOCK => EventKind::Block,
            MACH_WAIT => EventKind::Wait,
            MACH_DISPATCH => EventKind::Dispatch,
            MACH_IDLE if raw.debug_id & 3 == DBG_FUNC_START => EventKind::Idle { entered: true },
            MACH_IDLE if raw.debug_id & 3 == DBG_FUNC_END => EventKind::Idle { entered: false },
            TRACE_LOST_EVENTS => EventKind::Lost,
            TRACE_RETROGRADE_EVENTS => EventKind::OutOfOrder,
            TRACE_PAST_EVENTS => EventKind::Past,
            PERF_STK_ERROR => EventKind::StackError,
            _ => EventKind::Other,
        };
        if let EventKind::Switch { incoming, .. } = kind
            && incoming != raw.thread_id
        {
            consumer.stack_status(incoming, &[], StackStatus::Expected(StackKind::User));
        }
        let target = consumer.event(Event {
            timestamp_ns: raw.timestamp_ns,
            thread_id: raw.thread_id,
            native_thread_id: raw.thread_id,
            cpu_id: raw.cpu_id,
            process_id: raw.process_id,
            process_name: std::mem::take(&mut raw.process_name),
            thread_name: std::mem::take(&mut raw.thread_name),
            kind,
        })?;
        match kind {
            EventKind::Switch { .. } | EventKind::Wake { .. } => {
                self.triggers.insert(
                    raw.cpu_id,
                    Trigger {
                        thread_id: raw.thread_id,
                        target,
                    },
                );
                if matches!(kind, EventKind::Switch { .. })
                    && let Some(target) = target
                {
                    self.last_switch.insert(raw.thread_id, target);
                }
            }
            EventKind::Lost => {
                // Never correlate across a gap in the recorded evidence.
                self.finish(consumer);
                self.triggers.clear();
                self.last_switch.clear();
                self.deferred.clear();
            }
            _ => {}
        }
        match raw.event_id() {
            PERF_SAMPLE if raw.finishes_kernel_user_sample() => {
                if raw.pends_user_stack() {
                    self.deferred.insert(raw.thread_id, Vec::new());
                }
                if let Some(target) = self
                    .triggers
                    .get(&raw.cpu_id)
                    .filter(|t| t.thread_id == raw.thread_id)
                    .and_then(|t| t.target)
                    && let Some(targets) = self.deferred.get_mut(&raw.thread_id)
                    && targets.last() != Some(&target)
                {
                    targets.push(target);
                }
            }
            PERF_STK_KHDR => self.header(&raw, StackKind::Kernel, consumer),
            PERF_STK_UHDR => self.header(&raw, StackKind::User, consumer),
            PERF_STK_KDATA => self.data(&raw, StackKind::Kernel, consumer),
            PERF_STK_UDATA => self.data(&raw, StackKind::User, consumer),
            _ => {}
        }
        Ok(())
    }

    fn header<C: EventConsumer<StackTarget = T>>(
        &mut self,
        raw: &RawRecord,
        kind: StackKind,
        consumer: &mut C,
    ) {
        let deferred = (kind == StackKind::User)
            .then(|| self.deferred.remove(&raw.thread_id))
            .flatten();
        let mut timing = if deferred.is_some() {
            StackTiming::Deferred
        } else {
            StackTiming::AtEvent
        };
        let mut orphan = false;
        let targets = deferred.unwrap_or_else(|| {
            let trigger = self
                .triggers
                .get(&raw.cpu_id)
                .filter(|t| t.thread_id == raw.thread_id);
            let target = match trigger {
                Some(trigger) => trigger.target,
                None if kind == StackKind::User => {
                    timing = StackTiming::Unknown;
                    self.last_switch.get(&raw.thread_id).copied()
                }
                None => None,
            };
            orphan = trigger.is_none() && target.is_none();
            target.into_iter().collect()
        });
        consumer.stack_status(raw.thread_id, &targets, StackStatus::Header(kind));
        if orphan {
            consumer.stack_status(raw.thread_id, &[], StackStatus::Orphan(kind));
        }
        if targets.is_empty() {
            return;
        }
        let remaining = usize::try_from(raw.args[1]).unwrap_or(usize::MAX);
        if remaining == 0 {
            consumer.stack(&targets, kind, Vec::new(), timing);
        } else {
            let packet = Pending {
                thread_id: raw.thread_id,
                targets,
                remaining,
                frames: Vec::with_capacity(remaining.min(256)),
                timing,
            };
            if let Some(previous) = self.packets.insert((raw.cpu_id, kind), packet) {
                consumer.stack_status(previous.thread_id, &previous.targets, StackStatus::Replaced);
            }
        }
    }

    fn data<C: EventConsumer<StackTarget = T>>(
        &mut self,
        raw: &RawRecord,
        kind: StackKind,
        consumer: &mut C,
    ) {
        let key = (raw.cpu_id, kind);
        let Some(pending) = self.packets.get_mut(&key) else {
            return;
        };
        let take = pending.remaining.min(raw.args.len());
        pending.frames.extend(
            raw.args[..take]
                .iter()
                .copied()
                .filter(|address| *address != 0),
        );
        pending.remaining -= take;
        if pending.remaining == 0 {
            let pending = self.packets.remove(&key).unwrap();
            consumer.stack(&pending.targets, kind, pending.frames, pending.timing);
        }
    }

    pub fn finish<C: EventConsumer<StackTarget = T>>(&mut self, consumer: &mut C) {
        for (_, pending) in self.packets.drain() {
            consumer.stack_status(pending.thread_id, &pending.targets, StackStatus::Incomplete);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{GraphBuilder, StateKind};
    use crate::trace_index::{ThreadInfo, TraceIndex};
    use std::ops::{Deref, DerefMut};

    struct Replay<C: EventConsumer> {
        inner: C,
        decoder: Decoder<C::StackTarget>,
    }
    impl<C: EventConsumer> Replay<C> {
        fn new(inner: C) -> Self {
            Self {
                inner,
                decoder: Decoder::default(),
            }
        }
        fn event(&mut self, raw: RawRecord) -> Result<(), String> {
            self.decoder.record(raw, &mut self.inner)
        }
    }
    impl<C: EventConsumer> Deref for Replay<C> {
        type Target = C;
        fn deref(&self) -> &C {
            &self.inner
        }
    }
    impl<C: EventConsumer> DerefMut for Replay<C> {
        fn deref_mut(&mut self) -> &mut C {
            &mut self.inner
        }
    }
    fn event(timestamp_ns: u64, thread_id: u64, debug_id: u32, arg1: u64) -> RawRecord {
        RawRecord {
            timestamp_ns,
            thread_id,
            debug_id,
            args: [arg1, 0, 0, 0],
            cpu_id: 0,
            process_id: if matches!(thread_id, 10 | 11) { 1 } else { 2 },
            process_name: String::new(),
            thread_name: String::new(),
        }
    }
    fn switch(time: u64, outgoing: u64, incoming: u64) -> RawRecord {
        let mut raw = event(time, outgoing, MACH_SCHED, 0);
        raw.args[1] = incoming;
        raw
    }
    fn trace_index_switch(time: u64, outgoing: u64, incoming: u64, pid: i32) -> RawRecord {
        let mut raw = switch(time, outgoing, incoming);
        raw.process_id = pid;
        raw.process_name = format!("p{pid}");
        raw
    }
    #[test]
    fn loss_discards_incomplete_packets_and_pending_owners() {
        let threads = HashMap::from([(
            10,
            ThreadInfo {
                process_id: 1,
                process_name: "target".into(),
            },
        )]);
        let mut graph = Replay::new(GraphBuilder::new(1, "target".into(), &threads));
        graph.event(switch(1, 20, 10)).unwrap();
        graph.event(switch(5, 10, 20)).unwrap();
        let mut request = event(6, 10, PERF_SAMPLE | DBG_FUNC_END, 0xc);
        request.args[1] = SAMPLE_META_UPEND;
        graph.event(request).unwrap();
        let mut header = event(7, 10, PERF_STK_KHDR, 0);
        header.args[1] = 8;
        graph.event(header).unwrap();
        graph.event(event(8, 10, PERF_STK_KDATA, 0xaaaa)).unwrap();
        graph.event(event(9, 10, TRACE_LOST_EVENTS, 0)).unwrap();
        graph.event(event(10, 10, PERF_STK_KDATA, 0xbbbb)).unwrap();
        let mut header = event(11, 10, PERF_STK_UHDR, 0);
        header.args[1] = 1;
        graph.event(header).unwrap();
        graph.event(event(12, 10, PERF_STK_UDATA, 0xcccc)).unwrap();
        let run = graph.complete_nodes(StateKind::Run).next().unwrap();
        assert!(run.user_stack.is_empty());
        assert!(run.kernel_stack.is_empty());
        assert_eq!(graph.integrity.loss_markers, 1);
        assert_eq!(graph.integrity.incomplete_stack_blocks, 1);
        assert!(graph.decoder.deferred.is_empty());
    }

    #[test]
    fn attaches_context_switch_stacks_to_target_runs() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "external".to_owned(),
                },
            ),
        ]);
        let mut graph = Replay::new(GraphBuilder::new(1, "target".to_owned(), &threads));

        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(event(20, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(21, 10, 20)).unwrap();
        let mut header = event(22, 10, PERF_STK_KHDR, 0);
        header.args[1] = 2;
        graph.event(header).unwrap();
        let mut data = event(23, 10, PERF_STK_KDATA, 0xaaaa);
        data.args[1] = 0xbbbb;
        graph.event(data).unwrap();

        graph.event(event(30, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(switch(32, 20, 10)).unwrap();
        let mut header = event(33, 10, PERF_STK_UHDR, 0);
        header.args[1] = 2;
        graph.event(header).unwrap();
        let mut data = event(34, 10, PERF_STK_UDATA, 0x1111);
        data.args[1] = 0x2222;
        graph.event(data).unwrap();
        graph.event(event(40, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(41, 10, 20)).unwrap();
        let mut header = event(42, 10, PERF_STK_KHDR, 0);
        header.args[1] = 1;
        graph.event(header).unwrap();
        graph.event(event(43, 10, PERF_STK_KDATA, 0xcccc)).unwrap();
        graph.finalize();

        let runs: Vec<_> = graph.complete_nodes(StateKind::Run).collect();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].kernel_stack, [0xaaaa, 0xbbbb]);
        assert_eq!(runs[0].user_stack, [0x1111, 0x2222]);
        assert_eq!(runs[1].kernel_stack, [0xcccc]);
        assert!(runs[1].user_stack.is_empty());
        assert_eq!(graph.client_roots, 2);
        assert!(graph.round_trips.is_empty());
        assert_eq!(graph.total_cpu_work_ns(), 18);
        assert_eq!(graph.integrity.stack_errors, 0);
    }

    #[test]
    fn attaches_wake_stack_to_the_wake_instead_of_the_previous_run() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "client".to_owned(),
                },
            ),
        ]);
        let mut graph = Replay::new(GraphBuilder::new(1, "target".to_owned(), &threads));
        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        let mut header = event(11, 20, PERF_STK_UHDR, 0);
        header.args[1] = 2;
        graph.event(header).unwrap();
        let mut data = event(12, 20, PERF_STK_UDATA, 0xaaaa);
        data.args[1] = 0xbbbb;
        graph.event(data).unwrap();

        assert_eq!(graph.wake_sites.len(), 1);
        assert_eq!(graph.wake_sites[0].user_stack, [0xaaaa, 0xbbbb]);
        assert!(graph.nodes[0].user_stack.is_empty());
    }

    #[test]
    fn deferred_user_stacks_cover_coalesced_requests_in_both_passes() {
        // Sampled boundaries before return to user space share one user context.
        // Migration and an unsampled wake must not steal that pending sample.
        for wake_requested in [false, true] {
            for resume_cpu in [0, 1] {
                let threads = HashMap::from([(
                    10,
                    ThreadInfo {
                        process_id: 1,
                        process_name: "target".into(),
                    },
                )]);
                let mut graph = Replay::new(GraphBuilder::new(1, "target".into(), &threads));
                let mut trace_index = Replay::new(TraceIndex::default());
                let sample_end = |time, requested| {
                    let mut e = event(time, 10, PERF_SAMPLE | DBG_FUNC_END, 0xc);
                    e.args[1] = if requested { SAMPLE_META_UPEND } else { 0 };
                    e
                };
                let header = |time| {
                    let mut e = event(time, 10, PERF_STK_UHDR, 0);
                    e.args[1] = 1;
                    e
                };
                for e in [
                    switch(1, 20, 10),
                    event(3, 10, MACH_MKRUNNABLE, 30),
                    sample_end(4, wake_requested),
                    event(5, 10, MACH_BLOCK, 0),
                    switch(6, 10, 20),
                    sample_end(7, !wake_requested),
                ]
                .into_iter()
                .chain(
                    [
                        switch(10, 20, 10),
                        event(11, 10, MACH_BLOCK, 0),
                        switch(12, 10, 20),
                        sample_end(13, false),
                        switch(16, 20, 10),
                        event(17, 10, MACH_MKRUNNABLE, 30),
                        sample_end(18, false),
                        event(19, 10, MACH_MKRUNNABLE, 30),
                        header(20),
                        event(21, 10, PERF_STK_UDATA, 0xaaaa),
                        event(22, 10, MACH_MKRUNNABLE, 30),
                        sample_end(23, true),
                        header(24),
                        event(25, 10, PERF_STK_UDATA, 0xbbbb),
                    ]
                    .into_iter()
                    .map(|mut e| {
                        e.cpu_id = resume_cpu;
                        e
                    }),
                ) {
                    trace_index.event(e.clone()).unwrap();
                    graph.event(e).unwrap();
                }
                let runs: Vec<_> = graph.complete_nodes(StateKind::Run).collect();
                assert_eq!(runs.len(), 2);
                assert!(runs.iter().all(|run| run.user_stack == [0xaaaa]));
                assert!(
                    runs.iter()
                        .all(|run| run.user_stack_timing == Some(StackTiming::Deferred))
                );
                assert!(
                    trace_index
                        .run_slices
                        .iter()
                        .filter(|slice| slice.thread_id == 10)
                        .all(|slice| slice.user_stack == [0xaaaa])
                );
                assert_eq!(
                    graph.wake_sites[0].user_stack,
                    if wake_requested { vec![0xaaaa] } else { vec![] }
                );
                assert_eq!(graph.wake_sites[1].user_stack, [0xaaaa]);
                assert!(graph.wake_sites[2].user_stack.is_empty());
                assert_eq!(graph.wake_sites[3].user_stack, [0xbbbb]);
                assert!(graph.decoder.deferred.is_empty());
                assert_eq!(runs[0].duration_ns(), Some(5));
                assert_eq!(runs[1].duration_ns(), Some(2));
                assert_eq!(
                    trace_index.run_slices[0].end_ns - trace_index.run_slices[0].start_ns,
                    5
                );
            }
        }
    }

    #[test]
    fn attaches_user_stack_to_the_completed_machine_wide_slice() {
        let mut trace_index = Replay::new(TraceIndex::default());
        trace_index
            .event(trace_index_switch(10, 20, 10, 2))
            .unwrap();
        trace_index
            .event(trace_index_switch(20, 10, 20, 1))
            .unwrap();

        let mut header = trace_index_switch(21, 10, 10, 1);
        header.debug_id = PERF_STK_UHDR;
        header.args = [0, 2, 0, 0];
        trace_index.event(header).unwrap();

        let mut data = trace_index_switch(22, 10, 10, 1);
        data.debug_id = PERF_STK_UDATA;
        data.args = [0xaaaa, 0xbbbb, 0, 0];
        trace_index.event(data).unwrap();

        assert_eq!(trace_index.run_slices[0].user_stack, [0xaaaa, 0xbbbb]);
    }

    #[test]
    fn wake_stack_is_not_attached_to_a_run_slice() {
        let mut trace_index = Replay::new(TraceIndex::default());
        trace_index
            .event(trace_index_switch(10, 20, 10, 2))
            .unwrap();
        let mut wake = trace_index_switch(15, 10, 30, 1);
        wake.debug_id = MACH_MKRUNNABLE;
        trace_index.event(wake).unwrap();
        let mut header = trace_index_switch(16, 10, 0, 1);
        header.debug_id = PERF_STK_UHDR;
        header.args[1] = 1;
        trace_index.event(header).unwrap();
        let mut data = trace_index_switch(17, 10, 0, 1);
        data.debug_id = PERF_STK_UDATA;
        data.args[0] = 0xaaaa;
        trace_index.event(data).unwrap();
        trace_index
            .event(trace_index_switch(20, 10, 20, 1))
            .unwrap();
        let mut header = trace_index_switch(21, 10, 0, 1);
        header.debug_id = PERF_STK_UHDR;
        header.args[1] = 1;
        trace_index.event(header).unwrap();
        let mut data = trace_index_switch(22, 10, 0, 1);
        data.debug_id = PERF_STK_UDATA;
        data.args[0] = 0xbbbb;
        trace_index.event(data).unwrap();

        assert_eq!(trace_index.run_slices[0].user_stack, [0xbbbb]);
    }
}
