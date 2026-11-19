//! Trace-wide thread metadata, measured CPU intervals, and wake events.
//!
//! Thread keys identify individual lifetimes; [`TraceIndex::native_thread_id`]
//! gives the OS ID for display. Interval bounds are nanoseconds on the trace's
//! clock. Stack addresses are leaf-first observations, not CPU-time attribution.

use std::collections::{HashMap, HashSet};

use crate::event::{
    Event, EventConsumer, EventKind, RunEnd, StackKind, StackStatus, StackTiming, WakeReason,
};

#[derive(Clone, Debug, Default)]
/// Process identity recorded for a thread.
pub struct ThreadInfo {
    /// OS process ID.
    pub process_id: i32,
    /// Recorded process name; empty if unavailable.
    pub process_name: String,
}

#[derive(Clone, Debug)]
struct Running {
    thread_id: u64,
    start_ns: u64,
}

#[derive(Clone, Debug)]
/// CPU execution between an observed switch-in and switch-out.
/// Stacks describe the switch-out, not every instruction executed in the interval.
pub struct RunSlice {
    /// Internal thread identity.
    pub thread_id: u64,
    /// Logical CPU used by the thread.
    pub cpu_id: u32,
    /// Inclusive start timestamp.
    pub start_ns: u64,
    /// Exclusive end timestamp.
    pub end_ns: u64,
    /// The matching outgoing thread was involuntarily displaced while runnable.
    pub preempted: bool,
    /// The thread could not run again until it was woken.
    pub blocked: bool,
    /// Raw kernel addresses at switch-out; empty if not captured.
    pub kernel_stack: crate::stack::StackFrames,
    /// Raw user addresses associated with switch-out; empty if not captured.
    pub user_stack: crate::stack::StackFrames,
    /// Capture timing of the user stack, when available.
    pub user_stack_timing: Option<StackTiming>,
}

#[derive(Clone, Debug)]
/// A recorded wake and its stack context. Use [`TraceIndex::wake_stacks`] for frames.
pub struct WakeRecord {
    /// Timestamp at which the recipient was made runnable.
    pub timestamp_ns: u64,
    /// Internal identity of the recipient.
    pub wakee_thread_id: u64,
    /// Internal identity of the thread causing the wake, if known.
    pub waker_thread_id: Option<u64>,
    /// Thread context used to interpret captured addresses; may not be the waker.
    pub stack_thread_id: u64,
    /// Process owning the captured stack context.
    pub stack_process_id: i32,
    /// Recorded wake reason, if available.
    pub reason: Option<WakeReason>,
    pub(crate) kernel_stack: Option<crate::stack::StackFrames>,
    pub(crate) user_stack: Option<crate::stack::StackFrames>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Destination for a stack capture delivered to a [`TraceIndex`].
pub enum StackTarget {
    /// Index into [`TraceIndex::run_slices`].
    Run(usize),
    /// Index into [`TraceIndex::wakes`].
    Wake(usize),
}

#[derive(Clone, Copy, Debug)]
/// A half-open interval on one logical CPU, with bounds in nanoseconds.
pub struct CpuInterval {
    /// Logical CPU index.
    pub cpu_id: u32,
    /// Inclusive start timestamp.
    pub start_ns: u64,
    /// Exclusive end timestamp.
    pub end_ns: u64,
}

#[derive(Clone, Debug)]
/// Process CPU totals from complete recorded execution intervals.
pub struct ProcessSummary {
    /// OS process ID.
    pub process_id: i32,
    /// Recorded name, or `<unknown>` if unavailable.
    pub process_name: String,
    /// CPU nanoseconds summed across threads and CPUs, not elapsed wall time.
    pub cpu_ns: u64,
    /// Number of complete execution intervals measured.
    pub run_slices: u64,
    /// Number of distinct thread lifetimes with measured CPU time.
    pub threads: usize,
}

#[derive(Default)]
/// Collects trace-wide measurements by implementing [`EventConsumer`].
/// Incomplete CPU intervals are excluded; quality counters retain full-file coverage
/// even when [`Self::retain_from`] selects a smaller analysis window.
pub struct TraceIndex {
    /// Number of normalized events received.
    pub raw_events: u64,
    /// First event timestamp, or the selected window's start after clipping.
    pub first_timestamp_ns: Option<u64>,
    /// Greatest recorded event timestamp; zero for an empty trace.
    pub last_timestamp_ns: u64,
    /// Events with timestamps earlier than the greatest timestamp already received.
    pub timestamp_regressions: u64,
    /// Lost-event markers.
    pub loss_markers: u64,
    /// Reader-reported out-of-order markers.
    pub retrograde_markers: u64,
    /// Reader-reported out-of-range time markers.
    pub past_event_markers: u64,
    /// Stack-capture error markers.
    pub stack_errors: u64,
    /// All context-switch records, including self-switches.
    pub switch_events: u64,
    /// First and last context-switch timestamps in the full trace, including self-switches.
    /// These bounds do not establish that every CPU or event was captured between them.
    pub switch_range_ns: Option<(u64, u64)>,
    /// Switch records naming the same outgoing and incoming thread.
    pub self_switch_events: u64,
    /// Recorded kernel-stack headers.
    pub kernel_stack_headers: u64,
    /// Recorded user-stack headers.
    pub user_stack_headers: u64,
    /// Explicit pre-switch blocking announcements.
    pub block_events: u64,
    /// Recorded wake events.
    pub runnable_events: u64,
    /// CPU idle-entry and idle-exit records.
    pub idle_events: u64,
    /// Complete CPU intervals, appended in switch-out order.
    pub run_slices: Vec<RunSlice>,
    /// Wake records in event order.
    pub wakes: Vec<WakeRecord>,
    /// Idle intervals with both entry and exit recorded.
    pub idle_intervals: Vec<CpuInterval>,
    /// Switch-outs whose outgoing thread differs from the CPU's tracked thread.
    pub switch_continuity_mismatches: u64,
    /// Dispatch records inconsistent with the preceding switch-in.
    pub dispatch_target_mismatches: u64,
    /// Switch-outs lacking a recorded switch-in, so CPU duration is unknown.
    pub prefix_switches: u64,
    /// Internal thread identity to recorded process metadata.
    pub threads: HashMap<u64, ThreadInfo>,
    /// Recorded thread names, indexed by internal thread identity.
    pub thread_names: HashMap<u64, String>,
    native_thread_ids: HashMap<u64, u64>,
    // Switch-outs whose switch-in was before the selected window.
    pub(crate) clipped_runs: HashSet<(u32, u64, u64)>,
    cpu_work_by_thread: HashMap<u64, u64>,
    slices_by_thread: HashMap<u64, u64>,
    running_by_cpu: HashMap<u32, Running>,
    pending_dispatch_by_cpu: HashMap<u32, u64>,
    pending_blocks: HashSet<u64>,
    idle_by_cpu: HashMap<u32, u64>,
    pub(crate) stacks: std::sync::Arc<crate::stack::StackPool>,
}

impl TraceIndex {
    /// Return the OS thread ID for display, or `thread_id` if no remapping was recorded.
    /// Reused OS IDs can correspond to several distinct internal identities.
    pub fn native_thread_id(&self, thread_id: u64) -> u64 {
        self.native_thread_ids
            .get(&thread_id)
            .copied()
            .unwrap_or(thread_id)
    }

    /// Return the kernel and user frames for an index into [`Self::wakes`].
    /// Missing captures are empty slices; an invalid index panics.
    pub fn wake_stacks(&self, wake: usize) -> (&[u64], &[u64]) {
        let wake = &self.wakes[wake];
        (
            wake.kernel_stack
                .as_ref()
                .map_or(&[][..], |stack| stack.as_slice()),
            wake.user_stack
                .as_ref()
                .map_or(&[][..], |stack| stack.as_slice()),
        )
    }

    /// Return `(thread_id, wait_start_ns)` for repeated blocking at the same full stack.
    /// Matches are within one thread; user frames are preferred, otherwise kernel frames.
    /// The graph uses these sites to recognize waits that may separate independent jobs.
    pub fn recurring_waits(&self) -> HashSet<(u64, u64)> {
        fn stack(slice: &RunSlice) -> (bool, &[u64]) {
            if slice.user_stack.is_empty() {
                (false, slice.kernel_stack.as_slice())
            } else {
                (true, slice.user_stack.as_slice())
            }
        }
        let mut counts = HashMap::new();
        for slice in self.run_slices.iter().filter(|slice| slice.blocked) {
            let (user, frames) = stack(slice);
            if !frames.is_empty() {
                *counts
                    .entry((slice.thread_id, user, frames))
                    .or_insert(0_u32) += 1;
            }
        }
        self.run_slices
            .iter()
            .filter(|slice| slice.blocked)
            .filter(|slice| {
                let (user, frames) = stack(slice);
                !frames.is_empty()
                    && counts
                        .get(&(slice.thread_id, user, frames))
                        .is_some_and(|&count| count > 1)
            })
            .map(|slice| (slice.thread_id, slice.end_ns))
            .collect()
    }

    /// Keep wakes and measured intervals at or after the absolute timestamp `start_ns`.
    /// Intervals crossing the start are clipped rather than discarded.
    /// Keep full-file metadata and integrity findings, including earlier loss.
    pub fn retain_from(&mut self, start_ns: u64) {
        self.first_timestamp_ns = Some(start_ns);
        self.cpu_work_by_thread.clear();
        self.slices_by_thread.clear();
        self.clipped_runs.retain(|&(_, _, end)| end > start_ns);
        self.run_slices.retain_mut(|slice| {
            if slice.start_ns.max(start_ns) >= slice.end_ns {
                return false;
            }
            if slice.start_ns < start_ns {
                self.clipped_runs
                    .insert((slice.cpu_id, slice.thread_id, slice.end_ns));
                slice.start_ns = start_ns;
            }
            *self.cpu_work_by_thread.entry(slice.thread_id).or_default() +=
                slice.end_ns - slice.start_ns;
            *self.slices_by_thread.entry(slice.thread_id).or_default() += 1;
            true
        });
        self.wakes.retain(|wake| wake.timestamp_ns >= start_ns);
        self.idle_intervals.retain_mut(|interval| {
            interval.start_ns = interval.start_ns.max(start_ns);
            interval.start_ns < interval.end_ns
        });
        for start in self.idle_by_cpu.values_mut() {
            *start = (*start).max(start_ns);
        }
    }

    /// Processes with measured CPU, sorted by decreasing CPU time, then increasing PID.
    pub fn process_summaries(&self) -> Vec<ProcessSummary> {
        #[derive(Default)]
        struct Aggregate {
            name: String,
            cpu_ns: u64,
            run_slices: u64,
            threads: HashSet<u64>,
        }

        let mut by_pid: HashMap<i32, Aggregate> = HashMap::new();
        for (&thread_id, &cpu_ns) in &self.cpu_work_by_thread {
            let info = self.threads.get(&thread_id).cloned().unwrap_or_default();
            let aggregate = by_pid.entry(info.process_id).or_default();
            if !info.process_name.is_empty() {
                aggregate.name = info.process_name;
            }
            aggregate.cpu_ns = aggregate.cpu_ns.saturating_add(cpu_ns);
            aggregate.run_slices = aggregate
                .run_slices
                .saturating_add(self.slices_by_thread.get(&thread_id).copied().unwrap_or(0));
            aggregate.threads.insert(thread_id);
        }

        let mut summaries: Vec<_> = by_pid
            .into_iter()
            .map(|(process_id, aggregate)| ProcessSummary {
                process_id,
                process_name: if aggregate.name.is_empty() {
                    "<unknown>".to_owned()
                } else {
                    aggregate.name
                },
                cpu_ns: aggregate.cpu_ns,
                run_slices: aggregate.run_slices,
                threads: aggregate.threads.len(),
            })
            .collect();
        summaries.sort_by_key(|process| (std::cmp::Reverse(process.cpu_ns), process.process_id));
        summaries
    }

    /// Time from the first retained timestamp to the last event; zero when empty.
    pub fn duration_ns(&self) -> u64 {
        self.first_timestamp_ns
            .map(|first| self.last_timestamp_ns.saturating_sub(first))
            .unwrap_or(0)
    }

    /// Return idle intervals in timestamp order, ending still-open intervals at the
    /// last event. That final bound is the trace's end, not a recorded idle exit.
    pub fn complete_idle_intervals(&self) -> Vec<CpuInterval> {
        let mut intervals = self.idle_intervals.clone();
        intervals.extend(
            self.idle_by_cpu
                .iter()
                .map(|(&cpu_id, &start_ns)| CpuInterval {
                    cpu_id,
                    start_ns,
                    end_ns: self.last_timestamp_ns,
                }),
        );
        intervals
            .sort_unstable_by_key(|interval| (interval.start_ns, interval.end_ns, interval.cpu_id));
        intervals
    }
}

impl EventConsumer for TraceIndex {
    type StackTarget = StackTarget;

    fn event(&mut self, event: Event) -> Result<Option<StackTarget>, String> {
        self.raw_events += 1;
        if event.native_thread_id != event.thread_id {
            self.native_thread_ids
                .insert(event.thread_id, event.native_thread_id);
        }
        self.first_timestamp_ns.get_or_insert(event.timestamp_ns);
        if event.timestamp_ns < self.last_timestamp_ns {
            self.timestamp_regressions += 1;
        }
        self.last_timestamp_ns = self.last_timestamp_ns.max(event.timestamp_ns);

        // Process lifetime records need not have a thread execution context.
        if event.process_id >= 0 && event.kind != EventKind::ProcessExit {
            let info = self.threads.entry(event.thread_id).or_default();
            info.process_id = event.process_id;
            if !event.process_name.is_empty() {
                info.process_name = event.process_name.clone();
            }
        }
        if !event.thread_name.is_empty() && event.kind != EventKind::ProcessExit {
            self.thread_names
                .insert(event.thread_id, event.thread_name.clone());
        }

        match event.kind {
            EventKind::Lost => self.loss_markers += 1,
            EventKind::OutOfOrder => self.retrograde_markers += 1,
            EventKind::Past => self.past_event_markers += 1,
            EventKind::StackError => self.stack_errors += 1,
            EventKind::Block => {
                self.block_events += 1;
                self.pending_blocks.insert(event.thread_id);
            }
            EventKind::Wake {
                wakee,
                waker,
                reason,
            } => {
                self.runnable_events += 1;
                let wake = self.wakes.len();
                self.wakes.push(WakeRecord {
                    timestamp_ns: event.timestamp_ns,
                    wakee_thread_id: wakee,
                    waker_thread_id: waker,
                    stack_thread_id: event.thread_id,
                    stack_process_id: event.process_id,
                    reason,
                    kernel_stack: None,
                    user_stack: None,
                });
                return Ok(Some(StackTarget::Wake(wake)));
            }
            EventKind::Idle { entered } => {
                self.idle_events += 1;
                if entered {
                    self.idle_by_cpu.insert(event.cpu_id, event.timestamp_ns);
                } else if let Some(start_ns) = self.idle_by_cpu.remove(&event.cpu_id) {
                    self.idle_intervals.push(CpuInterval {
                        cpu_id: event.cpu_id,
                        start_ns,
                        end_ns: event.timestamp_ns,
                    });
                }
            }
            EventKind::Dispatch => {
                if let Some(expected) = self.pending_dispatch_by_cpu.remove(&event.cpu_id)
                    && expected != event.thread_id
                {
                    self.dispatch_target_mismatches += 1;
                }
            }
            _ => {}
        }

        if let EventKind::Switch {
            incoming: next_thread,
            reason,
            ..
        } = event.kind
        {
            self.switch_events += 1;
            self.switch_range_ns = Some(
                self.switch_range_ns
                    .map_or((event.timestamp_ns, event.timestamp_ns), |(first, last)| {
                        (first.min(event.timestamp_ns), last.max(event.timestamp_ns))
                    }),
            );
            if next_thread == event.thread_id {
                self.self_switch_events += 1;
                return Ok(None);
            }
            let mut stack_target = None;
            if let Some(running) = self.running_by_cpu.remove(&event.cpu_id) {
                // The prior switch-in determines whose CPU interval we can measure.
                // An inconsistent outgoing ID is recorded as a separate quality issue.
                if running.thread_id != event.thread_id {
                    self.switch_continuity_mismatches += 1;
                }
                let duration = event.timestamp_ns.saturating_sub(running.start_ns);
                *self
                    .cpu_work_by_thread
                    .entry(running.thread_id)
                    .or_default() += duration;
                *self.slices_by_thread.entry(running.thread_id).or_default() += 1;
                // A reader may announce blocking before the switch. Consume that
                // announcement here so it cannot affect a later execution interval.
                let announced_block = self.pending_blocks.remove(&running.thread_id);
                let blocked = announced_block || reason == RunEnd::Blocked;
                let slice = self.run_slices.len();
                self.run_slices.push(RunSlice {
                    thread_id: running.thread_id,
                    cpu_id: event.cpu_id,
                    start_ns: running.start_ns,
                    end_ns: event.timestamp_ns,
                    preempted: running.thread_id == event.thread_id
                        && !blocked
                        && reason == RunEnd::Preempted,
                    blocked,
                    kernel_stack: Default::default(),
                    user_stack: Default::default(),
                    user_stack_timing: None,
                });
                stack_target = Some(StackTarget::Run(slice));
            } else {
                // No switch-in was recorded on this CPU, so this duration is unknown.
                // The incoming thread below gives the next interval a known start.
                self.prefix_switches += 1;
                self.pending_blocks.remove(&event.thread_id);
            }

            self.running_by_cpu.insert(
                event.cpu_id,
                Running {
                    thread_id: next_thread,
                    start_ns: event.timestamp_ns,
                },
            );
            self.pending_dispatch_by_cpu
                .insert(event.cpu_id, next_thread);
            return Ok(stack_target);
        }
        Ok(None)
    }
    fn stack(
        &mut self,
        targets: &[StackTarget],
        kind: StackKind,
        mut frames: Vec<u64>,
        timing: StackTiming,
    ) {
        // With no identified waking thread, user frames belong to the interrupted
        // context, not the code causing the wake. Retain only its kernel capture.
        let wake_stack = targets
            .iter()
            .any(|target| match target {
                StackTarget::Wake(wake) => {
                    kind == StackKind::Kernel || self.wakes[*wake].waker_thread_id.is_some()
                }
                StackTarget::Run(_) => false,
            })
            .then(|| {
                std::sync::Arc::get_mut(&mut self.stacks)
                    .expect("trace index is still being built")
                    .intern(frames.clone())
            });
        for (index, &target) in targets.iter().enumerate() {
            let destination = match (target, kind) {
                (StackTarget::Run(slice), StackKind::Kernel) => {
                    Some(&mut self.run_slices[slice].kernel_stack)
                }
                (StackTarget::Run(slice), StackKind::User) => {
                    self.run_slices[slice].user_stack_timing = Some(timing);
                    Some(&mut self.run_slices[slice].user_stack)
                }
                (StackTarget::Wake(wake), StackKind::Kernel) => {
                    self.wakes[wake].kernel_stack = wake_stack.clone();
                    None
                }
                (StackTarget::Wake(wake), StackKind::User) => {
                    if self.wakes[wake].waker_thread_id.is_some() {
                        self.wakes[wake].user_stack = wake_stack.clone();
                    }
                    None
                }
            };
            if let Some(destination) = destination {
                let capture = if index + 1 == targets.len() {
                    std::mem::take(&mut frames)
                } else {
                    frames.clone()
                };
                *destination = std::sync::Arc::get_mut(&mut self.stacks)
                    .expect("trace index is still being built")
                    .intern(capture);
            }
        }
    }

    fn stack_status(&mut self, _thread_id: u64, _targets: &[StackTarget], status: StackStatus) {
        match status {
            StackStatus::Header(StackKind::Kernel) => self.kernel_stack_headers += 1,
            StackStatus::Header(StackKind::User) => self.user_stack_headers += 1,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::test_events::event;
    fn switch(timestamp_ns: u64, outgoing: u64, incoming: u64, pid: i32) -> Event {
        let mut event = event(
            timestamp_ns,
            outgoing,
            EventKind::Switch {
                incoming,
                reason: RunEnd::RunnableOther,
                handoff: false,
            },
        );
        event.process_id = pid;
        event.process_name = format!("p{pid}");
        event
    }

    #[test]
    fn window_clips_cpu_and_idle_without_dropping_metadata_or_loss() {
        let mut trace_index = TraceIndex::default();
        for e in [
            event(0, 20, EventKind::Lost),
            switch(10, 20, 10, 2),
            switch(20, 10, 20, 1),
            switch(30, 20, 10, 2),
            switch(40, 10, 20, 1),
        ] {
            trace_index.event(e).unwrap();
        }
        trace_index.idle_intervals = vec![
            CpuInterval {
                cpu_id: 1,
                start_ns: 0,
                end_ns: 10,
            },
            CpuInterval {
                cpu_id: 1,
                start_ns: 12,
                end_ns: 35,
            },
        ];
        trace_index.idle_by_cpu.insert(2, 5);
        trace_index.retain_from(25);
        assert_eq!(trace_index.duration_ns(), 15);
        assert_eq!(trace_index.loss_markers, 1);
        assert!(trace_index.threads.contains_key(&10));
        let summaries = trace_index.process_summaries();
        assert_eq!(
            summaries.iter().find(|p| p.process_id == 1).unwrap().cpu_ns,
            10
        );
        assert_eq!(
            summaries.iter().find(|p| p.process_id == 2).unwrap().cpu_ns,
            5
        );
        let idle = trace_index.complete_idle_intervals();
        assert_eq!(idle.len(), 2);
        assert!(idle.iter().all(|s| s.start_ns == 25));
        assert_eq!(trace_index.run_slices.len(), 2);
    }

    #[test]
    fn self_switch_does_not_split_cpu_work() {
        let mut trace_index = TraceIndex::default();
        trace_index.event(switch(10, 20, 10, 2)).unwrap();
        trace_index.event(switch(15, 10, 10, 1)).unwrap();
        trace_index.event(switch(20, 10, 20, 1)).unwrap();
        let process = trace_index
            .process_summaries()
            .into_iter()
            .find(|process| process.process_id == 1)
            .unwrap();
        assert_eq!(process.cpu_ns, 10);
        assert_eq!(process.run_slices, 1);
        assert_eq!(trace_index.self_switch_events, 1);
        assert_eq!(trace_index.switch_continuity_mismatches, 0);
        assert_eq!(trace_index.run_slices.len(), 1);
        assert_eq!(trace_index.run_slices[0].thread_id, 10);
        assert_eq!(trace_index.run_slices[0].cpu_id, 0);
        assert_eq!(trace_index.run_slices[0].start_ns, 10);
        assert_eq!(trace_index.run_slices[0].end_ns, 20);
        assert!(!trace_index.run_slices[0].preempted);
    }

    #[test]
    fn switch_bounds_include_self_switches_and_exclude_metadata_tail() {
        let mut index = TraceIndex::default();
        for e in [
            event(0, 20, EventKind::Other),
            switch(10, 20, 10, 2),
            switch(20, 10, 20, 1),
            switch(30, 20, 20, 2),
            event(100, 20, EventKind::Other),
        ] {
            index.event(e).unwrap();
        }
        assert_eq!(index.switch_range_ns, Some((10, 30)));
        assert_eq!(index.duration_ns(), 100);
        index.retain_from(25);
        assert_eq!(index.switch_range_ns, Some((10, 30)));
        assert_eq!(index.duration_ns(), 75);
    }

    #[test]
    fn reconstructs_cpu_idle_intervals() {
        let mut trace_index = TraceIndex::default();
        let mut start = switch(100, 0, 0, 0);
        start.cpu_id = 3;
        start.kind = EventKind::Idle { entered: true };
        trace_index.event(start).unwrap();

        let mut end = switch(140, 0, 0, 0);
        end.cpu_id = 3;
        end.kind = EventKind::Idle { entered: false };
        trace_index.event(end).unwrap();

        assert_eq!(trace_index.idle_events, 2);
        assert_eq!(trace_index.idle_intervals.len(), 1);
        assert_eq!(trace_index.idle_intervals[0].cpu_id, 3);
        assert_eq!(trace_index.idle_intervals[0].start_ns, 100);
        assert_eq!(trace_index.idle_intervals[0].end_ns, 140);
    }

    #[test]
    fn retains_wake_stacks_for_backward_context() {
        let mut trace_index = TraceIndex::default();
        let target = trace_index
            .event(event(
                100,
                20,
                EventKind::Wake {
                    wakee: 10,
                    waker: Some(20),
                    reason: Some(crate::event::WakeReason::Awakened),
                },
            ))
            .unwrap()
            .unwrap();
        trace_index.stack(
            &[target],
            StackKind::Kernel,
            vec![1, 2],
            StackTiming::AtEvent,
        );
        trace_index.stack(
            &[target],
            StackKind::User,
            vec![3, 4],
            StackTiming::Deferred,
        );
        assert_eq!(trace_index.wakes.len(), 1);
        assert_eq!(trace_index.wake_stacks(0), (&[1, 2][..], &[3, 4][..]));
    }

    #[test]
    fn repeated_blocking_stacks_identify_wait_loop_iterations() {
        let mut trace_index = TraceIndex::default();
        for (thread_id, end_ns, stack) in [
            (10, 10, vec![1, 2]),
            (10, 20, vec![1, 2]),
            (10, 30, vec![3, 4]),
            (11, 40, vec![1, 2]),
        ] {
            trace_index.run_slices.push(RunSlice {
                thread_id,
                cpu_id: 0,
                start_ns: end_ns - 1,
                end_ns,
                preempted: false,
                blocked: true,
                kernel_stack: Default::default(),
                user_stack: stack.into(),
                user_stack_timing: Some(StackTiming::AtEvent),
            });
        }
        assert_eq!(
            trace_index.recurring_waits(),
            HashSet::from([(10, 10), (10, 20)])
        );
    }
}
