use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

use crate::event::{
    Event, EventConsumer, EventKind, RunEnd, StackKind, StackStatus, StackTiming, WakeReason,
};

#[derive(Clone, Debug, Default)]
pub struct ThreadInfo {
    pub process_id: i32,
    pub process_name: String,
}

#[derive(Clone, Debug)]
struct Running {
    thread_id: u64,
    start_ns: u64,
}

#[derive(Clone, Debug)]
pub struct RunSlice {
    pub thread_id: u64,
    pub cpu_id: u32,
    pub start_ns: u64,
    pub end_ns: u64,
    pub preempted: bool,
    pub blocked: bool,
    pub kernel_stack: Vec<u64>,
    pub user_stack: Vec<u64>,
    pub user_stack_timing: Option<StackTiming>,
}

#[derive(Clone, Debug)]
pub struct WakeRecord {
    pub timestamp_ns: u64,
    pub wakee_thread_id: u64,
    pub waker_thread_id: Option<u64>,
    pub stack_thread_id: u64,
    pub stack_process_id: i32,
    pub reason: Option<WakeReason>,
    pub(crate) kernel_stack: Option<usize>,
    pub(crate) user_stack: Option<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackTarget {
    Run(usize),
    Wake(usize),
}

#[derive(Clone, Copy, Debug)]
pub struct CpuInterval {
    pub cpu_id: u32,
    pub start_ns: u64,
    pub end_ns: u64,
}

#[derive(Clone, Debug)]
pub struct ProcessSummary {
    pub process_id: i32,
    pub process_name: String,
    pub cpu_ns: u64,
    pub run_slices: u64,
    pub threads: usize,
}

#[derive(Default)]
pub struct Inventory {
    pub raw_events: u64,
    pub first_timestamp_ns: Option<u64>,
    pub last_timestamp_ns: u64,
    pub timestamp_regressions: u64,
    pub loss_markers: u64,
    pub retrograde_markers: u64,
    pub past_event_markers: u64,
    pub stack_errors: u64,
    pub switch_events: u64,
    pub self_switch_events: u64,
    pub kernel_stack_headers: u64,
    pub user_stack_headers: u64,
    pub block_events: u64,
    pub runnable_events: u64,
    pub idle_events: u64,
    pub run_slices: Vec<RunSlice>,
    pub wakes: Vec<WakeRecord>,
    pub idle_intervals: Vec<CpuInterval>,
    pub switch_continuity_mismatches: u64,
    pub dispatch_target_mismatches: u64,
    pub prefix_switches: u64,
    pub threads: HashMap<u64, ThreadInfo>,
    pub thread_names: HashMap<u64, String>,
    native_thread_ids: HashMap<u64, u64>,
    cpu_work_by_thread: HashMap<u64, u64>,
    slices_by_thread: HashMap<u64, u64>,
    running_by_cpu: HashMap<u32, Running>,
    pending_dispatch_by_cpu: HashMap<u32, u64>,
    pending_blocks: HashSet<u64>,
    idle_by_cpu: HashMap<u32, u64>,
    wake_stacks: Vec<Vec<u64>>,
    wake_stack_ids: HashMap<u64, Vec<usize>>,
}

impl Inventory {
    pub fn native_thread_id(&self, thread_id: u64) -> u64 {
        self.native_thread_ids
            .get(&thread_id)
            .copied()
            .unwrap_or(thread_id)
    }

    fn intern_wake_stack(&mut self, frames: &[u64]) -> usize {
        let mut hasher = DefaultHasher::new();
        frames.hash(&mut hasher);
        let hash = hasher.finish();
        if let Some(stack) = self
            .wake_stack_ids
            .get(&hash)
            .into_iter()
            .flatten()
            .find(|&&stack| self.wake_stacks[stack] == frames)
        {
            return *stack;
        }
        let stack = self.wake_stacks.len();
        self.wake_stacks.push(frames.to_vec());
        self.wake_stack_ids.entry(hash).or_default().push(stack);
        stack
    }

    pub fn wake_stacks(&self, wake: usize) -> (&[u64], &[u64]) {
        let wake = &self.wakes[wake];
        let stack = |id: Option<usize>| id.map_or(&[][..], |id| self.wake_stacks[id].as_slice());
        (stack(wake.kernel_stack), stack(wake.user_stack))
    }

    /// Repeated blocking at the same stack does not by itself connect the
    /// work on either side of a different thread's wake.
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

    /// Clip measured CPU and idle intervals to a selected analysis window.
    /// Keep full-file metadata and integrity findings, including earlier loss.
    pub fn retain_from(&mut self, start_ns: u64) {
        self.first_timestamp_ns = Some(start_ns);
        self.cpu_work_by_thread.clear();
        self.slices_by_thread.clear();
        self.run_slices.retain_mut(|slice| {
            slice.start_ns = slice.start_ns.max(start_ns);
            if slice.start_ns >= slice.end_ns {
                return false;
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

    pub fn duration_ns(&self) -> u64 {
        self.first_timestamp_ns
            .map(|first| self.last_timestamp_ns.saturating_sub(first))
            .unwrap_or(0)
    }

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

impl EventConsumer for Inventory {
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
            if next_thread == event.thread_id {
                self.self_switch_events += 1;
                return Ok(None);
            }
            let mut stack_target = None;
            if let Some(running) = self.running_by_cpu.remove(&event.cpu_id) {
                if running.thread_id != event.thread_id {
                    self.switch_continuity_mismatches += 1;
                }
                let duration = event.timestamp_ns.saturating_sub(running.start_ns);
                *self
                    .cpu_work_by_thread
                    .entry(running.thread_id)
                    .or_default() += duration;
                *self.slices_by_thread.entry(running.thread_id).or_default() += 1;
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
                    kernel_stack: Vec::new(),
                    user_stack: Vec::new(),
                    user_stack_timing: None,
                });
                stack_target = Some(StackTarget::Run(slice));
            } else {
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
        let wake_stack = targets
            .iter()
            .any(|target| match target {
                StackTarget::Wake(wake) => {
                    kind == StackKind::Kernel || self.wakes[*wake].waker_thread_id.is_some()
                }
                StackTarget::Run(_) => false,
            })
            .then(|| self.intern_wake_stack(&frames));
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
                    self.wakes[wake].kernel_stack = wake_stack;
                    None
                }
                (StackTarget::Wake(wake), StackKind::User) => {
                    if self.wakes[wake].waker_thread_id.is_some() {
                        self.wakes[wake].user_stack = wake_stack;
                    }
                    None
                }
            };
            if let Some(destination) = destination {
                *destination = if index + 1 == targets.len() {
                    std::mem::take(&mut frames)
                } else {
                    frames.clone()
                };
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
        let mut inventory = Inventory::default();
        for e in [
            event(0, 20, EventKind::Lost),
            switch(10, 20, 10, 2),
            switch(20, 10, 20, 1),
            switch(30, 20, 10, 2),
            switch(40, 10, 20, 1),
        ] {
            inventory.event(e).unwrap();
        }
        inventory.idle_intervals = vec![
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
        inventory.idle_by_cpu.insert(2, 5);
        inventory.retain_from(25);
        assert_eq!(inventory.duration_ns(), 15);
        assert_eq!(inventory.loss_markers, 1);
        assert!(inventory.threads.contains_key(&10));
        let summaries = inventory.process_summaries();
        assert_eq!(
            summaries.iter().find(|p| p.process_id == 1).unwrap().cpu_ns,
            10
        );
        assert_eq!(
            summaries.iter().find(|p| p.process_id == 2).unwrap().cpu_ns,
            5
        );
        let idle = inventory.complete_idle_intervals();
        assert_eq!(idle.len(), 2);
        assert!(idle.iter().all(|s| s.start_ns == 25));
        assert_eq!(inventory.run_slices.len(), 2);
    }

    #[test]
    fn self_switch_does_not_split_cpu_work() {
        let mut inventory = Inventory::default();
        inventory.event(switch(10, 20, 10, 2)).unwrap();
        inventory.event(switch(15, 10, 10, 1)).unwrap();
        inventory.event(switch(20, 10, 20, 1)).unwrap();
        let process = inventory
            .process_summaries()
            .into_iter()
            .find(|process| process.process_id == 1)
            .unwrap();
        assert_eq!(process.cpu_ns, 10);
        assert_eq!(process.run_slices, 1);
        assert_eq!(inventory.self_switch_events, 1);
        assert_eq!(inventory.switch_continuity_mismatches, 0);
        assert_eq!(inventory.run_slices.len(), 1);
        assert_eq!(inventory.run_slices[0].thread_id, 10);
        assert_eq!(inventory.run_slices[0].cpu_id, 0);
        assert_eq!(inventory.run_slices[0].start_ns, 10);
        assert_eq!(inventory.run_slices[0].end_ns, 20);
        assert!(!inventory.run_slices[0].preempted);
    }

    #[test]
    fn reconstructs_cpu_idle_intervals() {
        let mut inventory = Inventory::default();
        let mut start = switch(100, 0, 0, 0);
        start.cpu_id = 3;
        start.kind = EventKind::Idle { entered: true };
        inventory.event(start).unwrap();

        let mut end = switch(140, 0, 0, 0);
        end.cpu_id = 3;
        end.kind = EventKind::Idle { entered: false };
        inventory.event(end).unwrap();

        assert_eq!(inventory.idle_events, 2);
        assert_eq!(inventory.idle_intervals.len(), 1);
        assert_eq!(inventory.idle_intervals[0].cpu_id, 3);
        assert_eq!(inventory.idle_intervals[0].start_ns, 100);
        assert_eq!(inventory.idle_intervals[0].end_ns, 140);
    }

    #[test]
    fn retains_wake_stacks_for_backward_context() {
        let mut inventory = Inventory::default();
        let target = inventory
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
        inventory.stack(
            &[target],
            StackKind::Kernel,
            vec![1, 2],
            StackTiming::AtEvent,
        );
        inventory.stack(
            &[target],
            StackKind::User,
            vec![3, 4],
            StackTiming::Deferred,
        );
        assert_eq!(inventory.wakes.len(), 1);
        assert_eq!(inventory.wake_stacks(0), (&[1, 2][..], &[3, 4][..]));
    }

    #[test]
    fn repeated_blocking_stacks_identify_wait_loop_iterations() {
        let mut inventory = Inventory::default();
        for (thread_id, end_ns, stack) in [
            (10, 10, vec![1, 2]),
            (10, 20, vec![1, 2]),
            (10, 30, vec![3, 4]),
            (11, 40, vec![1, 2]),
        ] {
            inventory.run_slices.push(RunSlice {
                thread_id,
                cpu_id: 0,
                start_ns: end_ns - 1,
                end_ns,
                preempted: false,
                blocked: true,
                kernel_stack: Vec::new(),
                user_stack: stack,
                user_stack_timing: Some(StackTiming::AtEvent),
            });
        }
        assert_eq!(
            inventory.recurring_waits(),
            HashSet::from([(10, 10), (10, 20)])
        );
    }
}
