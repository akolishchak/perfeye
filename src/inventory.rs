use std::collections::{HashMap, HashSet};

use crate::event::{
    AST_PREEMPTION, DBG_FUNC_END, DBG_FUNC_START, Event, MACH_BLOCK, MACH_DISPATCH, MACH_IDLE,
    MACH_MKRUNNABLE, PERF_SAMPLE, PERF_STK_ERROR, PERF_STK_KDATA, PERF_STK_KHDR, PERF_STK_UDATA,
    PERF_STK_UHDR, TRACE_LOST_EVENTS, TRACE_PAST_EVENTS, TRACE_RETROGRADE_EVENTS, is_switch,
};
use crate::reader::EventConsumer;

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
    pub kernel_stack: Vec<u64>,
    pub user_stack: Vec<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct CpuInterval {
    pub cpu_id: u32,
    pub start_ns: u64,
    pub end_ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum StackKind {
    Kernel,
    User,
}

struct PendingStack {
    slices: Vec<usize>,
    remaining: usize,
    frames: Vec<u64>,
}

#[derive(Clone, Copy)]
enum StackSource {
    Switch(usize),
    Wake,
    Ignore,
}

#[derive(Clone, Copy)]
struct StackTrigger {
    thread_id: u64,
    source: StackSource,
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
    pub idle_intervals: Vec<CpuInterval>,
    pub switch_continuity_mismatches: u64,
    pub dispatch_target_mismatches: u64,
    pub prefix_switches: u64,
    pub threads: HashMap<u64, ThreadInfo>,
    pub thread_names: HashMap<u64, String>,
    cpu_work_by_thread: HashMap<u64, u64>,
    slices_by_thread: HashMap<u64, u64>,
    running_by_cpu: HashMap<u32, Running>,
    pending_dispatch_by_cpu: HashMap<u32, u64>,
    pending_blocks: HashSet<u64>,
    last_closed_slice_by_thread: HashMap<u64, usize>,
    stack_trigger_by_cpu: HashMap<u32, StackTrigger>,
    deferred_user_stacks: HashMap<u64, Vec<usize>>,
    pending_stacks: HashMap<(u32, StackKind), PendingStack>,
    idle_by_cpu: HashMap<u32, u64>,
}

impl Inventory {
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
        summaries.sort_by_key(|process| std::cmp::Reverse(process.cpu_ns));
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
    fn event(&mut self, event: Event) -> Result<(), String> {
        self.raw_events += 1;
        self.first_timestamp_ns.get_or_insert(event.timestamp_ns);
        if event.timestamp_ns < self.last_timestamp_ns {
            self.timestamp_regressions += 1;
        }
        self.last_timestamp_ns = self.last_timestamp_ns.max(event.timestamp_ns);

        if event.process_id >= 0 {
            let info = self.threads.entry(event.thread_id).or_default();
            info.process_id = event.process_id;
            if !event.process_name.is_empty() {
                info.process_name = event.process_name.clone();
            }
        }
        if !event.thread_name.is_empty() {
            self.thread_names
                .insert(event.thread_id, event.thread_name.clone());
        }

        let event_id = event.event_id();
        match event_id {
            TRACE_LOST_EVENTS => {
                self.loss_markers += 1;
                self.deferred_user_stacks.clear();
            }
            TRACE_RETROGRADE_EVENTS => self.retrograde_markers += 1,
            TRACE_PAST_EVENTS => self.past_event_markers += 1,
            PERF_STK_ERROR => self.stack_errors += 1,
            PERF_SAMPLE if event.finishes_kernel_user_sample() => {
                let source = self
                    .stack_trigger_by_cpu
                    .get(&event.cpu_id)
                    .filter(|trigger| trigger.thread_id == event.thread_id)
                    .map_or(StackSource::Ignore, |trigger| trigger.source);
                if event.pends_user_stack() {
                    self.deferred_user_stacks
                        .insert(event.thread_id, Vec::new());
                }
                if let StackSource::Switch(slice) = source
                    && let Some(slices) = self.deferred_user_stacks.get_mut(&event.thread_id)
                    && slices.last() != Some(&slice)
                {
                    slices.push(slice);
                }
            }
            PERF_STK_KHDR => {
                self.kernel_stack_headers += 1;
                self.start_stack(&event, StackKind::Kernel);
            }
            PERF_STK_UHDR => {
                self.user_stack_headers += 1;
                self.start_stack(&event, StackKind::User);
            }
            PERF_STK_KDATA => self.add_stack_data(&event, StackKind::Kernel),
            PERF_STK_UDATA => self.add_stack_data(&event, StackKind::User),
            MACH_BLOCK => {
                self.block_events += 1;
                self.pending_blocks.insert(event.thread_id);
            }
            MACH_MKRUNNABLE => {
                self.runnable_events += 1;
                self.stack_trigger_by_cpu.insert(
                    event.cpu_id,
                    StackTrigger {
                        thread_id: event.thread_id,
                        source: StackSource::Wake,
                    },
                );
            }
            MACH_IDLE => {
                self.idle_events += 1;
                match event.debug_id & 3 {
                    DBG_FUNC_START => {
                        self.idle_by_cpu.insert(event.cpu_id, event.timestamp_ns);
                    }
                    DBG_FUNC_END => {
                        if let Some(start_ns) = self.idle_by_cpu.remove(&event.cpu_id) {
                            self.idle_intervals.push(CpuInterval {
                                cpu_id: event.cpu_id,
                                start_ns,
                                end_ns: event.timestamp_ns,
                            });
                        }
                    }
                    _ => {}
                }
            }
            MACH_DISPATCH => {
                if let Some(expected) = self.pending_dispatch_by_cpu.remove(&event.cpu_id)
                    && expected != event.thread_id
                {
                    self.dispatch_target_mismatches += 1;
                }
            }
            _ => {}
        }

        if is_switch(event_id) {
            self.switch_events += 1;
            let next_thread = event.args[1];
            if next_thread == event.thread_id {
                self.self_switch_events += 1;
                self.stack_trigger_by_cpu.insert(
                    event.cpu_id,
                    StackTrigger {
                        thread_id: event.thread_id,
                        source: StackSource::Ignore,
                    },
                );
                return Ok(());
            }
            let mut stack_source = StackSource::Ignore;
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
                let blocked = self.pending_blocks.remove(&running.thread_id);
                let slice = self.run_slices.len();
                self.run_slices.push(RunSlice {
                    thread_id: running.thread_id,
                    cpu_id: event.cpu_id,
                    start_ns: running.start_ns,
                    end_ns: event.timestamp_ns,
                    preempted: running.thread_id == event.thread_id
                        && !blocked
                        && event.args[0] & AST_PREEMPTION != 0,
                    kernel_stack: Vec::new(),
                    user_stack: Vec::new(),
                });
                self.last_closed_slice_by_thread
                    .insert(running.thread_id, slice);
                stack_source = StackSource::Switch(slice);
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
            self.stack_trigger_by_cpu.insert(
                event.cpu_id,
                StackTrigger {
                    thread_id: event.thread_id,
                    source: stack_source,
                },
            );
        }
        Ok(())
    }
}

impl Inventory {
    fn start_stack(&mut self, event: &Event, kind: StackKind) {
        let deferred = (kind == StackKind::User)
            .then(|| self.deferred_user_stacks.remove(&event.thread_id))
            .flatten();
        let slices = deferred.unwrap_or_else(|| {
            let matching_trigger = self
                .stack_trigger_by_cpu
                .get(&event.cpu_id)
                .filter(|trigger| trigger.thread_id == event.thread_id)
                .map(|trigger| trigger.source);
            match matching_trigger {
                Some(StackSource::Switch(slice)) => Some(slice),
                Some(StackSource::Wake | StackSource::Ignore) => None,
                None if kind == StackKind::User => self
                    .last_closed_slice_by_thread
                    .get(&event.thread_id)
                    .copied(),
                None => None,
            }
            .into_iter()
            .collect()
        });
        if slices.is_empty() {
            return;
        }
        let remaining = usize::try_from(event.args[1]).unwrap_or(usize::MAX);
        if remaining == 0 {
            self.assign_stack(slices, kind, Vec::new());
        } else {
            self.pending_stacks.insert(
                (event.cpu_id, kind),
                PendingStack {
                    slices,
                    remaining,
                    frames: Vec::with_capacity(remaining.min(256)),
                },
            );
        }
    }

    fn add_stack_data(&mut self, event: &Event, kind: StackKind) {
        let key = (event.cpu_id, kind);
        let Some(mut pending) = self.pending_stacks.remove(&key) else {
            return;
        };
        let take = pending.remaining.min(event.args.len());
        pending.frames.extend(
            event.args[..take]
                .iter()
                .copied()
                .filter(|address| *address != 0),
        );
        pending.remaining -= take;
        if pending.remaining == 0 {
            self.assign_stack(pending.slices, kind, pending.frames);
        } else {
            self.pending_stacks.insert(key, pending);
        }
    }

    fn assign_stack(&mut self, slices: Vec<usize>, kind: StackKind, frames: Vec<u64>) {
        let mut frames = frames;
        let count = slices.len();
        for (index, slice) in slices.into_iter().enumerate() {
            let destination = match kind {
                StackKind::Kernel => &mut self.run_slices[slice].kernel_stack,
                StackKind::User => &mut self.run_slices[slice].user_stack,
            };
            *destination = if index + 1 == count {
                std::mem::take(&mut frames)
            } else {
                frames.clone()
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::MACH_SCHED;

    fn switch(timestamp_ns: u64, outgoing: u64, incoming: u64, pid: i32) -> Event {
        Event {
            timestamp_ns,
            args: [0, incoming, 0, 0],
            thread_id: outgoing,
            debug_id: MACH_SCHED,
            cpu_id: 0,
            process_id: pid,
            process_name: format!("p{pid}"),
            thread_name: String::new(),
        }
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
    fn attaches_user_stack_to_the_completed_machine_wide_slice() {
        let mut inventory = Inventory::default();
        inventory.event(switch(10, 20, 10, 2)).unwrap();
        inventory.event(switch(20, 10, 20, 1)).unwrap();

        let mut header = switch(21, 10, 10, 1);
        header.debug_id = PERF_STK_UHDR;
        header.args = [0, 2, 0, 0];
        inventory.event(header).unwrap();

        let mut data = switch(22, 10, 10, 1);
        data.debug_id = PERF_STK_UDATA;
        data.args = [0xaaaa, 0xbbbb, 0, 0];
        inventory.event(data).unwrap();

        assert_eq!(inventory.run_slices[0].user_stack, [0xaaaa, 0xbbbb]);
    }

    #[test]
    fn wake_stack_is_not_attached_to_a_run_slice() {
        let mut inventory = Inventory::default();
        inventory.event(switch(10, 20, 10, 2)).unwrap();
        let mut wake = switch(15, 10, 30, 1);
        wake.debug_id = MACH_MKRUNNABLE;
        inventory.event(wake).unwrap();
        let mut header = switch(16, 10, 0, 1);
        header.debug_id = PERF_STK_UHDR;
        header.args[1] = 1;
        inventory.event(header).unwrap();
        let mut data = switch(17, 10, 0, 1);
        data.debug_id = PERF_STK_UDATA;
        data.args[0] = 0xaaaa;
        inventory.event(data).unwrap();
        inventory.event(switch(20, 10, 20, 1)).unwrap();
        let mut header = switch(21, 10, 0, 1);
        header.debug_id = PERF_STK_UHDR;
        header.args[1] = 1;
        inventory.event(header).unwrap();
        let mut data = switch(22, 10, 0, 1);
        data.debug_id = PERF_STK_UDATA;
        data.args[0] = 0xbbbb;
        inventory.event(data).unwrap();

        assert_eq!(inventory.run_slices[0].user_stack, [0xbbbb]);
    }

    #[test]
    fn reconstructs_cpu_idle_intervals() {
        let mut inventory = Inventory::default();
        let mut start = switch(100, 0, 0, 0);
        start.cpu_id = 3;
        start.debug_id = MACH_IDLE | DBG_FUNC_START;
        inventory.event(start).unwrap();

        let mut end = switch(140, 0, 0, 0);
        end.cpu_id = 3;
        end.debug_id = MACH_IDLE | DBG_FUNC_END;
        inventory.event(end).unwrap();

        assert_eq!(inventory.idle_events, 2);
        assert_eq!(inventory.idle_intervals.len(), 1);
        assert_eq!(inventory.idle_intervals[0].cpu_id, 3);
        assert_eq!(inventory.idle_intervals[0].start_ns, 100);
        assert_eq!(inventory.idle_intervals[0].end_ns, 140);
    }
}
