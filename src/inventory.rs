use std::collections::{HashMap, HashSet};

use crate::event::{
    Event, MACH_BLOCK, MACH_DISPATCH, MACH_MKRUNNABLE, PERF_STK_ERROR, PERF_STK_KHDR,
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
    pub switch_continuity_mismatches: u64,
    pub dispatch_target_mismatches: u64,
    pub prefix_switches: u64,
    pub threads: HashMap<u64, ThreadInfo>,
    cpu_work_by_thread: HashMap<u64, u64>,
    slices_by_thread: HashMap<u64, u64>,
    running_by_cpu: HashMap<u32, Running>,
    pending_dispatch_by_cpu: HashMap<u32, u64>,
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

        let event_id = event.event_id();
        match event_id {
            TRACE_LOST_EVENTS => self.loss_markers += 1,
            TRACE_RETROGRADE_EVENTS => self.retrograde_markers += 1,
            TRACE_PAST_EVENTS => self.past_event_markers += 1,
            PERF_STK_ERROR => self.stack_errors += 1,
            PERF_STK_KHDR => self.kernel_stack_headers += 1,
            PERF_STK_UHDR => self.user_stack_headers += 1,
            MACH_BLOCK => self.block_events += 1,
            MACH_MKRUNNABLE => {
                self.runnable_events += 1;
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
                return Ok(());
            }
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
            } else {
                self.prefix_switches += 1;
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
        }
        Ok(())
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
    }
}
