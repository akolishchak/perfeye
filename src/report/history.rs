use super::*;

#[derive(Default)]
pub(super) struct WakeSequence {
    pub(super) steps: Vec<WakeSequenceStep>,
}

pub(super) struct WakeSequenceStep {
    pub(super) thread_id: u64,
    pub(super) process_id: i32,
    pub(super) cpu_ns: u64,
    pub(super) ready_ns: u64,
    pub(super) incoming_wake: Option<WakeSequenceLink>,
}

pub(super) struct WakeSequenceLink {
    timestamp_ns: u64,
    pub(super) waker_thread_id: Option<u64>,
    pub(super) thread_id: u64,
    pub(super) process_id: i32,
    pub(super) kernel_stack: Vec<u64>,
    pub(super) user_stack: Vec<u64>,
}

struct HistoryIndex {
    runs: HashMap<u64, Vec<usize>>,
    wakes: HashMap<u64, Vec<usize>>,
}

impl HistoryIndex {
    fn new(inventory: &Inventory) -> Self {
        let mut index = Self {
            runs: HashMap::new(),
            wakes: HashMap::new(),
        };
        for (slice, run) in inventory.run_slices.iter().enumerate() {
            index.runs.entry(run.thread_id).or_default().push(slice);
        }
        for (wake, record) in inventory.wakes.iter().enumerate() {
            index
                .wakes
                .entry(record.wakee_thread_id)
                .or_default()
                .push(wake);
        }
        index
    }

    fn trace(
        &self,
        inventory: &Inventory,
        thread_id: u64,
        from_ns: u64,
        until_ns: u64,
    ) -> WakeSequence {
        let mut sequence = WakeSequence::default();
        let mut thread = thread_id;
        let mut until = until_ns;
        let mut seen = HashSet::new();
        for _ in 0..6 {
            let Some(runs) = self.runs.get(&thread) else {
                break;
            };
            let Some(mut position) = runs
                .partition_point(|&slice| inventory.run_slices[slice].start_ns <= until)
                .checked_sub(1)
            else {
                break;
            };
            let current = &inventory.run_slices[runs[position]];
            if current.end_ns < until || !seen.insert((thread, until)) {
                break;
            }
            let process_id = inventory
                .threads
                .get(&thread)
                .map_or(-1, |info| info.process_id);
            let mut step = WakeSequenceStep {
                thread_id: thread,
                process_id,
                cpu_ns: until.saturating_sub(current.start_ns.max(from_ns)),
                ready_ns: 0,
                incoming_wake: None,
            };
            while position > 0 && inventory.run_slices[runs[position]].start_ns > from_ns {
                let run = &inventory.run_slices[runs[position]];
                let previous_index = runs[position - 1];
                let previous = &inventory.run_slices[previous_index];
                step.cpu_ns = step.cpu_ns.saturating_add(
                    previous
                        .end_ns
                        .saturating_sub(previous.start_ns.max(from_ns)),
                );
                if previous.blocked {
                    let wake = self.wakes.get(&thread).and_then(|wakes| {
                        wakes
                            .partition_point(|&wake| {
                                inventory.wakes[wake].timestamp_ns <= run.start_ns
                            })
                            .checked_sub(1)
                            .map(|position| wakes[position])
                            .filter(|&wake| {
                                inventory.wakes[wake].timestamp_ns >= previous.end_ns.max(from_ns)
                            })
                    });
                    if let Some(wake) = wake {
                        let timestamp = inventory.wakes[wake].timestamp_ns;
                        step.ready_ns = run.start_ns.saturating_sub(timestamp);
                        let record = &inventory.wakes[wake];
                        let (kernel_stack, user_stack) = inventory.wake_stacks(wake);
                        step.incoming_wake = Some(WakeSequenceLink {
                            timestamp_ns: timestamp,
                            waker_thread_id: record.waker_thread_id,
                            thread_id: record.stack_thread_id,
                            process_id: record.stack_process_id,
                            kernel_stack: kernel_stack.to_vec(),
                            user_stack: user_stack.to_vec(),
                        });
                    }
                    break;
                }
                step.ready_ns = step
                    .ready_ns
                    .saturating_add(run.start_ns.saturating_sub(previous.end_ns));
                position -= 1;
            }
            let next = step
                .incoming_wake
                .as_ref()
                .and_then(|wake| wake.waker_thread_id.map(|waker| (waker, wake.timestamp_ns)));
            sequence.steps.push(step);
            let Some((waker, timestamp)) = next else {
                break;
            };
            thread = waker;
            until = timestamp;
        }
        sequence.steps.reverse();
        sequence
    }
}

pub(super) fn wake_sequences(
    inventory: &Inventory,
    graph: &GraphBuilder,
    latency: &LatencyCandidates,
    selected_patterns: &[usize],
) -> HashMap<usize, WakeSequence> {
    let mut waits = Vec::new();
    for &pattern in selected_patterns {
        for visit in diagnosed_visits(&latency.patterns[pattern]) {
            for (_, contributor) in
                material_contributors(&latency.patterns[pattern].visits[visit], StateKind::Wait)
            {
                let Some(site) = contributor.wake_site else {
                    continue;
                };
                let wait = contributor.representative_node;
                let wake = &graph.wake_sites[site];
                let end_ns = graph.nodes[wait].end_ns.unwrap_or(0);
                let already_tracked = graph.nodes.iter().any(|node| {
                    node.thread_id == wake.thread_id
                        && node.kind == StateKind::Run
                        && node.start_ns <= end_ns
                        && node.end_ns.is_some_and(|end| end >= end_ns)
                });
                if wake.has_waker && !already_tracked {
                    waits.push((wait, wake.thread_id));
                }
            }
        }
    }
    if waits.is_empty() {
        return HashMap::new();
    }
    let index = HistoryIndex::new(inventory);
    waits
        .into_iter()
        .filter_map(|(wait, waker)| {
            let node = &graph.nodes[wait];
            let sequence = index.trace(
                inventory,
                waker,
                node.start_ns,
                node.end_ns.unwrap_or(node.start_ns),
            );
            (!sequence.steps.is_empty()).then_some((wait, sequence))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{RunSlice, ThreadInfo, WakeRecord};

    fn run(thread_id: u64, start_ns: u64, end_ns: u64, blocked: bool) -> RunSlice {
        RunSlice {
            thread_id,
            cpu_id: 0,
            start_ns,
            end_ns,
            preempted: false,
            blocked,
            kernel_stack: Vec::new(),
            user_stack: blocked.then_some(vec![1]).unwrap_or_default(),
            user_stack_timing: None,
        }
    }

    #[test]
    fn traces_work_before_an_unconnected_waker() {
        let mut inventory = Inventory::default();
        inventory.threads.insert(
            20,
            ThreadInfo {
                process_id: 2,
                process_name: "service".into(),
            },
        );
        inventory.threads.insert(
            30,
            ThreadInfo {
                process_id: 3,
                process_name: "dependency".into(),
            },
        );
        inventory.run_slices = vec![
            run(20, 100, 110, true),
            run(30, 150, 170, false),
            run(20, 170, 200, false),
        ];
        inventory.wakes.push(WakeRecord {
            timestamp_ns: 160,
            wakee_thread_id: 20,
            waker_thread_id: Some(30),
            stack_thread_id: 30,
            stack_process_id: 3,
            kernel_stack: None,
            user_stack: None,
        });

        let sequence = HistoryIndex::new(&inventory).trace(&inventory, 20, 100, 190);
        assert_eq!(sequence.steps.len(), 2);
        assert_eq!(sequence.steps[0].thread_id, 30);
        assert_eq!(sequence.steps[0].cpu_ns, 10);
        assert_eq!(
            (sequence.steps[1].cpu_ns, sequence.steps[1].ready_ns),
            (30, 10)
        );
        assert_eq!(
            sequence.steps[1].incoming_wake.as_ref().unwrap().thread_id,
            30
        );
    }
}
