use super::*;

struct Sample {
    start: u64,
    end: u64,
    caller: u64,
    worker: u64,
    target_pid: i32,
    route: Vec<(i32, u64)>,
    times: StateTimes,
}

#[cfg(test)]
mod tests {
    use super::*;
    use perfscan::event::{Event, EventConsumer, EventKind, StackKind, StackTiming};
    use perfscan::inventory::ThreadInfo;

    fn graph(base: u64, pid: i32, caller: u64, wake_stack: Vec<u64>) -> GraphBuilder {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".into(),
                },
            ),
            (
                caller,
                ThreadInfo {
                    process_id: pid,
                    process_name: "caller".into(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        for (time, tid, kind, stack) in [
            (
                10,
                caller,
                EventKind::Wake {
                    wakee: 10,
                    waker: Some(caller),
                    reason: None,
                },
                wake_stack,
            ),
            (
                12,
                caller,
                EventKind::Switch {
                    incoming: 10,
                    reason: RunEnd::Blocked,
                    handoff: false,
                },
                vec![0x200],
            ),
            (
                20,
                10,
                EventKind::Wake {
                    wakee: caller,
                    waker: Some(10),
                    reason: None,
                },
                vec![0x300],
            ),
            (
                21,
                10,
                EventKind::Switch {
                    incoming: caller,
                    reason: RunEnd::Blocked,
                    handoff: false,
                },
                vec![0x400],
            ),
        ] {
            if let Some(handle) = graph
                .event(Event {
                    timestamp_ns: base + time,
                    thread_id: tid,
                    native_thread_id: tid,
                    cpu_id: 0,
                    process_id: if tid == 10 { 1 } else { pid },
                    process_name: String::new(),
                    thread_name: String::new(),
                    kind,
                })
                .unwrap()
            {
                graph.stack(&[handle], StackKind::User, stack, StackTiming::AtEvent);
            }
        }
        graph.finalize();
        graph
    }

    #[test]
    fn same_recorded_call_is_counted_once_and_separate_calls_are_retained() {
        let mut accumulator = SubpathAccumulator::default();
        for base in [0, 100] {
            let graph = graph(base, 2, 20, vec![0x100, 0x101]);
            accumulator.add_graph(&graph);
            accumulator.add_graph(&graph);
        }
        let findings = accumulator.findings(&Inventory::default(), 3);
        assert_eq!(findings.len(), 1);
        assert_eq!((findings[0].count, findings[0].total), (2, 20));
    }

    #[test]
    fn processes_and_full_caller_stacks_define_separate_groups() {
        let mut accumulator = SubpathAccumulator::default();
        for (base, pid, stack) in [(0, 2, 0x101), (100, 2, 0x102), (200, 3, 0x101)] {
            accumulator.add_graph(&graph(base, pid, 20, vec![0x100, stack]));
        }
        let findings = accumulator.findings(&Inventory::default(), 3);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.count == 1));
    }

    #[test]
    fn p95_route_and_statistics_use_the_same_target_view() {
        let mut accumulator = SubpathAccumulator::default();
        accumulator.add_graph(&graph(0, 2, 20, vec![0x100, 0x101]));
        accumulator.add_graph(&graph(100, 2, 21, vec![0x100, 0x101]));
        let samples = accumulator.groups.values_mut().next().unwrap();
        samples[1].times.run_ns += 20;
        samples.push(Sample {
            start: 210,
            end: 240,
            caller: 22,
            worker: 10,
            target_pid: 3,
            route: vec![(2, 22), (1, 10), (2, 22)],
            times: StateTimes {
                run_ns: 30,
                ..StateTimes::default()
            },
        });
        let finding = accumulator.findings(&Inventory::default(), 3).remove(0);
        assert_eq!(
            (
                finding.target_pid,
                finding.count,
                finding.total,
                finding.p95
            ),
            (1, 2, 40, 30)
        );
        assert_eq!(finding.caller, 21);
        assert!(finding.route.contains("2/21"));
    }
}

pub(crate) struct Finding {
    pub(super) key: PathKey,
    pub(crate) target_pid: i32,
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) caller: u64,
    pub(super) worker: u64,
    pub(super) route: String,
    pub(super) count: usize,
    pub(super) total: u64,
    pub(super) p95: u64,
    pub(super) median: u64,
    pub(super) worst: u64,
    pub(super) times: StateTimes,
}

#[derive(Default)]
pub(crate) struct SubpathAccumulator {
    groups: HashMap<PathKey, Vec<Sample>>,
}

impl SubpathAccumulator {
    pub(crate) fn add_graph(&mut self, graph: &GraphBuilder) {
        let links = graph_links(graph);
        for trip in graph.completed_call_paths() {
            let path = graph.critical_path(trip);
            let boundaries = path_boundaries(
                graph,
                &links,
                &path,
                trip.activation_wake_site,
                Some(trip.completion_wake_site),
            );
            let Some(key) = path_key(graph, trip.client_process_id, true, &boundaries) else {
                continue;
            };
            let mut times = StateTimes::default();
            for segment in &path {
                times.add(graph.nodes[segment.node].kind, segment.duration_ns());
            }
            self.groups.entry(key).or_default().push(Sample {
                start: trip.start_ns,
                end: trip.response_wake_ns,
                caller: trip.client_thread_id,
                worker: graph.wake_sites[trip.activation_wake_site].wakee_thread_id,
                target_pid: graph.target_pid,
                route: boundary_thread_path(graph, &boundaries),
                times,
            });
        }
    }

    pub(crate) fn merge(&mut self, other: Self) {
        for (key, samples) in other.groups {
            self.groups.entry(key).or_default().extend(samples);
        }
    }

    pub(crate) fn findings(self, inventory: &Inventory, limit: usize) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (key, mut samples) in self.groups {
            // Target graphs are different views of the recording. Keep the
            // fullest view of this group so its summary and detail use exactly
            // the same observations. Distinct overlapping calls remain separate.
            samples.sort_by_key(|sample| {
                (
                    sample.target_pid,
                    sample.caller,
                    sample.worker,
                    sample.start,
                    sample.end,
                    std::cmp::Reverse(sample.times.total_ns()),
                )
            });
            samples.dedup_by_key(|sample| {
                (
                    sample.target_pid,
                    sample.caller,
                    sample.worker,
                    sample.start,
                    sample.end,
                )
            });
            let mut totals = HashMap::<i32, u64>::new();
            for sample in &samples {
                *totals.entry(sample.target_pid).or_default() += sample.times.total_ns();
            }
            let target = totals
                .into_iter()
                .max_by_key(|&(pid, time)| (time, std::cmp::Reverse(pid)))
                .unwrap()
                .0;
            samples.retain(|sample| sample.target_pid == target);
            samples.sort_by_key(|sample| {
                (
                    sample.times.total_ns(),
                    sample.start,
                    sample.caller,
                    sample.worker,
                )
            });
            let sample = &samples[((samples.len() - 1) * 95).div_ceil(100)];
            findings.push(Finding {
                key,
                target_pid: sample.target_pid,
                start: sample.start,
                end: sample.end,
                caller: sample.caller,
                worker: sample.worker,
                route: sample
                    .route
                    .iter()
                    .map(|&(pid, tid)| {
                        format!(
                            "{}({pid}/{})",
                            inventory
                                .threads
                                .get(&tid)
                                .map_or("<unknown>", |info| info.process_name.as_str()),
                            inventory.native_thread_id(tid),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" → "),
                count: samples.len(),
                total: samples.iter().map(|sample| sample.times.total_ns()).sum(),
                p95: sample.times.total_ns(),
                median: if samples.len() % 2 == 0 {
                    let a = samples[samples.len() / 2 - 1].times.total_ns();
                    let b = samples[samples.len() / 2].times.total_ns();
                    a + (b - a) / 2
                } else {
                    samples[samples.len() / 2].times.total_ns()
                },
                worst: samples.last().unwrap().times.total_ns(),
                times: sample.times,
            });
        }
        findings.sort_by_key(|finding| (std::cmp::Reverse(finding.total), finding.target_pid));
        findings.truncate(limit);
        findings
    }
}
