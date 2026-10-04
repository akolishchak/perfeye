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
    use crate::event::{Event, EventConsumer, EventKind, StackKind, StackTiming};
    use crate::inventory::ThreadInfo;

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
        let mut accumulator = LatencyCollector::default();
        let first_graph = graph(0, 2, 20, vec![0x100, 0x101]);
        for base in [0, 100] {
            let graph = graph(base, 2, 20, vec![0x100, 0x101]);
            accumulator.add_graph(&graph);
            accumulator.add_graph(&graph);
        }
        let findings = accumulator.findings(3);
        assert_eq!(findings.len(), 1);
        assert_eq!((findings[0].count, findings[0].total), (2, 20));
        let mut single = LatencyCollector::default();
        single.add_graph(&first_graph);
        let finding = single.findings(1).remove(0);
        let details = latency_finding_details(&first_graph, &finding);
        let group = &details.patterns[0];
        assert_eq!(
            (group.count, group.total_span_ns, group.median_ns()),
            (1, 10, 10)
        );
        assert!(group.visits.iter().all(|segment| segment.ready.is_none()));
        let cpu = cpu_findings(&first_graph);
        assert_eq!(cpu.total_ns, 9);
        assert_eq!(cpu.threads.len(), 1);
    }

    #[test]
    fn processes_and_full_caller_stacks_define_separate_groups() {
        let mut accumulator = LatencyCollector::default();
        for (base, pid, stack) in [(0, 2, 0x101), (100, 2, 0x102), (200, 3, 0x101)] {
            accumulator.add_graph(&graph(base, pid, 20, vec![0x100, stack]));
        }
        let findings = accumulator.findings(3);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.count == 1));
    }

    #[test]
    fn p95_route_and_statistics_use_the_same_target_view() {
        let mut accumulator = LatencyCollector::default();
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
        let finding = accumulator.findings(3).remove(0);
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
        assert!(finding.route.contains(&(2, 21)));
    }
}

/// Completed calls grouped by full wake/block stacks and process identities.
/// Durations and timestamps are nanoseconds. The route and state measurements
/// describe the occurrence at the 95th percentile of accumulated path time.
pub struct LatencyFinding {
    pub(crate) key: PathKey,
    /// Target graph to use when reconstructing this finding's detailed evidence.
    pub target_pid: i32,
    /// Activation timestamp of the p95 occurrence.
    pub start: u64,
    /// Reply-wake timestamp of the p95 occurrence.
    pub end: u64,
    /// Internal identity of the p95 occurrence's starting thread.
    pub caller: u64,
    /// Internal identity of its first recipient, which need not be a worker thread.
    pub worker: u64,
    /// Full ordered `(process_id, internal_thread_id)` route of the p95 occurrence.
    pub route: Vec<(i32, u64)>,
    /// Distinct occurrences in the selected target view.
    pub count: usize,
    /// Summed CPU + READY + WAIT path time over those occurrences.
    pub total: u64,
    /// 95th percentile of accumulated path times, not reply timestamp minus activation.
    pub p95: u64,
    /// Median accumulated path time; averages the middle pair for an even count.
    pub median: u64,
    /// Longest accumulated path time in the group.
    pub worst: u64,
    /// CPU/READY/WAIT of the same p95 occurrence described by route, start and end.
    pub times: StateTimes,
}

#[derive(Default)]
/// Merge completed calls across target graphs without counting the same call twice.
pub struct LatencyCollector {
    groups: HashMap<PathKey, Vec<Sample>>,
}

impl LatencyCollector {
    /// Collect completed calls using full wake/block stacks and process identities.
    /// Calls missing a boundary stack are skipped; duplicate views are removed by [`Self::findings`].
    pub fn add_graph(&mut self, graph: &GraphBuilder) {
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

    /// Combine collectors from the same recording, deferring duplicate removal until ranking.
    pub fn merge(&mut self, other: Self) {
        for (key, samples) in other.groups {
            self.groups.entry(key).or_default().extend(samples);
        }
    }

    /// For each group, use the target graph with the greatest summed call time
    /// after removing duplicate occurrences. Return up to `limit` groups ranked
    /// by that total. Nested groups can overlap; totals across rows are not additive.
    pub fn findings(self, limit: usize) -> Vec<LatencyFinding> {
        let mut findings = Vec::new();
        for (key, mut samples) in self.groups {
            // Deduplicate exact call identities within each target view, then choose
            // the view with the greatest summed path time. Mixing views would let
            // the summary count calls that its selected detail graph cannot reproduce.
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
            // Choose one real occurrence for p95. Its route, state totals, and
            // timestamps must travel together; separate state percentiles would
            // describe different calls and could fail to add up to this latency.
            let p95 = ((samples.len() - 1) * 95).div_ceil(100);
            let route = std::mem::take(&mut samples[p95].route);
            let sample = &samples[p95];
            findings.push(LatencyFinding {
                key,
                target_pid: sample.target_pid,
                start: sample.start,
                end: sample.end,
                caller: sample.caller,
                worker: sample.worker,
                route,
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
