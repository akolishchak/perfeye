use super::*;

#[derive(Clone, Hash, Eq, PartialEq)]
struct Token {
    process: String,
    process_role: usize,
    thread_role: usize,
}

#[derive(Clone, Copy)]
struct WaitEnd {
    waker: Option<u64>,
    leading: bool,
}

struct Visit {
    pid: i32,
    tid: u64,
    start: u64,
    end: u64,
    first_wake: Option<usize>,
    times: StateTimes,
    leading_wait: u64,
    waits: Vec<WaitEnd>,
}

#[derive(Clone)]
struct Sample {
    start: u64,
    end: u64,
    first_tid: u64,
    last_tid: u64,
    times: StateTimes,
}

struct Group {
    samples: Vec<Sample>,
    example: Vec<(i32, u64)>,
}

pub(crate) struct Finding {
    pub(super) route: String,
    pub(super) count: usize,
    pub(super) total: u64,
    pub(super) p95: u64,
    pub(super) times: StateTimes,
}

fn has_stack(site: &crate::graph::WakeSite) -> bool {
    !site.user_stack.is_empty() || !site.kernel_stack.is_empty()
}

fn visits(graph: &GraphBuilder, path: &[PathSegment]) -> Vec<Visit> {
    let mut visits = Vec::<Visit>::new();
    let mut pending = HashMap::<u64, (usize, usize)>::new();
    for segment in path {
        let node = &graph.nodes[segment.node];
        if visits.last().is_none_or(|last| last.tid != node.thread_id) {
            visits.push(Visit {
                pid: node.process_id,
                tid: node.thread_id,
                start: segment.start_ns,
                end: segment.end_ns,
                first_wake: None,
                times: StateTimes::default(),
                leading_wait: 0,
                waits: Vec::new(),
            });
        }
        let index = visits.len() - 1;
        let visit = &mut visits[index];
        visit.end = segment.end_ns;
        visit.times.add(node.kind, segment.duration_ns());
        if node.kind == StateKind::Wait {
            if visit.first_wake.is_none() {
                visit.leading_wait += segment.duration_ns();
            }
            let position = visit.waits.len();
            visit.waits.push(WaitEnd {
                waker: None,
                leading: visit.first_wake.is_none(),
            });
            pending.insert(node.thread_id, (index, position));
        } else if node.kind == StateKind::Ready {
            let wake = graph.thread_wake_site_for_ready(node.id);
            visit.first_wake.get_or_insert(wake.unwrap_or(usize::MAX));
            if let Some((index, position)) = pending.remove(&node.thread_id) {
                visits[index].waits[position].waker = wake
                    .filter(|&site| has_stack(&graph.wake_sites[site]))
                    .map(|site| graph.wake_sites[site].thread_id);
            }
        }
    }
    visits
}

fn collect(
    graph: &GraphBuilder,
    path: &[PathSegment],
    caller: Option<(i32, u64, u64, u64, usize, usize)>,
    groups: &mut HashMap<Vec<Token>, Group>,
) {
    let mut visits = visits(graph, path);
    if let Some((pid, tid, start, end, activation, completion)) = caller {
        visits.insert(
            0,
            Visit {
                pid,
                tid,
                start,
                end: start,
                first_wake: Some(activation),
                times: StateTimes::default(),
                leading_wait: 0,
                waits: Vec::new(),
            },
        );
        visits.push(Visit {
            pid,
            tid,
            start: end,
            end,
            first_wake: Some(completion),
            times: StateTimes::default(),
            leading_wait: 0,
            waits: Vec::new(),
        });
    }
    for start in 0..visits.len() {
        let first = &visits[start];
        if first
            .first_wake
            .is_none_or(|site| site == usize::MAX || !has_stack(&graph.wake_sites[site]))
        {
            continue;
        }
        let mut processes = HashMap::new();
        let mut threads = HashMap::new();
        let mut key = Vec::new();
        let mut times = StateTimes::default();
        for end in start..visits.len() {
            let visit = &visits[end];
            if visit.waits.iter().any(|wait| {
                !(end == start && wait.leading)
                    && wait.waker.is_none_or(|waker| {
                        !visits[start..end].iter().any(|prior| prior.tid == waker)
                    })
            }) {
                break;
            }
            let process_role = processes.len();
            let thread_role = threads.len();
            key.push(Token {
                process: graph.process_name(visit.pid).to_owned(),
                process_role: *processes.entry(visit.pid).or_insert(process_role),
                thread_role: *threads.entry(visit.tid).or_insert(thread_role),
            });
            times.run_ns += visit.times.run_ns;
            times.ready_ns += visit.times.ready_ns;
            times.wait_ns += visit.times.wait_ns;
            times.wait_ns = times.wait_ns.saturating_sub(visit.leading_wait);
            if end > start && visit.tid == first.tid {
                groups
                    .entry(key.clone())
                    .or_insert_with(|| Group {
                        samples: Vec::new(),
                        example: visits[start..=end]
                            .iter()
                            .map(|visit| (visit.pid, visit.tid))
                            .collect(),
                    })
                    .samples
                    .push(Sample {
                        start: first.start.saturating_add(first.leading_wait),
                        end: visit.end,
                        first_tid: first.tid,
                        last_tid: visit.tid,
                        times,
                    });
                break;
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct SubpathAccumulator {
    groups: HashMap<Vec<Token>, Group>,
}

impl SubpathAccumulator {
    pub(crate) fn add_graph(&mut self, graph: &GraphBuilder) {
        for trip in graph.confident_round_trips() {
            collect(
                graph,
                &graph.critical_path(trip),
                Some((
                    trip.client_process_id,
                    trip.client_thread_id,
                    trip.start_ns,
                    trip.response_wake_ns,
                    trip.activation_wake_site,
                    trip.completion_wake_site,
                )),
                &mut self.groups,
            );
        }
        for burst in graph.confident_fallback_bursts() {
            collect(
                graph,
                &graph.fallback_critical_path(burst),
                None,
                &mut self.groups,
            );
        }
    }

    pub(crate) fn merge(&mut self, other: Self) {
        for (key, group) in other.groups {
            match self.groups.entry(key) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    entry.get_mut().samples.extend(group.samples);
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(group);
                }
            }
        }
    }

    pub(crate) fn findings(self, inventory: &Inventory, limit: usize) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (key, group) in self.groups {
            let mut samples = group.samples;
            samples.sort_by_key(|sample| (sample.first_tid, sample.end, sample.start));
            samples.dedup_by_key(|sample| {
                (sample.first_tid, sample.last_tid, sample.start, sample.end)
            });
            let mut last = HashMap::<u64, u64>::new();
            samples.retain(|sample| {
                let prior = last.entry(sample.first_tid).or_default();
                if sample.start < *prior {
                    false
                } else {
                    *prior = sample.end;
                    true
                }
            });
            if samples.is_empty() {
                continue;
            }
            samples.sort_by_key(|sample| sample.times.total_ns());
            let total = samples.iter().map(|sample| sample.times.total_ns()).sum();
            let representative = &samples[((samples.len() - 1) * 95).div_ceil(100)];
            let p95 = representative.times.total_ns();
            findings.push(Finding {
                route: key
                    .iter()
                    .zip(group.example)
                    .map(|(token, (pid, tid))| {
                        format!(
                            "{}({pid}/{})",
                            token.process,
                            inventory.native_thread_id(tid)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" → "),
                count: samples.len(),
                total,
                p95,
                times: representative.times,
            });
        }
        findings.sort_by_key(|finding| std::cmp::Reverse(finding.total));
        findings.truncate(limit);
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perfscan::event::{Event, EventConsumer, EventKind, StackKind, StackTiming};
    use perfscan::inventory::ThreadInfo;

    fn graph(base: u64, wake_stack: u64) -> GraphBuilder {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".into(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "caller".into(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        let mut send = |time, thread, kind, stack| {
            let handle = graph
                .event(Event {
                    timestamp_ns: base + time,
                    thread_id: thread,
                    native_thread_id: thread,
                    cpu_id: 0,
                    process_id: if thread == 10 { 1 } else { 2 },
                    process_name: String::new(),
                    thread_name: String::new(),
                    kind,
                })
                .unwrap();
            if let Some(handle) = handle {
                graph.stack(
                    &[handle],
                    StackKind::User,
                    vec![stack],
                    StackTiming::AtEvent,
                );
            }
        };
        let wake = |wakee, waker| EventKind::Wake {
            wakee,
            waker: Some(waker),
            reason: None,
        };
        let switch = |incoming| EventKind::Switch {
            incoming,
            reason: RunEnd::Blocked,
            handoff: false,
        };
        send(10, 20, wake(10, 20), wake_stack);
        send(12, 20, switch(10), 0x200);
        send(20, 10, wake(20, 10), 0x300);
        send(21, 10, switch(20), 0x400);
        graph.finalize();
        graph
    }

    #[test]
    fn completed_request_inside_paths_is_counted_once_per_occurrence() {
        let mut subpaths = SubpathAccumulator::default();
        for (base, stack) in [(0, 0x100), (100, 0x500)] {
            let graph = graph(base, stack);
            assert_eq!(graph.confident_round_trips().count(), 1);
            subpaths.add_graph(&graph);
            subpaths.add_graph(&graph);
        }
        let findings = subpaths.findings(&Inventory::default(), 3);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].route,
            "caller(2/20) → target(1/10) → caller(2/20)"
        );
        assert_eq!(findings[0].count, 2);
        assert_eq!(findings[0].total, 20);
    }

    #[test]
    fn one_long_request_is_eligible() {
        let mut subpaths = SubpathAccumulator::default();
        subpaths.add_graph(&graph(0, 0x100));
        let findings = subpaths.findings(&Inventory::default(), 1);
        assert_eq!(findings[0].count, 1);
        assert_eq!(findings[0].total, 10);
    }
}
