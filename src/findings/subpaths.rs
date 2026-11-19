use super::*;

/// Completed calls grouped by full wake/block stacks and process identities.
/// Durations and timestamps are nanoseconds. State times cover all occurrences;
/// the route describes the occurrence at the 95th percentile of path time.
pub struct LatencyFinding {
    pub(crate) occurrences: Vec<usize>,
    pub(crate) representative: usize,
    /// Activation timestamp of the p95 occurrence.
    pub start: u64,
    /// Reply-wake timestamp of the p95 occurrence.
    pub end: u64,
    /// Internal identity of the p95 occurrence's starting thread.
    pub caller: u64,
    /// Internal identity of its first recipient, which need not be a worker.
    pub worker: u64,
    /// Full ordered `(process_id, internal_thread_id)` route of that occurrence.
    route: std::sync::OnceLock<Vec<(i32, u64)>>,
    /// Number of distinct recorded occurrences.
    pub count: usize,
    /// Summed CPU + READY + WAIT path time over those occurrences.
    pub total: u64,
    /// 95th percentile of accumulated path times.
    pub p95: u64,
    /// Median path time; averages the middle pair for an even count.
    pub median: u64,
    /// Longest accumulated path time in the group.
    pub worst: u64,
    /// Summed CPU/READY/WAIT across all occurrences; their sum equals `total`.
    pub times: StateTimes,
}

impl LatencyFinding {
    pub(crate) fn route(&self, graph: &GraphBuilder, links: &GraphLinks) -> &[(i32, u64)] {
        self.route.get_or_init(|| {
            let (_, _, boundaries) = finding_path(graph, links, self);
            boundary_thread_path(graph, &boundaries)
        })
    }
}

/// Completed groups for consumers that construct a graph directly.
/// Evidence methods use the graph borrowed by this collection.
pub struct CompletedCalls<'graph> {
    graph: &'graph GraphBuilder,
    links: GraphLinks,
    findings: Vec<LatencyFinding>,
}
impl<'graph> CompletedCalls<'graph> {
    /// Group and rank completed calls, retaining at most `limit` groups.
    pub fn new(graph: &'graph GraphBuilder, limit: usize) -> Self {
        let links = graph_links(graph);
        let findings = collect_completed(graph, &links, limit).0;
        Self {
            graph,
            links,
            findings,
        }
    }
    /// Read-only groups whose evidence belongs to this graph.
    pub fn iter(&self) -> impl Iterator<Item = crate::CallGroup<'_>> {
        self.findings.iter().map(|finding| crate::CallGroup {
            graph: self.graph,
            links: &self.links,
            finding,
        })
    }
}

/// Rank one graph's completed call groups by summed path time.
/// Each occurrence must spend at least 5% of its path time in the target or
/// work invoked by the target. Work after returning to an outside caller is excluded
/// from that contribution. Filtering precedes grouping and the result limit.
/// Calls missing a boundary stack are excluded from grouping. Nested calls can
/// overlap, so totals across groups are not additive. Only the returned groups'
/// p95 routes are reconstructed; other occurrences retain references to calls.
#[cfg(test)]
pub(crate) fn completed_latency_findings(
    graph: &GraphBuilder,
    limit: usize,
) -> Vec<LatencyFinding> {
    collect_completed(graph, &graph_links(graph), limit).0
}

pub(crate) fn collect_completed(
    graph: &GraphBuilder,
    links: &GraphLinks,
    limit: usize,
) -> (Vec<LatencyFinding>, usize) {
    if limit == 0 {
        return (Vec::new(), 0);
    }
    struct Sample<'a> {
        trip: &'a crate::graph::RoundTrip,
        index: usize,
        times: StateTimes,
    }
    let mut incomplete = 0;
    let mut groups = HashMap::<PathKey, Vec<Sample<'_>>>::new();
    for (index, trip) in graph
        .round_trips
        .iter()
        .chain(&graph.call_paths)
        .enumerate()
        .filter(|(_, trip)| trip.request_scoped)
    {
        let path = graph.critical_path(trip);
        if !material_target_path(graph, links, &path, trip.activation_wake_site) {
            continue;
        }
        let boundaries = path_boundaries(
            graph,
            links,
            &path,
            trip.activation_wake_site,
            Some(trip.completion_wake_site),
        );
        let Some(key) = path_key(graph, trip.client_process_id, true, &boundaries) else {
            incomplete += 1;
            continue;
        };
        let mut times = StateTimes::default();
        for segment in &path {
            times.add(graph.nodes[segment.node].kind, segment.duration_ns());
        }
        groups
            .entry(key)
            .or_default()
            .push(Sample { trip, index, times });
    }
    let mut groups: Vec<_> = groups
        .into_iter()
        .map(|(key, mut samples)| {
            // Several saved completions may describe the same recorded occurrence.
            // Keep its longest accepted path; separate activations remain separate.
            samples.sort_by_key(|sample| {
                (
                    sample.trip.activation_wake_site,
                    std::cmp::Reverse(sample.times.total_ns()),
                    sample.trip.completion_wake_site,
                )
            });
            samples.dedup_by_key(|sample| sample.trip.activation_wake_site);
            let mut times = StateTimes::default();
            for sample in &samples {
                times.add(StateKind::Run, sample.times.run_ns);
                times.add(StateKind::Ready, sample.times.ready_ns);
                times.add(StateKind::Wait, sample.times.wait_ns);
            }
            (key, samples, times)
        })
        .collect();
    groups.sort_by_key(|(key, samples, times)| {
        (
            std::cmp::Reverse(times.total_ns()),
            key.source_process_id,
            samples[0].trip.start_ns,
            samples[0].trip.activation_wake_site,
            samples[0].trip.completion_wake_site,
        )
    });
    let findings = groups
        .into_iter()
        .take(limit)
        .map(|(_key, mut samples, times)| {
            samples.sort_by_key(|sample| {
                (
                    sample.times.total_ns(),
                    sample.trip.start_ns,
                    sample.trip.client_thread_id,
                    sample.trip.activation_wake_site,
                    sample.trip.completion_wake_site,
                )
            });
            let sample = &samples[((samples.len() - 1) * 95).div_ceil(100)];
            let trip = sample.trip;
            let durations: Vec<_> = samples.iter().map(|s| s.times.total_ns()).collect();
            let stats = crate::statistics::DurationStats::from_sorted(&durations);
            LatencyFinding {
                representative: sample.index,
                occurrences: {
                    let mut members: Vec<_> = samples.iter().map(|sample| sample.index).collect();
                    members.sort_by_key(|&i| {
                        (std::cmp::Reverse(graph.critical_path_ns(graph.call(i))), i)
                    });
                    members
                },
                start: trip.start_ns,
                end: trip.response_wake_ns,
                caller: trip.client_thread_id,
                worker: graph.wake_sites[trip.activation_wake_site].wakee_thread_id,
                route: std::sync::OnceLock::new(),
                count: samples.len(),
                total: times.total_ns(),
                p95: sample.times.total_ns(),
                median: stats.median_ns,
                worst: samples.last().unwrap().times.total_ns(),
                times,
            }
        })
        .collect();
    (findings, incomplete)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{EventConsumer, EventKind, StackKind, StackTiming, test_events::event};
    use crate::trace_index::ThreadInfo;

    fn graph() -> GraphBuilder {
        let threads = [(10, 1), (20, 2), (21, 2), (22, 3)]
            .into_iter()
            .map(|(tid, pid)| {
                (
                    tid,
                    ThreadInfo {
                        process_id: pid,
                        process_name: format!("p{pid}"),
                    },
                )
            })
            .collect();
        GraphBuilder::new(1, "target".into(), &threads)
    }

    fn append_call(graph: &mut GraphBuilder, base: u64, caller: u64, stack: u64, extra: u64) {
        for (time, tid, kind, frames) in [
            (
                10,
                caller,
                EventKind::Wake {
                    wakee: 10,
                    waker: Some(caller),
                    reason: None,
                },
                vec![0x100, stack],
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
                20 + extra,
                10,
                EventKind::Wake {
                    wakee: caller,
                    waker: Some(10),
                    reason: None,
                },
                vec![0x300],
            ),
            (
                21 + extra,
                10,
                EventKind::Switch {
                    incoming: caller,
                    reason: RunEnd::Blocked,
                    handoff: false,
                },
                vec![0x400],
            ),
        ] {
            if let Some(handle) = graph.event(event(base + time, tid, kind)).unwrap() {
                graph.stack(&[handle], StackKind::User, frames, StackTiming::AtEvent);
            }
        }
    }

    #[test]
    fn same_recorded_call_is_counted_once_and_separate_calls_are_retained() {
        let mut graph = graph();
        append_call(&mut graph, 0, 20, 0x101, 0);
        append_call(&mut graph, 100, 20, 0x101, 0);
        graph.round_trips.push(graph.round_trips[0].clone());
        let findings = completed_latency_findings(&graph, 3);
        assert_eq!(findings.len(), 1);
        assert_eq!((findings[0].count, findings[0].total), (2, 20));
        assert_eq!(findings[0].times.run_ns, 16);
        assert_eq!(findings[0].times.ready_ns, 4);
        assert_eq!(findings[0].times.total_ns(), findings[0].total);
        let group = latency_finding_details(&graph, &findings[0]);
        assert_eq!(
            (group.count, group.total_span_ns, group.median_ns()),
            (2, 20, 10)
        );
        assert!(group.visits.iter().all(|segment| segment.ready.is_none()));
    }

    #[test]
    fn processes_and_full_caller_stacks_define_separate_groups() {
        let mut graph = graph();
        for (base, caller, stack) in [(0, 20, 0x101), (100, 20, 0x102), (200, 22, 0x101)] {
            append_call(&mut graph, base, caller, stack, 0);
        }
        let findings = completed_latency_findings(&graph, 3);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.count == 1));
    }

    #[test]
    fn representative_routes_are_built_only_on_request() {
        let mut graph = graph();
        append_call(&mut graph, 0, 20, 0x101, 0);
        append_call(&mut graph, 100, 20, 0x102, 5);
        let calls = CompletedCalls::new(&graph, 3);
        assert_eq!(calls.findings.len(), 2);
        assert!(calls.findings.iter().all(|f| f.route.get().is_none()));
        let first = calls.iter().next().unwrap();
        let route = first.route();
        assert!(!route.is_empty());
        assert!(std::ptr::eq(route.as_ptr(), first.route().as_ptr()));
        assert!(calls.findings[1].route.get().is_none());
        assert_eq!(first.details().count, first.statistics().count);
    }

    #[test]
    fn state_totals_cover_all_occurrences_and_route_uses_p95() {
        let mut graph = graph();
        for (base, caller, extra) in [
            (0, 20, 0),
            (100, 21, 20),
            (200, 20, 0),
            (300, 21, 0),
            (400, 20, 0),
        ] {
            append_call(&mut graph, base, caller, 0x101, extra);
        }
        let calls = CompletedCalls::new(&graph, 1);
        let group = calls.iter().next().unwrap();
        assert_eq!(
            (group.count, group.total, group.median, group.p95),
            (5, 70, 10, 30)
        );
        assert_eq!(
            (
                group.times.run_ns,
                group.times.ready_ns,
                group.times.wait_ns
            ),
            (60, 10, 0)
        );
        let details = group.details();
        assert_eq!((details.count, details.total_span_ns), (5, 70));
        assert_eq!(details.representative_route().unwrap().count, 3);
        let p95 = &details.routes[group.route()];
        let (_, path, boundaries) = group.recorded_path();
        assert_eq!(p95.count, 2);
        assert_eq!(p95.boundaries, boundaries);
        assert_eq!(p95.visits, path_visit_nodes(&graph, &path));
    }

    fn append_events(graph: &mut GraphBuilder, base: u64, events: Vec<(u64, u64, EventKind)>) {
        for (at, tid, kind) in events {
            if let Some(handle) = graph.event(event(base + at, tid, kind)).unwrap() {
                graph.stack(
                    &[handle],
                    StackKind::User,
                    vec![tid, 0x500],
                    StackTiming::AtEvent,
                );
            }
        }
    }

    fn wake(wakee: u64, waker: u64) -> EventKind {
        EventKind::Wake {
            wakee,
            waker: Some(waker),
            reason: None,
        }
    }

    fn block(incoming: u64) -> EventKind {
        EventKind::Switch {
            incoming,
            reason: RunEnd::Blocked,
            handoff: false,
        }
    }

    #[test]
    fn target_share_filters_occurrences_before_grouping_and_keeps_details_consistent() {
        let mut graph = graph();
        // Caller 20 -> service 10 -> selected thread 22 -> service 10 -> caller 20.
        // Both calls last 100 ns; the selected thread contributes 4 ns or 5 ns.
        for (base, contribution) in [(0, 4), (200, 5)] {
            append_events(
                &mut graph,
                base,
                vec![
                    (10, 20, wake(10, 20)),
                    (11, 20, block(10)),
                    (12, 10, wake(22, 10)),
                    (13, 10, block(22)),
                    (12 + contribution, 22, wake(10, 22)),
                    (13 + contribution, 22, block(10)),
                    (110, 10, wake(20, 10)),
                    (111, 10, block(20)),
                ],
            );
        }
        graph.target_pids = HashSet::from([3]);
        assert_eq!(graph.completed_call_paths().count(), 2);
        let findings = completed_latency_findings(&graph, 3);
        assert_eq!(findings.len(), 1);
        assert_eq!((findings[0].count, findings[0].total), (1, 100));
        assert_eq!(findings[0].start, 210);
        let details = latency_finding_details(&graph, &findings[0]);
        let explicit = latency_findings(&graph);
        assert_eq!(explicit.patterns.len(), 1);
        for group in [&details, &explicit.patterns[0]] {
            assert_eq!((group.count, group.total_span_ns), (1, 100));
        }
    }

    #[test]
    fn calls_started_by_the_target_are_not_reported() {
        let mut graph = graph();
        append_call(&mut graph, 0, 22, 0x101, 1000);
        append_call(&mut graph, 2000, 20, 0x101, 0);
        // A different target choice must not turn an outgoing wake into a call.
        graph.target_pids = HashSet::from([2]);
        assert!(completed_latency_findings(&graph, 1).is_empty());
        assert!(latency_findings(&graph).patterns.is_empty());
    }

    #[test]
    fn explicit_reports_and_summaries_exclude_the_same_unlinked_completions() {
        let mut graph = graph();
        append_call(&mut graph, 0, 20, 0x101, 1000);
        append_call(&mut graph, 2000, 20, 0x102, 0);
        // Both paths have 100% target contribution. The longer one lost its
        // link to the call at a wait, so contribution alone cannot qualify it.
        graph.round_trips[0].request_scoped = false;
        assert_eq!(graph.confident_round_trips().count(), 2);
        let findings = completed_latency_findings(&graph, 3);
        let explicit = latency_findings(&graph);
        assert_eq!(findings.len(), 1);
        assert_eq!(explicit.patterns.len(), 1);
        assert_eq!(findings[0].total, 10);
        assert_eq!(explicit.patterns[0].total_span_ns, findings[0].total);
    }

    #[test]
    fn a_reply_to_another_thread_does_not_attribute_its_work_to_the_target() {
        for delegated_job in [false, true] {
            let mut graph = graph();
            append_call(&mut graph, 0, 20, 0x101, 0);
            append_events(
                &mut graph,
                100,
                vec![
                    (10, 20, wake(10, 20)),
                    (11, 20, block(10)),
                    (12, 10, wake(21, 10)),
                    (13, 10, block(21)),
                    (1010, 21, wake(20, 21)),
                    (1011, 21, block(20)),
                ],
            );
            for site in &mut graph.wake_sites {
                if site.thread_id == 10 {
                    site.user_stack = vec![0x300, 0x301, 0x302].into();
                }
            }
            if delegated_job {
                // Work posted at a different full stack still belongs to the target.
                graph
                    .wake_sites
                    .iter_mut()
                    .find(|site| site.thread_id == 10 && site.wakee_thread_id == 21)
                    .unwrap()
                    .user_stack = vec![0x400, 0x401, 0x402].into();
            }
            // A reply recipient can also be classified as a worker elsewhere.
            graph = graph.with_workers(std::sync::Arc::new(crate::workers::Workers {
                activations: HashSet::from([(10, 21, 112)]),
                ..Default::default()
            }));
            assert_eq!(graph.completed_call_paths().count(), 2);
            let findings = completed_latency_findings(&graph, 3);
            assert_eq!(
                findings.iter().any(|finding| finding.start == 110),
                delegated_job
            );
            assert_eq!(
                latency_findings(&graph).patterns.len(),
                1 + usize::from(delegated_job)
            );
        }
    }

    #[test]
    fn target_delegation_ends_when_work_returns_to_the_outside_caller() {
        for (reply, accepted) in [(108, false), (110, true)] {
            let mut graph = graph();
            append_events(
                &mut graph,
                0,
                vec![
                    (10, 20, wake(10, 20)),
                    (11, 20, block(10)),
                    (12, 10, wake(22, 10)),
                    (13, 10, block(22)),
                    (14, 22, wake(21, 22)),
                    (15, 22, block(21)),
                    (reply, 21, wake(22, 21)),
                    (reply + 1, 21, block(22)),
                    (reply + 2, 22, wake(10, 22)),
                    (reply + 3, 22, block(10)),
                    // The outside service calls the same helper again. That work
                    // belongs to the service, after the selected thread returned.
                    (120, 10, wake(21, 10)),
                    (121, 10, block(21)),
                    (1920, 21, wake(10, 21)),
                    (1921, 21, block(10)),
                    (2010, 10, wake(20, 10)),
                    (2011, 10, block(20)),
                ],
            );
            graph.target_pids = HashSet::from([3]);
            assert_eq!(graph.completed_call_paths().count(), 1);
            let findings = completed_latency_findings(&graph, 1);
            assert_eq!(!findings.is_empty(), accepted);
            assert_eq!(!latency_findings(&graph).patterns.is_empty(), accepted);
        }
    }
}
