use super::*;

/// Completed calls grouped by full wake/block stacks and process identities.
/// Durations and timestamps are nanoseconds. Route and state measurements
/// describe the occurrence at the 95th percentile of accumulated path time.
pub struct LatencyFinding {
    pub(crate) key: PathKey,
    /// Activation timestamp of the p95 occurrence.
    pub start: u64,
    /// Reply-wake timestamp of the p95 occurrence.
    pub end: u64,
    /// Internal identity of the p95 occurrence's starting thread.
    pub caller: u64,
    /// Internal identity of its first recipient, which need not be a worker.
    pub worker: u64,
    /// Full ordered `(process_id, internal_thread_id)` route of that occurrence.
    pub route: Vec<(i32, u64)>,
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
    /// CPU/READY/WAIT of the same p95 occurrence as route, start, and end.
    pub times: StateTimes,
}

/// Rank one graph's completed call groups by summed path time.
/// Calls missing a boundary stack are excluded from grouping. Nested calls can
/// overlap, so totals across groups are not additive. Only the returned groups'
/// p95 routes are reconstructed; other occurrences retain references to calls.
pub fn completed_latency_findings(graph: &GraphBuilder, limit: usize) -> Vec<LatencyFinding> {
    if limit == 0 {
        return Vec::new();
    }
    struct Sample<'a> {
        trip: &'a crate::graph::RoundTrip,
        times: StateTimes,
    }
    let links = graph_links(graph);
    let mut groups = HashMap::<PathKey, Vec<Sample<'_>>>::new();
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
        groups.entry(key).or_default().push(Sample { trip, times });
    }
    let mut groups: Vec<_> = groups
        .into_iter()
        .map(|(key, mut samples)| {
            // Several saved completions may describe the same recorded occurrence.
            // Keep its longest accepted path; separate activations remain separate.
            samples.sort_by_key(|sample| {
                (
                    sample.trip.activation_wake_site,
                    sample.trip.completion_wake_site,
                    std::cmp::Reverse(sample.times.total_ns()),
                )
            });
            samples.dedup_by_key(|sample| {
                (
                    sample.trip.activation_wake_site,
                    sample.trip.completion_wake_site,
                )
            });
            let total: u64 = samples.iter().map(|sample| sample.times.total_ns()).sum();
            (key, samples, total)
        })
        .collect();
    groups.sort_by_key(|(key, samples, total)| {
        (
            std::cmp::Reverse(*total),
            key.source_process_id,
            samples[0].trip.start_ns,
            samples[0].trip.activation_wake_site,
            samples[0].trip.completion_wake_site,
        )
    });
    groups
        .into_iter()
        .take(limit)
        .map(|(key, mut samples, total)| {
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
            let path = graph.critical_path(trip);
            let boundaries = path_boundaries(
                graph,
                &links,
                &path,
                trip.activation_wake_site,
                Some(trip.completion_wake_site),
            );
            let middle = samples.len() / 2;
            let high = samples[middle].times.total_ns();
            let median = if samples.len().is_multiple_of(2) {
                let low = samples[middle - 1].times.total_ns();
                low + (high - low) / 2
            } else {
                high
            };
            LatencyFinding {
                key,
                start: trip.start_ns,
                end: trip.response_wake_ns,
                caller: trip.client_thread_id,
                worker: graph.wake_sites[trip.activation_wake_site].wakee_thread_id,
                route: boundary_thread_path(graph, &boundaries),
                count: samples.len(),
                total,
                p95: sample.times.total_ns(),
                median,
                worst: samples.last().unwrap().times.total_ns(),
                times: sample.times,
            }
        })
        .collect()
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
        let details = latency_finding_details(&graph, &findings[0]);
        let group = &details.patterns[0];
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
    fn p95_route_and_statistics_describe_the_same_occurrence() {
        let mut graph = graph();
        append_call(&mut graph, 0, 20, 0x101, 0);
        append_call(&mut graph, 100, 21, 0x101, 20);
        let finding = completed_latency_findings(&graph, 1).remove(0);
        assert_eq!(
            (finding.count, finding.total, finding.median, finding.p95),
            (2, 40, 20, 30)
        );
        assert_eq!(finding.caller, 21);
        assert!(finding.route.contains(&(2, 21)));
        assert_eq!(finding.times.total_ns(), finding.p95);
        let details = latency_finding_details(&graph, &finding);
        assert_eq!(details.patterns[0].total_span_ns, finding.total);
    }
}
