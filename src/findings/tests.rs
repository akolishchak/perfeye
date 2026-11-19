use super::*;
use crate::event::{Event, EventConsumer, EventKind};
use crate::graph::{GraphBuilder, WakeSite};
use crate::trace_index::{CpuInterval, RunSlice, ThreadInfo};

fn event(timestamp_ns: u64, thread_id: u64, kind: EventKind) -> Event {
    Event {
        timestamp_ns,
        thread_id,
        native_thread_id: thread_id,
        kind,
        cpu_id: 0,
        process_id: if matches!(thread_id, 10 | 11) { 1 } else { 2 },
        process_name: String::new(),
        thread_name: String::new(),
    }
}

fn wake(time: u64, waker: u64, wakee: u64) -> Event {
    event(
        time,
        waker,
        EventKind::Wake {
            wakee,
            waker: Some(waker),
            reason: Some(crate::event::WakeReason::Awakened),
        },
    )
}

fn switch(timestamp_ns: u64, outgoing: u64, incoming: u64, reason: RunEnd) -> Event {
    event(
        timestamp_ns,
        outgoing,
        EventKind::Switch {
            incoming,
            reason,
            handoff: false,
        },
    )
}

fn patterns_from_paths(
    graph: &GraphBuilder,
    paths: impl IntoIterator<Item = (Vec<PathSegment>, i32, bool, usize, Option<usize>)>,
) -> LatencyCandidates {
    let links = graph_links(graph);
    let paths = paths
        .into_iter()
        .map(|(path, pid, completed, activation, completion)| {
            let boundaries = path_boundaries(graph, &links, &path, activation, completion);
            (path, pid, completed, boundaries)
        });
    latency_patterns(graph, &links, paths)
}

use super::{LatencyFindings as LatencyCandidates, LatencySegment as LatencyWork};
#[test]
fn sparse_preemption_site_is_kept_process_consistent() {
    let mut pattern = LatencyWork::default();
    pattern.preemption_stacks.insert(
        (10, 100, 1),
        PreemptionEvidence {
            snapshots: 2,
            representative_node: 10,
        },
    );
    pattern.preemption_stacks.insert(
        (20, 200, 2),
        PreemptionEvidence {
            snapshots: 50,
            representative_node: 20,
        },
    );
    pattern.preemptions_by_thread.insert((10, 100), 2);
    pattern.preemptions_by_thread.insert((20, 200), 50);
    pattern.preemption_stacks.insert(
        (10, 100, 3),
        PreemptionEvidence {
            snapshots: 10,
            representative_node: 30,
        },
    );
    pattern.preemptions_by_thread.insert((10, 100), 12);

    let sparse = preemption_assessment(&pattern, 10, 100);
    assert_eq!(sparse.site.unwrap().representative_node, 30);
    assert_eq!(sparse.preemptions, 12);
}

#[test]
fn path_identity_includes_source_process() {
    let boundary = BoundarySignature {
        kind: BoundaryKind::Activation,
        process_id: 20,
        peer_process_id: 1,
        stack: (true, vec![7].into()),
    };
    let left = PathKey {
        source_process_id: 20,
        returns_to_source: true,
        boundaries: vec![boundary],
    };
    let right = PathKey {
        source_process_id: 21,
        ..left.clone()
    };
    assert_ne!(left, right);
}

#[test]
fn path_identity_includes_completion_mode() {
    let round_trip = PathKey {
        source_process_id: 20,
        returns_to_source: true,
        boundaries: Vec::new(),
    };
    let fallback = PathKey {
        returns_to_source: false,
        ..round_trip.clone()
    };
    assert_ne!(round_trip, fallback);
}

#[test]
fn wake_identity_uses_code_stack_instead_of_worker_thread() {
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &HashMap::new());
    graph.wake_sites = vec![
        WakeSite {
            thread_id: 10,
            process_id: 1,
            has_waker: true,
            wakee_thread_id: 20,
            wakee_process_id: 2,
            kernel_stack: Vec::new().into(),
            user_stack: vec![1, 2, 3].into(),
            user_stack_timing: None,
        },
        WakeSite {
            thread_id: 11,
            process_id: 1,
            has_waker: true,
            wakee_thread_id: 20,
            wakee_process_id: 2,
            kernel_stack: Vec::new().into(),
            user_stack: vec![1, 2, 3].into(),
            user_stack_timing: None,
        },
    ];
    let first = BoundaryEvidence::Wake {
        kind: BoundaryKind::Wake,
        site: 0,
    };
    let second = BoundaryEvidence::Wake {
        kind: BoundaryKind::Wake,
        site: 1,
    };
    assert_eq!(
        boundary_signature(&graph, first),
        boundary_signature(&graph, second),
    );

    graph.wake_sites[1].process_id = 3;
    assert_ne!(
        boundary_signature(&graph, first),
        boundary_signature(&graph, second),
    );
    graph.wake_sites[1].process_id = 1;

    graph.wake_sites[1].user_stack[1] = 9;
    assert_ne!(
        boundary_signature(&graph, first),
        boundary_signature(&graph, second),
    );

    graph.wake_sites[1].user_stack.clear();
    graph.wake_sites[1].kernel_stack = vec![1, 2, 3].into();
    assert_ne!(
        boundary_signature(&graph, first),
        boundary_signature(&graph, second),
    );
    assert!(boundary_signature(&graph, second).is_some());
}

#[test]
fn thread_path_keeps_dependency_order_and_collapses_adjacent_states() {
    assert_eq!(
        collapsed_thread_path([(1, 10), (1, 10), (1, 11), (2, 20), (1, 10)]),
        [(1, 10), (1, 11), (2, 20), (1, 10)],
    );
}

#[test]
fn thread_path_comes_from_observed_wake_transitions() {
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &HashMap::new());
    graph.wake_sites = vec![
        WakeSite {
            thread_id: 30,
            process_id: 3,
            has_waker: true,
            wakee_thread_id: 10,
            wakee_process_id: 1,
            kernel_stack: Vec::new().into(),
            user_stack: vec![1].into(),
            user_stack_timing: None,
        },
        WakeSite {
            thread_id: 10,
            process_id: 1,
            wakee_thread_id: 20,
            wakee_process_id: 2,
            kernel_stack: Vec::new().into(),
            user_stack: vec![2].into(),
            has_waker: true,
            user_stack_timing: None,
        },
        WakeSite {
            thread_id: 20,
            process_id: 2,
            has_waker: true,
            wakee_thread_id: 10,
            wakee_process_id: 1,
            kernel_stack: Vec::new().into(),
            user_stack: vec![3].into(),
            user_stack_timing: None,
        },
        WakeSite {
            thread_id: 10,
            process_id: 1,
            wakee_thread_id: 30,
            has_waker: true,
            wakee_process_id: 3,
            kernel_stack: Vec::new().into(),
            user_stack: vec![4].into(),
            user_stack_timing: None,
        },
    ];
    let boundaries = [
        BoundaryEvidence::Wake {
            kind: BoundaryKind::Activation,
            site: 0,
        },
        BoundaryEvidence::Wake {
            kind: BoundaryKind::Wake,
            site: 1,
        },
        BoundaryEvidence::Wake {
            kind: BoundaryKind::Wake,
            site: 2,
        },
        BoundaryEvidence::Wake {
            kind: BoundaryKind::Completion,
            site: 3,
        },
    ];

    assert_eq!(
        boundary_thread_path(&graph, &boundaries),
        [(3, 30), (1, 10), (2, 20), (1, 10), (3, 30)],
    );
}

#[test]
fn involuntary_preemption_does_not_fragment_path_grouping() {
    let threads = HashMap::from([
        (
            10,
            ThreadInfo {
                process_id: 1,
                process_name: "target".to_owned(),
            },
        ),
        (
            20,
            ThreadInfo {
                process_id: 2,
                process_name: "client".to_owned(),
            },
        ),
        (
            30,
            ThreadInfo {
                process_id: 3,
                process_name: "other".to_owned(),
            },
        ),
    ]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    graph.event(wake(10, 20, 10)).unwrap();
    graph.event(event(11, 20, EventKind::Block)).unwrap();
    graph
        .event(switch(12, 20, 10, RunEnd::RunnableOther))
        .unwrap();
    graph.event(wake(20, 10, 20)).unwrap();
    graph.event(event(20, 10, EventKind::Block)).unwrap();
    graph
        .event(switch(21, 10, 20, RunEnd::RunnableOther))
        .unwrap();

    graph.event(wake(30, 20, 10)).unwrap();
    graph.event(event(31, 20, EventKind::Block)).unwrap();
    graph
        .event(switch(32, 20, 10, RunEnd::RunnableOther))
        .unwrap();
    graph.event(switch(35, 10, 30, RunEnd::Preempted)).unwrap();
    graph
        .event(switch(37, 30, 10, RunEnd::RunnableOther))
        .unwrap();
    graph.event(wake(40, 10, 20)).unwrap();

    for site in &mut graph.wake_sites {
        site.user_stack = vec![0xaaaa, 0xbbbb].into();
    }
    let patterns = patterns_from_paths(
        &graph,
        graph.confident_round_trips().map(|trip| {
            (
                graph.critical_path(trip),
                trip.client_process_id,
                true,
                trip.activation_wake_site,
                Some(trip.completion_wake_site),
            )
        }),
    );
    assert_eq!(graph.round_trips.len(), 2);
    assert_eq!(patterns.patterns.len(), 1);
    assert_eq!(patterns.patterns[0].count, 2);
    assert!(
        patterns.patterns[0]
            .visits
            .iter()
            .any(|work| work.times.ready_ns > 0)
    );
}

#[test]
fn different_blocking_stacks_form_different_path_groups() {
    let threads = HashMap::from([
        (
            10,
            ThreadInfo {
                process_id: 1,
                process_name: "target".to_owned(),
            },
        ),
        (
            11,
            ThreadInfo {
                process_id: 1,
                process_name: "target".to_owned(),
            },
        ),
    ]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    graph
        .event(switch(10, 20, 10, RunEnd::RunnableOther))
        .unwrap();
    graph.event(event(15, 10, EventKind::Block)).unwrap();
    graph
        .event(switch(16, 10, 20, RunEnd::RunnableOther))
        .unwrap();
    graph
        .event(switch(20, 20, 11, RunEnd::RunnableOther))
        .unwrap();
    graph.event(event(25, 11, EventKind::Block)).unwrap();
    graph
        .event(switch(26, 11, 20, RunEnd::RunnableOther))
        .unwrap();

    let run_10 = graph
        .nodes
        .iter()
        .position(|node| node.thread_id == 10 && node.kind == StateKind::Run)
        .unwrap();
    let run_11 = graph
        .nodes
        .iter()
        .position(|node| node.thread_id == 11 && node.kind == StateKind::Run)
        .unwrap();
    graph.nodes[run_10].user_stack = vec![1, 2, 3, 4].into();
    graph.nodes[run_11].user_stack = vec![5, 6, 7, 8].into();
    graph.wake_sites.push(WakeSite {
        thread_id: 30,
        process_id: 3,
        has_waker: true,
        wakee_thread_id: 10,
        wakee_process_id: 1,
        kernel_stack: Vec::new().into(),
        user_stack: vec![9, 10].into(),
        user_stack_timing: None,
    });

    let wait_10 = graph
        .nodes
        .iter()
        .position(|node| node.thread_id == 10 && node.kind == StateKind::Wait)
        .unwrap();
    let wait_11 = graph
        .nodes
        .iter()
        .position(|node| node.thread_id == 11 && node.kind == StateKind::Wait)
        .unwrap();
    let patterns = patterns_from_paths(
        &graph,
        [
            (
                vec![
                    PathSegment {
                        node: run_10,
                        start_ns: 10,
                        end_ns: 16,
                    },
                    PathSegment {
                        node: wait_10,
                        start_ns: 16,
                        end_ns: 116,
                    },
                ],
                30,
                false,
                0,
                None,
            ),
            (
                vec![
                    PathSegment {
                        node: run_11,
                        start_ns: 20,
                        end_ns: 26,
                    },
                    PathSegment {
                        node: wait_11,
                        start_ns: 26,
                        end_ns: 126,
                    },
                ],
                30,
                false,
                0,
                None,
            ),
        ],
    );

    assert_eq!(patterns.patterns.len(), 2);
    assert!(patterns.patterns.iter().all(|pattern| pattern.count == 1));
}

#[test]
fn stack_identity_includes_deeper_callers() {
    assert_ne!(
        stack_signature(&[10, 20, 30]),
        stack_signature(&[10, 20, 99])
    );
}

#[test]
fn cpu_code_sites_keep_repetition_and_single_capture_choices() {
    let mut index = TraceIndex::default();
    index.threads.insert(
        10,
        ThreadInfo {
            process_id: 1,
            process_name: "test".into(),
        },
    );
    for (start, end, frames) in [(0, 10, vec![1]), (10, 30, vec![2]), (30, 31, vec![1])] {
        index.run_slices.push(RunSlice {
            thread_id: 10,
            cpu_id: 0,
            start_ns: start,
            end_ns: end,
            preempted: true,
            blocked: false,
            kernel_stack: Default::default(),
            user_stack: frames.into(),
            user_stack_timing: None,
        });
    }
    let rows = thread_cpu_usage(&index, &[1], 1);
    assert_eq!(rows[0].site_samples, 2);
    assert_eq!(rows[0].sample_slice, Some(0));
    assert_eq!(rows[0].longest_sample_slice, Some(1));
}

#[test]
fn cpu_window_excludes_crossing_runs_and_their_stack_samples() {
    let mut index = TraceIndex::default();
    index.threads.insert(
        10,
        ThreadInfo {
            process_id: 1,
            process_name: "test".into(),
        },
    );
    for (start_ns, end_ns, frame) in [(0, 10, 1), (10, 30, 2), (30, 40, 2)] {
        index.run_slices.push(RunSlice {
            thread_id: 10,
            cpu_id: 0,
            start_ns,
            end_ns,
            preempted: true,
            blocked: false,
            kernel_stack: Default::default(),
            user_stack: vec![frame].into(),
            user_stack_timing: None,
        });
    }
    let threads = crate::thread_index::ThreadIndex::new(&index);
    for end in [10, 20] {
        let rows = thread_cpu_usage_with_index(&index, &threads, &[1], 1, Some(end));
        assert_eq!(rows[0].cpu, 10);
        assert_eq!(rows[0].preemptions, 1);
        assert_eq!(rows[0].site_samples, 1);
        assert_eq!(rows[0].sample_slice, Some(0));
        assert_eq!(rows[0].longest_sample_slice, Some(0));
    }
    let full = thread_cpu_usage(&index, &[1], 1);
    assert_eq!(full[0].cpu, 40);
    assert_eq!(full[0].site_samples, 2);
    assert_eq!(full[0].sample_slice, Some(1));
    index.retain_from(5);
    let threads = crate::thread_index::ThreadIndex::new(&index);
    assert_eq!(thread_cpu_usage(&index, &[1], 1)[0].cpu, 35);
    for (end, expected, samples) in [(30, 20, 1), (40, 30, 2)] {
        let row = &thread_cpu_usage_with_index(&index, &threads, &[1], 1, Some(end))[0];
        assert_eq!(
            (row.cpu, row.preemptions, row.sample_slice),
            (expected, samples, Some(1))
        );
    }
    index.retain_from(10); // This switch-in occurred exactly at the new start.
    let threads = crate::thread_index::ThreadIndex::new(&index);
    assert_eq!(
        thread_cpu_usage_with_index(&index, &threads, &[1], 1, Some(40))[0].cpu,
        30
    );
}

#[test]
fn ready_diagnosis_finds_the_direct_preemptor_and_cpu_competition() {
    let mut trace_index = TraceIndex::default();
    trace_index.threads.insert(
        20,
        ThreadInfo {
            process_id: 2,
            process_name: "pressure".to_owned(),
        },
    );
    trace_index.run_slices.push(RunSlice {
        thread_id: 20,
        cpu_id: 3,
        start_ns: 100,
        end_ns: 150,
        preempted: true,
        blocked: false,
        kernel_stack: Vec::new().into(),
        user_stack: vec![0xaaaa, 0xbbbb].into(),
        user_stack_timing: None,
    });
    trace_index.run_slices.push(RunSlice {
        thread_id: 20,
        cpu_id: 3,
        start_ns: 160,
        end_ns: 170,
        preempted: true,
        blocked: false,
        kernel_stack: Vec::new().into(),
        user_stack: vec![0xcccc, 0xdddd].into(),
        user_stack_timing: None,
    });
    let inputs = [ReadyInput {
        thread_id: 10,
        interval: ReadyInterval {
            start_ns: 100,
            end_ns: 180,
            preempted_on_cpu: Some(3),
        },
    }];

    trace_index.idle_events = 2;
    trace_index.idle_intervals.push(CpuInterval {
        cpu_id: 3,
        start_ns: 130,
        end_ns: 160,
    });
    let analysis = SchedulingIndex::new(&trace_index).analyze(&inputs);
    let pressure = &analysis.threads[&20];
    assert_eq!(pressure.process_id, 2);
    assert_eq!(pressure.direct_ns, 50);
    assert_eq!(pressure.direct_preemptions, 1);
    assert_eq!(pressure.saturated_cpu_ns, 40);
    assert_eq!(analysis.saturated_ready_ns, 50);
    let site = analysis.saturated_sites.values().next().unwrap();
    assert_eq!(site.snapshots, 1);
    assert_eq!(site.user_stack, [0xcccc, 0xdddd]);
    assert_eq!(site.thread_ids, HashSet::from([20]));
    let mut segment = LatencySegment::default();
    segment.times.ready_ns = 80;
    segment.contributors.insert(
        ContributorKey {
            kind: StateKind::Ready,
            process_id: 1,
            thread_id: Some(10),
            stack_signature: None,
        },
        Contributor {
            total_ns: 80,
            ready_intervals: vec![inputs[0].interval],
            ..Contributor::default()
        },
    );
    SchedulingIndex::new(&trace_index).analyze_segment(&mut segment);
    let evidence = segment.ready.as_ref().unwrap();
    assert_eq!(evidence.saturated_ready_ns, analysis.saturated_ready_ns);
    assert_eq!(evidence.threads[&20].direct_ns, pressure.direct_ns);
}

#[test]
fn cpu_trace_index_findings_keep_single_raw_samples_and_burst_triggers() {
    let mut trace_index = TraceIndex::default();
    for tid in [10, 20] {
        trace_index.threads.insert(
            tid,
            ThreadInfo {
                process_id: 1,
                process_name: "target".into(),
            },
        );
    }
    for (tid, start, end, preempted) in [
        (10, 0, 10, true),
        (20, 10, 20, false),
        (10, 20, 40, false),
        (10, 50, 60, false),
        (10, 70, 90, false),
    ] {
        trace_index.run_slices.push(RunSlice {
            thread_id: tid,
            cpu_id: 0,
            start_ns: start,
            end_ns: end,
            preempted,
            blocked: !preempted,
            kernel_stack: Vec::new().into(),
            user_stack: vec![100, 200, 300].into(),
            user_stack_timing: None,
        });
    }
    for time in [48, 68] {
        let mut event = wake(time, 20, 10);
        event.process_id = 1;
        trace_index.event(event).unwrap();
    }
    let rows = thread_cpu_usage(&trace_index, &[1], usize::MAX);
    assert_eq!(rows.len(), 2);
    let thread = &rows[0];
    assert_eq!(
        (
            thread.thread_id,
            thread.cpu,
            thread.burst_p95,
            thread.burst_worst
        ),
        (10, 60, 30, 30)
    );
    assert_eq!((thread.site_samples, thread.sample_slice), (1, Some(0)));
    assert_eq!(thread.trigger, Some(20));
    assert_eq!(rows[1].displaced, 10);
    assert_eq!(
        trace_index.run_slices[thread.sample_slice.unwrap()].user_stack,
        [100, 200, 300]
    );
}

#[test]
fn median_handles_empty_odd_even_and_large_durations() {
    for (spans, expected) in [
        (vec![], 0),
        (vec![2, 3, 100], 3),
        (vec![2, 4], 3),
        (vec![u64::MAX - 2, u64::MAX], u64::MAX - 1),
    ] {
        assert_eq!(
            LatencyGroup {
                spans,
                ..LatencyGroup::default()
            }
            .median_ns(),
            expected
        );
    }
}

#[test]
fn wait_contributions_preserve_unknown_and_mixed_reasons() {
    let threads = HashMap::from([(
        10,
        ThreadInfo {
            process_id: 1,
            process_name: "target".into(),
        },
    )]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    graph
        .event(switch(0, 20, 10, RunEnd::RunnableOther))
        .unwrap();
    graph.event(event(4, 10, EventKind::Block)).unwrap();
    graph
        .event(switch(5, 10, 20, RunEnd::RunnableOther))
        .unwrap();
    graph
        .event(switch(10, 20, 10, RunEnd::RunnableOther))
        .unwrap();
    let wait = graph.complete_nodes(StateKind::Wait).next().unwrap().id;
    let segment = PathSegment {
        node: wait,
        start_ns: 5,
        end_ns: 10,
    };
    let links = graph_links(&graph);
    let mut work = LatencyWork::default();
    for reason in [Some(WakeReason::TimedOut), Some(WakeReason::TimedOut), None] {
        graph.nodes[wait].wake_reason = reason;
        add_contributor(&graph, &links, &mut work, &segment);
        let contributor = work.contributors.values().next().unwrap();
        assert_eq!(contributor.wake_reason, Some(WakeReason::TimedOut));
        assert_eq!(contributor.mixed_wake_reasons, reason.is_none());
    }
    assert_eq!(work.times.wait_ns, 15);
}
