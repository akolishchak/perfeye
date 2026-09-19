use super::*;
use crate::event::test_events::{event, wake};
use crate::event::{Event, EventConsumer, EventKind};
use crate::graph::{GraphBuilder, WakeSite};
use crate::inventory::{CpuInterval, RunSlice, ThreadInfo};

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

#[test]
fn equal_cpu_competitors_have_stable_order() {
    for ids in [[30, 10, 20], [20, 10, 30]] {
        let mut analysis = SchedulingAnalysis::default();
        for tid in ids {
            analysis.threads.insert(
                tid,
                SchedulingThread {
                    process_id: 1,
                    direct_ns: 100,
                    direct_preemptions: 1,
                    saturated_cpu_ns: 100,
                    ..SchedulingThread::default()
                },
            );
        }
        for ranked in [
            ranked_direct_threads(&analysis),
            ranked_saturated_threads(&analysis),
        ] {
            assert_eq!(
                ranked.iter().map(|(tid, _)| **tid).collect::<Vec<_>>(),
                [10, 20, 30]
            );
        }
    }
    let mut thread = CpuThreadWork::default();
    thread.sites.insert(
        9,
        CpuSite {
            observations: 2,
            frames: vec![0x9999],
            kernel: false,
            has_code: true,
        },
    );
    thread.sites.insert(
        1,
        CpuSite {
            observations: 2,
            frames: vec![0x1111],
            kernel: false,
            has_code: true,
        },
    );
    assert_eq!(strongest_repeated_site(&thread).unwrap().frames, [0x1111]);
}

#[test]
fn sparse_preemption_site_is_kept_process_consistent() {
    let mut pattern = LatencyWork::default();
    pattern.preemption_stacks.insert(
        (10, 100, 1),
        PreemptionEvidence {
            snapshots: 2,
            representative_node: 10,
            has_code: true,
        },
    );
    pattern.preemption_stacks.insert(
        (20, 200, 2),
        PreemptionEvidence {
            snapshots: 50,
            representative_node: 20,
            has_code: true,
        },
    );
    pattern.preemptions_by_thread.insert((10, 100), 2);
    pattern.preemptions_by_thread.insert((20, 200), 50);
    pattern.preemption_stacks.insert(
        (10, 100, 3),
        PreemptionEvidence {
            snapshots: 10,
            representative_node: 30,
            has_code: false,
        },
    );
    pattern.preemptions_by_thread.insert((10, 100), 12);

    let sparse = raw_preemption_assessment(&pattern, 10, 100);
    assert_eq!(sparse.site.unwrap().representative_node, 10);
    assert_eq!(sparse.preemptions, 12);
}

#[test]
fn path_identity_includes_source_process() {
    let boundary = BoundarySignature {
        kind: BoundaryKind::Activation,
        process_id: 20,
        peer_process_id: 1,
        stack: 7,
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
            kernel_stack: Vec::new(),
            user_stack: vec![1, 2, 3],
            user_stack_timing: None,
        },
        WakeSite {
            thread_id: 11,
            process_id: 1,
            has_waker: true,
            wakee_thread_id: 20,
            wakee_process_id: 2,
            kernel_stack: Vec::new(),
            user_stack: vec![1, 2, 3],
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
    let resolved = HashMap::new();
    assert_eq!(
        boundary_signature(&graph, first, &resolved),
        boundary_signature(&graph, second, &resolved),
    );

    graph.wake_sites[1].user_stack[1] = 9;
    assert_ne!(
        boundary_signature(&graph, first, &resolved),
        boundary_signature(&graph, second, &resolved),
    );

    graph.wake_sites[1].user_stack.clear();
    graph.wake_sites[1].kernel_stack = vec![1, 2, 3];
    assert_ne!(
        boundary_signature(&graph, first, &resolved),
        boundary_signature(&graph, second, &resolved),
    );
    assert!(boundary_signature(&graph, second, &resolved).is_some());
}

#[test]
fn grouping_frame_ignores_instruction_and_source_location() {
    assert_eq!(
        grouping_frame("crate::work (in app) (work.rs:10)"),
        grouping_frame("crate::work (in app) (work.rs:40)"),
    );
    assert_ne!(
        grouping_frame("crate::work (in app) (work.rs:10)"),
        grouping_frame("crate::other (in app) (work.rs:10)"),
    );
    assert_eq!(
        grouping_frame("app.dll!crate::work+0x12 [nearest] (in app.dll)"),
        grouping_frame("app.dll!crate::work+0x98 [nearest] (in app.dll)"),
    );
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
            kernel_stack: Vec::new(),
            user_stack: vec![1],
            user_stack_timing: None,
        },
        WakeSite {
            thread_id: 10,
            process_id: 1,
            wakee_thread_id: 20,
            wakee_process_id: 2,
            kernel_stack: Vec::new(),
            user_stack: vec![2],
            has_waker: true,
            user_stack_timing: None,
        },
        WakeSite {
            thread_id: 20,
            process_id: 2,
            has_waker: true,
            wakee_thread_id: 10,
            wakee_process_id: 1,
            kernel_stack: Vec::new(),
            user_stack: vec![3],
            user_stack_timing: None,
        },
        WakeSite {
            thread_id: 10,
            process_id: 1,
            wakee_thread_id: 30,
            has_waker: true,
            wakee_process_id: 3,
            kernel_stack: Vec::new(),
            user_stack: vec![4],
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
        site.user_stack = vec![0xaaaa, 0xbbbb];
    }
    let patterns = latency_patterns(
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
        &HashMap::new(),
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
fn long_path_keeps_repeated_thread_visits_in_order() {
    let threads = [(10, 1), (11, 1), (20, 2)]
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
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    graph.event(wake(1, 20, 10)).unwrap();
    graph.event(switch(2, 20, 10, RunEnd::Blocked)).unwrap();
    let mut current = 10;
    for index in 1..=40 {
        let next = if current == 10 { 11 } else { 10 };
        let at = index * 5;
        graph.event(wake(at, current, next)).unwrap();
        graph
            .event(switch(at + 1, current, next, RunEnd::Blocked))
            .unwrap();
        current = next;
    }
    graph.event(wake(205, current, 20)).unwrap();
    for site in &mut graph.wake_sites {
        site.user_stack = vec![1];
    }
    for node in &mut graph.nodes {
        node.user_stack = vec![2];
    }
    let result = latency_candidates(&graph, &HashMap::new());
    assert_eq!(result.incomplete_paths, 0);
    assert_eq!(result.patterns.len(), 1);
    let pattern = &result.patterns[0];
    assert_eq!(pattern.count, 1);
    assert_eq!(pattern.total_span_ns, 204);
    assert_eq!(pattern.visits.len(), 41);
    assert_eq!(
        pattern
            .visits
            .iter()
            .map(|v| v.times.total_ns())
            .sum::<u64>(),
        204
    );
    let route = representative_route(pattern).unwrap();
    assert!(route.boundaries.len() > 40);
    assert_eq!(route.visits.len(), 41);
    assert_eq!(route.visits[0], (1, 10));
    assert_eq!(route.visits[1], (1, 11));
    assert_eq!(route.visits[2], (1, 10));
}

#[test]
fn long_path_omits_only_small_intermediate_visits() {
    let pattern = LatencyPattern {
        total_span_ns: 103,
        visits: vec![
            LatencyWork {
                times: StateTimes {
                    run_ns: 1,
                    ..StateTimes::default()
                },
                ..LatencyWork::default()
            },
            LatencyWork {
                times: StateTimes {
                    run_ns: 1,
                    ..StateTimes::default()
                },
                ..LatencyWork::default()
            },
            LatencyWork {
                times: StateTimes {
                    run_ns: 100,
                    ..StateTimes::default()
                },
                ..LatencyWork::default()
            },
            LatencyWork {
                times: StateTimes {
                    run_ns: 1,
                    ..StateTimes::default()
                },
                ..LatencyWork::default()
            },
        ],
        ..LatencyPattern::default()
    };

    assert_eq!(displayed_visits(&pattern, true), [0, 2, 3]);
    assert_eq!(displayed_visits(&pattern, false), [0, 1, 2, 3]);
}

#[test]
fn visit_contributions_split_returns_and_aggregate_across_pool_workers() {
    let threads = [(10, 1), (20, 2), (30, 3), (31, 3)]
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
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);
    for (offset, worker) in [(0, 30), (100, 31)] {
        for e in [
            wake(offset + 10, 20, 10),
            event(offset + 11, 20, EventKind::Block),
            switch(offset + 12, 20, 10, RunEnd::RunnableOther),
            wake(offset + 15, 10, worker),
            event(offset + 16, 10, EventKind::Block),
            switch(offset + 17, 10, worker, RunEnd::RunnableOther),
            switch(offset + 20, worker, 99, RunEnd::Preempted),
            switch(offset + 22, 99, worker, RunEnd::RunnableOther),
            wake(offset + 27, worker, 10),
            switch(offset + 28, worker, 10, RunEnd::Preempted),
            wake(offset + 33, 10, 20),
            event(offset + 34, 10, EventKind::Block),
            switch(offset + 35, 10, 20, RunEnd::RunnableOther),
        ] {
            graph.event(e).unwrap();
        }
    }
    graph.finalize();
    for node in &mut graph.nodes {
        node.user_stack = vec![node.start_ns % 100];
    }
    for wake in &mut graph.wake_sites {
        wake.user_stack = vec![1];
    }
    let result = latency_candidates(&graph, &HashMap::new());
    assert_eq!(result.patterns.len(), 1);
    let group = &result.patterns[0];
    assert_eq!(group.count, 2);
    assert_eq!(group.routes.len(), 2);
    assert_eq!(group.visits.len(), 3);
    let totals: Vec<_> = group
        .visits
        .iter()
        .map(|work| work.times.total_ns())
        .collect();
    assert_eq!(totals, [10, 24, 12]);
    assert_eq!(totals.iter().sum::<u64>(), group.total_span_ns);
    assert_eq!(group.visits[0].times.run_ns, 6); // before handoff
    assert_eq!(group.visits[2].times.run_ns, 10); // same target after return
    assert_eq!(group.visits[1].times.run_ns, 16);
    assert_eq!(group.visits[1].times.ready_ns, 8); // preemption stays in this visit
    assert_eq!(
        group.visits[1]
            .preemptions_by_thread
            .values()
            .sum::<usize>(),
        2
    );
    // The later switch-out occurred after the return wake, outside the clipped path.
    assert!(
        group.visits[1]
            .preemption_stacks
            .values()
            .all(|site| graph.nodes[site.representative_node].start_ns % 100 == 17)
    );
    assert!(
        visit_summary(&group.visits[1], group.count, group.total_span_ns).starts_with(&format!(
            "{} + {}",
            color("CPU 8 ns", CPU),
            color("READY 4 ns", READY)
        ))
    );
}

#[test]
fn repeated_wakes_remain_one_visit_on_the_same_thread() {
    let threads = [(10, 1), (20, 2), (70, 7)]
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
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);
    for e in [
        wake(10, 20, 10),
        event(11, 20, EventKind::Block),
        switch(12, 20, 10, RunEnd::RunnableOther),
        event(15, 10, EventKind::Block),
        switch(16, 10, 99, RunEnd::RunnableOther),
        wake(21, 70, 10),
        switch(22, 99, 10, RunEnd::RunnableOther),
        event(25, 10, EventKind::Block),
        switch(26, 10, 99, RunEnd::RunnableOther),
        wake(31, 70, 10),
        switch(32, 99, 10, RunEnd::RunnableOther),
        wake(35, 10, 20),
        event(36, 10, EventKind::Block),
        switch(37, 10, 20, RunEnd::RunnableOther),
    ] {
        graph.event(e).unwrap();
    }
    graph.finalize();
    for node in &mut graph.nodes {
        node.user_stack = vec![2];
    }
    for wake in &mut graph.wake_sites {
        wake.user_stack = vec![1];
    }
    let result = latency_candidates(&graph, &HashMap::new());
    let group = &result.patterns[0];
    assert_eq!(group.total_span_ns, 25);
    assert_eq!(group.visits.len(), 1);
    assert_eq!(
        group
            .visits
            .iter()
            .map(|work| work.times.total_ns())
            .sum::<u64>(),
        25
    );
    assert_eq!(group.visits[0].times.wait_ns, 10);
    let waits = material_contributors(&group.visits[0], StateKind::Wait);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].1.total_ns, 10);
    assert_eq!(waits[0].1.intervals, 2);
    assert_eq!(
        graph.wake_sites[waits[0].1.wake_site.unwrap()].thread_id,
        70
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
    graph.nodes[run_10].user_stack = vec![1, 2, 3, 4];
    graph.nodes[run_11].user_stack = vec![5, 6, 7, 8];
    graph.wake_sites.push(WakeSite {
        thread_id: 30,
        process_id: 3,
        has_waker: true,
        wakee_thread_id: 10,
        wakee_process_id: 1,
        kernel_stack: Vec::new(),
        user_stack: vec![9, 10],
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
    let patterns = latency_patterns(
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
        &HashMap::new(),
    );

    assert_eq!(patterns.patterns.len(), 2);
    assert!(patterns.patterns.iter().all(|pattern| pattern.count == 1));
}

#[test]
fn diagnosis_selection_keeps_cumulative_p95_and_max_outliers() {
    let patterns = vec![
        LatencyPattern {
            total_span_ns: 1_000,
            spans: vec![10; 100],
            p95_span_ns: 10,
            max_span_ns: 10,
            ..LatencyPattern::default()
        },
        LatencyPattern {
            total_span_ns: 400,
            spans: vec![20; 20],
            p95_span_ns: 20,
            max_span_ns: 20,
            ..LatencyPattern::default()
        },
        LatencyPattern {
            total_span_ns: 199,
            spans: [vec![1; 99], vec![100]].concat(),
            p95_span_ns: 1,
            max_span_ns: 100,
            ..LatencyPattern::default()
        },
    ];

    assert_eq!(diagnosis_pattern_indices(&patterns, 3), [0, 1, 2]);
}

#[test]
fn diagnosis_selection_deduplicates_metrics_before_filling_by_impact() {
    let patterns = vec![
        LatencyPattern {
            total_span_ns: 100,
            spans: vec![100],
            p95_span_ns: 100,
            max_span_ns: 100,
            ..LatencyPattern::default()
        },
        LatencyPattern {
            total_span_ns: 90,
            spans: vec![90],
            p95_span_ns: 90,
            max_span_ns: 90,
            ..LatencyPattern::default()
        },
    ];

    assert_eq!(diagnosis_pattern_indices(&patterns, 2), [0, 1]);
}

#[test]
fn compact_stack_keeps_operation_library_and_application_frames() {
    let frames = [
        Some("libsystem_kernel.dylib`semaphore_wait_trap"),
        Some("std::thread::park (in app) (thread.rs:121)"),
        Some("std::sync::mpmc::recv (in app) (zero.rs:252)"),
        Some("std::backtrace (in app) (backtrace.rs:172)"),
        Some("app::handle_request (in app) (app.rs:42)"),
    ];

    for kernel in [false, true] {
        assert_eq!(compact_frame_indices(&frames, kernel), [0, 1, 2, 4]);
    }
}

#[test]
fn only_kernel_stacks_without_source_lines_skip_to_deeper_callers() {
    let frames = [
        "__schedule",
        "schedule",
        "io_schedule",
        "bit_wait_io",
        "__wait_on_bit",
        "out_of_line_wait_on_bit",
        "__wait_on_buffer",
        "jbd2_journal_commit_transaction",
    ]
    .map(Some);
    assert_eq!(compact_frame_indices(&frames, true), [0, 1, 6, 7]);
    assert_eq!(compact_frame_indices(&frames, false), [0, 1, 2, 3, 4, 5, 6]);
    for kernel in [false, true] {
        assert!(compact_frame_indices(&[], kernel).is_empty());
        for count in 1..=4 {
            assert_eq!(
                compact_frame_indices(&frames[..count], kernel),
                (0..count).collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn platform_hidden_capture_frames_are_not_printed() {
    let frames = [
        Some(""),
        Some(""),
        Some("ntoskrnl.exe!KiRetireDpcList"),
        Some("ntoskrnl.exe!KiIdleLoop"),
    ];
    assert_eq!(compact_frame_indices(&frames, true), [2, 3]);
}

#[test]
fn interrupt_stacks_are_requested_without_changing_episode_groups_or_routes() {
    let threads = [(10, 1), (20, 2), (30, 3)]
        .into_iter()
        .map(|(tid, pid)| {
            (
                tid,
                ThreadInfo {
                    process_id: pid,
                    process_name: "test".into(),
                },
            )
        })
        .collect();
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    let mut inventory = Inventory::default();
    for (base, context) in [(0, 20), (100, 30)] {
        for event in [
            wake(base + 10, 20, 10),
            switch(base + 12, 20, 10, RunEnd::Blocked),
            switch(base + 20, 10, context, RunEnd::Blocked),
            event(
                base + 60,
                context,
                EventKind::Wake {
                    wakee: 10,
                    waker: None,
                    reason: Some(WakeReason::InterruptContext),
                },
            ),
            switch(base + 62, context, 10, RunEnd::Blocked),
            wake(base + 70, 10, 20),
            switch(base + 72, 10, 20, RunEnd::Blocked),
        ] {
            inventory.event(event.clone()).unwrap();
            if let Some(target) = graph.event(event).unwrap() {
                graph.stack(
                    &[target],
                    crate::event::StackKind::User,
                    vec![1000],
                    crate::event::StackTiming::AtEvent,
                );
                graph.stack(
                    &[target],
                    crate::event::StackKind::Kernel,
                    vec![base + 2000],
                    crate::event::StackTiming::AtEvent,
                );
            }
        }
    }
    let candidates = latency_candidates(&graph, &HashMap::new());
    assert_eq!(candidates.patterns.len(), 1);
    let group = &candidates.patterns[0];
    assert_eq!(group.count, 2);
    assert_eq!(group.spans, [60, 60]);
    assert_eq!(group.visits.len(), 1);
    assert_eq!(group.visits[0].times.wait_ns, 80);
    assert_eq!(group.routes.len(), 1);
    assert!(group.routes.contains_key(&vec![(2, 20), (1, 10), (2, 20)]));
    let prepared = prepare_analysis(&inventory, &graph, 3, &[], &[]);
    let requests = reported_stack_requests(&graph, &prepared);
    // Equal-duration representative is the last wait, interrupted context 30.
    assert!(requests.contains(&SymbolRequest {
        thread_id: 30,
        process_id: 3,
        address: 2100
    }));
    assert!(!requests.contains(&SymbolRequest {
        thread_id: 30,
        process_id: 3,
        address: 1000
    }));
    let waits = material_contributors(&group.visits[0], StateKind::Wait);
    assert_eq!(
        wait_resume_reason(waits[0].1),
        Some("wake ran in interrupt context")
    );
}

#[test]
fn cpu_sites_ignore_deeper_caller_frames() {
    assert_eq!(
        short_stack_signature(&[10, 20, 30], 2),
        short_stack_signature(&[10, 20, 99], 2)
    );
    assert_ne!(
        short_stack_signature(&[10, 20, 30], 2),
        short_stack_signature(&[10, 21, 30], 2)
    );
}

#[test]
fn cpu_sites_resolve_before_ranking_and_skip_unresolved_sites() {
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
    let mut inventory = Inventory::default();
    for event in [
        wake(10, 20, 10),
        switch(12, 20, 10, RunEnd::Blocked),
        switch(20, 10, 20, RunEnd::Preempted),
        switch(22, 20, 10, RunEnd::Blocked),
        switch(30, 10, 20, RunEnd::Preempted),
        switch(32, 20, 10, RunEnd::Blocked),
        switch(33, 10, 20, RunEnd::Preempted),
        switch(34, 20, 10, RunEnd::Blocked),
        switch(35, 10, 20, RunEnd::Preempted),
        switch(36, 20, 10, RunEnd::Blocked),
        switch(37, 10, 20, RunEnd::Preempted),
        switch(38, 20, 10, RunEnd::Blocked),
        wake(40, 10, 20),
        switch(42, 10, 20, RunEnd::Blocked),
    ] {
        inventory.event(event.clone()).unwrap();
        graph.event(event).unwrap();
    }
    for (index, node) in graph
        .nodes
        .iter_mut()
        .filter(|node| node.run_end == Some(RunEnd::Preempted))
        .enumerate()
    {
        node.user_stack = if index < 2 {
            vec![100 + index as u64, 200]
        } else {
            vec![999]
        };
    }
    for site in &mut graph.wake_sites {
        site.user_stack = vec![300];
    }
    let prepared = prepare_analysis(&inventory, &graph, 3, &[], &[]);
    let requests = reported_stack_requests(&graph, &prepared);
    for address in [100, 101, 200, 999] {
        assert!(requests.iter().any(|request| request.address == address));
    }
    let symbols = [
        Some("app::burn (in app) (work.rs:10)".into()),
        Some("app::burn (in app) (work.rs:12)".into()),
        Some("app::handle (in app) (work.rs:30)".into()),
    ];
    let resolved: HashMap<_, _> = [100, 101, 200]
        .into_iter()
        .zip(&symbols)
        .map(|(address, symbol)| {
            (
                SymbolRequest {
                    thread_id: 10,
                    process_id: 1,
                    address,
                },
                symbol,
            )
        })
        .collect();
    let runs: Vec<_> = graph
        .complete_nodes(StateKind::Run)
        .filter(|node| graph.is_target_node(node))
        .collect();
    let raw = ranked_cpu_threads(&runs, &HashMap::new());
    assert!(strongest_repeated_site(&raw[0]).is_none());
    let threads = ranked_cpu_threads(&runs, &resolved);
    assert_eq!(threads[0].preemptions, 5);
    assert_eq!(
        strongest_repeated_site(&threads[0]).unwrap().observations,
        2
    );
    assert_eq!(threads[0].cpu_ns, raw[0].cpu_ns);
    let candidates = latency_candidates(&graph, &resolved);
    assert_eq!(candidates.patterns.len(), 1);
    let assessment =
        preemption_assessment(&graph, &candidates.patterns[0].visits[0], 1, 10, &resolved);
    assert_eq!(assessment.preemptions, 5);
    assert_eq!(assessment.site.unwrap().snapshots, 2);
    // Distinct functions must remain distinct even if their callers match.
    let other = Some("app::other_work (in app) (work.rs:12)".into());
    let mut resolved = resolved;
    resolved.insert(
        SymbolRequest {
            thread_id: 10,
            process_id: 1,
            address: 101,
        },
        &other,
    );
    let threads = ranked_cpu_threads(&runs, &resolved);
    assert!(strongest_repeated_site(&threads[0]).is_none());
}

#[test]
fn cpu_usage_details_require_one_percent_of_one_core() {
    assert!(!sustained_target_cpu_usage(9_999, 1_000_000));
    assert!(sustained_target_cpu_usage(10_000, 1_000_000));
}

#[test]
fn cpu_code_site_requires_repeated_observation() {
    let mut thread = CpuThreadWork::default();
    thread.sites.insert(
        1,
        CpuSite {
            observations: 1,
            frames: vec![1, 2],
            kernel: false,
            has_code: true,
        },
    );
    assert!(strongest_repeated_site(&thread).is_none());

    thread.sites.get_mut(&1).unwrap().observations = 2;
    assert_eq!(strongest_repeated_site(&thread).unwrap().observations, 2);
}

#[test]
fn ready_diagnosis_finds_the_direct_preemptor_and_cpu_competition() {
    let mut inventory = Inventory::default();
    inventory.threads.insert(
        20,
        ThreadInfo {
            process_id: 2,
            process_name: "pressure".to_owned(),
        },
    );
    inventory.run_slices.push(RunSlice {
        thread_id: 20,
        cpu_id: 3,
        start_ns: 100,
        end_ns: 150,
        preempted: true,
        kernel_stack: Vec::new(),
        user_stack: vec![0xaaaa, 0xbbbb],
        user_stack_timing: None,
    });
    inventory.run_slices.push(RunSlice {
        thread_id: 20,
        cpu_id: 3,
        start_ns: 160,
        end_ns: 170,
        preempted: true,
        kernel_stack: Vec::new(),
        user_stack: vec![0xcccc, 0xdddd],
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

    inventory.idle_events = 2;
    inventory.idle_intervals.push(CpuInterval {
        cpu_id: 3,
        start_ns: 130,
        end_ns: 160,
    });
    let analysis = scheduling_analysis(&inventory, &inputs);
    let pressure = &analysis.threads[&20];
    assert_eq!(pressure.process_id, 2);
    assert_eq!(pressure.direct_ns, 50);
    assert_eq!(pressure.direct_preemptions, 1);
    assert_eq!(pressure.saturated_cpu_ns, 40);
    assert_eq!(analysis.saturated_ready_ns, 50);
    let site = top_saturated_site_for_process(&analysis, 2).unwrap().1;
    assert_eq!(site.snapshots, 1);
    assert_eq!(site.frames, [0xcccc, 0xdddd]);
    assert_eq!(site.thread_ids, HashSet::from([20]));
}

#[test]
fn reports_secondary_material_state() {
    let pattern = LatencyWork {
        times: StateTimes {
            run_ns: 550,
            ready_ns: 50,
            wait_ns: 400,
        },
        ..LatencyWork::default()
    };

    assert_eq!(material_states(&pattern), [StateKind::Run, StateKind::Wait]);
}

#[test]
fn wait_reason_reporting_distinguishes_timeouts_unknown_and_mixed_waits() {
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
        add_contributor(&graph, &links, &mut work, &segment, &HashMap::new());
        let contributor = work.contributors.values().next().unwrap();
        assert_eq!(
            wait_resume_reason(contributor),
            Some(if reason.is_some() {
                "resumed when timeout expired"
            } else {
                "wake reason varies across these waits"
            })
        );
    }
    assert_eq!(work.times.wait_ns, 15);
    assert_eq!(wait_resume_reason(&Contributor::default()), None);
    assert_eq!(
        wait_resume_reason(&Contributor {
            wake_reason: Some(WakeReason::Awakened),
            ..Contributor::default()
        }),
        None
    );
}

#[test]
fn material_cpu_contributors_keep_distinct_threads() {
    let mut pattern = LatencyWork {
        times: StateTimes {
            run_ns: 10_000,
            ..StateTimes::default()
        },
        ..LatencyWork::default()
    };
    for (thread_id, total_ns) in [(100, 7_000), (200, 2_500), (300, 500)] {
        pattern.contributors.insert(
            ContributorKey {
                kind: StateKind::Run,
                process_id: 10,
                thread_id: Some(thread_id),
                stack_signature: None,
            },
            Contributor {
                total_ns,
                ..Contributor::default()
            },
        );
    }

    let contributors = material_contributors(&pattern, StateKind::Run);
    assert_eq!(contributors.len(), 2);
    assert_eq!(contributors[0].0.thread_id, Some(100));
    assert_eq!(contributors[1].0.thread_id, Some(200));
}
