use super::*;
use crate::event::{Event, EventConsumer, EventKind};
use crate::graph::{GraphBuilder, WakeSite};
use crate::inventory::{CpuInterval, RunSlice, ThreadInfo};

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
}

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
fn symbol_requests_scan_kernel_evidence_and_limit_user_frames() {
    let kernel: Vec<_> = (1..=9).collect();
    let user: Vec<_> = (101..=109).collect();
    let mut requests = Vec::new();
    append_stack_requests(10, 1, &kernel, &user, &mut requests);
    assert_eq!(requests.len(), 16);
    assert_eq!(
        requests
            .iter()
            .map(|request| request.address)
            .collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 101, 102, 103, 104, 105, 106, 107]
    );
}

#[test]
fn kernel_evidence_rejects_scheduler_plumbing_but_keeps_subsystems() {
    assert!(!display_kernel_symbol(
        "ntoskrnl.exe!KiSwapContext (in ntoskrnl.exe)"
    ));
    assert!(!display_kernel_symbol("__schedule (in [kernel.kallsyms])"));
    assert!(display_kernel_symbol("afd.sys!AfdReceive (in afd.sys)"));
    assert!(!display_kernel_symbol(
        "ntoskrnl.exe!EtwpLogContextSwapEvent (in ntoskrnl.exe)"
    ));
    assert!(display_kernel_symbol(
        "win32kfull.sys!xxxSleepThread2 (in win32kfull.sys)"
    ));
    assert!(display_kernel_symbol(
        "blkdev_issue_flush (in [kernel.kallsyms])"
    ));
}

#[test]
fn long_symbols_are_bounded() {
    let symbol = "x".repeat(REPORTED_SYMBOL_CHARS + 20);
    let compact = compact_function(&symbol);
    assert_eq!(compact.chars().count(), REPORTED_SYMBOL_CHARS);
    assert!(compact.ends_with('…'));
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
    graph.wake_sites[1].kernel_stack = vec![1, 2, 3];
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
    let result = latency_candidates(&graph);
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
    let threads: Vec<_> = route
        .visits
        .iter()
        .map(|&id| (graph.nodes[id].process_id, graph.nodes[id].thread_id))
        .collect();
    assert_eq!(threads[..3], [(1, 10), (1, 11), (1, 10)]);
    // Every step is retained; only significant steps need expanded stack detail.
    assert_eq!(expanded_visits(pattern).len(), 1);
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
    let result = latency_candidates(&graph);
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
fn repeated_wakes_split_same_thread_work_without_counting_the_waker_twice() {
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
    let mut inventory = Inventory::default();
    for e in [
        wake(10, 20, 10),
        event(11, 20, EventKind::Block),
        switch(12, 20, 10, RunEnd::RunnableOther),
        event(15, 10, EventKind::Block),
        switch(16, 10, 70, RunEnd::RunnableOther),
        wake(21, 70, 10),
        switch(22, 70, 10, RunEnd::Blocked),
        event(25, 10, EventKind::Block),
        switch(26, 10, 70, RunEnd::RunnableOther),
        wake(31, 70, 10),
        switch(32, 70, 10, RunEnd::Blocked),
        wake(35, 10, 20),
        event(36, 10, EventKind::Block),
        switch(37, 10, 20, RunEnd::RunnableOther),
    ] {
        inventory.event(e.clone()).unwrap();
        graph.event(e).unwrap();
    }
    graph.finalize();
    for node in &mut graph.nodes {
        node.user_stack = vec![2];
    }
    for wake in &mut graph.wake_sites {
        wake.user_stack = vec![1];
    }
    let result = latency_candidates(&graph);
    let group = &result.patterns[0];
    assert_eq!(group.total_span_ns, 25);
    assert_eq!(group.visits.len(), 3);
    assert_eq!(
        group
            .visits
            .iter()
            .map(|work| work.times.total_ns())
            .sum::<u64>(),
        25
    );
    assert_eq!(
        group
            .visits
            .iter()
            .map(|work| work.times.total_ns())
            .collect::<Vec<_>>(),
        [11, 10, 4]
    );
    let route = representative_route(group).unwrap();
    let wakers: Vec<_> = route
        .visits
        .iter()
        .map(|&node| {
            assert_eq!(graph.nodes[node].thread_id, 10);
            let site = graph.thread_wake_site_for_ready(node).unwrap();
            graph.wake_sites[site].thread_id
        })
        .collect();
    assert_eq!(wakers, [20, 70, 70]);
    for work in &group.visits[..2] {
        let waits = material_contributors(work, StateKind::Wait);
        assert_eq!(waits.len(), 1);
        assert_eq!(waits[0].1.total_ns, 5);
        assert_eq!(waits[0].1.intervals, 1);
        assert_eq!(
            graph.wake_sites[waits[0].1.wake_site.unwrap()].thread_id,
            70
        );
    }
    graph.wake_sites[0].user_stack = vec![3];
    // Thread 70's untimed wake stacks are not requested. The initial caller
    // stack is requested because it is now shown separately.
    let prepared = prepare_analysis(&inventory, &graph, 1);
    let requests = reported_stack_requests(&graph, &prepared);
    assert!(requests.iter().any(|request| request.address == 2));
    assert!(requests.iter().any(|request| request.address == 3));
    assert!(requests.iter().all(|request| request.address != 1));
}

#[test]
#[ignore = "requires PERFSCAN_REPORT_TRACE with a captured recording"]
fn recorded_summary_and_details_use_the_same_calls() {
    let path = std::env::var_os("PERFSCAN_REPORT_TRACE").expect("PERFSCAN_REPORT_TRACE");
    let trace = perfscan::Trace::open(std::path::Path::new(&path), 0).unwrap();
    let selection =
        crate::selection::analyze(&trace, &crate::selection::SelectionOptions::default()).unwrap();
    for (index, finding) in selection.subpaths.iter().enumerate() {
        let detail = &selection.details[index];
        assert_eq!(detail.kind, crate::selection::DetailKind::Latency);
        assert_eq!(detail.finding, Some(index));
        let graph = &selection.analyses[detail.index].graph;
        assert_eq!(graph.target_pid, finding.target_pid);
        let prepared = prepare_latency_finding(trace.inventory(), graph, finding);
        assert!(prepared.latency_only);
        assert!(prepared.cpu.threads.is_empty());
        assert_eq!(prepared.selected_patterns.len(), 1);
        let pattern = &prepared.latency.patterns[prepared.selected_patterns[0]];
        assert_eq!(
            (
                pattern.count,
                pattern.total_span_ns,
                pattern.p95_span_ns,
                pattern.max_span_ns
            ),
            (finding.count, finding.total, finding.p95, finding.worst),
            "summary/detail disagreement for {:?}",
            finding.route
        );
        assert_eq!(pattern.routes.len(), 1);
        let route = pattern.routes.keys().next().unwrap();
        assert_eq!(route, &finding.route);
        let BoundaryEvidence::Wake { site, .. } =
            representative_route(pattern).unwrap().boundaries[0]
        else {
            panic!("missing caller stack");
        };
        let caller = &graph.wake_sites[site];
        let (_, frames) = if caller.user_stack.is_empty() {
            (false, &caller.kernel_stack)
        } else {
            (true, &caller.user_stack)
        };
        assert!(
            reported_stack_requests(graph, &prepared).contains(&SymbolRequest {
                thread_id: caller.thread_id,
                process_id: caller.process_id,
                address: frames[0],
            })
        );
    }
    eprintln!(
        "Checked {} matching summary/detail findings",
        selection.subpaths.len()
    );
}

#[test]
#[ignore = "requires PERFSCAN_REPORT_TRACE with a captured recording"]
fn recorded_report_routes_match_their_timed_steps() {
    let path = std::env::var_os("PERFSCAN_REPORT_TRACE").expect("PERFSCAN_REPORT_TRACE");
    let trace = perfscan::Trace::open(std::path::Path::new(&path), 0).unwrap();
    let mut checked = 0;
    for process in trace.processes() {
        if !trace.eligible_processes().contains(&process.process_id) {
            continue;
        }
        let analysis = trace.analyze_target(process.process_id).unwrap();
        let graph = &analysis.graph;
        for pattern in latency_candidates(graph).patterns {
            assert_eq!(
                pattern
                    .visits
                    .iter()
                    .map(|work| work.times.total_ns())
                    .sum::<u64>(),
                pattern.total_span_ns
            );
            for route in pattern.routes.values() {
                assert_eq!(route.visits.len(), pattern.visits.len());
                for (&id, work) in route.visits.iter().zip(&pattern.visits) {
                    assert!(
                        work.contributors
                            .keys()
                            .all(|key| { key.process_id == graph.nodes[id].process_id })
                    );
                }
                for boundary in &route.boundaries {
                    if let BoundaryEvidence::Wake {
                        kind: BoundaryKind::Wake,
                        site,
                    } = *boundary
                        && graph.wake_sites[site].thread_id
                            != graph.wake_sites[site].wakee_thread_id
                    {
                        assert!(
                            route
                                .visits
                                .iter()
                                .any(|&id| { graph.thread_wake_site_for_ready(id) == Some(site) })
                        );
                    }
                }
            }
            checked += 1;
        }
    }
    eprintln!("Checked timings and waking threads in {checked} report groups");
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
fn automatic_cpu_analysis_skips_latency_and_scheduling() {
    let mut inventory = Inventory::default();
    for (tid, pid) in [(10, 1), (20, 2)] {
        inventory.threads.insert(
            tid,
            ThreadInfo {
                process_id: pid,
                process_name: "test".into(),
            },
        );
    }
    let mut graph = GraphBuilder::new(1, "target".into(), &inventory.threads);
    for event in [
        switch(1, 10, 20, RunEnd::Blocked),
        wake(10, 20, 10),
        switch(12, 20, 10, RunEnd::Blocked),
        switch(20, 10, 20, RunEnd::Blocked),
        wake(22, 20, 10),
    ] {
        inventory.event(event.clone()).unwrap();
        if let Some(target) = graph.event(event).unwrap() {
            graph.stack(
                &[target],
                crate::event::StackKind::User,
                vec![100],
                crate::event::StackTiming::AtEvent,
            );
        }
    }
    graph.finalize();
    assert!(!graph.fallback_bursts.is_empty());
    let prepared = prepare_automatic_cpu_analysis(&inventory, &graph, 3);
    assert!(prepared.latency.patterns.is_empty());
    assert!(prepared.selected_patterns.is_empty());
    assert!(prepared.scheduling.is_empty());
}

#[test]
fn interrupt_stacks_are_requested_without_changing_episode_groups_or_routes() {
    let threads = [(10, 1), (20, 2), (30, 3), (40, 4)]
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
    for (base, context) in [(0, 30), (100, 40)] {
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
    let candidates = latency_candidates(&graph);
    assert_eq!(candidates.patterns.len(), 1);
    let group = &candidates.patterns[0];
    assert_eq!(group.count, 2);
    assert_eq!(group.spans, [60, 60]);
    assert_eq!(group.visits.len(), 1);
    assert_eq!(group.visits[0].times.wait_ns, 80);
    assert_eq!(group.routes.len(), 1);
    assert!(group.routes.contains_key(&vec![(2, 20), (1, 10), (2, 20)]));
    let prepared = prepare_analysis(&inventory, &graph, 3);
    let requests = reported_stack_requests(&graph, &prepared);
    // Equal-duration representative is the last wait, interrupted context 40.
    assert!(requests.contains(&SymbolRequest {
        thread_id: 40,
        process_id: 4,
        address: 2100
    }));
    assert!(!requests.contains(&SymbolRequest {
        thread_id: 40,
        process_id: 4,
        address: 1000
    }));
    let waits = material_contributors(&group.visits[0], StateKind::Wait);
    assert_eq!(
        wait_resume_reason(waits[0].1),
        Some("wake ran in interrupt context")
    );
}

#[test]
fn stack_identity_includes_deeper_callers() {
    assert_ne!(
        stack_signature(&[10, 20, 30]),
        stack_signature(&[10, 20, 99])
    );
}

#[test]
fn only_the_strongest_raw_cpu_site_is_requested_for_symbolication() {
    // Check the actual printed report, including stacks without function names.
    if std::env::var_os("PERFSCAN_TEST_UNRESOLVED_STACKS").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "report::tests::only_the_strongest_raw_cpu_site_is_requested_for_symbolication",
                "--nocapture",
            ])
            .env("PERFSCAN_TEST_UNRESOLVED_STACKS", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{stdout}");
        assert!(
            stdout.contains("CPU preemption stack (3/5 samples"),
            "{stdout}"
        );
        assert!(stdout.contains("sample.dll+0x3e7 <unresolved>"), "{stdout}");
        assert!(
            stdout.contains("0x0000000000000abc <unresolved>"),
            "{stdout}"
        );
        assert!(!stdout.contains("no resolved stack"), "{stdout}");
        assert!(
            !stdout.contains("kernel stack has no resolved frame"),
            "{stdout}"
        );
        assert!(stdout.contains("caller stack:"), "{stdout}");
        assert!(stdout.contains("caller.dll!CreateProcessW"), "{stdout}");
        assert!(stdout.contains("PERFSCAN LATENCY"), "{stdout}");
        assert!(!stdout.contains("PERFSCAN unrelated"), "{stdout}");
        assert!(!stdout.contains("TOP CPU USAGE"), "{stdout}");
        return;
    }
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
        (
            30,
            ThreadInfo {
                process_id: 3,
                process_name: "other".into(),
            },
        ),
    ]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    let mut inventory = Inventory::default();
    for event in [
        wake(10, 20, 10),
        switch(12, 20, 10, RunEnd::Blocked),
        switch(20, 10, 30, RunEnd::Preempted),
        switch(22, 30, 10, RunEnd::Blocked),
        switch(30, 10, 30, RunEnd::Preempted),
        switch(32, 30, 10, RunEnd::Blocked),
        switch(33, 10, 30, RunEnd::Preempted),
        switch(34, 30, 10, RunEnd::Blocked),
        switch(35, 10, 30, RunEnd::Preempted),
        switch(36, 30, 10, RunEnd::Blocked),
        switch(37, 10, 30, RunEnd::Preempted),
        switch(38, 30, 10, RunEnd::Blocked),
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
        site.user_stack = vec![if site.process_id == 2 { 300 } else { 400 }];
    }
    let prepared = prepare_analysis(&inventory, &graph, 3);
    let requests = reported_stack_requests(&graph, &prepared);
    assert!(requests.iter().any(|request| request.address == 999));
    assert!(requests.iter().any(|request| request.address == 300));
    for address in [100, 101, 200, 400] {
        assert!(!requests.iter().any(|request| request.address == address));
    }
    let thread = &prepared.cpu.threads[0];
    assert_eq!(thread.preemptions, 5);
    assert_eq!(strongest_repeated_site(thread).unwrap().observations, 3);

    let candidates = latency_candidates(&graph);
    assert_eq!(candidates.patterns.len(), 1);
    let assessment = preemption_assessment(&candidates.patterns[0].visits[0], 1, 10);
    assert_eq!(assessment.preemptions, 5);
    assert_eq!(assessment.site.unwrap().snapshots, 3);

    let symbols: Vec<_> = requests
        .iter()
        .map(|request| match request.address {
            999 => Some("sample.dll+0x3e7 <unresolved>".to_owned()),
            300 => Some("caller.dll!CreateProcessW (in caller.dll)".to_owned()),
            _ => None,
        })
        .collect();
    print_latency_diagnoses(&inventory, &graph, &prepared, &requests, &symbols);

    // A latency path can be supplied by a different process's graph. Its
    // heading, target role and CPU statistics must not come from that graph.
    let mut accumulator = subpaths::SubpathAccumulator::default();
    accumulator.add_graph(&graph);
    let finding = accumulator.findings(1).remove(0);
    graph.target_pid = 3;
    graph.target_name = "unrelated".into();
    let prepared = prepare_latency_finding(&inventory, &graph, &finding);
    assert!(prepared.cpu.threads.is_empty());
    print_analysis(&inventory, &graph, &prepared, &requests, &symbols, false);

    // A kernel-only wait without any symbols still has captured addresses.
    graph.nodes[0].user_stack.clear();
    graph.nodes[0].kernel_stack = vec![0xabc];
    print_action_stack(&graph, 0, &HashMap::new());
}

#[test]
fn cpu_usage_details_require_one_percent_of_one_core() {
    assert!(!sustained_target_cpu_usage(9_999, 1_000_000));
    assert!(sustained_target_cpu_usage(10_000, 1_000_000));
}

#[test]
fn cpu_code_site_requires_repeated_observation() {
    let mut thread = CpuThreadWork::default();
    thread.raw_sites.insert(
        1,
        CpuSample {
            observations: 1,
            node: 1,
        },
    );
    assert!(strongest_repeated_site(&thread).is_none());

    thread.raw_sites.get_mut(&1).unwrap().observations = 2;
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
        blocked: false,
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
        blocked: false,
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
    assert_eq!(site.user_stack, [0xcccc, 0xdddd]);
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
        add_contributor(&graph, &links, &mut work, &segment);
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
