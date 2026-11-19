use super::*;
use crate::event::{Event, EventConsumer, EventKind};
use crate::graph::GraphBuilder;
use crate::trace_index::ThreadInfo;

fn measured_cpu(index: &TraceIndex, graph: &GraphBuilder) -> Vec<ThreadCpuUsage> {
    thread_cpu_usage(
        index,
        &graph.target_pids.iter().copied().collect::<Vec<_>>(),
        usize::MAX,
    )
}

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

#[test]
fn equal_cpu_competitors_have_stable_order() {
    for ids in [[30, 10, 20], [20, 10, 30]] {
        let mut analysis = ReadyEvidence::default();
        for tid in ids {
            analysis.threads.insert(
                tid,
                ReadyThread {
                    process_id: 1,
                    direct_ns: 100,
                    direct_preemptions: 1,
                    saturated_cpu_ns: 100,
                    ..ReadyThread::default()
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
    for (module, function, expected) in [
        ("ntoskrnl.exe", "KiSwapContext", false),
        ("[kernel.kallsyms]", "__schedule", false),
        ("afd.sys", "AfdReceive", true),
        ("ntoskrnl.exe", "EtwpLogContextSwapEvent", false),
        ("win32kfull.sys", "xxxSleepThread2", true),
        ("[kernel.kallsyms]", "blkdev_issue_flush", true),
    ] {
        assert_eq!(
            display_kernel_symbol(&Symbol::function(module, function)),
            expected
        );
    }
}

#[test]
fn long_symbols_are_bounded() {
    let symbol = "x".repeat(REPORTED_SYMBOL_CHARS + 20);
    let compact = compact_function(&Symbol::function("", symbol));
    assert_eq!(compact.chars().count(), REPORTED_SYMBOL_CHARS);
    assert!(compact.ends_with('…'));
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
        site.user_stack = vec![1].into();
    }
    for node in &mut graph.nodes {
        node.user_stack = vec![2].into();
    }
    let result = latency_findings(&graph);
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
    let route = pattern.representative_route().unwrap();
    assert!(route.boundaries.len() > 40);
    assert_eq!(route.visits.len(), 41);
    let threads: Vec<_> = route
        .visits
        .iter()
        .map(|&id| (graph.nodes[id].process_id, graph.nodes[id].thread_id))
        .collect();
    assert_eq!(threads[..3], [(1, 10), (1, 11), (1, 10)]);
    // Evidence pools all visits while the route retains every step.
    assert_eq!(pattern.evidence().times.total_ns(), 204);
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
        node.user_stack = vec![node.start_ns % 100].into();
    }
    for wake in &mut graph.wake_sites {
        wake.user_stack = vec![1].into();
    }
    let result = latency_findings(&graph);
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
    let index = TraceIndex::default();
    assert_eq!(
        path_thread_label(&index, &graph, (3, 30), Some(&group.visits[1]), group.count),
        "p3 (pid 3), tids 30, 31"
    );
    assert_eq!(
        path_thread_label(&index, &graph, (2, 20), None, group.count),
        "p2 (pid 2)"
    );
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
            color("[CPU 8 ns]", CPU),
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
    let mut trace_index = TraceIndex::default();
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
        trace_index.event(e.clone()).unwrap();
        graph.event(e).unwrap();
    }
    graph.finalize();
    // Supply the worker-wait qualification omitted by this rendering fixture.
    // The test checks how an accepted path displays its untimed waking threads.
    for trip in &mut graph.round_trips {
        trip.request_scoped = true;
    }
    for node in &mut graph.nodes {
        node.user_stack = vec![2].into();
    }
    for wake in &mut graph.wake_sites {
        wake.user_stack = vec![1].into();
    }
    let result = latency_findings(&graph);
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
    let route = group.representative_route().unwrap();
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
    graph.wake_sites[0].user_stack = vec![3].into();
    // Thread 70's untimed wake stacks are not requested. The initial caller
    // stack is requested because it is now shown separately.
    let prepared = prepare_analysis(
        &trace_index,
        &graph,
        1,
        None,
        &measured_cpu(&trace_index, &graph),
    );
    let requests = reported_stack_requests(&trace_index, &graph, &prepared);
    assert!(requests.iter().any(|request| request.address == 2));
    assert!(requests.iter().any(|request| request.address == 3));
    assert!(requests.iter().all(|request| request.address != 1));
}

#[test]
#[ignore = "requires PERFEYE_REPORT_TRACE with a captured recording"]
fn recorded_summary_and_details_use_the_same_calls() {
    let path = std::env::var_os("PERFEYE_REPORT_TRACE").expect("PERFEYE_REPORT_TRACE");
    let trace = perfeye::Trace::open(std::path::Path::new(&path), 0).unwrap();
    let selection =
        crate::selection::analyze(&trace, &crate::selection::SelectionOptions::default()).unwrap();
    let graph = &selection.analysis.graph();
    let cpu = prepare_cpu_report(
        &measured_cpu(trace.index(), graph),
        trace.index().duration_ns(),
        usize::MAX,
        None,
    );
    assert_eq!(
        cpu.total_ns,
        selection
            .analysis
            .processes()
            .iter()
            .map(|p| p.cpu_ns)
            .sum::<u64>()
    );
    for process in selection.analysis.processes() {
        assert_eq!(
            cpu.threads
                .iter()
                .filter(|thread| thread.process_id == process.process_id)
                .map(|thread| thread.cpu)
                .sum::<u64>(),
            process.cpu_ns,
            "CPU mismatch for {} (pid {})",
            process.process_name,
            process.process_id,
        );
    }
    for &pid in &selection.cpu_pids {
        let prepared = prepare_automatic_cpu_analysis(
            trace.index(),
            &measured_cpu(trace.index(), graph),
            3,
            pid,
        );
        let overview = thread_cpu_usage(trace.index(), &[pid], 2);
        assert_eq!(
            overview
                .iter()
                .map(|thread| thread.thread_id)
                .collect::<Vec<_>>(),
            prepared
                .cpu
                .threads
                .iter()
                .take(2)
                .map(|thread| thread.thread_id)
                .collect::<Vec<_>>()
        );
        assert_eq!(prepared.cpu_process, Some(pid));
        assert!(
            prepared
                .cpu
                .threads
                .iter()
                .all(|thread| thread.process_id == pid)
        );
        assert_eq!(
            prepared.cpu.total_ns,
            selection
                .analysis
                .processes()
                .iter()
                .find(|process| process.process_id == pid)
                .unwrap()
                .cpu_ns
        );
    }
    for finding in selection.findings() {
        let prepared = prepare_latency_details(trace.index(), &finding, None);
        assert!(prepared.p95_route.is_some());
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
            finding.route()
        );
        for kind in [StateKind::Run, StateKind::Ready, StateKind::Wait] {
            assert_eq!(
                prepared.evidence[0].times.get(kind),
                finding.times.get(kind)
            );
            assert_eq!(
                pattern
                    .visits
                    .iter()
                    .map(|visit| visit.times.get(kind))
                    .sum::<u64>(),
                finding.times.get(kind),
                "summary/detail {} totals disagree",
                kind.label(),
            );
        }
        assert_eq!(finding.times.total_ns(), finding.total);
        assert_eq!(
            pattern.routes.values().map(|r| r.count).sum::<usize>(),
            finding.count
        );
        let route = prepared.route(pattern).unwrap();
        assert_eq!(route.boundaries, finding.recorded_path().2);
        let BoundaryEvidence::Wake { site, .. } = route.boundaries[0] else {
            panic!("missing caller stack");
        };
        let caller = &graph.wake_sites[site];
        let (_, frames) = if caller.user_stack.is_empty() {
            (false, &caller.kernel_stack)
        } else {
            (true, &caller.user_stack)
        };
        assert!(
            reported_stack_requests(trace.index(), graph, &prepared).contains(&SymbolRequest {
                thread_id: caller.thread_id,
                process_id: caller.process_id,
                address: frames[0],
            })
        );
    }
    eprintln!(
        "Checked {} matching summary/detail findings",
        selection.findings().len()
    );
}

#[test]
#[ignore = "requires PERFEYE_REPORT_TRACE with a captured recording"]
fn recorded_report_routes_match_their_timed_steps() {
    let path = std::env::var_os("PERFEYE_REPORT_TRACE").expect("PERFEYE_REPORT_TRACE");
    let trace = perfeye::Trace::open(std::path::Path::new(&path), 0).unwrap();
    let mut checked = 0;
    let selection =
        crate::selection::analyze(&trace, &crate::selection::SelectionOptions::default()).unwrap();
    let graph = &selection.analysis.graph();
    for pattern in latency_findings(graph).patterns {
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
                    && graph.wake_sites[site].thread_id != graph.wake_sites[site].wakee_thread_id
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
    eprintln!("Checked timings and waking threads in {checked} report groups");
}

#[test]
#[ignore = "requires PERFEYE_REPORT_TRACE and PERFEYE_REPORT_PROCESS"]
fn recorded_named_selector_uses_the_same_completed_groups() {
    let path = std::env::var_os("PERFEYE_REPORT_TRACE").expect("PERFEYE_REPORT_TRACE");
    let trace = perfeye::Trace::open(std::path::Path::new(&path), 0).unwrap();
    let options = crate::selection::SelectionOptions {
        processes: vec![std::env::var("PERFEYE_REPORT_PROCESS").expect("PERFEYE_REPORT_PROCESS")],
        ..crate::selection::SelectionOptions::default()
    };
    let selection = crate::selection::analyze(&trace, &options).unwrap();
    assert!(!selection.automatic);
    let graph = &selection.analysis.graph();
    let prepared = prepare_analysis(
        trace.index(),
        graph,
        3,
        None,
        &measured_cpu(trace.index(), graph),
    );
    let mut explicit: Vec<_> = prepared
        .latency
        .patterns
        .iter()
        .filter(|pattern| {
            matches!(
                pattern.representative_route().unwrap().boundaries.last(),
                Some(BoundaryEvidence::Wake {
                    kind: BoundaryKind::Completion,
                    ..
                })
            )
        })
        .map(|pattern| (pattern.count, pattern.total_span_ns))
        .collect();
    let mut completed: Vec<_> = CompletedCalls::new(graph, usize::MAX)
        .iter()
        .map(|finding| (finding.count, finding.total))
        .collect();
    assert!(explicit.windows(2).all(|pair| pair[0].1 >= pair[1].1));
    // Equal-total groups may arrive in either order from their hash maps.
    explicit.sort_unstable();
    completed.sort_unstable();
    assert_eq!(explicit, completed);
    assert_eq!(
        prepared.selected_patterns,
        (0..prepared.latency.patterns.len().min(3)).collect::<Vec<_>>()
    );
    eprintln!("Checked {} named-process completed groups", completed.len());
}

#[test]
fn diagnosis_selection_keeps_total_time_order_over_p95_and_max_outliers() {
    let patterns = vec![
        LatencyGroup {
            total_span_ns: 1_000,
            spans: vec![10; 100],
            p95_span_ns: 10,
            max_span_ns: 10,
            ..LatencyGroup::default()
        },
        LatencyGroup {
            total_span_ns: 900,
            spans: vec![9; 100],
            p95_span_ns: 9,
            max_span_ns: 9,
            ..LatencyGroup::default()
        },
        LatencyGroup {
            total_span_ns: 400,
            spans: vec![20; 20],
            p95_span_ns: 20,
            max_span_ns: 20,
            ..LatencyGroup::default()
        },
        LatencyGroup {
            total_span_ns: 199,
            spans: [vec![1; 99], vec![100]].concat(),
            p95_span_ns: 1,
            max_span_ns: 100,
            ..LatencyGroup::default()
        },
    ];

    assert_eq!(diagnosis_pattern_indices(&patterns, 3), [0, 1, 2]);
}

#[test]
fn diagnosis_selection_respects_the_limit() {
    let patterns = vec![
        LatencyGroup {
            total_span_ns: 100,
            spans: vec![100],
            p95_span_ns: 100,
            max_span_ns: 100,
            ..LatencyGroup::default()
        },
        LatencyGroup {
            total_span_ns: 90,
            spans: vec![90],
            p95_span_ns: 90,
            max_span_ns: 90,
            ..LatencyGroup::default()
        },
    ];

    assert_eq!(diagnosis_pattern_indices(&patterns, 2), [0, 1]);
    assert_eq!(diagnosis_pattern_indices(&patterns, 1), [0]);
    assert!(diagnosis_pattern_indices(&patterns, 0).is_empty());
    assert!(diagnosis_pattern_indices(&[], 3).is_empty());
}

#[test]
fn automatic_cpu_analysis_skips_latency_and_scheduling() {
    let mut trace_index = TraceIndex::default();
    for (tid, pid) in [(10, 1), (20, 2)] {
        trace_index.threads.insert(
            tid,
            ThreadInfo {
                process_id: pid,
                process_name: "test".into(),
            },
        );
    }
    let mut graph = GraphBuilder::new(1, "target".into(), &trace_index.threads);
    for event in [
        switch(1, 10, 20, RunEnd::Blocked),
        wake(10, 20, 10),
        switch(12, 20, 10, RunEnd::Blocked),
        switch(20, 10, 20, RunEnd::Blocked),
        wake(22, 20, 10),
    ] {
        trace_index.event(event.clone()).unwrap();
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
    let prepared =
        prepare_automatic_cpu_analysis(&trace_index, &measured_cpu(&trace_index, &graph), 3, 1);
    assert!(prepared.latency.patterns.is_empty());
    assert!(prepared.selected_patterns.is_empty());
    assert!(
        prepared
            .latency
            .patterns
            .iter()
            .flat_map(|group| &group.visits)
            .all(|visit| visit.ready.is_none())
    );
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
    let mut trace_index = TraceIndex::default();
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
            trace_index.event(event.clone()).unwrap();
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
    let candidates = latency_findings(&graph);
    assert_eq!(candidates.patterns.len(), 1);
    let group = &candidates.patterns[0];
    assert_eq!(group.count, 2);
    assert_eq!(group.spans, [60, 60]);
    assert_eq!(group.visits.len(), 1);
    assert_eq!(group.visits[0].times.wait_ns, 80);
    assert_eq!(group.routes.len(), 1);
    assert!(group.routes.contains_key(&vec![(2, 20), (1, 10), (2, 20)]));
    let prepared = prepare_analysis(
        &trace_index,
        &graph,
        3,
        None,
        &measured_cpu(&trace_index, &graph),
    );
    let requests = reported_stack_requests(&trace_index, &graph, &prepared);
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
fn only_the_strongest_raw_cpu_site_is_requested_for_symbolication() {
    // Check the actual printed report, including stacks without function names.
    if std::env::var_os("PERFEYE_TEST_UNRESOLVED_STACKS").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "report::tests::only_the_strongest_raw_cpu_site_is_requested_for_symbolication",
                "--nocapture",
            ])
            .env("PERFEYE_TEST_UNRESOLVED_STACKS", "1")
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
        assert!(stdout.contains("PERFEYE LATENCY"), "{stdout}");
        assert!(!stdout.contains("PERFEYE unrelated"), "{stdout}");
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
    let mut trace_index = TraceIndex::default();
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
        trace_index.event(event.clone()).unwrap();
        graph.event(event).unwrap();
    }
    for (index, node) in graph
        .nodes
        .iter_mut()
        .filter(|node| node.run_end == Some(RunEnd::Preempted))
        .enumerate()
    {
        node.user_stack = if index < 2 {
            vec![100 + index as u64, 200].into()
        } else {
            vec![999].into()
        };
        let capture = trace_index
            .run_slices
            .iter_mut()
            .find(|run| run.thread_id == node.thread_id && Some(run.end_ns) == node.end_ns)
            .unwrap();
        capture.user_stack = node.user_stack.clone();
    }
    for site in &mut graph.wake_sites {
        site.user_stack = vec![if site.process_id == 2 { 300 } else { 400 }].into();
    }
    let prepared = prepare_analysis(
        &trace_index,
        &graph,
        3,
        None,
        &measured_cpu(&trace_index, &graph),
    );
    let requests = reported_stack_requests(&trace_index, &graph, &prepared);
    assert!(requests.iter().any(|request| request.address == 999));
    assert!(requests.iter().any(|request| request.address == 300));
    for address in [100, 101, 200, 400] {
        assert!(!requests.iter().any(|request| request.address == address));
    }
    let thread = &prepared.cpu.threads[0];
    assert_eq!(thread.preemptions, 5);
    assert_eq!(thread.site_samples, 3);

    let candidates = latency_findings(&graph);
    assert_eq!(candidates.patterns.len(), 1);
    let assessment = preemption_assessment(&candidates.patterns[0].visits[0], 1, 10);
    assert_eq!(assessment.preemptions, 5);
    assert_eq!(assessment.site.unwrap().snapshots, 3);

    let symbols: Vec<_> = requests
        .iter()
        .map(|request| match request.address {
            999 => Some(Symbol::module("sample.dll", 0x3e7)),
            300 => Some(Symbol::function("caller.dll", "caller.dll!CreateProcessW")),
            _ => None,
        })
        .collect();
    print_latency_diagnoses(&trace_index, &graph, &prepared, &requests, &symbols);

    // Summary and detail share the same graph; latency details contain no CPU report.
    let completed = CompletedCalls::new(&graph, 1);
    let finding = completed.iter().next().unwrap();
    let prepared = prepare_latency_details(&trace_index, &finding, None);
    assert!(prepared.cpu.threads.is_empty());
    print_analysis(&trace_index, &graph, &prepared, &requests, &symbols, false);

    // A kernel-only wait without any symbols still has captured addresses.
    graph.nodes[0].user_stack.clear();
    graph.nodes[0].kernel_stack = vec![0xabc].into();
    print_action_stack(&graph, 0, &HashMap::new());
}

#[test]
fn cpu_usage_details_require_one_percent_of_one_core() {
    assert!(!sustained_target_cpu_usage(9_999, 1_000_000));
    assert!(sustained_target_cpu_usage(10_000, 1_000_000));
}

#[test]
fn reports_secondary_material_state() {
    let pattern = LatencySegment {
        times: StateTimes {
            run_ns: 550,
            ready_ns: 50,
            wait_ns: 400,
        },
        ..LatencySegment::default()
    };

    assert_eq!(material_states(&pattern), [StateKind::Run, StateKind::Wait]);
}

#[test]
fn distributed_cpu_and_ready_work_get_pooled_evidence() {
    let mut group = LatencyGroup::default();
    for index in 0..10 {
        let mut visit = LatencySegment::default();
        for (kind, ns) in [(StateKind::Run, 6), (StateKind::Ready, 4)] {
            visit.times.add(kind, ns);
            visit.contributors.insert(
                ContributorKey {
                    kind,
                    process_id: 1,
                    thread_id: Some(10),
                    stack_signature: None,
                },
                Contributor {
                    total_ns: ns,
                    intervals: 1,
                    max_ns: ns,
                    representative_node: index,
                    ready_intervals: if kind == StateKind::Ready {
                        vec![ReadyInterval {
                            start_ns: index as u64 * 10,
                            end_ns: index as u64 * 10 + 4,
                            preempted_on_cpu: None,
                        }]
                    } else {
                        Vec::new()
                    },
                    ..Contributor::default()
                },
            );
        }
        visit.preemptions_by_thread.insert((1, 10), 1);
        visit.preemption_stacks.insert(
            (1, 10, 123),
            PreemptionEvidence {
                snapshots: 1,
                representative_node: index,
            },
        );
        group.visits.push(visit);
    }
    let evidence = group.evidence();
    assert_eq!((evidence.times.run_ns, evidence.times.ready_ns), (60, 40));
    assert_eq!(
        material_states(&evidence),
        [StateKind::Run, StateKind::Ready]
    );
    assert_eq!(
        preemption_assessment(&evidence, 1, 10)
            .site
            .unwrap()
            .snapshots,
        10
    );
    assert_eq!(preemption_assessment(&evidence, 1, 10).preemptions, 10);
    assert_eq!(ready_inputs(&evidence).len(), 10);
}

#[test]
fn cpu_details_keep_ranked_threads_below_twenty_percent() {
    let threads = [(10, 1), (11, 1), (12, 1), (99, 2)]
        .into_iter()
        .map(|(tid, process_id)| {
            (
                tid,
                ThreadInfo {
                    process_id,
                    process_name: String::new(),
                },
            )
        })
        .collect();
    let mut graph = GraphBuilder::new(1, String::new(), &threads);
    let mut trace_index = TraceIndex::default();
    for (time, outgoing, incoming) in [(0, 99, 10), (60, 10, 11), (80, 11, 12), (90, 12, 99)] {
        let mut e = switch(time, outgoing, incoming, RunEnd::Blocked);
        e.process_id = if outgoing == 99 { 2 } else { 1 };
        trace_index.event(e.clone()).unwrap();
        graph.event(e).unwrap();
    }
    let report = prepare_cpu_report(&measured_cpu(&trace_index, &graph), 100, 3, None);
    assert_eq!(report.total_ns, 90);
    assert_eq!(
        report
            .threads
            .iter()
            .map(|thread| thread.cpu)
            .collect::<Vec<_>>(),
        [60, 20, 10]
    );
    assert_eq!(
        prepare_cpu_report(&measured_cpu(&trace_index, &graph), 100, 2, None)
            .threads
            .len(),
        2
    );
}

#[test]
fn wait_reason_reporting_distinguishes_timeouts_unknown_and_mixed_waits() {
    assert_eq!(wait_resume_reason(&Contributor::default()), None);
    for (reason, mixed, expected) in [
        (
            Some(WakeReason::TimedOut),
            false,
            Some("resumed when timeout expired"),
        ),
        (
            Some(WakeReason::TimedOut),
            true,
            Some("wake reason varies across these waits"),
        ),
        (Some(WakeReason::Awakened), false, None),
    ] {
        assert_eq!(
            wait_resume_reason(&Contributor {
                wake_reason: reason,
                mixed_wake_reasons: mixed,
                ..Contributor::default()
            }),
            expected
        );
    }
}

#[test]
fn material_cpu_contributors_keep_distinct_threads() {
    let mut pattern = LatencySegment {
        times: StateTimes {
            run_ns: 10_000,
            ..StateTimes::default()
        },
        ..LatencySegment::default()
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
