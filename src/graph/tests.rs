use super::*;
use crate::event::test_events::{event, wake};

fn switch(timestamp_ns: u64, outgoing: u64, incoming: u64) -> Event {
    switch_with_reason(timestamp_ns, outgoing, incoming, RunEnd::RunnableOther)
}
fn switch_with_reason(timestamp_ns: u64, outgoing: u64, incoming: u64, reason: RunEnd) -> Event {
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

fn threads(entries: &[(u64, i32)]) -> HashMap<u64, ThreadInfo> {
    entries
        .iter()
        .map(|&(thread_id, process_id)| {
            (
                thread_id,
                ThreadInfo {
                    process_id,
                    process_name: format!("p{process_id}"),
                },
            )
        })
        .collect()
}

// Two job-queue waits surround each worker's work. The caller waits first for
// the dispatcher's acknowledgement, then for the delegated worker's result.
fn delegated_reply_events() -> Vec<(Event, Vec<u64>)> {
    vec![
        (switch(0, 20, 10), vec![]),
        (
            switch_with_reason(1, 10, 11, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
        (
            switch_with_reason(2, 11, 20, RunEnd::Blocked),
            vec![110, 210, 211],
        ),
        (wake(10, 20, 10), vec![700]),
        (
            switch_with_reason(12, 20, 10, RunEnd::Blocked),
            vec![700, 800],
        ),
        (wake(15, 10, 11), vec![300]),
        (wake(18, 10, 20), vec![400]),
        (
            switch_with_reason(19, 10, 20, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
        (
            switch_with_reason(21, 20, 11, RunEnd::Blocked),
            vec![900, 901],
        ),
        // Posting another job is not a reply that ends worker 11's request.
        (wake(23, 11, 10), vec![300]),
        (wake(30, 11, 20), vec![500]),
        (
            switch_with_reason(31, 11, 10, RunEnd::Blocked),
            vec![110, 210, 211],
        ),
        (
            switch_with_reason(32, 10, 20, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
    ]
}

fn graph_with_workers(pid: i32, events: &[(Event, Vec<u64>)]) -> GraphBuilder {
    graph_with_targets(&[pid], events)
}

fn graph_with_targets(pids: &[i32], events: &[(Event, Vec<u64>)]) -> GraphBuilder {
    let mut trace_index = crate::trace_index::TraceIndex::default();
    for (event, stack) in events {
        if let Some(handle) = trace_index.event(event.clone()).unwrap() {
            trace_index.stack(
                &[handle],
                StackKind::User,
                stack.clone(),
                StackTiming::AtEvent,
            );
        }
    }
    let workers = crate::workers::Workers::discover(&trace_index);
    let mut graph = GraphBuilder::for_targets(pids, &trace_index.threads)
        .with_recurring_waits(Arc::new(trace_index.recurring_waits()))
        .with_workers(Arc::new(workers));
    for (event, stack) in events {
        if let Some(handle) = graph.event(event.clone()).unwrap() {
            graph.stack(
                &[handle],
                StackKind::User,
                stack.clone(),
                StackTiming::AtEvent,
            );
        }
    }
    graph.finalize();
    graph
}

#[test]
fn a_second_switch_in_does_not_supply_a_missing_cpu_switch_out() {
    let mut graph = GraphBuilder::new(1, "target".into(), &threads(&[(10, 1), (20, 2), (30, 2)]));
    let mut index = crate::trace_index::TraceIndex::default();
    let first = switch(10, 20, 10);
    let mut second = switch(20, 30, 10);
    second.cpu_id = 1;
    let mut last = switch_with_reason(30, 10, 20, RunEnd::Blocked);
    last.cpu_id = 1;
    for event in [first, second, last] {
        graph.event(event.clone()).unwrap();
        index.event(event).unwrap();
    }
    assert_eq!(graph.target_cpu_work_ns(), 10);
    assert_eq!(crate::findings::cpu_findings(&graph).total_ns, 10);
    assert_eq!(
        index
            .process_summaries()
            .iter()
            .find(|process| process.process_id == 1)
            .unwrap()
            .cpu_ns,
        10
    );
}

#[test]
fn joined_target_follows_internal_handoffs_and_external_dependencies() {
    for dependency in [false, true] {
        let mut graph =
            GraphBuilder::for_targets(&[1, 3], &threads(&[(10, 1), (20, 2), (30, 3), (40, 4)]))
                .with_workers(Arc::default());
        for event in [
            wake(10, 20, 10),
            switch_with_reason(12, 20, 10, RunEnd::Blocked),
            wake(15, 10, 30),
            switch_with_reason(16, 10, 30, RunEnd::Blocked),
        ] {
            graph.event(event).unwrap();
        }
        assert_eq!(graph.client_roots, 1);
        if dependency {
            for event in [
                wake(17, 30, 40),
                switch_with_reason(18, 30, 40, RunEnd::Blocked),
                wake(19, 40, 30),
                switch_with_reason(20, 40, 30, RunEnd::Blocked),
            ] {
                graph.event(event).unwrap();
            }
        }
        for event in [
            wake(21, 30, 10),
            switch_with_reason(22, 30, 10, RunEnd::Blocked),
            wake(30, 10, 20),
            switch_with_reason(31, 10, 20, RunEnd::Blocked),
        ] {
            graph.event(event).unwrap();
        }
        let call = graph.confident_round_trips().next().unwrap();
        assert_eq!((call.start_ns, call.response_wake_ns), (10, 30));
        assert_eq!(graph.critical_path_ns(call), Some(20));
        let mut expected = vec![(2, 20), (1, 10), (3, 30)];
        if dependency {
            expected.extend([(4, 40), (3, 30)]);
        }
        expected.extend([(1, 10), (2, 20)]);
        assert_eq!(graph.round_trip_route(call), expected);
        assert_eq!(graph.target_cpu_work_ns(), if dependency { 17 } else { 19 });
    }
}

#[test]
fn joined_target_waits_for_every_members_last_contribution_before_fallback() {
    let mut graph = GraphBuilder::for_targets(&[1, 3], &threads(&[(10, 1), (20, 2), (30, 3)]))
        .with_workers(Arc::default());
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(15, 10, 30),
        switch_with_reason(16, 10, 30, RunEnd::Blocked),
        switch_with_reason(25, 30, 20, RunEnd::Blocked),
        wake(50, 20, 10),
    ] {
        graph.event(event).unwrap();
    }
    let burst = graph.confident_fallback_bursts().next().unwrap();
    assert_eq!((burst.start_ns, burst.end_ns), (10, 25));
    assert_eq!(graph.fallback_critical_path_ns(burst), Some(15));
}

#[test]
fn exiting_one_joined_member_keeps_other_members_calls_open() {
    let mut graph = GraphBuilder::for_targets(&[1, 3], &threads(&[(10, 1), (20, 2), (30, 3)]))
        .with_workers(Arc::default());
    let mut exit = event(23, 10, EventKind::ProcessExit);
    exit.process_id = 1;
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(15, 10, 30),
        switch_with_reason(16, 10, 30, RunEnd::Blocked),
        exit,
        wake(30, 30, 20),
        switch_with_reason(31, 30, 20, RunEnd::Blocked),
    ] {
        graph.event(event).unwrap();
    }
    let call = graph.confident_round_trips().next().unwrap();
    assert_eq!((call.start_ns, call.response_wake_ns), (10, 30));
    assert!(graph.fallback_bursts.is_empty());
    let mut exit = event(40, 30, EventKind::ProcessExit);
    exit.process_id = 3;
    graph.event(exit).unwrap();
    graph.event(wake(50, 20, 30)).unwrap();
    assert_eq!(graph.last_timestamp_ns, 40);
}

#[test]
fn joined_dispatcher_and_worker_keep_the_delegated_result_after_acknowledgement() {
    let mut events = delegated_reply_events();
    for (event, _) in &mut events {
        if event.thread_id == 11 {
            event.process_id = 3;
        }
    }
    let graph = graph_with_targets(&[1, 3], &events);
    let call = graph.confident_round_trips().next().unwrap();
    assert_eq!((call.start_ns, call.response_wake_ns), (10, 30));
    assert_eq!(
        graph.round_trip_route(call),
        [(2, 20), (1, 10), (3, 11), (2, 20)]
    );
}

#[test]
fn delegated_worker_result_completes_after_the_dispatchers_early_reply() {
    let graph = graph_with_workers(1, &delegated_reply_events());
    let trips = graph.confident_round_trips().collect::<Vec<_>>();
    assert_eq!(trips.len(), 1);
    assert_eq!((trips[0].start_ns, trips[0].response_wake_ns), (10, 30));
    assert_eq!(
        graph.round_trip_route(trips[0]),
        [(2, 20), (1, 10), (1, 11), (2, 20)]
    );
}

#[test]
fn a_delegated_worker_need_not_reply_to_its_dispatcher() {
    let mut events = delegated_reply_events();
    events.retain(|(event, _)| event.timestamp_ns != 23);
    let graph = graph_with_workers(1, &events);
    assert!(graph.workers.activations.contains(&(10, 11, 15)));
    let call = graph
        .completed_call_paths()
        .find(|call| call.start_ns == 10)
        .unwrap();
    assert_eq!(call.response_wake_ns, 30);
    assert_eq!(
        graph.round_trip_route(call),
        [(2, 20), (1, 10), (1, 11), (2, 20)]
    );
    assert!(
        graph
            .completed_call_paths()
            .all(|call| call.response_wake_ns != 18)
    );
}

#[test]
fn a_delegated_job_can_span_three_processes() {
    let mut events = delegated_reply_events();
    events.retain(|(event, _)| event.timestamp_ns != 23);
    for (event, _) in &mut events {
        if event.thread_id == 11 {
            event.process_id = 3;
        }
    }
    let graph = graph_with_workers(1, &events);
    let call = graph
        .completed_call_paths()
        .find(|call| call.start_ns == 10)
        .unwrap();
    assert_eq!(call.response_wake_ns, 30);
    assert_eq!(
        graph.round_trip_route(call),
        [(2, 20), (1, 10), (3, 11), (2, 20)]
    );
}

#[test]
fn a_delegated_result_can_return_through_the_dispatcher() {
    let mut events = delegated_reply_events();
    events.retain(|(event, _)| event.timestamp_ns < 20);
    events.extend([
        (
            switch_with_reason(21, 20, 11, RunEnd::Blocked),
            vec![900, 901],
        ),
        (wake(25, 11, 10), vec![500]),
        (
            switch_with_reason(26, 11, 10, RunEnd::Blocked),
            vec![110, 210, 211],
        ),
        (wake(30, 10, 20), vec![400]),
        (
            switch_with_reason(31, 10, 20, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
    ]);
    let graph = graph_with_workers(1, &events);
    let call = graph
        .completed_call_paths()
        .find(|call| call.start_ns == 10)
        .unwrap();
    assert_eq!(call.response_wake_ns, 30);
    assert_eq!(
        graph.round_trip_route(call),
        [(2, 20), (1, 10), (1, 11), (1, 10), (2, 20)]
    );
    assert!(
        graph
            .completed_call_paths()
            .all(|call| call.response_wake_ns != 18)
    );
}

#[test]
#[ignore = "worker discovery needs separate histories for a reply and a new job; see docs/direct-interceptor-contribution.md"]
fn a_reply_to_an_idle_worker_can_also_start_a_delegated_job() {
    let mut events = delegated_reply_events();
    events.retain(|(event, _)| event.timestamp_ns < 23);
    events.splice(
        0..0,
        [
            (switch(0, 0, 12), vec![]),
            (
                switch_with_reason(0, 12, 20, RunEnd::Blocked),
                vec![100, 200, 201],
            ),
        ],
    );
    events.extend([
        // Worker 11 returns to dispatcher 10, which is receiving new jobs.
        // The same wake also starts work that 10 delegates to worker 12.
        (wake(23, 11, 10), vec![300]),
        (
            switch_with_reason(24, 11, 10, RunEnd::Blocked),
            vec![300, 800, 801],
        ),
        (wake(25, 10, 12), vec![400]),
        (wake(26, 10, 11), vec![500]),
        (
            switch_with_reason(27, 10, 11, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
        (
            switch_with_reason(29, 11, 12, RunEnd::Blocked),
            vec![900, 901],
        ),
        (wake(30, 12, 11), vec![600]),
        (
            switch_with_reason(31, 12, 11, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
        (wake(35, 11, 20), vec![700]),
        (
            switch_with_reason(36, 11, 20, RunEnd::Blocked),
            vec![110, 210, 211],
        ),
    ]);
    for (event, _) in &mut events {
        if event.thread_id == 11 {
            event.process_id = 3;
        } else if event.thread_id == 12 {
            event.process_id = 1;
        }
    }
    let graph = graph_with_workers(1, &events);
    assert!(graph.workers.replies.contains(&(11, 10, 23)));
    assert!(graph.workers.activations.contains(&(11, 10, 23)));
    assert_eq!(
        graph.workers.returns.get(&(11, 10, 23)),
        Some(&(12, 11, 30))
    );
    assert_eq!(
        graph.workers.returns.get(&(20, 10, 10)),
        Some(&(11, 20, 35))
    );
    for (caller, start, end) in [(20, 10, 35), (11, 23, 30)] {
        let call = graph
            .completed_call_paths()
            .find(|call| call.client_thread_id == caller && call.start_ns == start)
            .expect("both the earlier call and the new job must complete");
        assert_eq!(call.response_wake_ns, end);
    }
}

#[test]
fn a_delegated_reply_keeps_other_worker_branches_until_their_own_returns() {
    let mut events = delegated_reply_events();
    events.retain(|(event, _)| event.timestamp_ns < 23);
    // Establish 11's receive stack with a prior job that replies directly.
    events.splice(
        3..3,
        [
            (wake(3, 20, 11), vec![700]),
            (switch(4, 20, 11), vec![]),
            (wake(5, 11, 20), vec![500]),
            (
                switch_with_reason(6, 11, 20, RunEnd::Blocked),
                vec![110, 210, 211],
            ),
        ],
    );
    for (thread, stack) in [(12, vec![120, 220, 221]), (13, vec![130, 230, 231])] {
        events.splice(
            0..0,
            [
                (switch(0, 0, thread), vec![]),
                (switch_with_reason(0, thread, 20, RunEnd::Blocked), stack),
            ],
        );
    }
    events.extend([
        (wake(23, 11, 12), vec![600]),
        (switch(24, 11, 12), vec![]),
        (wake(25, 12, 20), vec![500]),
        (
            switch_with_reason(26, 12, 20, RunEnd::Blocked),
            vec![120, 220, 221],
        ),
        (
            switch_with_reason(27, 20, 11, RunEnd::Blocked),
            vec![900, 901],
        ),
        (wake(30, 11, 13), vec![600]),
        (
            switch_with_reason(31, 11, 13, RunEnd::Blocked),
            vec![110, 210, 211],
        ),
        (wake(40, 13, 20), vec![500]),
        (
            switch_with_reason(41, 13, 20, RunEnd::Blocked),
            vec![130, 230, 231],
        ),
        // Later work from the returning worker belongs to a new job.
        (
            switch_with_reason(42, 20, 13, RunEnd::Blocked),
            vec![900, 901],
        ),
        (wake(50, 13, 20), vec![500]),
    ]);
    for (event, _) in &mut events {
        if [12, 13].contains(&event.thread_id) {
            event.process_id = 1;
        }
    }
    let graph = graph_with_workers(1, &events);
    let calls: Vec<_> = graph
        .completed_call_paths()
        .filter(|c| c.start_ns == 10)
        .collect();
    assert_eq!(calls.len(), 2);
    for (end, worker) in [(25, 12), (40, 13)] {
        let call = calls.iter().find(|c| c.response_wake_ns == end).unwrap();
        assert_eq!(
            graph.round_trip_route(call),
            [(2, 20), (1, 10), (1, 11), (1, worker), (2, 20)]
        );
        assert_eq!(graph.critical_path_ns(call), Some(end - 10));
        assert!(call.client_run_ns.is_some());
    }
    assert!(!graph.roots.iter().find(|r| r.start_ns == 10).unwrap().open);
    let findings = crate::findings::completed_latency_findings(&graph, usize::MAX);
    let finding = findings.iter().find(|f| f.start == 10).unwrap();
    assert_eq!((finding.count, finding.total), (1, 30));
    let details = crate::findings::latency_finding_details(&graph, finding);
    assert_eq!(
        (details.patterns[0].count, details.patterns[0].total_span_ns),
        (1, 30)
    );
}

#[test]
fn a_later_worker_wake_does_not_extend_its_completed_delegated_job() {
    let mut events = delegated_reply_events();
    events.retain(|(event, _)| event.timestamp_ns != 23 && event.timestamp_ns != 31);
    events.extend([
        (
            switch_with_reason(34, 20, 11, RunEnd::Blocked),
            vec![900, 901],
        ),
        (wake(40, 11, 20), vec![500]),
        (
            switch_with_reason(41, 11, 20, RunEnd::Blocked),
            vec![110, 210, 211],
        ),
    ]);
    let graph = graph_with_workers(1, &events);
    assert_eq!(
        graph.workers.returns.get(&(20, 10, 10)),
        Some(&(11, 20, 30))
    );
    let call = graph
        .completed_call_paths()
        .find(|call| call.start_ns == 10)
        .unwrap();
    assert_eq!(call.response_wake_ns, 30);
}

#[test]
fn full_user_receive_stacks_are_shared_only_within_the_same_process() {
    let mut events = delegated_reply_events();
    // Worker 12 is captured entering the queue only once. Worker 11's
    // demonstrated full receive stack identifies that same queue on 12.
    events.extend([
        (switch(33, 20, 12), vec![]),
        (
            switch_with_reason(35, 12, 20, RunEnd::Blocked),
            vec![110, 210, 211],
        ),
        (wake(40, 10, 12), vec![300]),
        (wake(45, 12, 20), vec![500]),
    ]);
    for (event, _) in &mut events {
        if event.thread_id == 12 {
            event.process_id = 1;
        }
    }
    assert!(
        graph_with_workers(1, &events)
            .workers
            .activations
            .contains(&(10, 12, 40))
    );
    for (event, _) in &mut events {
        if event.thread_id == 12 {
            event.process_id = 3;
        }
    }
    assert!(
        !graph_with_workers(1, &events)
            .workers
            .activations
            .contains(&(10, 12, 40))
    );
}

#[test]
fn overlapping_delegated_jobs_from_one_caller_finish_separately() {
    let mut events = delegated_reply_events();
    events.retain(|(event, _)| event.timestamp_ns < 20);
    events.splice(
        0..0,
        [
            (switch(0, 0, 12), vec![]),
            (
                switch_with_reason(0, 12, 20, RunEnd::Blocked),
                vec![120, 220, 221],
            ),
        ],
    );
    events.extend([
        (wake(20, 20, 10), vec![700]),
        (
            switch_with_reason(21, 20, 11, RunEnd::Blocked),
            vec![900, 901],
        ),
        (switch(24, 11, 10), vec![]),
        (wake(25, 10, 12), vec![300]),
        (wake(28, 10, 20), vec![400]),
        (
            switch_with_reason(29, 10, 20, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
        (
            switch_with_reason(31, 20, 12, RunEnd::Blocked),
            vec![900, 901],
        ),
        (wake(40, 12, 20), vec![500]),
        (
            switch_with_reason(41, 12, 20, RunEnd::Blocked),
            vec![120, 220, 221],
        ),
        (
            switch_with_reason(43, 20, 11, RunEnd::Blocked),
            vec![900, 901],
        ),
        (wake(50, 11, 20), vec![500]),
        (
            switch_with_reason(51, 11, 20, RunEnd::Blocked),
            vec![110, 210, 211],
        ),
    ]);
    for (event, _) in &mut events {
        if event.thread_id == 12 {
            event.process_id = 1;
        }
    }
    let graph = graph_with_workers(1, &events);
    let calls = graph
        .completed_call_paths()
        .filter(|call| call.client_thread_id == 20)
        .collect::<Vec<_>>();
    assert_eq!(calls.len(), 2);
    for (start, end, worker) in [(10, 50, 11), (20, 40, 12)] {
        let call = calls.iter().find(|call| call.start_ns == start).unwrap();
        assert_eq!(call.response_wake_ns, end);
        assert_eq!(
            graph.round_trip_route(call),
            [(2, 20), (1, 10), (1, worker), (2, 20)]
        );
    }
}

#[test]
fn delegated_reply_does_not_open_a_request_in_the_reverse_direction() {
    let graph = graph_with_workers(2, &delegated_reply_events());
    assert_eq!(graph.client_roots, 0);
    assert_eq!(graph.confident_round_trips().count(), 0);
    assert_eq!(graph.confident_fallback_bursts().count(), 0);
}

#[test]
fn successive_delegated_jobs_have_separate_completed_paths() {
    let mut events = delegated_reply_events();
    events.extend([
        (wake(70, 20, 10), vec![700]),
        (
            switch_with_reason(72, 20, 10, RunEnd::Blocked),
            vec![700, 800],
        ),
        (wake(75, 10, 11), vec![300]),
        (wake(78, 10, 20), vec![400]),
        (
            switch_with_reason(79, 10, 20, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
        (
            switch_with_reason(81, 20, 11, RunEnd::Blocked),
            vec![900, 901],
        ),
        (wake(83, 11, 10), vec![300]),
        (wake(90, 11, 20), vec![500]),
        (
            switch_with_reason(91, 11, 10, RunEnd::Blocked),
            vec![110, 210, 211],
        ),
        (
            switch_with_reason(92, 10, 20, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
    ]);
    let graph = graph_with_workers(1, &events);
    let trips = graph.confident_round_trips().collect::<Vec<_>>();
    assert_eq!(trips.len(), 2);
    assert_eq!((trips[0].start_ns, trips[0].response_wake_ns), (10, 30));
    assert_eq!((trips[1].start_ns, trips[1].response_wake_ns), (70, 90));
}

#[test]
fn a_recurring_callers_reply_wait_is_not_a_worker_job_queue() {
    let mut events = delegated_reply_events();
    // Reusing a receive site for both the acknowledgement and final result
    // does not turn the caller into a worker receiving jobs from its callees.
    events
        .iter_mut()
        .filter(|(event, _)| matches!(event.timestamp_ns, 12 | 21))
        .for_each(|(_, stack)| *stack = vec![700, 800]);
    let graph = graph_with_workers(1, &events);
    let trips = graph.confident_round_trips().collect::<Vec<_>>();
    assert_eq!(trips.len(), 1);
    assert_eq!((trips[0].start_ns, trips[0].response_wake_ns), (10, 30));
    assert_eq!(graph_with_workers(2, &events).client_roots, 0);
}

#[test]
fn target_initiated_work_does_not_start_a_call() {
    let graph = graph_with_workers(2, &delegated_reply_events());
    assert_eq!(graph.client_roots, 0);
    assert!(graph.completed_call_paths().next().is_none());
}

#[test]
fn repeated_service_replies_do_not_identify_the_client_as_a_worker() {
    let events = [
        (switch(0, 20, 10), vec![]),
        (wake(1, 10, 20), vec![700]),
        (
            switch_with_reason(2, 10, 20, RunEnd::Blocked),
            vec![100, 200, 300],
        ),
        (wake(4, 20, 10), vec![800]),
        (switch(5, 20, 10), vec![]),
        (wake(6, 10, 20), vec![700]),
        (
            switch_with_reason(7, 10, 20, RunEnd::Blocked),
            vec![100, 200, 300],
        ),
        (wake(9, 20, 10), vec![800]),
        (switch(10, 20, 10), vec![]),
        (wake(11, 10, 20), vec![700]),
        (
            switch_with_reason(12, 10, 20, RunEnd::Blocked),
            vec![100, 200, 300],
        ),
    ];
    let graph = graph_with_workers(1, &events);
    assert!(
        graph
            .workers
            .activations
            .iter()
            .all(|&(_, thread, _)| thread != 10)
    );
    assert!(
        graph
            .workers
            .job_ends
            .iter()
            .all(|&(thread, _)| thread != 10)
    );
}

#[test]
fn indirect_replies_do_not_turn_callback_waits_into_job_queues() {
    for preempted in [false, true] {
        let mut events = vec![
            (switch(0, 30, 10), vec![]),
            (
                switch_with_reason(1, 10, 30, RunEnd::Blocked),
                vec![100, 200, 201, 202],
            ),
        ];
        for start in [10, 100] {
            events.extend([
                (wake(start, 30, 10), vec![500]),
                (
                    switch_with_reason(start + 2, 30, 10, RunEnd::Blocked),
                    vec![500, 501],
                ),
                (wake(start + 4, 10, 11), vec![300, 400, 401, 200, 201, 202]),
            ]);
            if preempted {
                events.extend([
                    (
                        switch_with_reason(start + 4, 10, 11, RunEnd::Preempted),
                        vec![],
                    ),
                    (switch(start + 5, 11, 10), vec![]),
                ]);
            }
            events.extend([
                (
                    switch_with_reason(start + 6, 10, 11, RunEnd::Blocked),
                    vec![300, 400, 401, 200, 201, 202],
                ),
                (wake(start + 7, 11, 20), vec![600]),
                (switch(start + 8, 11, 20), vec![]),
                (wake(start + 10, 20, 10), vec![700]),
                (switch(start + 11, 20, 10), vec![]),
                (wake(start + 13, 10, 30), vec![800]),
                (
                    switch_with_reason(start + 14, 10, 30, RunEnd::Blocked),
                    vec![100, 200, 201, 202],
                ),
            ]);
        }
        events.push((wake(200, 30, 0), vec![500]));
        let graph = graph_with_workers(1, &events);
        for start in [10, 100] {
            assert!(graph.workers.replies.contains(&(20, 10, start + 10)));
            assert!(!graph.workers.activations.contains(&(20, 10, start + 10)));
            assert!(!graph.workers.job_ends.contains(&(10, start + 6)));
            assert!(graph.workers.job_waits.contains(&(10, start + 6)));
            assert!(graph.workers.job_ends.contains(&(10, start + 14)));
            assert!(!graph.workers.job_waits.contains(&(10, start + 14)));
        }
        assert!(
            graph
                .completed_call_paths()
                .all(|call| call.client_thread_id != 20)
        );
        for start in [10, 100] {
            let call = graph
                .completed_call_paths()
                .find(|call| call.start_ns == start && call.client_thread_id == 30)
                .unwrap();
            assert_eq!(call.response_wake_ns, start + 13);
        }
    }
}

#[test]
fn a_helper_notification_does_not_close_a_callees_running_branch() {
    let mut graph = GraphBuilder::new(1, "target".into(), &threads(&[(10, 1), (11, 1), (20, 2)]))
        .with_workers(Arc::default());
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(15, 10, 11),
        wake(20, 11, 20),
        switch(21, 10, 20),
        switch_with_reason(25, 20, 10, RunEnd::Blocked),
        wake(30, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    assert!(
        graph
            .round_trips
            .iter()
            .all(|trip| trip.response_wake_ns != 20)
    );
    assert!(
        graph
            .round_trips
            .iter()
            .any(|trip| trip.start_ns == 10 && trip.response_wake_ns == 30)
    );
}

#[test]
fn workers_can_receive_jobs_at_multiple_demonstrated_wait_sites() {
    let events = [
        (switch(0, 20, 10), vec![]),
        (
            switch_with_reason(1, 10, 20, RunEnd::Blocked),
            vec![100, 200, 300],
        ),
        (wake(10, 20, 10), vec![700]),
        (
            switch_with_reason(12, 20, 10, RunEnd::Blocked),
            vec![700, 800],
        ),
        (wake(18, 10, 20), vec![800]),
        (
            switch_with_reason(19, 10, 20, RunEnd::Blocked),
            vec![100, 200, 300],
        ),
        (wake(30, 20, 10), vec![700]),
        (
            switch_with_reason(31, 20, 10, RunEnd::Blocked),
            vec![700, 800],
        ),
        (wake(32, 10, 20), vec![800]),
        (
            switch_with_reason(33, 10, 20, RunEnd::Blocked),
            vec![101, 201, 301, 400],
        ),
        (wake(40, 20, 10), vec![700]),
        (
            switch_with_reason(41, 20, 10, RunEnd::Blocked),
            vec![700, 800],
        ),
        (wake(45, 10, 20), vec![800]),
        (
            switch_with_reason(46, 10, 20, RunEnd::Blocked),
            vec![101, 201, 301, 400],
        ),
        (wake(50, 20, 11), vec![900]),
    ];
    let graph = graph_with_workers(1, &events);
    for time in [1, 19, 33, 46] {
        assert!(graph.workers.job_ends.contains(&(10, time)));
    }
}

#[test]
fn a_process_exit_does_not_extend_a_job_through_its_idle_wait() {
    let workers = crate::workers::Workers {
        job_ends: HashSet::from([(10, 22)]),
        ..Default::default()
    };
    let mut graph = GraphBuilder::new(1, "worker".into(), &threads(&[(10, 1), (20, 2)]))
        .with_workers(Arc::new(workers));
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(20, 10, 20),
        switch_with_reason(22, 10, 20, RunEnd::Blocked),
        switch_with_reason(24, 20, 0, RunEnd::Blocked),
        wake(30, 0, 10),
        switch(32, 0, 10),
        event(
            40,
            10,
            EventKind::Wake {
                wakee: 20,
                waker: Some(10),
                reason: Some(WakeReason::ThreadExit),
            },
        ),
    ] {
        graph.event(event).unwrap();
    }
    let call = graph
        .completed_call_paths()
        .find(|trip| trip.start_ns == 10)
        .unwrap();
    assert_eq!(call.response_wake_ns, 20);
    assert_eq!(graph.critical_path_ns(call), Some(10));
    assert!(
        graph
            .completed_call_paths()
            .all(|trip| trip.response_wake_ns != 40)
    );
}

#[test]
fn target_delegation_preserves_the_outside_call() {
    let mut graph = GraphBuilder::new(1, "target".into(), &threads(&[(10, 1), (20, 2), (30, 3)]))
        .with_workers(Arc::default());
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(15, 10, 30),
        switch_with_reason(16, 10, 30, RunEnd::Blocked),
    ] {
        graph.event(event).unwrap();
    }
    // At 20, the enclosing call can follow thread 10's wait or thread 30's
    // work. Both cover 10 ns since its start; the wake should select thread 30.
    let waiting = graph.candidates(graph.active_by_thread[&10], 20);
    let waking = graph.candidates(graph.active_by_thread[&30], 20);
    assert_eq!(waiting.len(), 1);
    assert_eq!(waking.len(), 1);
    let enclosing = waking
        .iter()
        .find(|path| path.root == waiting[0].root)
        .unwrap();
    assert_eq!(waiting[0].score_ns, 10);
    assert_eq!(enclosing.score_ns, waiting[0].score_ns);

    graph.event(wake(20, 30, 10)).unwrap();
    let resumed = &graph.nodes[graph.active_by_thread[&10]];
    assert_eq!(resumed.paths.len(), 1);
    let predecessor = resumed.paths[0].predecessor.as_ref().unwrap();
    assert_eq!(graph.nodes[predecessor.node.get() - 1].thread_id, 30);
    assert_eq!(resumed.paths[0].score_before_ns, 10);
    for event in [
        switch_with_reason(21, 30, 10, RunEnd::Blocked),
        wake(30, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    let outer = graph.round_trips.first().unwrap();
    assert_eq!((outer.start_ns, outer.response_wake_ns), (10, 30));
    assert_eq!(graph.critical_path_ns(outer), Some(20));
    assert_eq!(
        graph.round_trip_route(outer),
        [(2, 20), (1, 10), (3, 30), (1, 10), (2, 20)]
    );
    assert!(outer.request_scoped);
    assert!(graph.call_paths.is_empty());
}

#[test]
fn scoped_and_context_branches_keep_their_own_predecessors() {
    let mut graph = GraphBuilder::new(1, "target".into(), &threads(&[(10, 1), (20, 2)]))
        .with_workers(Arc::default());
    graph.event(wake(10, 20, 10)).unwrap();
    graph
        .event(switch_with_reason(12, 20, 10, RunEnd::Blocked))
        .unwrap();
    let node = graph.active_by_thread[&10];
    let mut alternative = graph.nodes[node].paths[0].clone();
    alternative.linked = false;
    alternative.score_before_ns = 100;
    graph.nodes[node].paths =
        vec![graph.nodes[node].paths[0].clone(), alternative].into_boxed_slice();
    graph.event(switch(15, 10, 10)).unwrap();
    graph.event(wake(20, 10, 20)).unwrap();
    let scoped = graph.completed_call_paths().next().unwrap();
    assert_eq!(graph.critical_path_ns(scoped), Some(10));
    let context = graph.round_trips.first().unwrap();
    assert!(!context.request_scoped);
    assert_eq!(graph.critical_path_ns(context), Some(108));
    assert_ne!(
        scoped.terminal.as_ref().unwrap().path,
        context.terminal.as_ref().unwrap().path
    );
}

#[test]
fn a_trained_worker_keeps_jobs_that_block_internally() {
    let mut events = delegated_reply_events();
    let final_reply = events
        .iter()
        .position(|(event, _)| event.timestamp_ns == 30)
        .unwrap();
    events.splice(
        final_reply..final_reply,
        [
            (
                switch_with_reason(25, 11, 10, RunEnd::Blocked),
                vec![110, 210, 999, 900],
            ),
            (wake(27, 10, 11), vec![300]),
            (
                switch_with_reason(28, 10, 11, RunEnd::Blocked),
                vec![100, 200, 201],
            ),
        ],
    );
    // Learn worker 11's outer job wait from an earlier complete call. Its
    // later delegated job uses the same queue but also blocks inside the job.
    for (event, _) in &mut events {
        event.timestamp_ns += 10;
    }
    events.splice(
        0..0,
        [
            (switch(0, 20, 11), vec![]),
            (
                switch_with_reason(2, 11, 10, RunEnd::Blocked),
                vec![110, 210, 211],
            ),
            (wake(3, 10, 11), vec![300]),
            (
                switch_with_reason(4, 10, 11, RunEnd::Blocked),
                vec![100, 200, 201],
            ),
            (wake(5, 11, 10), vec![300]),
            (
                switch_with_reason(6, 11, 20, RunEnd::Blocked),
                vec![110, 210, 211],
            ),
        ],
    );
    let graph = graph_with_workers(1, &events);
    let trips = graph.confident_round_trips().collect::<Vec<_>>();
    assert_eq!(trips.len(), 1);
    assert_eq!((trips[0].start_ns, trips[0].response_wake_ns), (20, 40));
    assert!(trips[0].request_scoped);
    assert!(graph.workers.job_waits.contains(&(11, 35)));
    // An interrupt completion inside the demonstrated job retains its wait.
    events
        .iter_mut()
        .find(|(event, _)| event.timestamp_ns == 37)
        .unwrap()
        .0
        .kind = EventKind::Wake {
        wakee: 11,
        waker: None,
        reason: Some(WakeReason::InterruptContext),
    };
    let graph = graph_with_workers(1, &events);
    let trip = graph
        .completed_call_paths()
        .find(|trip| trip.start_ns == 20)
        .unwrap();
    assert_eq!(trip.response_wake_ns, 40);
    assert_eq!(graph.critical_path_ns(trip), Some(20));
}

#[test]
fn repeated_replies_from_one_worker_do_not_extend_a_completed_call() {
    let events = vec![
        (switch(0, 20, 10), vec![]),
        (
            switch_with_reason(1, 10, 20, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
        (wake(10, 20, 10), vec![700]),
        (
            switch_with_reason(12, 20, 10, RunEnd::Blocked),
            vec![700, 800],
        ),
        (wake(18, 10, 20), vec![400]),
        (switch(19, 10, 20), vec![]),
        (
            switch_with_reason(21, 20, 10, RunEnd::Blocked),
            vec![700, 800],
        ),
        (wake(30, 10, 20), vec![500]),
        (
            switch_with_reason(31, 10, 20, RunEnd::Blocked),
            vec![100, 200, 201],
        ),
    ];
    let graph = graph_with_workers(1, &events);
    let trips = graph.confident_round_trips().collect::<Vec<_>>();
    assert_eq!(trips.len(), 1);
    assert_eq!((trips[0].start_ns, trips[0].response_wake_ns), (10, 18));
}

#[test]
fn short_wait_stacks_leave_the_existing_reply_boundary_unchanged() {
    let mut events = delegated_reply_events();
    for (event, stack) in &mut events {
        if matches!(
            event.kind,
            EventKind::Switch {
                reason: RunEnd::Blocked,
                ..
            }
        ) {
            stack.truncate(2);
        }
    }
    let graph = graph_with_workers(1, &events);
    let trips = graph.confident_round_trips().collect::<Vec<_>>();
    assert_eq!(trips.len(), 1);
    assert_eq!((trips[0].start_ns, trips[0].response_wake_ns), (10, 18));
}

#[test]
#[ignore = "requires the saved trace.etl recording"]
fn recorded_worker_uses_each_demonstrated_dispatch_wait() {
    let trace = crate::Trace::open(std::path::Path::new("trace.etl"), 0).unwrap();
    let base = trace.index().first_timestamp_ns.unwrap();
    let graph = trace.analyze_target(5856).unwrap().graph;
    assert!(
        graph
            .workers
            .job_ends
            .contains(&(1296, base + 2_185_673_400)),
        "the demonstrated longer receive stack is also a job boundary"
    );
    assert!(
        graph.completed_call_paths().all(|trip| {
            trip.start_ns != base + 2_185_589_400 || trip.response_wake_ns < base + 3_046_146_400
        }),
        "the first job must not accumulate the later receive loop"
    );
}

#[test]
fn direct_blocking_switch_and_explicit_waker_need_no_platform_markers() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    // Trace context differs from the causal waker, and no wake reason is available.
    graph
        .event(event(
            10,
            99,
            EventKind::Wake {
                wakee: 10,
                waker: Some(20),
                reason: None,
            },
        ))
        .unwrap();
    graph
        .event(switch_with_reason(12, 20, 10, RunEnd::Blocked))
        .unwrap();
    graph.event(wake(20, 10, 20)).unwrap();
    let handle = graph
        .event(switch_with_reason(21, 10, 20, RunEnd::Blocked))
        .unwrap()
        .unwrap();
    graph.stack(
        &[handle],
        StackKind::User,
        vec![0x1234],
        StackTiming::AtEvent,
    );
    assert_eq!(graph.round_trips.len(), 1);
    assert_eq!(graph.round_trips[0].client_thread_id, 20);
    assert_eq!(graph.round_trips[0].response_wake_ns(), 10);
    let run = graph.complete_nodes(StateKind::Run).next().unwrap();
    assert_eq!(run.run_end, Some(RunEnd::Blocked));
    assert_eq!(run.user_stack, [0x1234]);
    assert_eq!(run.user_stack_timing, Some(StackTiming::AtEvent));
    assert!(!run.user_stack_expected); // Only the reader knows capture coverage.
}

#[test]
fn read_recheck_does_not_carry_a_request_into_its_callers_next_request() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        event(
            20,
            10,
            EventKind::Wake {
                wakee: 20,
                waker: Some(10),
                reason: Some(WakeReason::ConditionRecheck),
            },
        ),
        // The reply arrives while the caller is READY: no second wake.
        switch_with_reason(30, 10, 20, RunEnd::Blocked),
        // Caller receives the reply and sleeps between requests.
        switch_with_reason(34, 20, 0, RunEnd::Blocked),
        event(
            100,
            0,
            EventKind::Wake {
                wakee: 20,
                waker: None,
                reason: Some(WakeReason::InterruptContext),
            },
        ),
        switch(102, 0, 20),
        wake(110, 20, 10),
        switch_with_reason(112, 20, 10, RunEnd::Blocked),
        wake(120, 10, 20),
        switch_with_reason(122, 10, 20, RunEnd::Blocked),
    ] {
        graph.event(event).unwrap();
    }
    graph.finalize();
    assert_eq!(graph.client_roots, 2);
    assert_eq!(graph.fallback_bursts.len(), 1);
    let fallback = &graph.fallback_bursts[0];
    assert_eq!((fallback.start_ns, fallback.end_ns), (10, 30));
    assert_eq!(graph.round_trips.len(), 1);
    let trip = &graph.round_trips[0];
    assert_eq!(trip.start_ns, 110);
    assert_eq!(trip.response_wake_ns(), 10);
    for path in [
        graph.fallback_critical_path(fallback),
        graph.critical_path(trip),
    ] {
        assert!(
            path.iter()
                .all(|segment| graph.nodes[segment.node].thread_id == 10)
        );
    }
}

#[test]
fn a_recorded_condition_recheck_can_resume_and_reblock_before_completion() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        event(
            20,
            10,
            EventKind::Wake {
                wakee: 20,
                waker: Some(10),
                reason: Some(WakeReason::ConditionRecheck),
            },
        ),
        switch(22, 0, 20),
        // Another notification races with the caller's next switch-out.
        // The reader has no completed blocking stack for this new wait.
        wake(24, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    assert!(graph.round_trips.is_empty());
    graph
        .event(switch_with_reason(26, 20, 0, RunEnd::Blocked))
        .unwrap();
    graph.event(wake(40, 10, 20)).unwrap();
    assert_eq!(graph.confident_round_trips().count(), 1);
    assert_eq!(graph.round_trips[0].response_wake_ns(), 30);
    assert!(!graph.roots[0].client_resumed);
}

#[test]
fn client_resume_without_new_target_activation_can_still_complete() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        wake(100, 30, 20),
        event(
            101,
            0,
            EventKind::Wake {
                wakee: 10,
                waker: None,
                reason: Some(WakeReason::InterruptContext),
            },
        ),
        switch(102, 30, 20),
        switch_with_reason(110, 20, 10, RunEnd::Blocked),
        wake(120, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    assert_eq!(graph.round_trips.len(), 1);
    assert!(!graph.round_trips[0].ambiguous);
    assert_eq!(graph.confident_round_trips().count(), 1);
    assert!(graph.roots[0].client_resumed);
}

#[test]
fn new_external_target_activation_after_client_resume_starts_separate_path() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        wake(100, 30, 20),
        event(
            101,
            0,
            EventKind::Wake {
                wakee: 10,
                waker: None,
                reason: Some(WakeReason::InterruptContext),
            },
        ),
        switch(102, 30, 20),
        switch_with_reason(110, 20, 10, RunEnd::Blocked),
        switch_with_reason(112, 10, 30, RunEnd::Blocked),
        wake(115, 30, 10),
        switch(116, 30, 10),
        wake(120, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    assert_eq!(graph.round_trips.len(), 1);
    assert!(!graph.round_trips[0].ambiguous);
    assert_eq!(graph.confident_round_trips().count(), 1);
    assert_eq!(graph.client_roots, 2);
}

#[test]
fn linked_target_reactivation_after_client_resume_can_still_complete() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3), (40, 4)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(14, 10, 30),
        switch_with_reason(16, 10, 20, RunEnd::Blocked),
        switch_with_reason(20, 20, 40, RunEnd::Blocked),
        wake(30, 40, 20),
        switch_with_reason(32, 40, 20, RunEnd::Blocked),
        switch_with_reason(34, 20, 30, RunEnd::Blocked),
        wake(36, 30, 10),
        switch_with_reason(38, 30, 10, RunEnd::Blocked),
        wake(40, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    assert!(graph.roots[0].client_resumed);
    assert_eq!(graph.confident_round_trips().count(), 1);
}

#[test]
fn caller_preempted_before_blocking_can_still_complete() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Preempted),
        switch(15, 10, 20),
        switch_with_reason(18, 20, 10, RunEnd::Blocked),
        wake(20, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    assert_eq!(graph.confident_round_trips().count(), 1);
}

#[test]
fn wait_end_retains_recorded_reason_without_inventing_wake_edges() {
    for result in [
        None,
        Some(WakeReason::Awakened),
        Some(WakeReason::TimedOut),
        Some(WakeReason::Interrupted),
        Some(WakeReason::InterruptContext),
        Some(WakeReason::Restart),
        Some(WakeReason::Other(99)),
    ] {
        let threads = threads(&[(10, 1)]);
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        graph.event(switch(1, 20, 10)).unwrap();
        graph.event(event(4, 10, EventKind::Block)).unwrap();
        graph.event(switch(5, 10, 20)).unwrap();
        let expected = result.inspect(|&result| {
            let waker = (result == WakeReason::Awakened).then_some(20);
            graph
                .event(event(
                    10,
                    20,
                    EventKind::Wake {
                        wakee: 10,
                        waker,
                        reason: Some(result),
                    },
                ))
                .unwrap();
        });
        graph.event(switch(10, 20, 10)).unwrap();
        let wait = graph.complete_nodes(StateKind::Wait).next().unwrap();
        assert_eq!(wait.wake_reason, expected);
        assert_eq!(wait.duration_ns(), Some(5));
        if result != Some(WakeReason::Awakened) {
            assert!(graph.wake_sites.iter().all(|site| !site.has_waker));
            assert!(
                graph
                    .edges
                    .iter()
                    .all(|e| matches!(e.kind, EdgeKind::Continuation))
            );
            assert_eq!(graph.client_roots, 0);
        }
    }
}

#[test]
fn stack_handoff_switch_is_not_a_wake_or_client_root() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);
    let handoff = event(
        10,
        20,
        EventKind::Switch {
            incoming: 10,
            reason: RunEnd::RunnableOther,
            handoff: true,
        },
    );

    graph.event(handoff).unwrap();

    assert_eq!(graph.client_roots, 0);
    assert_eq!(graph.integrity.cross_process_wakes, 0);
    assert_eq!(graph.integrity.target_stack_handoff_switches, 1);
    assert!(graph.edges.is_empty());
    assert_eq!(graph.nodes.len(), 1);
    assert_eq!(graph.nodes[0].kind, StateKind::Run);
    assert!(graph.nodes[0].paths.is_empty());
}

#[test]
fn timer_expiration_does_not_attribute_interrupted_thread_as_waker() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);
    let timeout = event(
        10,
        20,
        EventKind::Wake {
            wakee: 10,
            waker: None,
            reason: Some(WakeReason::TimedOut),
        },
    );

    graph.event(timeout).unwrap();

    assert_eq!(graph.client_roots, 0);
    assert_eq!(graph.integrity.cross_process_wakes, 0);
    assert_eq!(graph.integrity.target_timer_expirations, 1);
    assert!(graph.edges.is_empty());
    assert_eq!(graph.nodes.len(), 1);
    assert_eq!(graph.nodes[0].kind, StateKind::Ready);
    assert!(graph.nodes[0].paths.is_empty());
}

#[test]
fn interrupt_wait_is_identified_without_losing_a_timed_round_trip() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads)
        .with_recurring_waits(Arc::new(HashSet::from([(10, 20)])));
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        event(
            120,
            30,
            EventKind::Wake {
                wakee: 10,
                waker: None,
                reason: Some(WakeReason::InterruptContext),
            },
        ),
        switch(121, 30, 10),
        wake(122, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    let trip = graph.confident_round_trips().next().unwrap();
    let latency = graph.critical_path_ns(trip).unwrap();
    assert!(latency > 0);
    assert!(graph.unlinked_wait_ns(trip) > latency / 2);
}

#[test]
fn classifies_preemption_and_gives_blocking_precedence() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    graph.event(switch(0, 20, 10)).unwrap();
    graph
        .event(switch_with_reason(10, 10, 20, RunEnd::Preempted))
        .unwrap();
    graph.event(switch(20, 20, 10)).unwrap();
    graph.event(event(25, 10, EventKind::Block)).unwrap();
    graph
        .event(switch_with_reason(30, 10, 20, RunEnd::Preempted))
        .unwrap();

    let runs: Vec<_> = graph.complete_nodes(StateKind::Run).collect();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].run_end, Some(RunEnd::Preempted));
    assert_eq!(runs[1].run_end, Some(RunEnd::Blocked));
}

#[test]
fn follows_nested_service_work_and_returns_to_exact_client() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3), (40, 4)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    graph.event(wake(10, 20, 10)).unwrap();
    graph.event(event(11, 20, EventKind::Block)).unwrap();
    graph.event(switch(12, 20, 10)).unwrap();
    graph.event(wake(15, 10, 30)).unwrap();
    graph.event(event(20, 10, EventKind::Block)).unwrap();
    graph.event(switch(21, 10, 30)).unwrap();
    graph.event(wake(25, 30, 10)).unwrap();
    graph.event(event(26, 30, EventKind::Block)).unwrap();
    graph.event(switch(27, 30, 10)).unwrap();
    graph.event(wake(30, 10, 40)).unwrap();
    graph.event(event(35, 10, EventKind::Block)).unwrap();
    graph.event(switch(36, 10, 40)).unwrap();
    graph.event(wake(40, 40, 10)).unwrap();
    graph.event(event(41, 40, EventKind::Block)).unwrap();
    graph.event(switch(42, 40, 10)).unwrap();
    graph.event(wake(45, 10, 30)).unwrap();
    graph.event(event(50, 10, EventKind::Block)).unwrap();
    graph.event(switch(51, 10, 30)).unwrap();
    graph.event(wake(55, 30, 10)).unwrap();
    graph.event(event(56, 30, EventKind::Block)).unwrap();
    graph.event(switch(57, 30, 10)).unwrap();
    graph.event(wake(60, 10, 20)).unwrap();
    graph.event(switch(61, 10, 20)).unwrap();
    graph.finalize();

    assert_eq!(graph.round_trips.len(), 1);
    let trip = graph
        .confident_round_trips()
        .find(|trip| trip.client_thread_id == 20)
        .unwrap();
    assert_eq!(trip.start_ns, 10);
    assert_eq!(trip.response_wake_ns(), 50);
    assert_eq!(trip.client_resume_ns(), Some(51));
    assert_eq!(trip.client_thread_id, 20);
    assert_eq!(graph.target_cpu_work_ns(), 31);
    assert_eq!(graph.dependency_cpu_work_ns(), 18);
    assert_eq!(graph.integrity.cross_process_wakes, 7);
    assert_eq!(graph.client_roots, 1);
    assert_eq!(graph.confident_round_trips().count(), 1);
    assert_eq!(graph.censored_root_count(), 0);
    assert!(graph.fallback_bursts.is_empty());
    let processes: HashSet<_> = graph
        .critical_path(trip)
        .iter()
        .map(|segment| graph.nodes[segment.node].process_id)
        .collect();
    assert!(processes.contains(&3));
    assert!(processes.contains(&4));
}

#[test]
fn worker_return_does_not_start_a_reverse_request() {
    for reason in [None, Some(WakeReason::ConditionRecheck)] {
        let threads = threads(&[(10, 1), (20, 2), (30, 3)]);
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        for event in [
            wake(1, 20, 10),
            switch(2, 20, 10),
            event(
                3,
                10,
                EventKind::Wake {
                    wakee: 30,
                    waker: Some(10),
                    reason,
                },
            ),
            switch_with_reason(4, 10, 30, RunEnd::Blocked),
            wake(5, 30, 10),
        ] {
            graph.event(event).unwrap();
        }

        let ready = &graph.nodes[graph.active_by_thread[&10]];
        let clients: HashSet<_> = ready
            .paths
            .iter()
            .map(|path| graph.roots[path.root as usize].client_thread_id)
            .collect();
        assert_eq!(clients, HashSet::from([20]));
        assert!(ready.paths.iter().all(|path| !path.ambiguous));
    }
}

#[test]
fn a_worker_reply_before_the_first_request_does_not_start_a_reverse_path() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        switch(0, 20, 10),
        wake(1, 10, 20),
        switch_with_reason(2, 10, 20, RunEnd::Blocked),
        wake(3, 20, 10),
        switch_with_reason(4, 20, 10, RunEnd::Blocked),
    ] {
        graph.event(event).unwrap();
    }
    assert_eq!(graph.client_roots, 0);
    graph
        .event(switch_with_reason(5, 10, 20, RunEnd::Blocked))
        .unwrap();
    graph.event(wake(10, 20, 10)).unwrap();
    assert_eq!(graph.client_roots, 1);
    assert_eq!(graph.roots[0].start_ns, 10);
}

#[test]
fn returning_worker_does_not_carry_its_idle_wait_into_later_work() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3), (40, 4)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(15, 10, 30),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        wake(25, 30, 10),
        switch_with_reason(26, 30, 10, RunEnd::Blocked),
        switch_with_reason(30, 10, 40, RunEnd::Blocked),
        event(
            100,
            40,
            EventKind::Wake {
                wakee: 30,
                waker: None,
                reason: Some(WakeReason::InterruptContext),
            },
        ),
        switch(101, 40, 30),
        wake(105, 30, 10),
        switch_with_reason(106, 30, 10, RunEnd::Blocked),
        wake(110, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    let trip = graph
        .confident_round_trips()
        .find(|trip| trip.client_thread_id == 20)
        .unwrap();
    let path = graph.critical_path(trip);
    let worker: Vec<_> = path
        .iter()
        .filter(|segment| graph.nodes[segment.node].thread_id == 30)
        .collect();
    assert_eq!(
        worker
            .iter()
            .map(|segment| segment.duration_ns())
            .sum::<u64>(),
        10
    );
    assert!(
        worker
            .iter()
            .all(|segment| graph.nodes[segment.node].kind != StateKind::Wait)
    );
    assert_eq!(graph.client_roots, 2); // The later job starts a separate request.
}

#[test]
fn replying_to_a_new_caller_keeps_the_older_unfinished_request() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        wake(100, 30, 10),
        switch_with_reason(102, 30, 10, RunEnd::Blocked),
        wake(105, 10, 30),
        wake(110, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    assert_eq!(graph.round_trips.len(), 2);
    let new = graph
        .round_trips
        .iter()
        .find(|trip| trip.client_thread_id == 30)
        .unwrap();
    assert_eq!(new.response_wake_ns(), 5);
    let old = graph
        .round_trips
        .iter()
        .find(|trip| trip.client_thread_id == 20)
        .unwrap();
    assert_eq!(old.response_wake_ns(), 100);
    assert!(graph.fallback_bursts.is_empty());
}

#[test]
fn completed_client_does_not_carry_an_io_history_into_its_next_request() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        wake(100, 30, 10),
        switch(102, 30, 10),
        wake(105, 10, 20),
        switch_with_reason(106, 10, 20, RunEnd::Blocked),
        switch_with_reason(110, 20, 0, RunEnd::Blocked),
        event(
            200,
            0,
            EventKind::Wake {
                wakee: 20,
                waker: None,
                reason: Some(WakeReason::InterruptContext),
            },
        ),
        switch(202, 0, 20),
        wake(210, 20, 10),
        switch_with_reason(212, 20, 10, RunEnd::Blocked),
        wake(220, 10, 20),
    ] {
        graph.event(event).unwrap();
    }
    let starts: Vec<_> = graph
        .confident_round_trips()
        .filter(|trip| trip.client_thread_id == 20)
        .map(|trip| trip.start_ns)
        .collect();
    assert_eq!(starts, [10, 210]);
}

#[test]
fn waking_a_worker_again_does_not_end_the_callers_branch() {
    let threads = threads(&[(10, 1), (11, 1), (20, 2), (30, 3)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(1, 20, 10),
        switch_with_reason(2, 20, 10, RunEnd::Blocked),
        wake(3, 10, 30),
        switch_with_reason(4, 10, 30, RunEnd::Blocked),
        wake(5, 30, 11),
        switch_with_reason(6, 30, 11, RunEnd::Blocked),
        switch_with_reason(7, 11, 30, RunEnd::Blocked),
        wake(8, 30, 11),
    ] {
        graph.event(event).unwrap();
    }
    let caller = graph.active_by_thread[&30];
    assert!(
        graph
            .candidates(caller, 8)
            .iter()
            .any(|path| path.root == 0)
    );
    assert_eq!(graph.client_roots, 3);
}

#[test]
fn descendant_can_complete_the_original_callers_request() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(15, 10, 30),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        wake(25, 30, 20),
        switch_with_reason(26, 30, 20, RunEnd::Blocked),
    ] {
        graph.event(event).unwrap();
    }
    assert_eq!(graph.round_trips.len(), 1);
    assert_eq!(graph.round_trips[0].response_wake_ns(), 15);
    assert_eq!(graph.round_trips[0].client_resume_ns(), Some(16));
    assert_eq!(graph.censored_root_count(), 0);
}

#[test]
fn repeated_client_wakes_keep_both_open_paths_until_they_return() {
    let threads = threads(&[(10, 1), (11, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(1, 20, 10),
        wake(2, 20, 11),
        event(3, 20, EventKind::Block),
        switch(4, 20, 11),
        switch_with_reason(5, 11, 10, RunEnd::Blocked),
        wake(6, 10, 11),
    ] {
        graph.event(event).unwrap();
    }

    let ready = &graph.nodes[graph.active_by_thread[&11]];
    assert_eq!(ready.paths.len(), 2);
    assert_eq!(graph.open_root_by_client[&20].len(), 2);
    assert_eq!(graph.ambiguous_root_count(), 0);

    graph.event(wake(7, 11, 20)).unwrap();
    assert_eq!(graph.round_trips.len(), 2);
    assert!(graph.round_trips.iter().all(|trip| !trip.ambiguous));
    assert_eq!(graph.round_trips[0].start_ns, 1);
    assert_eq!(graph.round_trips[1].start_ns, 2);
    graph.event(switch(8, 10, 20)).unwrap();
    assert!(
        graph
            .round_trips
            .iter()
            .all(|trip| trip.client_run_ns == Some(8))
    );
}

#[test]
fn repeated_client_wake_closes_only_an_already_dormant_path() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for event in [
        wake(1, 20, 10),
        switch(2, 20, 10),
        switch_with_reason(4, 10, 20, RunEnd::Blocked),
        wake(5, 20, 10),
    ] {
        graph.event(event).unwrap();
    }

    assert_eq!(graph.fallback_bursts.len(), 1);
    assert_eq!(graph.fallback_bursts[0].start_ns, 1);
    assert_eq!(graph.fallback_bursts[0].end_ns, 4);
    assert_eq!(graph.open_root_by_client[&20].len(), 1);
    assert_eq!(graph.roots[graph.open_root_by_client[&20][0]].start_ns, 5);
}

#[test]
fn one_way_descendant_does_not_extend_target_fallback() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    graph.event(wake(10, 20, 10)).unwrap();
    graph.event(switch(12, 20, 10)).unwrap();
    graph.event(wake(15, 10, 30)).unwrap();
    graph.event(event(20, 10, EventKind::Block)).unwrap();
    graph.event(switch(21, 10, 30)).unwrap();
    graph.event(event(50, 30, EventKind::Block)).unwrap();
    graph.event(switch(51, 30, 20)).unwrap();
    graph.event(wake(60, 20, 10)).unwrap();
    graph.finalize();

    assert!(graph.round_trips.is_empty());
    assert_eq!(graph.fallback_bursts.len(), 1);
    let burst = &graph.fallback_bursts[0];
    assert_eq!(burst.start_ns, 10);
    assert_eq!(burst.end_ns, 21);
    assert!(
        graph
            .fallback_critical_path(burst)
            .iter()
            .all(|segment| graph.nodes[segment.node].process_id != 3)
    );
    assert_eq!(graph.client_roots, 2);
    assert_eq!(graph.unmatched_root_count(), 1);
    assert_eq!(graph.censored_root_count(), 1);
    assert!(!graph.roots[0].open);
}

#[test]
fn returning_descendant_extends_fallback_to_later_target_quiescence() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    graph.event(wake(10, 20, 10)).unwrap();
    graph.event(switch(12, 20, 10)).unwrap();
    graph.event(wake(15, 10, 30)).unwrap();
    graph.event(event(20, 10, EventKind::Block)).unwrap();
    graph.event(switch(21, 10, 30)).unwrap();
    graph.event(wake(30, 30, 10)).unwrap();
    graph.event(event(31, 30, EventKind::Block)).unwrap();
    graph.event(switch(32, 30, 10)).unwrap();
    graph.event(event(40, 10, EventKind::Block)).unwrap();
    graph.event(switch(41, 10, 20)).unwrap();
    graph.event(wake(60, 20, 10)).unwrap();
    graph.finalize();

    assert_eq!(graph.fallback_bursts.len(), 1);
    let burst = &graph.fallback_bursts[0];
    assert_eq!(burst.start_ns, 10);
    assert_eq!(burst.end_ns, 41);
    assert!(
        graph
            .fallback_critical_path(burst)
            .iter()
            .any(|segment| graph.nodes[segment.node].process_id == 3)
    );
}

#[test]
fn separate_wake_of_a_dependency_does_not_erase_its_existing_path() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3), (40, 4)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(15, 10, 30),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        switch_with_reason(25, 30, 40, RunEnd::Blocked),
        wake(30, 40, 30),
        switch_with_reason(31, 40, 30, RunEnd::Blocked),
        wake(35, 30, 10),
        switch_with_reason(36, 30, 10, RunEnd::Blocked),
        wake(40, 10, 20),
    ] {
        graph.event(event).unwrap();
    }

    assert_eq!(graph.round_trips.len(), 1);
    assert!(!graph.round_trips[0].ambiguous);
    assert_eq!(graph.confident_round_trips().count(), 1);
}

#[test]
fn unrelated_wake_at_repeated_wait_site_does_not_carry_old_request() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3), (40, 4)]);
    let waits = Arc::new(HashSet::from([(30, 25), (10, 20)]));
    let mut graph = GraphBuilder::new(1, "target".into(), &threads).with_recurring_waits(waits);
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(15, 10, 30),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        switch_with_reason(25, 30, 40, RunEnd::Blocked),
        wake(30, 40, 30),
    ] {
        graph.event(event).unwrap();
    }
    assert_eq!(graph.client_roots, 1);
    assert!(!graph.active_by_thread.contains_key(&30));
}

#[test]
fn ambiguous_target_path_stops_at_unlinked_repeated_wait() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3), (40, 4)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads)
        .with_recurring_waits(Arc::new(HashSet::from([(10, 20)])));
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        switch_with_reason(20, 10, 40, RunEnd::Blocked),
    ] {
        graph.event(event).unwrap();
    }
    let wait = graph.active_by_thread[&10];
    graph.nodes[wait].paths[0].ambiguous = true;
    graph.event(wake(30, 30, 10)).unwrap();
    let ready = graph.active_by_thread[&10];
    assert_eq!(graph.nodes[ready].paths.len(), 1);
    assert_eq!(
        graph.roots[graph.nodes[ready].paths[0].root as usize].client_thread_id,
        30
    );
    assert_eq!(
        graph.roots[0].target_terminal.as_ref().unwrap().score_ns,
        10
    );
}

#[test]
fn repeated_io_wait_keeps_prior_path_and_new_external_request_separate() {
    let threads = threads(&[(10, 1), (20, 2), (30, 3), (40, 4)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads)
        .with_recurring_waits(Arc::new(HashSet::from([(10, 20)])));
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        switch_with_reason(20, 10, 40, RunEnd::Blocked),
        wake(30, 30, 10),
    ] {
        graph.event(event).unwrap();
    }
    let ready = graph.active_by_thread[&10];
    assert_eq!(graph.nodes[ready].paths.len(), 2);
    let clients: HashSet<_> = graph.nodes[ready]
        .paths
        .iter()
        .map(|path| graph.roots[path.root as usize].client_thread_id)
        .collect();
    assert_eq!(clients, HashSet::from([20, 30]));
}

#[test]
fn fallback_stops_before_a_wait_ended_by_an_unrelated_request() {
    let mut graph = GraphBuilder::new(1, "target".into(), &threads(&[(10, 1), (20, 2), (30, 3)]))
        .with_workers(Arc::default());
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        switch_with_reason(20, 10, 30, RunEnd::Blocked),
        wake(100, 30, 10),
        switch_with_reason(102, 30, 10, RunEnd::Blocked),
        switch_with_reason(110, 10, 20, RunEnd::Blocked),
        wake(200, 20, 10),
    ] {
        graph.event(event).unwrap();
    }
    let burst = &graph.fallback_bursts[0];
    assert_eq!((burst.start_ns, burst.end_ns), (10, 20));
    assert_eq!(graph.fallback_critical_path_ns(burst), Some(10));
    assert!(
        graph
            .fallback_critical_path(burst)
            .iter()
            .all(|part| part.end_ns <= 20)
    );
}

#[test]
fn fallback_keeps_a_delegated_return_after_the_dispatcher_receives_other_work() {
    let mut graph = GraphBuilder::new(
        1,
        "target".into(),
        &threads(&[(10, 1), (11, 1), (20, 2), (30, 3)]),
    )
    .with_workers(Arc::default());
    for event in [
        wake(10, 20, 10),
        switch_with_reason(12, 20, 10, RunEnd::Blocked),
        wake(15, 10, 11),
        switch_with_reason(20, 10, 11, RunEnd::Blocked),
        wake(30, 30, 10),
        switch(32, 11, 10),
        switch_with_reason(40, 10, 30, RunEnd::Blocked),
        switch_with_reason(42, 30, 11, RunEnd::Blocked),
        wake(50, 11, 10),
        switch_with_reason(52, 11, 10, RunEnd::Blocked),
        switch_with_reason(60, 10, 20, RunEnd::Blocked),
        wake(70, 20, 10),
    ] {
        graph.event(event).unwrap();
    }
    let burst = &graph.fallback_bursts[0];
    assert_eq!((burst.start_ns, burst.end_ns), (10, 60));
    assert_eq!(graph.fallback_critical_path_ns(burst), Some(50));
    let path = graph.fallback_critical_path(burst);
    assert!(
        path.iter()
            .any(|part| graph.nodes[part.node].thread_id == 11)
    );
    assert!(
        path.iter()
            .all(|part| graph.nodes[part.node].thread_id != 10
                || part.end_ns <= 20
                || part.start_ns >= 50)
    );
}

#[test]
fn trace_end_does_not_turn_a_dormant_root_into_a_fallback() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    graph.event(wake(10, 20, 10)).unwrap();
    graph.event(switch(12, 20, 10)).unwrap();
    graph.event(event(20, 10, EventKind::Block)).unwrap();
    graph.event(switch(21, 10, 20)).unwrap();
    graph.finalize();

    assert!(graph.fallback_bursts.is_empty());
    assert_eq!(graph.censored_root_count(), 1);
}

#[test]
fn keeps_concurrent_roots_separate_when_their_paths_merge() {
    let threads = threads(&[(10, 1), (11, 1), (12, 1), (20, 2), (21, 2)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    graph.event(wake(10, 20, 10)).unwrap();
    graph.event(event(11, 20, EventKind::Block)).unwrap();
    graph.event(switch(12, 20, 10)).unwrap();
    graph.event(wake(13, 21, 11)).unwrap();
    graph.event(event(14, 21, EventKind::Block)).unwrap();
    graph.event(switch(15, 21, 11)).unwrap();
    graph.event(wake(16, 11, 12)).unwrap();
    graph.event(event(17, 11, EventKind::Block)).unwrap();
    graph.event(switch(18, 11, 12)).unwrap();
    graph.event(wake(19, 10, 11)).unwrap();

    assert_eq!(graph.client_roots, 2);
    assert_eq!(graph.ambiguous_root_count(), 0);
    assert_eq!(graph.integrity.root_merges, 1);
}

#[test]
fn external_merge_does_not_invalidate_either_request() {
    let threads = threads(&[(10, 1), (11, 1), (20, 2), (21, 3), (30, 4)]);
    for returns in [false, true] {
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        for e in [
            wake(1, 20, 10),
            switch_with_reason(2, 20, 10, RunEnd::Blocked),
            wake(3, 10, 30),
            switch_with_reason(4, 10, 30, RunEnd::Blocked),
            switch_with_reason(5, 30, 21, RunEnd::Blocked),
            wake(6, 21, 11),
            switch_with_reason(7, 21, 11, RunEnd::Blocked),
            wake(8, 11, 30),
        ] {
            graph.event(e).unwrap();
        }
        assert_eq!(graph.ambiguous_root_count(), 0);
        if returns {
            graph
                .event(switch_with_reason(9, 11, 30, RunEnd::Blocked))
                .unwrap();
            graph.event(wake(10, 30, 10)).unwrap();
            assert_eq!(graph.ambiguous_root_count(), 0);
        } else {
            // Target A resumes independently, then returns to its caller.
            graph.event(wake(9, 40, 10)).unwrap();
            graph
                .event(switch_with_reason(10, 11, 10, RunEnd::Blocked))
                .unwrap();
            graph.event(wake(11, 10, 20)).unwrap();
            graph.event(wake(12, 40, 11)).unwrap();
            graph
                .event(switch_with_reason(13, 10, 11, RunEnd::Blocked))
                .unwrap();
            graph.event(wake(14, 11, 21)).unwrap();
            assert_eq!(graph.confident_round_trips().count(), 2);
            assert_eq!(graph.ambiguous_root_count(), 0);
        }
    }
}

#[test]
fn preserves_both_roots_after_a_shared_worker_merge() {
    let threads = threads(&[(10, 1), (11, 1), (12, 1), (20, 2), (21, 3)]);
    let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

    graph.event(wake(10, 20, 10)).unwrap();
    graph.event(event(11, 20, EventKind::Block)).unwrap();
    graph.event(switch(12, 20, 10)).unwrap();
    graph.event(wake(15, 10, 12)).unwrap();
    graph.event(event(16, 10, EventKind::Block)).unwrap();
    graph.event(switch(17, 10, 12)).unwrap();
    graph.event(event(18, 12, EventKind::Block)).unwrap();
    graph.event(switch(19, 12, 21)).unwrap();

    graph.event(wake(20, 21, 11)).unwrap();
    graph.event(event(21, 21, EventKind::Block)).unwrap();
    graph.event(switch(22, 21, 11)).unwrap();
    graph.event(wake(25, 11, 12)).unwrap();
    graph.event(event(26, 11, EventKind::Block)).unwrap();
    graph.event(switch(27, 11, 12)).unwrap();
    graph.event(wake(30, 12, 10)).unwrap();
    graph.event(event(31, 12, EventKind::Block)).unwrap();
    graph.event(switch(32, 12, 10)).unwrap();
    graph.event(wake(35, 10, 20)).unwrap();
    graph.event(wake(36, 10, 21)).unwrap();
    graph.finalize();

    assert_eq!(graph.round_trips.len(), 2);
    assert!(graph.round_trips.iter().all(|trip| !trip.ambiguous));
    assert_eq!(graph.confident_round_trips().count(), 2);
    assert_eq!(graph.ambiguous_root_count(), 0);
    assert!(
        graph
            .round_trips
            .iter()
            .all(|trip| !graph.critical_path(trip).is_empty())
    );
}

#[test]
fn waking_another_request_keeps_both_returns_separate() {
    let threads = threads(&[(10, 1), (11, 1), (20, 2), (21, 3)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    for e in [
        wake(1, 20, 10),
        switch_with_reason(2, 20, 10, RunEnd::Blocked),
        wake(3, 21, 11),
        switch_with_reason(4, 21, 11, RunEnd::Blocked),
        switch_with_reason(5, 11, 30, RunEnd::Blocked),
        wake(6, 10, 11), // A releases a lock awaited by B.
        wake(7, 10, 20), // A's own return did not pass through the conflict.
        switch_with_reason(8, 10, 11, RunEnd::Blocked),
        wake(9, 11, 21),
    ] {
        graph.event(e).unwrap();
    }
    assert_eq!(graph.round_trips.len(), 2);
    assert!(!graph.round_trips[0].ambiguous);
    assert!(!graph.round_trips[1].ambiguous);
    assert_eq!(graph.ambiguous_root_count(), 0);
}
