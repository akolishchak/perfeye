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

#[test]
fn direct_blocking_switch_and_explicit_waker_need_no_platform_markers() {
    let threads = threads(&[(10, 1), (20, 2)]);
    let mut graph = GraphBuilder::new(1, "target".into(), &threads);
    // Recording context differs from the causal waker, and no wake reason is available.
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
            .map(|path| graph.roots[path.root].client_thread_id)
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
        graph.roots[graph.nodes[ready].paths[0].root].client_thread_id,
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
        .map(|path| graph.roots[path.root].client_thread_id)
        .collect();
    assert_eq!(clients, HashSet::from([20, 30]));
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
