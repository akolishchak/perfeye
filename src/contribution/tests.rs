use super::*;
use crate::{
    event::{Event, EventConsumer, EventKind, RunEnd, WakeReason},
    trace_index::{RunSlice, ThreadInfo, WakeRecord},
};
const MS: u64 = 1_000_000;

fn run(index: &mut TraceIndex, tid: u64, pid: i32, start: u64, end: u64, blocked: bool) {
    index.threads.insert(
        tid,
        ThreadInfo {
            process_id: pid,
            process_name: format!("p{pid}"),
        },
    );
    index.run_slices.push(RunSlice {
        thread_id: tid,
        cpu_id: 0,
        start_ns: start * MS,
        end_ns: end * MS,
        blocked,
        preempted: !blocked,
        kernel_stack: vec![100],
        user_stack: vec![200],
        user_stack_timing: None,
    });
}
fn wake(index: &mut TraceIndex, at: u64, source: Option<u64>, target: u64) {
    index.wakes.push(WakeRecord {
        timestamp_ns: at * MS,
        wakee_thread_id: target,
        waker_thread_id: source,
        stack_thread_id: source.unwrap_or(target),
        stack_process_id: source
            .and_then(|s| index.threads.get(&s))
            .map_or(-1, |i| i.process_id),
        reason: None,
        kernel_stack: None,
        user_stack: None,
    });
}
fn check(query: &ComponentContributions<'_>, wait: &WaitContribution) {
    assert_eq!(
        wait.end_ns - wait.start_ns,
        wait.times.total_ns() + wait.outside_ns + wait.unattributed_ns
    );
    let path = query.path(wait);
    assert!(path.windows(2).all(|p| p[0].end_ns <= p[1].start_ns));
    assert!(
        path.iter()
            .all(|p| p.start_ns >= wait.start_ns && p.end_ns <= wait.end_ns)
    );
    assert_eq!(
        path.iter().map(|p| p.end_ns - p.start_ns).sum::<u64>() + wait.unattributed_ns,
        wait.end_ns - wait.start_ns
    );
}

#[test]
fn waking_thread_is_followed_only_during_the_wait_it_ended() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 1, true);
    run(&mut index, 20, 20, 1, 3, true);
    run(&mut index, 20, 20, 5, 6, true);
    run(&mut index, 30, 30, 0, 5, true);
    wake(&mut index, 5, Some(30), 20);
    wake(&mut index, 6, Some(20), 1);
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let wait = query.waits().next().unwrap();
    let path = query.path(&wait);
    let observed: Vec<_> = path
        .iter()
        .map(|p| (p.thread_id, p.start_ns / MS, p.end_ns / MS))
        .collect();
    assert_eq!(observed, [(20, 1, 3), (30, 3, 5), (20, 5, 6)]);
    assert_eq!(
        (wait.times.run_ns, wait.outside_ns, wait.unattributed_ns),
        (3 * MS, 2 * MS, 0)
    );
    check(&query, &wait);
}

#[test]
fn missing_nested_history_keeps_the_waiting_threads_earlier_work() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 1, true);
    run(&mut index, 20, 20, 1, 3, true);
    run(&mut index, 20, 20, 5, 6, true);
    run(&mut index, 30, 30, 4, 5, true);
    wake(&mut index, 5, Some(30), 20);
    wake(&mut index, 6, Some(20), 1);
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let wait = query.waits().next().unwrap();
    assert_eq!(
        (wait.times.run_ns, wait.outside_ns, wait.unattributed_ns),
        (3 * MS, MS, MS)
    );
    assert_eq!(wait.stop, ContributionStop::MissingState);
    let path = query.path(&wait);
    assert_eq!(
        (path[0].thread_id, path[0].start_ns, path[0].end_ns),
        (20, MS, 3 * MS)
    );
    assert_eq!(
        (path[1].thread_id, path[1].start_ns, path[1].end_ns),
        (30, 4 * MS, 5 * MS)
    );
    check(&query, &wait);
}

#[test]
fn earlier_worker_job_is_not_included_after_a_new_activation() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 1, true);
    run(&mut index, 20, 20, 1, 3, true);
    run(&mut index, 20, 20, 5, 6, true);
    run(&mut index, 30, 30, 0, 5, true);
    wake(&mut index, 5, Some(30), 20);
    wake(&mut index, 6, Some(20), 1);
    let threads = ThreadIndex::new(&index);
    let mut workers = Workers::default();
    workers.job_ends.insert((20, 3 * MS));
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let wait = query.waits().next().unwrap();
    assert_eq!(
        (wait.times.run_ns, wait.outside_ns, wait.unattributed_ns),
        (MS, 2 * MS, 2 * MS)
    );
    assert_eq!(wait.stop, ContributionStop::WorkerBoundary);
    check(&query, &wait);
}

#[test]
fn parallel_waits_have_distinct_summed_and_wall_time() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 1, true);
    run(&mut index, 2, 1, 0, 6, true);
    run(&mut index, 20, 20, 0, 12, true);
    run(&mut index, 21, 20, 0, 6, false);
    run(&mut index, 21, 20, 15, 20, true);
    wake(&mut index, 11, Some(20), 1); // B contributes [1,11), clipped at both ends.
    wake(&mut index, 16, Some(21), 2); // B contributes [6,16).
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query =
        ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[20]).unwrap();
    let summary = query.summary(0);
    assert_eq!(summary.totals.times.total_ns(), 20 * MS);
    assert_eq!(summary.totals.times.run_ns, 11 * MS);
    assert_eq!(summary.totals.times.ready_ns, 9 * MS);
    assert_eq!(summary.wall_ns, 15 * MS);
    assert_eq!(summary.totals.count, 2);
    assert_eq!(summary.ungrouped.count, 2);
    assert!(summary.groups.is_empty());
    for wait in query.waits() {
        check(&query, &wait);
    }
}

#[test]
fn duplicate_nested_waits_and_external_gaps_count_once_in_wall_time() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 2, true);
    run(&mut index, 2, 1, 0, 2, true);
    run(&mut index, 20, 20, 2, 5, true);
    run(&mut index, 20, 20, 10, 15, true);
    run(&mut index, 30, 30, 5, 10, true);
    wake(&mut index, 5, Some(20), 30);
    wake(&mut index, 10, Some(30), 20);
    wake(&mut index, 15, Some(20), 1);
    wake(&mut index, 15, Some(20), 2);
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let summary = query.summary(3);
    assert_eq!(summary.totals.times.total_ns(), 16 * MS);
    assert_eq!(summary.wall_ns, 8 * MS);
    assert_eq!(summary.totals.outside_ns, 10 * MS);
    for wait in query.waits() {
        check(&query, &wait);
    }
}

#[test]
fn interval_union_handles_order_duplicates_adjacency_and_state_overlap() {
    let mut ranges = IntervalUnion::default();
    for (start, end, total) in [
        (5, 15, 10),
        (0, 10, 15),
        (6, 8, 15),
        (15, 20, 20),
        (30, 40, 30),
        (20, 30, 40),
        (0, 40, 40),
        (5, 5, 40),
    ] {
        ranges.insert(start, end);
        assert_eq!(ranges.total, total);
    }
    assert_eq!(ranges.ranges.len(), 1);
}

fn event(at: u64, tid: u64, kind: EventKind) -> Event {
    Event {
        timestamp_ns: at * MS,
        thread_id: tid,
        native_thread_id: tid,
        cpu_id: 0,
        process_id: tid as i32,
        process_name: String::new(),
        thread_name: String::new(),
        kind,
    }
}
fn sw(at: u64, tid: u64, incoming: u64) -> Event {
    event(
        at,
        tid,
        EventKind::Switch {
            incoming,
            reason: RunEnd::Blocked,
            handoff: false,
        },
    )
}
fn we(at: u64, tid: u64, wakee: u64) -> Event {
    event(
        at,
        tid,
        EventKind::Wake {
            wakee,
            waker: Some(tid),
            reason: None,
        },
    )
}

#[test]
fn delegation_internal_wait_and_dedicated_worker_exclude_external_time() {
    for external in [1, 100, 1000] {
        let mut index = TraceIndex::default();
        for e in [
            sw(0, 90, 10),
            we(1, 10, 20),
            sw(2, 10, 20),
            sw(5, 20, 90),
            event(
                15,
                90,
                EventKind::Wake {
                    wakee: 20,
                    waker: None,
                    reason: Some(WakeReason::TimedOut),
                },
            ),
            sw(17, 90, 20),
            we(20, 20, 40),
            sw(21, 20, 40),
            we(24, 40, 30),
            sw(25, 40, 30),
            we(25 + external, 30, 40),
            sw(26 + external, 30, 40),
            we(30 + external, 40, 20),
            sw(31 + external, 40, 20),
            we(35 + external, 20, 10),
            sw(36 + external, 20, 10),
            sw(38 + external, 10, 90),
        ] {
            index.event(e).unwrap();
        }
        let threads = ThreadIndex::new(&index);
        let mut workers = Workers::default();
        workers.job_waits.insert((20, 5 * MS));
        let query =
            ComponentContributions::new(&index, &threads, &workers, &[10], &[20], &[40]).unwrap();
        let wait = query.waits().next().unwrap();
        check(&query, &wait);
        assert_eq!(
            (wait.times.run_ns, wait.times.ready_ns, wait.times.wait_ns),
            (19 * MS, 4 * MS, 10 * MS)
        );
        assert_eq!(wait.outside_ns, external * MS);
        assert_eq!(wait.unattributed_ns, 0);
        assert_eq!(query.summary(0).wall_ns, 33 * MS);
    }
}

#[test]
fn external_worker_can_reply_directly_to_application() {
    for external in [1, 100, 1000] {
        let mut index = TraceIndex::default();
        for e in [
            sw(0, 90, 10),
            we(1, 10, 20),
            sw(2, 10, 20),
            we(5, 20, 30),
            sw(6, 20, 30),
            we(6 + external, 30, 10),
            sw(7 + external, 30, 10),
            sw(8 + external, 10, 90),
        ] {
            index.event(e).unwrap();
        }
        let threads = ThreadIndex::new(&index);
        let workers = Workers::default();
        let query =
            ComponentContributions::new(&index, &threads, &workers, &[10], &[20], &[]).unwrap();
        let wait = query.waits().next().unwrap();
        check(&query, &wait);
        assert_eq!(wait.times.total_ns(), 3 * MS);
        assert_eq!(wait.unattributed_ns, 0);
    }
}

#[test]
fn unknown_sources_stop_without_inventing_component_work() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 2, true);
    run(&mut index, 20, 20, 0, 4, true);
    run(&mut index, 20, 20, 8, 12, true);
    wake(&mut index, 7, None, 20);
    wake(&mut index, 12, Some(20), 1);
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let wait = query.waits().next().unwrap();
    assert_eq!(wait.unattributed_ns, 5 * MS);
    assert_eq!(wait.times.run_ns, 4 * MS);
    assert_eq!(wait.times.ready_ns, MS);
    assert_eq!(wait.stop, ContributionStop::UnknownWake);
    check(&query, &wait);
    index.wakes.last_mut().unwrap().waker_thread_id = None;
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let wait = query.waits().next().unwrap();
    assert_eq!(wait.unattributed_ns, 10 * MS);
    assert_eq!(wait.times.total_ns(), 0);
    check(&query, &wait);
}

#[test]
fn stale_blocks_wakes_before_switch_out_and_duplicate_wakes_are_rejected() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 2, true);
    run(&mut index, 1, 1, 6, 10, false);
    run(&mut index, 20, 20, 0, 20, true);
    for at in [1, 4, 5, 8, 12] {
        wake(&mut index, at, Some(20), 1);
    }
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let waits: Vec<_> = query.waits().collect();
    // Only the first wake after switch-out ends the recorded wait.
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].end_ns, 4 * MS);
}

#[test]
fn equal_timestamp_wake_cycle_stops() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 1, true);
    run(&mut index, 20, 20, 0, 2, true);
    run(&mut index, 30, 30, 0, 2, true);
    wake(&mut index, 3, Some(30), 20);
    wake(&mut index, 3, Some(20), 30);
    wake(&mut index, 3, Some(20), 1);
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let wait = query.waits().next().unwrap();
    assert_eq!(wait.stop, ContributionStop::InconsistentState);
    assert_eq!(wait.unattributed_ns, MS);
    assert_eq!(wait.times.run_ns, MS);
    check(&query, &wait);
}

#[test]
fn missing_wake_leaves_prefix_unattributed_even_for_worker_wait() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 1, true);
    run(&mut index, 20, 20, 0, 2, true);
    run(&mut index, 20, 20, 5, 8, true);
    wake(&mut index, 8, Some(20), 1);
    let threads = ThreadIndex::new(&index);
    let mut workers = Workers::default();
    workers.job_waits.insert((20, 2 * MS));
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let wait = query.waits().next().unwrap();
    assert_eq!(wait.stop, ContributionStop::MissingState);
    assert_eq!(wait.unattributed_ns, 4 * MS);
    check(&query, &wait);
}

#[test]
fn grouping_uses_full_stacks_and_keeps_zero_contributions_and_overall_totals() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 1, true);
    run(&mut index, 1, 1, 12, 13, true);
    run(&mut index, 1, 1, 24, 25, true);
    run(&mut index, 20, 20, 1, 12, true);
    run(&mut index, 20, 20, 13, 24, true);
    run(&mut index, 20, 20, 25, 36, true);
    wake(&mut index, 11, Some(20), 1);
    wake(&mut index, 23, Some(20), 1);
    wake(&mut index, 35, Some(20), 1);
    use crate::{
        event::{StackKind, StackTiming},
        trace_index::StackTarget,
    };
    for wi in 0..3 {
        index.stack(
            &[StackTarget::Wake(wi)],
            StackKind::User,
            vec![300, if wi == 2 { 401 } else { 400 }],
            StackTiming::AtEvent,
        );
    }
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let all = query.summary(10);
    let one = query.summary(1);
    let none = query.summary(0);
    assert_eq!(all.groups.len(), 2);
    assert_eq!(all.groups[0].totals.count, 2);
    assert_eq!(all.groups[0].totals.times.total_ns(), 20 * MS);
    for summary in [all, one, none] {
        assert_eq!(summary.wall_ns, 30 * MS);
        assert_eq!(summary.totals.times.total_ns(), 30 * MS);
        assert_eq!(summary.totals.count, 3);
        assert_eq!(summary.totals.affected, 3);
        assert_eq!(summary.ungrouped.count, 0);
        assert_eq!(summary.locations.times.total_ns(), 30 * MS);
        let contributors = query.group_locations(&summary.groups);
        for (group, locations) in summary.groups.iter().zip(contributors) {
            assert_eq!(locations.times.total_ns(), group.totals.times.total_ns());
            // All runs end after A is woken: their future stacks cannot locate CPU.
            assert!(locations.cpu_sites.is_empty());
            check(&query, &group.representative);
        }
    }
    // The same endpoint stacks can have a wait with no identified B history.
    index.wakes[1].waker_thread_id = Some(21);
    index.threads.insert(
        21,
        ThreadInfo {
            process_id: 20,
            process_name: String::new(),
        },
    );
    let threads = ThreadIndex::new(&index);
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let summary = query.summary(2);
    assert_eq!(summary.groups[0].totals.count, 2);
    assert_eq!(summary.groups[0].totals.affected, 1);
    assert_eq!(summary.groups[0].totals.times.total_ns(), 10 * MS);
    assert_eq!(
        query.group_locations(&summary.groups)[0].times.total_ns(),
        10 * MS
    );
}

#[test]
fn contributor_wait_locations_combine_full_stacks_and_keep_missing_evidence() {
    let mut index = TraceIndex::default();
    run(&mut index, 20, 20, 0, 2, true);
    run(&mut index, 20, 20, 3, 4, true);
    run(&mut index, 20, 20, 5, 6, true);
    run(&mut index, 21, 20, 0, 2, true);
    index.run_slices[2].user_stack.push(999); // Same prefix, different full stack.
    index.run_slices[3].user_stack.clear();
    index.run_slices[3].kernel_stack.clear();
    for (ri, duration) in [(0, 5), (1, 7), (2, 9), (3, 20)] {
        let start = index.run_slices[ri].end_ns;
        let tid = index.run_slices[ri].thread_id;
        wake(&mut index, start / MS + duration, None, tid);
    }
    let mut contributors = Locations::default();
    for (ri, duration) in [(0, 5), (1, 7), (2, 9), (3, 20)] {
        let start = index.run_slices[ri].end_ns;
        contributors.add(
            &index,
            ContributionInterval {
                thread_id: index.run_slices[ri].thread_id,
                kind: StateKind::Wait,
                start_ns: start,
                end_ns: start + duration * MS,
                run: Some(ri),
                wake: Some(ri),
            },
        );
    }
    // A CPU observation before the end of the interval is usable.
    contributors.add(
        &index,
        ContributionInterval {
            thread_id: 20,
            kind: StateKind::Run,
            start_ns: MS,
            end_ns: 2 * MS,
            run: Some(0),
            wake: None,
        },
    );
    let locations = contributors.finish();
    assert_eq!(locations.times.wait_ns, 41 * MS);
    assert_eq!(locations.cpu_sites[0].run, 0);
    assert_eq!(locations.wait_sites.len(), 2);
    assert_eq!(locations.wait_sites[0].time_ns, 12 * MS);
    let site = &locations.wait_sites[0];
    assert_eq!((site.waits, site.attributions), (2, 2));
    assert_eq!(site.wait_ns, 12 * MS);
    assert_eq!(
        (site.median_ns, site.p95_ns, site.worst_ns),
        (6 * MS, 7 * MS, 7 * MS)
    );
    assert_eq!(locations.wait_sites[1].time_ns, 9 * MS);
    let located: u64 = locations.wait_sites.iter().map(|s| s.time_ns).sum();
    assert_eq!(locations.times.wait_ns - located, 20 * MS);
}

#[test]
fn locations_combine_threads_but_keep_process_address_spaces_separate() {
    let mut index = TraceIndex::default();
    for (tid, pid, start, end) in [(20, 20, 0, 1), (21, 20, 2, 3), (30, 30, 0, 1)] {
        run(&mut index, tid, pid, start, end, true);
    }
    for (at, tid) in [(11, 20), (23, 21), (31, 30)] {
        wake(&mut index, at, None, tid);
    }
    let mut locations = Locations::default();
    for ri in [0, 1, 2, 1, 0, 2] {
        let run = &index.run_slices[ri];
        for (kind, start_ns, end_ns) in [
            (StateKind::Run, run.start_ns, run.end_ns),
            (StateKind::Wait, run.end_ns, index.wakes[ri].timestamp_ns),
        ] {
            locations.add(
                &index,
                ContributionInterval {
                    thread_id: run.thread_id,
                    kind,
                    start_ns,
                    end_ns,
                    run: Some(ri),
                    wake: Some(ri),
                },
            );
        }
    }
    let locations = locations.finish();
    assert_eq!((locations.cpu_observations, locations.cpu_captures), (3, 3));
    assert_eq!(locations.cpu_sites.len(), 2);
    assert_eq!(locations.cpu_sites[0].observations, 2);
    assert_eq!(locations.cpu_sites[1].observations, 1);
    assert_eq!(locations.wait_sites.len(), 2);
    let site = &locations.wait_sites[0];
    assert_eq!(site.run, 0);
    assert_eq!(
        (site.waits, site.attributions, site.time_ns),
        (2, 4, 60 * MS)
    );
    assert_eq!(site.wait_ns, 30 * MS);
    assert_eq!(
        (site.median_ns, site.p95_ns, site.worst_ns),
        (15 * MS, 20 * MS, 20 * MS)
    );
    assert_eq!(locations.wait_sites[1].waits, 1);
    assert_eq!(locations.times.wait_ns, 120 * MS);
}

#[test]
fn wait_stack_statistics_combine_visits_per_application_wait() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 1, true);
    run(&mut index, 2, 1, 0, 1, true);
    run(&mut index, 20, 20, 1, 2, true);
    run(&mut index, 20, 20, 4, 5, true);
    run(&mut index, 20, 20, 7, 8, true);
    wake(&mut index, 4, None, 20);
    wake(&mut index, 7, None, 20);
    wake(&mut index, 8, Some(20), 1);
    wake(&mut index, 8, Some(20), 2);
    for wi in [2, 3] {
        index.stack(
            &[crate::trace_index::StackTarget::Wake(wi)],
            crate::event::StackKind::User,
            vec![300],
            crate::event::StackTiming::AtEvent,
        );
    }
    let threads = ThreadIndex::new(&index);
    let mut workers = Workers::default();
    workers.job_waits.extend([(20, 2 * MS), (20, 5 * MS)]);
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let summary = query.summary(1);
    let groups = query.group_locations(&summary.groups);
    for site in [&summary.locations.wait_sites[0], &groups[0].wait_sites[0]] {
        assert_eq!((site.time_ns, site.application_waits), (8 * MS, 2));
        assert_eq!(
            (
                site.contribution_median_ns,
                site.contribution_p95_ns,
                site.contribution_worst_ns
            ),
            (4 * MS, 4 * MS, 4 * MS)
        );
    }
}

#[test]
fn repeated_clipped_contributions_count_one_full_wait_in_duration_statistics() {
    let mut index = TraceIndex::default();
    run(&mut index, 20, 20, 0, 1, true);
    run(&mut index, 20, 20, 20, 21, true);
    wake(&mut index, 11, None, 20); // Full wait: 10 ms.
    wake(&mut index, 51, None, 20); // Full wait: 30 ms.
    let mut contributors = Locations::default();
    for (i, (ri, wi, start, end)) in [(0, 0, 8, 11), (0, 0, 6, 11), (0, 0, 1, 11), (1, 1, 49, 51)]
        .into_iter()
        .enumerate()
    {
        if i == 2 {
            contributors.end_wait();
        }
        contributors.add(
            &index,
            ContributionInterval {
                thread_id: 20,
                kind: StateKind::Wait,
                start_ns: start * MS,
                end_ns: end * MS,
                run: Some(ri),
                wake: Some(wi),
            },
        );
    }
    let locations = contributors.finish();
    let site = &locations.wait_sites[0];
    assert_eq!(site.time_ns, 20 * MS); // Sum of attributed portions: 3 + 5 + 10 + 2.
    assert_eq!((site.waits, site.attributions), (2, 4));
    assert_eq!(site.wait_ns, 40 * MS); // The two actual waits: 10 + 30.
    assert_eq!(site.application_waits, 2);
    assert_eq!(
        (
            site.contribution_median_ns,
            site.contribution_p95_ns,
            site.contribution_worst_ns
        ),
        (10 * MS, 12 * MS, 12 * MS)
    ); // The two application waits receive 3 + 5 and 10 + 2 ms.
    assert_eq!(
        (site.median_ns, site.p95_ns, site.worst_ns),
        (20 * MS, 30 * MS, 30 * MS)
    );
}

#[test]
fn cpu_locations_rank_unique_observations_and_preserve_capture_coverage() {
    let mut index = TraceIndex::default();
    for (start, end) in [
        (0, 100),
        (101, 102),
        (103, 104),
        (105, 106),
        (107, 108),
        (109, 120),
    ] {
        run(&mut index, 20, 20, start, end, true);
    }
    index.run_slices[0].user_stack.push(999); // One long interval at another stack.
    index.run_slices[3].user_stack.clear();
    index.run_slices[3].kernel_stack.clear(); // A real switch-out without frames.
    index.run_slices[4].kernel_stack.push(888); // Same user stack, different full stack.
    let mut contributors = Locations::default();
    // Backward walks can encounter the later observation of a stack first.
    for ri in [0, 0, 0, 2, 1, 1, 3, 3, 4, 5] {
        let run = &index.run_slices[ri];
        contributors.add(
            &index,
            ContributionInterval {
                thread_id: 20,
                kind: StateKind::Run,
                start_ns: run.start_ns,
                // The final stack was captured after the path left this interval.
                end_ns: if ri == 5 { run.end_ns - MS } else { run.end_ns },
                run: Some(ri),
                wake: None,
            },
        );
    }
    let locations = contributors.finish();
    assert_eq!(locations.cpu_observations, 5);
    assert_eq!(locations.cpu_captures, 4);
    assert_eq!(locations.cpu_sites.len(), 3);
    let sample = &locations.cpu_sites[0];
    assert_eq!((sample.run, sample.observations), (1, 2));
    // Duration retains repeated attribution; stack observation counts do not.
    assert_eq!(locations.times.run_ns, 316 * MS);
}

#[test]
fn group_locations_include_threads_absent_from_the_largest_example() {
    let mut index = TraceIndex::default();
    for (tid, pid, start, end) in [
        (1, 1, 0, 1),
        (1, 1, 11, 12),
        (20, 20, 1, 2),
        (20, 20, 9, 11),
        (20, 20, 12, 13),
        (20, 20, 20, 23),
        (21, 20, 2, 8),
        (22, 20, 13, 19),
    ] {
        run(&mut index, tid, pid, start, end, true);
    }
    for (at, source, target) in [
        (2, 20, 21),
        (8, 21, 20),
        (11, 20, 1),
        (13, 20, 22),
        (19, 22, 20),
        (23, 20, 1),
    ] {
        wake(&mut index, at, Some(source), target);
    }
    for wi in [2, 5] {
        index.stack(
            &[crate::trace_index::StackTarget::Wake(wi)],
            crate::event::StackKind::User,
            vec![300],
            crate::event::StackTiming::AtEvent,
        );
    }
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let summary = query.summary(1);
    assert_eq!(summary.groups.len(), 1);
    assert_eq!(summary.groups[0].totals.count, 2);
    assert_eq!(summary.groups[0].totals.times.total_ns(), 21 * MS);
    assert!(
        !query
            .path(&summary.groups[0].representative)
            .iter()
            .any(|p| p.thread_id == 21)
    );
    let locations = query.group_locations(&summary.groups);
    assert_eq!(locations[0].times.total_ns(), 21 * MS);
    // Both examples contribute their worker's capture, including the absent thread.
    assert_eq!(locations[0].cpu_captures, 6);
    assert_eq!(locations[0].cpu_sites.len(), 1);
    assert_eq!(locations[0].cpu_sites[0].observations, 6);
}

#[test]
fn ready_time_before_first_run_is_clipped_to_application_wait() {
    let mut index = TraceIndex::default();
    run(&mut index, 1, 1, 0, 2, true);
    run(&mut index, 20, 20, 6, 10, true);
    wake(&mut index, 1, None, 20);
    wake(&mut index, 9, Some(20), 1);
    let threads = ThreadIndex::new(&index);
    let workers = Workers::default();
    let query = ComponentContributions::new(&index, &threads, &workers, &[1], &[20], &[]).unwrap();
    let wait = query.waits().next().unwrap();
    assert_eq!((wait.times.run_ns, wait.times.ready_ns), (3 * MS, 4 * MS));
    check(&query, &wait);
}
