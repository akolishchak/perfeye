use super::*;
use crate::event::{Event, EventKind, RunEnd, StackKind, StackStatus, StackTiming};
use crate::graph::{GraphBuilder, StateKind};
use crate::inventory::Inventory;
use serde_json::{Value, json};

fn sample(time: u64, pid: i32, tid: u64, kind: Value) -> Value {
    let mut event =
        json!({"time":time, "pid":pid, "tid":tid, "cpu":0, "comm":"worker", "frames":[]});
    event
        .as_object_mut()
        .unwrap()
        .extend(kind.as_object().unwrap().clone());
    event
}

fn switch(time: u64, pid: i32, tid: u64, next: u64, reason: &str) -> Value {
    sample(
        time,
        pid,
        tid,
        json!({"kind":"switch", "prev":tid, "next":next, "reason":reason}),
    )
}

fn wake(time: u64, pid: i32, tid: u64, wakee: u64, waker: Option<u64>) -> Value {
    sample(
        time,
        pid,
        tid,
        json!({"kind":"wake", "wakee":wakee, "waker":waker}),
    )
}

fn stack(event: &mut Value, address: u64, name: &str) {
    event["frames"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ip":address,"symbol":name,"image":"lab","source":"lab.rs:12"}));
}

fn export(samples: &[Value]) -> String {
    let mut text = String::from(
        "{\"format\":\"perfscan-linux-1\"}\n0.000000000: PERF_RECORD_COMM: target:1/1\n0.000000000: PERF_RECORD_COMM: caller:2/2\n0.000000000: PERF_RECORD_COMM: helper:3/3\n",
    );
    for sample in samples {
        text.push_str(&format!("{sample}\n"));
    }
    text.push_str("{\"end\":true}\n");
    text
}

#[test]
fn user_return_rescheduling_is_preemption_without_the_raw_flag() {
    for (reason, caller, kernel, expected) in [
        (
            "runnable",
            "irqentry_exit_to_user_mode",
            true,
            RunEnd::Preempted,
        ),
        (
            "runnable",
            "syscall_exit_to_user_mode",
            true,
            RunEnd::Preempted,
        ),
        (
            "runnable",
            "exit_to_user_mode_loop.isra.0",
            true,
            RunEnd::Preempted,
        ),
        (
            "blocked",
            "irqentry_exit_to_user_mode",
            true,
            RunEnd::Blocked,
        ),
        (
            "runnable",
            "__do_sys_sched_yield",
            true,
            RunEnd::RunnableOther,
        ),
        ("runnable", "__cond_resched", true, RunEnd::RunnableOther),
        ("runnable", "[unknown]", true, RunEnd::RunnableOther),
        (
            "runnable",
            "irqentry_exit_to_user_mode",
            false,
            RunEnd::RunnableOther,
        ),
        ("preempted", "[unknown]", true, RunEnd::Preempted),
    ] {
        let mut event = switch(10, 1, 10, 20, reason);
        let base = if kernel {
            0xffff_ffff_8100_0000
        } else {
            0x1000
        };
        stack(&mut event, base, "__schedule");
        stack(&mut event, base + 8, "schedule");
        stack(&mut event, base + 16, caller);
        // An ancestor alone is insufficient: yield, signal handling, etc.
        // can run underneath a return-to-user frame too.
        stack(&mut event, base + 24, "irqentry_exit_to_user_mode");
        let text = export(&[event, wake(20, 2, 20, 10, Some(20))]);
        let mut observed = Observations::default();
        decode::read(text.as_bytes(), &mut observed, &mut Symbols::new()).unwrap();
        assert!(
            matches!(observed.events[0].kind,
            EventKind::Switch { reason, .. } if reason == expected),
            "{reason} {caller} kernel={kernel}"
        );
    }
}

#[test]
fn socket_recheck_requires_matching_current_kernel_wait_and_wake() {
    for (wait_name, wake_name, kernel, expected) in [
        ("unix_stream_data_wait", "unix_write_space", true, true),
        (
            "unix_stream_data_wait.isra.0",
            "unix_write_space",
            true,
            true,
        ),
        ("sock_alloc_send_pskb", "unix_write_space", true, false),
        ("unix_stream_data_wait", "sock_def_readable", true, false),
        ("[unknown]", "unix_write_space", true, false),
        ("unix_stream_data_wait", "[unknown]", true, false),
        ("unix_stream_data_wait", "unix_write_space", false, false),
    ] {
        let mut samples = [
            switch(10, 2, 20, 10, "blocked"),
            wake(20, 1, 10, 20, Some(10)),
            wake(30, 1, 10, 20, Some(10)),
        ];
        let address = if kernel {
            0xffff_ffff_8100_0000
        } else {
            0x1000
        };
        stack(&mut samples[0], address, wait_name);
        for event in &mut samples[1..] {
            stack(event, address + 8, wake_name);
        }
        let mut observed = Observations::default();
        decode::read(
            export(&samples).as_bytes(),
            &mut observed,
            &mut Symbols::new(),
        )
        .unwrap();
        let recheck = Some(crate::event::WakeReason::ConditionRecheck);
        assert!(matches!(observed.events[1].kind,
            EventKind::Wake { reason, .. } if (reason == recheck) == expected));
        // Once woken, an old wait cannot qualify another notification.
        assert!(matches!(
            observed.events[2].kind,
            EventKind::Wake { reason: None, .. }
        ));

        // A switch-in without a captured wake also ends the old wait.
        samples[1] = switch(20, 1, 10, 20, "blocked");
        let mut observed = Observations::default();
        decode::read(
            export(&samples).as_bytes(),
            &mut observed,
            &mut Symbols::new(),
        )
        .unwrap();
        assert!(matches!(
            observed.events[2].kind,
            EventKind::Wake { reason: None, .. }
        ));
    }
}

#[test]
fn socket_read_rechecks_do_not_cut_cpu_work_or_start_false_fallbacks() {
    let mut samples = vec![
        switch(0, 0, 0, 20, "runnable"),
        wake(10_000, 2, 20, 10, Some(20)),
        switch(12_000, 2, 20, 0, "blocked"),
        switch(14_000, 0, 0, 10, "runnable"),
        wake(20_000, 1, 10, 20, Some(10)), // reading request frees sender space
        switch(22_000, 0, 0, 20, "runnable"),
        switch(24_000, 2, 20, 0, "blocked"), // caller is still waiting for data
        wake(7_014_000, 1, 10, 20, Some(10)), // actual reply after 7 ms CPU
        switch(7_016_000, 1, 10, 0, "blocked"),
        switch(7_020_000, 0, 0, 20, "runnable"),
        wake(7_022_000, 2, 20, 10, Some(20)), // reading reply frees target space
        switch(7_024_000, 2, 20, 0, "blocked"),
        switch(7_026_000, 0, 0, 10, "runnable"),
        switch(7_028_000, 1, 10, 0, "blocked"),
        wake(9_010_000, 2, 20, 10, Some(20)), // next real activation
    ];
    for i in [3, 4, 7, 8, 12, 13] {
        samples[i]["cpu"] = json!(1);
    }
    for i in [2, 6, 8, 13] {
        stack(
            &mut samples[i],
            0xffff_ffff_8100_0100,
            "unix_stream_data_wait",
        );
    }
    for i in [4, 10] {
        stack(&mut samples[i], 0xffff_ffff_8100_0200, "unix_write_space");
    }
    // The client resumed at 22 us, but its next blocking switch is at 24 us.
    // A second buffer-space notification in between has no current read-wait
    // stack to pair with. It must not complete the client's previous wait.
    let mut racing = wake(23_000, 1, 10, 20, Some(10));
    racing["cpu"] = json!(1);
    stack(&mut racing, 0xffff_ffff_8100_0200, "unix_write_space");
    samples.insert(6, racing);
    let text = export(&samples);
    let mut inventory = Inventory::default();
    let mut symbols = Symbols::new();
    decode::read(text.as_bytes(), &mut inventory, &mut symbols).unwrap();
    assert_eq!(inventory.switch_continuity_mismatches, 0);
    assert_eq!(inventory.runnable_events, 6); // recheck wakes remain in the stream
    let mut graph = GraphBuilder::new(1, "target".into(), &inventory.threads);
    decode::read(text.as_bytes(), &mut graph, &mut symbols).unwrap();
    graph.finalize();
    assert_eq!(graph.round_trips.len(), 1);
    let trip = &graph.round_trips[0];
    assert_eq!(trip.response_wake_ns, 7_014_000);
    let cpu: u64 = graph
        .critical_path(trip)
        .iter()
        .filter(|part| graph.nodes[part.node].kind == StateKind::Run)
        .map(|part| part.end_ns - part.start_ns)
        .sum();
    assert_eq!(cpu, 7_000_000);
    assert_eq!(graph.client_roots, 2);
    assert!(graph.fallback_bursts.is_empty());
    assert_eq!(graph.ambiguous_root_count(), 0);
}

#[test]
fn linux_round_trip_replays_through_both_passes_with_exact_stack_owners() {
    let mut samples = vec![
        switch(10, 0, 0, 20, "runnable"),
        wake(20, 2, 20, 10, Some(20)),
        switch(22, 2, 20, 10, "blocked"),
        wake(30, 1, 10, 30, Some(10)),
        switch(32, 1, 10, 30, "blocked"),
        switch(40, 3, 30, 0, "preempted"),
        switch(42, 0, 0, 30, "runnable"),
        wake(50, 3, 30, 10, Some(30)),
        switch(52, 3, 30, 10, "blocked"),
        wake(60, 1, 10, 20, Some(10)),
        switch(62, 1, 10, 20, "blocked"),
        switch(70, 2, 20, 0, "blocked"),
    ];
    stack(&mut samples[1], 0x200, "client_send");
    stack(&mut samples[3], 0x300, "call_helper");
    stack(&mut samples[4], 0x400, "wait_helper");
    stack(&mut samples[5], 0x500, "helper_cpu");
    stack(&mut samples[5], 0xffff_ffff_8100_1234, "schedule");
    let text = export(&samples);
    let mut inventory = Inventory::default();
    let mut symbols = Symbols::new();
    let (temporary, file) = TemporaryFile::open(".bin").unwrap();
    let mut writer = replay::Writer::new(file).unwrap();
    decode::read(
        text.as_bytes(),
        &mut replay::Recording::new(&mut inventory, &mut writer),
        &mut symbols,
    )
    .unwrap();
    writer.finish().unwrap();
    assert_eq!(inventory.duration_ns(), 60);
    assert_eq!(inventory.switch_continuity_mismatches, 0);
    assert_eq!(inventory.threads[&10].process_name, "target");
    assert_eq!(inventory.thread_names[&10], "worker");
    let helper = inventory
        .run_slices
        .iter()
        .find(|slice| slice.preempted)
        .unwrap();
    assert_eq!(helper.thread_id, 30);
    assert_eq!(helper.user_stack, [0x500]);
    assert_eq!(helper.kernel_stack, [0xffff_ffff_8100_1234]);
    assert!(symbols[&(3, 0x500)].contains("helper_cpu (in lab) (lab.rs:12)"));
    assert!(!helper.user_stack.contains(&0x300));
    let mut graph = GraphBuilder::new(1, "target".into(), &inventory.threads);
    replay::read(fs::File::open(&temporary.0).unwrap(), &mut graph).unwrap();
    graph.finalize();
    assert_eq!(graph.round_trips.len(), 1);
    assert_eq!(graph.round_trips[0].client_thread_id, 20);
    assert!(
        graph
            .wake_sites
            .iter()
            .any(|site| site.user_stack == [0x300])
    );
    assert!(
        graph
            .nodes
            .iter()
            .any(|node| node.thread_id == 10 && node.user_stack == [0x400])
    );
    assert!(
        graph
            .nodes
            .iter()
            .any(|node| node.thread_id == 30 && node.run_end == Some(RunEnd::Preempted))
    );
}

#[derive(Default)]
struct Observations {
    events: Vec<Event>,
    stacks: Vec<(usize, StackKind, Vec<u64>)>,
    statuses: Vec<(u64, Vec<usize>, String)>,
}
impl EventConsumer for Observations {
    type StackTarget = usize;
    fn event(&mut self, event: Event) -> Result<Option<usize>, String> {
        self.events.push(event);
        Ok(Some(self.events.len() - 1))
    }
    fn stack(&mut self, targets: &[usize], kind: StackKind, frames: Vec<u64>, _: StackTiming) {
        for &target in targets {
            self.stacks.push((target, kind, frames.clone()));
        }
    }
    fn stack_status(&mut self, thread_id: u64, targets: &[usize], status: StackStatus) {
        self.statuses
            .push((thread_id, targets.to_vec(), format!("{status:?}")));
    }
}

#[test]
fn compact_replay_preserves_decoded_events_and_stacks() {
    let mut samples = vec![
        switch(10, 0, 0, 20, "runnable"),
        wake(20, 2, 20, 10, Some(20)),
        switch(30, 2, 20, 0, "blocked"),
        wake(40, 1, 10, 20, None),
    ];
    stack(&mut samples[1], 0x200, "send");
    stack(&mut samples[2], 0x300, "blocked");
    stack(&mut samples[2], 0xffff_ffff_8100_0300, "schedule");
    samples[3]["interrupt"] = json!(true);

    let (temporary, file) = TemporaryFile::open(".bin").unwrap();
    let mut writer = replay::Writer::new(file).unwrap();
    let mut decoded = Observations::default();
    decode::read(
        export(&samples).as_bytes(),
        &mut replay::Recording::new(&mut decoded, &mut writer),
        &mut Symbols::new(),
    )
    .unwrap();
    writer.finish().unwrap();

    let mut replayed = Observations::default();
    replay::read(fs::File::open(&temporary.0).unwrap(), &mut replayed).unwrap();
    assert_eq!(
        format!("{:?}", decoded.events),
        format!("{:?}", replayed.events)
    );
    assert_eq!(decoded.stacks, replayed.stacks);
    assert_eq!(decoded.statuses, replayed.statuses);
}

#[test]
fn unavailable_process_id_uses_comm_fork_exit_or_prior_sample() {
    for record in [
        "1.0: PERF_RECORD_COMM: client:2/20\n".to_owned(),
        "1.0: PERF_RECORD_FORK(2:20):(9:90)\n".to_owned(),
        "1.0: PERF_RECORD_EXIT(2:20):(9:90)\n".to_owned(),
        format!("{}\n", wake(5, 2, 20, 10, Some(20))),
    ] {
        let mut samples = [
            switch(10, 0, 0, 20, "runnable"),
            wake(20, -1, 20, 10, Some(20)),
            switch(30, -1, 20, 10, "blocked"),
        ];
        stack(&mut samples[2], 0xffff_ffff_8100_1234, "do_task_dead");
        let text = export(&samples).replacen(
            "{\"format\":\"perfscan-linux-1\"}\n",
            &format!("{{\"format\":\"perfscan-linux-1\"}}\n{record}"),
            1,
        );
        let mut observed = Observations::default();
        let mut symbols = Symbols::new();
        decode::read(text.as_bytes(), &mut observed, &mut symbols).unwrap();
        assert!(
            observed
                .events
                .iter()
                .filter(|event| event.thread_id == 20)
                .all(|event| event.process_id == 2),
            "{record}"
        );
        assert!(symbols.contains_key(&(2, 0xffff_ffff_8100_1234)));
        assert!(!symbols.contains_key(&(-1, 0xffff_ffff_8100_1234)));
    }
}

#[test]
fn unknown_owner_is_not_guessed_from_tid_or_assigned_to_kernel() {
    let samples = [
        switch(10, 0, 0, 20, "runnable"),
        wake(20, -1, 20, 10, Some(20)),
        switch(30, -1, 20, 10, "blocked"),
    ];
    let mut observed = Observations::default();
    decode::read(
        export(&samples).as_bytes(),
        &mut observed,
        &mut Symbols::new(),
    )
    .unwrap();
    let unknown: Vec<_> = observed
        .events
        .iter()
        .filter(|event| event.thread_id == 20)
        .collect();
    assert_eq!(unknown.len(), 2);
    assert!(unknown.iter().all(|event| event.process_id == -1));
}

#[test]
fn new_fork_replaces_old_ownership_for_reused_tid() {
    let samples = [
        switch(10, 0, 0, 20, "runnable"),
        wake(20, -1, 20, 10, Some(20)),
        switch(30, -1, 20, 10, "blocked"),
    ];
    let text = export(&samples).replacen(
        "{\"format\":\"perfscan-linux-1\"}\n",
        "{\"format\":\"perfscan-linux-1\"}\n1.0: PERF_RECORD_EXIT(2:20):(9:90)\n2.0: PERF_RECORD_FORK(3:20):(9:90)\n",
        1,
    );
    let mut observed = Observations::default();
    decode::read(text.as_bytes(), &mut observed, &mut Symbols::new()).unwrap();
    assert!(
        observed
            .events
            .iter()
            .filter(|event| event.thread_id == 20)
            .all(|event| event.process_id == 3)
    );
}

#[test]
fn unknown_waker_does_not_create_a_dependency_and_idle_tids_are_per_cpu() {
    let mut samples = vec![
        switch(10, 0, 0, 10, "runnable"),
        wake(20, 2, 20, 10, None),
        switch(30, 1, 10, 0, "blocked"),
        switch(40, 0, 0, 11, "runnable"),
    ];
    samples[3]["cpu"] = json!(1);
    let mut observed = Observations::default();
    decode::read(
        export(&samples).as_bytes(),
        &mut observed,
        &mut Symbols::new(),
    )
    .unwrap();
    assert!(observed.events.iter().any(|event| matches!(
        event.kind,
        EventKind::Wake {
            waker: None,
            reason: None,
            ..
        }
    )));
    let idle: Vec<_> = observed
        .events
        .iter()
        .filter(|event| event.process_id == 0)
        .collect();
    assert!(
        idle.iter()
            .any(|event| event.cpu_id == 0 && event.thread_id == u64::MAX)
    );
    assert!(
        idle.iter()
            .any(|event| event.cpu_id == 1 && event.thread_id == u64::MAX - 1)
    );
}

#[test]
fn preserves_wait_and_fallback_without_a_completion_wake() {
    let samples = vec![
        switch(10, 0, 0, 20, "runnable"),
        wake(20, 2, 20, 10, Some(20)),
        switch(22, 2, 20, 10, "blocked"),
        switch(30, 1, 10, 0, "blocked"),
        wake(40, 0, 0, 10, None),
        switch(42, 0, 0, 10, "runnable"),
        switch(50, 1, 10, 0, "blocked"),
        wake(100, 2, 20, 10, Some(20)),
    ];
    let text = export(&samples);
    let mut inventory = Inventory::default();
    decode::read(text.as_bytes(), &mut inventory, &mut Symbols::new()).unwrap();
    let mut graph = GraphBuilder::new(1, "target".into(), &inventory.threads);
    decode::read(text.as_bytes(), &mut graph, &mut Symbols::new()).unwrap();
    graph.finalize();
    assert!(graph.round_trips.is_empty());
    assert_eq!(graph.confident_fallback_bursts().count(), 1);
    assert_eq!(graph.fallback_bursts[0].end_ns, 50);
    assert!(graph.nodes.iter().any(|node| node.kind == StateKind::Wait
        && node.start_ns == 30
        && node.end_ns == Some(40)));
}

#[test]
fn non_thread_wakes_keep_kernel_evidence_without_interrupted_user_code() {
    for interrupt in [false, true] {
        let mut samples = [
            switch(10, 0, 0, 20, "runnable"),
            wake(20, 2, 20, 10, Some(20)),
            switch(22, 2, 20, 10, "blocked"),
            switch(30, 1, 10, 30, "blocked"),
            wake(40, 3, 30, 10, None),
            switch(42, 3, 30, 10, "blocked"),
            wake(50, 1, 10, 20, Some(10)),
        ];
        samples[4]["interrupt"] = json!(interrupt);
        stack(&mut samples[4], 0xffff_ffff_8100_0000, "flush_end_io");
        stack(&mut samples[4], 0x3000, "unrelated_interrupted_code");
        let text = export(&samples);
        let mut inventory = Inventory::default();
        decode::read(text.as_bytes(), &mut inventory, &mut Symbols::new()).unwrap();
        let mut graph = GraphBuilder::new(1, "target".into(), &inventory.threads);
        decode::read(text.as_bytes(), &mut graph, &mut Symbols::new()).unwrap();
        let ready = graph.nodes.iter().find(|node| node.start_ns == 40).unwrap();
        let site = graph.wake_site_for_ready(ready.id).unwrap();
        assert!(graph.thread_wake_site_for_ready(ready.id).is_none());
        assert!(!graph.wake_sites[site].has_waker);
        assert_eq!(graph.wake_sites[site].thread_id, 30);
        assert_eq!(graph.wake_sites[site].process_id, 3);
        assert_eq!(graph.wake_sites[site].kernel_stack, [0xffff_ffff_8100_0000]);
        assert!(graph.wake_sites[site].user_stack.is_empty());
        let wait = graph
            .nodes
            .iter()
            .find(|node| node.kind == StateKind::Wait)
            .unwrap();
        assert_eq!(wait.duration_ns(), Some(10));
        assert_eq!(
            wait.wake_reason,
            interrupt.then_some(crate::event::WakeReason::InterruptContext)
        );
        assert_eq!(graph.client_roots, 1);
        assert_eq!(graph.round_trips.len(), 1);
        assert_eq!(graph.round_trips[0].response_wake_ns, 50);
        assert!(graph.nodes.iter().all(|node| node.thread_id != 30));
        // Contradictory exports must not attribute an interrupt to a thread.
        samples[4]["interrupt"] = json!(true);
        samples[4]["waker"] = json!(30);
        assert!(
            decode::read(
                export(&samples).as_bytes(),
                &mut Inventory::default(),
                &mut Symbols::new()
            )
            .is_err()
        );
    }
}

#[test]
fn refuses_loss_throttling_truncation_bad_ownership_and_misordering() {
    let normal = export(&[
        switch(10, 0, 0, 20, "runnable"),
        wake(20, 2, 20, 10, Some(20)),
    ]);
    let mut wrong_switch = switch(10, 2, 20, 10, "blocked");
    wrong_switch["tid"] = json!(30);
    for text in [
        normal.replace("{\"end\":true}", "0.0: PERF_RECORD_LOST lost 8"),
        normal.replace("{\"end\":true}", "{\"error\":\"throttled\"}"),
        normal.replace("{\"end\":true}", ""),
        export(&[
            switch(30, 0, 0, 10, "runnable"),
            wake(20, 2, 20, 10, Some(20)),
        ]),
        export(&[
            switch(10, 0, 0, 10, "runnable"),
            wake(20, 2, 20, 10, Some(30)),
        ]),
        export(&[wrong_switch, wake(20, 2, 20, 10, Some(20))]),
    ] {
        assert!(
            decode::read(
                text.as_bytes(),
                &mut Inventory::default(),
                &mut Symbols::new()
            )
            .is_err()
        );
    }
}

#[test]
fn sample_names_cannot_masquerade_as_metadata_or_loss_markers() {
    let mut samples = vec![
        switch(10, 0, 0, 20, "runnable"),
        wake(20, 2, 20, 10, Some(20)),
    ];
    samples[1]["comm"] = json!("PERF_RECORD_LOST");
    decode::read(
        export(&samples).as_bytes(),
        &mut Inventory::default(),
        &mut Symbols::new(),
    )
    .unwrap();
}
