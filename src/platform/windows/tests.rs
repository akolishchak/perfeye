use super::*;

fn put32(p: &mut [u8], at: usize, value: u32) {
    p[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(p: &mut [u8], at: usize, value: u64) {
    p[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

// Encode independent fixtures using the documented ETW layouts, including
// physical per-CPU buffers stored in a different order than their timestamps.
fn perf(group: u8, opcode: u8, version: u16, time: u64, payload: Vec<u8>) -> Vec<u8> {
    let mut value = vec![0; 16];
    value[..2].copy_from_slice(&version.to_le_bytes());
    value[2..4].copy_from_slice(&[0x11, 0xc0]);
    value[4..6].copy_from_slice(&((16 + payload.len()) as u16).to_le_bytes());
    value[6..8].copy_from_slice(&[opcode, group]);
    put64(&mut value, 8, time);
    value.extend(payload);
    value.resize(value.len().next_multiple_of(8), 0);
    value
}

fn buffer(cpu: u16, events: Vec<Vec<u8>>) -> Vec<u8> {
    let mut value = vec![0; 72];
    value[40..42].copy_from_slice(&cpu.to_le_bytes());
    value[52] = 0x20;
    for event in events {
        value.extend(event);
    }
    let size = value.len() as u32;
    put32(&mut value, 0, size);
    put32(&mut value, 4, size);
    value
}

fn header(buffers: u32) -> Vec<u8> {
    let mut p = vec![0; 280];
    put32(&mut p, 12, 2);
    put32(&mut p, 36, buffers);
    put32(&mut p, 44, 8);
    put64(&mut p, 256, 10_000_000);
    put32(&mut p, 272, 1);
    perf(0, 0, 2, 1, p)
}

fn thread(pid: u32, tid: u32) -> Vec<u8> {
    let mut p = vec![0; 74];
    put32(&mut p, 0, pid);
    put32(&mut p, 4, tid);
    perf(5, 3, 3, 1, p)
}

fn thread_exit(t: u64, pid: u32, tid: u32) -> Vec<u8> {
    let mut p = vec![0; 74];
    put32(&mut p, 0, pid);
    put32(&mut p, 4, tid);
    perf(5, 2, 3, t, p)
}

fn thread_start(t: u64, pid: u32, tid: u32) -> Vec<u8> {
    let mut p = vec![0; 74];
    put32(&mut p, 0, pid);
    put32(&mut p, 4, tid);
    perf(5, 1, 3, t, p)
}

fn process_exit(t: u64, pid: u32) -> Vec<u8> {
    let mut p = vec![0; 41];
    put32(&mut p, 8, pid);
    perf(3, 2, 4, t, p)
}

fn switch(t: u64, old: u32, new: u32, state: u8, reason: u8) -> Vec<u8> {
    let mut p = vec![0; 28];
    put32(&mut p, 0, new);
    put32(&mut p, 4, old);
    p[12] = reason;
    p[14] = state;
    perf(5, 36, 5, t, p)
}

fn wake(t: u64, tid: u32, flags: u8) -> Vec<u8> {
    let mut p = vec![0; 8];
    put32(&mut p, 0, tid);
    p[4] = 1;
    p[6] = flags;
    perf(5, 50, 2, t, p)
}

fn stack(t: u64, original: u64, pid: u32, tid: u32, ip: u64) -> Vec<u8> {
    let mut p = vec![0; 24];
    put64(&mut p, 0, original);
    put32(&mut p, 8, pid);
    put32(&mut p, 12, tid);
    put64(&mut p, 16, ip);
    perf(24, 32, 2, t, p)
}

fn fixture() -> Vec<u8> {
    let mut value = buffer(
        0,
        vec![header(3), thread(8, 10), thread(16, 20), thread(24, 30)],
    );
    value.extend(buffer(
        1,
        vec![
            switch(11, 0, 10, 1, 0),
            switch(12, 10, 0, 5, 6),
            switch(30, 0, 10, 1, 0),
            stack(31, 30, 8, 10, 0xffff_8000_0000_0100),
            stack(32, 30, 8, 10, 0x1000),
            switch(40, 10, 30, 1, 32),
            switch(70, 30, 20, 5, 6),
            stack(71, 70, 16, 20, 0xffff_8000_0000_0200),
            stack(72, 70, 16, 20, 0x2000),
            switch(80, 20, 0, 5, 6),
        ],
    ));
    value.extend(buffer(
        0,
        vec![
            switch(10, 0, 20, 1, 0),
            wake(20, 10, 0),
            stack(21, 20, 16, 20, 0xffff_8000_0000_0300),
            stack(22, 20, 16, 20, 0x3000),
            switch(23, 20, 0, 5, 6),
            switch(50, 0, 10, 1, 0),
            stack(51, 50, 8, 10, 0xffff_8000_0000_0400),
            stack(52, 50, 8, 10, 0x4000),
            wake(60, 20, 0),
            stack(61, 60, 8, 10, 0xffff_8000_0000_0500),
            stack(62, 60, 8, 10, 0x5000),
            switch(65, 10, 0, 5, 6),
        ],
    ));
    value
}

#[test]
fn windows_round_trip_and_incoming_stack_belong_to_previous_outgoing_run() {
    let trace = Trace::parse(fixture()).unwrap();
    let mut trace_index = crate::trace_index::TraceIndex::default();
    read(&trace, &mut trace_index).unwrap();
    assert_eq!(trace_index.switch_events, 10);
    assert_eq!(trace_index.runnable_events, 2);
    assert_eq!(trace_index.switch_continuity_mismatches, 0);
    assert_eq!(trace_index.timestamp_regressions, 0);
    let run = trace_index
        .run_slices
        .iter()
        .find(|s| s.thread_id == 10 && s.start_ns == 3000)
        .unwrap();
    assert_eq!((run.end_ns, run.preempted, run.cpu_id), (4000, true, 1));
    assert_eq!(run.user_stack, [0x4000]);
    assert_eq!(run.kernel_stack, [0xffff_8000_0000_0400]);
    let mut graph = crate::graph::GraphBuilder::new(8, "target".into(), &trace_index.threads);
    read(&trace, &mut graph).unwrap();
    graph.finalize();
    assert_eq!(graph.round_trips.len(), 1);
    let trip = &graph.round_trips[0];
    assert_eq!((trip.start_ns, trip.response_wake_ns), (2000, 6000));
    assert_eq!(
        graph.wake_sites[trip.activation_wake_site].user_stack,
        [0x3000]
    );
    assert_eq!(
        graph.wake_sites[trip.completion_wake_site].user_stack,
        [0x5000]
    );
    let path = graph.critical_path(trip);
    assert_eq!(
        path.iter().map(|s| s.end_ns - s.start_ns).sum::<u64>(),
        4000
    );
    let preempted = graph
        .nodes
        .iter()
        .find(|n| n.thread_id == 10 && n.start_ns == 3000)
        .unwrap();
    assert_eq!(preempted.user_stack, [0x4000]);
}

#[test]
fn reused_windows_tid_has_distinct_lifetimes_and_native_display_id() {
    let trace = Trace::parse(buffer(
        0,
        vec![
            header(1),
            thread(8, 10),
            thread(16, 20),
            switch(10, 0, 10, 1, 0),
            wake(15, 20, 0),
            switch(20, 10, 0, 5, 6),
            thread_exit(21, 8, 10),
            thread_start(30, 16, 10),
            stack(31, 15, 8, 10, 0xffff_8000_0000_0100),
            switch(40, 0, 10, 1, 0),
            switch(50, 10, 0, 5, 6),
            thread_exit(51, 16, 10),
            thread_start(60, 16, 10),
            switch(70, 0, 10, 1, 0),
            switch(80, 10, 0, 5, 6),
        ],
    ))
    .unwrap();
    let mut trace_index = crate::trace_index::TraceIndex::default();
    read(&trace, &mut trace_index).unwrap();
    assert_eq!(trace_index.switch_events, 6);
    let ids: Vec<_> = trace_index
        .run_slices
        .iter()
        .filter(|slice| slice.thread_id != u64::MAX)
        .map(|slice| slice.thread_id)
        .collect();
    assert_eq!(ids.len(), 3);
    assert_eq!(ids[0], 10);
    assert_ne!(ids[0], ids[1]);
    assert_ne!(ids[1], ids[2]);
    assert_eq!(
        ids.iter()
            .map(|&id| trace_index.threads[&id].process_id)
            .collect::<Vec<_>>(),
        [8, 16, 16]
    );
    assert!(ids.iter().all(|&id| trace_index.native_thread_id(id) == 10));
    assert_eq!(trace_index.wake_stacks(0).0, &[0xffff_8000_0000_0100]);
}

#[test]
fn exit_notification_does_not_start_a_request_and_process_exit_closes_backlog() {
    let trace = Trace::parse(buffer(
        0,
        vec![
            header(1),
            thread(8, 10),
            thread(8, 11),
            thread(16, 20),
            thread(24, 30),
            switch(10, 0, 20, 1, 0),
            wake(20, 10, 0),
            switch(21, 20, 10, 5, 6),
            switch(30, 10, 30, 5, 6),
            thread_exit(31, 24, 30),
            process_exit(32, 24),
            wake(33, 11, 0), // Caller exit releases target's join, not another request.
            switch(34, 30, 11, 4, 0),
            switch(35, 11, 0, 5, 6),
            switch(40, 0, 20, 1, 0),
            wake(41, 10, 0),
            switch(42, 20, 10, 5, 6),
            wake(50, 11, 0),
            switch(51, 10, 11, 4, 0),
            thread_exit(52, 8, 11),
            process_exit(53, 8),
            switch(54, 11, 0, 4, 0), // Include the final exit-cleanup CPU interval.
            process_exit(55, 16),    // No running context: must not assign idle TID to pid 16.
        ],
    ))
    .unwrap();
    let mut trace_index = crate::trace_index::TraceIndex::default();
    read(&trace, &mut trace_index).unwrap();
    assert!(!trace_index.threads.contains_key(&u64::MAX));
    let mut graph = crate::graph::GraphBuilder::new(8, "target".into(), &trace_index.threads);
    read(&trace, &mut graph).unwrap();
    graph.finalize();
    assert_eq!(graph.client_roots, 2); // Two activations by 20, none by terminating 30.
    assert_eq!(graph.ambiguous_root_count(), 0);
    assert_eq!(graph.censored_root_count(), 0);
    assert_eq!(graph.fallback_bursts.len(), 2);
    let burst = &graph.fallback_bursts[1];
    assert_eq!((burst.start_ns, burst.end_ns), (4100, 5400));
    assert_eq!(
        graph
            .fallback_critical_path(burst)
            .iter()
            .map(|s| s.duration_ns())
            .sum::<u64>(),
        1300
    );
    assert_eq!(graph.last_timestamp_ns, 5400);
}

#[test]
fn windows_window_preserves_incoming_stacks_and_clips_cpu_exactly() {
    let trace = Trace::parse(fixture()).unwrap();
    let mut trace_index = crate::trace_index::TraceIndex::default();
    read(&trace, &mut trace_index).unwrap();
    trace_index.retain_from(2000);
    assert_eq!(
        trace_index
            .process_summaries()
            .iter()
            .find(|p| p.process_id == 8)
            .unwrap()
            .cpu_ns,
        2500
    );
    // Use the real file dispatch/filter, not a second implementation of it.
    let path = std::env::temp_dir().join(format!("perfeye-window-{}.etl", std::process::id()));
    std::fs::write(&path, fixture()).unwrap();
    let mut graph = crate::graph::GraphBuilder::new(8, "target".into(), &trace_index.threads);
    let result = crate::reader::read_trace_from(&path, &mut graph, 2000);
    std::fs::remove_file(&path).unwrap();
    result.unwrap();
    graph.finalize();
    assert_eq!(graph.round_trips.len(), 1);
    let trip = &graph.round_trips[0];
    assert_eq!(trip.response_wake_ns(), 4000);
    assert_eq!(
        graph.wake_sites[trip.activation_wake_site].user_stack,
        [0x3000]
    );
    assert_eq!(
        graph.wake_sites[trip.completion_wake_site].user_stack,
        [0x5000]
    );
    let run = graph
        .nodes
        .iter()
        .find(|n| n.start_ns == 3000 && n.kind == crate::graph::StateKind::Run)
        .unwrap();
    assert_eq!(run.user_stack, [0x4000]);
}

#[test]
fn dpc_wake_keeps_kernel_stack_without_inventing_a_waker() {
    let mut data = buffer(0, vec![header(2), thread(8, 10), thread(16, 20)]);
    data.extend(buffer(
        0,
        vec![
            switch(10, 0, 20, 1, 0),
            wake(20, 10, 1),
            stack(21, 20, 16, 20, 0xffff_8000_0000_0300),
            stack(22, 20, 16, 20, 0x3000),
            switch(30, 20, 10, 5, 6),
        ],
    ));
    let trace = Trace::parse(data).unwrap();
    let mut trace_index = crate::trace_index::TraceIndex::default();
    read(&trace, &mut trace_index).unwrap();
    let mut graph = crate::graph::GraphBuilder::new(8, "target".into(), &trace_index.threads);
    read(&trace, &mut graph).unwrap();
    assert_eq!(graph.client_roots, 0);
    assert!(!graph.wake_sites[0].has_waker);
    assert_eq!(graph.wake_sites[0].kernel_stack, [0xffff_8000_0000_0300]);
    assert!(graph.wake_sites[0].user_stack.is_empty());
}

#[test]
fn direct_handoff_keeps_the_waking_thread() {
    for (flags, expected) in [(0, Some(20)), (8, Some(20)), (9, None), (0x40, None)] {
        let mut data = buffer(0, vec![header(2), thread(8, 10), thread(16, 20)]);
        data.extend(buffer(
            0,
            vec![
                switch(10, 0, 20, 1, 0),
                wake(20, 10, flags),
                stack(21, 20, 16, 20, 0xffff_8000_0000_0300),
                switch(30, 20, 10, 5, 6),
            ],
        ));
        let trace = Trace::parse(data).unwrap();
        let mut trace_index = crate::trace_index::TraceIndex::default();
        read(&trace, &mut trace_index).unwrap();
        assert_eq!(
            trace_index.wakes[0].waker_thread_id, expected,
            "flags {flags}"
        );
    }
}

#[test]
fn truncated_corrupt_compressed_and_lossy_etl_is_rejected() {
    let original = fixture();
    let first_buffer = u32_at(&original, 0).unwrap() as usize;
    assert!(Trace::parse(original[..first_buffer].to_vec()).is_err());
    for length in [0, 1, 71, 90, original.len() - 1] {
        assert!(Trace::parse(original[..length].to_vec()).is_err());
    }
    for flags in [2, 4, 8, 0x40] {
        let mut data = original.clone();
        data[52] |= flags;
        assert!(Trace::parse(data).is_err());
    }
    for field in [48, 276] {
        let mut data = original.clone();
        put32(&mut data, 72 + 16 + field, 1);
        assert!(Trace::parse(data).is_err());
    }
    let mut data = original;
    data[72 + 2] = 0x99;
    assert!(Trace::parse(data).is_err());
}

#[test]
fn windows_switch_reasons() {
    assert_eq!(run_end(5, 6), RunEnd::Blocked);
    assert_eq!(run_end(1, 30), RunEnd::Preempted);
    assert_eq!(run_end(1, 32), RunEnd::Preempted);
    assert_eq!(run_end(1, 33), RunEnd::Yielded);
    assert_eq!(run_end(1, 0), RunEnd::RunnableOther);
}

#[test]
#[ignore = "requires a supplied ETL; PERFEYE_WINDOWS_TRACE=path cargo test windows_recording -- --ignored --nocapture"]
fn windows_recording() {
    let path = std::env::var_os("PERFEYE_WINDOWS_TRACE").expect("PERFEYE_WINDOWS_TRACE");
    let mut trace_index = crate::trace_index::TraceIndex::default();
    read_trace(Path::new(&path), &mut trace_index).unwrap();
    assert_eq!(trace_index.switch_continuity_mismatches, 0);
    assert_eq!(trace_index.timestamp_regressions, 0);
    println!(
        "switches={} wakes={}",
        trace_index.switch_events, trace_index.runnable_events
    );
    compare_reference(Path::new(&path), &trace_index);
    for process in trace_index.process_summaries() {
        println!(
            "pid={} cpu_ns={} {}",
            process.process_id, process.cpu_ns, process.process_name
        );
    }
    if let Ok(pid) = std::env::var("PERFEYE_WINDOWS_PID") {
        let pid = pid.parse().unwrap();
        let mut graph = crate::graph::GraphBuilder::new(pid, "lab".into(), &trace_index.threads);
        read_trace(Path::new(&path), &mut graph).unwrap();
        graph.finalize();
        println!(
            "graph integrity={:?} roundtrips={} fallbacks={}",
            graph.integrity,
            graph.round_trips.len(),
            graph.fallback_bursts.len()
        );
        println!(
            "roots={} censored={}",
            graph.client_roots,
            graph.censored_root_count()
        );
    }
}

fn compare_reference(path: &Path, trace_index: &crate::trace_index::TraceIndex) {
    let reference = std::fs::read_to_string(path.with_extension("reference.tsv"))
        .expect("run scripts/check-windows-etl.py first");
    let actual: HashMap<_, _> = trace_index
        .process_summaries()
        .iter()
        .map(|p| (p.process_id, p.cpu_ns))
        .collect();
    let mut expected = HashMap::new();
    for line in reference.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        match fields.as_slice() {
            ["switches", value] => {
                assert_eq!(trace_index.switch_events, value.parse::<u64>().unwrap())
            }
            ["wakes", value] => {
                assert_eq!(trace_index.runnable_events, value.parse::<u64>().unwrap())
            }
            ["stack_records", value] => {
                let trace = Trace::open(path).unwrap();
                assert_eq!(
                    trace
                        .records
                        .iter()
                        .filter(|r| (r.group, r.opcode) == (24, 32))
                        .count(),
                    value.parse::<usize>().unwrap()
                );
            }
            ["cpu", pid, ns] => {
                expected.insert(pid.parse::<i32>().unwrap(), ns.parse::<u64>().unwrap());
            }
            _ => panic!("invalid reference row {line}"),
        }
    }
    assert_eq!(
        actual,
        expected,
        "CPU accounting differs from independent parser: {}",
        path.display()
    );
}

#[test]
#[ignore = "requires imported Windows labs and checker output; set PERFEYE_WINDOWS_LABS"]
fn windows_lab_recordings_match_independent_oracle() {
    let directory = std::env::var_os("PERFEYE_WINDOWS_LABS").expect("PERFEYE_WINDOWS_LABS");
    let mut count = 0;
    for dir in std::fs::read_dir(directory).unwrap() {
        let dir = dir.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "etl") {
                continue;
            }
            let mut trace_index = crate::trace_index::TraceIndex::default();
            read_trace(&path, &mut trace_index).unwrap();
            compare_reference(&path, &trace_index);
            assert_eq!(trace_index.timestamp_regressions, 0);
            assert_eq!(trace_index.switch_continuity_mismatches, 0);
            println!(
                "PASS {} switches={} wakes={}",
                path.file_name().unwrap().to_string_lossy(),
                trace_index.switch_events,
                trace_index.runnable_events
            );
            count += 1;
        }
    }
    assert_eq!(count, 21, "expected the 20 scenarios plus mix");
}

#[test]
#[ignore = "requires imported Windows labs; records a boundary before each lab's first request"]
fn windows_lab_analysis_boundaries() {
    struct FirstRequest {
        callers: HashSet<u64>,
        entries: HashSet<u64>,
        first: Option<u64>,
    }
    impl EventConsumer for FirstRequest {
        type StackTarget = ();
        fn event(&mut self, event: Event) -> Result<Option<()>, String> {
            if let EventKind::Wake {
                wakee,
                waker: Some(waker),
                ..
            } = event.kind
                && self.callers.contains(&waker)
                && self.entries.contains(&wakee)
            {
                self.first.get_or_insert(event.timestamp_ns);
            }
            Ok(None)
        }
        fn stack(&mut self, _: &[()], _: StackKind, _: Vec<u64>, _: StackTiming) {}
    }
    let directory = std::env::var_os("PERFEYE_WINDOWS_LABS").expect("PERFEYE_WINDOWS_LABS");
    let mut count = 0;
    for dir in std::fs::read_dir(directory).unwrap() {
        let dir = dir.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "etl") {
                continue;
            }
            let lab = std::fs::read_to_string(path.with_extension("lab.txt")).unwrap();
            let caller_pids: HashSet<u32> = lab
                .lines()
                .filter_map(|line| line.trim().strip_prefix("caller pid="))
                .map(|line| line.split_whitespace().next().unwrap().parse().unwrap())
                .collect();
            let trace = Trace::open(&path).unwrap();
            let metadata = Metadata::read(&trace).unwrap();
            let mut first = FirstRequest {
                callers: metadata
                    .threads
                    .iter()
                    .filter(|(_, (pid, _, _))| caller_pids.contains(pid))
                    .map(|(&tid, _)| tid)
                    .collect(),
                entries: metadata
                    .threads
                    .iter()
                    .filter(|(_, (_, _, name))| name.starts_with("lab-entry-"))
                    .map(|(&tid, _)| tid)
                    .collect(),
                first: None,
            };
            read(&trace, &mut first).unwrap();
            let beginning = trace
                .records
                .iter()
                .find(|r| r.group == 5 && matches!(r.opcode, 36 | 50))
                .unwrap();
            let offset = first
                .first
                .expect("no caller activation of a lab entry thread")
                - trace.ns(beginning.time).unwrap()
                - 1;
            let value = format!("{}.{:09}", offset / 1_000_000_000, offset % 1_000_000_000);
            std::fs::write(path.with_extension("analysis-from.txt"), &value).unwrap();
            println!("{} --from {value}", path.display());
            count += 1;
        }
    }
    assert_eq!(count, 21);
}
