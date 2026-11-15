//! A tiny manufactured perf.data file exercises the native reader without
//! perf_event_open privileges. It is not a live capture validation.
use super::*;
use crate::trace_index::TraceIndex;
use std::process::Command;

fn u32le(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend(value.to_le_bytes());
}
fn u64le(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend(value.to_le_bytes());
}
fn string(bytes: &mut Vec<u8>, value: &str) {
    bytes.extend(value.as_bytes());
    bytes.push(0);
}
fn sized(bytes: &mut Vec<u8>, value: &str) {
    u64le(bytes, value.len() as u64);
    bytes.extend(value.as_bytes());
}
fn record(kind: u32, body: Vec<u8>) -> Vec<u8> {
    let mut bytes = Vec::new();
    u32le(&mut bytes, kind);
    bytes.extend(0u16.to_le_bytes());
    bytes.extend(((8 + body.len()) as u16).to_le_bytes());
    bytes.extend(body);
    bytes
}

const SAMPLE_TYPE: u64 = 1 | 2 | 4 | 32 | 64 | 128 | 1024;

fn sample(id: u64, time: u64, pid: u32, tid: u32, raw: Vec<u8>, user_ip: u64) -> Vec<u8> {
    let mut body = Vec::new();
    u64le(&mut body, 0xffff_ffff_8100_0010); // sample IP
    u32le(&mut body, pid);
    u32le(&mut body, tid);
    u64le(&mut body, time);
    u64le(&mut body, id);
    u32le(&mut body, 0);
    u32le(&mut body, 0); // CPU
    u64le(&mut body, 4); // call chain, leaf first
    u64le(&mut body, (-128i64) as u64);
    u64le(&mut body, 0xffff_ffff_8100_0010);
    u64le(&mut body, (-512i64) as u64);
    u64le(&mut body, user_ip);
    u32le(&mut body, raw.len() as u32);
    body.extend(raw);
    while !body.len().is_multiple_of(8) {
        body.push(0);
    }
    let mut event = record(9, body);
    event[4] = 1; // PERF_RECORD_MISC_KERNEL
    event
}

fn common(id: u16, tid: u32, flags: u8) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend(id.to_le_bytes());
    raw.push(flags);
    raw.push(0);
    u32le(&mut raw, tid);
    raw
}

fn comm(bytes: &mut Vec<u8>, name: &str) {
    let mut data = [0; 16];
    data[..name.len()].copy_from_slice(name.as_bytes());
    bytes.extend(data);
}

fn fixture(binary: &Path, user_ip: u64, mapping: (u64, u64), exit_ids: (u32, u32)) -> Vec<u8> {
    let mut trace = b"\x17\x08\x44tracing0.6\0".to_vec();
    trace.extend([0, 8]);
    u32le(&mut trace, 4096);
    string(&mut trace, "header_page");
    sized(
        &mut trace,
        "\tfield:u64 timestamp; offset:0; size:8; signed:0;\n\tfield:local_t commit; offset:8; size:8; signed:1;\n\tfield:int overwrite; offset:8; size:1; signed:1;\n\tfield:char data; offset:16; size:4080; signed:1;\n",
    );
    string(&mut trace, "header_event");
    sized(&mut trace, "");
    u32le(&mut trace, 0); // ftrace events
    u32le(&mut trace, 1);
    string(&mut trace, "sched");
    u32le(&mut trace, 2);
    let common = "format:\n\tfield:unsigned short common_type; offset:0; size:2; signed:0;\n\tfield:unsigned char common_flags; offset:2; size:1; signed:0;\n\tfield:unsigned char common_preempt_count; offset:3; size:1; signed:0;\n\tfield:int common_pid; offset:4; size:4; signed:1;\n\n";
    sized(
        &mut trace,
        &format!(
            "name: sched_switch\nID: 101\n{common}\tfield:char prev_comm[16]; offset:8; size:16; signed:1;\n\tfield:pid_t prev_pid; offset:24; size:4; signed:1;\n\tfield:int prev_prio; offset:28; size:4; signed:1;\n\tfield:long prev_state; offset:32; size:8; signed:1;\n\tfield:char next_comm[16]; offset:40; size:16; signed:1;\n\tfield:pid_t next_pid; offset:56; size:4; signed:1;\n\tfield:int next_prio; offset:60; size:4; signed:1;\n\nprint fmt: \"%s\", __print_flags(REC->prev_state & 255, \"|\", {{1, \"S\"}}, {{2, \"D\"}}, {{4, \"T\"}}, {{8, \"t\"}}, {{16, \"X\"}}, {{32, \"Z\"}}, {{64, \"P\"}}, {{128, \"I\"}})\n"
        ),
    );
    sized(
        &mut trace,
        &format!(
            "name: sched_waking\nID: 102\n{common}\tfield:char comm[16]; offset:8; size:16; signed:1;\n\tfield:pid_t pid; offset:24; size:4; signed:1;\n\tfield:int prio; offset:28; size:4; signed:1;\n\tfield:int target_cpu; offset:32; size:4; signed:1;\n\nprint fmt: \"pid=%d\", REC->pid\n"
        ),
    );
    u32le(&mut trace, 0);
    u32le(&mut trace, 0);
    u64le(&mut trace, 0); // kallsyms, printk, saved comms

    let mut events = Vec::new();
    for (pid, tid) in [(1, 10), (2, 20)] {
        let mut body = Vec::new();
        u32le(&mut body, pid);
        u32le(&mut body, tid);
        u64le(&mut body, 0x400000 + mapping.0);
        u64le(&mut body, 0x10000000);
        u64le(&mut body, mapping.1);
        string(&mut body, binary.to_str().unwrap());
        while !body.len().is_multiple_of(8) {
            body.push(0);
        }
        u32le(&mut body, pid);
        u32le(&mut body, tid);
        u64le(&mut body, 1);
        u64le(&mut body, 101);
        u32le(&mut body, 0);
        u32le(&mut body, 0);
        let mut mmap = record(1, body);
        mmap[4] = 2; // user mapping
        events.extend(mmap);
    }
    for (pid, tid, name) in [
        (1, 1, "target"),
        (1, 10, "worker"),
        (2, 2, "caller"),
        (2, 20, "client"),
    ] {
        let mut body = Vec::new();
        u32le(&mut body, pid);
        u32le(&mut body, tid);
        string(&mut body, name);
        while !body.len().is_multiple_of(8) {
            body.push(0);
        }
        u32le(&mut body, pid);
        u32le(&mut body, tid);
        u64le(&mut body, 1);
        u64le(&mut body, 101);
        u32le(&mut body, 0);
        u32le(&mut body, 0);
        events.extend(record(3, body));
    }
    for (time, pid, tid, next, state) in
        [(10, 0, 0, 20, 0), (30, 2, 20, 10, 1), (40, 1, 10, 20, 256)]
    {
        let mut raw = common_raw(101, tid, 0);
        comm(&mut raw, "worker");
        u32le(&mut raw, tid);
        u32le(&mut raw, 120);
        u64le(&mut raw, state);
        comm(&mut raw, "next");
        u32le(&mut raw, next);
        u32le(&mut raw, 120);
        events.extend(sample(101, time, pid, tid, raw, user_ip));
    }
    let mut raw = common_raw(102, 20, 0);
    comm(&mut raw, "worker");
    u32le(&mut raw, 10);
    u32le(&mut raw, 120);
    u32le(&mut raw, 0);
    events.extend(sample(102, 20, 2, 20, raw, user_ip)); // deliberately unsorted disk order
    let mut raw = common_raw(102, 20, 8);
    comm(&mut raw, "worker");
    u32le(&mut raw, 10);
    u32le(&mut raw, 120);
    u32le(&mut raw, 0);
    events.extend(sample(102, 50, 2, 20, raw, user_ip)); // interrupt must not name client as cause

    // Exit can detach either or both perf sample IDs. The raw TID and recorded
    // task ownership remain available. Exit stacks have no user frames.
    let mut raw = common_raw(102, 20, 0);
    comm(&mut raw, "worker");
    u32le(&mut raw, 10);
    u32le(&mut raw, 120);
    u32le(&mut raw, 0);
    events.extend(sample(102, 60, exit_ids.0, exit_ids.1, raw, 0));
    let mut raw = common_raw(101, 20, 0);
    comm(&mut raw, "client");
    u32le(&mut raw, 20);
    u32le(&mut raw, 120);
    u64le(&mut raw, 16); // X: exit
    comm(&mut raw, "worker");
    u32le(&mut raw, 10);
    u32le(&mut raw, 120);
    events.extend(sample(101, 70, exit_ids.0, exit_ids.1, raw, 0));

    let data_offset = 104 + 2 * 144 + 16;
    let mut file = b"PERFILE2".to_vec();
    for value in [
        104,
        144,
        104,
        288,
        data_offset,
        events.len() as u64,
        0,
        0,
        2,
        0,
        0,
        0,
    ] {
        u64le(&mut file, value);
    }
    for (index, id) in [101, 102].into_iter().enumerate() {
        let mut attr = Vec::new();
        u32le(&mut attr, 2);
        u32le(&mut attr, 128);
        u64le(&mut attr, id);
        u64le(&mut attr, 1);
        u64le(&mut attr, SAMPLE_TYPE);
        u64le(&mut attr, 0);
        u64le(&mut attr, 1 << 18);
        attr.resize(128, 0);
        file.extend(attr);
        u64le(&mut file, 392 + index as u64 * 8);
        u64le(&mut file, 8);
    }
    u64le(&mut file, 101);
    u64le(&mut file, 102);
    file.extend(events);
    let trace_offset = file.len() as u64 + 16;
    u64le(&mut file, trace_offset);
    u64le(&mut file, trace.len() as u64);
    file.extend(trace);
    file
}

// Avoid shadowing the format's common-field description in fixture().
fn common_raw(id: u16, tid: u32, flags: u8) -> Vec<u8> {
    common(id, tid, flags)
}

fn with_integrity_record(mut file: Vec<u8>, kind: u32) -> Vec<u8> {
    let mut body = Vec::new();
    match kind {
        2 => {
            u64le(&mut body, 101);
            u64le(&mut body, 8);
        } // LOST
        5 => {
            u64le(&mut body, 35);
            u64le(&mut body, 101);
            u64le(&mut body, 101);
        } // THROTTLE
        13 => u64le(&mut body, 8), // LOST_SAMPLES
        _ => unreachable!(),
    }
    u32le(&mut body, 1);
    u32le(&mut body, 10);
    u64le(&mut body, 35);
    u64le(&mut body, 101);
    u32le(&mut body, 0);
    u32le(&mut body, 0);
    let extra = record(kind, body);
    let offset = u64::from_le_bytes(file[40..48].try_into().unwrap()) as usize;
    let size = u64::from_le_bytes(file[48..56].try_into().unwrap()) as usize;
    let length = extra.len();
    file.splice(offset + size..offset + size, extra);
    file[48..56].copy_from_slice(&((size + length) as u64).to_le_bytes());
    let table = offset + size + length;
    file[table..table + 8].copy_from_slice(&((table + 16) as u64).to_le_bytes());
    file
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn perfeye_linux_symbol_fixture() -> u32 {
    std::hint::black_box(42)
}

#[test]
fn native_perf_reader() {
    assert_eq!(perfeye_linux_symbol_fixture(), 42);
    let binary = std::env::current_exe().unwrap();
    let nm = Command::new("nm")
        .args(["-P", "--defined-only"])
        .arg(&binary)
        .output()
        .unwrap();
    assert!(nm.status.success());
    let nm = String::from_utf8(nm.stdout).unwrap();
    let symbol = nm
        .lines()
        .find(|line| line.starts_with("perfeye_linux_symbol_fixture "))
        .unwrap();
    let address =
        u64::from_str_radix(symbol.split_whitespace().nth(2).unwrap(), 16).unwrap() + 0x400000;
    let (temporary, output) = TemporaryFile::open(".data").unwrap();
    drop(output);
    let readelf = Command::new("readelf")
        .arg("-lW")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(readelf.status.success());
    let readelf = String::from_utf8(readelf.stdout).unwrap();
    let segment: Vec<_> = readelf
        .lines()
        .find(|line| line.trim_start().starts_with("LOAD ") && line.contains(" R E "))
        .unwrap()
        .split_whitespace()
        .collect();
    let offset = u64::from_str_radix(segment[1].trim_start_matches("0x"), 16).unwrap() & !4095;
    let vaddr = u64::from_str_radix(segment[2].trim_start_matches("0x"), 16).unwrap() & !4095;
    let data = fixture(&binary, address + 4, (vaddr, offset), (u32::MAX, u32::MAX));
    fs::write(&temporary.0, &data).unwrap();
    let mut trace_index = TraceIndex::default();
    read_trace(&temporary.0, &mut trace_index).unwrap();
    assert_eq!(trace_index.switch_events, 4);
    assert_eq!(trace_index.runnable_events, 3);
    assert_eq!(trace_index.timestamp_regressions, 0);
    assert_eq!(trace_index.switch_continuity_mismatches, 0);
    assert!(!trace_index.threads.contains_key(&u64::from(u32::MAX)));
    assert_eq!(trace_index.thread_names[&20], "client");
    assert_eq!(trace_index.threads[&20].process_id, 2);
    assert_eq!(trace_index.threads[&10].process_name, "target");
    assert_eq!(
        trace_index
            .run_slices
            .iter()
            .filter(|slice| slice.preempted)
            .count(),
        1
    );
    assert_eq!(trace_index.run_slices[1].user_stack, [address + 4]);
    let symbols = symbolicate_trace(
        &temporary.0,
        &[SymbolRequest {
            thread_id: 10,
            process_id: 1,
            address: address + 4,
        }],
    )
    .unwrap();
    let symbol = symbols[0]
        .as_ref()
        .expect("perf should resolve the recorded ELF mapping");
    assert!(
        symbol
            .function
            .as_deref()
            .unwrap()
            .contains("perfeye_linux_symbol_fixture"),
        "{symbol}"
    );
    // Optimized DWARF can locate this instruction in inlined black_box code.
    // Check the actual address's source line instead of assuming this file.
    let location = Command::new("addr2line")
        .arg("-e")
        .arg(&binary)
        .arg(format!("{:x}", address + 4 - 0x400000))
        .output()
        .unwrap();
    assert!(location.status.success());
    let location = String::from_utf8(location.stdout).unwrap();
    let location = location.trim().rsplit('/').next().unwrap();
    assert!(!location.starts_with("??"), "missing fixture DWARF");
    assert!(symbol.source.as_deref() == Some(location), "{symbol}");

    let mut graph = crate::graph::GraphBuilder::new(1, "target".into(), &trace_index.threads);
    read_trace(&temporary.0, &mut graph).unwrap();
    assert_eq!(
        graph.wake_sites.len(),
        3,
        "the interrupt wake retains a stack without a causal waker"
    );
    assert_eq!(graph.wake_sites[0].thread_id, 20);
    assert_eq!(graph.wake_sites[0].user_stack, [address + 4]);
    assert_eq!(graph.wake_sites[1].thread_id, 20);
    assert_eq!(graph.wake_sites[1].process_id, 2);
    assert!(!graph.wake_sites[1].has_waker);
    assert!(graph.wake_sites[1].user_stack.is_empty());
    assert_eq!(graph.wake_sites[2].kernel_stack, [0xffff_ffff_8100_0010]);
    assert!(graph.wake_sites[2].has_waker);
    assert_eq!(graph.wake_sites[1].kernel_stack, [0xffff_ffff_8100_0010]);
    for kind in [2, 5, 13] {
        fs::write(&temporary.0, with_integrity_record(data.clone(), kind)).unwrap();
        let result = read_trace(&temporary.0, &mut TraceIndex::default());
        assert!(
            result.is_err(),
            "integrity record {kind} was silently accepted"
        );
    }
    for ids in [(2, 20), (2, u32::MAX), (u32::MAX, 20)] {
        fs::write(
            &temporary.0,
            fixture(&binary, address + 4, (vaddr, offset), ids),
        )
        .unwrap();
        let mut trace_index = TraceIndex::default();
        read_trace(&temporary.0, &mut trace_index).unwrap();
        assert_eq!(trace_index.switch_events, 4, "{ids:?}");
        assert_eq!(trace_index.runnable_events, 3, "{ids:?}");
        assert_eq!(trace_index.threads[&20].process_id, 2, "{ids:?}");
        assert_eq!(trace_index.switch_continuity_mismatches, 0, "{ids:?}");
    }
}
