use std::collections::{HashMap, HashSet};

use rustc_demangle::try_demangle;

use crate::event::WakeReason;
use crate::graph::{GraphBuilder, RunEnd, StateKind, format_duration};
use crate::reader::SymbolRequest;
use crate::trace_index::{ProcessSummary, TraceIndex};

mod contribution;
pub use contribution::print_contribution;
mod cpu;
mod latency;
mod overview;
mod ready;
mod render;
mod stacks;
mod text;

use cpu::*;
pub use latency::*;
pub use overview::print_overview;
use perfeye::findings::*;
use perfeye::findings::{
    CpuFindings as CpuReport, LatencyFinding as Finding, LatencyFindings as LatencyCandidates,
    LatencyGroup as LatencyPattern, LatencySegment as LatencyWork,
    ReadyEvidence as SchedulingAnalysis, ReadyThread as SchedulingThread,
    latency_findings as latency_candidates,
};
use ready::*;
use render::*;
use stacks::*;
use text::*;

const REPORTED_FRAME_COUNT: usize = 7;
const REPORTED_SYMBOL_CHARS: usize = 140;
const REPORTED_CONTRIBUTOR_COUNT: usize = 3;
const MATERIAL_CONTRIBUTOR_PERCENT: u64 = 20;
const MIN_TARGET_CPU_CORE_PERCENT: u64 = 1;

const BOLD: &str = "1";
const DIM: &str = "2";
const THREAD: &str = "36";
const CPU: &str = "32";
const READY: &str = "33";
const WAIT: &str = "35";
const WARNING: &str = "1;33";

pub struct PreparedReport {
    latency: LatencyCandidates,
    selected_patterns: Vec<usize>,
    evidence: Vec<LatencyWork>,
    cpu: CpuReport,
    latency_only: bool,
    cpu_process: Option<i32>,
}

pub fn print_trace_coverage(index: &TraceIndex) {
    let start = index.first_timestamp_ns.unwrap_or(0);
    let Some((first, last)) = index.switch_range_ns.filter(|&(_, last)| last >= start) else {
        println!("Scheduler coverage: no context switches in the analysis window.");
        return;
    };
    println!(
        "Scheduler switches: {}–{} within the {} trace; CPU percentages use the full trace window.",
        format_duration(first.saturating_sub(start)),
        format_duration(last.saturating_sub(start)),
        format_duration(index.duration_ns()),
    );
    let tail = index.last_timestamp_ns.saturating_sub(last);
    if tail > 0 {
        println!(
            "  {} after the last switch: no later switches were captured; CPU time in this tail is unmeasured.",
            color(format_duration(tail), WARNING),
        );
    }
}

pub fn print_processes(trace_index: &TraceIndex, processes: &[ProcessSummary], limit: usize) {
    println!("{}", color("Top processes by reconstructed CPU work", BOLD));
    println!(
        "  {:>7}  {:>12}  {:>8}  {:>7}  name",
        "pid", "CPU", "slices", "threads"
    );
    for process in processes.iter().take(limit) {
        println!(
            "  {:>7}  {:>12}  {:>8}  {:>7}  {}",
            process.process_id,
            format_duration(process.cpu_ns),
            process.run_slices,
            process.threads,
            process.process_name
        );
    }
    println!(
        "Trace window: {} ({} raw events)",
        format_duration(trace_index.duration_ns()),
        trace_index.raw_events
    );
}

pub fn print_analysis(
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    prepared: &PreparedReport,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
    cpu_first: bool,
) {
    println!();
    let heading = if prepared.latency_only {
        "LATENCY".to_owned()
    } else if let Some(pid) = prepared.cpu_process {
        format!("{} (pid {pid})", graph.process_name(pid))
    } else {
        let mut pids: Vec<_> = graph.target_pids.iter().copied().collect();
        pids.sort_unstable();
        pids.iter()
            .map(|pid| format!("{} (pid {pid})", graph.process_name(*pid)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!(
        "{} {heading} — {} trace",
        color("PERFEYE", BOLD),
        format_duration(trace_index.duration_ns())
    );
    if !prepared.latency_only {
        let (expected_user, user_stacks, kernel_only_stacks) = graph
            .complete_nodes(StateKind::Run)
            .filter(|node| graph.is_target_node(node))
            .filter(|node| {
                prepared
                    .cpu_process
                    .is_none_or(|pid| node.process_id == pid)
            })
            .filter(|node| node.user_stack_expected)
            .fold((0, 0, 0), |(expected, user, kernel), run| {
                (
                    expected + 1,
                    user + usize::from(!run.user_stack.is_empty()),
                    kernel + usize::from(run.user_stack.is_empty() && !run.kernel_stack.is_empty()),
                )
            });
        if graph.ambiguous_root_count() > 0 {
            println!(
                "{} {} ambiguous episode path(s) excluded",
                color("WARNING:", WARNING),
                graph.ambiguous_root_count(),
            );
        }
        if user_stacks < expected_user {
            let missing = expected_user.saturating_sub(user_stacks + kernel_only_stacks);
            println!(
                "Target switch-out stacks: {user_stacks} user, {kernel_only_stacks} kernel-only, {missing} missing"
            );
        }
    }
    if trace_index.loss_markers > 0
        || trace_index.timestamp_regressions > 0
        || trace_index.switch_continuity_mismatches > 0
        || trace_index.dispatch_target_mismatches > 0
        || trace_index.stack_errors > 0
    {
        println!(
            "{} capture anomalies: loss {}, timestamp regressions {}, CPU continuity {}, dispatch {}, stack errors {}",
            color("WARNING:", WARNING),
            trace_index.loss_markers,
            trace_index.timestamp_regressions,
            trace_index.switch_continuity_mismatches,
            trace_index.dispatch_target_mismatches,
            trace_index.stack_errors,
        );
    }
    println!();

    if cpu_first {
        print_target_cpu_usage(trace_index, graph, &prepared.cpu, symbol_requests, symbols);
    } else {
        print_latency_diagnoses(trace_index, graph, prepared, symbol_requests, symbols);
        if !prepared.latency_only {
            print_target_cpu_usage(trace_index, graph, &prepared.cpu, symbol_requests, symbols);
        }
    }
}

#[cfg(test)]
#[path = "report/tests.rs"]
mod tests;
