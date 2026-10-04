use std::collections::{HashMap, HashSet};

use rustc_demangle::try_demangle;

use crate::event::WakeReason;
use crate::graph::{EdgeKind, GraphBuilder, PathSegment, RunEnd, StateKind, format_duration};
use crate::inventory::{Inventory, ProcessSummary, RunSlice};
use crate::reader::SymbolRequest;

mod cpu;
mod latency;
mod overview;
mod ready;
mod render;
mod stacks;
pub(crate) mod subpaths;
mod text;

use cpu::*;
pub use latency::*;
pub use overview::print_overview;
use ready::*;
use render::*;
use stacks::*;
use text::*;

const REPORTED_FRAME_COUNT: usize = 7;
const REPORTED_SYMBOL_CHARS: usize = 140;
const REPORTED_CONTRIBUTOR_COUNT: usize = 3;
const MATERIAL_CONTRIBUTOR_PERCENT: u64 = 20;
const MIN_TARGET_CPU_CORE_PERCENT: u64 = 1;
const MIN_EXPANDED_CANDIDATE_PERCENT: u64 = 10;

const BOLD: &str = "1";
const DIM: &str = "2";
const THREAD: &str = "36";
const CPU: &str = "32";
const READY: &str = "33";
const WAIT: &str = "35";
const WARNING: &str = "1;33";

#[derive(Clone, Copy, Default)]
struct StateTimes {
    run_ns: u64,
    ready_ns: u64,
    wait_ns: u64,
}

impl StateTimes {
    fn add(&mut self, kind: StateKind, duration_ns: u64) {
        let value = match kind {
            StateKind::Run => &mut self.run_ns,
            StateKind::Ready => &mut self.ready_ns,
            StateKind::Wait => &mut self.wait_ns,
        };
        *value = value.saturating_add(duration_ns);
    }

    fn total_ns(self) -> u64 {
        self.run_ns
            .saturating_add(self.ready_ns)
            .saturating_add(self.wait_ns)
    }

    fn get(self, kind: StateKind) -> u64 {
        match kind {
            StateKind::Run => self.run_ns,
            StateKind::Ready => self.ready_ns,
            StateKind::Wait => self.wait_ns,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ContributorKey {
    kind: StateKind,
    process_id: i32,
    thread_id: Option<u64>,
    stack_signature: Option<u64>,
}

#[derive(Default)]
struct Contributor {
    total_ns: u64,
    intervals: usize,
    max_ns: u64,
    representative_node: usize,
    stack_node: Option<usize>,
    wake_site: Option<usize>,
    wake_reason: Option<WakeReason>,
    mixed_wake_reasons: bool,
    ready_intervals: Vec<ReadyInterval>,
}

#[derive(Clone, Default)]
struct PreemptionEvidence {
    snapshots: usize,
    representative_node: usize,
}

#[derive(Default)]
struct LatencyPattern {
    count: usize,
    total_span_ns: u64,
    spans: Vec<u64>,
    p95_span_ns: u64,
    max_span_ns: u64,
    automatic_total_ns: u64,
    automatic_spans: Vec<u64>,
    automatic_p95_ns: u64,
    automatic_max_ns: u64,
    round_trip: bool,
    routes: HashMap<Vec<(i32, u64)>, ThreadRoute>,
    visits: Vec<LatencyWork>,
}

#[derive(Default)]
struct LatencyWork {
    times: StateTimes,
    contributors: HashMap<ContributorKey, Contributor>,
    preemption_stacks: HashMap<(i32, u64, u64), PreemptionEvidence>,
    preemptions_by_thread: HashMap<(i32, u64), usize>,
}

#[derive(Default)]
struct ThreadRoute {
    count: usize,
    boundaries: Vec<BoundaryEvidence>,
    visits: Vec<usize>,
}

#[derive(Clone, Copy)]
enum BoundaryEvidence {
    Wake { kind: BoundaryKind, site: usize },
    Block { node: usize },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum BoundaryKind {
    Activation,
    Wake,
    Block,
    Completion,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct BoundarySignature {
    kind: BoundaryKind,
    process_id: i32,
    peer_process_id: i32,
    stack: u64,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PathKey {
    source_process_id: i32,
    returns_to_source: bool,
    boundaries: Vec<BoundarySignature>,
}

#[derive(Default)]
struct LatencyCandidates {
    patterns: Vec<LatencyPattern>,
    incomplete_paths: usize,
}

pub struct PreparedReport {
    latency: LatencyCandidates,
    selected_patterns: Vec<usize>,
    scheduling: HashMap<(usize, usize), SchedulingAnalysis>,
    cpu: CpuReport,
    automatic: bool,
    latency_only: bool,
}

struct PreemptionAssessment {
    site: Option<PreemptionEvidence>,
    preemptions: usize,
}

struct GraphLinks {
    previous: Vec<Option<usize>>,
    next: Vec<Option<usize>>,
}

pub fn print_processes(inventory: &Inventory, processes: &[ProcessSummary], limit: usize) {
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
        format_duration(inventory.duration_ns()),
        inventory.raw_events
    );
}

pub fn print_analysis(
    inventory: &Inventory,
    graph: &GraphBuilder,
    prepared: &PreparedReport,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
    cpu_first: bool,
) {
    println!();
    let heading = if prepared.latency_only {
        "LATENCY".to_owned()
    } else {
        format!("{} (pid {})", graph.target_name, graph.target_pid)
    };
    println!(
        "{} {heading} — {} trace",
        color("PERFSCAN", BOLD),
        format_duration(inventory.duration_ns())
    );
    if !prepared.latency_only {
        let runs: Vec<_> = graph
            .complete_nodes(StateKind::Run)
            .filter(|node| graph.is_target_node(node))
            .collect();
        let expected_user = runs.iter().filter(|run| run.user_stack_expected).count();
        let user_stacks = runs
            .iter()
            .filter(|run| run.user_stack_expected && !run.user_stack.is_empty())
            .count();
        let kernel_only_stacks = runs
            .iter()
            .filter(|run| {
                run.user_stack_expected && run.user_stack.is_empty() && !run.kernel_stack.is_empty()
            })
            .count();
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
    if inventory.loss_markers > 0
        || inventory.timestamp_regressions > 0
        || inventory.switch_continuity_mismatches > 0
        || inventory.dispatch_target_mismatches > 0
        || inventory.stack_errors > 0
    {
        println!(
            "{} capture anomalies: loss {}, timestamp regressions {}, CPU continuity {}, dispatch {}, stack errors {}",
            color("WARNING:", WARNING),
            inventory.loss_markers,
            inventory.timestamp_regressions,
            inventory.switch_continuity_mismatches,
            inventory.dispatch_target_mismatches,
            inventory.stack_errors,
        );
    }
    println!();

    if cpu_first {
        print_target_cpu_usage(inventory, graph, &prepared.cpu, symbol_requests, symbols);
    } else {
        print_latency_diagnoses(inventory, graph, prepared, symbol_requests, symbols);
        if !prepared.latency_only {
            print_target_cpu_usage(inventory, graph, &prepared.cpu, symbol_requests, symbols);
        }
    }
}

#[cfg(test)]
#[path = "report/tests.rs"]
mod tests;
