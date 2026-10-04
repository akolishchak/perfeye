//! Structured analysis of scheduler graphs and recorded CPU activity.
//!
//! These calculations use raw stack addresses and never resolve symbols or print.
//! Node/wake indices belong to the graph supplied to the calculation. Thread IDs
//! are recording identities; use Inventory::native_thread_id for display.

use crate::event::WakeReason;
use crate::graph::{EdgeKind, GraphBuilder, PathSegment, RunEnd, StateKind};
use crate::inventory::{Inventory, RunSlice};
use std::collections::{HashMap, HashSet};

mod cpu;
mod latency;
mod ready;
mod stacks;
mod subpaths;
#[cfg(test)]
mod tests;

pub use cpu::*;
use latency::*;
pub use latency::{
    blocking_run, finding_path, graph_links, latency_finding_details, latency_findings,
    preemption_assessment, ready_inputs,
};
pub use ready::{
    CompetitorStack, ReadyEvidence, ReadyInput, ReadyInterval, ReadyThread, SchedulingIndex,
};
use stacks::*;
pub use subpaths::{LatencyCollector, LatencyFinding};

#[derive(Clone, Copy, Default)]
/// State durations in nanoseconds. READY and WAIT are distinct from CPU execution.
pub struct StateTimes {
    pub run_ns: u64,
    pub ready_ns: u64,
    pub wait_ns: u64,
}

impl StateTimes {
    pub fn add(&mut self, kind: StateKind, duration_ns: u64) {
        let value = match kind {
            StateKind::Run => &mut self.run_ns,
            StateKind::Ready => &mut self.ready_ns,
            StateKind::Wait => &mut self.wait_ns,
        };
        *value = value.saturating_add(duration_ns);
    }

    pub fn total_ns(self) -> u64 {
        self.run_ns
            .saturating_add(self.ready_ns)
            .saturating_add(self.wait_ns)
    }

    pub fn get(self, kind: StateKind) -> u64 {
        match kind {
            StateKind::Run => self.run_ns,
            StateKind::Ready => self.ready_ns,
            StateKind::Wait => self.wait_ns,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ContributorKey {
    pub kind: StateKind,
    pub process_id: i32,
    pub thread_id: Option<u64>,
    pub stack_signature: Option<u64>,
}

#[derive(Default)]
pub struct Contributor {
    pub total_ns: u64,
    pub intervals: usize,
    pub max_ns: u64,
    pub representative_node: usize,
    pub stack_node: Option<usize>,
    pub wake_site: Option<usize>,
    pub wake_reason: Option<WakeReason>,
    pub mixed_wake_reasons: bool,
    pub ready_intervals: Vec<ReadyInterval>,
}

#[derive(Clone, Default)]
pub struct PreemptionEvidence {
    pub snapshots: usize,
    pub representative_node: usize,
}

#[derive(Default)]
/// Calls grouped by their full raw wake/block stack sequence within each process.
/// Durations are nanoseconds. Segment measurements are summed across occurrences.
pub struct LatencyGroup {
    pub count: usize,
    pub total_span_ns: u64,
    pub spans: Vec<u64>,
    pub p95_span_ns: u64,
    pub max_span_ns: u64,
    pub routes: HashMap<Vec<(i32, u64)>, ThreadRoute>,
    pub visits: Vec<LatencySegment>,
}

#[derive(Default)]
/// Aggregate measurements for one ordered thread visit. Node and wake indices refer to the source graph.
pub struct LatencySegment {
    pub times: StateTimes,
    /// Computed on demand from the recording's CPU slices.
    pub ready: Option<Box<ReadyEvidence>>,
    pub contributors: HashMap<ContributorKey, Contributor>,
    pub preemption_stacks: HashMap<(i32, u64, u64), PreemptionEvidence>,
    pub preemptions_by_thread: HashMap<(i32, u64), usize>,
}

#[derive(Default)]
/// An observed thread route; boundaries index graph wake sites or blocking nodes.
pub struct ThreadRoute {
    pub count: usize,
    pub boundaries: Vec<BoundaryEvidence>,
    pub visits: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundaryEvidence {
    Wake { kind: BoundaryKind, site: usize },
    Block { node: usize },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BoundaryKind {
    Activation,
    Wake,
    Block,
    Completion,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct BoundarySignature {
    pub kind: BoundaryKind,
    pub process_id: i32,
    pub peer_process_id: i32,
    pub stack: u64,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct PathKey {
    pub source_process_id: i32,
    pub returns_to_source: bool,
    pub boundaries: Vec<BoundarySignature>,
}

#[derive(Default)]
/// Grouped calls and fallbacks, ordered by total recorded time.
pub struct LatencyFindings {
    pub patterns: Vec<LatencyGroup>,
    pub incomplete_paths: usize,
}

pub struct PreemptionAssessment {
    pub site: Option<PreemptionEvidence>,
    pub preemptions: usize,
}

pub struct GraphLinks {
    pub previous: Vec<Option<usize>>,
    pub next: Vec<Option<usize>>,
}

impl LatencyGroup {
    /// Median of the sorted occurrence durations, in nanoseconds.
    pub fn median_ns(&self) -> u64 {
        let values = &self.spans;
        if values.is_empty() {
            return 0;
        }
        let middle = values.len() / 2;
        if values.len().is_multiple_of(2) {
            values[middle - 1] + (values[middle] - values[middle - 1]) / 2
        } else {
            values[middle]
        }
    }

    /// Most common observed route, with a stable thread-ID tie break.
    pub fn representative_route(&self) -> Option<&ThreadRoute> {
        self.routes
            .iter()
            .max_by(|(left, a), (right, b)| a.count.cmp(&b.count).then_with(|| left.cmp(right)))
            .map(|(_, route)| route)
    }
}

/// Quantile of sorted durations using ceil((len - 1) * quantile). Empty input returns zero.
fn percentile_sorted(values: &[u64], quantile: f64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let index = ((values.len() - 1) as f64 * quantile).ceil() as usize;
    values[index.min(values.len() - 1)]
}
