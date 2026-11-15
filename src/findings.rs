//! Structured analysis of scheduler graphs and recorded CPU activity.
//!
//! These calculations use raw stack addresses and never resolve symbols or print.
//! Node and wake indices belong to the graph supplied to the calculation. Thread
//! IDs identify individual lifetimes; use [`TraceIndex::native_thread_id`] for display.
//! Stack signatures hash all frames of the preferred user stack, or the kernel
//! stack when no user capture exists. Grouping also keeps process identities separate.
//!
//! # Inspect a completed path
//!
//! [`crate::Analysis::completed_calls`] ranks completed calls by summed time.
//! Each group supplies its statistics, route and details through methods tied
//! to the source analysis. [`latency_findings`] also includes fallbacks.
//! Consumers constructing graphs directly can use [`CompletedCalls`].
//!
//! ```no_run
//! use perfeye::Trace;
//! # fn main() -> Result<(), perfeye::Error> {
//! let trace = Trace::open(std::path::Path::new("trace.etl"), 0)?;
//! let analysis = trace.analyze_target(1234)?;
//! for group in analysis.completed_calls(3) {
//!     assert_eq!(group.times().total_ns(), group.statistics().total_ns);
//!     println!("{} calls: {:?}", group.statistics().count, group.route());
//!     for step in group.path() {
//!         println!("pid {}: {:?}, {} ns", step.process_id, step.kind,
//!             step.end_ns - step.start_ns);
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Findings and their evidence refer to the same supplied graph. Several
//! selected processes can form one joined target through [`crate::Trace::analyze_targets`].
//! Nested calls can cover the same work, so totals across findings are not additive.

use crate::event::WakeReason;
use crate::graph::{EdgeKind, GraphBuilder, PathSegment, RunEnd, StateKind};
use crate::trace_index::{RunSlice, TraceIndex};
use std::collections::{HashMap, HashSet};

mod cpu;
mod latency;
mod ready;
mod stacks;
mod subpaths;
#[cfg(test)]
mod tests;

pub(crate) use cpu::thread_cpu_usage_with_index;
pub use cpu::*;
#[cfg(test)]
pub(crate) use latency::latency_finding_details;
use latency::*;
pub use latency::{
    blocking_run, graph_links, latency_findings, preemption_assessment, ready_inputs,
};
pub(crate) use latency::{detail_with_links, finding_path};
pub use ready::{
    CompetitorStack, ReadyEvidence, ReadyInput, ReadyInterval, ReadyThread, SchedulingIndex,
};
use stacks::*;
pub(crate) use subpaths::collect_completed;
#[cfg(test)]
pub(crate) use subpaths::completed_latency_findings;
pub use subpaths::{CompletedCalls, LatencyFinding};

#[derive(Clone, Copy, Default)]
/// State durations in nanoseconds. READY and WAIT are distinct from CPU execution.
///
/// This path contains 2 ms of execution, 3 ms waiting for a CPU, and 5 ms blocked.
/// Its total is 10 ms, but only 2 ms was CPU work.
///
/// ```
/// use perfeye::{findings::StateTimes, graph::StateKind};
///
/// let mut times = StateTimes::default();
/// times.add(StateKind::Run, 2_000_000);
/// times.add(StateKind::Ready, 3_000_000);
/// times.add(StateKind::Wait, 5_000_000);
/// assert_eq!(times.total_ns(), 10_000_000);
/// assert_eq!(times.run_ns, 2_000_000);
/// ```
pub struct StateTimes {
    /// CPU execution time.
    pub run_ns: u64,
    /// Time runnable but waiting for CPU execution.
    pub ready_ns: u64,
    /// Time blocked until a wake.
    pub wait_ns: u64,
}

impl StateTimes {
    /// Add a state's duration, saturating at `u64::MAX`.
    pub fn add(&mut self, kind: StateKind, duration_ns: u64) {
        let value = match kind {
            StateKind::Run => &mut self.run_ns,
            StateKind::Ready => &mut self.ready_ns,
            StateKind::Wait => &mut self.wait_ns,
        };
        *value = value.saturating_add(duration_ns);
    }

    /// Sum CPU, READY, and WAIT nanoseconds, saturating at `u64::MAX`.
    pub fn total_ns(self) -> u64 {
        self.run_ns
            .saturating_add(self.ready_ns)
            .saturating_add(self.wait_ns)
    }

    /// Nanoseconds measured for the selected state.
    pub fn get(self, kind: StateKind) -> u64 {
        match kind {
            StateKind::Run => self.run_ns,
            StateKind::Ready => self.ready_ns,
            StateKind::Wait => self.wait_ns,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
/// Grouping key for contributions to one ordered thread visit.
pub struct ContributorKey {
    /// CPU, READY, or WAIT contribution.
    pub kind: StateKind,
    /// Process owning the contributing state.
    pub process_id: i32,
    /// Internal thread identity for CPU and READY; WAIT groups by stack instead.
    pub thread_id: Option<u64>,
    /// Full blocking-stack signature for WAIT, or `None` if no stack is available.
    pub stack_signature: Option<u64>,
}

#[derive(Default)]
/// State intervals grouped within a thread visit, with evidence from the longest interval.
pub struct Contributor {
    /// Summed duration across all grouped intervals, in nanoseconds.
    pub total_ns: u64,
    /// Number of nonzero contributing intervals.
    pub intervals: usize,
    /// Longest individual contributing interval, in nanoseconds.
    pub max_ns: u64,
    /// State node of the longest interval.
    pub representative_node: usize,
    /// Preceding RUN node containing the longest WAIT's blocking stack, if available.
    pub stack_node: Option<usize>,
    /// Wake starting the longest READY or ending the longest WAIT, if recorded.
    pub wake_site: Option<usize>,
    /// First interval's recorded wake reason, if available.
    pub wake_reason: Option<WakeReason>,
    /// At least two intervals have different wake reasons, including missing reasons.
    pub mixed_wake_reasons: bool,
    /// Individual READY intervals retained for optional scheduling analysis.
    pub ready_intervals: Vec<ReadyInterval>,
}

#[derive(Clone, Default)]
/// Repeated observations of one full raw stack at preemption.
pub struct PreemptionEvidence {
    /// Number of matching stack captures.
    pub snapshots: usize,
    /// Graph RUN node supplying representative frames.
    pub representative_node: usize,
}

#[derive(Default)]
/// Calls grouped by their full raw wake/block stack sequence within each process.
/// Durations are nanoseconds. Segment measurements are summed across occurrences.
pub struct LatencyGroup {
    /// Distinct recorded occurrences in this group.
    pub count: usize,
    /// Sum of accumulated path-state times, in nanoseconds.
    pub total_span_ns: u64,
    /// Individual path-state durations, sorted in increasing order.
    pub spans: Vec<u64>,
    /// 95th percentile of the sorted durations.
    pub p95_span_ns: u64,
    /// Longest individual path-state duration.
    pub max_span_ns: u64,
    /// Observed ordered `(process_id, internal_thread_id)` routes.
    pub routes: HashMap<Vec<(i32, u64)>, ThreadRoute>,
    /// Contributions at each successive thread visit, summed across occurrences.
    pub visits: Vec<LatencySegment>,
}

#[derive(Default)]
/// Measurements for one consecutive part of a path on a thread, summed across calls.
/// Another thread's wake starts a new visit even when the recipient is unchanged.
/// Node and wake indices refer to the source graph.
pub struct LatencySegment {
    /// CPU, READY, and WAIT time summed across occurrences of this visit.
    pub times: StateTimes,
    /// Computed on demand from the trace's CPU slices.
    pub ready: Option<Box<ReadyEvidence>>,
    /// State contributions separated by process, thread, and blocking stack.
    pub contributors: HashMap<ContributorKey, Contributor>,
    /// Stack observations keyed by `(process_id, internal_thread_id, stack_signature)`.
    pub preemption_stacks: HashMap<(i32, u64, u64), PreemptionEvidence>,
    /// All observed preemptions keyed by `(process_id, internal_thread_id)`.
    pub preemptions_by_thread: HashMap<(i32, u64), usize>,
}

#[derive(Default)]
/// An observed thread route; boundaries index graph wake sites or blocking nodes.
pub struct ThreadRoute {
    /// Occurrences following this ordered thread route.
    pub count: usize,
    /// Wake and block evidence from one occurrence, in path order.
    pub boundaries: Vec<BoundaryEvidence>,
    /// Graph node beginning each timed thread visit in that occurrence.
    pub visits: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Captured event identifying a call boundary or an intermediate wait/wake.
pub enum BoundaryEvidence {
    /// A recorded wake.
    Wake {
        /// Role of the wake in the path.
        kind: BoundaryKind,
        /// Index in [`GraphBuilder::wake_sites`].
        site: usize,
    },
    /// A recorded blocking switch-out.
    Block {
        /// RUN node containing the blocking stack.
        node: usize,
    },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
/// Position of a wake or block within a reconstructed call.
pub enum BoundaryKind {
    /// Initial wake starting the call.
    Activation,
    /// Intermediate wake in the path.
    Wake,
    /// Blocking switch-out in the path.
    Block,
    /// Reply wake ending the call.
    Completion,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct BoundarySignature {
    pub kind: BoundaryKind,
    pub process_id: i32,
    pub peer_process_id: i32,
    pub stack: (bool, crate::stack::StackFrames),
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
    /// Groups ranked by decreasing summed path-state time.
    pub patterns: Vec<LatencyGroup>,
    /// Paths omitted because at least one boundary stack was unavailable.
    pub incomplete_paths: usize,
}

/// Strongest stack observation and total preemption count for a thread visit.
pub struct PreemptionAssessment {
    /// Most frequently observed full stack, even if it appeared only once.
    pub site: Option<PreemptionEvidence>,
    /// All preemptions, including those with no captured stack.
    pub preemptions: usize,
}

/// State neighbors and reply locations used when reconstructing a path's evidence.
/// Construct with [`graph_links`] for the graph being analyzed.
pub struct GraphLinks {
    /// Previous state of the same thread, when recorded.
    pub previous: Vec<Option<usize>>,
    /// Next state of the same thread, when recorded.
    pub next: Vec<Option<usize>>,
    // Full reply stacks, scoped to a process; kernel-only stacks also keep the thread.
    pub(crate) reply_stacks: HashSet<(i32, Option<u64>, u64)>,
    pub(crate) reply_sites: HashSet<usize>,
}

impl LatencyGroup {
    /// Median of the sorted occurrence durations, in nanoseconds.
    pub fn median_ns(&self) -> u64 {
        crate::statistics::median_sorted(&self.spans)
    }

    /// Most common observed route, with a stable thread-ID tie break.
    pub fn representative_route(&self) -> Option<&ThreadRoute> {
        self.routes
            .iter()
            .max_by(|(left, a), (right, b)| a.count.cmp(&b.count).then_with(|| left.cmp(right)))
            .map(|(_, route)| route)
    }
}

use crate::statistics::percentile_sorted;

impl LatencyGroup {
    /// Combine measured contributions across all visits before selecting stack evidence.
    pub fn evidence(&self) -> LatencySegment {
        let group = self;
        let mut work = LatencySegment::default();
        // Pool visits before choosing evidence: many short visits can dominate a call.
        for visit in &group.visits {
            for kind in [StateKind::Run, StateKind::Ready, StateKind::Wait] {
                work.times.add(kind, visit.times.get(kind));
            }
            for (&key, source) in &visit.contributors {
                let target = work.contributors.entry(key).or_default();
                if target.intervals == 0 {
                    target.wake_reason = source.wake_reason;
                } else if target.wake_reason != source.wake_reason {
                    target.mixed_wake_reasons = true;
                }
                target.mixed_wake_reasons |= source.mixed_wake_reasons;
                target.total_ns = target.total_ns.saturating_add(source.total_ns);
                target.intervals += source.intervals;
                target
                    .ready_intervals
                    .extend_from_slice(&source.ready_intervals);
                if source.max_ns >= target.max_ns {
                    target.max_ns = source.max_ns;
                    target.representative_node = source.representative_node;
                    target.stack_node = source.stack_node;
                    target.wake_site = source.wake_site;
                }
            }
            for (&key, source) in &visit.preemption_stacks {
                let target = work.preemption_stacks.entry(key).or_default();
                if target.snapshots == 0 {
                    target.representative_node = source.representative_node;
                }
                target.snapshots += source.snapshots;
            }
            for (&key, &count) in &visit.preemptions_by_thread {
                *work.preemptions_by_thread.entry(key).or_default() += count;
            }
        }
        work
    }
}
