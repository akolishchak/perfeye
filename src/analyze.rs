//! Trace preparation and analysis for an explicitly chosen target.

use crate::event::{
    Event, EventConsumer, EventKind, StackKind, StackStatus, StackTiming, WakeReason,
};
use crate::graph::GraphBuilder;
use crate::reader::{self, PreparedTrace};
use crate::trace_index::{ProcessSummary, StackTarget, TraceIndex};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// A trace whose events and metadata can be reused to analyze several processes.
pub struct Trace {
    prepared: PreparedTrace,
    trace_index: TraceIndex,
    processes: Vec<ProcessSummary>,
    eligible: HashSet<i32>,
    recurring_waits: OnceLock<Arc<HashSet<(u64, u64)>>>,
    workers: OnceLock<Arc<crate::workers::Workers>>,
    contribution_index: OnceLock<crate::contribution::ThreadIndex>,
    start_ns: u64,
}

/// Measurements for one target's outer requests. A round trip ends with a reply
/// waking its starting thread; a fallback ends at a blocking boundary without a reply.
/// Path time is accumulated CPU + READY + WAIT along the longest saved linked
/// sequence. Separate requests can overlap, so summed time is not wall time.
pub struct AnalysisSummary {
    /// Selected processes, ordered by measured CPU usage. They form one target.
    pub processes: Vec<ProcessSummary>,
    /// Outer round trips and fallback bursts with a saved sequence of timed states.
    pub episodes: usize,
    /// Sum of those episodes' longest saved path times, in nanoseconds.
    pub latency_ns: u64,
    /// Longest individual saved path time, in nanoseconds.
    pub worst_ns: u64,
    /// Completed outer round trips with a saved path.
    pub round_trips: usize,
    /// Largest summed path time among completed calls with the same ordered thread route.
    pub round_trip_ns: u64,
    /// Longest individual completed round-trip path time, in nanoseconds.
    pub worst_round_trip_ns: u64,
}

/// Measurements and one scheduler graph for the selected processes together.
pub struct TargetAnalysis {
    /// Aggregate measurements before grouping or report thresholds.
    pub summary: AnalysisSummary,
    /// Target states, linked dependencies, stacks, and completed paths.
    pub graph: GraphBuilder,
}

impl Trace {
    /// Read a trace, starting analysis `from_ns` nanoseconds after its first event.
    /// Zero selects the whole trace. Returns an error for an unreadable trace
    /// or an offset at or beyond its end; no symbols are resolved.
    pub fn open(path: &Path, from_ns: u64) -> Result<Self, String> {
        if !path.is_file() {
            return Err(format!("trace file does not exist: {}", path.display()));
        }
        // Build metadata and match stack captures across the full trace first.
        // Clipping earlier could lose context needed by events inside the window.
        let mut discovery = Discovery::new(from_ns);
        let prepared = reader::prepare_trace(path, &mut discovery)?;
        let start_ns = if from_ns == 0 {
            0
        } else {
            if from_ns >= discovery.trace_index.duration_ns() {
                return Err("--from is at or beyond the end of this trace".to_owned());
            }
            let start = discovery.trace_index.first_timestamp_ns.unwrap() + from_ns;
            discovery.trace_index.retain_from(start);
            start
        };
        let eligible = discovery.eligible_processes();
        let trace_index = discovery.trace_index;
        let processes = trace_index.process_summaries();
        Ok(Self {
            prepared,
            trace_index,
            processes,
            eligible,
            recurring_waits: OnceLock::new(),
            workers: OnceLock::new(),
            contribution_index: OnceLock::new(),
            start_ns,
        })
    }

    /// Recorded CPU slices, wakes, metadata, and integrity counters for the window.
    pub fn index(&self) -> &TraceIndex {
        &self.trace_index
    }

    /// Reusable full trace for event replay or explicit symbol resolution.
    pub fn prepared_trace(&self) -> &PreparedTrace {
        &self.prepared
    }

    /// Processes with measured CPU, ordered by descending CPU time, then PID.
    pub fn processes(&self) -> &[ProcessSummary] {
        &self.processes
    }

    /// Processes observed receiving a cross-process wake and subsequently
    /// running with user-stack evidence. This is evidence, not a ranking.
    pub fn eligible_processes(&self) -> &HashSet<i32> {
        &self.eligible
    }

    /// Measure component time on dependencies ending the selected applications' waits.
    /// Additional threads use internal lifetime IDs, available in [`TraceIndex::threads`].
    /// The query reuses this trace's records and worker information without a graph pass.
    /// Returns an error for empty selections or identities absent from this trace.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), String> {
    /// let trace = perfeye::Trace::open(std::path::Path::new("trace.etl"), 0)?;
    /// let query = trace.component_contributions(&[1234], &[5678], &[])?;
    /// let summary = query.summary(3);
    /// println!("summed {} ns, wall time {} ns",
    ///     summary.totals.times.total_ns(), summary.wall_ns);
    /// # Ok(())
    /// # }
    /// ```
    pub fn component_contributions(
        &self,
        application_pids: &[i32],
        component_pids: &[i32],
        component_threads: &[u64],
    ) -> Result<crate::contribution::ComponentContributions<'_>, String> {
        let index = self
            .contribution_index
            .get_or_init(|| crate::contribution::ThreadIndex::new(&self.trace_index));
        let workers = self
            .workers
            .get_or_init(|| Arc::new(crate::workers::Workers::discover(&self.trace_index)));
        crate::contribution::ComponentContributions::new(
            &self.trace_index,
            index,
            workers,
            application_pids,
            component_pids,
            component_threads,
        )
    }

    /// Reconstruct one process and other threads connected by recorded wakes in the window.
    /// Returns an error if `pid` has no complete RUN slices or replay fails.
    /// Selection and ranking belong to the caller; symbols remain unresolved.
    pub fn analyze_target(&self, pid: i32) -> Result<TargetAnalysis, String> {
        self.analyze_targets(&[pid])
    }

    /// Analyze the supplied processes as one joined target, reading events once.
    /// Wakes between members are internal target activity. CPU measurements keep
    /// their process identities; replies and fallbacks use the combined target.
    /// Returns an error for an empty set, an unknown PID, or an unreadable replay.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), String> {
    /// let trace = perfeye::Trace::open(std::path::Path::new("trace.etl"), 0)?;
    /// let analysis = trace.analyze_targets(&[1234, 5678])?;
    /// println!("{} selected processes", analysis.summary.processes.len());
    /// # Ok(())
    /// # }
    /// ```
    pub fn analyze_targets(&self, pids: &[i32]) -> Result<TargetAnalysis, String> {
        if pids.is_empty() {
            return Err("select at least one target process".into());
        }
        for pid in pids {
            if !self
                .processes
                .iter()
                .any(|process| process.process_id == *pid)
            {
                return Err(format!(
                    "pid {pid} has no complete RUN slices in this trace"
                ));
            }
        }
        let processes = self
            .processes
            .iter()
            .filter(|process| pids.contains(&process.process_id))
            .cloned()
            .collect();
        // Worker boundaries depend on the trace, not the chosen target.
        // Discover them once and share them across target replays.
        let recurring_waits = self
            .recurring_waits
            .get_or_init(|| Arc::new(self.trace_index.recurring_waits()));
        let workers = self
            .workers
            .get_or_init(|| Arc::new(crate::workers::Workers::discover(&self.trace_index)));
        let mut graph = GraphBuilder::for_targets(pids, &self.trace_index.threads)
            .with_recurring_waits(Arc::clone(recurring_waits))
            .with_workers(Arc::clone(workers));
        if self.start_ns == 0 {
            self.prepared.read(&mut graph)?;
        } else {
            reader::read_prepared_from(&self.prepared, &mut graph, self.start_ns)?;
        }
        graph.finalize();
        let mut episodes = 0;
        let mut latency_ns = 0_u64;
        let mut worst_ns = 0_u64;
        let mut round_trips = 0;
        let mut route_impact = HashMap::new();
        let mut worst_round_trip_ns = 0_u64;
        for trip in graph.confident_round_trips() {
            let Some(latency) = graph.critical_path_ns(trip) else {
                continue;
            };
            round_trips += 1;
            let total = route_impact
                .entry(graph.round_trip_route(trip))
                .or_insert(0_u64);
            *total = total.saturating_add(latency);
            worst_round_trip_ns = worst_round_trip_ns.max(latency);
            episodes += 1;
            latency_ns = latency_ns.saturating_add(latency);
            worst_ns = worst_ns.max(latency);
        }
        for burst in graph.confident_fallback_bursts() {
            if let Some(latency) = graph.fallback_critical_path_ns(burst) {
                episodes += 1;
                latency_ns = latency_ns.saturating_add(latency);
                worst_ns = worst_ns.max(latency);
            }
        }
        Ok(TargetAnalysis {
            summary: AnalysisSummary {
                processes,
                episodes,
                latency_ns,
                worst_ns,
                round_trips,
                round_trip_ns: route_impact.into_values().max().unwrap_or(0),
                worst_round_trip_ns,
            },
            graph,
        })
    }
}

#[derive(Default)]
struct Discovery {
    trace_index: TraceIndex,
    from_ns: u64,
    first_ns: Option<u64>,
    // Earliest qualifying wake per thread pair; process identities are checked
    // after discovery, when metadata from the entire trace is available.
    external_wakes: HashMap<(u64, u64), u64>,
}

impl Discovery {
    fn new(from_ns: u64) -> Self {
        Self {
            from_ns,
            ..Self::default()
        }
    }

    fn eligible_processes(&self) -> HashSet<i32> {
        let user_processes: HashSet<_> = self
            .trace_index
            .run_slices
            .iter()
            .filter(|slice| !slice.user_stack.is_empty())
            .filter_map(|slice| self.trace_index.threads.get(&slice.thread_id))
            .map(|thread| thread.process_id)
            .collect();
        let last_run: HashMap<_, _> =
            self.trace_index
                .run_slices
                .iter()
                .fold(HashMap::new(), |mut runs, slice| {
                    runs.entry(slice.thread_id)
                        .and_modify(|end: &mut u64| *end = (*end).max(slice.end_ns))
                        .or_insert(slice.end_ns);
                    runs
                });
        self.external_wakes
            .iter()
            .filter_map(|(&(waker_tid, wakee_tid), &at_ns)| {
                let waker = self.trace_index.threads.get(&waker_tid)?;
                let wakee = self.trace_index.threads.get(&wakee_tid)?;
                (waker.process_id > 0
                    && wakee.process_id > 0
                    && waker.process_id != wakee.process_id
                    && user_processes.contains(&wakee.process_id)
                    && last_run.get(&wakee_tid).is_some_and(|end| *end > at_ns))
                .then_some(wakee.process_id)
            })
            .collect()
    }
}

impl EventConsumer for Discovery {
    type StackTarget = StackTarget;

    fn event(&mut self, event: Event) -> Result<Option<Self::StackTarget>, String> {
        let first = *self.first_ns.get_or_insert(event.timestamp_ns);
        if event.timestamp_ns >= first.saturating_add(self.from_ns)
            && let EventKind::Wake {
                wakee,
                waker: Some(waker),
                reason,
            } = event.kind
            && !matches!(
                reason,
                Some(
                    WakeReason::ConditionRecheck
                        | WakeReason::ThreadExit
                        | WakeReason::InterruptContext
                )
            )
        {
            self.external_wakes
                .entry((waker, wakee))
                .or_insert(event.timestamp_ns);
        }
        self.trace_index.event(event)
    }

    fn stack(
        &mut self,
        targets: &[Self::StackTarget],
        kind: StackKind,
        frames: Vec<u64>,
        timing: StackTiming,
    ) {
        self.trace_index.stack(targets, kind, frames, timing);
    }

    fn stack_status(&mut self, thread_id: u64, targets: &[Self::StackTarget], status: StackStatus) {
        self.trace_index.stack_status(thread_id, targets, status);
    }
}
