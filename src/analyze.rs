//! Reusable trace data, CPU queries, call analysis and interceptor measurement.

use crate::Error;
use crate::event::WakeReason;
use crate::graph::GraphBuilder;
use crate::reader::{self, PreparedTrace};
use crate::trace_index::{ProcessSummary, TraceIndex};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// A trace whose events and metadata can be reused to analyze several processes.
pub struct Trace {
    prepared: PreparedTrace,
    trace_index: TraceIndex,
    processes: Vec<ProcessSummary>,
    eligible: OnceLock<HashSet<i32>>,
    recurring_waits: OnceLock<Arc<HashSet<(u64, u64)>>>,
    workers: OnceLock<Arc<crate::workers::Workers>>,
    thread_index: OnceLock<crate::thread_index::ThreadIndex>,
    cpu: OnceLock<Vec<crate::findings::ThreadCpuUsage>>,
    start_ns: u64,
}

/// Finished call analysis for processes treated as one joined target.
/// Read-only results retain their graph and the trace supplying stack evidence.
pub struct Analysis<'trace> {
    trace: &'trace Trace,
    graph: GraphBuilder,
    processes: Vec<ProcessSummary>,
    links: OnceLock<crate::findings::GraphLinks>,
    groups: OnceLock<Vec<crate::findings::LatencyFinding>>,
    scheduling: OnceLock<crate::findings::SchedulingIndex<'trace>>,
    cpu: OnceLock<Vec<crate::findings::ThreadCpuUsage>>,
}

/// A completed call group borrowing its source graph. Details use these exact occurrences.
pub struct CallGroup<'a> {
    pub(crate) graph: &'a GraphBuilder,
    pub(crate) links: &'a crate::findings::GraphLinks,
    pub(crate) finding: &'a crate::findings::LatencyFinding,
}
impl std::ops::Deref for CallGroup<'_> {
    type Target = crate::findings::LatencyFinding;
    fn deref(&self) -> &Self::Target {
        self.finding
    }
}

/// Measured execution for selected processes, with stack access tied to this trace.
pub struct CpuUsage<'trace> {
    index: &'trace TraceIndex,
    rows: Vec<crate::findings::ThreadCpuUsage>,
    total_ns: u64,
}
/// One measured thread borrowing its CPU query and trace.
pub struct CpuThread<'a> {
    index: &'a TraceIndex,
    row: &'a crate::findings::ThreadCpuUsage,
}
impl std::ops::Deref for CpuThread<'_> {
    type Target = crate::findings::ThreadCpuUsage;
    fn deref(&self) -> &Self::Target {
        self.row
    }
}
impl CpuThread<'_> {
    /// Captured stack selected for this thread, or None when unavailable.
    pub fn stack(&self) -> Option<&crate::trace_index::RunSlice> {
        self.row.sample_slice.map(|id| &self.index.run_slices[id])
    }
}
impl<'trace> CpuUsage<'trace> {
    fn select(
        index: &'trace TraceIndex,
        rows: &[crate::findings::ThreadCpuUsage],
        pids: &[i32],
        max_threads: usize,
    ) -> Self {
        Self {
            index,
            total_ns: rows
                .iter()
                .filter(|row| pids.contains(&row.process_id))
                .map(|row| row.cpu)
                .sum(),
            rows: pids
                .iter()
                .filter({
                    let mut seen = HashSet::new();
                    move |pid| seen.insert(**pid)
                })
                .flat_map(|pid| {
                    rows.iter()
                        .filter(move |row| row.process_id == *pid)
                        .take(max_threads)
                        .cloned()
                })
                .collect(),
        }
    }

    /// Total CPU of the selected processes, before the per-process thread limit.
    pub fn total_ns(&self) -> u64 {
        self.total_ns
    }
    /// Selected threads, ranked by CPU within each requested process.
    pub fn threads(&self) -> impl Iterator<Item = CpuThread<'_>> {
        self.rows.iter().map(|row| CpuThread {
            index: self.index,
            row,
        })
    }
}

/// One timed step of an occurrence, with raw stack evidence from its state.
pub struct PathStep<'a> {
    /// Internal thread lifetime identity; use TraceIndex::native_thread_id for display.
    pub thread_id: u64,
    /// Process owning the state.
    pub process_id: i32,
    /// CPU execution, waiting for CPU, or blocked.
    pub kind: crate::graph::StateKind,
    /// Inclusive trace timestamp, in nanoseconds.
    pub start_ns: u64,
    /// Exclusive trace timestamp, in nanoseconds.
    pub end_ns: u64,
    /// Kernel frames captured at this state's switch-out, when available.
    pub kernel_stack: &'a [u64],
    /// User frames captured at this state's switch-out, when available.
    pub user_stack: &'a [u64],
}

impl<'trace> Analysis<'trace> {
    /// Selected processes, ordered by measured CPU time.
    pub fn processes(&self) -> &[ProcessSummary] {
        &self.processes
    }
    /// Read-only graph for advanced state and wake inspection.
    pub fn graph(&self) -> &GraphBuilder {
        &self.graph
    }
    /// Reused state neighbors and reply evidence for advanced inspection.
    pub fn links(&self) -> &crate::findings::GraphLinks {
        self.links
            .get_or_init(|| crate::findings::graph_links(&self.graph))
    }
    /// CPU scheduling lookup reused for READY evidence in selected call groups.
    pub fn scheduling(&self) -> &crate::findings::SchedulingIndex<'trace> {
        self.scheduling
            .get_or_init(|| crate::findings::SchedulingIndex::new(self.trace.index()))
    }
    /// Completed groups ranked by summed time. Grouping is computed once.
    pub fn completed_calls(&self, limit: usize) -> impl Iterator<Item = CallGroup<'_>> {
        self.completed_findings(limit)
            .iter()
            .map(move |finding| CallGroup {
                graph: &self.graph,
                links: self.links(),
                finding,
            })
    }
    // Cache measurements; each group builds its representative route only when requested.
    fn completed_findings(&self, limit: usize) -> &[crate::findings::LatencyFinding] {
        if limit == 0 {
            return &[];
        }
        let groups = self.groups.get_or_init(|| {
            crate::findings::collect_completed(&self.graph, self.links(), usize::MAX).0
        });
        &groups[..groups.len().min(limit)]
    }
    /// Measured CPU for the selected processes up to the graph's stopping point.
    /// The graph stops when all selected processes exit, or at trace end.
    /// Counts intervals whose switch-in and switch-out are both in the analysis window.
    pub fn cpu_usage(&self, max_threads: usize) -> CpuUsage<'_> {
        let pids: Vec<_> = self.processes.iter().map(|p| p.process_id).collect();
        let index = self.trace.index();
        if index.clipped_runs.is_empty() && self.graph.last_timestamp_ns >= index.last_timestamp_ns
        {
            return self.trace.cpu_usage(&pids, max_threads);
        }
        let rows = self.cpu.get_or_init(|| {
            let threads = self
                .trace
                .thread_index
                .get_or_init(|| crate::thread_index::ThreadIndex::new(index));
            crate::findings::thread_cpu_usage_with_index(
                index,
                threads,
                &pids,
                usize::MAX,
                Some(self.graph.last_timestamp_ns),
            )
        });
        CpuUsage::select(index, rows, &pids, max_threads)
    }
}
impl CallGroup<'_> {
    /// Duration statistics across this group's separate recorded occurrences.
    pub fn statistics(&self) -> crate::statistics::DurationStats {
        let f = self.finding;
        crate::statistics::DurationStats {
            count: f.count,
            total_ns: f.total,
            median_ns: f.median,
            p95_ns: f.p95,
            max_ns: f.worst,
        }
    }
    /// CPU, READY and WAIT totals across all occurrences.
    pub fn times(&self) -> crate::findings::StateTimes {
        self.finding.times
    }
    /// Ordered thread route of the p95 occurrence.
    pub fn route(&self) -> &[(i32, u64)] {
        self.finding.route(self.graph, self.links)
    }
    /// Raw occurrence, timed states and wake/block evidence from this group's graph.
    pub fn recorded_path(
        &self,
    ) -> (
        &crate::graph::RoundTrip,
        Vec<crate::graph::PathSegment>,
        Vec<crate::findings::BoundaryEvidence>,
    ) {
        crate::findings::finding_path(self.graph, self.links, self.finding)
    }
    /// Timed states of the p95 occurrence, reconstructed on demand.
    pub fn path(&self) -> impl Iterator<Item = PathStep<'_>> {
        let graph = self.graph;
        graph
            .critical_path(graph.call(self.finding.representative))
            .into_iter()
            .map(|part| {
                let node = &graph.nodes[part.node];
                let captured = match node.kind {
                    crate::graph::StateKind::Run if node.end_ns == Some(part.end_ns) => Some(node),
                    crate::graph::StateKind::Wait => {
                        crate::findings::blocking_run(graph, self.links, node.id)
                            .map(|id| &graph.nodes[id])
                    }
                    _ => None,
                };
                PathStep {
                    thread_id: node.thread_id,
                    process_id: node.process_id,
                    kind: node.kind,
                    start_ns: part.start_ns,
                    end_ns: part.end_ns,
                    kernel_stack: captured.map_or(&[][..], |n| n.kernel_stack.as_slice()),
                    user_stack: captured.map_or(&[][..], |n| n.user_stack.as_slice()),
                }
            })
    }
    /// Aggregate evidence from this group's occurrences, without regrouping the graph.
    /// Every observed route retains its count. The entry for [`Self::route`] uses
    /// the p95 occurrence's wake, block and visit evidence.
    pub fn details(&self) -> crate::findings::LatencyGroup {
        crate::findings::detail_with_links(self.graph, self.links, self.finding, true)
    }
}

impl Trace {
    /// Read a trace, starting analysis `from_ns` nanoseconds after its first event.
    /// Zero selects the whole trace. Returns an error for an unreadable trace
    /// or an offset at or beyond its end; no symbols are resolved.
    pub fn open(path: &Path, from_ns: u64) -> Result<Self, Error> {
        if !path.is_file() {
            return Err(Error::Trace(format!(
                "trace file does not exist: {}",
                path.display()
            )));
        }
        // Build metadata and match stack captures across the full trace first.
        // Clipping earlier could lose context needed by events inside the window.
        let mut trace_index = TraceIndex::default();
        let prepared = reader::prepare_trace(path, &mut trace_index)?;
        let start_ns = if from_ns == 0 {
            0
        } else {
            if from_ns >= trace_index.duration_ns() {
                return Err(Error::InvalidSelection(
                    "analysis offset is at or beyond the end of this trace".into(),
                ));
            }
            let start = trace_index.first_timestamp_ns.unwrap() + from_ns;
            trace_index.retain_from(start);
            start
        };
        let processes = trace_index.process_summaries();
        Ok(Self {
            prepared,
            trace_index,
            processes,
            eligible: OnceLock::new(),
            recurring_waits: OnceLock::new(),
            workers: OnceLock::new(),
            thread_index: OnceLock::new(),
            cpu: OnceLock::new(),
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

    /// Processes with user-stack evidence and a thread observed running after a
    /// cross-process wake. Calculated on the first request.
    pub fn eligible_processes(&self) -> &HashSet<i32> {
        self.eligible
            .get_or_init(|| eligible_processes(&self.trace_index))
    }

    /// Measure CPU usage directly from recorded execution intervals.
    /// `max_threads` limits each selected process; use usize::MAX for all threads.
    pub fn cpu_usage(&self, pids: &[i32], max_threads: usize) -> CpuUsage<'_> {
        let rows = self.cpu.get_or_init(|| {
            let threads = self
                .thread_index
                .get_or_init(|| crate::thread_index::ThreadIndex::new(&self.trace_index));
            crate::findings::thread_cpu_usage_with_index(
                &self.trace_index,
                threads,
                &self
                    .processes
                    .iter()
                    .map(|p| p.process_id)
                    .collect::<Vec<_>>(),
                usize::MAX,
                None,
            )
        });
        CpuUsage::select(&self.trace_index, rows, pids, max_threads)
    }

    /// Measure interceptor contribution to application waits, reusing trace and worker data.
    /// No call graph is built. Returns an error for empty or unknown selections.
    /// Additional threads are internal lifetime IDs from [`TraceIndex::threads`].
    pub fn interceptor_contributions(
        &self,
        selection: crate::contribution::InterceptorSelection<'_>,
    ) -> Result<crate::contribution::InterceptorContributions<'_>, Error> {
        selection
            .validate(&self.trace_index)
            .map_err(Error::InvalidSelection)?;
        let index = self
            .thread_index
            .get_or_init(|| crate::thread_index::ThreadIndex::new(&self.trace_index));
        let workers = self
            .workers
            .get_or_init(|| Arc::new(crate::workers::Workers::discover(&self.trace_index)));
        Ok(crate::contribution::InterceptorContributions::new(
            &self.trace_index,
            index,
            workers,
            selection.applications,
            selection.interceptors,
            selection.threads,
        ))
    }

    /// Reconstruct one process and other threads connected by recorded wakes in the window.
    /// Returns an error if `pid` has no complete RUN slices or replay fails.
    /// Selection and ranking belong to the caller; symbols remain unresolved.
    pub fn analyze_target(&self, pid: i32) -> Result<Analysis<'_>, Error> {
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
    /// println!("{} selected processes", analysis.processes().len());
    /// # Ok(())
    /// # }
    /// ```
    pub fn analyze_targets(&self, pids: &[i32]) -> Result<Analysis<'_>, Error> {
        if pids.is_empty() {
            return Err(Error::InvalidSelection(
                "select at least one target process".into(),
            ));
        }
        for pid in pids {
            if !self
                .processes
                .iter()
                .any(|process| process.process_id == *pid)
            {
                return Err(Error::InvalidSelection(format!(
                    "pid {pid} has no complete RUN slices in this trace"
                )));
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
            .with_stacks(Arc::clone(&self.trace_index.stacks))
            .with_workers(Arc::clone(workers));
        if self.start_ns == 0 {
            self.prepared.read(&mut graph)?;
        } else {
            reader::read_prepared_from(&self.prepared, &mut graph, self.start_ns)?;
        }
        graph.finalize();
        Ok(Analysis {
            trace: self,
            graph,
            processes,
            links: OnceLock::new(),
            groups: OnceLock::new(),
            scheduling: OnceLock::new(),
            cpu: OnceLock::new(),
        })
    }
}

fn eligible_processes(index: &TraceIndex) -> HashSet<i32> {
    let mut user_processes = HashSet::new();
    let mut last_run = HashMap::<u64, u64>::new();
    for slice in &index.run_slices {
        let last = last_run.entry(slice.thread_id).or_default();
        *last = (*last).max(slice.end_ns);
        if !slice.user_stack.is_empty()
            && let Some(thread) = index.threads.get(&slice.thread_id)
        {
            user_processes.insert(thread.process_id);
        }
    }
    let start = index.first_timestamp_ns.unwrap_or(0);
    // In an out-of-order trace only the first qualifying record for a pair counts.
    // With ordered timestamps, every later wake already has the same or a later time.
    let mut seen = (index.timestamp_regressions > 0).then(HashSet::new);
    index
        .wakes
        .iter()
        .filter_map(|w| {
            let from = w.waker_thread_id?;
            let to = w.wakee_thread_id;
            if w.timestamp_ns < start
                || matches!(
                    w.reason,
                    Some(
                        WakeReason::ConditionRecheck
                            | WakeReason::ThreadExit
                            | WakeReason::InterruptContext
                    )
                )
                || seen.as_mut().is_some_and(|pairs| !pairs.insert((from, to)))
            {
                return None;
            }
            let source = index.threads.get(&from)?.process_id;
            let pid = index.threads.get(&to)?.process_id;
            (source > 0
                && pid > 0
                && source != pid
                && user_processes.contains(&pid)
                && last_run.get(&to).is_some_and(|&end| end > w.timestamp_ns))
            .then_some(pid)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_order_wakes_use_the_first_qualifying_wake_per_pair() {
        use crate::event::{
            EventConsumer, EventKind, RunEnd, StackKind, StackTiming,
            test_events::{event, wake},
        };
        let mut index = TraceIndex::default();
        let switch = |at, from, to| {
            event(
                at,
                from,
                EventKind::Switch {
                    incoming: to,
                    reason: RunEnd::Blocked,
                    handoff: false,
                },
            )
        };
        index.event(switch(1, 20, 10)).unwrap();
        let run = index.event(switch(5, 10, 20)).unwrap().unwrap();
        index.stack(&[run], StackKind::User, vec![1], StackTiming::AtEvent);
        index.event(wake(8, 20, 10)).unwrap();
        index.event(wake(2, 20, 10)).unwrap();
        assert!(eligible_processes(&index).is_empty());
        index.event(wake(3, 21, 10)).unwrap();
        assert_eq!(eligible_processes(&index), HashSet::from([1]));
    }

    #[test]
    #[ignore = "requires PERFEYE_WINDOWS_LABS with saved Windows labs"]
    fn recorded_cpu_details_stop_at_graph_end() {
        let root = std::env::var_os("PERFEYE_WINDOWS_LABS").expect("PERFEYE_WINDOWS_LABS");
        let mut checked = 0;
        for directory in std::fs::read_dir(root)
            .unwrap()
            .flatten()
            .filter(|d| d.path().is_dir())
        {
            let Some(path) = std::fs::read_dir(directory.path())
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().is_some_and(|ext| ext == "etl"))
            else {
                continue;
            };
            let pids: Vec<i32> = std::fs::read_to_string(path.with_extension("pids.txt"))
                .unwrap()
                .split_whitespace()
                .map(|pid| pid.parse().unwrap())
                .collect();
            let trace = Trace::open(&path, 0).unwrap();
            // A joined analysis stops at the last selected process's exit.
            for selection in [&pids[..1], pids.as_slice()] {
                let analysis = trace.analyze_targets(selection).unwrap();
                let mut expected = HashMap::<u64, (u64, usize)>::new();
                for node in analysis
                    .graph()
                    .complete_nodes(crate::graph::StateKind::Run)
                {
                    if selection.contains(&node.process_id) && node.run_end.is_some() {
                        let row = expected.entry(node.thread_id).or_default();
                        row.0 += node.duration_ns().unwrap();
                        row.1 += usize::from(node.run_end == Some(crate::graph::RunEnd::Preempted));
                    }
                }
                let graph_cpu: u64 = expected.values().map(|row| row.0).sum();
                let usage = analysis.cpu_usage(usize::MAX);
                assert_eq!(
                    usage.total_ns(),
                    graph_cpu,
                    "{}: {selection:?}",
                    path.display()
                );
                for thread in usage.threads() {
                    assert_eq!(
                        expected.remove(&thread.thread_id),
                        Some((thread.cpu, thread.preemptions))
                    );
                    if let Some(run) = thread.stack() {
                        assert!(run.end_ns <= analysis.graph().last_timestamp_ns);
                    }
                }
                assert!(expected.is_empty());
                assert!(trace.cpu_usage(selection, usize::MAX).total_ns() >= graph_cpu);
            }
            checked += 1;
        }
        assert!(checked > 0);
    }

    #[test]
    #[ignore = "requires the saved trace.etl recording"]
    fn public_queries_share_measurements_and_stack_storage() {
        let trace = Trace::open(Path::new("trace.etl"), 0).unwrap();
        let invalid = crate::contribution::InterceptorSelection {
            applications: &[],
            interceptors: &[],
            threads: &[],
        };
        assert!(matches!(
            trace.interceptor_contributions(invalid),
            Err(Error::InvalidSelection(_))
        ));
        assert!(trace.workers.get().is_none() && trace.thread_index.get().is_none());
        let cpu = trace.cpu_usage(&[5856, 5856], usize::MAX);
        let measured = trace
            .processes()
            .iter()
            .find(|p| p.process_id == 5856)
            .unwrap()
            .cpu_ns;
        assert_eq!(cpu.total_ns(), measured);
        assert_eq!(
            cpu.threads().map(|thread| thread.cpu).sum::<u64>(),
            measured
        );
        let analysis = trace.analyze_target(5856).unwrap();
        for group in analysis.completed_calls(3) {
            let stats = group.statistics();
            assert_eq!(stats.total_ns, group.times().total_ns());
            assert_eq!(
                group
                    .path()
                    .map(|step| step.end_ns - step.start_ns)
                    .sum::<u64>(),
                stats.p95_ns
            );
            let detail = group.details();
            assert_eq!(detail.count, stats.count);
            assert_eq!(detail.total_span_ns, stats.total_ns);
        }
        let graph = analysis.graph();
        let node = graph
            .nodes
            .iter()
            .find(|node| node.kind == crate::graph::StateKind::Run && !node.user_stack.is_empty())
            .unwrap();
        let source = trace
            .index()
            .run_slices
            .iter()
            .find(|run| {
                run.thread_id == node.thread_id
                    && Some(run.end_ns) == node.end_ns
                    && run.user_stack == node.user_stack
            })
            .unwrap();
        assert!(std::ptr::eq(
            node.user_stack.as_slice(),
            source.user_stack.as_slice()
        ));
        assert!(matches!(
            trace.analyze_target(-1),
            Err(Error::InvalidSelection(_))
        ));
    }
}
