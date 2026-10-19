use super::*;

#[derive(Default)]
/// Measured target CPU work and raw preemption observations for one thread.
pub struct CpuThreadWork {
    /// CPU nanoseconds in complete target RUN states.
    pub cpu_ns: u64,
    /// Recorded preemptions, including those without captured stacks.
    pub preemptions: usize,
    /// Internal thread identity.
    pub thread_id: u64,
    /// Owning process ID.
    pub process_id: i32,
    /// Full-stack signatures mapped to captured preemption observations.
    pub raw_sites: HashMap<u64, CpuSample>,
}

#[derive(Default)]
/// A preemption stack observation. `node` indexes the supplied graph.
pub struct CpuSample {
    /// Number of matching full-stack captures.
    pub observations: usize,
    /// RUN node supplying representative frames.
    pub node: usize,
}

#[derive(Default)]
/// Complete measured target CPU usage, without report thresholds or thread limits.
pub struct CpuFindings {
    /// Summed measured CPU nanoseconds across target threads.
    pub total_ns: u64,
    /// All measured target threads, ordered by decreasing CPU time, then thread ID.
    pub threads: Vec<CpuThreadWork>,
}

/// Most frequent full stack captured at least twice; ties prefer the earlier graph node.
pub fn strongest_repeated_site(thread: &CpuThreadWork) -> Option<&CpuSample> {
    thread
        .raw_sites
        .values()
        .filter(|site| site.observations >= 2)
        .max_by_key(|site| (site.observations, std::cmp::Reverse(site.node)))
}

/// Prefer a repeated stack; otherwise use the captured stack from the longest RUN.
/// `graph` must be the graph used to compute `thread`.
pub fn observed_cpu_site<'a>(
    thread: &'a CpuThreadWork,
    graph: &GraphBuilder,
) -> Option<&'a CpuSample> {
    strongest_repeated_site(thread).or_else(|| {
        thread.raw_sites.values().max_by_key(|site| {
            (
                graph.nodes[site.node].duration_ns().unwrap_or(0),
                std::cmp::Reverse(site.node),
            )
        })
    })
}

/// Aggregate complete target RUN states; stacks are point observations, not CPU attribution.
///
/// Threads are ranked by measured execution time, even when stacks are missing.
/// `observations` counts captures matching the full user stack, or the kernel
/// stack when no user capture exists. It does not measure execution time there.
///
/// ```no_run
/// use perfeye::{Trace, findings::{cpu_findings, observed_cpu_site}};
/// use std::path::Path;
///
/// # fn main() -> Result<(), String> {
/// let trace = Trace::open(Path::new("trace.etl"), 0)?;
/// let target = trace.analyze_target(1234)?;
/// let cpu = cpu_findings(&target.graph);
/// if let Some(thread) = cpu.threads.first() {
///     println!("Busiest tid {}: {} ns CPU, {} preemptions",
///         trace.index().native_thread_id(thread.thread_id),
///         thread.cpu_ns, thread.preemptions);
///     match observed_cpu_site(thread, &target.graph) {
///         Some(sample) => {
///             let node = &target.graph.nodes[sample.node];
///             let frames = if node.user_stack.is_empty() {
///                 &node.kernel_stack
///             } else {
///                 &node.user_stack
///             };
///             println!("{} matching captures; frames: {:?}",
///                 sample.observations, frames);
///         }
///         None => println!("CPU was measured, but no preemption stack was captured"),
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// See [`crate::reader`] for resolving the chosen capture's addresses.
pub fn cpu_findings(graph: &GraphBuilder) -> CpuFindings {
    let mut threads: HashMap<u64, CpuThreadWork> = HashMap::new();
    for run in graph
        .complete_nodes(StateKind::Run)
        .filter(|node| graph.is_target_node(node) && node.run_end.is_some())
    {
        // Count measured CPU before checking capture coverage or switch-out reason.
        // Missing stacks affect code location, not the thread's execution total.
        let thread = threads.entry(run.thread_id).or_default();
        thread.cpu_ns = thread.cpu_ns.saturating_add(run.duration_ns().unwrap_or(0));
        thread.thread_id = run.thread_id;
        thread.process_id = run.process_id;
        if run.run_end != Some(RunEnd::Preempted) {
            continue;
        }
        thread.preemptions += 1;
        let (user, frames) = preferred_stack(run);
        if let Some(signature) = raw_stack_signature(user, frames) {
            let sample = thread.raw_sites.entry(signature).or_default();
            sample.observations += 1;
            if sample.observations == 1 {
                sample.node = run.id;
            }
        }
    }

    let mut threads: Vec<_> = threads.into_values().collect();
    threads.sort_by_key(|thread| (std::cmp::Reverse(thread.cpu_ns), thread.thread_id));
    let total_ns = threads.iter().map(|thread| thread.cpu_ns).sum();
    CpuFindings { total_ns, threads }
}

/// Per-thread measurements in nanoseconds; stack indices refer to [`TraceIndex::run_slices`].
pub struct ThreadCpuUsage {
    /// Owning process ID.
    pub process_id: i32,
    /// Internal thread identity.
    pub thread_id: u64,
    /// Measured CPU nanoseconds across all complete execution intervals.
    pub cpu: u64,
    /// 95th percentile of CPU work accumulated up to each blocking switch.
    pub burst_p95: u64,
    /// Largest such CPU burst; work with no ending block is excluded.
    pub burst_worst: u64,
    /// CPU time this thread used immediately after displacing runnable threads,
    /// clipped when each displaced thread resumed. Summed across those observations.
    pub displaced: u64,
    /// Strongest recorded preemption stack, including single or unresolved observations.
    pub sample_slice: Option<usize>,
    /// Number of captures matching the selected full preemption stack.
    pub site_samples: usize,
    /// All recorded preemptions of this thread, including missing stacks.
    pub preemptions: usize,
    /// Observed waker for at least two bursts accounting for at least half the thread's CPU.
    pub trigger: Option<u64>,
}

/// Compute CPU bursts, observed displacement, and wake triggers for the requested processes.
/// `max_threads` limits each process separately; use `usize::MAX` for all threads.
/// Results follow `pids` order, with threads ranked by CPU time within each process.
pub fn thread_cpu_usage(
    trace_index: &TraceIndex,
    pids: &[i32],
    max_threads: usize,
) -> Vec<ThreadCpuUsage> {
    let mut by_thread: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut by_cpu_start = HashMap::new();
    for (index, slice) in trace_index.run_slices.iter().enumerate() {
        by_thread.entry(slice.thread_id).or_default().push(index);
        by_cpu_start.insert((slice.cpu_id, slice.start_ns), index);
    }
    let mut next_start = vec![None; trace_index.run_slices.len()];
    for slices in by_thread.values_mut() {
        slices.sort_unstable_by_key(|&index| trace_index.run_slices[index].start_ns);
        for pair in slices.windows(2) {
            next_start[pair[0]] = Some(trace_index.run_slices[pair[1]].start_ns);
        }
    }
    let mut displaced: HashMap<u64, u64> = HashMap::new();
    // Credit only the immediate successor on the same CPU, until the victim
    // runs again. This measures observed displacement, not all later competition.
    for (index, victim) in trace_index.run_slices.iter().enumerate() {
        let Some(resume) = next_start[index].filter(|_| victim.preempted) else {
            continue;
        };
        let Some(&successor) = by_cpu_start.get(&(victim.cpu_id, victim.end_ns)) else {
            continue;
        };
        let successor = &trace_index.run_slices[successor];
        if successor.thread_id != victim.thread_id {
            *displaced.entry(successor.thread_id).or_default() +=
                successor.end_ns.min(resume).saturating_sub(victim.end_ns);
        }
    }
    let mut wakes: HashMap<u64, Vec<&crate::trace_index::WakeRecord>> = HashMap::new();
    for wake in &trace_index.wakes {
        wakes.entry(wake.wakee_thread_id).or_default().push(wake);
    }
    for events in wakes.values_mut() {
        events.sort_unstable_by_key(|wake| wake.timestamp_ns);
    }

    let mut rows = Vec::new();
    for &pid in pids {
        let mut threads: Vec<_> = by_thread
            .iter()
            .filter(|(tid, _)| {
                trace_index
                    .threads
                    .get(tid)
                    .is_some_and(|thread| thread.process_id == pid)
            })
            .map(|(&tid, slices)| {
                (
                    tid,
                    slices
                        .iter()
                        .map(|&index| {
                            trace_index.run_slices[index]
                                .end_ns
                                .saturating_sub(trace_index.run_slices[index].start_ns)
                        })
                        .sum::<u64>(),
                )
            })
            .collect();
        threads.sort_by_key(|&(tid, cpu)| (std::cmp::Reverse(cpu), tid));
        for (tid, cpu) in threads.into_iter().take(max_threads) {
            let slices = &by_thread[&tid];
            let mut bursts = Vec::new();
            let mut burst_cpu: u64 = 0;
            let mut burst_start = None;
            let mut previous_block = None;
            let mut triggers: HashMap<u64, (u64, usize)> = HashMap::new();
            let thread_wakes = wakes.get(&tid).map_or(&[][..], Vec::as_slice);
            let mut wake_cursor = 0;
            let mut sites: HashMap<u64, (usize, usize)> = HashMap::new();
            let mut preemptions = 0;
            // Preemption ends a slice, not a burst. Sum execution until a block;
            // time waiting for another CPU turn contributes no CPU to the burst.
            for &index in slices {
                let slice = &trace_index.run_slices[index];
                burst_start.get_or_insert(slice.start_ns);
                burst_cpu = burst_cpu.saturating_add(slice.end_ns.saturating_sub(slice.start_ns));
                preemptions += usize::from(slice.preempted);
                if slice.preempted
                    && let Some(signature) = slice_stack_signature(slice)
                {
                    let entry = sites.entry(signature).or_insert((0, index));
                    entry.0 += 1;
                }
                if slice.blocked {
                    bursts.push(burst_cpu);
                    if let Some(blocked_at) = previous_block {
                        while thread_wakes
                            .get(wake_cursor)
                            .is_some_and(|wake| wake.timestamp_ns <= blocked_at)
                        {
                            wake_cursor += 1;
                        }
                        let first_wake = wake_cursor;
                        while thread_wakes.get(wake_cursor).is_some_and(|wake| {
                            wake.timestamp_ns <= burst_start.unwrap_or(slice.start_ns)
                        }) {
                            wake_cursor += 1;
                        }
                        // A single recorded wake between blocking and running
                        // identifies a trigger; several wakes leave it undecided.
                        if wake_cursor == first_wake + 1
                            && let Some(waker) = thread_wakes[first_wake].waker_thread_id
                        {
                            let entry = triggers.entry(waker).or_default();
                            entry.0 += burst_cpu;
                            entry.1 += 1;
                        }
                    }
                    previous_block = Some(slice.end_ns);
                    burst_start = None;
                    burst_cpu = 0;
                }
            }
            // An unfinished final burst stays out of the percentiles, because
            // its recorded CPU is only a partial measurement of work before blocking.
            bursts.sort_unstable();
            let burst_p95 = percentile_sorted(&bursts, 0.95);
            let burst_worst = bursts.last().copied().unwrap_or(0);
            let strongest = sites.into_iter().max_by_key(|(_, (count, _))| *count);
            let site_samples = strongest.as_ref().map_or(0, |(_, (count, _))| *count);
            let sample_slice = strongest.map(|(_, (_, index))| index);
            let trigger = triggers
                .into_iter()
                .max_by_key(|(_, (triggered, _))| *triggered)
                .filter(|(_, (triggered, bursts))| *bursts >= 2 && *triggered >= cpu / 2)
                .map(|(waker, _)| waker);
            rows.push(ThreadCpuUsage {
                process_id: pid,
                thread_id: tid,
                cpu,
                burst_p95,
                burst_worst,
                displaced: displaced.get(&tid).copied().unwrap_or(0),
                sample_slice,
                site_samples,
                preemptions,
                trigger,
            });
        }
    }
    rows
}
