use super::*;

#[derive(Clone)]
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
    /// Longest execution interval among the representative captures at each stack.
    /// Useful when no stack repeats; its duration is not attributed to the stack.
    pub longest_sample_slice: Option<usize>,
    /// Number of captures matching the selected full preemption stack.
    pub site_samples: usize,
    /// All recorded preemptions of this thread, including missing stacks.
    pub preemptions: usize,
    /// Observed waker for at least two bursts accounting for at least half the thread's CPU.
    pub trigger: Option<u64>,
}

/// Compute CPU bursts, observed displacement, and wake triggers for the requested processes.
/// Uses all complete execution intervals in the trace index.
/// `max_threads` limits each process separately; use `usize::MAX` for all threads.
/// Results follow `pids` order, with threads ranked by CPU time within each process.
pub fn thread_cpu_usage(
    trace_index: &TraceIndex,
    pids: &[i32],
    max_threads: usize,
) -> Vec<ThreadCpuUsage> {
    thread_cpu_usage_with_index(
        trace_index,
        &crate::thread_index::ThreadIndex::new(trace_index),
        pids,
        max_threads,
        u64::MAX,
    )
}

pub(crate) fn thread_cpu_usage_with_index(
    trace_index: &TraceIndex,
    thread_index: &crate::thread_index::ThreadIndex,
    pids: &[i32],
    max_threads: usize,
    end_ns: u64,
) -> Vec<ThreadCpuUsage> {
    let by_thread: HashMap<_, _> = thread_index
        .0
        .iter()
        .map(|(&tid, events)| {
            // Keep complete switch-out intervals in the analysis window. A run
            // crossing its end has no captured end within that window.
            let end = events
                .runs
                .partition_point(|&i| trace_index.run_slices[i].end_ns <= end_ns);
            (tid, &events.runs[..end])
        })
        .filter(|(_, runs)| !runs.is_empty())
        .collect();
    let by_cpu_start: HashMap<_, _> = trace_index
        .run_slices
        .iter()
        .enumerate()
        .filter(|(_, s)| s.end_ns <= end_ns)
        .map(|(i, s)| ((s.cpu_id, s.start_ns), i))
        .collect();
    let mut next_start = vec![None; trace_index.run_slices.len()];
    for events in thread_index.0.values() {
        for pair in events.runs.windows(2) {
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
            let slices = by_thread[&tid];
            let mut bursts = Vec::new();
            let mut burst_cpu: u64 = 0;
            let mut burst_start = None;
            let mut previous_block = None;
            let mut triggers: HashMap<u64, (u64, usize)> = HashMap::new();
            let thread_wakes = &thread_index.0[&tid].wakes;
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
                            .is_some_and(|&wi| trace_index.wakes[wi].timestamp_ns <= blocked_at)
                        {
                            wake_cursor += 1;
                        }
                        let first_wake = wake_cursor;
                        while thread_wakes.get(wake_cursor).is_some_and(|&wi| {
                            trace_index.wakes[wi].timestamp_ns
                                <= burst_start.unwrap_or(slice.start_ns)
                        }) {
                            wake_cursor += 1;
                        }
                        // A single recorded wake between blocking and running
                        // identifies a trigger; several wakes leave it undecided.
                        if wake_cursor == first_wake + 1
                            && let Some(waker) =
                                trace_index.wakes[thread_wakes[first_wake]].waker_thread_id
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
            let longest_sample_slice = sites
                .values()
                .max_by_key(|(_, index)| {
                    let run = &trace_index.run_slices[*index];
                    (run.end_ns - run.start_ns, std::cmp::Reverse(*index))
                })
                .map(|(_, index)| *index);
            let strongest = sites
                .into_iter()
                .max_by_key(|(_, (count, index))| (*count, std::cmp::Reverse(*index)));
            let site_samples = strongest.as_ref().map_or(0, |(_, (count, _))| *count);
            let sample_slice = strongest.map(|(_, (_, index))| index);
            let trigger = triggers
                .into_iter()
                .max_by_key(|(tid, (triggered, _))| (*triggered, std::cmp::Reverse(*tid)))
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
                longest_sample_slice,
                site_samples,
                preemptions,
                trigger,
            });
        }
    }
    rows
}
