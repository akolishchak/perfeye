use super::*;

#[derive(Clone, Copy)]
/// A half-open interval when a thread was runnable but not executing.
/// Bounds are absolute trace timestamps in nanoseconds.
pub struct ReadyInterval {
    /// Inclusive start timestamp.
    pub start_ns: u64,
    /// Exclusive end timestamp.
    pub end_ns: u64,
    /// Previous CPU only when READY began with a confirmed preemption.
    pub preempted_on_cpu: Option<u32>,
}

#[derive(Clone, Copy)]
/// Thread identity and READY interval to examine for competing CPU activity.
pub struct ReadyInput {
    /// Internal identity of the waiting runnable thread.
    pub thread_id: u64,
    /// Interval being examined.
    pub interval: ReadyInterval,
}

#[derive(Default)]
/// Observed CPU activity during READY intervals, not proof of avoidable delay.
/// Direct displacement and all-CPU-busy observations can overlap and are not additive.
pub struct ReadyEvidence {
    /// Idle records were available to identify all-observed-CPUs-busy windows.
    pub idle_events_seen: bool,
    /// Summed READY nanoseconds with no observed CPU idle; overlapping inputs count separately.
    pub saturated_ready_ns: u64,
    /// CPU activity of competing threads, keyed by internal thread identity.
    pub threads: HashMap<u64, ReadyThread>,
    /// Preemption stacks in busy windows, keyed by `(process_id, full_stack_signature)`.
    pub saturated_sites: HashMap<(i32, u64), CompetitorStack>,
}

#[derive(Default)]
/// One thread's measured CPU activity during the examined READY intervals.
pub struct ReadyThread {
    /// Owning process ID, or zero if unavailable.
    pub process_id: i32,
    /// CPU nanoseconds immediately after displacing the examined thread,
    /// clipped to its READY interval. Overlapping inputs may count the same CPU work.
    pub direct_ns: u64,
    /// Observed immediate displacements attributed to this thread.
    pub direct_preemptions: usize,
    /// CPU nanoseconds overlapping the union of all-CPU-busy READY windows.
    pub saturated_cpu_ns: u64,
    /// Full-stack signatures observed after direct displacement.
    pub direct_stacks: HashMap<u64, CompetitorStack>,
}

#[derive(Default)]
/// Matching raw preemption stacks of a competing thread or process.
/// Captures locate observed code, not the duration of that code's execution.
pub struct CompetitorStack {
    /// Number of matching full-stack observations.
    pub snapshots: usize,
    /// Thread context supplying the stored frames.
    pub thread_id: u64,
    /// Internal identities of all threads contributing matching observations.
    pub thread_ids: HashSet<u64>,
    /// Representative raw leaf-first kernel frames.
    pub kernel_stack: Vec<u64>,
    /// Representative raw leaf-first user frames.
    pub user_stack: Vec<u64>,
    first_slice: usize,
}

/// Reusable CPU and idle-interval index for optional READY analysis.
/// The source [`TraceIndex`] must remain unchanged while this scheduling index is used.
///
/// Path grouping does not scan competing CPU activity. Build this index once
/// when those observations are needed, then reuse it for the selected visits.
/// Visit times and READY evidence are summed across the group's occurrences;
/// they are not measurements of its single p95 occurrence.
///
/// ```no_run
/// use perfeye::{Trace, findings::{SchedulingIndex, latency_findings}};
/// use std::path::Path;
///
/// # fn main() -> Result<(), String> {
/// let trace = Trace::open(Path::new("trace.etl"), 0)?;
/// let target = trace.analyze_target(1234)?;
/// let mut latency = latency_findings(&target.graph());
/// let index = SchedulingIndex::new(trace.index());
/// if let Some(group) = latency.patterns.first_mut() {
///     for visit in &mut group.visits {
///         if visit.times.ready_ns == 0 { continue; }
///         index.analyze_segment(visit);
///         let evidence = visit.ready.as_ref().unwrap();
///         if evidence.idle_events_seen {
///             println!("{} of {} READY ns had no observed CPU idle",
///                 evidence.saturated_ready_ns, visit.times.ready_ns);
///         } else {
///             println!("CPU idle coverage unavailable; saturation is unknown");
///         }
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// A competitor's CPU time can overlap another competitor's time on a different
/// core. It describes observed occupancy, not that process's share of the delay.
pub struct SchedulingIndex<'trace> {
    trace: &'trace TraceIndex,
    idle_events_seen: bool,
    // Union across CPUs: any overlap means at least one observed CPU was idle.
    idle_ranges: Vec<(u64, u64)>,
    slices_by_start: HashMap<(u32, u64), usize>,
    slices_by_cpu: Vec<Vec<usize>>,
}

impl<'trace> SchedulingIndex<'trace> {
    /// Index a [`TraceIndex`]'s execution slices and merge its CPU idle intervals.
    pub fn new(trace_index: &'trace TraceIndex) -> Self {
        let cpu_count = trace_index
            .run_slices
            .iter()
            .map(|slice| slice.cpu_id as usize + 1)
            .max()
            .unwrap_or(0);
        let mut slices_by_cpu = vec![Vec::new(); cpu_count];
        for (index, slice) in trace_index.run_slices.iter().enumerate() {
            slices_by_cpu[slice.cpu_id as usize].push(index);
        }
        for slices in &mut slices_by_cpu {
            if slices.windows(2).any(|pair| {
                trace_index.run_slices[pair[0]].start_ns > trace_index.run_slices[pair[1]].start_ns
            }) {
                slices.sort_unstable_by_key(|&index| trace_index.run_slices[index].start_ns);
            }
        }
        Self {
            trace: trace_index,
            idle_events_seen: trace_index.idle_events > 0,
            idle_ranges: merge_intervals(
                trace_index
                    .complete_idle_intervals()
                    .into_iter()
                    .map(|interval| (interval.start_ns, interval.end_ns))
                    .collect(),
            ),
            slices_by_start: trace_index
                .run_slices
                .iter()
                .enumerate()
                .map(|(index, slice)| ((slice.cpu_id, slice.start_ns), index))
                .collect(),
            slices_by_cpu,
        }
    }

    /// Attach READY displacement and saturation evidence to this latency segment.
    /// This scheduling index and the [`TraceIndex`] must refer to the same trace.
    pub fn analyze_segment(&self, segment: &mut LatencySegment) {
        segment.ready = Some(Box::new(self.analyze(&ready_inputs(segment))));
    }

    /// Measure direct displacement and CPU occupancy during the supplied intervals.
    /// Use the unchanged [`TraceIndex`] passed to [`Self::new`]. Without idle records,
    /// only direct displacement is measured; saturation remains unknown.
    pub fn analyze(&self, ready_inputs: &[ReadyInput]) -> ReadyEvidence {
        scheduling_analysis_with_index(self.trace, ready_inputs, self)
    }
}

pub(super) fn scheduling_analysis_with_index(
    trace_index: &TraceIndex,
    ready_inputs: &[ReadyInput],
    index: &SchedulingIndex,
) -> ReadyEvidence {
    let mut inputs = ready_inputs.to_vec();
    inputs.sort_by_key(|input| input.interval.start_ns);
    let saturated_windows = if !index.idle_events_seen {
        Vec::new()
    } else {
        inputs
            .iter()
            .flat_map(|input| {
                subtract_intervals(
                    input.interval.start_ns,
                    input.interval.end_ns,
                    &index.idle_ranges,
                )
            })
            .collect::<Vec<_>>()
    };
    // Keep per-input READY durations, but scan competing CPU work over their union
    // so overlapping READY intervals do not multiply the same execution slice.
    let occupancy_windows = merge_intervals(saturated_windows.clone());
    let mut analysis = ReadyEvidence {
        idle_events_seen: index.idle_events_seen,
        saturated_ready_ns: interval_duration(&saturated_windows),
        ..ReadyEvidence::default()
    };

    let mut direct_stack_slices = HashSet::new();
    for input in &inputs {
        let interval = input.interval;
        let Some(cpu_id) = interval.preempted_on_cpu else {
            continue;
        };
        let Some(slice_index) = index
            .slices_by_start
            .get(&(cpu_id, interval.start_ns))
            .copied()
        else {
            continue;
        };
        let slice = &trace_index.run_slices[slice_index];
        if slice.thread_id == input.thread_id {
            continue;
        }
        let process_id = trace_index
            .threads
            .get(&slice.thread_id)
            .map(|info| info.process_id)
            .unwrap_or(0);
        let evidence = analysis.threads.entry(slice.thread_id).or_default();
        evidence.process_id = process_id;
        evidence.direct_ns = evidence.direct_ns.saturating_add(
            slice
                .end_ns
                .min(interval.end_ns)
                .saturating_sub(interval.start_ns),
        );
        evidence.direct_preemptions += 1;
        // CPU duration can be clipped, but its stack describes the switch-out.
        // Count that capture only when the switch-out was inside this READY interval.
        if slice.preempted
            && slice.end_ns <= interval.end_ns
            && direct_stack_slices.insert(slice_index)
        {
            add_stack_site(&mut evidence.direct_stacks, slice);
        }
    }

    // Slices and merged windows are ordered. Skip expired windows once per CPU
    // instead of searching from the beginning for every execution slice.
    for slice_indices in &index.slices_by_cpu {
        let mut first_window = 0;
        for &slice_index in slice_indices {
            let slice = &trace_index.run_slices[slice_index];
            while occupancy_windows
                .get(first_window)
                .is_some_and(|&(_, end_ns)| end_ns <= slice.start_ns)
            {
                first_window += 1;
            }
            if first_window == occupancy_windows.len() {
                break;
            }
            let saturated_ns = interval_overlap_ns(
                &occupancy_windows[first_window..],
                slice.start_ns,
                slice.end_ns,
            );
            if saturated_ns == 0 {
                continue;
            }
            let process_id = trace_index
                .threads
                .get(&slice.thread_id)
                .map(|info| info.process_id)
                .unwrap_or(0);
            let evidence = analysis.threads.entry(slice.thread_id).or_default();
            evidence.process_id = process_id;
            evidence.saturated_cpu_ns = evidence.saturated_cpu_ns.saturating_add(saturated_ns);
            if slice.preempted && endpoint_in_intervals(&occupancy_windows, slice.end_ns) {
                add_saturated_stack_site(
                    &mut analysis.saturated_sites,
                    slice,
                    slice_index,
                    process_id,
                );
            }
        }
    }
    analysis
}

pub(super) fn endpoint_in_intervals(intervals: &[(u64, u64)], timestamp_ns: u64) -> bool {
    // Switch-out evidence belongs to the interval just ending: include its right
    // boundary, but exclude a capture at the start of a later interval.
    let index = intervals.partition_point(|&(start_ns, _)| start_ns < timestamp_ns);
    index > 0 && timestamp_ns <= intervals[index - 1].1
}

pub(super) fn add_stack_site(stacks: &mut HashMap<u64, CompetitorStack>, slice: &RunSlice) {
    let Some(signature) = slice_stack_signature(slice) else {
        return;
    };
    let site = stacks.entry(signature).or_default();
    site.snapshots += 1;
    site.thread_id = slice.thread_id;
    site.thread_ids.insert(slice.thread_id);
    if site.kernel_stack.is_empty() && site.user_stack.is_empty() {
        site.kernel_stack.clone_from(&slice.kernel_stack);
        site.user_stack.clone_from(&slice.user_stack);
    }
}

pub(super) fn add_saturated_stack_site(
    stacks: &mut HashMap<(i32, u64), CompetitorStack>,
    slice: &RunSlice,
    slice_index: usize,
    process_id: i32,
) {
    let Some(signature) = slice_stack_signature(slice) else {
        return;
    };
    let site = stacks.entry((process_id, signature)).or_default();
    site.snapshots += 1;
    site.thread_ids.insert(slice.thread_id);
    if site.snapshots == 1 || slice_index < site.first_slice {
        site.first_slice = slice_index;
        site.thread_id = slice.thread_id;
        site.kernel_stack.clone_from(&slice.kernel_stack);
        site.user_stack.clone_from(&slice.user_stack);
    }
}

pub(super) fn interval_overlap_ns(intervals: &[(u64, u64)], start_ns: u64, end_ns: u64) -> u64 {
    let first = intervals.partition_point(|&(_, interval_end)| interval_end <= start_ns);
    intervals[first..]
        .iter()
        .take_while(|&&(interval_start, _)| interval_start < end_ns)
        .map(|&(interval_start, interval_end)| {
            end_ns
                .min(interval_end)
                .saturating_sub(start_ns.max(interval_start))
        })
        .sum()
}

pub(super) fn merge_intervals(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        if end <= start {
            continue;
        }
        if let Some((_, previous_end)) = merged.last_mut()
            && start <= *previous_end
        {
            *previous_end = (*previous_end).max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

pub(super) fn subtract_intervals(
    start_ns: u64,
    end_ns: u64,
    excluded: &[(u64, u64)],
) -> Vec<(u64, u64)> {
    let mut remaining = Vec::new();
    let mut cursor = start_ns;
    for &(excluded_start, excluded_end) in excluded {
        if excluded_end <= cursor {
            continue;
        }
        if excluded_start >= end_ns {
            break;
        }
        if excluded_start > cursor {
            remaining.push((cursor, excluded_start.min(end_ns)));
        }
        cursor = cursor.max(excluded_end);
        if cursor >= end_ns {
            break;
        }
    }
    if cursor < end_ns {
        remaining.push((cursor, end_ns));
    }
    remaining
}

pub(super) fn interval_duration(intervals: &[(u64, u64)]) -> u64 {
    intervals
        .iter()
        .map(|(start, end)| end.saturating_sub(*start))
        .sum()
}
