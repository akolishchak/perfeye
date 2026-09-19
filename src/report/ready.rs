use super::*;

#[derive(Clone, Copy)]
pub(super) struct ReadyInterval {
    pub(super) start_ns: u64,
    pub(super) end_ns: u64,
    pub(super) preempted_on_cpu: Option<u32>,
}

#[derive(Clone, Copy)]
pub(super) struct ReadyInput {
    pub(super) thread_id: u64,
    pub(super) interval: ReadyInterval,
}

#[derive(Default)]
pub(super) struct SchedulingAnalysis {
    pub(super) idle_events_seen: bool,
    pub(super) saturated_ready_ns: u64,
    pub(super) threads: HashMap<u64, SchedulingThread>,
    pub(super) saturated_sites: HashMap<(i32, u64), CompetitorStack>,
}

#[derive(Default)]
pub(super) struct SchedulingThread {
    pub(super) process_id: i32,
    pub(super) direct_ns: u64,
    pub(super) direct_preemptions: usize,
    pub(super) saturated_cpu_ns: u64,
    pub(super) direct_stacks: HashMap<u64, CompetitorStack>,
}

#[derive(Default)]
pub(super) struct CompetitorStack {
    pub(super) snapshots: usize,
    pub(super) thread_id: u64,
    pub(super) thread_ids: HashSet<u64>,
    pub(super) kernel_stack: Vec<u64>,
    pub(super) user_stack: Vec<u64>,
    first_slice: usize,
}

pub(super) struct SchedulingIndex {
    idle_events_seen: bool,
    idle_ranges: Vec<(u64, u64)>,
    slices_by_start: HashMap<(u32, u64), usize>,
    slices_by_cpu: Vec<Vec<usize>>,
}

pub(super) fn target_ready_inputs(graph: &GraphBuilder) -> Vec<ReadyInput> {
    let links = graph_links(graph);
    graph
        .complete_nodes(StateKind::Ready)
        .filter(|node| graph.is_target_node(node))
        .map(|node| {
            let preempted_on_cpu = links.previous[node.id]
                .map(|id| &graph.nodes[id])
                .filter(|previous| {
                    previous.kind == StateKind::Run
                        && previous.thread_id == node.thread_id
                        && previous.run_end == Some(RunEnd::Preempted)
                        && previous.end_ns == Some(node.start_ns)
                })
                .and_then(|previous| previous.cpu_id);
            ReadyInput {
                thread_id: node.thread_id,
                interval: ReadyInterval {
                    start_ns: node.start_ns,
                    end_ns: node.end_ns.expect("complete READY has an end"),
                    preempted_on_cpu,
                },
            }
        })
        .collect()
}

pub(super) fn ranked_competing_processes(
    analysis: &SchedulingAnalysis,
    target_pid: i32,
    target_ready_ns: u64,
) -> Vec<(i32, u64, u64)> {
    let mut processes: HashMap<i32, (u64, u64)> = HashMap::new();
    for thread in analysis
        .threads
        .values()
        .filter(|thread| thread.process_id > 0 && thread.process_id != target_pid)
    {
        let process = processes.entry(thread.process_id).or_default();
        process.0 = process.0.saturating_add(thread.saturated_cpu_ns);
        process.1 = process.1.saturating_add(thread.direct_ns);
    }
    let mut processes: Vec<_> = processes
        .into_iter()
        .map(|(pid, (saturated, direct))| (pid, saturated, direct))
        .filter(|(_, saturated, direct)| {
            saturated.max(direct).saturating_mul(100) >= target_ready_ns
        })
        .collect();
    processes
        .sort_by_key(|(pid, saturated, direct)| (std::cmp::Reverse((*saturated, *direct)), *pid));
    processes
}

pub(super) fn top_competition_site(
    analysis: &SchedulingAnalysis,
    process_id: i32,
) -> Option<&CompetitorStack> {
    top_saturated_site_for_process(analysis, process_id)
        .map(|(_, site)| site)
        .or_else(|| {
            analysis
                .threads
                .values()
                .filter(|thread| thread.process_id == process_id)
                .filter_map(|thread| top_stack(&thread.direct_stacks))
                .max_by_key(|site| site.snapshots)
        })
}

impl SchedulingIndex {
    pub(super) fn new(inventory: &Inventory) -> Self {
        let cpu_count = inventory
            .run_slices
            .iter()
            .map(|slice| slice.cpu_id as usize + 1)
            .max()
            .unwrap_or(0);
        let mut slices_by_cpu = vec![Vec::new(); cpu_count];
        for (index, slice) in inventory.run_slices.iter().enumerate() {
            slices_by_cpu[slice.cpu_id as usize].push(index);
        }
        for slices in &mut slices_by_cpu {
            if slices.windows(2).any(|pair| {
                inventory.run_slices[pair[0]].start_ns > inventory.run_slices[pair[1]].start_ns
            }) {
                slices.sort_unstable_by_key(|&index| inventory.run_slices[index].start_ns);
            }
        }
        Self {
            idle_events_seen: inventory.idle_events > 0,
            idle_ranges: merge_intervals(
                inventory
                    .complete_idle_intervals()
                    .into_iter()
                    .map(|interval| (interval.start_ns, interval.end_ns))
                    .collect(),
            ),
            slices_by_start: inventory
                .run_slices
                .iter()
                .enumerate()
                .map(|(index, slice)| ((slice.cpu_id, slice.start_ns), index))
                .collect(),
            slices_by_cpu,
        }
    }

    pub(super) fn analyze(
        &self,
        inventory: &Inventory,
        ready_inputs: &[ReadyInput],
    ) -> SchedulingAnalysis {
        scheduling_analysis_with_index(inventory, ready_inputs, self)
    }
}

pub(super) fn print_scheduling_competition(
    _inventory: &Inventory,
    graph: &GraphBuilder,
    pattern: &LatencyWork,
    count: usize,
    analysis: &SchedulingAnalysis,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let average = |ns| format_duration(ns / count.max(1) as u64);
    let direct = ranked_direct_threads(analysis);
    if !direct.is_empty() {
        let direct_ns: u64 = direct.iter().map(|(_, evidence)| evidence.direct_ns).sum();
        let direct_preemptions: usize = direct
            .iter()
            .map(|(_, evidence)| evidence.direct_preemptions)
            .sum();
        if direct_ns.saturating_mul(10) >= pattern.times.ready_ns {
            println!(
                "        {} direct displacement {} per occurrence; {} observed preemption(s)",
                color("READY:", READY),
                color(average(direct_ns), READY),
                direct_preemptions,
            );
            for (&thread_id, evidence) in direct.into_iter().take(REPORTED_CONTRIBUTOR_COUNT) {
                println!(
                    "          thread: {} (pid {}), tid {} — {} per occurrence immediately after displacement; {} preemption(s)",
                    graph.process_name(evidence.process_id),
                    evidence.process_id,
                    thread_id,
                    average(evidence.direct_ns),
                    evidence.direct_preemptions,
                );
                if let Some(site) = top_stack(&evidence.direct_stacks) {
                    print_compact_stack(
                        thread_id,
                        evidence.process_id,
                        &site.kernel_stack,
                        &site.user_stack,
                        resolved,
                        "            ",
                    );
                } else {
                    println!("            code not localized: no preemption stack was captured");
                }
            }
        }
    }

    if !analysis.idle_events_seen {
        println!("        CPU saturation: unavailable; CPU-idle events were not captured");
        return;
    }
    println!(
        "        {} all observed CPUs busy during {} of {} per occurrence",
        color("READY:", READY),
        color(average(analysis.saturated_ready_ns), READY),
        average(pattern.times.ready_ns),
    );
    if analysis.saturated_ready_ns > 0 {
        for (process_id, _, thread_count) in material_saturated_processes(analysis) {
            println!(
                "          competing process: {} — {} thread(s) ran concurrently",
                color(
                    format_args!("{} (pid {})", graph.process_name(process_id), process_id),
                    THREAD
                ),
                thread_count,
            );
            let threads: Vec<_> = ranked_saturated_threads(analysis)
                .into_iter()
                .filter(|(_, evidence)| evidence.process_id == process_id)
                .take(REPORTED_CONTRIBUTOR_COUNT)
                .collect();
            for (thread_id, evidence) in threads {
                println!(
                    "            tid {} — {} CPU per occurrence during saturation",
                    thread_id,
                    average(evidence.saturated_cpu_ns),
                );
            }
            if let Some((_, site)) = top_saturated_site_for_process(analysis, process_id) {
                let label = if site.snapshots > 1 {
                    "repeated preemption site"
                } else {
                    "possible preemption site"
                };
                println!(
                    "            {label}: {} stack observation(s) across {} thread(s)",
                    site.snapshots,
                    site.thread_ids.len(),
                );
                print_compact_stack(
                    site.thread_id,
                    process_id,
                    &site.kernel_stack,
                    &site.user_stack,
                    resolved,
                    "              ",
                );
            } else {
                println!("            code not localized: no preemption stack was captured");
            }
        }
    }
    let unexplained_ns = pattern
        .times
        .ready_ns
        .saturating_sub(analysis.saturated_ready_ns);
    if unexplained_ns > 0 {
        println!(
            "        {} {} per occurrence with at least one observed CPU idle; cause not established",
            color("READY:", READY),
            color(average(unexplained_ns), READY),
        );
    }
}

pub(super) fn ranked_direct_threads(
    analysis: &SchedulingAnalysis,
) -> Vec<(&u64, &SchedulingThread)> {
    let mut threads: Vec<_> = analysis
        .threads
        .iter()
        .filter(|(_, evidence)| evidence.direct_ns > 0)
        .collect();
    threads.sort_by_key(|(tid, evidence)| {
        (
            std::cmp::Reverse((evidence.direct_ns, evidence.direct_preemptions)),
            **tid,
        )
    });
    threads
}

pub(super) fn ranked_saturated_threads(
    analysis: &SchedulingAnalysis,
) -> Vec<(&u64, &SchedulingThread)> {
    let mut threads: Vec<_> = analysis
        .threads
        .iter()
        .filter(|(_, evidence)| evidence.saturated_cpu_ns > 0)
        .collect();
    threads.sort_by_key(|(tid, evidence)| (std::cmp::Reverse(evidence.saturated_cpu_ns), **tid));
    threads
}

pub(super) fn material_saturated_processes(
    analysis: &SchedulingAnalysis,
) -> Vec<(i32, u64, usize)> {
    let mut processes: HashMap<i32, (u64, usize)> = HashMap::new();
    for evidence in analysis
        .threads
        .values()
        .filter(|evidence| evidence.saturated_cpu_ns > 0)
    {
        let process = processes.entry(evidence.process_id).or_default();
        process.0 = process.0.saturating_add(evidence.saturated_cpu_ns);
        process.1 += 1;
    }
    let total_ns: u64 = processes.values().map(|(cpu_ns, _)| *cpu_ns).sum();
    let mut processes: Vec<_> = processes
        .into_iter()
        .map(|(process_id, (cpu_ns, threads))| (process_id, cpu_ns, threads))
        .collect();
    processes.sort_by_key(|(pid, cpu_ns, _)| (std::cmp::Reverse(*cpu_ns), *pid));
    processes
        .into_iter()
        .enumerate()
        .filter(|(index, (_, cpu_ns, _))| {
            *index == 0
                || cpu_ns.saturating_mul(100)
                    >= total_ns.saturating_mul(MATERIAL_CONTRIBUTOR_PERCENT)
        })
        .take(REPORTED_CONTRIBUTOR_COUNT)
        .map(|(_, process)| process)
        .collect()
}

pub(super) fn top_stack(stacks: &HashMap<u64, CompetitorStack>) -> Option<&CompetitorStack> {
    stacks.values().max_by(|a, b| {
        a.snapshots
            .cmp(&b.snapshots)
            .then_with(|| (&b.kernel_stack, &b.user_stack).cmp(&(&a.kernel_stack, &a.user_stack)))
    })
}

pub(super) fn top_saturated_site_for_process(
    analysis: &SchedulingAnalysis,
    process_id: i32,
) -> Option<(&(i32, u64), &CompetitorStack)> {
    analysis
        .saturated_sites
        .iter()
        .filter(|((pid, _), _)| *pid == process_id)
        .max_by_key(|(key, site)| (site.snapshots, std::cmp::Reverse(**key)))
}

#[cfg(test)]
pub(super) fn scheduling_analysis(
    inventory: &Inventory,
    ready_inputs: &[ReadyInput],
) -> SchedulingAnalysis {
    SchedulingIndex::new(inventory).analyze(inventory, ready_inputs)
}

pub(super) fn scheduling_analysis_with_index(
    inventory: &Inventory,
    ready_inputs: &[ReadyInput],
    index: &SchedulingIndex,
) -> SchedulingAnalysis {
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
    let occupancy_windows = merge_intervals(saturated_windows.clone());
    let mut analysis = SchedulingAnalysis {
        idle_events_seen: index.idle_events_seen,
        saturated_ready_ns: interval_duration(&saturated_windows),
        ..SchedulingAnalysis::default()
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
        let slice = &inventory.run_slices[slice_index];
        if slice.thread_id == input.thread_id {
            continue;
        }
        let process_id = inventory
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
        if slice.preempted
            && slice.end_ns <= interval.end_ns
            && direct_stack_slices.insert(slice_index)
        {
            add_stack_site(&mut evidence.direct_stacks, slice);
        }
    }

    for slice_indices in &index.slices_by_cpu {
        let mut first_window = 0;
        for &slice_index in slice_indices {
            let slice = &inventory.run_slices[slice_index];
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
            let process_id = inventory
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
