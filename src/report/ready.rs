use super::*;

pub(super) fn print_scheduling_competition(
    trace_index: &TraceIndex,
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
                    trace_index.native_thread_id(thread_id),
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
                    trace_index.native_thread_id(*thread_id),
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
