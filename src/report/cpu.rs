use super::*;

#[derive(Default)]
pub(super) struct CpuThreadWork {
    pub(super) cpu_ns: u64,
    pub(super) preemptions: usize,
    pub(super) thread_id: u64,
    pub(super) process_id: i32,
    pub(super) raw_sites: HashMap<u64, CpuSample>,
}

#[derive(Default)]
pub(super) struct CpuSample {
    pub(super) observations: usize,
    pub(super) node: usize,
}

#[derive(Default)]
pub(super) struct CpuReport {
    total_ns: u64,
    pub(super) threads: Vec<CpuThreadWork>,
}

pub(super) fn strongest_repeated_site(thread: &CpuThreadWork) -> Option<&CpuSample> {
    thread
        .raw_sites
        .values()
        .filter(|site| site.observations >= 2)
        .max_by_key(|site| (site.observations, std::cmp::Reverse(site.node)))
}

fn observed_cpu_site<'a>(thread: &'a CpuThreadWork, graph: &GraphBuilder) -> Option<&'a CpuSample> {
    strongest_repeated_site(thread).or_else(|| {
        thread.raw_sites.values().max_by_key(|site| {
            (
                graph.nodes[site.node].duration_ns().unwrap_or(0),
                std::cmp::Reverse(site.node),
            )
        })
    })
}

pub(super) fn sustained_target_cpu_usage(cpu_ns: u64, trace_ns: u64) -> bool {
    trace_ns > 0
        && cpu_ns.saturating_mul(100) >= trace_ns.saturating_mul(MIN_TARGET_CPU_CORE_PERCENT)
}

pub(super) fn prepare_cpu_report(graph: &GraphBuilder, trace_ns: u64, limit: usize) -> CpuReport {
    let mut threads: HashMap<u64, CpuThreadWork> = HashMap::new();
    for run in graph
        .complete_nodes(StateKind::Run)
        .filter(|node| graph.is_target_node(node))
    {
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
    if !sustained_target_cpu_usage(total_ns, trace_ns) {
        threads.clear();
    } else {
        threads = threads
            .into_iter()
            .enumerate()
            .filter(|(index, thread)| {
                *index == 0
                    || thread.cpu_ns.saturating_mul(100)
                        >= total_ns.saturating_mul(MATERIAL_CONTRIBUTOR_PERCENT)
            })
            .take(limit)
            .map(|(_, thread)| thread)
            .collect();
    }
    CpuReport { total_ns, threads }
}

pub(super) fn cpu_stack_requests(graph: &GraphBuilder, report: &CpuReport) -> Vec<SymbolRequest> {
    report
        .threads
        .iter()
        .filter_map(|thread| {
            observed_cpu_site(thread, graph).map(|sample| {
                let node = &graph.nodes[sample.node];
                let mut requests = Vec::new();
                append_stack_requests(
                    thread.thread_id,
                    thread.process_id,
                    &node.kernel_stack,
                    &node.user_stack,
                    &mut requests,
                );
                requests.into_iter()
            })
        })
        .flatten()
        .collect()
}

pub(super) fn print_target_cpu_usage(
    inventory: &Inventory,
    graph: &GraphBuilder,
    report: &CpuReport,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let trace_ns = inventory.duration_ns();
    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
    let total_cpu_ns = report.total_ns;
    let average_cores = if trace_ns == 0 {
        0.0
    } else {
        total_cpu_ns as f64 / trace_ns as f64
    };
    let average_cpu = if average_cores < 1.0 {
        format!("{:.1}% of one CPU core", average_cores * 100.0)
    } else {
        format!("{average_cores:.2} CPU cores")
    };
    println!("{}", color("TOP CPU USAGE", BOLD));
    println!(
        "  {} total CPU during the {} trace ({average_cpu} on average)",
        color(format_duration(total_cpu_ns), CPU),
        format_duration(trace_ns),
    );
    if !sustained_target_cpu_usage(total_cpu_ns, trace_ns) {
        println!(
            "  No sustained target CPU hotspot is reported: average use was below {}% of one core.",
            MIN_TARGET_CPU_CORE_PERCENT,
        );
        println!();
        return;
    }
    println!(
        "  Threads are ranked by measured CPU time; stacks are point observations at preemption, not CPU-duration attribution."
    );
    for (rank, thread) in report.threads.iter().enumerate() {
        println!(
            "  {} {} — {} total CPU",
            color(format_args!("#{:<2}", rank + 1), BOLD),
            color(
                thread_label(inventory, graph, thread.process_id, thread.thread_id),
                THREAD,
            ),
            color(format_duration(thread.cpu_ns), CPU),
        );
        if let Some(site) = observed_cpu_site(thread, graph) {
            let node = &graph.nodes[site.node];
            if site.observations >= 2 {
                println!(
                    "      most common exact preemption stack: {} of {} samples ({:.1}%)",
                    site.observations,
                    thread.preemptions,
                    site.observations as f64 * 100.0 / thread.preemptions.max(1) as f64,
                );
            } else {
                println!(
                    "      one preemption stack observation; total preemptions: {}",
                    thread.preemptions,
                );
            }
            print_compact_stack(
                thread.thread_id,
                thread.process_id,
                &node.kernel_stack,
                &node.user_stack,
                &resolved,
                "      ",
            );
        } else {
            println!("      code not localized: no preemption stack was captured");
        }
    }
    println!();
}
