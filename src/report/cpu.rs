use super::*;

pub(super) fn sustained_target_cpu_usage(cpu_ns: u64, trace_ns: u64) -> bool {
    trace_ns > 0
        && cpu_ns.saturating_mul(100) >= trace_ns.saturating_mul(MIN_TARGET_CPU_CORE_PERCENT)
}

pub(super) fn prepare_cpu_report(
    graph: &GraphBuilder,
    trace_ns: u64,
    limit: usize,
    pid: Option<i32>,
) -> CpuReport {
    let mut report = cpu_findings(graph);
    if let Some(pid) = pid {
        report.threads.retain(|thread| thread.process_id == pid);
        report.total_ns = report.threads.iter().map(|thread| thread.cpu_ns).sum();
    }
    if !sustained_target_cpu_usage(report.total_ns, trace_ns) {
        report.threads.clear();
    } else {
        report.threads = report
            .threads
            .into_iter()
            .enumerate()
            .filter(|(index, thread)| {
                *index == 0
                    || thread.cpu_ns.saturating_mul(100)
                        >= report.total_ns.saturating_mul(MATERIAL_CONTRIBUTOR_PERCENT)
            })
            .take(limit)
            .map(|(_, thread)| thread)
            .collect();
    }
    report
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
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    report: &CpuReport,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let trace_ns = trace_index.duration_ns();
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
                thread_label(trace_index, graph, thread.process_id, thread.thread_id),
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
