use super::*;

pub(super) fn sustained_target_cpu_usage(cpu_ns: u64, trace_ns: u64) -> bool {
    trace_ns > 0
        && cpu_ns.saturating_mul(100) >= trace_ns.saturating_mul(MIN_TARGET_CPU_CORE_PERCENT)
}

#[derive(Default)]
pub(super) struct CpuReport {
    pub total_ns: u64,
    pub threads: Vec<ThreadCpuUsage>,
}

pub(super) fn prepare_cpu_report(
    measured: &[ThreadCpuUsage],
    trace_ns: u64,
    limit: usize,
    pid: Option<i32>,
) -> CpuReport {
    let mut threads: Vec<_> = measured
        .iter()
        .filter(|thread| pid.is_none_or(|pid| thread.process_id == pid))
        .cloned()
        .collect();
    threads.sort_by_key(|thread| (std::cmp::Reverse(thread.cpu), thread.thread_id));
    let total_ns = threads.iter().map(|thread| thread.cpu).sum();
    threads.truncate(if sustained_target_cpu_usage(total_ns, trace_ns) {
        limit
    } else {
        0
    });
    CpuReport { total_ns, threads }
}

fn detail_stack(thread: &ThreadCpuUsage) -> Option<usize> {
    if thread.site_samples >= 2 {
        thread.sample_slice
    } else {
        thread.longest_sample_slice
    }
}

pub(super) fn cpu_stack_requests(index: &TraceIndex, report: &CpuReport) -> Vec<SymbolRequest> {
    report
        .threads
        .iter()
        .filter_map(|thread| {
            detail_stack(thread).map(|sample| {
                let node = &index.run_slices[sample];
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
    symbols: &[Option<Symbol>],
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
            color(format_duration(thread.cpu), CPU),
        );
        if let Some(site) = detail_stack(thread) {
            let node = &trace_index.run_slices[site];
            if thread.site_samples >= 2 {
                println!(
                    "      most common exact preemption stack: {} of {} samples ({:.1}%)",
                    thread.site_samples,
                    thread.preemptions,
                    thread.site_samples as f64 * 100.0 / thread.preemptions.max(1) as f64,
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
    let shown: u64 = report.threads.iter().map(|thread| thread.cpu).sum();
    if shown < total_cpu_ns {
        println!(
            "  Other threads: {} CPU ({:.1}% of total); increase --top to show more.",
            format_duration(total_cpu_ns - shown),
            percent(total_cpu_ns - shown, total_cpu_ns),
        );
    }
    println!();
}
