use super::*;

#[derive(Default)]
pub(super) struct CpuThreadWork {
    pub(super) cpu_ns: u64,
    pub(super) preemptions: usize,
    pub(super) thread_id: u64,
    pub(super) process_id: i32,
    #[cfg(test)]
    pub(super) sites: HashMap<u64, CpuSite>,
    raw_sites: HashMap<u64, CpuSample>,
}

#[derive(Default)]
struct CpuSample {
    observations: usize,
    node: usize,
}

#[derive(Default)]
pub(super) struct CpuReport {
    total_ns: u64,
    threads: Vec<CpuThreadWork>,
}

#[derive(Default)]
pub(super) struct CpuSite {
    pub(super) observations: usize,
    pub(super) frames: Vec<u64>,
    pub(super) kernel: bool,
    pub(super) has_code: bool,
}

#[cfg(test)]
pub(super) fn ranked_cpu_threads(
    runs: &[&crate::graph::Node],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> Vec<CpuThreadWork> {
    let mut threads: HashMap<u64, CpuThreadWork> = HashMap::new();
    for run in runs {
        let thread = threads.entry(run.thread_id).or_default();
        thread.cpu_ns = thread.cpu_ns.saturating_add(run.duration_ns().unwrap_or(0));
        thread.thread_id = run.thread_id;
        thread.process_id = run.process_id;
        if run.run_end != Some(RunEnd::Preempted) {
            continue;
        }
        thread.preemptions += 1;
        let (user, frames) = preferred_stack(run);
        if let Some(signature) = normalized_stack_hash(
            run.thread_id,
            run.process_id,
            user,
            &frames[..frames.len().min(2)],
            resolved,
        ) {
            let site = thread.sites.entry(signature).or_default();
            site.observations += 1;
            if site.frames.is_empty() {
                site.frames.extend(frames.iter().take(REPORTED_FRAME_COUNT));
                site.kernel = !user;
                site.has_code = has_resolved_frame(run.thread_id, run.process_id, frames, resolved);
            }
        }
    }
    let mut threads: Vec<_> = threads.into_values().collect();
    threads.sort_by_key(|thread| (std::cmp::Reverse(thread.cpu_ns), thread.thread_id));
    threads
}

#[cfg(test)]
pub(super) fn strongest_repeated_site(thread: &CpuThreadWork) -> Option<&CpuSite> {
    strongest_repeated_site_in(&thread.sites)
}

fn strongest_repeated_site_in(sites: &HashMap<u64, CpuSite>) -> Option<&CpuSite> {
    sites
        .values()
        .filter(|site| site.observations >= 2 && site.has_code)
        .max_by(|a, b| {
            a.observations
                .cmp(&b.observations)
                .then_with(|| b.frames.cmp(&a.frames))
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
        if let Some(signature) = raw_stack_signature(user, frames, 2) {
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
        .flat_map(|thread| {
            thread.raw_sites.values().flat_map(move |sample| {
                let node = &graph.nodes[sample.node];
                preferred_stack(node)
                    .1
                    .iter()
                    .take(REPORTED_FRAME_COUNT)
                    .map(move |&address| SymbolRequest {
                        thread_id: thread.thread_id,
                        process_id: thread.process_id,
                        address,
                    })
            })
        })
        .collect()
}

fn resolved_cpu_sites(
    graph: &GraphBuilder,
    thread: &CpuThreadWork,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> HashMap<u64, CpuSite> {
    let mut samples: Vec<_> = thread.raw_sites.values().collect();
    samples.sort_by_key(|sample| sample.node);
    let mut sites: HashMap<u64, CpuSite> = HashMap::new();
    for sample in samples {
        let node = &graph.nodes[sample.node];
        let (user, frames) = preferred_stack(node);
        let Some(signature) = normalized_stack_hash(
            node.thread_id,
            node.process_id,
            user,
            &frames[..frames.len().min(2)],
            resolved,
        ) else {
            continue;
        };
        let site = sites.entry(signature).or_default();
        site.observations += sample.observations;
        if site.frames.is_empty() {
            site.frames.extend(frames.iter().take(REPORTED_FRAME_COUNT));
            site.kernel = !user;
            site.has_code = has_resolved_frame(node.thread_id, node.process_id, frames, resolved);
        }
    }
    sites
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
        let sites = resolved_cpu_sites(graph, thread, &resolved);
        if let Some(site) = strongest_repeated_site_in(&sites) {
            println!(
                "      repeated preemption site: {} of {} sample(s)",
                site.observations, thread.preemptions,
            );
            print_compact_stack(
                thread.thread_id,
                thread.process_id,
                &site.frames,
                site.kernel,
                &resolved,
                "      ",
            );
        } else {
            println!("      code not localized: no resolved stack repeated at preemption");
        }
    }
    println!();
}
