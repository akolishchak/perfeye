use std::collections::{HashMap, HashSet};

use rustc_demangle::try_demangle;

use crate::graph::{EdgeKind, GraphBuilder, PathSegment, RunEnd, StateKind, format_duration};
use crate::inventory::{Inventory, ProcessSummary, RunSlice};
use crate::reader::SymbolRequest;

const REPORTED_FRAME_COUNT: usize = 8;
const REPORTED_CONTRIBUTOR_COUNT: usize = 3;
const MATERIAL_CONTRIBUTOR_PERCENT: u64 = 20;
const MIN_TARGET_CPU_CORE_PERCENT: u64 = 1;
const COMPACT_FRAME_COUNT: usize = 4;

#[derive(Default)]
struct CpuThreadWork {
    cpu_ns: u64,
    preemptions: usize,
    thread_id: u64,
    process_id: i32,
    sites: HashMap<u64, CpuSite>,
}

#[derive(Default)]
struct CpuSite {
    observations: usize,
    frames: Vec<u64>,
}

#[derive(Clone, Copy, Default)]
struct StateTimes {
    run_ns: u64,
    ready_ns: u64,
    wait_ns: u64,
}

impl StateTimes {
    fn add(&mut self, kind: StateKind, duration_ns: u64) {
        let value = match kind {
            StateKind::Run => &mut self.run_ns,
            StateKind::Ready => &mut self.ready_ns,
            StateKind::Wait => &mut self.wait_ns,
        };
        *value = value.saturating_add(duration_ns);
    }

    fn total_ns(self) -> u64 {
        self.run_ns
            .saturating_add(self.ready_ns)
            .saturating_add(self.wait_ns)
    }

    fn get(self, kind: StateKind) -> u64 {
        match kind {
            StateKind::Run => self.run_ns,
            StateKind::Ready => self.ready_ns,
            StateKind::Wait => self.wait_ns,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ContributorKey {
    kind: StateKind,
    process_id: i32,
    thread_id: Option<u64>,
    stack_signature: Option<u64>,
}

#[derive(Default)]
struct Contributor {
    total_ns: u64,
    intervals: usize,
    max_ns: u64,
    representative_node: usize,
    stack_node: Option<usize>,
    wake_site: Option<usize>,
    ready_intervals: Vec<ReadyInterval>,
}

#[derive(Clone, Copy)]
struct ReadyInterval {
    start_ns: u64,
    end_ns: u64,
    preempted_on_cpu: Option<u32>,
}

#[derive(Clone, Copy)]
struct ReadyInput {
    thread_id: u64,
    interval: ReadyInterval,
}

#[derive(Default)]
struct SchedulingAnalysis {
    idle_events_seen: bool,
    saturated_ready_ns: u64,
    threads: HashMap<u64, SchedulingThread>,
    saturated_sites: HashMap<(i32, u64), CompetitorStack>,
}

#[derive(Default)]
struct SchedulingThread {
    process_id: i32,
    direct_ns: u64,
    direct_preemptions: usize,
    saturated_cpu_ns: u64,
    direct_stacks: HashMap<u64, CompetitorStack>,
}

#[derive(Default)]
struct CompetitorStack {
    snapshots: usize,
    thread_id: u64,
    thread_ids: HashSet<u64>,
    frames: Vec<u64>,
}

#[derive(Default)]
struct PreemptionEvidence {
    snapshots: usize,
    representative_node: usize,
}

#[derive(Default)]
struct LatencyPattern {
    count: usize,
    total_span_ns: u64,
    spans: Vec<u64>,
    routes: HashMap<Vec<(i32, u64)>, ThreadRoute>,
    times: StateTimes,
    contributors: HashMap<ContributorKey, Contributor>,
    preemption_stacks: HashMap<(i32, u64, u64), PreemptionEvidence>,
    preemptions_by_thread: HashMap<(i32, u64), usize>,
}

#[derive(Default)]
struct ThreadRoute {
    count: usize,
    boundaries: Vec<BoundaryEvidence>,
}

#[derive(Clone, Copy)]
enum BoundaryEvidence {
    Wake { kind: BoundaryKind, site: usize },
    Block { node: usize },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum BoundaryKind {
    Activation,
    Wake,
    Block,
    Completion,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct BoundarySignature {
    kind: BoundaryKind,
    process_id: i32,
    peer_process_id: i32,
    stack: u64,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PathKey {
    source_process_id: i32,
    returns_to_source: bool,
    boundaries: Vec<BoundarySignature>,
}

#[derive(Default)]
struct LatencyCandidates {
    patterns: Vec<LatencyPattern>,
    incomplete_paths: usize,
}

struct PreemptionAssessment<'a> {
    site: Option<&'a PreemptionEvidence>,
    preemptions: usize,
}

#[derive(Default)]
struct GraphLinks {
    previous: HashMap<usize, usize>,
    next: HashMap<usize, usize>,
}

pub fn print_processes(inventory: &Inventory, processes: &[ProcessSummary], limit: usize) {
    println!("Top processes by reconstructed CPU work");
    println!(
        "  {:>7}  {:>12}  {:>8}  {:>7}  name",
        "pid", "CPU", "slices", "threads"
    );
    for process in processes.iter().take(limit) {
        println!(
            "  {:>7}  {:>12}  {:>8}  {:>7}  {}",
            process.process_id,
            format_duration(process.cpu_ns),
            process.run_slices,
            process.threads,
            process.process_name
        );
    }
    println!(
        "Trace window: {} ({} raw events)",
        format_duration(inventory.duration_ns()),
        inventory.raw_events
    );
}

pub fn print_analysis(
    inventory: &Inventory,
    graph: &GraphBuilder,
    stack_limit: usize,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let runs: Vec<_> = graph
        .complete_nodes(StateKind::Run)
        .filter(|node| graph.is_target_node(node))
        .collect();
    let expected_user = runs.iter().filter(|run| run.user_stack_expected).count();
    let user_stacks = runs
        .iter()
        .filter(|run| run.user_stack_expected && !run.user_stack.is_empty())
        .count();
    let kernel_only_stacks = runs
        .iter()
        .filter(|run| {
            run.user_stack_expected && run.user_stack.is_empty() && !run.kernel_stack.is_empty()
        })
        .count();
    println!();
    println!(
        "PERFSCAN {} (pid {}) — {} trace",
        graph.target_name,
        graph.target_pid,
        format_duration(inventory.duration_ns())
    );
    if graph.ambiguous_root_count() > 0 {
        println!(
            "WARNING: {} ambiguous root(s) excluded",
            graph.ambiguous_root_count(),
        );
    }
    if user_stacks < expected_user {
        let missing = expected_user.saturating_sub(user_stacks + kernel_only_stacks);
        println!(
            "Target switch-out stacks: {user_stacks} user, {kernel_only_stacks} kernel-only, {missing} missing"
        );
    }
    if inventory.loss_markers > 0
        || inventory.timestamp_regressions > 0
        || inventory.switch_continuity_mismatches > 0
        || inventory.dispatch_target_mismatches > 0
        || inventory.stack_errors > 0
    {
        println!(
            "WARNING: capture anomalies: loss {}, timestamp regressions {}, CPU continuity {}, dispatch {}, stack errors {}",
            inventory.loss_markers,
            inventory.timestamp_regressions,
            inventory.switch_continuity_mismatches,
            inventory.dispatch_target_mismatches,
            inventory.stack_errors,
        );
    }
    println!();

    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
    let candidates = latency_candidates(graph, &resolved);
    print_latency_diagnoses(
        inventory,
        graph,
        &candidates.patterns,
        candidates.incomplete_paths,
        stack_limit,
        symbol_requests,
        symbols,
    );
    print_target_cpu_usage(
        inventory,
        graph,
        &runs,
        stack_limit,
        symbol_requests,
        symbols,
    );
}

fn ranked_cpu_threads(runs: &[&crate::graph::Node]) -> Vec<CpuThreadWork> {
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
        let frames = preferred_stack(run).1;
        if let Some(signature) = short_stack_signature(frames, 2) {
            let site = thread.sites.entry(signature).or_default();
            site.observations += 1;
            if site.frames.is_empty() {
                site.frames.extend(frames.iter().take(REPORTED_FRAME_COUNT));
            }
        }
    }
    let mut threads: Vec<_> = threads.into_values().collect();
    threads.sort_by_key(|thread| std::cmp::Reverse(thread.cpu_ns));
    threads
}

fn strongest_repeated_site(thread: &CpuThreadWork) -> Option<&CpuSite> {
    thread
        .sites
        .values()
        .filter(|site| site.observations >= 2)
        .max_by_key(|site| site.observations)
}

fn sustained_target_cpu_usage(cpu_ns: u64, trace_ns: u64) -> bool {
    trace_ns > 0
        && cpu_ns.saturating_mul(100) >= trace_ns.saturating_mul(MIN_TARGET_CPU_CORE_PERCENT)
}

fn cpu_usage_candidates(
    runs: &[&crate::graph::Node],
    trace_ns: u64,
    limit: usize,
) -> (u64, Vec<CpuThreadWork>) {
    let threads = ranked_cpu_threads(runs);
    let total_cpu_ns = threads.iter().map(|thread| thread.cpu_ns).sum::<u64>();
    if !sustained_target_cpu_usage(total_cpu_ns, trace_ns) {
        return (total_cpu_ns, Vec::new());
    }
    let candidates = threads
        .into_iter()
        .enumerate()
        .filter(|(index, thread)| {
            *index == 0
                || thread.cpu_ns.saturating_mul(100)
                    >= total_cpu_ns.saturating_mul(MATERIAL_CONTRIBUTOR_PERCENT)
        })
        .take(limit)
        .map(|(_, thread)| thread)
        .collect();
    (total_cpu_ns, candidates)
}

fn short_stack_signature(frames: &[u64], depth: usize) -> Option<u64> {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut count = 0;
    for address in frames.iter().take(depth) {
        count += 1;
        for byte in address.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
    }
    (count > 0).then_some(hash)
}

pub fn grouping_stack_requests(graph: &GraphBuilder) -> Vec<SymbolRequest> {
    let links = graph_links(graph);
    let mut requests = Vec::new();
    for trip in graph.confident_round_trips() {
        append_boundary_requests(
            graph,
            &path_boundaries(
                graph,
                &links,
                &graph.critical_path(trip),
                trip.activation_wake_site,
                Some(trip.completion_wake_site),
            ),
            &mut requests,
        );
    }
    for burst in graph.confident_fallback_bursts() {
        append_boundary_requests(
            graph,
            &path_boundaries(
                graph,
                &links,
                &graph.fallback_critical_path(burst),
                burst.activation_wake_site,
                None,
            ),
            &mut requests,
        );
    }
    let mut seen = HashSet::new();
    requests.retain(|request| seen.insert(*request));
    requests
}

fn append_boundary_requests(
    graph: &GraphBuilder,
    path: &[BoundaryEvidence],
    requests: &mut Vec<SymbolRequest>,
) {
    for &evidence in path {
        let (thread_id, process_id, _, frames) = boundary_stack(graph, evidence);
        requests.extend(frames.iter().map(|&address| SymbolRequest {
            thread_id,
            address,
            process_id,
        }));
    }
}

pub fn reported_stack_requests(
    inventory: &Inventory,
    graph: &GraphBuilder,
    limit: usize,
    grouping_requests: &[SymbolRequest],
    grouping_symbols: &[Option<String>],
) -> Vec<SymbolRequest> {
    let runs: Vec<_> = graph
        .complete_nodes(StateKind::Run)
        .filter(|node| graph.is_target_node(node))
        .collect();
    let resolved: HashMap<_, _> = grouping_requests
        .iter()
        .copied()
        .zip(grouping_symbols)
        .collect();
    let candidates = latency_candidates(graph, &resolved);
    let (_, cpu_candidates) = cpu_usage_candidates(&runs, inventory.duration_ns(), limit);
    let mut requests: Vec<_> = cpu_candidates
        .into_iter()
        .flat_map(|thread| {
            strongest_repeated_site(&thread)
                .map(|site| site.frames.clone())
                .unwrap_or_default()
                .into_iter()
                .map(move |address| SymbolRequest {
                    thread_id: thread.thread_id,
                    address,
                    process_id: thread.process_id,
                })
        })
        .collect();

    append_diagnosis_stack_requests(inventory, graph, &candidates.patterns, limit, &mut requests);

    let mut seen = HashSet::new();
    requests.retain(|request| seen.insert(*request));
    requests
}

fn latency_candidates(
    graph: &GraphBuilder,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> LatencyCandidates {
    let round_trips = graph.confident_round_trips().map(|trip| {
        (
            graph.critical_path(trip),
            trip.client_process_id,
            true,
            trip.activation_wake_site,
            Some(trip.completion_wake_site),
        )
    });
    let fallbacks = graph.confident_fallback_bursts().map(|burst| {
        (
            graph.fallback_critical_path(burst),
            burst.client_process_id,
            false,
            burst.activation_wake_site,
            None,
        )
    });
    latency_patterns(graph, round_trips.chain(fallbacks), resolved)
}

fn append_diagnosis_stack_requests(
    inventory: &Inventory,
    graph: &GraphBuilder,
    patterns: &[LatencyPattern],
    limit: usize,
    requests: &mut Vec<SymbolRequest>,
) {
    for (site, slice) in route_wakee_stacks(inventory, graph, patterns, limit) {
        requests.extend(
            preferred_slice_stack(slice)
                .iter()
                .map(|&address| SymbolRequest {
                    thread_id: slice.thread_id,
                    process_id: graph.wake_sites[site].wakee_process_id,
                    address,
                }),
        );
    }
    for index in diagnosis_pattern_indices(patterns, limit) {
        let pattern = &patterns[index];
        for stack_node in diagnosis_stack_nodes(pattern) {
            let node = &graph.nodes[stack_node];
            for &address in preferred_stack(node).1.iter().take(REPORTED_FRAME_COUNT) {
                requests.push(SymbolRequest {
                    thread_id: node.thread_id,
                    address,
                    process_id: node.process_id,
                });
            }
        }
        if material_states(pattern).contains(&StateKind::Ready) {
            let analysis = scheduling_analysis(inventory, &ready_inputs(pattern));
            let direct = ranked_direct_threads(&analysis);
            let direct_ns: u64 = direct.iter().map(|(_, evidence)| evidence.direct_ns).sum();
            if direct_ns.saturating_mul(10) >= pattern.times.ready_ns {
                for (&competing_thread, evidence) in
                    direct.into_iter().take(REPORTED_CONTRIBUTOR_COUNT)
                {
                    if let Some(site) = top_stack(&evidence.direct_stacks) {
                        append_site_requests(evidence.process_id, competing_thread, site, requests);
                    }
                }
            }
            for (process_id, _, _) in material_saturated_processes(&analysis) {
                if let Some((_, site)) = top_saturated_site_for_process(&analysis, process_id) {
                    append_site_requests(process_id, site.thread_id, site, requests);
                }
            }
        }
    }
}

fn boundary_stack(graph: &GraphBuilder, evidence: BoundaryEvidence) -> (u64, i32, bool, &[u64]) {
    match evidence {
        BoundaryEvidence::Wake { site, .. } => {
            let site = &graph.wake_sites[site];
            let (user, frames) = if site.user_stack.is_empty() {
                (false, &site.kernel_stack)
            } else {
                (true, &site.user_stack)
            };
            (site.thread_id, site.process_id, user, frames)
        }
        BoundaryEvidence::Block { node } => {
            let node = &graph.nodes[node];
            let (user, frames) = preferred_stack(node);
            (node.thread_id, node.process_id, user, frames)
        }
    }
}

fn append_site_requests(
    process_id: i32,
    thread_id: u64,
    site: &CompetitorStack,
    requests: &mut Vec<SymbolRequest>,
) {
    for &address in site.frames.iter().take(REPORTED_FRAME_COUNT) {
        requests.push(SymbolRequest {
            thread_id,
            address,
            process_id,
        });
    }
}

fn diagnosis_pattern_indices(patterns: &[LatencyPattern], limit: usize) -> Vec<usize> {
    let mut selected = Vec::new();
    let mut add_best = |metric: &dyn Fn(&LatencyPattern) -> u64| {
        if let Some(index) = best_pattern_index(patterns, metric)
            && !selected.contains(&index)
            && selected.len() < limit
        {
            selected.push(index);
        }
    };
    add_best(&|pattern| pattern.total_span_ns);
    add_best(&|pattern| percentile(&pattern.spans, 0.95));
    add_best(&|pattern| pattern.spans.iter().copied().max().unwrap_or(0));
    for index in 0..patterns.len() {
        if selected.len() == limit {
            break;
        }
        if !selected.contains(&index) {
            selected.push(index);
        }
    }
    selected
}

fn best_pattern_index(
    patterns: &[LatencyPattern],
    metric: &dyn Fn(&LatencyPattern) -> u64,
) -> Option<usize> {
    (0..patterns.len())
        .max_by_key(|&index| (metric(&patterns[index]), patterns[index].total_span_ns))
}

fn print_target_cpu_usage(
    inventory: &Inventory,
    graph: &GraphBuilder,
    runs: &[&crate::graph::Node],
    limit: usize,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let trace_ns = inventory.duration_ns();
    let (total_cpu_ns, candidates) = cpu_usage_candidates(runs, trace_ns, limit);
    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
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
    println!("TOP CPU USAGE");
    println!(
        "  {} CPU during the {} trace ({average_cpu} on average)",
        format_duration(total_cpu_ns),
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
    for (rank, thread) in candidates.iter().enumerate() {
        println!(
            "  #{:<2} {} (pid {}), tid {} — {} CPU",
            rank + 1,
            graph.process_name(thread.process_id),
            thread.process_id,
            thread.thread_id,
            format_duration(thread.cpu_ns),
        );
        if let Some(site) = strongest_repeated_site(thread) {
            println!(
                "      repeated preemption site: {} of {} sample(s)",
                site.observations, thread.preemptions,
            );
            print_compact_stack(
                thread.thread_id,
                thread.process_id,
                &site.frames,
                &resolved,
                "      ",
            );
        } else {
            println!("      code not localized: no stack repeated at preemption");
        }
    }
    println!();
}

fn path_boundaries(
    graph: &GraphBuilder,
    links: &GraphLinks,
    path: &[PathSegment],
    activation_wake_site: usize,
    completion_wake_site: Option<usize>,
) -> Vec<BoundaryEvidence> {
    let mut evidence = Vec::new();
    let mut last_block = None;
    evidence.push(BoundaryEvidence::Wake {
        kind: BoundaryKind::Activation,
        site: activation_wake_site,
    });
    for segment in path {
        let node = &graph.nodes[segment.node];
        if node.kind == StateKind::Ready
            && let Some(site) = graph.wake_site_for_ready(node.id)
            && site != activation_wake_site
        {
            evidence.push(BoundaryEvidence::Wake {
                kind: BoundaryKind::Wake,
                site,
            });
        }
        if node.kind == StateKind::Run
            && node.run_end == Some(RunEnd::Blocked)
            && node.end_ns == Some(segment.end_ns)
        {
            evidence.push(BoundaryEvidence::Block { node: node.id });
            last_block = Some(node.id);
        } else if node.kind == StateKind::Wait
            && let Some(block) = blocking_run(graph, links, node.id)
            && last_block != Some(block)
        {
            evidence.push(BoundaryEvidence::Block { node: block });
            last_block = Some(block);
        }
    }
    if let Some(site) = completion_wake_site {
        evidence.push(BoundaryEvidence::Wake {
            kind: BoundaryKind::Completion,
            site,
        });
    }
    evidence
}

fn boundary_signature(
    graph: &GraphBuilder,
    evidence: BoundaryEvidence,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> Option<BoundarySignature> {
    let (kind, peer_process_id) = match evidence {
        BoundaryEvidence::Wake { kind, site } => (kind, graph.wake_sites[site].wakee_process_id),
        BoundaryEvidence::Block { .. } => (BoundaryKind::Block, 0),
    };
    let (thread_id, process_id, user, frames) = boundary_stack(graph, evidence);
    let stack = normalized_stack_hash(thread_id, process_id, user, frames, resolved)?;
    Some(BoundarySignature {
        kind,
        process_id,
        peer_process_id,
        stack,
    })
}

fn normalized_stack_hash(
    thread_id: u64,
    process_id: i32,
    user: bool,
    frames: &[u64],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> Option<u64> {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    hash ^= u64::from(if user { b'U' } else { b'K' });
    hash = hash.wrapping_mul(0x100_0000_01b3);
    for &address in frames {
        let request = SymbolRequest {
            thread_id,
            address,
            process_id,
        };
        if let Some(symbol) = resolved.get(&request).and_then(|symbol| symbol.as_deref()) {
            hash ^= u64::from(b'S');
            hash = hash.wrapping_mul(0x100_0000_01b3);
            for byte in grouping_frame(symbol).bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100_0000_01b3);
            }
        } else {
            hash ^= u64::from(b'A');
            hash = hash.wrapping_mul(0x100_0000_01b3);
            for byte in address.to_le_bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100_0000_01b3);
            }
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    (!frames.is_empty()).then_some(hash)
}

fn path_key(
    graph: &GraphBuilder,
    source_process_id: i32,
    returns_to_source: bool,
    evidence: &[BoundaryEvidence],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> Option<PathKey> {
    Some(PathKey {
        source_process_id,
        returns_to_source,
        boundaries: evidence
            .iter()
            .map(|&item| boundary_signature(graph, item, resolved))
            .collect::<Option<_>>()?,
    })
}

fn latency_patterns(
    graph: &GraphBuilder,
    paths: impl IntoIterator<Item = (Vec<PathSegment>, i32, bool, usize, Option<usize>)>,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> LatencyCandidates {
    let links = graph_links(graph);
    let mut patterns: HashMap<PathKey, LatencyPattern> = HashMap::new();
    let mut incomplete_paths = 0;
    for (path, source_process_id, returns_to_source, activation, completion) in paths {
        let span_ns = path.iter().map(PathSegment::duration_ns).sum();
        let boundary_path = path_boundaries(graph, &links, &path, activation, completion);
        let thread_path = boundary_thread_path(graph, &boundary_path);
        let Some(key) = path_key(
            graph,
            source_process_id,
            returns_to_source,
            &boundary_path,
            resolved,
        ) else {
            incomplete_paths += 1;
            continue;
        };
        let pattern = patterns.entry(key).or_default();
        let route = pattern.routes.entry(thread_path).or_default();
        route.count += 1;
        // Use a later occurrence so the example can include blocks before activation;
        // the first occurrence often starts with threads already asleep at trace start.
        route.boundaries = boundary_path;
        pattern.count += 1;
        pattern.total_span_ns = pattern.total_span_ns.saturating_add(span_ns);
        pattern.spans.push(span_ns);
        for segment in &path {
            add_contributor(graph, &links, pattern, segment, resolved);
        }
    }
    let mut patterns: Vec<_> = patterns.into_values().collect();
    patterns.sort_by_key(|pattern| std::cmp::Reverse(pattern.total_span_ns));
    LatencyCandidates {
        patterns,
        incomplete_paths,
    }
}

fn graph_links(graph: &GraphBuilder) -> GraphLinks {
    let mut links = GraphLinks::default();
    for edge in &graph.edges {
        match edge.kind {
            EdgeKind::Continuation => {
                links.previous.insert(edge.to, edge.from);
                links.next.insert(edge.from, edge.to);
            }
            EdgeKind::Wake(_) => {}
        }
    }
    links
}

fn collapsed_thread_path(threads: impl IntoIterator<Item = (i32, u64)>) -> Vec<(i32, u64)> {
    let mut path = Vec::new();
    for thread in threads {
        if path.last() != Some(&thread) {
            path.push(thread);
        }
    }
    path
}

fn boundary_thread_path(graph: &GraphBuilder, boundaries: &[BoundaryEvidence]) -> Vec<(i32, u64)> {
    collapsed_thread_path(
        boundaries
            .iter()
            .flat_map(|evidence| match evidence {
                BoundaryEvidence::Wake { site, .. } => {
                    let site = &graph.wake_sites[*site];
                    [
                        Some((site.process_id, site.thread_id)),
                        Some((site.wakee_process_id, site.wakee_thread_id)),
                    ]
                }
                BoundaryEvidence::Block { node } => {
                    let node = &graph.nodes[*node];
                    [Some((node.process_id, node.thread_id)), None]
                }
            })
            .flatten(),
    )
}

fn add_contributor(
    graph: &GraphBuilder,
    links: &GraphLinks,
    pattern: &mut LatencyPattern,
    segment: &PathSegment,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let duration_ns = segment.duration_ns();
    if duration_ns == 0 {
        return;
    }
    let node = &graph.nodes[segment.node];
    pattern.times.add(node.kind, duration_ns);
    let stack_node = match node.kind {
        StateKind::Run => None,
        StateKind::Wait => blocking_run(graph, links, node.id),
        StateKind::Ready => None,
    };
    let stack_signature = stack_node.and_then(|id| {
        let node = &graph.nodes[id];
        let (user, frames) = preferred_stack(node);
        normalized_stack_hash(node.thread_id, node.process_id, user, frames, resolved)
    });
    let key = ContributorKey {
        kind: node.kind,
        process_id: node.process_id,
        thread_id: (node.kind != StateKind::Wait).then_some(node.thread_id),
        stack_signature,
    };
    let contributor = pattern.contributors.entry(key).or_default();
    contributor.total_ns = contributor.total_ns.saturating_add(duration_ns);
    contributor.intervals += 1;
    if node.kind == StateKind::Ready {
        let preempted_on_cpu = links
            .previous
            .get(&node.id)
            .map(|&previous| &graph.nodes[previous])
            .filter(|previous| {
                previous.kind == StateKind::Run
                    && previous.thread_id == node.thread_id
                    && previous.run_end == Some(RunEnd::Preempted)
                    && previous.end_ns == Some(node.start_ns)
                    && segment.start_ns == node.start_ns
            })
            .and_then(|previous| previous.cpu_id);
        contributor.ready_intervals.push(ReadyInterval {
            start_ns: segment.start_ns,
            end_ns: segment.end_ns,
            preempted_on_cpu,
        });
    }
    if duration_ns >= contributor.max_ns {
        contributor.max_ns = duration_ns;
        contributor.representative_node = node.id;
        contributor.stack_node = stack_node;
        contributor.wake_site = match node.kind {
            StateKind::Run => None,
            StateKind::Ready => graph.wake_site_for_ready(node.id),
            StateKind::Wait => wait_wake_site(graph, links, node.id),
        };
    }
    if node.kind == StateKind::Run
        && node.run_end == Some(RunEnd::Preempted)
        && node.end_ns == Some(segment.end_ns)
    {
        *pattern
            .preemptions_by_thread
            .entry((node.process_id, node.thread_id))
            .or_default() += 1;
        if let Some(signature) = node.stack_signature() {
            let evidence = pattern
                .preemption_stacks
                .entry((node.process_id, node.thread_id, signature))
                .or_default();
            evidence.snapshots += 1;
            evidence.representative_node = node.id;
        }
    }
}

fn blocking_run(graph: &GraphBuilder, links: &GraphLinks, wait_node: usize) -> Option<usize> {
    links.previous.get(&wait_node).copied().filter(|&node| {
        graph.nodes[node].kind == StateKind::Run
            && graph.nodes[node].thread_id == graph.nodes[wait_node].thread_id
    })
}

fn wait_wake_site(graph: &GraphBuilder, links: &GraphLinks, wait_node: usize) -> Option<usize> {
    let resumed = links.next.get(&wait_node)?;
    graph.wake_site_for_ready(*resumed)
}

fn material_states(pattern: &LatencyPattern) -> Vec<StateKind> {
    material_state_kinds(pattern.times)
}

fn material_state_kinds(times: StateTimes) -> Vec<StateKind> {
    let mut states = [StateKind::Run, StateKind::Ready, StateKind::Wait];
    states.sort_by_key(|kind| std::cmp::Reverse(times.get(*kind)));
    states
        .into_iter()
        .enumerate()
        .filter(|(index, kind)| {
            *index == 0
                || times.get(*kind).saturating_mul(100)
                    >= times
                        .total_ns()
                        .saturating_mul(MATERIAL_CONTRIBUTOR_PERCENT)
        })
        .filter(|(_, kind)| times.get(*kind) > 0)
        .map(|(_, kind)| kind)
        .collect()
}

fn material_contributors(
    pattern: &LatencyPattern,
    kind: StateKind,
) -> Vec<(&ContributorKey, &Contributor)> {
    let state_ns = pattern.times.get(kind);
    let mut contributors: Vec<_> = pattern
        .contributors
        .iter()
        .filter(|(key, _)| key.kind == kind)
        .collect();
    contributors.sort_by_key(|(key, contributor)| {
        std::cmp::Reverse((
            contributor.total_ns,
            key.process_id,
            key.thread_id.unwrap_or(0),
            key.stack_signature.unwrap_or(0),
        ))
    });
    contributors
        .into_iter()
        .enumerate()
        .filter(|(index, (_, contributor))| {
            *index == 0
                || contributor.total_ns.saturating_mul(100)
                    >= state_ns.saturating_mul(MATERIAL_CONTRIBUTOR_PERCENT)
        })
        .take(REPORTED_CONTRIBUTOR_COUNT)
        .map(|(_, contributor)| contributor)
        .collect()
}

fn ready_inputs(pattern: &LatencyPattern) -> Vec<ReadyInput> {
    pattern
        .contributors
        .iter()
        .filter(|(key, _)| key.kind == StateKind::Ready)
        .flat_map(|(key, contributor)| {
            let thread_id = key.thread_id.expect("READY contributors have a thread");
            contributor
                .ready_intervals
                .iter()
                .copied()
                .map(move |interval| ReadyInput {
                    thread_id,
                    interval,
                })
        })
        .collect()
}

fn preemption_assessment(
    pattern: &LatencyPattern,
    process_id: i32,
    thread_id: u64,
) -> PreemptionAssessment<'_> {
    let site = pattern
        .preemption_stacks
        .iter()
        .filter(|((pid, tid, _), _)| *pid == process_id && *tid == thread_id)
        .map(|(_, evidence)| evidence)
        .max_by_key(|evidence| evidence.snapshots);
    PreemptionAssessment {
        site,
        preemptions: pattern
            .preemptions_by_thread
            .get(&(process_id, thread_id))
            .copied()
            .unwrap_or(0),
    }
}

fn diagnosis_stack_nodes(pattern: &LatencyPattern) -> Vec<usize> {
    let mut nodes = Vec::new();
    for kind in material_states(pattern) {
        nodes.extend(material_contributors(pattern, kind).into_iter().filter_map(
            |(key, contributor)| {
                if key.kind == StateKind::Run {
                    let assessment = preemption_assessment(pattern, key.process_id, key.thread_id?);
                    assessment.site.map(|site| site.representative_node)
                } else {
                    contributor.stack_node
                }
            },
        ));
    }
    nodes
}

fn preferred_stack(node: &crate::graph::Node) -> (bool, &[u64]) {
    if !node.user_stack.is_empty() {
        (true, &node.user_stack)
    } else {
        (false, &node.kernel_stack)
    }
}

fn preferred_slice_stack(slice: &RunSlice) -> &[u64] {
    if !slice.user_stack.is_empty() {
        &slice.user_stack
    } else {
        &slice.kernel_stack
    }
}

fn source_location(symbol: &str) -> Option<&str> {
    let (_, location) = symbol.rsplit_once(") (")?;
    let location = location.strip_suffix(')')?;
    location
        .rsplit_once(':')
        .filter(|(_, line)| line.parse::<u32>().is_ok())
        .map(|_| location)
}

fn runtime_location(location: &str) -> bool {
    matches!(
        location
            .rsplit('/')
            .next()
            .unwrap_or(location)
            .split(':')
            .next(),
        Some("backtrace.rs" | "function.rs" | "unix.rs" | "rt.rs")
    )
}

fn compact_symbol(symbol: &str) -> String {
    let function = compact_function(symbol);
    match source_location(symbol) {
        Some(location) => format!("{function} [{location}]"),
        None => function,
    }
}

fn compact_function(symbol: &str) -> String {
    let function = symbol
        .split_once(" (in ")
        .map_or(symbol, |(function, _)| function);
    try_demangle(function)
        .map(|name| format!("{name:#}"))
        .unwrap_or_else(|_| function.replace('`', "::"))
}

fn grouping_frame(symbol: &str) -> String {
    let function = compact_function(symbol);
    let Some((_, image_and_source)) = symbol.split_once(" (in ") else {
        return function;
    };
    let Some((image, _)) = image_and_source.split_once(')') else {
        return function;
    };
    format!("{function} (in {image})")
}

fn compact_frame_indices(symbols: &[Option<&str>]) -> Vec<usize> {
    if symbols.is_empty() {
        return Vec::new();
    }
    let mut selected = vec![0];
    let source_frames: Vec<_> = symbols
        .iter()
        .enumerate()
        .filter_map(|(index, symbol)| {
            let location = source_location(symbol.as_ref()?)?;
            (!runtime_location(location)).then_some(index)
        })
        .collect();
    for index in source_frames
        .iter()
        .take(2)
        .chain(source_frames.last())
        .copied()
    {
        if selected.len() == COMPACT_FRAME_COUNT {
            break;
        }
        if !selected.contains(&index) {
            selected.push(index);
        }
    }
    if source_frames.is_empty() {
        for index in 0..symbols.len() {
            if selected.len() == COMPACT_FRAME_COUNT {
                break;
            }
            if !selected.contains(&index) {
                selected.push(index);
            }
        }
    }
    selected.sort_unstable();
    selected
}

fn print_compact_stack(
    thread_id: u64,
    process_id: i32,
    frames: &[u64],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
    indent: &str,
) {
    if frames.is_empty() {
        println!("{indent}code: <no stack captured>");
        return;
    }
    let descriptions: Vec<_> = frames
        .iter()
        .take(REPORTED_FRAME_COUNT)
        .map(|&address| {
            let request = SymbolRequest {
                thread_id,
                address,
                process_id,
            };
            resolved.get(&request).and_then(|symbol| symbol.as_deref())
        })
        .collect();
    println!("{indent}code (leaf first):");
    for index in compact_frame_indices(&descriptions) {
        match descriptions[index] {
            Some(symbol) => println!("{indent}  → {}", compact_symbol(symbol)),
            None => println!("{indent}  → {:#018x} <unresolved>", frames[index]),
        }
    }
}

fn print_latency_diagnoses(
    inventory: &Inventory,
    graph: &GraphBuilder,
    patterns: &[LatencyPattern],
    incomplete_paths: usize,
    limit: usize,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
    let wakee_stacks = route_wakee_stacks(inventory, graph, patterns, limit);
    println!("TOP LATENCY CANDIDATES");
    for (rank, index) in diagnosis_pattern_indices(patterns, limit)
        .into_iter()
        .enumerate()
    {
        if rank > 0 {
            println!();
        }
        let pattern = &patterns[index];
        let p95 = percentile(&pattern.spans, 0.95);
        let max = pattern.spans.iter().copied().max().unwrap_or(0);
        let average = pattern
            .total_span_ns
            .checked_div(pattern.count as u64)
            .unwrap_or(0);
        println!(
            "  #{:<2} {} occurrence(s) — average {}; p95 {}; worst {}; total impact {}",
            rank + 1,
            pattern.count,
            format_duration(average),
            format_duration(p95),
            format_duration(max),
            format_duration(pattern.total_span_ns),
        );
        print_thread_route(inventory, graph, pattern, &wakee_stacks, &resolved);
        let states = material_states(pattern);
        if states.is_empty() {
            println!("      No positive-duration critical-path state was reconstructed.");
            continue;
        }
        for (cause_index, kind) in states.into_iter().enumerate() {
            print_latency_state(inventory, graph, pattern, kind, cause_index, &resolved);
        }
    }
    if patterns.is_empty() {
        println!("  No reconstructable critical path is available.");
    }
    if incomplete_paths > 0 {
        println!(
            "  {incomplete_paths} episode(s) omitted: at least one wake or blocking stack was missing."
        );
    }
    println!();
}

fn representative_route(pattern: &LatencyPattern) -> Option<&ThreadRoute> {
    pattern
        .routes
        .iter()
        .max_by(|(left, a), (right, b)| a.count.cmp(&b.count).then_with(|| left.cmp(right)))
        .map(|(_, route)| route)
}

fn route_wakee_stacks<'a>(
    inventory: &'a Inventory,
    graph: &GraphBuilder,
    patterns: &[LatencyPattern],
    limit: usize,
) -> HashMap<usize, &'a RunSlice> {
    let sites: Vec<_> = diagnosis_pattern_indices(patterns, limit)
        .into_iter()
        .filter_map(|index| representative_route(&patterns[index]))
        .flat_map(|route| &route.boundaries)
        .filter_map(|boundary| match boundary {
            BoundaryEvidence::Wake { site, .. } => Some(*site),
            _ => None,
        })
        .collect();
    let mut by_thread: HashMap<u64, Vec<&RunSlice>> = sites
        .iter()
        .map(|&site| (graph.wake_sites[site].wakee_thread_id, Vec::new()))
        .collect();
    // Index only displayed receivers, including callers outside the graph.
    for slice in &inventory.run_slices {
        if let Some(slices) = by_thread.get_mut(&slice.thread_id) {
            slices.push(slice);
        }
    }
    sites
        .into_iter()
        .filter_map(|site| {
            let wake = &graph.wake_sites[site];
            let slices = &by_thread[&wake.wakee_thread_id];
            let index = slices.partition_point(|slice| slice.start_ns <= wake.at_ns);
            let slice = *slices.get(index.checked_sub(1)?)?;
            (slice.blocked && slice.end_ns <= wake.at_ns).then_some((site, slice))
        })
        .collect()
}

fn print_thread_route(
    inventory: &Inventory,
    graph: &GraphBuilder,
    pattern: &LatencyPattern,
    wakee_stacks: &HashMap<usize, &RunSlice>,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let Some(route) = representative_route(pattern) else {
        return;
    };
    if route.count == pattern.count {
        println!(
            "      thread path ({}/{} occurrences):",
            route.count, pattern.count
        );
    } else {
        println!(
            "      most common thread path ({}/{} occurrences; {} variants):",
            route.count,
            pattern.count,
            pattern.routes.len(),
        );
    }
    println!("        Stacks from one occurrence; frames shown caller → callee.");
    for line in thread_route_lines(inventory, graph, route, wakee_stacks, resolved) {
        println!("        {line}");
    }
}

fn thread_route_lines(
    inventory: &Inventory,
    graph: &GraphBuilder,
    route: &ThreadRoute,
    wakee_stacks: &HashMap<usize, &RunSlice>,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> Vec<String> {
    let Some(BoundaryEvidence::Wake {
        kind: BoundaryKind::Activation,
        site,
    }) = route.boundaries.first().copied()
    else {
        return Vec::new();
    };
    let activation = &graph.wake_sites[site];
    let caller = (activation.process_id, activation.thread_id);
    let label = |thread: (i32, u64)| {
        let role = if thread == caller {
            "caller "
        } else if thread.0 == graph.target_pid {
            "target "
        } else {
            ""
        };
        format!(
            "{role}{}",
            thread_label(inventory, graph, thread.0, thread.1)
        )
    };
    let mut output = vec![label(caller)];
    let mut current = caller;
    let mut level = 0;
    let mut steps = Vec::new();
    let mut index = 0;
    while index < route.boundaries.len() {
        let mut lines = Vec::new();
        if let BoundaryEvidence::Block { node } = route.boundaries[index] {
            let node = &graph.nodes[node];
            let actor = (node.process_id, node.thread_id);
            if actor != current {
                level = 0;
                lines.push((level, label(actor)));
                current = actor;
            }
            let terminal = index + 1 == route.boundaries.len();
            let title = if terminal {
                "BLOCK [fallback ends]"
            } else {
                "BLOCK"
            };
            let (user, frames) = preferred_stack(node);
            lines.extend(
                route_stack_lines(actor, user, frames, title, resolved)
                    .into_iter()
                    .map(|line| (level + 1, line)),
            );
            index += 1;
            if !matches!(route.boundaries.get(index),
                Some(BoundaryEvidence::Wake { kind: BoundaryKind::Wake, site })
                    if (graph.wake_sites[*site].wakee_process_id,
                        graph.wake_sites[*site].wakee_thread_id) == actor)
            {
                add_route_step(&mut steps, lines);
                continue;
            }
        }
        let BoundaryEvidence::Wake { kind, site } = route.boundaries[index] else {
            unreachable!()
        };
        let wake = &graph.wake_sites[site];
        let actor = (wake.process_id, wake.thread_id);
        let wakee = (wake.wakee_process_id, wake.wakee_thread_id);
        if actor != current {
            // The path contains this incoming wake, but no preceding wake to its source.
            level = 0;
            lines.push((level, format!("waker {}", label(actor))));
        }
        let (_, _, user, frames) = boundary_stack(graph, route.boundaries[index]);
        lines.extend(
            route_stack_lines(actor, user, frames, "at wake", resolved)
                .into_iter()
                .map(|line| (level + 1, line)),
        );
        let ending = if kind == BoundaryKind::Completion {
            " [round trip ends]"
        } else {
            ""
        };
        lines.push((level + 1, format!("└─ WAKE → {}{ending}", label(wakee))));
        level += 1;
        if let Some(slice) = wakee_stacks.get(&site) {
            lines.extend(
                route_stack_lines(
                    wakee,
                    !slice.user_stack.is_empty(),
                    preferred_slice_stack(slice),
                    "previously blocked in",
                    resolved,
                )
                .into_iter()
                .map(|line| (level + 1, line)),
            );
        } else {
            lines.push((
                level + 1,
                "previously blocked in: <stack unavailable>".to_owned(),
            ));
        }
        current = wakee;
        add_route_step(&mut steps, lines);
        index += 1;
    }
    for (lines, count) in steps {
        for (index, (level, mut line)) in lines.into_iter().enumerate() {
            if count > 1 && index == 0 {
                line.push_str(&format!(" ({count} times)"));
            }
            output.push(format!("{}{line}", "  ".repeat(level)));
        }
    }
    output
}

fn route_stack_lines(
    thread: (i32, u64),
    user: bool,
    frames: &[u64],
    title: &str,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> Vec<String> {
    let kind = if user { "" } else { " (kernel stack)" };
    if frames.is_empty() {
        return vec![format!("{title}: <stack not captured>")];
    }
    let symbols: Vec<_> = frames
        .iter()
        .map(|&address| {
            resolved
                .get(&SymbolRequest {
                    process_id: thread.0,
                    thread_id: thread.1,
                    address,
                })
                .and_then(|symbol| symbol.as_deref())
        })
        .collect();
    if !user && symbols.iter().all(Option::is_none) {
        return vec![format!(
            "{title}: <kernel stack captured; no resolved frames>"
        )];
    }
    // Keep the contiguous call chain through the outer application frame.
    // Only the older runtime/thread-start tail is shortened.
    let end = symbols
        .iter()
        .rposition(|symbol| {
            symbol.is_some_and(|symbol| {
                let function = compact_function(symbol);
                let plain = function.trim_start_matches('<');
                source_location(symbol).is_some_and(|location| !runtime_location(location))
                    && !["std::", "core::", "alloc::"]
                        .iter()
                        .any(|prefix| plain.starts_with(prefix))
            })
        })
        .map_or(frames.len(), |index| index + 1);
    let mut lines = vec![format!("{title}{kind}:")];
    if end < frames.len() {
        lines.push("  … older frames".to_owned());
    }
    for index in (0..end).rev() {
        lines.push(match symbols[index] {
            Some(symbol) => {
                let function = brief_function(symbol);
                if function.starts_with("0x") {
                    format!("  {:#018x} <unresolved>", frames[index])
                } else {
                    match source_location(symbol).filter(|location| !location.ends_with(":0")) {
                        Some(location) => format!("  {function} [{location}]"),
                        None => format!("  {function}"),
                    }
                }
            }
            None => format!("  {:#018x} <unresolved>", frames[index]),
        });
    }
    lines
}

fn add_route_step(steps: &mut Vec<(Vec<(usize, String)>, usize)>, lines: Vec<(usize, String)>) {
    if let Some((previous, count)) = steps.last_mut()
        && *previous == lines
    {
        *count += 1;
    } else {
        steps.push((lines, 1));
    }
}

fn thread_label(
    inventory: &Inventory,
    graph: &GraphBuilder,
    process_id: i32,
    thread_id: u64,
) -> String {
    let process = graph.process_name(process_id);
    match inventory
        .thread_names
        .get(&thread_id)
        .filter(|name| !name.is_empty() && name.as_str() != process)
    {
        Some(name) => format!("{process} (pid {process_id}), tid {thread_id} {name:?}"),
        None => format!("{process} (pid {process_id}), tid {thread_id}"),
    }
}

fn brief_function(symbol: &str) -> String {
    let function = compact_function(symbol);
    let function = function.split("::<").next().unwrap_or(&function);
    if let Some((receiver, method)) = function.rsplit_once(">::") {
        let receiver = receiver
            .trim_start_matches('<')
            .split_once(" as ")
            .map_or(receiver.trim_start_matches('<'), |(receiver, _)| receiver)
            .split('<')
            .next()
            .unwrap_or(receiver)
            .rsplit("::")
            .next()
            .unwrap_or(receiver);
        return format!("{receiver}::{method}");
    }
    function.rsplit("::").next().unwrap_or(function).to_owned()
}

fn print_latency_state(
    inventory: &Inventory,
    graph: &GraphBuilder,
    pattern: &LatencyPattern,
    kind: StateKind,
    cause_index: usize,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let importance = match cause_index {
        0 => "PRIMARY",
        1 => "SECONDARY",
        _ => "ADDITIONAL",
    };
    println!(
        "      {importance}: {} — {} total ({:.1}% of latency)",
        contribution_label(kind).to_uppercase(),
        format_duration(pattern.times.get(kind)),
        percent(pattern.times.get(kind), pattern.times.total_ns()),
    );
    let contributors = material_contributors(pattern, kind);
    if kind == StateKind::Ready {
        println!("        delayed target threads:");
        for (_, contributor) in &contributors {
            let node = &graph.nodes[contributor.representative_node];
            println!(
                "          {} (pid {}), tid {} — {} total READY",
                graph.process_name(node.process_id),
                node.process_id,
                node.thread_id,
                format_duration(contributor.total_ns),
            );
        }
        print_scheduling_competition(inventory, graph, pattern, resolved);
        return;
    }

    let mut missing_wait_stack_reported = false;
    for (key, contributor) in contributors {
        if kind == StateKind::Wait && key.stack_signature.is_none() {
            missing_wait_stack_reported = true;
        }
        let node = &graph.nodes[contributor.representative_node];
        match kind {
            StateKind::Run => println!(
                "        CPU thread: {} (pid {}), tid {} — {} total",
                graph.process_name(node.process_id),
                node.process_id,
                node.thread_id,
                format_duration(contributor.total_ns),
            ),
            StateKind::Wait => println!(
                "        waiting thread: {} (pid {}), tid {} — {} total",
                graph.process_name(node.process_id),
                node.process_id,
                node.thread_id,
                format_duration(contributor.total_ns),
            ),
            StateKind::Ready => unreachable!(),
        }
        if let Some(site) = contributor.wake_site {
            let waker = &graph.wake_sites[site];
            println!(
                "        resumed by {}",
                thread_label(inventory, graph, waker.process_id, waker.thread_id),
            );
        } else if kind == StateKind::Wait {
            println!("        wake source not observed");
        }
        if kind == StateKind::Run {
            let assessment = preemption_assessment(
                pattern,
                key.process_id,
                key.thread_id.expect("CPU contributors have a thread"),
            );
            if let Some(site) = assessment.site {
                print_preemption_action_stack(graph, site, &assessment, resolved);
            } else {
                print_insufficient_preemption_evidence(&assessment);
            }
        } else if let Some(stack_node) = contributor.stack_node {
            print_action_stack(graph, stack_node, resolved);
        } else if kind == StateKind::Wait {
            println!("        code: <blocking stack not captured>");
        }
    }
    if kind == StateKind::Wait {
        let missing_user_stack_ns: u64 = pattern
            .contributors
            .iter()
            .filter(|(key, _)| key.kind == StateKind::Wait && key.stack_signature.is_none())
            .map(|(_, contributor)| contributor.total_ns)
            .sum();
        if missing_user_stack_ns > 0 && !missing_wait_stack_reported {
            println!(
                "        user blocking stack unavailable for {} ({:.1}% of WAIT)",
                format_duration(missing_user_stack_ns),
                percent(missing_user_stack_ns, pattern.times.wait_ns),
            );
        }
    }
}

fn print_scheduling_competition(
    inventory: &Inventory,
    graph: &GraphBuilder,
    pattern: &LatencyPattern,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let analysis = scheduling_analysis(inventory, &ready_inputs(pattern));
    let direct = ranked_direct_threads(&analysis);
    if !direct.is_empty() {
        let direct_ns: u64 = direct.iter().map(|(_, evidence)| evidence.direct_ns).sum();
        let direct_preemptions: usize = direct
            .iter()
            .map(|(_, evidence)| evidence.direct_preemptions)
            .sum();
        if direct_ns.saturating_mul(10) >= pattern.times.ready_ns {
            println!(
                "        direct displacement: {} across {} preemption(s)",
                format_duration(direct_ns),
                direct_preemptions,
            );
            for (&thread_id, evidence) in direct.into_iter().take(REPORTED_CONTRIBUTOR_COUNT) {
                println!(
                    "          thread: {} (pid {}), tid {} — ran immediately for {} after {} target preemption(s)",
                    graph.process_name(evidence.process_id),
                    evidence.process_id,
                    thread_id,
                    format_duration(evidence.direct_ns),
                    evidence.direct_preemptions,
                );
                if let Some(site) = top_stack(&evidence.direct_stacks) {
                    print_compact_stack(
                        thread_id,
                        evidence.process_id,
                        &site.frames,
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
        "        CPU saturation explains {} of {} scheduling time (no observed CPU was idle)",
        format_duration(analysis.saturated_ready_ns),
        format_duration(pattern.times.ready_ns),
    );
    if analysis.saturated_ready_ns > 0 {
        for (process_id, _, thread_count) in material_saturated_processes(&analysis) {
            println!(
                "          competing process: {} (pid {}) — {} thread(s) ran concurrently",
                graph.process_name(process_id),
                process_id,
                thread_count,
            );
            let threads: Vec<_> = ranked_saturated_threads(&analysis)
                .into_iter()
                .filter(|(_, evidence)| evidence.process_id == process_id)
                .take(REPORTED_CONTRIBUTOR_COUNT)
                .collect();
            for (thread_id, evidence) in threads {
                println!(
                    "            tid {} — {} CPU during saturation",
                    thread_id,
                    format_duration(evidence.saturated_cpu_ns),
                );
            }
            if let Some((_, site)) = top_saturated_site_for_process(&analysis, process_id) {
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
                    &site.frames,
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
            "        not explained by CPU saturation: {} had at least one idle observed CPU",
            format_duration(unexplained_ns),
        );
    }
}

fn ranked_direct_threads(analysis: &SchedulingAnalysis) -> Vec<(&u64, &SchedulingThread)> {
    let mut threads: Vec<_> = analysis
        .threads
        .iter()
        .filter(|(_, evidence)| evidence.direct_ns > 0)
        .collect();
    threads.sort_by_key(|(_, evidence)| {
        std::cmp::Reverse((evidence.direct_ns, evidence.direct_preemptions))
    });
    threads
}

fn ranked_saturated_threads(analysis: &SchedulingAnalysis) -> Vec<(&u64, &SchedulingThread)> {
    let mut threads: Vec<_> = analysis
        .threads
        .iter()
        .filter(|(_, evidence)| evidence.saturated_cpu_ns > 0)
        .collect();
    threads.sort_by_key(|(_, evidence)| std::cmp::Reverse(evidence.saturated_cpu_ns));
    threads
}

fn material_saturated_processes(analysis: &SchedulingAnalysis) -> Vec<(i32, u64, usize)> {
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
    processes.sort_by_key(|(_, cpu_ns, _)| std::cmp::Reverse(*cpu_ns));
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

fn top_stack(stacks: &HashMap<u64, CompetitorStack>) -> Option<&CompetitorStack> {
    stacks.values().max_by_key(|site| site.snapshots)
}

fn top_saturated_site_for_process(
    analysis: &SchedulingAnalysis,
    process_id: i32,
) -> Option<(&(i32, u64), &CompetitorStack)> {
    analysis
        .saturated_sites
        .iter()
        .filter(|((pid, _), _)| *pid == process_id)
        .max_by_key(|(_, site)| site.snapshots)
}

fn scheduling_analysis(inventory: &Inventory, ready_inputs: &[ReadyInput]) -> SchedulingAnalysis {
    let mut inputs = ready_inputs.to_vec();
    inputs.sort_by_key(|input| input.interval.start_ns);
    let idle_intervals = inventory.complete_idle_intervals();
    let idle_ranges = merge_intervals(
        idle_intervals
            .iter()
            .map(|interval| (interval.start_ns, interval.end_ns))
            .collect(),
    );
    let saturated_windows = if inventory.idle_events == 0 {
        Vec::new()
    } else {
        inputs
            .iter()
            .flat_map(|input| {
                subtract_intervals(input.interval.start_ns, input.interval.end_ns, &idle_ranges)
            })
            .collect::<Vec<_>>()
    };
    let occupancy_windows = merge_intervals(saturated_windows.clone());
    let mut analysis = SchedulingAnalysis {
        idle_events_seen: inventory.idle_events > 0,
        saturated_ready_ns: interval_duration(&saturated_windows),
        ..SchedulingAnalysis::default()
    };

    let slices_by_start: HashMap<_, _> = inventory
        .run_slices
        .iter()
        .enumerate()
        .map(|(index, slice)| ((slice.cpu_id, slice.start_ns), index))
        .collect();
    let mut direct_stack_slices = HashSet::new();
    for input in &inputs {
        let interval = input.interval;
        let Some(cpu_id) = interval.preempted_on_cpu else {
            continue;
        };
        let Some(slice_index) = slices_by_start.get(&(cpu_id, interval.start_ns)).copied() else {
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

    for slice in &inventory.run_slices {
        if slice.end_ns <= slice.start_ns {
            continue;
        }
        let saturated_ns: u64 = interval_overlaps(&occupancy_windows, slice.start_ns, slice.end_ns)
            .iter()
            .map(|(start, end)| end.saturating_sub(*start))
            .sum();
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
            add_saturated_stack_site(&mut analysis.saturated_sites, slice, process_id);
        }
    }
    analysis
}

fn endpoint_in_intervals(intervals: &[(u64, u64)], timestamp_ns: u64) -> bool {
    intervals
        .iter()
        .any(|&(start_ns, end_ns)| timestamp_ns > start_ns && timestamp_ns <= end_ns)
}

fn add_stack_site(stacks: &mut HashMap<u64, CompetitorStack>, slice: &RunSlice) {
    let frames = preferred_slice_stack(slice);
    let Some(signature) = short_stack_signature(frames, 2) else {
        return;
    };
    let site = stacks.entry(signature).or_default();
    site.snapshots += 1;
    site.thread_id = slice.thread_id;
    site.thread_ids.insert(slice.thread_id);
    if site.frames.is_empty() {
        site.frames.extend(frames.iter().take(REPORTED_FRAME_COUNT));
    }
}

fn add_saturated_stack_site(
    stacks: &mut HashMap<(i32, u64), CompetitorStack>,
    slice: &RunSlice,
    process_id: i32,
) {
    let frames = preferred_slice_stack(slice);
    let Some(signature) = short_stack_signature(frames, 2) else {
        return;
    };
    let site = stacks.entry((process_id, signature)).or_default();
    site.snapshots += 1;
    site.thread_id = slice.thread_id;
    site.thread_ids.insert(slice.thread_id);
    if site.frames.is_empty() {
        site.frames.extend(frames.iter().take(REPORTED_FRAME_COUNT));
    }
}

fn interval_overlaps(intervals: &[(u64, u64)], start_ns: u64, end_ns: u64) -> Vec<(u64, u64)> {
    intervals
        .iter()
        .filter_map(|&(interval_start, interval_end)| {
            let start = start_ns.max(interval_start);
            let end = end_ns.min(interval_end);
            (end > start).then_some((start, end))
        })
        .collect()
}

fn merge_intervals(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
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

fn subtract_intervals(start_ns: u64, end_ns: u64, excluded: &[(u64, u64)]) -> Vec<(u64, u64)> {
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

fn interval_duration(intervals: &[(u64, u64)]) -> u64 {
    intervals
        .iter()
        .map(|(start, end)| end.saturating_sub(*start))
        .sum()
}

fn print_action_stack(
    graph: &GraphBuilder,
    stack_node: usize,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let node = &graph.nodes[stack_node];
    let (user, frames) = preferred_stack(node);
    if !user
        && !frames.iter().take(REPORTED_FRAME_COUNT).any(|&address| {
            resolved
                .get(&SymbolRequest {
                    thread_id: node.thread_id,
                    address,
                    process_id: node.process_id,
                })
                .and_then(|symbol| symbol.as_deref())
                .is_some()
        })
    {
        println!("          code not localized: captured kernel stack has no resolved frame");
        return;
    }
    print_compact_stack(
        node.thread_id,
        node.process_id,
        frames,
        resolved,
        "          ",
    );
}

fn print_preemption_action_stack(
    graph: &GraphBuilder,
    evidence: &PreemptionEvidence,
    assessment: &PreemptionAssessment<'_>,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let node = &graph.nodes[evidence.representative_node];
    if evidence.snapshots > 1 {
        println!(
            "        repeated preemption site ({}/{} samples; point evidence only):",
            evidence.snapshots, assessment.preemptions,
        );
    } else {
        println!("        preemption site (1 sample; low confidence, point evidence only):");
    }
    print_compact_stack(
        node.thread_id,
        node.process_id,
        preferred_stack(node).1,
        resolved,
        "          ",
    );
}

fn print_insufficient_preemption_evidence(assessment: &PreemptionAssessment<'_>) {
    if assessment.preemptions == 0 {
        println!("        code not localized: no preemption stack was observed");
        return;
    }
    println!(
        "        code not localized: no stack was captured at {} observed preemption(s)",
        assessment.preemptions,
    );
}

fn percent(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 * 100.0 / total as f64
    }
}

fn contribution_label(kind: StateKind) -> &'static str {
    match kind {
        StateKind::Run => "CPU",
        StateKind::Ready => "scheduling",
        StateKind::Wait => "wait",
    }
}

fn percentile(values: &[u64], quantile: f64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let index = ((sorted.len() - 1) as f64 * quantile).ceil() as usize;
    sorted[index.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{AST_PREEMPTION, Event, MACH_BLOCK, MACH_MKRUNNABLE, MACH_SCHED};
    use crate::graph::{GraphBuilder, WakeSite};
    use crate::inventory::{CpuInterval, RunSlice, ThreadInfo};
    use crate::reader::EventConsumer;

    fn event(timestamp_ns: u64, thread_id: u64, debug_id: u32, arg1: u64) -> Event {
        Event {
            timestamp_ns,
            args: [arg1, 0, 0, 0],
            thread_id,
            debug_id,
            cpu_id: 0,
            process_id: 0,
            process_name: String::new(),
            thread_name: String::new(),
        }
    }

    fn switch(timestamp_ns: u64, outgoing: u64, incoming: u64, reason: u64) -> Event {
        let mut event = event(timestamp_ns, outgoing, MACH_SCHED, reason);
        event.args[1] = incoming;
        event
    }

    #[test]
    fn sparse_preemption_site_is_kept_process_consistent() {
        let mut pattern = LatencyPattern::default();
        pattern.preemption_stacks.insert(
            (10, 100, 1),
            PreemptionEvidence {
                snapshots: 2,
                representative_node: 10,
            },
        );
        pattern.preemption_stacks.insert(
            (20, 200, 2),
            PreemptionEvidence {
                snapshots: 50,
                representative_node: 20,
            },
        );
        pattern.preemptions_by_thread.insert((10, 100), 2);
        pattern.preemptions_by_thread.insert((20, 200), 50);

        let sparse = preemption_assessment(&pattern, 10, 100);
        assert_eq!(sparse.site.unwrap().representative_node, 10);
        assert_eq!(sparse.preemptions, 2);
    }

    #[test]
    fn path_identity_includes_source_process() {
        let boundary = BoundarySignature {
            kind: BoundaryKind::Activation,
            process_id: 20,
            peer_process_id: 1,
            stack: 7,
        };
        let left = PathKey {
            source_process_id: 20,
            returns_to_source: true,
            boundaries: vec![boundary],
        };
        let right = PathKey {
            source_process_id: 21,
            ..left.clone()
        };
        assert_ne!(left, right);
    }

    #[test]
    fn path_identity_includes_completion_mode() {
        let round_trip = PathKey {
            source_process_id: 20,
            returns_to_source: true,
            boundaries: Vec::new(),
        };
        let fallback = PathKey {
            returns_to_source: false,
            ..round_trip.clone()
        };
        assert_ne!(round_trip, fallback);
    }

    #[test]
    fn wake_identity_uses_code_stack_instead_of_worker_thread() {
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &HashMap::new());
        graph.wake_sites = vec![
            WakeSite {
                at_ns: 0,
                thread_id: 10,
                process_id: 1,
                wakee_thread_id: 20,
                wakee_process_id: 2,
                kernel_stack: Vec::new(),
                user_stack: vec![1, 2, 3],
            },
            WakeSite {
                at_ns: 0,
                thread_id: 11,
                process_id: 1,
                wakee_thread_id: 20,
                wakee_process_id: 2,
                kernel_stack: Vec::new(),
                user_stack: vec![1, 2, 3],
            },
        ];
        let first = BoundaryEvidence::Wake {
            kind: BoundaryKind::Wake,
            site: 0,
        };
        let second = BoundaryEvidence::Wake {
            kind: BoundaryKind::Wake,
            site: 1,
        };
        let resolved = HashMap::new();
        assert_eq!(
            boundary_signature(&graph, first, &resolved),
            boundary_signature(&graph, second, &resolved),
        );

        graph.wake_sites[1].user_stack[1] = 9;
        assert_ne!(
            boundary_signature(&graph, first, &resolved),
            boundary_signature(&graph, second, &resolved),
        );

        graph.wake_sites[1].user_stack.clear();
        graph.wake_sites[1].kernel_stack = vec![1, 2, 3];
        assert_ne!(
            boundary_signature(&graph, first, &resolved),
            boundary_signature(&graph, second, &resolved),
        );
        assert!(boundary_signature(&graph, second, &resolved).is_some());
    }

    #[test]
    fn receiving_stack_is_the_preceding_block_even_outside_the_target_graph() {
        let mut inventory = Inventory::default();
        // The last thread is an external caller; none needs a graph state node.
        for (thread_id, start_ns, end_ns, blocked, frame) in [
            (10, 10, 20, true, 1),
            (99, 21, 24, true, 9),
            (10, 30, 40, false, 2),
            (10, 50, 60, true, 3),
        ] {
            inventory.run_slices.push(RunSlice {
                thread_id,
                cpu_id: 0,
                start_ns,
                end_ns,
                blocked,
                preempted: !blocked,
                kernel_stack: Vec::new(),
                user_stack: vec![frame],
            });
        }
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &HashMap::new());
        graph.wake_sites = [(5, 10), (25, 10), (45, 10), (55, 10), (65, 10), (65, 99)]
            .into_iter()
            .map(|(at_ns, wakee_thread_id)| WakeSite {
                at_ns,
                thread_id: 50,
                process_id: 5,
                wakee_thread_id,
                wakee_process_id: if wakee_thread_id == 99 { 9 } else { 1 },
                kernel_stack: Vec::new(),
                user_stack: vec![50],
            })
            .collect();
        let route = ThreadRoute {
            count: 1,
            boundaries: (0..graph.wake_sites.len())
                .map(|site| BoundaryEvidence::Wake {
                    kind: if site == 0 {
                        BoundaryKind::Activation
                    } else {
                        BoundaryKind::Wake
                    },
                    site,
                })
                .collect(),
        };
        let patterns = [LatencyPattern {
            count: 1,
            total_span_ns: 1,
            routes: HashMap::from([(vec![], route)]),
            ..LatencyPattern::default()
        }];
        let matched = route_wakee_stacks(&inventory, &graph, &patterns, 1);
        assert_eq!(matched.len(), 3);
        assert_eq!(matched[&1].user_stack, [1]);
        assert_eq!(matched[&4].user_stack, [3]);
        assert_eq!(matched[&5].user_stack, [9]);
        // No earlier run, last run preempted, and currently running: all unavailable.
        for site in [0, 2, 3] {
            assert!(!matched.contains_key(&site));
        }
    }

    #[test]
    fn wake_tree_keeps_sender_and_receiver_stacks_under_their_own_threads() {
        let mut graph = GraphBuilder::new(1, "app".to_owned(), &HashMap::new());
        graph.wake_sites.push(WakeSite {
            at_ns: 30,
            thread_id: 99,
            process_id: 9,
            wakee_thread_id: 10,
            wakee_process_id: 1,
            kernel_stack: Vec::new(),
            user_stack: vec![1, 2, 3],
        });
        let slice = RunSlice {
            thread_id: 10,
            cpu_id: 0,
            start_ns: 10,
            end_ns: 20,
            blocked: true,
            preempted: false,
            kernel_stack: Vec::new(),
            user_stack: vec![4, 5],
        };
        let symbols: Vec<_> = [
            (9, 99, 1, "system_send"),
            (9, 99, 2, "transport_send"),
            (9, 99, 3, "app::request (in app) (app.rs:10)"),
            (1, 10, 4, "system_receive"),
            (1, 10, 5, "app::receive (in app) (app.rs:20)"),
        ]
        .into_iter()
        .map(|(process_id, thread_id, address, symbol)| {
            (
                SymbolRequest {
                    process_id,
                    thread_id,
                    address,
                },
                Some(symbol.to_owned()),
            )
        })
        .collect();
        let resolved = symbols
            .iter()
            .map(|(request, symbol)| (*request, symbol))
            .collect();
        let route = ThreadRoute {
            count: 1,
            boundaries: vec![BoundaryEvidence::Wake {
                kind: BoundaryKind::Activation,
                site: 0,
            }],
        };
        let output = thread_route_lines(
            &Inventory::default(),
            &graph,
            &route,
            &HashMap::from([(0, &slice)]),
            &resolved,
        );
        let text = output.join("\n");
        let wake = text.find("└─ WAKE → target app (pid 1), tid 10").unwrap();
        assert!(text.find("request [app.rs:10]").unwrap() < text.find("transport_send").unwrap());
        assert!(text.find("transport_send").unwrap() < text.find("system_send").unwrap());
        assert!(text.find("system_send").unwrap() < wake);
        assert!(text.find("previously blocked in:").unwrap() > wake);
        assert!(text.find("receive [app.rs:20]").unwrap() > wake);
        assert!(text.find("system_receive").unwrap() > text.find("receive [app.rs:20]").unwrap());
        assert_eq!(output.iter().filter(|line| line.contains("└─")).count(), 1);
    }

    #[test]
    fn grouping_frame_ignores_instruction_and_source_location() {
        assert_eq!(
            grouping_frame("crate::work (in app) (work.rs:10)"),
            grouping_frame("crate::work (in app) (work.rs:40)"),
        );
        assert_ne!(
            grouping_frame("crate::work (in app) (work.rs:10)"),
            grouping_frame("crate::other (in app) (work.rs:10)"),
        );
    }

    #[test]
    fn thread_path_keeps_dependency_order_and_collapses_adjacent_states() {
        assert_eq!(
            collapsed_thread_path([(1, 10), (1, 10), (1, 11), (2, 20), (1, 10)]),
            [(1, 10), (1, 11), (2, 20), (1, 10)],
        );
    }

    #[test]
    fn thread_path_comes_from_observed_wake_transitions() {
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &HashMap::new());
        graph.wake_sites = vec![
            WakeSite {
                at_ns: 0,
                thread_id: 30,
                process_id: 3,
                wakee_thread_id: 10,
                wakee_process_id: 1,
                kernel_stack: Vec::new(),
                user_stack: vec![1],
            },
            WakeSite {
                at_ns: 0,
                thread_id: 10,
                process_id: 1,
                wakee_thread_id: 20,
                wakee_process_id: 2,
                kernel_stack: Vec::new(),
                user_stack: vec![2],
            },
            WakeSite {
                at_ns: 0,
                thread_id: 20,
                process_id: 2,
                wakee_thread_id: 10,
                wakee_process_id: 1,
                kernel_stack: Vec::new(),
                user_stack: vec![3],
            },
            WakeSite {
                at_ns: 0,
                thread_id: 10,
                process_id: 1,
                wakee_thread_id: 30,
                wakee_process_id: 3,
                kernel_stack: Vec::new(),
                user_stack: vec![4],
            },
        ];
        let boundaries = [
            BoundaryEvidence::Wake {
                kind: BoundaryKind::Activation,
                site: 0,
            },
            BoundaryEvidence::Wake {
                kind: BoundaryKind::Wake,
                site: 1,
            },
            BoundaryEvidence::Wake {
                kind: BoundaryKind::Wake,
                site: 2,
            },
            BoundaryEvidence::Wake {
                kind: BoundaryKind::Completion,
                site: 3,
            },
        ];

        assert_eq!(
            boundary_thread_path(&graph, &boundaries),
            [(3, 30), (1, 10), (2, 20), (1, 10), (3, 30)],
        );
    }

    #[test]
    fn involuntary_preemption_does_not_fragment_path_grouping() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "client".to_owned(),
                },
            ),
            (
                30,
                ThreadInfo {
                    process_id: 3,
                    process_name: "other".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(11, 20, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(12, 20, 10, 0)).unwrap();
        graph.event(event(20, 10, MACH_MKRUNNABLE, 20)).unwrap();
        graph.event(event(20, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(21, 10, 20, 0)).unwrap();

        graph.event(event(30, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(31, 20, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(32, 20, 10, 0)).unwrap();
        graph.event(switch(35, 10, 30, AST_PREEMPTION)).unwrap();
        graph.event(switch(37, 30, 10, 0)).unwrap();
        graph.event(event(40, 10, MACH_MKRUNNABLE, 20)).unwrap();

        for site in &mut graph.wake_sites {
            site.user_stack = vec![0xaaaa, 0xbbbb];
        }
        let patterns = latency_patterns(
            &graph,
            graph.confident_round_trips().map(|trip| {
                (
                    graph.critical_path(trip),
                    trip.client_process_id,
                    true,
                    trip.activation_wake_site,
                    Some(trip.completion_wake_site),
                )
            }),
            &HashMap::new(),
        );
        assert_eq!(graph.round_trips.len(), 2);
        assert_eq!(patterns.patterns.len(), 1);
        assert_eq!(patterns.patterns[0].count, 2);
        assert!(patterns.patterns[0].times.ready_ns > 0);
    }

    #[test]
    fn different_blocking_stacks_form_different_path_groups() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                11,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

        graph.event(switch(10, 20, 10, 0)).unwrap();
        graph.event(event(15, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(16, 10, 20, 0)).unwrap();
        graph.event(switch(20, 20, 11, 0)).unwrap();
        graph.event(event(25, 11, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(26, 11, 20, 0)).unwrap();

        let run_10 = graph
            .nodes
            .iter()
            .position(|node| node.thread_id == 10 && node.kind == StateKind::Run)
            .unwrap();
        let run_11 = graph
            .nodes
            .iter()
            .position(|node| node.thread_id == 11 && node.kind == StateKind::Run)
            .unwrap();
        graph.nodes[run_10].user_stack = vec![1, 2, 3, 4];
        graph.nodes[run_11].user_stack = vec![5, 6, 7, 8];
        graph.wake_sites.push(WakeSite {
            at_ns: 0,
            thread_id: 30,
            process_id: 3,
            wakee_thread_id: 10,
            wakee_process_id: 1,
            kernel_stack: Vec::new(),
            user_stack: vec![9, 10],
        });

        let wait_10 = graph
            .nodes
            .iter()
            .position(|node| node.thread_id == 10 && node.kind == StateKind::Wait)
            .unwrap();
        let wait_11 = graph
            .nodes
            .iter()
            .position(|node| node.thread_id == 11 && node.kind == StateKind::Wait)
            .unwrap();
        let patterns = latency_patterns(
            &graph,
            [
                (
                    vec![
                        PathSegment {
                            node: run_10,
                            start_ns: 10,
                            end_ns: 16,
                        },
                        PathSegment {
                            node: wait_10,
                            start_ns: 16,
                            end_ns: 116,
                        },
                    ],
                    30,
                    false,
                    0,
                    None,
                ),
                (
                    vec![
                        PathSegment {
                            node: run_11,
                            start_ns: 20,
                            end_ns: 26,
                        },
                        PathSegment {
                            node: wait_11,
                            start_ns: 26,
                            end_ns: 126,
                        },
                    ],
                    30,
                    false,
                    0,
                    None,
                ),
            ],
            &HashMap::new(),
        );

        assert_eq!(patterns.patterns.len(), 2);
        assert!(patterns.patterns.iter().all(|pattern| pattern.count == 1));
    }

    #[test]
    fn diagnosis_selection_keeps_cumulative_p95_and_max_outliers() {
        let patterns = vec![
            LatencyPattern {
                total_span_ns: 1_000,
                spans: vec![10; 100],
                ..LatencyPattern::default()
            },
            LatencyPattern {
                total_span_ns: 400,
                spans: vec![20; 20],
                ..LatencyPattern::default()
            },
            LatencyPattern {
                total_span_ns: 199,
                spans: [vec![1; 99], vec![100]].concat(),
                ..LatencyPattern::default()
            },
        ];

        assert_eq!(diagnosis_pattern_indices(&patterns, 3), [0, 1, 2]);
    }

    #[test]
    fn diagnosis_selection_deduplicates_metrics_before_filling_by_impact() {
        let patterns = vec![
            LatencyPattern {
                total_span_ns: 100,
                spans: vec![100],
                ..LatencyPattern::default()
            },
            LatencyPattern {
                total_span_ns: 90,
                spans: vec![90],
                ..LatencyPattern::default()
            },
        ];

        assert_eq!(diagnosis_pattern_indices(&patterns, 2), [0, 1]);
    }

    #[test]
    fn compact_stack_keeps_operation_library_and_application_frames() {
        let frames = [
            Some("libsystem_kernel.dylib`semaphore_wait_trap"),
            Some("std::thread::park (in app) (thread.rs:121)"),
            Some("std::sync::mpmc::recv (in app) (zero.rs:252)"),
            Some("std::backtrace (in app) (backtrace.rs:172)"),
            Some("app::handle_request (in app) (app.rs:42)"),
        ];

        assert_eq!(compact_frame_indices(&frames), [0, 1, 2, 4]);
    }

    #[test]
    fn route_actions_use_short_type_and_method_names() {
        assert_eq!(
            brief_function("std::io::Write::write_fmt::<perfscan_lab::transport::Stream>"),
            "write_fmt"
        );
        assert_eq!(
            brief_function(
                "std::io::append_to_string::<<Reader as BufRead>::read_line::{closure#0}>"
            ),
            "append_to_string"
        );
        assert_eq!(
            brief_function("<perfscan_lab::transport::Stream as std::io::Write>::write_all"),
            "Stream::write_all"
        );
        assert_eq!(
            brief_function("<std::fs::File>::sync_all"),
            "File::sync_all"
        );
        assert_eq!(
            brief_function("<std::sync::mpmc::SyncSender<perfscan_lab::Job>>::send"),
            "SyncSender::send"
        );
        assert_eq!(
            brief_function("perfscan_lab::lab_file_sync"),
            "lab_file_sync"
        );
    }

    #[test]
    fn cpu_sites_ignore_deeper_caller_frames() {
        assert_eq!(
            short_stack_signature(&[10, 20, 30], 2),
            short_stack_signature(&[10, 20, 99], 2)
        );
        assert_ne!(
            short_stack_signature(&[10, 20, 30], 2),
            short_stack_signature(&[10, 21, 30], 2)
        );
    }

    #[test]
    fn cpu_usage_details_require_one_percent_of_one_core() {
        assert!(!sustained_target_cpu_usage(9_999, 1_000_000));
        assert!(sustained_target_cpu_usage(10_000, 1_000_000));
    }

    #[test]
    fn cpu_code_site_requires_repeated_observation() {
        let mut thread = CpuThreadWork::default();
        thread.sites.insert(
            1,
            CpuSite {
                observations: 1,
                frames: vec![1, 2],
            },
        );
        assert!(strongest_repeated_site(&thread).is_none());

        thread.sites.get_mut(&1).unwrap().observations = 2;
        assert_eq!(strongest_repeated_site(&thread).unwrap().observations, 2);
    }

    #[test]
    fn ready_diagnosis_finds_the_direct_preemptor_and_cpu_competition() {
        let mut inventory = Inventory::default();
        inventory.threads.insert(
            20,
            ThreadInfo {
                process_id: 2,
                process_name: "pressure".to_owned(),
            },
        );
        inventory.run_slices.push(RunSlice {
            thread_id: 20,
            cpu_id: 3,
            start_ns: 100,
            end_ns: 150,
            preempted: true,
            blocked: false,
            kernel_stack: Vec::new(),
            user_stack: vec![0xaaaa, 0xbbbb],
        });
        inventory.run_slices.push(RunSlice {
            thread_id: 20,
            cpu_id: 3,
            start_ns: 160,
            end_ns: 170,
            preempted: true,
            blocked: false,
            kernel_stack: Vec::new(),
            user_stack: vec![0xcccc, 0xdddd],
        });
        let inputs = [ReadyInput {
            thread_id: 10,
            interval: ReadyInterval {
                start_ns: 100,
                end_ns: 180,
                preempted_on_cpu: Some(3),
            },
        }];

        inventory.idle_events = 2;
        inventory.idle_intervals.push(CpuInterval {
            cpu_id: 3,
            start_ns: 130,
            end_ns: 160,
        });
        let analysis = scheduling_analysis(&inventory, &inputs);
        let pressure = &analysis.threads[&20];
        assert_eq!(pressure.process_id, 2);
        assert_eq!(pressure.direct_ns, 50);
        assert_eq!(pressure.direct_preemptions, 1);
        assert_eq!(pressure.saturated_cpu_ns, 40);
        assert_eq!(analysis.saturated_ready_ns, 50);
        let site = top_saturated_site_for_process(&analysis, 2).unwrap().1;
        assert_eq!(site.snapshots, 1);
        assert_eq!(site.frames, [0xcccc, 0xdddd]);
        assert_eq!(site.thread_ids, HashSet::from([20]));
    }

    #[test]
    fn reports_secondary_material_state() {
        let pattern = LatencyPattern {
            times: StateTimes {
                run_ns: 550,
                ready_ns: 50,
                wait_ns: 400,
            },
            ..LatencyPattern::default()
        };

        assert_eq!(material_states(&pattern), [StateKind::Run, StateKind::Wait]);
    }

    #[test]
    fn material_cpu_contributors_keep_distinct_threads() {
        let mut pattern = LatencyPattern {
            times: StateTimes {
                run_ns: 10_000,
                ..StateTimes::default()
            },
            ..LatencyPattern::default()
        };
        for (thread_id, total_ns) in [(100, 7_000), (200, 2_500), (300, 500)] {
            pattern.contributors.insert(
                ContributorKey {
                    kind: StateKind::Run,
                    process_id: 10,
                    thread_id: Some(thread_id),
                    stack_signature: None,
                },
                Contributor {
                    total_ns,
                    ..Contributor::default()
                },
            );
        }

        let contributors = material_contributors(&pattern, StateKind::Run);
        assert_eq!(contributors.len(), 2);
        assert_eq!(contributors[0].0.thread_id, Some(100));
        assert_eq!(contributors[1].0.thread_id, Some(200));
    }
}
