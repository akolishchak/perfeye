use std::collections::{HashMap, HashSet};

use rustc_demangle::try_demangle;

use crate::event::WakeReason;
use crate::graph::{EdgeKind, GraphBuilder, PathSegment, RunEnd, StateKind, format_duration};
use crate::inventory::{Inventory, ProcessSummary, RunSlice};
use crate::reader::SymbolRequest;

const REPORTED_FRAME_COUNT: usize = 8;
const REPORTED_CONTRIBUTOR_COUNT: usize = 3;
const MATERIAL_CONTRIBUTOR_PERCENT: u64 = 20;
const MIN_TARGET_CPU_CORE_PERCENT: u64 = 1;
const COMPACT_FRAME_COUNT: usize = 4;

const BOLD: &str = "1";
const DIM: &str = "2";
const THREAD: &str = "36";
const CPU: &str = "32";
const READY: &str = "33";
const WAIT: &str = "35";
const WARNING: &str = "1;33";

// Styling is confined to rendering; redirected reports stay plain by default.
fn color(text: impl std::fmt::Display, style: &str) -> String {
    use std::io::IsTerminal;
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let enabled = ENABLED.get_or_init(|| {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
        let force = std::env::var_os("CLICOLOR_FORCE")
            .is_some_and(|value| !value.is_empty() && value != "0");
        !no_color
            && std::env::var_os("TERM").is_none_or(|value| value != "dumb")
            && (std::io::stdout().is_terminal() || force)
    });
    if *enabled {
        format!("\x1b[{style}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn state_color(kind: StateKind) -> &'static str {
    match kind {
        StateKind::Run => CPU,
        StateKind::Ready => READY,
        StateKind::Wait => WAIT,
    }
}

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
    kernel: bool,
    has_code: bool,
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
    wake_reason: Option<WakeReason>,
    mixed_wake_reasons: bool,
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
    kernel: bool,
}

#[derive(Default)]
struct PreemptionEvidence {
    snapshots: usize,
    representative_node: usize,
    has_code: bool,
}

#[derive(Default)]
struct LatencyPattern {
    count: usize,
    total_span_ns: u64,
    spans: Vec<u64>,
    routes: HashMap<Vec<(i32, u64)>, ThreadRoute>,
    visits: Vec<LatencyWork>,
    /// Long paths retain their full grouping key, but aggregate displayed work
    /// by thread so repeated handoffs do not bury the dominant contributor.
    summary_threads: Vec<(i32, u64)>,
}

#[derive(Default)]
struct LatencyWork {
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
    println!("{}", color("Top processes by reconstructed CPU work", BOLD));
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
        "{} {} (pid {}) — {} trace",
        color("PERFSCAN", BOLD),
        graph.target_name,
        graph.target_pid,
        format_duration(inventory.duration_ns())
    );
    if graph.ambiguous_root_count() > 0 {
        println!(
            "{} {} ambiguous episode path(s) excluded",
            color("WARNING:", WARNING),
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
            "{} capture anomalies: loss {}, timestamp regressions {}, CPU continuity {}, dispatch {}, stack errors {}",
            color("WARNING:", WARNING),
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

fn ranked_cpu_threads(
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

fn strongest_repeated_site(thread: &CpuThreadWork) -> Option<&CpuSite> {
    thread
        .sites
        .values()
        .filter(|site| site.observations >= 2 && site.has_code)
        .max_by(|a, b| {
            a.observations
                .cmp(&b.observations)
                .then_with(|| b.frames.cmp(&a.frames))
        })
}

fn sustained_target_cpu_usage(cpu_ns: u64, trace_ns: u64) -> bool {
    trace_ns > 0
        && cpu_ns.saturating_mul(100) >= trace_ns.saturating_mul(MIN_TARGET_CPU_CORE_PERCENT)
}

fn cpu_usage_candidates(
    runs: &[&crate::graph::Node],
    trace_ns: u64,
    limit: usize,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> (u64, Vec<CpuThreadWork>) {
    let threads = ranked_cpu_threads(runs, resolved);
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
    let (_, cpu_candidates) =
        cpu_usage_candidates(&runs, inventory.duration_ns(), limit, &resolved);
    let mut requests: Vec<_> = cpu_candidates
        .into_iter()
        .flat_map(|thread| {
            // Resolve candidate sites before testing repetition: two different
            // instruction addresses may name the same function.
            thread
                .sites
                .into_values()
                .flat_map(|site| site.frames)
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
    for index in diagnosis_pattern_indices(patterns, limit) {
        let group = &patterns[index];
        for visit in expanded_visits(group, graph.target_pid) {
            let pattern = &group.visits[visit];
            for stack_node in diagnosis_stack_nodes(pattern) {
                let node = &graph.nodes[stack_node];
                for &address in preferred_stack(node).1 {
                    requests.push(SymbolRequest {
                        thread_id: node.thread_id,
                        address,
                        process_id: node.process_id,
                    });
                }
            }
            if material_states(pattern).contains(&StateKind::Wait) {
                for (_, contributor) in material_contributors(pattern, StateKind::Wait) {
                    if let Some(site) = contributor.wake_site {
                        let site = &graph.wake_sites[site];
                        if !site.has_waker {
                            requests.extend(
                                site.kernel_stack.iter().take(REPORTED_FRAME_COUNT).map(
                                    |&address| SymbolRequest {
                                        thread_id: site.thread_id,
                                        process_id: site.process_id,
                                        address,
                                    },
                                ),
                            );
                        }
                    }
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
                            append_site_requests(
                                evidence.process_id,
                                competing_thread,
                                site,
                                requests,
                            );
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
    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
    let (total_cpu_ns, candidates) = cpu_usage_candidates(runs, trace_ns, limit, &resolved);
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
    for (rank, thread) in candidates.iter().enumerate() {
        println!(
            "  {} {} — {} total CPU",
            color(format_args!("#{:<2}", rank + 1), BOLD),
            color(
                format_args!(
                    "{} (pid {}), tid {}",
                    graph.process_name(thread.process_id),
                    thread.process_id,
                    thread.thread_id
                ),
                THREAD,
            ),
            color(format_duration(thread.cpu_ns), CPU),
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
            && let Some(site) = graph.thread_wake_site_for_ready(node.id)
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
        let summarize = key
            .boundaries
            .iter()
            .filter(|boundary| {
                matches!(boundary.kind, BoundaryKind::Activation | BoundaryKind::Wake)
            })
            .count()
            > 32;
        let pattern = patterns.entry(key).or_default();
        let route = pattern.routes.entry(thread_path).or_default();
        route.count += 1;
        route.boundaries = boundary_path;
        pattern.count += 1;
        pattern.total_span_ns = pattern.total_span_ns.saturating_add(span_ns);
        pattern.spans.push(span_ns);
        let mut visit = 0;
        // Wake positions align across grouped paths; positions that resume the same
        // thread remain empty because that work stays in the preceding visit.
        let mut wake_index = 0;
        let mut previous_thread = None;
        for segment in &path {
            let node = &graph.nodes[segment.node];
            if summarize {
                let thread = (node.process_id, node.thread_id);
                let index = pattern
                    .summary_threads
                    .iter()
                    .position(|&t| t == thread)
                    .unwrap_or_else(|| {
                        pattern.summary_threads.push(thread);
                        pattern.visits.push(LatencyWork::default());
                        pattern.visits.len() - 1
                    });
                add_contributor(graph, &links, &mut pattern.visits[index], segment, resolved);
                continue;
            }
            if node.kind == StateKind::Ready
                && graph
                    .thread_wake_site_for_ready(node.id)
                    .is_some_and(|site| site != activation)
            {
                wake_index += 1;
            }
            if previous_thread != Some(node.thread_id) {
                visit = wake_index;
            }
            previous_thread = Some(node.thread_id);
            if pattern.visits.len() <= wake_index {
                pattern
                    .visits
                    .resize_with(wake_index + 1, LatencyWork::default);
            }
            add_contributor(graph, &links, &mut pattern.visits[visit], segment, resolved);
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
    pattern: &mut LatencyWork,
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
    if contributor.intervals == 0 {
        contributor.wake_reason = node.wake_reason;
    } else if contributor.wake_reason != node.wake_reason {
        contributor.mixed_wake_reasons = true;
    }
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
        let (user, frames) = preferred_stack(node);
        if let Some(signature) =
            normalized_stack_hash(node.thread_id, node.process_id, user, frames, resolved)
        {
            let evidence = pattern
                .preemption_stacks
                .entry((node.process_id, node.thread_id, signature))
                .or_default();
            evidence.snapshots += 1;
            evidence.representative_node = node.id;
            evidence.has_code =
                has_resolved_frame(node.thread_id, node.process_id, frames, resolved);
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

fn material_states(pattern: &LatencyWork) -> Vec<StateKind> {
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
    pattern: &LatencyWork,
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

fn ready_inputs(pattern: &LatencyWork) -> Vec<ReadyInput> {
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
    pattern: &LatencyWork,
    process_id: i32,
    thread_id: u64,
) -> PreemptionAssessment<'_> {
    let site = pattern
        .preemption_stacks
        .iter()
        .filter(|((pid, tid, _), evidence)| {
            *pid == process_id && *tid == thread_id && evidence.has_code
        })
        .map(|(_, evidence)| evidence)
        .max_by_key(|evidence| {
            (
                evidence.snapshots,
                std::cmp::Reverse(evidence.representative_node),
            )
        });
    PreemptionAssessment {
        site,
        preemptions: pattern
            .preemptions_by_thread
            .get(&(process_id, thread_id))
            .copied()
            .unwrap_or(0),
    }
}

fn diagnosis_stack_nodes(pattern: &LatencyWork) -> Vec<usize> {
    let mut nodes = Vec::new();
    for kind in material_states(pattern) {
        if kind == StateKind::Run {
            // Symbolize all candidate sites before choosing the strongest.
            nodes.extend(
                pattern
                    .preemption_stacks
                    .values()
                    .map(|site| site.representative_node),
            );
        } else {
            nodes.extend(
                material_contributors(pattern, kind)
                    .into_iter()
                    .filter_map(|(_, contributor)| contributor.stack_node),
            );
        }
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
    let function = color(compact_function(symbol), BOLD);
    match source_location(symbol) {
        Some(location) => format!("{function} {}", color(format_args!("[{location}]"), DIM)),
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

fn compact_frame_indices(symbols: &[Option<&str>], kernel: bool) -> Vec<usize> {
    let visible: Vec<_> = symbols
        .iter()
        .enumerate()
        .filter_map(|(index, symbol)| (symbol != &Some("")).then_some(index))
        .collect();
    if visible.is_empty() {
        return Vec::new();
    }
    let mut selected = vec![visible[0]];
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
        // Kernel waits need deeper callers beyond scheduler entry points.
        // Source-less user stacks keep their original leaf-first selection.
        for &index in &visible {
            if kernel && index >= 2 && index + 2 < symbols.len() {
                continue;
            }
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
    kernel: bool,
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
    println!("{indent}{}", color("code (leaf first):", DIM));
    for index in compact_frame_indices(&descriptions, kernel) {
        match descriptions[index] {
            Some(symbol) => println!("{indent}  → {}", compact_symbol(symbol)),
            None => println!(
                "{indent}  → {}",
                color(format_args!("{:#018x} <unresolved>", frames[index]), DIM)
            ),
        }
    }
}

fn expanded_visits(pattern: &LatencyPattern, target_pid: i32) -> Vec<usize> {
    let largest = pattern
        .visits
        .iter()
        .enumerate()
        .max_by_key(|(_, work)| work.times.total_ns())
        .map(|(index, _)| index);
    pattern
        .visits
        .iter()
        .enumerate()
        .filter(|(index, work)| {
            work.times.total_ns() > 0
                && (Some(*index) == largest
                    || pattern
                        .summary_threads
                        .get(*index)
                        .is_some_and(|thread| thread.0 == target_pid)
                    || work.times.total_ns().saturating_mul(100)
                        >= pattern
                            .total_span_ns
                            .saturating_mul(MATERIAL_CONTRIBUTOR_PERCENT))
        })
        .map(|(index, _)| index)
        .collect()
}

fn representative_route(pattern: &LatencyPattern) -> Option<&ThreadRoute> {
    pattern
        .routes
        .iter()
        .max_by(|(left, a), (right, b)| a.count.cmp(&b.count).then_with(|| left.cmp(right)))
        .map(|(_, route)| route)
}

fn visit_summary(work: &LatencyWork, count: usize, total_ns: u64) -> String {
    let parts: Vec<_> = [StateKind::Run, StateKind::Ready, StateKind::Wait]
        .into_iter()
        .filter(|kind| work.times.get(*kind) > 0)
        .map(|kind| {
            color(
                format_args!(
                    "{} {}",
                    if kind == StateKind::Run {
                        "CPU"
                    } else {
                        kind.label()
                    },
                    format_duration(work.times.get(kind) / count.max(1) as u64)
                ),
                state_color(kind),
            )
        })
        .collect();
    format!(
        "{} — {:.1}% of latency",
        parts.join(" + "),
        percent(work.times.total_ns(), total_ns)
    )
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
    println!("{}", color("TOP LATENCY CANDIDATES", BOLD));
    for (rank, index) in diagnosis_pattern_indices(patterns, limit)
        .into_iter()
        .enumerate()
    {
        if rank > 0 {
            println!();
        }
        let pattern = &patterns[index];
        println!(
            "  {} {} occurrence(s) — average {}; p95 {}; worst {}; total impact {}",
            color(format_args!("#{:<2}", rank + 1), BOLD),
            pattern.count,
            color(
                format_duration(pattern.total_span_ns / pattern.count.max(1) as u64),
                BOLD
            ),
            format_duration(percentile(&pattern.spans, 0.95)),
            format_duration(pattern.spans.iter().copied().max().unwrap_or(0)),
            format_duration(pattern.total_span_ns),
        );
        let Some(route) = representative_route(pattern) else {
            continue;
        };
        if !pattern.summary_threads.is_empty() {
            if let Some(BoundaryEvidence::Wake { site, .. }) = route.boundaries.first() {
                let source = &graph.wake_sites[*site];
                let mode = if route.boundaries.iter().any(|boundary| {
                    matches!(
                        boundary,
                        BoundaryEvidence::Wake {
                            kind: BoundaryKind::Completion,
                            ..
                        }
                    )
                }) {
                    "round trip"
                } else {
                    "fallback activity burst"
                };
                println!(
                    "      {mode}; caller {}",
                    thread_label(inventory, graph, source.process_id, source.thread_id)
                );
            }
            println!(
                "      Long path: repeated visits are summed by thread; times are averages per occurrence."
            );
            let mut ranked = expanded_visits(pattern, graph.target_pid);
            ranked.sort_by_key(|&i| std::cmp::Reverse(pattern.visits[i].times.total_ns()));
            for index in ranked {
                let thread = pattern.summary_threads[index];
                let work = &pattern.visits[index];
                println!(
                    "      {}{} — {}",
                    if thread.0 == graph.target_pid {
                        "target "
                    } else {
                        ""
                    },
                    color(thread_label(inventory, graph, thread.0, thread.1), THREAD),
                    visit_summary(work, pattern.count, pattern.total_span_ns)
                );
                print_visit_evidence(inventory, graph, work, thread, pattern.count, &resolved);
            }
            continue;
        }
        println!(
            "      {}",
            color("Step contributions are averages per occurrence.", DIM)
        );
        if route.count != pattern.count {
            println!(
                "      Thread IDs illustrate the most common route ({}/{} occurrences); times cover the whole group.",
                route.count, pattern.count
            );
        }
        let wakes: Vec<_> = route
            .boundaries
            .iter()
            .filter_map(|boundary| match boundary {
                BoundaryEvidence::Wake { kind, site } => Some((*kind, &graph.wake_sites[*site])),
                _ => None,
            })
            .collect();
        let Some((_, activation)) = wakes.first() else {
            continue;
        };
        let caller = (activation.process_id, activation.thread_id);
        let label = |thread: (i32, u64)| {
            let role = if thread == caller {
                "caller "
            } else if thread.0 == graph.target_pid {
                "target "
            } else {
                ""
            };
            color(
                format_args!(
                    "{role}{}",
                    thread_label(inventory, graph, thread.0, thread.1)
                ),
                THREAD,
            )
        };
        println!("      {}", label(caller));
        let expanded = expanded_visits(pattern, graph.target_pid);
        let mut current = caller;
        for (visit, (kind, wake)) in wakes.iter().enumerate() {
            let sender = (wake.process_id, wake.thread_id);
            let receiver = (wake.wakee_process_id, wake.wakee_thread_id);
            // Wakes whose selected history stays on the same thread belong to its
            // current visit. Their sources are shown with the WAIT evidence.
            if *kind != BoundaryKind::Completion
                && pattern
                    .visits
                    .get(visit)
                    .is_none_or(|work| work.times.total_ns() == 0)
            {
                continue;
            }
            if sender != current {
                println!(
                    "        wake from {} (its earlier work is outside this path)",
                    label(sender)
                );
            }
            if *kind == BoundaryKind::Completion {
                println!(
                    "      {} {} — completion",
                    color("→", THREAD),
                    label(receiver)
                );
                break;
            }
            let Some(work) = pattern.visits.get(visit) else {
                continue;
            };
            println!(
                "      {} {} — {}",
                color("→", THREAD),
                label(receiver),
                visit_summary(work, pattern.count, pattern.total_span_ns)
            );
            if expanded.contains(&visit) {
                print_visit_evidence(inventory, graph, work, receiver, pattern.count, &resolved);
            }
            current = receiver;
        }
        if !wakes
            .iter()
            .any(|(kind, _)| *kind == BoundaryKind::Completion)
        {
            println!("        fallback ends when the target blocks");
        }
    }
    if patterns.is_empty() {
        println!("  No reconstructable critical path is available.");
    }
    if incomplete_paths > 0 {
        println!(
            "  {}",
            color(
                format_args!(
                    "{incomplete_paths} episode(s) omitted: at least one wake or blocking stack was missing."
                ),
                WARNING
            )
        );
    }
    println!();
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

fn print_visit_evidence(
    inventory: &Inventory,
    graph: &GraphBuilder,
    work: &LatencyWork,
    displayed_thread: (i32, u64),
    count: usize,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    for kind in material_states(work) {
        if kind == StateKind::Ready {
            print_scheduling_competition(inventory, graph, work, count, resolved);
            continue;
        }
        for (key, contributor) in material_contributors(work, kind) {
            let node = &graph.nodes[contributor.representative_node];
            if (node.process_id, node.thread_id) != displayed_thread {
                println!(
                    "        evidence from {}",
                    color(
                        thread_label(inventory, graph, node.process_id, node.thread_id),
                        THREAD
                    )
                );
            }
            if kind == StateKind::Run {
                let assessment = preemption_assessment(
                    work,
                    key.process_id,
                    key.thread_id.expect("CPU contributors have a thread"),
                );
                if let Some(site) = assessment.site {
                    print_preemption_action_stack(graph, site, &assessment, resolved);
                } else {
                    print_insufficient_preemption_evidence(&assessment);
                }
            } else {
                println!(
                    "        {} at this site: {} per occurrence",
                    color("WAIT", WAIT),
                    color(
                        format_duration(contributor.total_ns / count.max(1) as u64),
                        WAIT
                    )
                );
                if let Some(stack) = contributor.stack_node {
                    print_action_stack(graph, stack, resolved);
                } else {
                    println!("          blocking stack not captured");
                }
                let reason = wait_resume_reason(contributor);
                if let Some(reason) = reason {
                    println!("          {reason}");
                }
                if let Some(site) = contributor.wake_site {
                    let waker = &graph.wake_sites[site];
                    if !waker.has_waker {
                        if !waker.kernel_stack.is_empty() {
                            println!(
                                "          wake stack for the longest observed wait (no waking thread):"
                            );
                            print_compact_stack(
                                waker.thread_id,
                                waker.process_id,
                                &waker.kernel_stack,
                                true,
                                resolved,
                                "            ",
                            );
                        } else if reason.is_none() {
                            println!("          wake observed; causal source unavailable");
                        }
                    } else if reason.is_none() {
                        println!(
                            "          woken by {}",
                            color(
                                thread_label(inventory, graph, waker.process_id, waker.thread_id),
                                THREAD
                            )
                        );
                    }
                } else if reason.is_none() {
                    println!("          wake source not observed");
                }
            }
        }
    }
}

fn wait_resume_reason(contributor: &Contributor) -> Option<&'static str> {
    if contributor.mixed_wake_reasons {
        return Some("wake reason varies across these waits");
    }
    match contributor.wake_reason? {
        WakeReason::TimedOut => Some("resumed when timeout expired"),
        WakeReason::Interrupted => Some("wait interrupted"),
        WakeReason::Restart => Some("resumed to restart the operation"),
        WakeReason::ConditionRecheck => Some("woken to recheck the wait condition"),
        WakeReason::ThreadExit => Some("woken by thread exit"),
        WakeReason::InterruptContext => Some("wake ran in interrupt context"),
        WakeReason::Other(_) => Some("resumed for another scheduler-reported reason"),
        WakeReason::Awakened => None,
    }
}

fn print_scheduling_competition(
    inventory: &Inventory,
    graph: &GraphBuilder,
    pattern: &LatencyWork,
    count: usize,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let average = |ns| format_duration(ns / count.max(1) as u64);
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
                        &site.frames,
                        site.kernel,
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
        for (process_id, _, thread_count) in material_saturated_processes(&analysis) {
            println!(
                "          competing process: {} — {} thread(s) ran concurrently",
                color(
                    format_args!("{} (pid {})", graph.process_name(process_id), process_id),
                    THREAD
                ),
                thread_count,
            );
            let threads: Vec<_> = ranked_saturated_threads(&analysis)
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
                    site.kernel,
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

fn ranked_direct_threads(analysis: &SchedulingAnalysis) -> Vec<(&u64, &SchedulingThread)> {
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

fn ranked_saturated_threads(analysis: &SchedulingAnalysis) -> Vec<(&u64, &SchedulingThread)> {
    let mut threads: Vec<_> = analysis
        .threads
        .iter()
        .filter(|(_, evidence)| evidence.saturated_cpu_ns > 0)
        .collect();
    threads.sort_by_key(|(tid, evidence)| (std::cmp::Reverse(evidence.saturated_cpu_ns), **tid));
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

fn top_stack(stacks: &HashMap<u64, CompetitorStack>) -> Option<&CompetitorStack> {
    stacks.values().max_by(|a, b| {
        a.snapshots
            .cmp(&b.snapshots)
            .then_with(|| b.frames.cmp(&a.frames))
    })
}

fn top_saturated_site_for_process(
    analysis: &SchedulingAnalysis,
    process_id: i32,
) -> Option<(&(i32, u64), &CompetitorStack)> {
    analysis
        .saturated_sites
        .iter()
        .filter(|((pid, _), _)| *pid == process_id)
        .max_by_key(|(key, site)| (site.snapshots, std::cmp::Reverse(**key)))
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
        site.kernel = slice.user_stack.is_empty();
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
        site.kernel = slice.user_stack.is_empty();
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

fn has_resolved_frame(
    thread_id: u64,
    process_id: i32,
    frames: &[u64],
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> bool {
    frames.iter().take(REPORTED_FRAME_COUNT).any(|&address| {
        resolved
            .get(&SymbolRequest {
                thread_id,
                process_id,
                address,
            })
            .and_then(|symbol| symbol.as_deref())
            .is_some_and(|symbol| !symbol.is_empty())
    })
}

fn print_action_stack(
    graph: &GraphBuilder,
    stack_node: usize,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let node = &graph.nodes[stack_node];
    let (user, frames) = preferred_stack(node);
    if !user && !has_resolved_frame(node.thread_id, node.process_id, frames, resolved) {
        println!("          code not localized: captured kernel stack has no resolved frame");
        return;
    }
    print_compact_stack(
        node.thread_id,
        node.process_id,
        frames,
        !user,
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
            "        {} ({}/{} samples; point evidence only):",
            color("CPU preemption stack", CPU),
            evidence.snapshots,
            assessment.preemptions,
        );
    } else {
        println!(
            "        {} (1 sample; point evidence only):",
            color("CPU preemption stack", CPU)
        );
    }
    print_compact_stack(
        node.thread_id,
        node.process_id,
        preferred_stack(node).1,
        node.user_stack.is_empty(),
        resolved,
        "          ",
    );
}

fn print_insufficient_preemption_evidence(assessment: &PreemptionAssessment<'_>) {
    if assessment.preemptions == 0 {
        println!("        CPU code not localized: no preemption stack was observed");
        return;
    }
    println!(
        "        CPU code not localized: no resolved stack at {} observed preemption(s)",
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
    use crate::event::test_events::{event, wake};
    use crate::event::{Event, EventConsumer, EventKind};
    use crate::graph::{GraphBuilder, WakeSite};
    use crate::inventory::{CpuInterval, RunSlice, ThreadInfo};

    fn switch(timestamp_ns: u64, outgoing: u64, incoming: u64, reason: RunEnd) -> Event {
        event(
            timestamp_ns,
            outgoing,
            EventKind::Switch {
                incoming,
                reason,
                handoff: false,
            },
        )
    }

    #[test]
    fn equal_cpu_competitors_have_stable_order() {
        for ids in [[30, 10, 20], [20, 10, 30]] {
            let mut analysis = SchedulingAnalysis::default();
            for tid in ids {
                analysis.threads.insert(
                    tid,
                    SchedulingThread {
                        process_id: 1,
                        direct_ns: 100,
                        direct_preemptions: 1,
                        saturated_cpu_ns: 100,
                        ..SchedulingThread::default()
                    },
                );
            }
            for ranked in [
                ranked_direct_threads(&analysis),
                ranked_saturated_threads(&analysis),
            ] {
                assert_eq!(
                    ranked.iter().map(|(tid, _)| **tid).collect::<Vec<_>>(),
                    [10, 20, 30]
                );
            }
        }
        let mut thread = CpuThreadWork::default();
        thread.sites.insert(
            9,
            CpuSite {
                observations: 2,
                frames: vec![0x9999],
                kernel: false,
                has_code: true,
            },
        );
        thread.sites.insert(
            1,
            CpuSite {
                observations: 2,
                frames: vec![0x1111],
                kernel: false,
                has_code: true,
            },
        );
        assert_eq!(strongest_repeated_site(&thread).unwrap().frames, [0x1111]);
    }

    #[test]
    fn sparse_preemption_site_is_kept_process_consistent() {
        let mut pattern = LatencyWork::default();
        pattern.preemption_stacks.insert(
            (10, 100, 1),
            PreemptionEvidence {
                snapshots: 2,
                representative_node: 10,
                has_code: true,
            },
        );
        pattern.preemption_stacks.insert(
            (20, 200, 2),
            PreemptionEvidence {
                snapshots: 50,
                representative_node: 20,
                has_code: true,
            },
        );
        pattern.preemptions_by_thread.insert((10, 100), 2);
        pattern.preemptions_by_thread.insert((20, 200), 50);
        pattern.preemption_stacks.insert(
            (10, 100, 3),
            PreemptionEvidence {
                snapshots: 10,
                representative_node: 30,
                has_code: false,
            },
        );
        pattern.preemptions_by_thread.insert((10, 100), 12);

        let sparse = preemption_assessment(&pattern, 10, 100);
        assert_eq!(sparse.site.unwrap().representative_node, 10);
        assert_eq!(sparse.preemptions, 12);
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
                thread_id: 10,
                process_id: 1,
                has_waker: true,
                wakee_thread_id: 20,
                wakee_process_id: 2,
                kernel_stack: Vec::new(),
                user_stack: vec![1, 2, 3],
                user_stack_timing: None,
            },
            WakeSite {
                thread_id: 11,
                process_id: 1,
                has_waker: true,
                wakee_thread_id: 20,
                wakee_process_id: 2,
                kernel_stack: Vec::new(),
                user_stack: vec![1, 2, 3],
                user_stack_timing: None,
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
                thread_id: 30,
                process_id: 3,
                has_waker: true,
                wakee_thread_id: 10,
                wakee_process_id: 1,
                kernel_stack: Vec::new(),
                user_stack: vec![1],
                user_stack_timing: None,
            },
            WakeSite {
                thread_id: 10,
                process_id: 1,
                wakee_thread_id: 20,
                wakee_process_id: 2,
                kernel_stack: Vec::new(),
                user_stack: vec![2],
                has_waker: true,
                user_stack_timing: None,
            },
            WakeSite {
                thread_id: 20,
                process_id: 2,
                has_waker: true,
                wakee_thread_id: 10,
                wakee_process_id: 1,
                kernel_stack: Vec::new(),
                user_stack: vec![3],
                user_stack_timing: None,
            },
            WakeSite {
                thread_id: 10,
                process_id: 1,
                wakee_thread_id: 30,
                has_waker: true,
                wakee_process_id: 3,
                kernel_stack: Vec::new(),
                user_stack: vec![4],
                user_stack_timing: None,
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

        graph.event(wake(10, 20, 10)).unwrap();
        graph.event(event(11, 20, EventKind::Block)).unwrap();
        graph
            .event(switch(12, 20, 10, RunEnd::RunnableOther))
            .unwrap();
        graph.event(wake(20, 10, 20)).unwrap();
        graph.event(event(20, 10, EventKind::Block)).unwrap();
        graph
            .event(switch(21, 10, 20, RunEnd::RunnableOther))
            .unwrap();

        graph.event(wake(30, 20, 10)).unwrap();
        graph.event(event(31, 20, EventKind::Block)).unwrap();
        graph
            .event(switch(32, 20, 10, RunEnd::RunnableOther))
            .unwrap();
        graph.event(switch(35, 10, 30, RunEnd::Preempted)).unwrap();
        graph
            .event(switch(37, 30, 10, RunEnd::RunnableOther))
            .unwrap();
        graph.event(wake(40, 10, 20)).unwrap();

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
        assert!(
            patterns.patterns[0]
                .visits
                .iter()
                .any(|work| work.times.ready_ns > 0)
        );
    }

    #[test]
    fn long_path_sums_repeated_thread_visits_without_changing_latency() {
        let threads = [(10, 1), (11, 1), (20, 2)]
            .into_iter()
            .map(|(tid, pid)| {
                (
                    tid,
                    ThreadInfo {
                        process_id: pid,
                        process_name: format!("p{pid}"),
                    },
                )
            })
            .collect();
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        graph.event(wake(1, 20, 10)).unwrap();
        graph.event(switch(2, 20, 10, RunEnd::Blocked)).unwrap();
        let mut current = 10;
        for index in 1..=40 {
            let next = if current == 10 { 11 } else { 10 };
            let at = index * 5;
            graph.event(wake(at, current, next)).unwrap();
            graph
                .event(switch(at + 1, current, next, RunEnd::Blocked))
                .unwrap();
            current = next;
        }
        graph.event(wake(205, current, 20)).unwrap();
        for site in &mut graph.wake_sites {
            site.user_stack = vec![1];
        }
        for node in &mut graph.nodes {
            node.user_stack = vec![2];
        }
        let result = latency_candidates(&graph, &HashMap::new());
        assert_eq!(result.incomplete_paths, 0);
        assert_eq!(result.patterns.len(), 1);
        let pattern = &result.patterns[0];
        assert_eq!(pattern.count, 1);
        assert_eq!(pattern.total_span_ns, 204);
        assert_eq!(pattern.summary_threads, [(1, 10), (1, 11)]);
        assert_eq!(pattern.visits.len(), 2);
        assert_eq!(
            pattern
                .visits
                .iter()
                .map(|v| v.times.total_ns())
                .sum::<u64>(),
            204
        );
        assert!(representative_route(pattern).unwrap().boundaries.len() > 40);
        assert_eq!(expanded_visits(pattern, -1).len(), 2);
    }

    #[test]
    fn summarized_path_always_expands_the_target() {
        let pattern = LatencyPattern {
            total_span_ns: 101,
            summary_threads: vec![(2, 20), (1, 10)],
            visits: vec![
                LatencyWork {
                    times: StateTimes {
                        run_ns: 100,
                        ..StateTimes::default()
                    },
                    ..LatencyWork::default()
                },
                LatencyWork {
                    times: StateTimes {
                        run_ns: 1,
                        ..StateTimes::default()
                    },
                    ..LatencyWork::default()
                },
            ],
            ..LatencyPattern::default()
        };

        assert_eq!(expanded_visits(&pattern, 1), [0, 1]);
    }

    #[test]
    fn visit_contributions_split_returns_and_aggregate_across_pool_workers() {
        let threads = [(10, 1), (20, 2), (30, 3), (31, 3)]
            .into_iter()
            .map(|(tid, pid)| {
                (
                    tid,
                    ThreadInfo {
                        process_id: pid,
                        process_name: format!("p{pid}"),
                    },
                )
            })
            .collect();
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);
        for (offset, worker) in [(0, 30), (100, 31)] {
            for e in [
                wake(offset + 10, 20, 10),
                event(offset + 11, 20, EventKind::Block),
                switch(offset + 12, 20, 10, RunEnd::RunnableOther),
                wake(offset + 15, 10, worker),
                event(offset + 16, 10, EventKind::Block),
                switch(offset + 17, 10, worker, RunEnd::RunnableOther),
                switch(offset + 20, worker, 99, RunEnd::Preempted),
                switch(offset + 22, 99, worker, RunEnd::RunnableOther),
                wake(offset + 27, worker, 10),
                switch(offset + 28, worker, 10, RunEnd::Preempted),
                wake(offset + 33, 10, 20),
                event(offset + 34, 10, EventKind::Block),
                switch(offset + 35, 10, 20, RunEnd::RunnableOther),
            ] {
                graph.event(e).unwrap();
            }
        }
        graph.finalize();
        for node in &mut graph.nodes {
            node.user_stack = vec![node.start_ns % 100];
        }
        for wake in &mut graph.wake_sites {
            wake.user_stack = vec![1];
        }
        let result = latency_candidates(&graph, &HashMap::new());
        assert_eq!(result.patterns.len(), 1);
        let group = &result.patterns[0];
        assert_eq!(group.count, 2);
        assert_eq!(group.routes.len(), 2);
        assert_eq!(group.visits.len(), 3);
        let totals: Vec<_> = group
            .visits
            .iter()
            .map(|work| work.times.total_ns())
            .collect();
        assert_eq!(totals, [10, 24, 12]);
        assert_eq!(totals.iter().sum::<u64>(), group.total_span_ns);
        assert_eq!(group.visits[0].times.run_ns, 6); // before handoff
        assert_eq!(group.visits[2].times.run_ns, 10); // same target after return
        assert_eq!(group.visits[1].times.run_ns, 16);
        assert_eq!(group.visits[1].times.ready_ns, 8); // preemption stays in this visit
        assert_eq!(
            group.visits[1]
                .preemptions_by_thread
                .values()
                .sum::<usize>(),
            2
        );
        // The later switch-out occurred after the return wake, outside the clipped path.
        assert!(
            group.visits[1]
                .preemption_stacks
                .values()
                .all(|site| graph.nodes[site.representative_node].start_ns % 100 == 17)
        );
        assert!(
            visit_summary(&group.visits[1], group.count, group.total_span_ns).starts_with(
                &format!(
                    "{} + {}",
                    color("CPU 8 ns", CPU),
                    color("READY 4 ns", READY)
                )
            )
        );
    }

    #[test]
    fn repeated_wakes_keep_one_visit_when_the_critical_path_stays_on_the_waiter() {
        let threads = [(10, 1), (20, 2), (70, 7)]
            .into_iter()
            .map(|(tid, pid)| {
                (
                    tid,
                    ThreadInfo {
                        process_id: pid,
                        process_name: format!("p{pid}"),
                    },
                )
            })
            .collect();
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);
        for e in [
            wake(10, 20, 10),
            event(11, 20, EventKind::Block),
            switch(12, 20, 10, RunEnd::RunnableOther),
            event(15, 10, EventKind::Block),
            switch(16, 10, 99, RunEnd::RunnableOther),
            wake(21, 70, 10),
            switch(22, 99, 10, RunEnd::RunnableOther),
            event(25, 10, EventKind::Block),
            switch(26, 10, 99, RunEnd::RunnableOther),
            wake(31, 70, 10),
            switch(32, 99, 10, RunEnd::RunnableOther),
            wake(35, 10, 20),
            event(36, 10, EventKind::Block),
            switch(37, 10, 20, RunEnd::RunnableOther),
        ] {
            graph.event(e).unwrap();
        }
        graph.finalize();
        for node in &mut graph.nodes {
            node.user_stack = vec![2];
        }
        for wake in &mut graph.wake_sites {
            wake.user_stack = vec![1];
        }
        let result = latency_candidates(&graph, &HashMap::new());
        let group = &result.patterns[0];
        assert_eq!(group.total_span_ns, 25);
        assert_eq!(group.visits[0].times.run_ns, 11);
        assert_eq!(group.visits[0].times.ready_ns, 4);
        assert_eq!(group.visits[0].times.wait_ns, 10);
        assert!(
            group.visits[1..]
                .iter()
                .all(|work| work.times.total_ns() == 0)
        );
        let waits = material_contributors(&group.visits[0], StateKind::Wait);
        assert_eq!(waits[0].1.total_ns, 10);
        assert_eq!(
            graph.wake_sites[waits[0].1.wake_site.unwrap()].thread_id,
            70
        );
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

        graph
            .event(switch(10, 20, 10, RunEnd::RunnableOther))
            .unwrap();
        graph.event(event(15, 10, EventKind::Block)).unwrap();
        graph
            .event(switch(16, 10, 20, RunEnd::RunnableOther))
            .unwrap();
        graph
            .event(switch(20, 20, 11, RunEnd::RunnableOther))
            .unwrap();
        graph.event(event(25, 11, EventKind::Block)).unwrap();
        graph
            .event(switch(26, 11, 20, RunEnd::RunnableOther))
            .unwrap();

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
            thread_id: 30,
            process_id: 3,
            has_waker: true,
            wakee_thread_id: 10,
            wakee_process_id: 1,
            kernel_stack: Vec::new(),
            user_stack: vec![9, 10],
            user_stack_timing: None,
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

        for kernel in [false, true] {
            assert_eq!(compact_frame_indices(&frames, kernel), [0, 1, 2, 4]);
        }
    }

    #[test]
    fn only_kernel_stacks_without_source_lines_skip_to_deeper_callers() {
        let frames = [
            "__schedule",
            "schedule",
            "io_schedule",
            "bit_wait_io",
            "__wait_on_bit",
            "out_of_line_wait_on_bit",
            "__wait_on_buffer",
            "jbd2_journal_commit_transaction",
        ]
        .map(Some);
        assert_eq!(compact_frame_indices(&frames, true), [0, 1, 6, 7]);
        assert_eq!(compact_frame_indices(&frames, false), [0, 1, 2, 3]);
        for kernel in [false, true] {
            assert!(compact_frame_indices(&[], kernel).is_empty());
            for count in 1..=4 {
                assert_eq!(
                    compact_frame_indices(&frames[..count], kernel),
                    (0..count).collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn platform_hidden_capture_frames_are_not_printed() {
        let frames = [
            Some(""),
            Some(""),
            Some("ntoskrnl.exe!KiRetireDpcList"),
            Some("ntoskrnl.exe!KiIdleLoop"),
        ];
        assert_eq!(compact_frame_indices(&frames, true), [2, 3]);
    }

    #[test]
    fn interrupt_stacks_are_requested_without_changing_episode_groups_or_routes() {
        let threads = [(10, 1), (20, 2), (30, 3)]
            .into_iter()
            .map(|(tid, pid)| {
                (
                    tid,
                    ThreadInfo {
                        process_id: pid,
                        process_name: "test".into(),
                    },
                )
            })
            .collect();
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        let mut inventory = Inventory::default();
        for (base, context) in [(0, 20), (100, 30)] {
            for event in [
                wake(base + 10, 20, 10),
                switch(base + 12, 20, 10, RunEnd::Blocked),
                switch(base + 20, 10, context, RunEnd::Blocked),
                event(
                    base + 60,
                    context,
                    EventKind::Wake {
                        wakee: 10,
                        waker: None,
                        reason: Some(WakeReason::InterruptContext),
                    },
                ),
                switch(base + 62, context, 10, RunEnd::Blocked),
                wake(base + 70, 10, 20),
                switch(base + 72, 10, 20, RunEnd::Blocked),
            ] {
                inventory.event(event.clone()).unwrap();
                if let Some(target) = graph.event(event).unwrap() {
                    graph.stack(
                        &[target],
                        crate::event::StackKind::User,
                        vec![1000],
                        crate::event::StackTiming::AtEvent,
                    );
                    graph.stack(
                        &[target],
                        crate::event::StackKind::Kernel,
                        vec![base + 2000],
                        crate::event::StackTiming::AtEvent,
                    );
                }
            }
        }
        let candidates = latency_candidates(&graph, &HashMap::new());
        assert_eq!(candidates.patterns.len(), 1);
        let group = &candidates.patterns[0];
        assert_eq!(group.count, 2);
        assert_eq!(group.spans, [60, 60]);
        assert_eq!(group.visits.len(), 1);
        assert_eq!(group.visits[0].times.wait_ns, 80);
        assert_eq!(group.routes.len(), 1);
        assert!(group.routes.contains_key(&vec![(2, 20), (1, 10), (2, 20)]));
        let requests = reported_stack_requests(&inventory, &graph, 3, &[], &[]);
        // Equal-duration representative is the last wait, interrupted context 30.
        assert!(requests.contains(&SymbolRequest {
            thread_id: 30,
            process_id: 3,
            address: 2100
        }));
        assert!(!requests.contains(&SymbolRequest {
            thread_id: 30,
            process_id: 3,
            address: 1000
        }));
        let waits = material_contributors(&group.visits[0], StateKind::Wait);
        assert_eq!(
            wait_resume_reason(waits[0].1),
            Some("wake ran in interrupt context")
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
    fn cpu_sites_resolve_before_ranking_and_skip_unresolved_sites() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".into(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "caller".into(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        let mut inventory = Inventory::default();
        for event in [
            wake(10, 20, 10),
            switch(12, 20, 10, RunEnd::Blocked),
            switch(20, 10, 20, RunEnd::Preempted),
            switch(22, 20, 10, RunEnd::Blocked),
            switch(30, 10, 20, RunEnd::Preempted),
            switch(32, 20, 10, RunEnd::Blocked),
            switch(33, 10, 20, RunEnd::Preempted),
            switch(34, 20, 10, RunEnd::Blocked),
            switch(35, 10, 20, RunEnd::Preempted),
            switch(36, 20, 10, RunEnd::Blocked),
            switch(37, 10, 20, RunEnd::Preempted),
            switch(38, 20, 10, RunEnd::Blocked),
            wake(40, 10, 20),
            switch(42, 10, 20, RunEnd::Blocked),
        ] {
            inventory.event(event.clone()).unwrap();
            graph.event(event).unwrap();
        }
        for (index, node) in graph
            .nodes
            .iter_mut()
            .filter(|node| node.run_end == Some(RunEnd::Preempted))
            .enumerate()
        {
            node.user_stack = if index < 2 {
                vec![100 + index as u64, 200]
            } else {
                vec![999]
            };
        }
        for site in &mut graph.wake_sites {
            site.user_stack = vec![300];
        }
        let requests = reported_stack_requests(&inventory, &graph, 3, &[], &[]);
        for address in [100, 101, 200, 999] {
            assert!(requests.iter().any(|request| request.address == address));
        }
        let symbols = [
            Some("app::burn (in app) (work.rs:10)".into()),
            Some("app::burn (in app) (work.rs:12)".into()),
            Some("app::handle (in app) (work.rs:30)".into()),
        ];
        let resolved: HashMap<_, _> = [100, 101, 200]
            .into_iter()
            .zip(&symbols)
            .map(|(address, symbol)| {
                (
                    SymbolRequest {
                        thread_id: 10,
                        process_id: 1,
                        address,
                    },
                    symbol,
                )
            })
            .collect();
        let runs: Vec<_> = graph
            .complete_nodes(StateKind::Run)
            .filter(|node| graph.is_target_node(node))
            .collect();
        let raw = ranked_cpu_threads(&runs, &HashMap::new());
        assert!(strongest_repeated_site(&raw[0]).is_none());
        let threads = ranked_cpu_threads(&runs, &resolved);
        assert_eq!(threads[0].preemptions, 5);
        assert_eq!(
            strongest_repeated_site(&threads[0]).unwrap().observations,
            2
        );
        assert_eq!(threads[0].cpu_ns, raw[0].cpu_ns);
        let candidates = latency_candidates(&graph, &resolved);
        assert_eq!(candidates.patterns.len(), 1);
        let assessment = preemption_assessment(&candidates.patterns[0].visits[0], 1, 10);
        assert_eq!(assessment.preemptions, 5);
        assert_eq!(assessment.site.unwrap().snapshots, 2);
        // Distinct functions must remain distinct even if their callers match.
        let other = Some("app::other_work (in app) (work.rs:12)".into());
        let mut resolved = resolved;
        resolved.insert(
            SymbolRequest {
                thread_id: 10,
                process_id: 1,
                address: 101,
            },
            &other,
        );
        let threads = ranked_cpu_threads(&runs, &resolved);
        assert!(strongest_repeated_site(&threads[0]).is_none());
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
                kernel: false,
                has_code: true,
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
            kernel_stack: Vec::new(),
            user_stack: vec![0xaaaa, 0xbbbb],
            user_stack_timing: None,
        });
        inventory.run_slices.push(RunSlice {
            thread_id: 20,
            cpu_id: 3,
            start_ns: 160,
            end_ns: 170,
            preempted: true,
            kernel_stack: Vec::new(),
            user_stack: vec![0xcccc, 0xdddd],
            user_stack_timing: None,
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
        let pattern = LatencyWork {
            times: StateTimes {
                run_ns: 550,
                ready_ns: 50,
                wait_ns: 400,
            },
            ..LatencyWork::default()
        };

        assert_eq!(material_states(&pattern), [StateKind::Run, StateKind::Wait]);
    }

    #[test]
    fn wait_reason_reporting_distinguishes_timeouts_unknown_and_mixed_waits() {
        let threads = HashMap::from([(
            10,
            ThreadInfo {
                process_id: 1,
                process_name: "target".into(),
            },
        )]);
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        graph
            .event(switch(0, 20, 10, RunEnd::RunnableOther))
            .unwrap();
        graph.event(event(4, 10, EventKind::Block)).unwrap();
        graph
            .event(switch(5, 10, 20, RunEnd::RunnableOther))
            .unwrap();
        graph
            .event(switch(10, 20, 10, RunEnd::RunnableOther))
            .unwrap();
        let wait = graph.complete_nodes(StateKind::Wait).next().unwrap().id;
        let segment = PathSegment {
            node: wait,
            start_ns: 5,
            end_ns: 10,
        };
        let links = graph_links(&graph);
        let mut work = LatencyWork::default();
        for reason in [Some(WakeReason::TimedOut), Some(WakeReason::TimedOut), None] {
            graph.nodes[wait].wake_reason = reason;
            add_contributor(&graph, &links, &mut work, &segment, &HashMap::new());
            let contributor = work.contributors.values().next().unwrap();
            assert_eq!(
                wait_resume_reason(contributor),
                Some(if reason.is_some() {
                    "resumed when timeout expired"
                } else {
                    "wake reason varies across these waits"
                })
            );
        }
        assert_eq!(work.times.wait_ns, 15);
        assert_eq!(wait_resume_reason(&Contributor::default()), None);
        assert_eq!(
            wait_resume_reason(&Contributor {
                wake_reason: Some(WakeReason::Awakened),
                ..Contributor::default()
            }),
            None
        );
    }

    #[test]
    fn material_cpu_contributors_keep_distinct_threads() {
        let mut pattern = LatencyWork {
            times: StateTimes {
                run_ns: 10_000,
                ..StateTimes::default()
            },
            ..LatencyWork::default()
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
