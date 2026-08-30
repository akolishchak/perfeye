use std::collections::{HashMap, HashSet};

use crate::graph::{EdgeKind, GraphBuilder, PathSegment, RunEnd, StateKind, format_duration};
use crate::inventory::{Inventory, ProcessSummary};
use crate::reader::SymbolRequest;

const REPORTED_FRAME_COUNT: usize = 8;
const DIAGNOSED_PATTERN_COUNT: usize = 3;

#[derive(Default)]
struct StackWork {
    work_ns: u64,
    slices: usize,
    user: bool,
    thread_id: u64,
    process_id: i32,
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

    fn dominant(self) -> StateKind {
        [StateKind::Run, StateKind::Ready, StateKind::Wait]
            .into_iter()
            .max_by_key(|kind| self.get(*kind))
            .unwrap_or(StateKind::Run)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ContributorKey {
    kind: StateKind,
    process_id: i32,
    stack_signature: Option<u64>,
}

#[derive(Default)]
struct Contributor {
    total_ns: u64,
    intervals: usize,
    max_ns: u64,
    representative_node: usize,
    stack_node: Option<usize>,
    waker_node: Option<usize>,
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
    times: StateTimes,
    sources: HashMap<i32, usize>,
    contributors: HashMap<ContributorKey, Contributor>,
    preemption_stacks: HashMap<(i32, u64), PreemptionEvidence>,
    preemptions_by_process: HashMap<i32, usize>,
}

struct PreemptionAssessment<'a> {
    site: Option<&'a PreemptionEvidence>,
    preemptions: usize,
    run_segments: usize,
}

#[derive(Default)]
struct GraphLinks {
    previous: HashMap<usize, usize>,
    next: HashMap<usize, usize>,
    waker: HashMap<usize, usize>,
}

#[derive(Default)]
struct DependencySummary {
    times: StateTimes,
    wake_in: u64,
    wake_out: u64,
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
    println!();
    println!("PROCESS {} (pid {})", graph.target_name, graph.target_pid);
    println!("TRACE WINDOW {}", format_duration(inventory.duration_ns()));
    println!();

    println!("CAPTURE COMPLETENESS");
    println!("  transport loss markers       {}", inventory.loss_markers);
    println!(
        "  retrograde/past markers      {}/{}",
        inventory.retrograde_markers, inventory.past_event_markers
    );
    println!("  stack error records          {}", inventory.stack_errors);
    println!(
        "  global switches / K headers   {}/{}",
        inventory.switch_events, inventory.kernel_stack_headers
    );
    println!(
        "  actual / self switch events   {}/{}",
        inventory
            .switch_events
            .saturating_sub(inventory.self_switch_events),
        inventory.self_switch_events
    );
    println!(
        "  stream timestamp regressions {}",
        inventory.timestamp_regressions
    );
    println!(
        "  CPU continuity mismatches    {}",
        inventory.switch_continuity_mismatches
    );
    println!(
        "  dispatch target mismatches   {}",
        inventory.dispatch_target_mismatches
    );

    let runs: Vec<_> = graph
        .complete_nodes(StateKind::Run)
        .filter(|node| graph.is_target_node(node))
        .collect();
    let kernel_stacks = runs
        .iter()
        .filter(|run| !run.kernel_stack.is_empty())
        .count();
    let expected_user = runs.iter().filter(|run| run.user_stack_expected).count();
    let user_stacks = runs
        .iter()
        .filter(|run| run.user_stack_expected && !run.user_stack.is_empty())
        .count();
    println!("  target complete RUN slices   {}", runs.len());
    println!(
        "  RUN slices with kernel stack {}/{}",
        kernel_stacks,
        runs.len()
    );
    println!(
        "  rescheduled RUNs with ustack {}/{}",
        user_stacks, expected_user
    );
    println!(
        "  target orphan K/U headers    {}/{}",
        graph.integrity.orphan_kernel_headers, graph.integrity.orphan_user_headers
    );
    println!(
        "  target actual/self switches  {}/{}",
        graph.integrity.target_switches, graph.integrity.target_self_switches
    );
    println!(
        "  stack blocks replaced/partial {}/{}",
        graph.integrity.replaced_stack_blocks, graph.integrity.incomplete_stack_blocks
    );
    println!(
        "  closure state anomalies      {}",
        graph.integrity.unexpected_state_transitions
    );
    println!(
        "  target stack-handoff switches {}",
        graph.integrity.target_stack_handoff_switches
    );
    println!(
        "  target timer expirations     {}",
        graph.integrity.target_timer_expirations
    );
    println!(
        "  cross-process wake edges     {}",
        graph.integrity.cross_process_wakes
    );
    println!(
        "  unattributed target activates {}",
        graph.integrity.unattributed_target_activations
    );
    println!(
        "  closure switch-out anomalies {}",
        graph.integrity.switch_out_not_running
    );
    println!(
        "  implicit WAIT->RUN switches  {}",
        graph.integrity.implicit_ready_switches
    );
    println!(
        "  duplicate/running wake events {}/{}",
        graph.integrity.duplicate_runnable_events, graph.integrity.runnable_while_running
    );
    println!();

    println!("TARGET WORK AND STATES");
    println!(
        "  target CPU work              {}",
        format_duration(graph.target_cpu_work_ns())
    );
    println!(
        "  reached external CPU work    {}",
        format_duration(graph.dependency_cpu_work_ns())
    );
    println!(
        "  causal-closure CPU work      {}",
        format_duration(graph.total_cpu_work_ns())
    );
    println!(
        "  observed target threads      {}",
        graph.target_thread_count()
    );
    print_state_summary(graph, true);
    print_run_end_summary(&runs);
    println!();

    print_dependencies(graph, stack_limit);

    print_preemption_stacks(&runs, stack_limit, symbol_requests, symbols);
    print_round_trips(graph, stack_limit, symbol_requests, symbols);
    print_fallback_bursts(graph, stack_limit, symbol_requests, symbols);

    println!("INTERPRETATION LIMITS");
    println!(
        "  * Stacks are attached to exact RUN slices at context switches; they are not periodic samples."
    );
    println!(
        "  * A preemption stack is point evidence of code executing when an involuntary switch occurred; preceding RUN time is not assigned to that stack."
    );
    println!(
        "  * A path-level preemption site is shown with its exact observation count even when sparse; it must belong to the reported CPU-contributing process."
    );
    println!(
        "  * A WAIT diagnosis shows the stack captured when the blocked thread switched out; READY delay has no responsible code stack in this capture."
    );
    println!(
        "  * Cross-process edges require an observed normal scheduler wake; queued IPC to an already-runnable worker is invisible without IPC events."
    );
    println!(
        "  * Shared service threads can merge unrelated work, so scheduler causality cannot recover semantic request identity."
    );
    println!(
        "  * Exact-thread returns require the initiating client block to be visible; unmatched roots are not assigned a latency."
    );
    println!(
        "  * A fallback requires a later activation from the same client; dormant roots at trace end stay censored."
    );
}

fn print_state_summary(graph: &GraphBuilder, target: bool) {
    for kind in [StateKind::Run, StateKind::Ready, StateKind::Wait] {
        let durations: Vec<_> = graph
            .complete_nodes(kind)
            .filter(|node| graph.is_target_node(node) == target)
            .filter_map(|node| node.duration_ns())
            .collect();
        let total = durations.iter().copied().sum();
        println!(
            "  {:<5} total / intervals       {:>12} / {}",
            kind.label(),
            format_duration(total),
            durations.len()
        );
        if !durations.is_empty() {
            println!(
                "        p50 / p95 / p99 / max  {} / {} / {} / {}",
                format_duration(percentile(&durations, 0.50)),
                format_duration(percentile(&durations, 0.95)),
                format_duration(percentile(&durations, 0.99)),
                format_duration(*durations.iter().max().unwrap_or(&0))
            );
        }
    }
}

fn print_run_end_summary(runs: &[&crate::graph::Node]) {
    println!("  RUN endings:");
    for (kind, label) in [
        (RunEnd::Blocked, "blocked"),
        (RunEnd::Preempted, "involuntary preemption"),
        (RunEnd::Yielded, "yield"),
        (RunEnd::RunnableOther, "other runnable"),
    ] {
        let matching: Vec<_> = runs
            .iter()
            .filter(|run| run.run_end == Some(kind))
            .collect();
        let preceding_run_ns = matching.iter().filter_map(|run| run.duration_ns()).sum();
        println!(
            "        {:<22} {:>6} slices, {:>11} preceding RUN",
            label,
            matching.len(),
            format_duration(preceding_run_ns),
        );
    }
}

fn dependency_summaries(graph: &GraphBuilder) -> HashMap<i32, DependencySummary> {
    let mut summaries: HashMap<i32, DependencySummary> = HashMap::new();
    for node in graph
        .nodes
        .iter()
        .filter(|node| !graph.is_target_node(node))
    {
        if let Some(duration) = node.duration_ns() {
            summaries
                .entry(node.process_id)
                .or_default()
                .times
                .add(node.kind, duration);
        }
    }
    for edge in &graph.edges {
        if !matches!(edge.kind, crate::graph::EdgeKind::Wake) {
            continue;
        }
        let from = graph.nodes[edge.from].process_id;
        let to = graph.nodes[edge.to].process_id;
        if from == to {
            continue;
        }
        if from != graph.target_pid {
            summaries.entry(from).or_default().wake_out += 1;
        }
        if to != graph.target_pid {
            summaries.entry(to).or_default().wake_in += 1;
        }
    }
    summaries
}

fn print_dependencies(graph: &GraphBuilder, limit: usize) {
    let mut dependencies: Vec<_> = dependency_summaries(graph).into_iter().collect();
    dependencies.sort_by_key(|(_, summary)| {
        std::cmp::Reverse(
            summary
                .times
                .run_ns
                .saturating_add(summary.times.ready_ns)
                .saturating_add(summary.times.wait_ns),
        )
    });

    println!("REACHED EXTERNAL WORK");
    println!("  Chronological descendants of client-rooted target activity.");
    println!(
        "  {:>7}  {:>7} {:>7}  {:>11} {:>11} {:>11}  process",
        "pid", "wake-in", "wake-out", "RUN", "READY", "WAIT"
    );
    for (process_id, summary) in dependencies.iter().take(limit) {
        println!(
            "  {:>7}  {:>7} {:>7}  {:>11} {:>11} {:>11}  {}",
            process_id,
            summary.wake_in,
            summary.wake_out,
            format_duration(summary.times.run_ns),
            format_duration(summary.times.ready_ns),
            format_duration(summary.times.wait_ns),
            graph.process_name(*process_id)
        );
    }
    if dependencies.len() > limit {
        println!(
            "  ... {} more reached processes",
            dependencies.len() - limit
        );
    }
    if graph.dependency_cpu_work_ns() == 0 {
        println!("  No rooted cross-process RUN slices were reached.");
    }
    println!();
}

fn ranked_preemption_stacks(runs: &[&crate::graph::Node]) -> Vec<(Option<u64>, StackWork)> {
    let mut work: HashMap<Option<u64>, StackWork> = HashMap::new();
    for run in runs
        .iter()
        .filter(|run| run.run_end == Some(RunEnd::Preempted))
    {
        let signature = run.stack_signature();
        let aggregate = work.entry(signature).or_default();
        aggregate.work_ns = aggregate
            .work_ns
            .saturating_add(run.duration_ns().unwrap_or(0));
        aggregate.slices += 1;
        if aggregate.frames.is_empty() {
            aggregate.thread_id = run.thread_id;
            aggregate.process_id = run.process_id;
            let source = if !run.user_stack.is_empty() {
                aggregate.user = true;
                &run.user_stack
            } else {
                &run.kernel_stack
            };
            aggregate
                .frames
                .extend(source.iter().take(REPORTED_FRAME_COUNT));
        }
    }
    let mut work: Vec<_> = work.into_iter().collect();
    work.sort_by_key(|(_, aggregate)| std::cmp::Reverse((aggregate.slices, aggregate.work_ns)));
    work
}

pub fn reported_stack_requests(graph: &GraphBuilder, limit: usize) -> Vec<SymbolRequest> {
    let runs: Vec<_> = graph
        .complete_nodes(StateKind::Run)
        .filter(|node| graph.is_target_node(node))
        .collect();
    let mut requests: Vec<_> = ranked_preemption_stacks(&runs)
        .into_iter()
        .take(limit)
        .flat_map(|(_, aggregate)| {
            aggregate
                .frames
                .into_iter()
                .map(move |address| SymbolRequest {
                    thread_id: aggregate.thread_id,
                    address,
                    process_id: aggregate.process_id,
                })
        })
        .collect();

    let pattern_limit = limit.min(DIAGNOSED_PATTERN_COUNT);
    let round_trip_patterns = latency_patterns(
        graph,
        graph
            .confident_round_trips()
            .map(|trip| (graph.critical_path(trip), trip.client_process_id)),
    );
    let fallback_patterns = latency_patterns(
        graph,
        graph
            .confident_fallback_bursts()
            .map(|burst| (graph.fallback_critical_path(burst), burst.client_process_id)),
    );
    append_diagnosis_stack_requests(graph, &round_trip_patterns, pattern_limit, &mut requests);
    append_diagnosis_stack_requests(graph, &fallback_patterns, pattern_limit, &mut requests);

    let mut seen = HashSet::new();
    requests.retain(|request| seen.insert(*request));
    requests
}

fn append_diagnosis_stack_requests(
    graph: &GraphBuilder,
    patterns: &[LatencyPattern],
    limit: usize,
    requests: &mut Vec<SymbolRequest>,
) {
    for pattern in patterns.iter().take(limit) {
        let Some(stack_node) = diagnosis_stack_node(pattern) else {
            continue;
        };
        let node = &graph.nodes[stack_node];
        for &address in preferred_stack(node).1.iter().take(REPORTED_FRAME_COUNT) {
            requests.push(SymbolRequest {
                thread_id: node.thread_id,
                address,
                process_id: node.process_id,
            });
        }
    }
}

fn print_preemption_stacks(
    runs: &[&crate::graph::Node],
    limit: usize,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let work = ranked_preemption_stacks(runs);
    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
    let samples: usize = work.iter().map(|(_, aggregate)| aggregate.slices).sum();

    println!("CPU CODE EVIDENCE FROM INVOLUNTARY PREEMPTION SITES");
    println!("  preemption snapshots        {samples}");
    for (rank, (signature, aggregate)) in work.iter().take(limit).enumerate() {
        let percent = if samples == 0 {
            0.0
        } else {
            aggregate.slices as f64 * 100.0 / samples as f64
        };
        let signature = signature
            .map(|value| format!("{value:016x}"))
            .unwrap_or_else(|| "<no-stack>".to_owned());
        println!(
            "  #{:<2} {}  {:>6} site observations {:>5.1}%  {:>11} preceding RUN context  {} stack (leaf first)",
            rank + 1,
            signature,
            aggregate.slices,
            percent,
            format_duration(aggregate.work_ns),
            if aggregate.user { "user" } else { "kernel" },
        );
        if aggregate.frames.is_empty() {
            println!("       <no stack captured>");
        }
        for (frame_index, address) in aggregate.frames.iter().enumerate() {
            let request = SymbolRequest {
                thread_id: aggregate.thread_id,
                address: *address,
                process_id: aggregate.process_id,
            };
            match resolved.get(&request).and_then(|symbol| symbol.as_ref()) {
                Some(symbol) => println!("       {:>2}  {address:#018x}  {symbol}", frame_index),
                None => println!("       {:>2}  {address:#018x}  <unresolved>", frame_index),
            }
        }
    }
    if work.is_empty() {
        println!("  No involuntary-preemption stack was captured.");
    }
    println!();
}

fn print_round_trips(
    graph: &GraphBuilder,
    limit: usize,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let confident: Vec<_> = graph.confident_round_trips().collect();
    let resumed = confident
        .iter()
        .filter(|trip| trip.client_run_ns.is_some())
        .count();
    println!("CLIENT ROUND TRIPS (client wake -> target wake of same blocked client thread)");
    println!("  client-root activations      {}", graph.client_roots);
    println!(
        "  exact-thread returns         {} ({:.1}% of roots)",
        graph.round_trips.len(),
        graph.round_trips.len() as f64 * 100.0 / graph.client_roots.max(1) as f64
    );
    println!(
        "  confident / ambiguous        {} / {}",
        confident.len(),
        graph.round_trips.len() - confident.len()
    );
    println!(
        "  distinct initiating threads {}",
        confident
            .iter()
            .map(|trip| trip.client_thread_id)
            .collect::<HashSet<_>>()
            .len()
    );
    println!(
        "  roots without completion     {}",
        graph.unmatched_root_count()
    );
    println!(
        "    abandoned / trace-end live {} / {}",
        graph.abandoned_root_count(),
        graph.censored_root_count()
    );
    println!(
        "  roots involved in merges     {}",
        graph.ambiguous_root_count()
    );
    println!(
        "  returns without seen block   {}",
        graph.integrity.unconfirmed_client_returns
    );
    println!(
        "  client RUN observed          {resumed}/{}",
        confident.len()
    );
    println!(
        "  same-process / cross-process wakes {} / {}",
        graph.internal_wakes, graph.integrity.cross_process_wakes
    );
    if confident.is_empty() {
        println!("  No unambiguous exact-thread round trip exists in this window.");
        println!();
        return;
    }

    let response: Vec<_> = confident
        .iter()
        .map(|trip| trip.response_wake_ns())
        .collect();
    let resume: Vec<_> = confident
        .iter()
        .filter_map(|trip| trip.client_resume_ns())
        .collect();
    let critical: Vec<_> = confident
        .iter()
        .filter_map(|trip| graph.critical_path_ns(trip))
        .collect();
    println!(
        "  response-wake  p50/p95/p99  {} / {} / {}",
        format_duration(percentile(&response, 0.50)),
        format_duration(percentile(&response, 0.95)),
        format_duration(percentile(&response, 0.99))
    );
    if !resume.is_empty() {
        println!(
            "  client-resume p50/p95/p99  {} / {} / {}",
            format_duration(percentile(&resume, 0.50)),
            format_duration(percentile(&resume, 0.95)),
            format_duration(percentile(&resume, 0.99))
        );
    }
    println!(
        "  causal span   p50/p95/p99   {} / {} / {}",
        format_duration(percentile(&critical, 0.50)),
        format_duration(percentile(&critical, 0.95)),
        format_duration(percentile(&critical, 0.99))
    );

    let mut intervals = Vec::new();
    for trip in &confident {
        let path = graph.critical_path(trip);
        intervals.extend(
            path.iter()
                .map(|segment| (segment.start_ns, segment.end_ns)),
        );
    }
    println!(
        "  observation critical union  {}",
        format_duration(interval_union_ns(&mut intervals))
    );
    println!();

    print_clients(
        graph,
        confident
            .iter()
            .map(|trip| (trip.client_process_id, trip.response_wake_ns())),
        limit,
        "CONFIDENT ROUND-TRIP CLIENTS",
    );
    let patterns = latency_patterns(
        graph,
        confident
            .iter()
            .map(|trip| (graph.critical_path(trip), trip.client_process_id)),
    );
    print_latency_diagnoses(
        graph,
        &patterns,
        limit.min(DIAGNOSED_PATTERN_COUNT),
        "TOP ROUND-TRIP LATENCY PATHS — CONTRIBUTION ANALYSIS",
        symbol_requests,
        symbols,
    );
}

fn print_fallback_bursts(
    graph: &GraphBuilder,
    limit: usize,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let confident: Vec<_> = graph.confident_fallback_bursts().collect();
    println!("CAUSAL BURST FALLBACKS (client wake -> later-confirmed rooted quiescence)");
    println!(
        "  confirmed fallback boundaries {} ({:.1}% of roots)",
        graph.fallback_bursts.len(),
        graph.fallback_bursts.len() as f64 * 100.0 / graph.client_roots.max(1) as f64
    );
    println!(
        "  confident / ambiguous        {} / {}",
        confident.len(),
        graph.fallback_bursts.len() - confident.len()
    );
    println!(
        "  distinct initiating threads {}",
        confident
            .iter()
            .map(|burst| burst.client_thread_id)
            .collect::<HashSet<_>>()
            .len()
    );
    if confident.is_empty() {
        println!("  No unambiguous fallback burst exists in this window.");
        println!();
        return;
    }

    let elapsed: Vec<_> = confident.iter().map(|burst| burst.elapsed_ns()).collect();
    let critical: Vec<_> = confident
        .iter()
        .filter_map(|burst| graph.fallback_critical_path_ns(burst))
        .collect();
    println!(
        "  burst elapsed p50/p95/p99   {} / {} / {}",
        format_duration(percentile(&elapsed, 0.50)),
        format_duration(percentile(&elapsed, 0.95)),
        format_duration(percentile(&elapsed, 0.99))
    );
    println!(
        "  causal span  p50/p95/p99    {} / {} / {}",
        format_duration(percentile(&critical, 0.50)),
        format_duration(percentile(&critical, 0.95)),
        format_duration(percentile(&critical, 0.99))
    );

    let mut intervals = Vec::new();
    for burst in &confident {
        let path = graph.fallback_critical_path(burst);
        intervals.extend(
            path.iter()
                .map(|segment| (segment.start_ns, segment.end_ns)),
        );
    }
    println!(
        "  observation critical union  {}",
        format_duration(interval_union_ns(&mut intervals))
    );
    println!();

    print_clients(
        graph,
        confident
            .iter()
            .map(|burst| (burst.client_process_id, burst.elapsed_ns())),
        limit,
        "FALLBACK BURST SOURCES",
    );
    let patterns = latency_patterns(
        graph,
        confident
            .iter()
            .map(|burst| (graph.fallback_critical_path(burst), burst.client_process_id)),
    );
    print_latency_diagnoses(
        graph,
        &patterns,
        limit.min(DIAGNOSED_PATTERN_COUNT),
        "TOP FALLBACK LATENCY PATHS — CONTRIBUTION ANALYSIS",
        symbol_requests,
        symbols,
    );
}

fn print_clients(
    graph: &GraphBuilder,
    samples: impl IntoIterator<Item = (i32, u64)>,
    limit: usize,
    title: &str,
) {
    let mut clients: HashMap<i32, Vec<u64>> = HashMap::new();
    for (process_id, duration_ns) in samples {
        clients.entry(process_id).or_default().push(duration_ns);
    }
    let mut clients: Vec<_> = clients.into_iter().collect();
    clients.sort_by_key(|(_, times)| std::cmp::Reverse(times.iter().sum::<u64>()));

    println!("{title}");
    println!(
        "  {:>7}  {:>7}  {:>11} {:>11} {:>11}  process",
        "pid", "trips", "total", "p95", "max"
    );
    for (process_id, times) in clients.iter().take(limit) {
        println!(
            "  {:>7}  {:>7}  {:>11} {:>11} {:>11}  {}",
            process_id,
            times.len(),
            format_duration(times.iter().sum()),
            format_duration(percentile(times, 0.95)),
            format_duration(times.iter().copied().max().unwrap_or(0)),
            graph.process_name(*process_id)
        );
    }
    if clients.len() > limit {
        println!("  ... {} more clients", clients.len() - limit);
    }
    println!();
}

fn path_signature(graph: &GraphBuilder, links: &GraphLinks, path: &[PathSegment]) -> u64 {
    let mut tokens = Vec::new();
    for segment in path {
        let node = &graph.nodes[segment.node];
        let process_token = (node.process_id as u32 as u64).rotate_left(17);
        let token = match node.kind {
            StateKind::Run => 0x5255_4e00_0000_0000 ^ process_token,
            StateKind::Ready => 0x5245_4144_5900_0000 ^ process_token,
            StateKind::Wait => {
                let block_signature = blocking_run(graph, links, node.id)
                    .and_then(|run| graph.nodes[run].stack_signature())
                    .unwrap_or(0);
                0x5741_4954_0000_0000 ^ process_token ^ block_signature
            }
        };
        if tokens.last() != Some(&token) {
            tokens.push(token);
        }
    }
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for token in tokens {
        for byte in token.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
    }
    hash
}

fn latency_patterns(
    graph: &GraphBuilder,
    paths: impl IntoIterator<Item = (Vec<PathSegment>, i32)>,
) -> Vec<LatencyPattern> {
    let mut links = GraphLinks::default();
    for edge in &graph.edges {
        match edge.kind {
            EdgeKind::Continuation => {
                links.previous.insert(edge.to, edge.from);
                links.next.insert(edge.from, edge.to);
            }
            EdgeKind::Wake => {
                links.waker.insert(edge.to, edge.from);
            }
        }
    }
    let mut patterns: HashMap<(i32, u64), LatencyPattern> = HashMap::new();
    for (path, source_process_id) in paths {
        let span_ns = path.iter().map(PathSegment::duration_ns).sum();
        let pattern = patterns
            .entry((source_process_id, path_signature(graph, &links, &path)))
            .or_default();
        pattern.count += 1;
        pattern.total_span_ns = pattern.total_span_ns.saturating_add(span_ns);
        pattern.spans.push(span_ns);
        *pattern.sources.entry(source_process_id).or_default() += 1;
        for segment in &path {
            add_contributor(graph, &links, pattern, segment);
        }
    }
    let mut patterns: Vec<_> = patterns.into_values().collect();
    patterns.sort_by_key(|pattern| std::cmp::Reverse(pattern.total_span_ns));
    patterns
}

fn add_contributor(
    graph: &GraphBuilder,
    links: &GraphLinks,
    pattern: &mut LatencyPattern,
    segment: &PathSegment,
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
    let stack_signature = stack_node.and_then(|id| graph.nodes[id].stack_signature());
    let key = ContributorKey {
        kind: node.kind,
        process_id: node.process_id,
        stack_signature,
    };
    let contributor = pattern.contributors.entry(key).or_default();
    contributor.total_ns = contributor.total_ns.saturating_add(duration_ns);
    contributor.intervals += 1;
    if duration_ns >= contributor.max_ns {
        contributor.max_ns = duration_ns;
        contributor.representative_node = node.id;
        contributor.stack_node = stack_node;
        contributor.waker_node = match node.kind {
            StateKind::Run => None,
            StateKind::Ready => links.waker.get(&node.id).copied(),
            StateKind::Wait => wait_waker(links, node.id),
        };
    }
    if node.kind == StateKind::Run
        && node.run_end == Some(RunEnd::Preempted)
        && node.end_ns == Some(segment.end_ns)
    {
        *pattern
            .preemptions_by_process
            .entry(node.process_id)
            .or_default() += 1;
        if let Some(signature) = node.stack_signature() {
            let evidence = pattern
                .preemption_stacks
                .entry((node.process_id, signature))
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

fn wait_waker(links: &GraphLinks, wait_node: usize) -> Option<usize> {
    let resumed = links.next.get(&wait_node)?;
    links.waker.get(resumed).copied()
}

fn dominant_contributor(pattern: &LatencyPattern) -> Option<(&ContributorKey, &Contributor)> {
    let dominant = pattern.times.dominant();
    pattern
        .contributors
        .iter()
        .filter(|(key, _)| key.kind == dominant)
        .max_by_key(|(_, contributor)| contributor.total_ns)
}

fn preemption_assessment(
    pattern: &LatencyPattern,
    process_id: i32,
    run_segments: usize,
) -> PreemptionAssessment<'_> {
    let site = pattern
        .preemption_stacks
        .iter()
        .filter(|((pid, _), _)| *pid == process_id)
        .map(|(_, evidence)| evidence)
        .max_by_key(|evidence| evidence.snapshots);
    PreemptionAssessment {
        site,
        preemptions: pattern
            .preemptions_by_process
            .get(&process_id)
            .copied()
            .unwrap_or(0),
        run_segments,
    }
}

fn diagnosis_stack_node(pattern: &LatencyPattern) -> Option<usize> {
    let (key, contributor) = dominant_contributor(pattern)?;
    if key.kind == StateKind::Run {
        let assessment = preemption_assessment(pattern, key.process_id, contributor.intervals);
        assessment.site.map(|site| site.representative_node)
    } else {
        contributor.stack_node
    }
}

fn preferred_stack(node: &crate::graph::Node) -> (bool, &[u64]) {
    if !node.user_stack.is_empty() {
        (true, &node.user_stack)
    } else {
        (false, &node.kernel_stack)
    }
}

fn print_latency_diagnoses(
    graph: &GraphBuilder,
    patterns: &[LatencyPattern],
    limit: usize,
    title: &str,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
    println!("{title}");
    println!(
        "  Ranked observations; no application latency budget or regression baseline is implied."
    );
    for (rank, pattern) in patterns.iter().take(limit).enumerate() {
        let p95 = percentile(&pattern.spans, 0.95);
        let max = pattern.spans.iter().copied().max().unwrap_or(0);
        println!(
            "  #{:<2} summed critical {} across {} occurrence(s); p95 {}, max {}",
            rank + 1,
            format_duration(pattern.total_span_ns),
            pattern.count,
            format_duration(p95),
            format_duration(max),
        );
        if let Some((&source, &count)) = pattern.sources.iter().max_by_key(|(_, count)| *count) {
            println!(
                "      root source: {} (pid {}), {}/{} occurrence(s)",
                graph.process_name(source),
                source,
                count,
                pattern.count,
            );
        }
        println!(
            "      contribution: CPU {} ({:.1}%) | scheduling {} ({:.1}%) | wait {} ({:.1}%)",
            format_duration(pattern.times.run_ns),
            percent(pattern.times.run_ns, pattern.times.total_ns()),
            format_duration(pattern.times.ready_ns),
            percent(pattern.times.ready_ns, pattern.times.total_ns()),
            format_duration(pattern.times.wait_ns),
            percent(pattern.times.wait_ns, pattern.times.total_ns()),
        );
        let Some((contributor_key, contributor)) = dominant_contributor(pattern) else {
            println!("      no positive-duration critical-path state");
            continue;
        };
        let node = &graph.nodes[contributor.representative_node];
        let dominant = pattern.times.dominant();
        let contributor_share = percent(contributor.total_ns, pattern.times.get(dominant));
        if contributor_share < 50.0 {
            println!(
                "      dominant contribution: {}, distributed; the largest single contributor is only {:.1}%",
                contribution_label(dominant),
                contributor_share,
            );
        } else {
            println!(
                "      dominant contribution: {} ({:.1}% of critical latency)",
                contribution_label(dominant),
                percent(pattern.times.get(dominant), pattern.times.total_ns()),
            );
        }
        match dominant {
            StateKind::Run => println!(
                "        largest CPU contributor: {} (pid {}, representative tid {}): {} in {} RUN segment(s), largest {}",
                graph.process_name(node.process_id),
                node.process_id,
                node.thread_id,
                format_duration(contributor.total_ns),
                contributor.intervals,
                format_duration(contributor.max_ns),
            ),
            StateKind::Ready => println!(
                "        largest scheduling contributor: {} (pid {}, representative tid {}): {} in {} interval(s), largest {}",
                graph.process_name(node.process_id),
                node.process_id,
                node.thread_id,
                format_duration(contributor.total_ns),
                contributor.intervals,
                format_duration(contributor.max_ns),
            ),
            StateKind::Wait => println!(
                "        largest blocking site: {} (pid {}, representative tid {}): {} in {} wait(s), largest {}",
                graph.process_name(node.process_id),
                node.process_id,
                node.thread_id,
                format_duration(contributor.total_ns),
                contributor.intervals,
                format_duration(contributor.max_ns),
            ),
        }
        if let Some(waker_node) = contributor.waker_node {
            let waker = &graph.nodes[waker_node];
            println!(
                "        scheduler wake from {} (pid {}, tid {})",
                graph.process_name(waker.process_id),
                waker.process_id,
                waker.thread_id,
            );
        } else if matches!(dominant, StateKind::Ready | StateKind::Wait) {
            println!("        scheduler wake source was not observable");
        }
        if dominant == StateKind::Run {
            let assessment =
                preemption_assessment(pattern, contributor_key.process_id, contributor.intervals);
            if let Some(site) = assessment.site {
                print_preemption_action_stack(graph, site, &assessment, &resolved);
            } else {
                print_insufficient_preemption_evidence(&assessment);
            }
        } else if let Some(stack_node) = contributor.stack_node {
            print_action_stack(
                graph,
                stack_node,
                &resolved,
                contributor.total_ns,
                pattern.times.get(dominant),
            );
        } else if dominant == StateKind::Wait {
            println!("        blocking stack was not captured");
        }
    }
    if patterns.is_empty() {
        println!("  No reconstructable critical path is available.");
    }
    println!();
}

fn print_action_stack(
    graph: &GraphBuilder,
    stack_node: usize,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
    contributor_ns: u64,
    state_ns: u64,
) {
    let node = &graph.nodes[stack_node];
    let (user, frames) = preferred_stack(node);
    let label = "blocking stack";
    println!(
        "        {label}: {} ({:.1}% of wait contribution; {} stack, leaf first)",
        format_duration(contributor_ns),
        percent(contributor_ns, state_ns),
        if user { "user" } else { "kernel" },
    );
    if frames.is_empty() {
        println!("          <no stack captured>");
        return;
    }
    for (frame_index, &address) in frames.iter().take(REPORTED_FRAME_COUNT).enumerate() {
        let request = SymbolRequest {
            thread_id: node.thread_id,
            address,
            process_id: node.process_id,
        };
        match resolved.get(&request).and_then(|symbol| symbol.as_ref()) {
            Some(symbol) => println!("          {:>2}  {address:#018x}  {symbol}", frame_index),
            None => println!(
                "          {:>2}  {address:#018x}  <unresolved>",
                frame_index
            ),
        }
    }
}

fn print_preemption_action_stack(
    graph: &GraphBuilder,
    evidence: &PreemptionEvidence,
    assessment: &PreemptionAssessment<'_>,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let node = &graph.nodes[evidence.representative_node];
    let (user, frames) = preferred_stack(node);
    println!(
        "        observed preemption site: stack seen at {}/{} preempted RUN endings ({:.1}%); preemptions occurred in {}/{} RUN segments ({:.1}%); point evidence only, no RUN time assigned; {} stack, leaf first",
        evidence.snapshots,
        assessment.preemptions,
        percent(evidence.snapshots as u64, assessment.preemptions as u64),
        assessment.preemptions,
        assessment.run_segments,
        percent(
            assessment.preemptions as u64,
            assessment.run_segments as u64
        ),
        if user { "user" } else { "kernel" },
    );
    if frames.is_empty() {
        println!("          <no stack captured>");
        return;
    }
    for (frame_index, &address) in frames.iter().take(REPORTED_FRAME_COUNT).enumerate() {
        let request = SymbolRequest {
            thread_id: node.thread_id,
            address,
            process_id: node.process_id,
        };
        match resolved.get(&request).and_then(|symbol| symbol.as_ref()) {
            Some(symbol) => println!("          {:>2}  {address:#018x}  {symbol}", frame_index),
            None => println!(
                "          {:>2}  {address:#018x}  <unresolved>",
                frame_index
            ),
        }
    }
}

fn print_insufficient_preemption_evidence(assessment: &PreemptionAssessment<'_>) {
    if assessment.preemptions == 0 {
        println!(
            "        CPU code is not localized: none of {} RUN segments ended with an observed involuntary preemption",
            assessment.run_segments,
        );
        return;
    }
    println!(
        "        CPU code is not localized: {}/{} RUN segments ended with an observed involuntary preemption, but no stack was captured at those endings",
        assessment.preemptions, assessment.run_segments,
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

fn interval_union_ns(intervals: &mut [(u64, u64)]) -> u64 {
    intervals.sort_unstable_by_key(|interval| interval.0);
    let mut total: u64 = 0;
    let mut current: Option<(u64, u64)> = None;
    for &(start, end) in intervals.iter() {
        match current {
            None => current = Some((start, end)),
            Some((current_start, current_end)) if start <= current_end => {
                current = Some((current_start, current_end.max(end)));
            }
            Some((current_start, current_end)) => {
                total = total.saturating_add(current_end.saturating_sub(current_start));
                current = Some((start, end));
            }
        }
    }
    if let Some((start, end)) = current {
        total = total.saturating_add(end.saturating_sub(start));
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::GraphBuilder;

    #[test]
    fn sparse_preemption_site_is_kept_process_consistent() {
        let mut pattern = LatencyPattern::default();
        pattern.preemption_stacks.insert(
            (10, 1),
            PreemptionEvidence {
                snapshots: 2,
                representative_node: 10,
            },
        );
        pattern.preemption_stacks.insert(
            (20, 2),
            PreemptionEvidence {
                snapshots: 50,
                representative_node: 20,
            },
        );
        pattern.preemptions_by_process.insert(10, 2);
        pattern.preemptions_by_process.insert(20, 50);

        let sparse = preemption_assessment(&pattern, 10, 100);
        assert_eq!(sparse.site.unwrap().representative_node, 10);
        assert_eq!(sparse.preemptions, 2);
        assert_eq!(sparse.run_segments, 100);
    }

    #[test]
    fn identical_scheduler_shapes_from_different_sources_are_not_grouped() {
        let graph = GraphBuilder::new(1, "target".to_owned(), &HashMap::new());
        let patterns =
            latency_patterns(&graph, [(Vec::<PathSegment>::new(), 20), (Vec::new(), 21)]);

        assert_eq!(patterns.len(), 2);
        assert!(patterns.iter().all(|pattern| pattern.count == 1));
    }
}
