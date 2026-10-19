use super::*;

pub fn reported_stack_requests(
    graph: &GraphBuilder,
    prepared: &PreparedReport,
) -> Vec<SymbolRequest> {
    let mut requests = cpu_stack_requests(graph, &prepared.cpu);
    append_diagnosis_stack_requests(graph, prepared, &mut requests);
    let mut seen = HashSet::new();
    requests.retain(|request| seen.insert(*request));
    requests
}

pub fn prepare_analysis(
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    limit: usize,
) -> PreparedReport {
    let latency = latency_candidates(graph);
    let selected = diagnosis_pattern_indices(&latency.patterns, limit);
    prepare_report(trace_index, graph, latency, selected, limit, false)
}

pub fn prepare_latency_finding(
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    finding: &Finding,
) -> PreparedReport {
    let latency = latency_finding_details(graph, finding);
    let selected = (0..latency.patterns.len().min(1)).collect();
    prepare_report(trace_index, graph, latency, selected, 1, true)
}

pub fn prepare_automatic_cpu_analysis(
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    limit: usize,
    pid: i32,
) -> PreparedReport {
    PreparedReport {
        cpu: prepare_cpu_report(graph, trace_index.duration_ns(), limit, Some(pid)),
        latency: LatencyCandidates::default(),
        selected_patterns: Vec::new(),
        latency_only: false,
        cpu_process: Some(pid),
    }
}

fn prepare_report(
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    mut latency: LatencyCandidates,
    selected_patterns: Vec<usize>,
    limit: usize,
    latency_only: bool,
) -> PreparedReport {
    if !selected_patterns.is_empty() {
        let index = SchedulingIndex::new(trace_index);
        for &pattern_index in &selected_patterns {
            let pattern = &mut latency.patterns[pattern_index];
            for visit_index in expanded_visits(pattern) {
                let visit = &mut pattern.visits[visit_index];
                if material_states(visit).contains(&StateKind::Ready) {
                    index.analyze_segment(trace_index, visit);
                }
            }
        }
    }
    PreparedReport {
        latency,
        selected_patterns,
        cpu: if latency_only {
            CpuReport::default()
        } else {
            prepare_cpu_report(graph, trace_index.duration_ns(), limit, None)
        },
        latency_only,
        cpu_process: None,
    }
}

pub(super) fn append_diagnosis_stack_requests(
    graph: &GraphBuilder,
    prepared: &PreparedReport,
    requests: &mut Vec<SymbolRequest>,
) {
    for &index in &prepared.selected_patterns {
        let group = &prepared.latency.patterns[index];
        if let Some(route) = representative_route(group)
            && let Some(BoundaryEvidence::Wake { site, .. }) = route.boundaries.first()
        {
            let caller = &graph.wake_sites[*site];
            append_stack_requests(
                caller.thread_id,
                caller.process_id,
                &caller.kernel_stack,
                &caller.user_stack,
                requests,
            );
        }
        for visit in expanded_visits(group) {
            let pattern = &group.visits[visit];
            for stack_node in diagnosis_stack_nodes(pattern) {
                let node = &graph.nodes[stack_node];
                append_stack_requests(
                    node.thread_id,
                    node.process_id,
                    &node.kernel_stack,
                    &node.user_stack,
                    requests,
                );
            }
            if material_states(pattern).contains(&StateKind::Wait) {
                for (_, contributor) in material_contributors(pattern, StateKind::Wait) {
                    if let Some(site) = contributor.wake_site {
                        let site = &graph.wake_sites[site];
                        if !site.has_waker {
                            append_stack_requests(
                                site.thread_id,
                                site.process_id,
                                &site.kernel_stack,
                                &site.user_stack,
                                requests,
                            );
                        }
                    }
                }
            }
            if material_states(pattern).contains(&StateKind::Ready) {
                let analysis = pattern
                    .ready
                    .as_deref()
                    .expect("selected READY visit was prepared");
                let direct = ranked_direct_threads(analysis);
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
                for (process_id, _, _) in material_saturated_processes(analysis) {
                    if let Some((_, site)) = top_saturated_site_for_process(analysis, process_id) {
                        append_site_requests(process_id, site.thread_id, site, requests);
                    }
                }
            }
        }
    }
}

pub(super) fn append_site_requests(
    process_id: i32,
    thread_id: u64,
    site: &CompetitorStack,
    requests: &mut Vec<SymbolRequest>,
) {
    append_stack_requests(
        thread_id,
        process_id,
        &site.kernel_stack,
        &site.user_stack,
        requests,
    );
}

pub(super) fn diagnosis_pattern_indices(patterns: &[LatencyPattern], limit: usize) -> Vec<usize> {
    let mut selected = Vec::new();
    let mut add_best = |metric: &dyn Fn(&LatencyPattern) -> u64| {
        if let Some(index) = (0..patterns.len())
            .max_by_key(|&index| (metric(&patterns[index]), patterns[index].total_span_ns))
            && !selected.contains(&index)
            && selected.len() < limit
        {
            selected.push(index);
        }
    };
    add_best(&|pattern| pattern.total_span_ns);
    add_best(&|pattern| pattern.p95_span_ns);
    add_best(&|pattern| pattern.max_span_ns);
    let mut remaining: Vec<_> = (0..patterns.len()).collect();
    remaining.sort_by_key(|&index| std::cmp::Reverse(patterns[index].total_span_ns));
    for index in remaining {
        if selected.len() == limit {
            break;
        }
        if !selected.contains(&index) {
            selected.push(index);
        }
    }
    selected
}

pub(super) fn material_states(pattern: &LatencyWork) -> Vec<StateKind> {
    material_state_kinds(pattern.times)
}

pub(super) fn material_state_kinds(times: StateTimes) -> Vec<StateKind> {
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

pub(super) fn material_contributors(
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

pub(super) fn diagnosis_stack_nodes(pattern: &LatencyWork) -> Vec<usize> {
    let mut nodes = Vec::new();
    for kind in material_states(pattern) {
        if kind == StateKind::Run {
            nodes.extend(material_contributors(pattern, kind).into_iter().filter_map(
                |(key, _)| {
                    preemption_assessment(
                        pattern,
                        key.process_id,
                        key.thread_id.expect("CPU contributors have a thread"),
                    )
                    .site
                    .map(|site| site.representative_node)
                },
            ));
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
