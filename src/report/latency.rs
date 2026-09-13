use super::*;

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

pub(super) fn append_boundary_requests(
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
    inventory: &Inventory,
    graph: &GraphBuilder,
    limit: usize,
    grouping_requests: &[SymbolRequest],
    grouping_symbols: &[Option<String>],
) -> PreparedReport {
    let resolved: HashMap<_, _> = grouping_requests
        .iter()
        .copied()
        .zip(grouping_symbols)
        .collect();
    let latency = latency_candidates(graph, &resolved);
    let selected_patterns = diagnosis_pattern_indices(&latency.patterns, limit);
    let index = SchedulingIndex::new(inventory);
    let mut scheduling = HashMap::new();
    for &pattern_index in &selected_patterns {
        let pattern = &latency.patterns[pattern_index];
        for visit_index in expanded_visits(pattern) {
            let visit = &pattern.visits[visit_index];
            if material_states(visit).contains(&StateKind::Ready) {
                scheduling.insert(
                    (pattern_index, visit_index),
                    index.analyze(inventory, &ready_inputs(visit)),
                );
            }
        }
    }
    PreparedReport {
        latency,
        selected_patterns,
        scheduling,
        cpu: prepare_cpu_report(graph, inventory.duration_ns(), limit),
    }
}

pub(super) fn latency_candidates(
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

pub(super) fn append_diagnosis_stack_requests(
    graph: &GraphBuilder,
    prepared: &PreparedReport,
    requests: &mut Vec<SymbolRequest>,
) {
    for &index in &prepared.selected_patterns {
        let group = &prepared.latency.patterns[index];
        for visit in expanded_visits(group) {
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
                let analysis = prepared
                    .scheduling
                    .get(&(index, visit))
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

pub(super) fn boundary_stack(
    graph: &GraphBuilder,
    evidence: BoundaryEvidence,
) -> (u64, i32, bool, &[u64]) {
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

pub(super) fn append_site_requests(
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

pub(super) fn diagnosis_pattern_indices(patterns: &[LatencyPattern], limit: usize) -> Vec<usize> {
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
    add_best(&|pattern| pattern.p95_span_ns);
    add_best(&|pattern| pattern.max_span_ns);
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

pub(super) fn best_pattern_index(
    patterns: &[LatencyPattern],
    metric: &dyn Fn(&LatencyPattern) -> u64,
) -> Option<usize> {
    (0..patterns.len())
        .max_by_key(|&index| (metric(&patterns[index]), patterns[index].total_span_ns))
}

pub(super) fn path_boundaries(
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

pub(super) fn boundary_signature(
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

pub(super) fn path_key(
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

pub(super) fn latency_patterns(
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
        let visit_threads = path_visit_threads(graph, &path);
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
        route.boundaries = boundary_path;
        route.visits = visit_threads;
        pattern.count += 1;
        pattern.total_span_ns = pattern.total_span_ns.saturating_add(span_ns);
        pattern.spans.push(span_ns);
        let mut visit = 0;
        let mut previous = None;
        for segment in &path {
            if previous.is_some_and(|previous| starts_new_visit(graph, previous, segment)) {
                visit += 1;
            }
            previous = Some(segment);
            if pattern.visits.len() <= visit {
                pattern.visits.resize_with(visit + 1, LatencyWork::default);
            }
            add_contributor(graph, &links, &mut pattern.visits[visit], segment, resolved);
        }
    }
    let mut patterns: Vec<_> = patterns
        .into_values()
        .map(|mut pattern| {
            pattern.spans.sort_unstable();
            pattern.p95_span_ns = percentile_sorted(&pattern.spans, 0.95);
            pattern.max_span_ns = pattern.spans.last().copied().unwrap_or(0);
            pattern
        })
        .collect();
    patterns.sort_by_key(|pattern| std::cmp::Reverse(pattern.total_span_ns));
    LatencyCandidates {
        patterns,
        incomplete_paths,
    }
}

pub(super) fn starts_new_visit(
    graph: &GraphBuilder,
    previous: &PathSegment,
    next: &PathSegment,
) -> bool {
    let previous = &graph.nodes[previous.node];
    let next = &graph.nodes[next.node];
    previous.thread_id != next.thread_id
}

pub(super) fn path_visit_threads(graph: &GraphBuilder, path: &[PathSegment]) -> Vec<(i32, u64)> {
    let mut visits = Vec::new();
    let mut previous = None;
    for segment in path {
        if previous.is_none_or(|previous| starts_new_visit(graph, previous, segment)) {
            let node = &graph.nodes[segment.node];
            visits.push((node.process_id, node.thread_id));
        }
        previous = Some(segment);
    }
    visits
}

pub(super) fn graph_links(graph: &GraphBuilder) -> GraphLinks {
    let mut links = GraphLinks {
        previous: vec![None; graph.nodes.len()],
        next: vec![None; graph.nodes.len()],
    };
    for edge in &graph.edges {
        match edge.kind {
            EdgeKind::Continuation => {
                links.previous[edge.to] = Some(edge.from);
                links.next[edge.from] = Some(edge.to);
            }
            EdgeKind::Wake(_) => {}
        }
    }
    links
}

pub(super) fn collapsed_thread_path(
    threads: impl IntoIterator<Item = (i32, u64)>,
) -> Vec<(i32, u64)> {
    let mut path = Vec::new();
    for thread in threads {
        if path.last() != Some(&thread) {
            path.push(thread);
        }
    }
    path
}

pub(super) fn boundary_thread_path(
    graph: &GraphBuilder,
    boundaries: &[BoundaryEvidence],
) -> Vec<(i32, u64)> {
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

pub(super) fn add_contributor(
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
            .get(node.id)
            .and_then(|previous| previous.map(|id| &graph.nodes[id]))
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
        if let Some(signature) = raw_stack_signature(user, frames, frames.len()) {
            let evidence = pattern
                .preemption_stacks
                .entry((node.process_id, node.thread_id, signature))
                .or_default();
            evidence.snapshots += 1;
            evidence.representative_node = node.id;
        }
    }
}

pub(super) fn blocking_run(
    graph: &GraphBuilder,
    links: &GraphLinks,
    wait_node: usize,
) -> Option<usize> {
    links
        .previous
        .get(wait_node)
        .copied()
        .flatten()
        .filter(|&node| {
            graph.nodes[node].kind == StateKind::Run
                && graph.nodes[node].thread_id == graph.nodes[wait_node].thread_id
        })
}

pub(super) fn wait_wake_site(
    graph: &GraphBuilder,
    links: &GraphLinks,
    wait_node: usize,
) -> Option<usize> {
    let resumed = links.next.get(wait_node).copied().flatten()?;
    graph.wake_site_for_ready(resumed)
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

pub(super) fn ready_inputs(pattern: &LatencyWork) -> Vec<ReadyInput> {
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

pub(super) fn preemption_assessment(
    graph: &GraphBuilder,
    pattern: &LatencyWork,
    process_id: i32,
    thread_id: u64,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) -> PreemptionAssessment {
    let mut sites: HashMap<u64, PreemptionEvidence> = HashMap::new();
    for evidence in pattern
        .preemption_stacks
        .iter()
        .filter(|((pid, tid, _), _)| *pid == process_id && *tid == thread_id)
        .map(|(_, evidence)| evidence)
    {
        let node = &graph.nodes[evidence.representative_node];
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
        site.snapshots += evidence.snapshots;
        if evidence.representative_node >= site.representative_node {
            site.representative_node = evidence.representative_node;
            site.has_code = has_resolved_frame(node.thread_id, node.process_id, frames, resolved);
        }
    }
    let site = sites
        .into_values()
        .filter(|site| site.has_code)
        .max_by_key(|site| (site.snapshots, std::cmp::Reverse(site.representative_node)));
    PreemptionAssessment {
        site,
        preemptions: pattern
            .preemptions_by_thread
            .get(&(process_id, thread_id))
            .copied()
            .unwrap_or(0),
    }
}

#[cfg(test)]
pub(super) fn raw_preemption_assessment(
    pattern: &LatencyWork,
    process_id: i32,
    thread_id: u64,
) -> PreemptionAssessment {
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
        })
        .cloned();
    PreemptionAssessment {
        site,
        preemptions: pattern
            .preemptions_by_thread
            .get(&(process_id, thread_id))
            .copied()
            .unwrap_or(0),
    }
}

pub(super) fn diagnosis_stack_nodes(pattern: &LatencyWork) -> Vec<usize> {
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
