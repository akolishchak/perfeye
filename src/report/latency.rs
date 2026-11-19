use super::*;

pub fn reported_stack_requests(
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    prepared: &PreparedReport,
) -> Vec<SymbolRequest> {
    let mut requests = cpu_stack_requests(trace_index, &prepared.cpu);
    append_diagnosis_stack_requests(graph, prepared, &mut requests);
    let mut seen = HashSet::new();
    requests.retain(|request| seen.insert(*request));
    requests
}

pub fn prepare_analysis(
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    limit: usize,
    scheduling: Option<&SchedulingIndex<'_>>,
    measured: &[ThreadCpuUsage],
) -> PreparedReport {
    let latency = latency_findings(graph);
    let selected = diagnosis_pattern_indices(&latency.patterns, limit);
    prepare_report(
        trace_index,
        latency,
        selected,
        None,
        scheduling,
        prepare_cpu_report(measured, trace_index.duration_ns(), limit, None),
    )
}

pub fn prepare_latency_details(
    trace_index: &TraceIndex,
    finding: &perfeye::CallGroup<'_>,
    scheduling: Option<&SchedulingIndex<'_>>,
) -> PreparedReport {
    prepare_report(
        trace_index,
        LatencyFindings {
            patterns: vec![finding.details()],
            incomplete_paths: 0,
        },
        vec![0],
        Some(finding.route().to_vec()),
        scheduling,
        CpuReport::default(),
    )
}

pub fn prepare_automatic_cpu_analysis(
    trace_index: &TraceIndex,
    measured: &[ThreadCpuUsage],
    limit: usize,
    pid: i32,
) -> PreparedReport {
    PreparedReport {
        cpu: prepare_cpu_report(measured, trace_index.duration_ns(), limit, Some(pid)),
        latency: LatencyFindings::default(),
        selected_patterns: Vec::new(),
        evidence: Vec::new(),
        p95_route: None,
        cpu_process: Some(pid),
    }
}

fn prepare_report(
    trace_index: &TraceIndex,
    latency: LatencyFindings,
    selected_patterns: Vec<usize>,
    p95_route: Option<Vec<(i32, u64)>>,
    scheduling: Option<&SchedulingIndex<'_>>,
    cpu: CpuReport,
) -> PreparedReport {
    let mut evidence: Vec<_> = selected_patterns
        .iter()
        .map(|&index| latency.patterns[index].evidence())
        .collect();
    if !evidence.is_empty() {
        let owned;
        let index = match scheduling {
            Some(index) => index,
            None => {
                owned = SchedulingIndex::new(trace_index);
                &owned
            }
        };
        for work in &mut evidence {
            if material_states(work).contains(&StateKind::Ready) {
                index.analyze_segment(work);
            }
        }
    }
    PreparedReport {
        latency,
        selected_patterns,
        evidence,
        cpu,
        p95_route,
        cpu_process: None,
    }
}

pub(super) fn append_diagnosis_stack_requests(
    graph: &GraphBuilder,
    prepared: &PreparedReport,
    requests: &mut Vec<SymbolRequest>,
) {
    for (&index, pattern) in prepared.selected_patterns.iter().zip(&prepared.evidence) {
        let group = &prepared.latency.patterns[index];
        if let Some(route) = prepared.route(group)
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
                        append_site_requests(evidence.process_id, competing_thread, site, requests);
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

pub(super) fn diagnosis_pattern_indices(patterns: &[LatencyGroup], limit: usize) -> Vec<usize> {
    // Findings are already ordered by summed path time.
    (0..patterns.len().min(limit)).collect()
}

pub(super) fn material_states(pattern: &LatencySegment) -> Vec<StateKind> {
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
    pattern: &LatencySegment,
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

pub(super) fn diagnosis_stack_nodes(pattern: &LatencySegment) -> Vec<usize> {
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
