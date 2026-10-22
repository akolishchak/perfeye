use super::*;

// Follow the caller chain on this path. Delegates inherit the target's share;
// a return restores the caller's own status, so its later work is not attributed
// to the target.
pub(super) fn material_target_path(
    graph: &GraphBuilder,
    links: &GraphLinks,
    path: &[PathSegment],
    activation: usize,
) -> bool {
    let caller = &graph.wake_sites[activation];
    if graph.target_pids.contains(&caller.process_id) {
        return false;
    }
    let mut callers = vec![(caller.thread_id, false)];
    let mut total = 0_u128;
    let mut contribution = 0_u128;
    for segment in path {
        let node = &graph.nodes[segment.node];
        if callers.last().unwrap().0 != node.thread_id {
            if let Some(index) = callers.iter().position(|&(tid, _)| tid == node.thread_id) {
                callers.truncate(index + 1);
            } else {
                // A service can reply to a thread absent from this selected branch.
                // Its later work belongs to the recipient, including when that
                // thread also serves as a worker in other exchanges.
                let invoked = graph.is_target_node(node)
                    || (callers.last().unwrap().1
                        && !graph
                            .thread_wake_site_for_ready(node.id)
                            .is_some_and(|index| {
                                let site = &graph.wake_sites[index];
                                if links.reply_sites.contains(&index) {
                                    return true;
                                }
                                reply_stack(site)
                                    .is_some_and(|stack| links.reply_stacks.contains(&stack))
                            }));
                callers.push((node.thread_id, invoked));
            }
        }
        let duration = u128::from(segment.duration_ns());
        total += duration;
        if callers.last().unwrap().1 {
            contribution += duration;
        }
    }
    total > 0 && contribution * 20 >= total
}

/// Reconstruct the grouped contributions and p95 route for a collected finding.
/// Use the same graph that supplied the finding.
pub fn latency_finding_details(graph: &GraphBuilder, finding: &LatencyFinding) -> LatencyFindings {
    let links = graph_links(graph);
    let mut seen = HashSet::new();
    let mut trips: Vec<_> = graph
        .completed_call_paths()
        .filter(|trip| trip.client_process_id == finding.key.source_process_id)
        .collect();
    // One call can have several saved histories. Sorting before deduplication
    // keeps the greatest accumulated time for each occurrence.
    trips.sort_by_key(|trip| std::cmp::Reverse(graph.critical_path_ns(trip)));
    let paths = trips.into_iter().filter_map(|trip| {
        let path = graph.critical_path(trip);
        if !material_target_path(graph, &links, &path, trip.activation_wake_site) {
            return None;
        }
        let boundaries = path_boundaries(
            graph,
            &links,
            &path,
            trip.activation_wake_site,
            Some(trip.completion_wake_site),
        );
        if path_key(graph, trip.client_process_id, true, &boundaries).as_ref() != Some(&finding.key)
            || !seen.insert((
                trip.client_thread_id,
                trip.start_ns,
                trip.response_wake_ns,
                graph.wake_sites[trip.activation_wake_site].wakee_thread_id,
            ))
        {
            return None;
        }
        Some((path, trip.client_process_id, true, boundaries))
    });
    let mut latency = latency_patterns(graph, &links, paths);
    if let Some((_, path, boundaries)) = finding_path(graph, &links, finding)
        && let Some(pattern) = latency.patterns.first_mut()
    {
        // Keep the group-wide totals, but use the summary's same p95 occurrence
        // for route and node indices so its displayed details can be reproduced.
        pattern.routes.clear();
        pattern.routes.insert(
            boundary_thread_path(graph, &boundaries),
            ThreadRoute {
                count: pattern.count,
                boundaries,
                visits: path_visit_nodes(graph, &path),
            },
        );
    }
    latency
}

/// Reconstruct the p95 occurrence identified by a collected finding.
/// `graph` must supply the finding, and `links` must index that graph.
/// Returns the completed call, its timed states, and its ordered wake/block evidence.
pub fn finding_path<'a>(
    graph: &'a GraphBuilder,
    links: &GraphLinks,
    finding: &LatencyFinding,
) -> Option<(
    &'a crate::graph::RoundTrip,
    Vec<PathSegment>,
    Vec<BoundaryEvidence>,
)> {
    graph
        .completed_call_paths()
        .filter(|trip| {
            trip.start_ns == finding.start
                && trip.response_wake_ns == finding.end
                && trip.client_thread_id == finding.caller
                && graph.wake_sites[trip.activation_wake_site].wakee_thread_id == finding.worker
        })
        .filter_map(|trip| {
            let path = graph.critical_path(trip);
            if !material_target_path(graph, links, &path, trip.activation_wake_site) {
                return None;
            }
            let boundaries = path_boundaries(
                graph,
                links,
                &path,
                trip.activation_wake_site,
                Some(trip.completion_wake_site),
            );
            (path_key(graph, trip.client_process_id, true, &boundaries).as_ref()
                == Some(&finding.key))
            .then_some((trip, path, boundaries))
        })
        .max_by_key(|(trip, _, _)| graph.critical_path_ns(trip))
}

/// Group this target's completed paths and fallbacks using full raw wake/block stacks.
/// Each path must spend at least 5% of its time in the target or work it invokes.
/// Segment state times are sums across occurrences; no symbols or READY CPU scan are needed.
pub fn latency_findings(graph: &GraphBuilder) -> LatencyFindings {
    let links = graph_links(graph);
    let mut trips: Vec<_> = graph.completed_call_paths().collect();
    trips.sort_by_key(|trip| std::cmp::Reverse(graph.critical_path_ns(trip)));
    let round_trips = trips.into_iter().map(|trip| {
        let path = graph.critical_path(trip);
        let boundaries = path_boundaries(
            graph,
            &links,
            &path,
            trip.activation_wake_site,
            Some(trip.completion_wake_site),
        );
        (path, trip.client_process_id, true, boundaries)
    });
    let fallbacks = graph.confident_fallback_bursts().map(|burst| {
        let path = graph.fallback_critical_path(burst);
        let boundaries = path_boundaries(graph, &links, &path, burst.activation_wake_site, None);
        (path, burst.client_process_id, false, boundaries)
    });
    latency_patterns(graph, &links, round_trips.chain(fallbacks))
}

pub(super) fn boundary_stack(
    graph: &GraphBuilder,
    evidence: BoundaryEvidence,
) -> (i32, bool, &[u64]) {
    match evidence {
        BoundaryEvidence::Wake { site, .. } => {
            let site = &graph.wake_sites[site];
            let (user, frames) = if site.user_stack.is_empty() {
                (false, &site.kernel_stack)
            } else {
                (true, &site.user_stack)
            };
            (site.process_id, user, frames)
        }
        BoundaryEvidence::Block { node } => {
            let node = &graph.nodes[node];
            let (user, frames) = preferred_stack(node);
            (node.process_id, user, frames)
        }
    }
}

pub(super) fn path_boundaries(
    graph: &GraphBuilder,
    links: &GraphLinks,
    path: &[PathSegment],
    activation_wake_site: usize,
    completion_wake_site: Option<usize>,
) -> Vec<BoundaryEvidence> {
    let mut evidence = Vec::new();
    // RUN -> WAIT shares one blocking capture. Remember it to append the
    // boundary only once when both states occur in the path.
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
        // A RUN truncated at an earlier wake has not yet reached its blocking
        // switch. Only the portion reaching that switch supplies this boundary.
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
) -> Option<BoundarySignature> {
    let (kind, peer_process_id) = match evidence {
        BoundaryEvidence::Wake { kind, site } => (kind, graph.wake_sites[site].wakee_process_id),
        BoundaryEvidence::Block { .. } => (BoundaryKind::Block, 0),
    };
    let (process_id, user, frames) = boundary_stack(graph, evidence);
    let stack = raw_stack_signature(user, frames)?;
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
) -> Option<PathKey> {
    // Every boundary needs a captured stack. A missing capture cannot serve as
    // a common grouping key for otherwise unrelated calls.
    Some(PathKey {
        source_process_id,
        returns_to_source,
        boundaries: evidence
            .iter()
            .map(|&item| boundary_signature(graph, item))
            .collect::<Option<_>>()?,
    })
}

pub(super) fn latency_patterns(
    graph: &GraphBuilder,
    links: &GraphLinks,
    paths: impl IntoIterator<Item = (Vec<PathSegment>, i32, bool, Vec<BoundaryEvidence>)>,
) -> LatencyFindings {
    let mut patterns: HashMap<PathKey, LatencyGroup> = HashMap::new();
    let mut seen = HashSet::new();
    let mut incomplete_paths = 0;
    for (path, source_process_id, returns_to_source, boundary_path) in paths {
        let BoundaryEvidence::Wake { site, .. } = boundary_path[0] else {
            unreachable!("paths begin with their activation wake");
        };
        if !material_target_path(graph, links, &path, site) {
            continue;
        }
        let span_ns = path.iter().map(PathSegment::duration_ns).sum();
        let visit_nodes = path_visit_nodes(graph, &path);
        let thread_path = boundary_thread_path(graph, &boundary_path);
        let Some(key) = path_key(graph, source_process_id, returns_to_source, &boundary_path)
        else {
            incomplete_paths += 1;
            continue;
        };
        let site = &graph.wake_sites[site];
        if !seen.insert((
            key.clone(),
            path.first().map(|s| s.start_ns),
            path.last().map(|s| s.end_ns),
            site.thread_id,
            site.wakee_thread_id,
        )) {
            continue;
        }
        let pattern = patterns.entry(key).or_default();
        let route = pattern.routes.entry(thread_path).or_default();
        route.count += 1;
        route.boundaries = boundary_path;
        route.visits = visit_nodes;
        pattern.count += 1;
        pattern.total_span_ns = pattern.total_span_ns.saturating_add(span_ns);
        pattern.spans.push(span_ns);
        let mut visit = 0;
        let mut previous = None;
        // Align totals by position in the ordered visits. A later return to the
        // same thread gets its own position rather than merging all that thread's work.
        for segment in &path {
            if previous.is_some_and(|previous| starts_new_visit(graph, previous, segment)) {
                visit += 1;
            }
            previous = Some(segment);
            if pattern.visits.len() <= visit {
                pattern
                    .visits
                    .resize_with(visit + 1, LatencySegment::default);
            }
            add_contributor(graph, links, &mut pattern.visits[visit], segment);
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
    LatencyFindings {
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
    // A wake from B back to A starts another visit to A even if the timed states
    // happen to omit B. The route still records B as the waking thread.
    previous.thread_id != next.thread_id
        || (next.kind == StateKind::Ready
            && graph
                .thread_wake_site_for_ready(next.id)
                .is_some_and(|site| graph.wake_sites[site].thread_id != next.thread_id))
}

pub(super) fn path_visit_nodes(graph: &GraphBuilder, path: &[PathSegment]) -> Vec<usize> {
    let mut visits = Vec::new();
    let mut previous = None;
    for segment in path {
        if previous.is_none_or(|previous| starts_new_visit(graph, previous, segment)) {
            visits.push(segment.node);
        }
        previous = Some(segment);
    }
    visits
}

fn reply_stack(site: &crate::graph::WakeSite) -> Option<(i32, Option<u64>, u64)> {
    let user = !site.user_stack.is_empty();
    let frames = if user {
        &site.user_stack
    } else {
        &site.kernel_stack
    };
    if frames.len() < 3 {
        return None;
    }
    Some((
        site.process_id,
        (!user).then_some(site.thread_id),
        raw_stack_signature(user, frames)?,
    ))
}

/// Index same-thread states and full stacks observed at completed replies.
pub fn graph_links(graph: &GraphBuilder) -> GraphLinks {
    let mut links = GraphLinks {
        previous: vec![None; graph.nodes.len()],
        next: vec![None; graph.nodes.len()],
        reply_sites: graph
            .completed_call_paths()
            .map(|call| call.completion_wake_site)
            .collect(),
        reply_stacks: graph
            .completed_call_paths()
            .filter_map(|call| reply_stack(&graph.wake_sites[call.completion_wake_site]))
            .collect(),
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
    pattern: &mut LatencySegment,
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
    let stack_signature = stack_node.and_then(|id| {
        let node = &graph.nodes[id];
        let (user, frames) = preferred_stack(node);
        raw_stack_signature(user, frames)
    });
    // WAIT groups by its full blocking stack within a process. CPU and READY
    // remain thread-specific; each ordered visit keeps these groups separate.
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
    // A preemption capture belongs to the switch-out. A path that left this RUN
    // earlier through a wake cannot use that later capture as its CPU evidence.
    if node.kind == StateKind::Run
        && node.run_end == Some(RunEnd::Preempted)
        && node.end_ns == Some(segment.end_ns)
    {
        *pattern
            .preemptions_by_thread
            .entry((node.process_id, node.thread_id))
            .or_default() += 1;
        let (user, frames) = preferred_stack(node);
        if let Some(signature) = raw_stack_signature(user, frames) {
            let evidence = pattern
                .preemption_stacks
                .entry((node.process_id, node.thread_id, signature))
                .or_default();
            evidence.snapshots += 1;
            evidence.representative_node = node.id;
        }
    }
}

/// Find the preceding RUN containing a WAIT node's blocking stack.
/// `wait_node` and `links` must belong to `graph`; the caller supplies a WAIT node.
pub fn blocking_run(graph: &GraphBuilder, links: &GraphLinks, wait_node: usize) -> Option<usize> {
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

/// Extract each contributing READY interval and its internal thread identity.
pub fn ready_inputs(pattern: &LatencySegment) -> Vec<ReadyInput> {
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

/// Select the most frequent full preemption stack for one thread in a visit.
/// Counts include missing captures; stack selection includes single observations.
pub fn preemption_assessment(
    pattern: &LatencySegment,
    process_id: i32,
    thread_id: u64,
) -> PreemptionAssessment {
    let site = pattern
        .preemption_stacks
        .iter()
        .filter(|((pid, tid, _), _)| *pid == process_id && *tid == thread_id)
        .map(|(_, evidence)| evidence)
        .max_by_key(|site| (site.snapshots, std::cmp::Reverse(site.representative_node)));
    PreemptionAssessment {
        site: site.cloned(),
        preemptions: pattern
            .preemptions_by_thread
            .get(&(process_id, thread_id))
            .copied()
            .unwrap_or(0),
    }
}
