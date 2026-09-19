use super::*;

struct RenderContext<'a> {
    inventory: &'a Inventory,
    graph: &'a GraphBuilder,
    histories: &'a HashMap<usize, WakeHistory>,
    resolved: &'a HashMap<SymbolRequest, &'a Option<String>>,
}

pub(super) fn expanded_visits(pattern: &LatencyPattern) -> Vec<usize> {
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
                    || work.times.total_ns().saturating_mul(100)
                        >= pattern
                            .total_span_ns
                            .saturating_mul(MATERIAL_CONTRIBUTOR_PERCENT))
        })
        .map(|(index, _)| index)
        .collect()
}

pub(super) fn displayed_visits(pattern: &LatencyPattern, omit_small: bool) -> Vec<usize> {
    let populated: Vec<_> = pattern
        .visits
        .iter()
        .enumerate()
        .filter(|(_, work)| work.times.total_ns() > 0)
        .map(|(index, _)| index)
        .collect();
    if !omit_small || populated.len() <= 2 {
        return populated;
    }
    let first = populated[0];
    let last = *populated.last().expect("populated visits are not empty");
    populated
        .into_iter()
        .filter(|&index| {
            index == first
                || index == last
                || pattern.visits[index].times.total_ns().saturating_mul(100)
                    >= pattern
                        .total_span_ns
                        .saturating_mul(MATERIAL_CONTRIBUTOR_PERCENT)
        })
        .collect()
}

pub(super) fn representative_route(pattern: &LatencyPattern) -> Option<&ThreadRoute> {
    pattern
        .routes
        .iter()
        .max_by(|(left, a), (right, b)| a.count.cmp(&b.count).then_with(|| left.cmp(right)))
        .map(|(_, route)| route)
}

pub(super) fn visit_summary(work: &LatencyWork, count: usize, total_ns: u64) -> String {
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

pub(super) fn print_latency_diagnoses(
    inventory: &Inventory,
    graph: &GraphBuilder,
    prepared: &PreparedReport,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
    println!("{}", color("TOP LATENCY CANDIDATES", BOLD));
    for (rank, &index) in prepared.selected_patterns.iter().enumerate() {
        if rank > 0 {
            println!();
        }
        let pattern = &prepared.latency.patterns[index];
        println!(
            "  {} {} occurrence(s) — average {}; p95 {}; worst {}; total impact {}",
            color(format_args!("#{:<2}", rank + 1), BOLD),
            pattern.count,
            color(
                format_duration(pattern.total_span_ns / pattern.count.max(1) as u64),
                BOLD
            ),
            format_duration(pattern.p95_span_ns),
            format_duration(pattern.max_span_ns),
            format_duration(pattern.total_span_ns),
        );
        let Some(route) = representative_route(pattern) else {
            continue;
        };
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
        let expanded = diagnosed_visits(pattern);
        let displayed = displayed_visits(pattern, route.visits.len() > 32);
        let mut next_visit = 0;
        for &visit in &displayed {
            let Some((&receiver, work)) = route.visits.get(visit).zip(pattern.visits.get(visit))
            else {
                continue;
            };
            if visit > next_visit {
                let omitted_ns: u64 = pattern.visits[next_visit..visit]
                    .iter()
                    .map(|work| work.times.total_ns())
                    .sum();
                println!(
                    "      {} … {} smaller phase(s) omitted — {} per occurrence …",
                    color("→", THREAD),
                    visit - next_visit,
                    format_duration(omitted_ns / pattern.count.max(1) as u64),
                );
            }
            println!(
                "      {} {} — {}",
                color("→", THREAD),
                label(receiver),
                visit_summary(work, pattern.count, pattern.total_span_ns)
            );
            if expanded.contains(&visit) {
                print_visit_evidence(
                    &RenderContext {
                        inventory,
                        graph,
                        histories: &prepared.histories,
                        resolved: &resolved,
                    },
                    work,
                    receiver,
                    pattern.count,
                    prepared.scheduling.get(&(index, visit)),
                );
            }
            next_visit = visit + 1;
        }
        if next_visit < pattern.visits.len() {
            let omitted_ns: u64 = pattern.visits[next_visit..]
                .iter()
                .map(|work| work.times.total_ns())
                .sum();
            println!(
                "      {} … {} smaller phase(s) omitted — {} per occurrence …",
                color("→", THREAD),
                pattern.visits.len() - next_visit,
                format_duration(omitted_ns / pattern.count.max(1) as u64),
            );
        }
        if let Some((_, completion)) = wakes
            .iter()
            .find(|(kind, _)| *kind == BoundaryKind::Completion)
        {
            println!(
                "      {} {} — completion",
                color("→", THREAD),
                label((completion.wakee_process_id, completion.wakee_thread_id))
            );
        } else {
            println!("        fallback ends when the target blocks");
        }
    }
    if prepared.latency.patterns.is_empty() {
        println!("  No reconstructable critical path is available.");
    }
    if prepared.latency.incomplete_paths > 0 {
        println!(
            "  {}",
            color(
                format_args!(
                    "{} episode(s) omitted: at least one wake or blocking stack was missing.",
                    prepared.latency.incomplete_paths,
                ),
                WARNING
            )
        );
    }
    println!();
}

fn print_visit_evidence(
    context: &RenderContext<'_>,
    work: &LatencyWork,
    displayed_thread: (i32, u64),
    count: usize,
    scheduling: Option<&SchedulingAnalysis>,
) {
    let RenderContext {
        inventory,
        graph,
        histories,
        resolved,
    } = context;
    for kind in material_states(work) {
        if kind == StateKind::Ready {
            print_scheduling_competition(
                inventory,
                graph,
                work,
                count,
                scheduling.expect("selected READY visit was prepared"),
                resolved,
            );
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
                if let Some(site) = &assessment.site {
                    let node = &graph.nodes[site.representative_node];
                    if has_resolved_frame(
                        node.thread_id,
                        node.process_id,
                        preferred_stack(node).1,
                        resolved,
                    ) {
                        print_preemption_action_stack(graph, site, &assessment, resolved);
                    } else {
                        print_insufficient_preemption_evidence(&assessment);
                    }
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
                                &waker.user_stack,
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
                    if let Some(history) = histories.get(&contributor.representative_node) {
                        println!("          wake stack:");
                        print_compact_stack(
                            waker.thread_id,
                            waker.process_id,
                            &waker.kernel_stack,
                            &waker.user_stack,
                            resolved,
                            "            ",
                        );
                        println!(
                            "          preceding waker activity (context only; no earlier request connection was observed):"
                        );
                        println!(
                            "          nested times overlap the target wait; do not add them to it"
                        );
                        for step in &history.steps {
                            println!(
                                "            {} — CPU {} + READY {} + WAIT {} within the target wait",
                                thread_label(inventory, graph, step.process_id, step.thread_id),
                                format_duration(step.cpu_ns),
                                format_duration(step.ready_ns),
                                format_duration(step.wait_ns),
                            );
                            if !step.block_kernel_stack.is_empty()
                                || !step.block_user_stack.is_empty()
                            {
                                println!("              blocking stack:");
                                print_compact_stack(
                                    step.thread_id,
                                    step.process_id,
                                    &step.block_kernel_stack,
                                    &step.block_user_stack,
                                    resolved,
                                    "                ",
                                );
                            }
                            if let Some(wake) = &step.incoming_wake {
                                if wake.waker_thread_id.is_some() {
                                    println!(
                                        "              resumed by {}",
                                        thread_label(
                                            inventory,
                                            graph,
                                            wake.process_id,
                                            wake.thread_id
                                        )
                                    );
                                } else {
                                    println!("              resumed without a waking thread");
                                }
                                print_compact_stack(
                                    wake.thread_id,
                                    wake.process_id,
                                    &wake.kernel_stack,
                                    &wake.user_stack,
                                    resolved,
                                    "                ",
                                );
                            }
                        }
                    }
                } else if reason.is_none() {
                    println!("          wake source not observed");
                }
            }
        }
    }
}

pub(super) fn wait_resume_reason(contributor: &Contributor) -> Option<&'static str> {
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

pub(super) fn print_action_stack(
    graph: &GraphBuilder,
    stack_node: usize,
    resolved: &HashMap<SymbolRequest, &Option<String>>,
) {
    let node = &graph.nodes[stack_node];
    let (user, _) = preferred_stack(node);
    if !user
        && !has_resolved_stack(
            node.thread_id,
            node.process_id,
            &node.kernel_stack,
            &node.user_stack,
            resolved,
        )
    {
        println!("          code not localized: captured kernel stack has no resolved frame");
        return;
    }
    print_compact_stack(
        node.thread_id,
        node.process_id,
        &node.kernel_stack,
        &node.user_stack,
        resolved,
        "          ",
    );
}

pub(super) fn print_preemption_action_stack(
    graph: &GraphBuilder,
    evidence: &PreemptionEvidence,
    assessment: &PreemptionAssessment,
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
        &node.kernel_stack,
        &node.user_stack,
        resolved,
        "          ",
    );
}

pub(super) fn print_insufficient_preemption_evidence(assessment: &PreemptionAssessment) {
    if assessment.preemptions == 0 {
        println!("        CPU code not localized: no preemption stack was observed");
        return;
    }
    println!(
        "        CPU code not localized: no resolved stack at {} observed preemption(s)",
        assessment.preemptions,
    );
}

pub(super) fn print_cross_process_contributors(
    inventory: &Inventory,
    graph: &GraphBuilder,
    report: &CrossProcessReport,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<String>],
) {
    let dependencies = ranked_dependency_impacts(report);
    let competition = ranked_competing_processes(
        &report.competition,
        graph.target_pid,
        report.target_ready_ns,
    );
    if dependencies.is_empty() && competition.is_empty() {
        return;
    }
    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
    let process_cpu: HashMap<_, _> = inventory
        .process_summaries()
        .into_iter()
        .map(|process| (process.process_id, process.cpu_ns))
        .collect();

    println!("{}", color("CROSS-PROCESS CONTRIBUTORS", BOLD));
    if !dependencies.is_empty() {
        println!("  Dependency time on reconstructed target paths:");
        for (pid, impact) in dependencies.into_iter().take(REPORTED_CONTRIBUTOR_COUNT) {
            println!(
                "  {} {} (pid {}) — {} path time: CPU {} + READY {} + WAIT {}; {} total process CPU",
                color("→", THREAD),
                graph.process_name(pid),
                pid,
                color(format_duration(impact.times.total_ns()), BOLD),
                color(format_duration(impact.times.run_ns), CPU),
                color(format_duration(impact.times.ready_ns), READY),
                color(format_duration(impact.times.wait_ns), WAIT),
                format_duration(process_cpu.get(&pid).copied().unwrap_or(0)),
            );
            let site = if impact.times.run_ns >= impact.times.wait_ns {
                impact
                    .cpu_site
                    .as_ref()
                    .map(|site| site.representative_node)
                    .or(impact.wait_node)
            } else {
                impact.wait_node.or_else(|| {
                    impact
                        .cpu_site
                        .as_ref()
                        .map(|site| site.representative_node)
                })
            };
            if let Some(node) = site {
                let node = &graph.nodes[node];
                println!(
                    "      observed site on {}",
                    thread_label(inventory, graph, node.process_id, node.thread_id)
                );
                print_compact_stack(
                    node.thread_id,
                    node.process_id,
                    &node.kernel_stack,
                    &node.user_stack,
                    &resolved,
                    "      ",
                );
            }
        }
    }
    if !competition.is_empty() {
        println!(
            "  CPU competition while target threads were READY ({} cumulative target READY):",
            format_duration(report.target_ready_ns)
        );
        for (pid, saturated_ns, direct_ns) in
            competition.into_iter().take(REPORTED_CONTRIBUTOR_COUNT)
        {
            println!(
                "  {} {} (pid {}) — {} aggregate CPU while all observed CPUs were busy; {} immediately after direct displacement; {} total process CPU",
                color("→", THREAD),
                graph.process_name(pid),
                pid,
                color(format_duration(saturated_ns), CPU),
                color(format_duration(direct_ns), READY),
                format_duration(process_cpu.get(&pid).copied().unwrap_or(0)),
            );
            if let Some(site) = top_competition_site(&report.competition, pid) {
                println!(
                    "      strongest observed site: {} sample(s) across {} thread(s)",
                    site.snapshots,
                    site.thread_ids.len()
                );
                print_compact_stack(
                    site.thread_id,
                    pid,
                    &site.kernel_stack,
                    &site.user_stack,
                    &resolved,
                    "      ",
                );
            }
        }
    }
    println!();
}
