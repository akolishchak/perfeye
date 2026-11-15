use super::*;

struct RenderContext<'a> {
    trace_index: &'a TraceIndex,
    graph: &'a GraphBuilder,
    resolved: &'a HashMap<SymbolRequest, &'a Option<Symbol>>,
}

pub(super) fn representative_route(pattern: &LatencyGroup) -> Option<&ThreadRoute> {
    pattern.representative_route()
}

pub(super) fn path_thread_label(
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    thread: (i32, u64),
    work: Option<&LatencySegment>,
    count: usize,
) -> String {
    if count == 1 {
        return thread_label(trace_index, graph, thread.0, thread.1);
    }
    let mut threads: Vec<_> = work
        .into_iter()
        .flat_map(|work| {
            work.contributors
                .keys()
                .filter(|key| key.process_id == thread.0)
                .filter_map(|key| key.thread_id)
        })
        .collect();
    threads.sort_unstable();
    threads.dedup();
    if threads.len() == 1 {
        return thread_label(trace_index, graph, thread.0, threads[0]);
    }
    let mut label = format!("{} (pid {})", graph.process_name(thread.0), thread.0);
    if threads.len() > 3 {
        label.push_str(&format!(", {} threads", threads.len()));
    } else if !threads.is_empty() {
        let tids = threads
            .iter()
            .map(|&tid| trace_index.native_thread_id(tid).to_string())
            .collect::<Vec<_>>()
            .join(", ");
        label.push_str(&format!(", tids {tids}"));
    }
    label
}

pub(super) fn visit_summary(work: &LatencySegment, count: usize, total_ns: u64) -> String {
    let largest = work
        .times
        .run_ns
        .max(work.times.ready_ns)
        .max(work.times.wait_ns);
    let parts: Vec<_> = [StateKind::Run, StateKind::Ready, StateKind::Wait]
        .into_iter()
        .filter(|kind| work.times.get(*kind) > 0)
        .map(|kind| {
            let text = format!(
                "{} {}",
                if kind == StateKind::Run {
                    "CPU"
                } else {
                    kind.label()
                },
                format_duration(work.times.get(kind) / count.max(1) as u64)
            );
            color(
                if work.times.get(kind) == largest {
                    format!("[{text}]")
                } else {
                    text
                },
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
    trace_index: &TraceIndex,
    graph: &GraphBuilder,
    prepared: &PreparedReport,
    symbol_requests: &[SymbolRequest],
    symbols: &[Option<Symbol>],
) {
    let resolved: HashMap<_, _> = symbol_requests.iter().copied().zip(symbols).collect();
    println!(
        "{}",
        color(
            if prepared.latency_only {
                "COMPLETED LATENCY PATHS"
            } else {
                "TOP LATENCY CANDIDATES"
            },
            BOLD,
        )
    );
    for (rank, &index) in prepared.selected_patterns.iter().enumerate() {
        if rank > 0 {
            println!();
        }
        let pattern = &prepared.latency.patterns[index];
        let Some(route) = representative_route(pattern) else {
            continue;
        };
        let fallback = if route.boundaries.iter().any(|boundary| {
            matches!(
                boundary,
                BoundaryEvidence::Wake {
                    kind: BoundaryKind::Completion,
                    ..
                }
            )
        }) {
            ""
        } else {
            " — fallback (no reply captured)"
        };
        println!(
            "  {} {} occurrence(s) — average {}; p95 {}; worst {}; total impact {}{fallback}",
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
        println!(
            "      {}",
            color(
                "Step times are averages per occurrence, summed across the listed threads. Untimed steps are recorded waking threads.",
                DIM
            )
        );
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
        let label = |thread: (i32, u64), work: Option<&LatencySegment>| {
            let role = if thread == caller {
                "caller "
            } else if graph.target_pids.contains(&thread.0) {
                "target "
            } else {
                ""
            };
            color(
                format_args!(
                    "{role}{}",
                    path_thread_label(trace_index, graph, thread, work, pattern.count)
                ),
                THREAD,
            )
        };
        println!("      {}", label(caller, None));
        println!("        {}", color("caller stack:", DIM));
        print_compact_stack(
            activation.thread_id,
            activation.process_id,
            &activation.kernel_stack,
            &activation.user_stack,
            &resolved,
            "          ",
        );
        let mut last_thread = caller;
        for (&node_id, work) in route.visits.iter().zip(&pattern.visits) {
            let node = &graph.nodes[node_id];
            let receiver = (node.process_id, node.thread_id);
            // A wait can be the selected timed branch even though another thread ends it.
            if let Some(site) = graph.thread_wake_site_for_ready(node_id) {
                let site = &graph.wake_sites[site];
                let waker = (site.process_id, site.thread_id);
                if waker != last_thread {
                    println!("      {} {}", color("→", THREAD), label(waker, None));
                }
            }
            println!(
                "      {} {} — {}",
                color("→", THREAD),
                label(receiver, Some(work)),
                visit_summary(work, pattern.count, pattern.total_span_ns)
            );
            last_thread = receiver;
        }
        if let Some((_, completion)) = wakes
            .iter()
            .find(|(kind, _)| *kind == BoundaryKind::Completion)
        {
            let waker = (completion.process_id, completion.thread_id);
            if waker != last_thread {
                println!("      {} {}", color("→", THREAD), label(waker, None));
            }
            println!(
                "      {} {} — completion",
                color("→", THREAD),
                label(
                    (completion.wakee_process_id, completion.wakee_thread_id),
                    None
                )
            );
        } else {
            println!("        fallback ends when the target blocks");
        }
        println!("      Evidence across the path (averages per occurrence):");
        let work = &prepared.evidence[rank];
        print_visit_evidence(
            &RenderContext {
                trace_index,
                graph,
                resolved: &resolved,
            },
            work,
            caller,
            pattern.count,
            work.ready.as_deref(),
        );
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
    work: &LatencySegment,
    displayed_thread: (i32, u64),
    count: usize,
    scheduling: Option<&ReadyEvidence>,
) {
    let RenderContext {
        trace_index,
        graph,
        resolved,
    } = context;
    for kind in material_states(work) {
        println!(
            "        {} total: {} per occurrence",
            color(
                if kind == StateKind::Run {
                    "CPU"
                } else {
                    kind.label()
                },
                state_color(kind)
            ),
            format_duration(work.times.get(kind) / count.max(1) as u64),
        );
        if kind == StateKind::Ready {
            print_scheduling_competition(
                trace_index,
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
                    "        evidence from {} — {} {} per occurrence",
                    color(
                        thread_label(trace_index, graph, node.process_id, node.thread_id),
                        THREAD
                    ),
                    format_duration(contributor.total_ns / count.max(1) as u64),
                    if kind == StateKind::Run {
                        "CPU"
                    } else {
                        kind.label()
                    },
                );
            }
            if kind == StateKind::Run {
                let assessment = preemption_assessment(
                    work,
                    key.process_id,
                    key.thread_id.expect("CPU contributors have a thread"),
                );
                if let Some(site) = &assessment.site {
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
                                &waker.user_stack,
                                resolved,
                                "            ",
                            );
                        } else if reason.is_none() {
                            println!("          wake observed; causal source unavailable");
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
        WakeReason::ThreadExit => Some("resumed for thread exit"),
        WakeReason::InterruptContext => Some("wake ran in interrupt context"),
        WakeReason::Other(_) => Some("resumed for another scheduler-reported reason"),
        WakeReason::Awakened => None,
    }
}

pub(super) fn print_action_stack(
    graph: &GraphBuilder,
    stack_node: usize,
    resolved: &HashMap<SymbolRequest, &Option<Symbol>>,
) {
    let node = &graph.nodes[stack_node];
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
    resolved: &HashMap<SymbolRequest, &Option<Symbol>>,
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
        "        CPU code not localized: no stack captured at {} observed preemption(s)",
        assessment.preemptions,
    );
}
