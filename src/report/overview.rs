use super::*;
use perfeye::{Analysis, Trace};

#[derive(Clone)]
struct Site {
    pid: i32,
    tid: u64,
    kernel: Vec<u64>,
    user: Vec<u64>,
}

struct LatencyRow {
    path: Vec<String>,
    count: usize,
    total: u64,
    median: u64,
    p95: u64,
    worst: u64,
    unlinked_wait: u64,
    times: StateTimes,
    dominant: Option<String>,
    largest_segment: Option<String>,
    site: Option<Site>,
    call: Site,
}

struct CpuRow {
    pid: i32,
    process: String,
    thread: String,
    cpu: u64,
    process_cpu: u64,
    burst_p95: u64,
    burst_worst: u64,
    displaced: u64,
    site: Option<Site>,
    site_samples: usize,
    preemptions: usize,
    trigger: String,
}

pub fn print_overview(
    trace: &Trace,
    analysis: &Analysis<'_>,
    repeated: &[perfeye::CallGroup<'_>],
    cpu_pids: &[i32],
    cpu_thread_limit: usize,
) {
    let trace_index = trace.index();
    let mut latency = latency_rows(trace_index, analysis, repeated);
    let mut cpu = cpu_rows(trace, cpu_pids, cpu_thread_limit.min(2));
    let mut requests = Vec::new();
    for site in latency
        .iter()
        .filter_map(|row| row.site.as_ref())
        .chain(latency.iter().map(|row| &row.call))
        .chain(cpu.iter().filter_map(|row| row.site.as_ref()))
    {
        requests.extend(
            site.kernel
                .iter()
                .take(18)
                .chain(site.user.iter().take(12))
                .map(|&address| SymbolRequest {
                    thread_id: site.tid,
                    process_id: site.pid,
                    address,
                }),
        );
    }
    let mut seen = HashSet::new();
    requests.retain(|request| seen.insert(*request));
    let symbols = trace
        .prepared_trace()
        .resolve_with(&requests, &mut |message| {
            eprintln!("perfeye: {message}");
        })
        .unwrap_or_else(|error| {
            eprintln!("perfeye: overview symbols unavailable: {error}");
            vec![None; requests.len()]
        });
    let resolved: HashMap<_, _> = requests.into_iter().zip(symbols).collect();
    let mut detail_rank = HashMap::new();
    for (index, &pid) in cpu_pids.iter().enumerate() {
        detail_rank.insert(pid, repeated.len() + index + 1);
    }
    println!("\n{}", color("LATENCY", BOLD));
    println!(
        "  Completed wake-linked calls ranked by total time; target and invoked work contribute at least 5% of each path. Overlapping calls are not additive."
    );
    println!(
        "  {}",
        color(
            "CPU/READY/WAIT are totals across occurrences; paths and segment evidence show the p95 occurrence.",
            DIM
        )
    );
    println!(
        "  [sequence] × count folds adjacent repeats. Long routes show their ends; details retain every step."
    );
    if latency.is_empty() {
        println!("  No completed call meets the target-share and boundary-stack requirements.");
    }
    for (index, row) in latency.drain(..).enumerate() {
        let values = [row.times.run_ns, row.times.ready_ns, row.times.wait_ns];
        let largest = values.iter().copied().max().unwrap_or(0);
        let state = |name, value, style| {
            let text = short_duration(value);
            if value == largest && largest > 0 {
                color(format!("[{name} {text}]"), style)
            } else {
                color(format!("{name} {text}"), style)
            }
        };
        let detail = color(format!("  [detail #{}]", index + 1), THREAD);
        let mut line = format!("  {}. ", index + 1);
        for (part, text) in row.path.iter().enumerate() {
            if part > 0 {
                if line.chars().count() + text.chars().count() + 3 > 110 {
                    println!("{}", color(&line, THREAD));
                    line = "     → ".to_owned();
                } else {
                    line.push_str(" → ");
                }
            }
            line.push_str(text);
        }
        println!("{}{detail}", color(line, THREAD));
        println!(
            "     {} · totals: {} · {} · {}",
            latency_cell(&row),
            state("CPU", row.times.run_ns, CPU),
            state("READY", row.times.ready_ns, READY),
            state("WAIT", row.times.wait_ns, WAIT),
        );
        if let Some(call) = location(&row.call, &resolved, trace_index) {
            println!("     {} {call}", color("call:", DIM));
        }
        let site = row
            .site
            .as_ref()
            .and_then(|site| location(site, &resolved, trace_index));
        if row.largest_segment.is_some() || row.unlinked_wait > row.p95 / 2 {
            let mut evidence = Vec::new();
            if let Some(dominant) = row.dominant {
                evidence.push(format!("{} {dominant}", color("p95 most time:", DIM)));
            }
            if let Some(segment) = row.largest_segment {
                evidence.push(format!(
                    "{} {segment}{}",
                    color("p95 largest segment:", DIM),
                    site.map_or(String::new(), |site| format!(" at {site}")),
                ));
            }
            if row.unlinked_wait > row.p95 / 2 {
                evidence.push(format!(
                    "{} timer/interrupt wake; no waking thread recorded",
                    color("p95 dominant wait:", WAIT)
                ));
            }
            for item in evidence {
                println!("     {item}");
            }
        }
    }

    println!("\n{}", color("CPU USAGE", BOLD));
    println!(
        "  {}",
        color(
            "Measured CPU; burst = p95/worst work between blocks, direct = observed READY displacement. Locations are point samples.",
            DIM
        )
    );
    let mut previous_process = None;
    for row in cpu.drain(..) {
        if previous_process != Some(row.pid) {
            println!(
                "  {} (pid {}): {} total CPU{}",
                color(&row.process, BOLD),
                row.pid,
                color(short_duration(row.process_cpu), CPU),
                detail_rank
                    .get(&row.pid)
                    .map_or(String::new(), |rank| color(
                        format!("  [detail #{rank}]"),
                        THREAD
                    ))
            );
            previous_process = Some(row.pid);
        }
        let core = row.cpu as f64 * 100.0 / trace_index.duration_ns().max(1) as f64;
        let mut metrics = Vec::new();
        if row.burst_worst > 0 {
            metrics.push(format!(
                "burst p95/worst {}/{}",
                color(short_duration(row.burst_p95), CPU),
                color(short_duration(row.burst_worst), CPU)
            ));
        }
        if row.displaced > 0 {
            metrics.push(format!(
                "direct {}",
                color(short_duration(row.displaced), READY)
            ));
        }
        let suffix = if metrics.is_empty() {
            String::new()
        } else {
            format!(" · {}", metrics.join(" · "))
        };
        println!(
            "    {} — {} ({core:.1}% core){suffix}",
            color(clip(&row.thread, 40), THREAD),
            color(short_duration(row.cpu), CPU),
        );
        let mut evidence = Vec::new();
        if let Some(site) = row
            .site
            .as_ref()
            .and_then(|site| location(site, &resolved, trace_index))
        {
            evidence.push(format!(
                "{} {site} ({}/{} samples)",
                color("location", DIM),
                row.site_samples,
                row.preemptions
            ));
        }
        if row.trigger != "—" {
            evidence.push(format!("trigger {}", color(&row.trigger, THREAD)));
        }
        if !evidence.is_empty() {
            println!("      {}", evidence.join(" · "));
        }
    }
}

fn latency_rows(
    trace_index: &TraceIndex,
    analysis: &Analysis<'_>,
    findings: &[perfeye::CallGroup<'_>],
) -> Vec<LatencyRow> {
    let mut rows = Vec::new();
    let graph = analysis.graph();
    let links = analysis.links();
    for finding in findings {
        let boundary_links = &links;
        let (trip, path, _) = finding.recorded_path();
        let activation = &graph.wake_sites[trip.activation_wake_site];
        let mut times = StateTimes::default();
        let mut by_process: HashMap<(StateKind, i32), u64> = HashMap::new();
        let mut unlinked_wait = 0;
        for segment in &path {
            let node = &graph.nodes[segment.node];
            times.add(node.kind, segment.duration_ns());
            let entry = by_process.entry((node.kind, node.process_id)).or_default();
            *entry = entry.saturating_add(segment.duration_ns());
            if node.kind == StateKind::Wait
                && matches!(
                    node.wake_reason,
                    Some(WakeReason::TimedOut | WakeReason::InterruptContext)
                )
            {
                unlinked_wait += segment.duration_ns();
            }
        }
        let (largest_kind, _) = [
            (StateKind::Run, times.run_ns),
            (StateKind::Ready, times.ready_ns),
            (StateKind::Wait, times.wait_ns),
        ]
        .into_iter()
        .max_by_key(|(_, duration)| *duration)
        .unwrap();
        let dominant = by_process
            .into_iter()
            .filter(|((kind, _), _)| *kind == largest_kind)
            .max_by_key(|((_, pid), duration)| (*duration, std::cmp::Reverse(*pid)))
            .map(|((kind, pid), duration)| {
                format!(
                    "{} {} in {} (pid {pid})",
                    if kind == StateKind::Run {
                        "CPU"
                    } else {
                        kind.label()
                    },
                    short_duration(duration),
                    graph.process_name(pid),
                )
            });
        let largest = path.iter().max_by_key(|segment| segment.duration_ns());
        let largest_segment = largest.map(|segment| {
            let node = &graph.nodes[segment.node];
            format!(
                "{} {} {}",
                graph.process_name(node.process_id),
                if node.kind == StateKind::Run {
                    "CPU"
                } else {
                    node.kind.label()
                },
                short_duration(segment.duration_ns())
            )
        });
        let site = largest.and_then(|segment| {
            let node = &graph.nodes[segment.node];
            match node.kind {
                StateKind::Run
                    if node.run_end == Some(RunEnd::Preempted)
                        && node.end_ns == Some(segment.end_ns) =>
                {
                    Some(site_from_node(node))
                }
                StateKind::Wait => blocking_run(graph, boundary_links, node.id)
                    .map(|id| site_from_node(&graph.nodes[id])),
                StateKind::Ready => {
                    let previous = boundary_links.previous[node.id].map(|id| &graph.nodes[id]);
                    let cpu = previous
                        .filter(|run| {
                            run.thread_id == node.thread_id
                                && run.run_end == Some(RunEnd::Preempted)
                        })?
                        .cpu_id?;
                    let index = analysis.scheduling();
                    let analysis = index.analyze(&[ReadyInput {
                        thread_id: node.thread_id,
                        interval: ReadyInterval {
                            start_ns: segment.start_ns,
                            end_ns: segment.end_ns,
                            preempted_on_cpu: Some(cpu),
                        },
                    }]);
                    let competitor = analysis
                        .threads
                        .values()
                        .max_by_key(|thread| thread.direct_ns)?;
                    let stack = top_stack(&competitor.direct_stacks)?;
                    Some(Site {
                        pid: competitor.process_id,
                        tid: stack.thread_id,
                        kernel: stack.kernel_stack.clone(),
                        user: stack.user_stack.clone(),
                    })
                }
                _ => None,
            }
        });
        rows.push(LatencyRow {
            path: route_parts(trace_index, finding.route()),
            count: finding.count,
            total: finding.total,
            median: finding.median,
            p95: finding.p95,
            worst: finding.worst,
            unlinked_wait,
            times: finding.times,
            dominant,
            largest_segment,
            site,
            call: Site {
                pid: activation.process_id,
                tid: activation.thread_id,
                kernel: if activation.user_stack.is_empty() {
                    activation.kernel_stack.to_vec()
                } else {
                    Vec::new()
                },
                user: activation.user_stack.to_vec(),
            },
        });
    }
    rows
}

fn site_from_node(node: &crate::graph::Node) -> Site {
    Site {
        pid: node.process_id,
        tid: node.thread_id,
        kernel: node.kernel_stack.to_vec(),
        user: node.user_stack.to_vec(),
    }
}

fn cpu_rows(trace: &Trace, pids: &[i32], limit: usize) -> Vec<CpuRow> {
    let trace_index = trace.index();
    let processes = trace.processes();
    let usage = trace.cpu_usage(pids, limit);
    usage
        .threads()
        .map(|usage| {
            let process = processes
                .iter()
                .find(|process| process.process_id == usage.process_id)
                .unwrap();
            let tid = usage.thread_id;
            let site = usage
                .sample_slice
                .filter(|_| usage.site_samples >= 2)
                .map(|index| {
                    let slice = &trace_index.run_slices[index];
                    Site {
                        pid: usage.process_id,
                        tid,
                        kernel: slice.kernel_stack.to_vec(),
                        user: slice.user_stack.to_vec(),
                    }
                });
            let trigger = usage
                .trigger
                .map(|waker| {
                    let info = trace_index.threads.get(&waker);
                    let native_waker = trace_index.native_thread_id(waker);
                    format!(
                        "{}({}/{native_waker})",
                        info.map_or("?", |info| info.process_name.as_str()),
                        info.map_or(0, |info| info.process_id)
                    )
                })
                .unwrap_or_else(|| "—".to_owned());
            let thread = trace_index
                .thread_names
                .get(&tid)
                .filter(|name| !name.is_empty())
                .map_or_else(
                    || format!("tid {}", trace_index.native_thread_id(tid)),
                    |name| format!("tid {} {name:?}", trace_index.native_thread_id(tid)),
                );
            CpuRow {
                pid: usage.process_id,
                process: process.process_name.clone(),
                thread,
                cpu: usage.cpu,
                process_cpu: process.cpu_ns,
                burst_p95: usage.burst_p95,
                burst_worst: usage.burst_worst,
                displaced: usage.displaced,
                site,
                site_samples: usage.site_samples,
                preemptions: usage.preemptions,
                trigger,
            }
        })
        .collect()
}

fn route_parts(trace_index: &TraceIndex, route: &[(i32, u64)]) -> Vec<String> {
    let label = |&(pid, tid): &(i32, u64)| {
        format!(
            "{}({pid}/{})",
            trace_index
                .threads
                .get(&tid)
                .map_or("<unknown>", |info| info.process_name.as_str()),
            trace_index.native_thread_id(tid)
        )
    };
    let mut parts = Vec::new();
    let mut at = 0;
    while at < route.len() {
        // Bound the repeat search; long or unique sequences remain fully visible.
        let (width, count) = (1..=32.min((route.len() - at) / 2))
            .filter_map(|width| {
                let count = route[at..]
                    .chunks_exact(width)
                    .take_while(|part| *part == &route[at..at + width])
                    .count();
                (count > 1).then_some((width, count))
            })
            .max_by_key(|&(width, count)| (width * (count - 1), std::cmp::Reverse(width)))
            .unwrap_or((1, 1));
        if count > 1 {
            for (index, thread) in route[at..at + width].iter().enumerate() {
                parts.push(format!(
                    "{}{}{}",
                    if index == 0 { "[" } else { "" },
                    label(thread),
                    if index + 1 == width {
                        format!("] × {count}")
                    } else {
                        String::new()
                    }
                ));
            }
        } else {
            parts.push(label(&route[at]));
        }
        at += width * count;
    }
    if parts.len() > 12 {
        // Keep the overview bounded; the linked detail prints the complete route.
        let mut ends = route_parts(trace_index, &route[..4]);
        ends.push(format!(
            "… {} intermediate visits; full path in detail …",
            route.len() - 8
        ));
        ends.extend(route_parts(trace_index, &route[route.len() - 4..]));
        return ends;
    }
    parts
}

fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let mut result: String = text.chars().take(width - 1).collect();
    result.push('…');
    result
}

fn short_number(value: f64) -> String {
    let decimals = if value >= 100.0 {
        0
    } else if value >= 10.0 {
        1
    } else if value >= 1.0 {
        2
    } else if value >= 0.1 {
        3
    } else {
        5
    };
    format!("{value:.decimals$}")
}

fn short_duration(ns: u64) -> String {
    if ns == 0 {
        return "0".to_owned();
    }
    let (unit, scale) = if ns >= 1_000_000_000 {
        ("s", 1_000_000_000.0)
    } else if ns >= 1_000_000 {
        ("ms", 1_000_000.0)
    } else if ns >= 1_000 {
        ("us", 1_000.0)
    } else {
        ("ns", 1.0)
    };
    format!("{}{unit}", short_number(ns as f64 / scale))
}

fn latency_cell(row: &LatencyRow) -> String {
    let (unit, scale) = if row.median >= 1_000_000_000 {
        ("s", 1_000_000_000.0)
    } else if row.median >= 1_000_000 {
        ("ms", 1_000_000.0)
    } else if row.median >= 1_000 {
        ("us", 1_000.0)
    } else {
        ("ns", 1.0)
    };
    format!(
        "{} total · {}× med/p95/worst {}/{}/{}{unit}",
        color(short_duration(row.total), BOLD),
        row.count,
        short_number(row.median as f64 / scale),
        short_number(row.p95 as f64 / scale),
        short_number(row.worst as f64 / scale)
    )
}

fn location(
    site: &Site,
    resolved: &HashMap<SymbolRequest, Option<Symbol>>,
    trace_index: &TraceIndex,
) -> Option<String> {
    let lookup = |frames: &[u64], kernel: bool| -> Vec<String> {
        frames
            .iter()
            .take(if kernel { 18 } else { 12 })
            .filter_map(|&address| {
                let symbol = resolved
                    .get(&SymbolRequest {
                        thread_id: site.tid,
                        process_id: site.pid,
                        address,
                    })?
                    .as_ref()?;
                (!matches!(symbol.matched, SymbolMatch::Capture | SymbolMatch::Module)
                    && (!kernel || display_kernel_symbol(symbol)))
                .then(|| compact_function(symbol))
            })
            .collect()
    };
    let user = lookup(&site.user, false);
    let stem = trace_index
        .threads
        .get(&site.tid)
        .map(|thread| {
            thread
                .process_name
                .trim_end_matches(".exe")
                .replace('-', "_")
        })
        .unwrap_or_default();
    let chosen = user
        .iter()
        .find(|symbol| {
            !symbol.ends_with("::main")
                && !symbol.ends_with("!main")
                && (symbol.split_once('!').is_some_and(|(module, _)| {
                    module
                        .split('.')
                        .next()
                        .unwrap_or("")
                        .eq_ignore_ascii_case(&stem)
                }) || symbol
                    .split_once("::")
                    .is_some_and(|(module, _)| module.eq_ignore_ascii_case(&stem)))
        })
        .or_else(|| user.first());
    if let Some(symbol) = chosen {
        return Some(clip(symbol, 65));
    }
    if let Some(symbol) = site.user.iter().find_map(|&address| {
        resolved
            .get(&SymbolRequest {
                thread_id: site.tid,
                process_id: site.pid,
                address,
            })
            .and_then(|symbol| symbol.as_ref())
            .filter(|symbol| {
                symbol.displacement.is_some()
                    && !symbol.module.as_deref().unwrap_or("").starts_with("0x")
            })
    }) {
        return Some(clip(&compact_function(symbol), 65));
    }
    let kernel = lookup(&site.kernel, true);
    let chosen = kernel.iter().find(|symbol| {
        !symbol.starts_with("ntoskrnl.exe!") && !symbol.starts_with("kernel_task!")
    })?;
    Some(clip(chosen, 65))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_folds_only_adjacent_exact_thread_sequences() {
        let index = TraceIndex::default();
        let route = [(1, 10), (2, 20), (1, 10), (2, 20), (1, 10), (3, 30)];
        assert_eq!(
            route_parts(&index, &route),
            [
                "[<unknown>(1/10)",
                "<unknown>(2/20)] × 2",
                "<unknown>(1/10)",
                "<unknown>(3/30)",
            ]
        );
        assert_eq!(
            route_parts(&index, &[(1, 10), (2, 20), (1, 11), (2, 20)]).len(),
            4
        );
        let long: Vec<_> = (0..100).map(|tid| (1, tid)).collect();
        let parts = route_parts(&index, &long);
        assert_eq!(parts.len(), 9);
        assert!(parts[4].contains("92 intermediate visits"));
        assert_eq!(parts.first().unwrap(), "<unknown>(1/0)");
        assert_eq!(parts.last().unwrap(), "<unknown>(1/99)");
    }

    #[test]
    #[ignore = "requires trace.etl"]
    fn recorded_overview_only_uses_cpu_stacks_captured_at_the_segment_end() {
        let trace = Trace::open(std::path::Path::new("trace.etl"), 2_000_000_000).unwrap();
        let pids: Vec<_> = trace
            .processes()
            .iter()
            .filter(|p| p.process_name == "msedge.exe")
            .map(|p| p.process_id)
            .collect();
        let analysis = trace.analyze_targets(&pids).unwrap();
        let mut checked = [false; 2];
        for group in analysis.completed_calls(usize::MAX) {
            let (_, path, _) = group.recorded_path();
            let segment = path.iter().max_by_key(|s| s.duration_ns()).unwrap();
            let node = &analysis.graph().nodes[segment.node];
            if node.run_end != Some(RunEnd::Preempted) || node.user_stack.is_empty() {
                continue;
            }
            let complete = node.end_ns == Some(segment.end_ns);
            let row = latency_rows(trace.index(), &analysis, &[group])
                .pop()
                .unwrap();
            assert_eq!(
                row.site.as_ref().map(|s| s.user.as_slice()),
                complete.then_some(node.user_stack.as_slice())
            );
            checked[usize::from(complete)] = true;
            if checked == [true, true] {
                break;
            }
        }
        assert_eq!(checked, [true, true]);
    }
}
