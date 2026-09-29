use super::*;
use crate::reader::PreparedTrace;

#[derive(Clone)]
struct Site {
    pid: i32,
    tid: u64,
    kernel: Vec<u64>,
    user: Vec<u64>,
}

struct LatencyRow {
    target_pid: i32,
    path: String,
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

type RouteKey = (usize, Vec<(i32, u64)>);
type RouteSamples = Vec<(u64, usize)>;

pub fn print_overview(
    trace: &PreparedTrace,
    inventory: &Inventory,
    targets: &[(&ProcessSummary, &GraphBuilder)],
    repeated: &[subpaths::Finding],
    limit: usize,
    detail_ids: &[i32],
) {
    let mut latency = latency_rows(inventory, targets, limit);
    let mut cpu = cpu_rows(inventory, targets, limit);
    let mut requests = Vec::new();
    for site in latency
        .iter()
        .filter_map(|row| row.site.as_ref())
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
        .symbolicate_with(&requests, &mut |message| {
            eprintln!("perfscan: {message}");
        })
        .unwrap_or_else(|error| {
            eprintln!("perfscan: overview symbols unavailable: {error}");
            vec![None; requests.len()]
        });
    let resolved: HashMap<_, _> = requests.into_iter().zip(symbols).collect();
    let detail_rank: HashMap<_, _> = detail_ids
        .iter()
        .enumerate()
        .map(|(index, &pid)| (pid, index + 1))
        .collect();

    println!("\n{}", color("FIRST-RETURN LINKED SUBPATHS", BOLD));
    println!(
        "  Each route ends at its first return to the starting thread; ranked by summed CPU + READY + linked WAIT time."
    );
    println!("  Routes show one occurrence; CPU/READY/WAIT describe the p95 occurrence.");
    println!("  Nested routes can cover the same work; totals across rows are not additive.");
    if repeated.is_empty() {
        println!("  No linked subpath found.");
    }
    for (index, finding) in repeated.iter().enumerate() {
        println!("  {}. {}", index + 1, color(&finding.route, THREAD));
        println!(
            "     {} total · {}× p95 {} · CPU {} · READY {} · WAIT {}",
            short_duration(finding.total),
            finding.count,
            short_duration(finding.p95),
            short_duration(finding.times.run_ns),
            short_duration(finding.times.ready_ns),
            short_duration(finding.times.wait_ns)
        );
    }

    println!("\n{}", color("FULL-PATH LATENCY (CONTEXT)", BOLD));
    println!(
        "  {}",
        color(
            "[detail #] marks per-target reports below; these are not linked-subpath detail numbers.",
            DIM
        )
    );
    println!(
        "  Enclosing wake-return paths may overlap each other or include waits unrelated to a request."
    );
    println!(
        "  {}",
        color(
            "CPU/READY/WAIT use the p95 occurrence; unmarked entries are overview-only.",
            DIM
        )
    );
    if latency.is_empty() {
        println!("  No completed wake-return path; fallback findings remain in detailed reports.");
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
        let detail = detail_rank
            .get(&row.target_pid)
            .map_or(String::new(), |rank| {
                color(format!("  [detail #{rank}]"), THREAD)
            });
        println!(
            "  {} {}{detail}",
            color(format!("{}.", index + 1), BOLD),
            color(&row.path, THREAD)
        );
        println!(
            "     {} · {} · {} · {}",
            latency_cell(&row),
            state("CPU", row.times.run_ns, CPU),
            state("READY", row.times.ready_ns, READY),
            state("WAIT", row.times.wait_ns, WAIT),
        );
        let site = row
            .site
            .as_ref()
            .and_then(|site| location(site, &resolved, inventory));
        if row.largest_segment.is_some() || row.unlinked_wait > row.p95 / 2 {
            let mut evidence = Vec::new();
            if let Some(dominant) = row.dominant {
                evidence.push(format!("{} {dominant}", color("most time:", DIM)));
            }
            if let Some(segment) = row.largest_segment {
                evidence.push(format!(
                    "{} {segment}{}",
                    color("largest single segment:", DIM),
                    site.map_or(String::new(), |site| format!(" at {site}")),
                ));
            }
            if row.unlinked_wait > row.p95 / 2 {
                evidence.push(format!(
                    "{} timer/interrupt wake; no waking thread recorded",
                    color("dominant wait:", WAIT)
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
        let core = row.cpu as f64 * 100.0 / inventory.duration_ns().max(1) as f64;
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
            .and_then(|site| location(site, &resolved, inventory))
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
    inventory: &Inventory,
    targets: &[(&ProcessSummary, &GraphBuilder)],
    limit: usize,
) -> Vec<LatencyRow> {
    let mut groups: HashMap<RouteKey, RouteSamples> = HashMap::new();
    for (graph_index, (_, graph)) in targets.iter().enumerate() {
        for (index, trip) in graph.round_trips.iter().enumerate() {
            if trip.ambiguous {
                continue;
            }
            let span = graph.critical_path_ns(trip).unwrap_or(0);
            if span > 0 {
                groups
                    .entry((graph_index, graph.round_trip_route(trip)))
                    .or_default()
                    .push((span, index));
            }
        }
    }
    let mut selected: Vec<_> = groups
        .into_iter()
        .map(|((graph_index, route), mut samples)| {
            samples.sort_unstable();
            let count = samples.len();
            let median = if count % 2 == 0 {
                let a = samples[count / 2 - 1].0;
                let b = samples[count / 2].0;
                a + (b - a) / 2
            } else {
                samples[count / 2].0
            };
            let p95_index = ((count - 1) as f64 * 0.95).ceil() as usize;
            let (p95, trip_index) = samples[p95_index];
            let total = samples.iter().map(|sample| sample.0).sum::<u64>();
            (
                total,
                graph_index,
                route,
                trip_index,
                count,
                median,
                p95,
                samples[count - 1].0,
            )
        })
        .collect();
    selected.sort_by_key(|row| std::cmp::Reverse((row.0, row.6, row.7)));
    let mut seen_processes = HashSet::new();
    selected.retain(|row| seen_processes.insert(row.1));
    selected.truncate(limit);
    let mut rows = Vec::new();
    let mut links = HashMap::new();
    let mut scheduling = None;
    for (total, graph_index, route, trip_index, count, median, p95, worst) in selected {
        let graph = targets[graph_index].1;
        let trip = &graph.round_trips[trip_index];
        let path = graph.critical_path(trip);
        let mut times = StateTimes::default();
        let mut by_process: HashMap<(StateKind, i32), u64> = HashMap::new();
        for segment in &path {
            let node = &graph.nodes[segment.node];
            times.add(node.kind, segment.duration_ns());
            let entry = by_process.entry((node.kind, node.process_id)).or_default();
            *entry = entry.saturating_add(segment.duration_ns());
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
                StateKind::Run if node.run_end == Some(RunEnd::Preempted) => {
                    Some(site_from_node(node))
                }
                StateKind::Wait => {
                    let links = links
                        .entry(graph_index)
                        .or_insert_with(|| graph_links(graph));
                    blocking_run(graph, links, node.id).map(|id| site_from_node(&graph.nodes[id]))
                }
                StateKind::Ready => {
                    let links = links
                        .entry(graph_index)
                        .or_insert_with(|| graph_links(graph));
                    let previous = links.previous[node.id].map(|id| &graph.nodes[id]);
                    let cpu = previous
                        .filter(|run| {
                            run.thread_id == node.thread_id
                                && run.run_end == Some(RunEnd::Preempted)
                        })?
                        .cpu_id?;
                    let index = scheduling.get_or_insert_with(|| SchedulingIndex::new(inventory));
                    let analysis = index.analyze(
                        inventory,
                        &[ReadyInput {
                            thread_id: node.thread_id,
                            interval: ReadyInterval {
                                start_ns: segment.start_ns,
                                end_ns: segment.end_ns,
                                preempted_on_cpu: Some(cpu),
                            },
                        }],
                    );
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
        let label = |index: usize| {
            let (pid, tid) = route[index];
            if index + 1 == route.len() && route.len() > 1 && route[0] == (pid, tid) {
                "↩".to_owned()
            } else {
                format!(
                    "{}({pid}/{})",
                    graph.process_name(pid),
                    inventory.native_thread_id(tid)
                )
            }
        };
        let path = if route.len() > 8 {
            let mut labels: Vec<_> = (0..3).map(&label).collect();
            labels.push(format!("… {} thread hops …", route.len() - 5));
            labels.extend((route.len() - 2..route.len()).map(label));
            labels.join(" → ")
        } else {
            (0..route.len()).map(label).collect::<Vec<_>>().join(" → ")
        };
        rows.push(LatencyRow {
            target_pid: graph.target_pid,
            path,
            count,
            total,
            median,
            p95,
            worst,
            unlinked_wait: graph.unlinked_wait_ns(trip),
            times,
            dominant,
            largest_segment,
            site,
        });
    }
    rows
}

fn site_from_node(node: &crate::graph::Node) -> Site {
    Site {
        pid: node.process_id,
        tid: node.thread_id,
        kernel: node.kernel_stack.clone(),
        user: node.user_stack.clone(),
    }
}

fn cpu_rows(
    inventory: &Inventory,
    targets: &[(&ProcessSummary, &GraphBuilder)],
    limit: usize,
) -> Vec<CpuRow> {
    let mut by_thread: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut by_cpu_start = HashMap::new();
    for (index, slice) in inventory.run_slices.iter().enumerate() {
        by_thread.entry(slice.thread_id).or_default().push(index);
        by_cpu_start.insert((slice.cpu_id, slice.start_ns), index);
    }
    let mut next_start = vec![None; inventory.run_slices.len()];
    for slices in by_thread.values_mut() {
        slices.sort_unstable_by_key(|&index| inventory.run_slices[index].start_ns);
        for pair in slices.windows(2) {
            next_start[pair[0]] = Some(inventory.run_slices[pair[1]].start_ns);
        }
    }
    let mut displaced: HashMap<u64, u64> = HashMap::new();
    for (index, victim) in inventory.run_slices.iter().enumerate() {
        let Some(resume) = next_start[index].filter(|_| victim.preempted) else {
            continue;
        };
        let Some(&successor) = by_cpu_start.get(&(victim.cpu_id, victim.end_ns)) else {
            continue;
        };
        let successor = &inventory.run_slices[successor];
        if successor.thread_id != victim.thread_id {
            *displaced.entry(successor.thread_id).or_default() +=
                successor.end_ns.min(resume).saturating_sub(victim.end_ns);
        }
    }
    let mut wakes: HashMap<u64, Vec<&crate::inventory::WakeRecord>> = HashMap::new();
    for wake in &inventory.wakes {
        wakes.entry(wake.wakee_thread_id).or_default().push(wake);
    }
    for events in wakes.values_mut() {
        events.sort_unstable_by_key(|wake| wake.timestamp_ns);
    }

    let mut processes: Vec<_> = targets.iter().map(|(summary, _)| *summary).collect();
    processes.sort_by_key(|summary| (std::cmp::Reverse(summary.cpu_ns), summary.process_id));
    processes.dedup_by_key(|summary| summary.process_id);
    let mut rows = Vec::new();
    for process in processes.into_iter().take(limit) {
        let mut threads: Vec<_> = by_thread
            .iter()
            .filter(|(tid, _)| {
                inventory
                    .threads
                    .get(tid)
                    .is_some_and(|thread| thread.process_id == process.process_id)
            })
            .map(|(&tid, slices)| {
                (
                    tid,
                    slices
                        .iter()
                        .map(|&index| {
                            inventory.run_slices[index]
                                .end_ns
                                .saturating_sub(inventory.run_slices[index].start_ns)
                        })
                        .sum::<u64>(),
                )
            })
            .collect();
        threads.sort_by_key(|&(tid, cpu)| (std::cmp::Reverse(cpu), tid));
        for (tid, cpu) in threads.into_iter().take(2) {
            let slices = &by_thread[&tid];
            let mut bursts = Vec::new();
            let mut burst_cpu: u64 = 0;
            let mut burst_start = None;
            let mut previous_block = None;
            let mut triggers: HashMap<u64, (u64, usize)> = HashMap::new();
            let thread_wakes = wakes.get(&tid).map_or(&[][..], Vec::as_slice);
            let mut wake_cursor = 0;
            let mut sites: HashMap<u64, (usize, usize)> = HashMap::new();
            let mut preemptions = 0;
            for &index in slices {
                let slice = &inventory.run_slices[index];
                burst_start.get_or_insert(slice.start_ns);
                burst_cpu = burst_cpu.saturating_add(slice.end_ns.saturating_sub(slice.start_ns));
                preemptions += usize::from(slice.preempted);
                if slice.preempted
                    && let Some(signature) = slice_stack_signature(slice)
                {
                    let entry = sites.entry(signature).or_insert((0, index));
                    entry.0 += 1;
                }
                if slice.blocked {
                    bursts.push(burst_cpu);
                    if let Some(blocked_at) = previous_block {
                        while thread_wakes
                            .get(wake_cursor)
                            .is_some_and(|wake| wake.timestamp_ns <= blocked_at)
                        {
                            wake_cursor += 1;
                        }
                        let first_wake = wake_cursor;
                        while thread_wakes.get(wake_cursor).is_some_and(|wake| {
                            wake.timestamp_ns <= burst_start.unwrap_or(slice.start_ns)
                        }) {
                            wake_cursor += 1;
                        }
                        if wake_cursor == first_wake + 1
                            && let Some(waker) = thread_wakes[first_wake].waker_thread_id
                        {
                            let entry = triggers.entry(waker).or_default();
                            entry.0 += burst_cpu;
                            entry.1 += 1;
                        }
                    }
                    previous_block = Some(slice.end_ns);
                    burst_start = None;
                    burst_cpu = 0;
                }
            }
            bursts.sort_unstable();
            let burst_p95 = percentile_sorted(&bursts, 0.95);
            let burst_worst = bursts.last().copied().unwrap_or(0);
            let strongest = sites.into_iter().max_by_key(|(_, (count, _))| *count);
            let site_samples = strongest.as_ref().map_or(0, |(_, (count, _))| *count);
            let site = strongest
                .filter(|(_, (count, _))| *count >= 2)
                .map(|(_, (_, index))| {
                    let slice = &inventory.run_slices[index];
                    Site {
                        pid: process.process_id,
                        tid,
                        kernel: slice.kernel_stack.clone(),
                        user: slice.user_stack.clone(),
                    }
                });
            let trigger = triggers
                .into_iter()
                .max_by_key(|(_, (triggered, _))| *triggered)
                .filter(|(_, (triggered, bursts))| *bursts >= 2 && *triggered >= cpu / 2)
                .map(|(waker, _)| {
                    let info = inventory.threads.get(&waker);
                    let native_waker = inventory.native_thread_id(waker);
                    format!(
                        "{}({}/{native_waker})",
                        info.map_or("?", |info| info.process_name.as_str()),
                        info.map_or(0, |info| info.process_id)
                    )
                })
                .unwrap_or_else(|| "—".to_owned());
            let name = inventory
                .thread_names
                .get(&tid)
                .filter(|name| !name.is_empty())
                .map_or_else(
                    || format!("tid {}", inventory.native_thread_id(tid)),
                    |name| format!("tid {} {name:?}", inventory.native_thread_id(tid)),
                );
            rows.push(CpuRow {
                pid: process.process_id,
                process: process.process_name.clone(),
                thread: name,
                cpu,
                process_cpu: process.cpu_ns,
                burst_p95,
                burst_worst,
                displaced: displaced.get(&tid).copied().unwrap_or(0),
                site,
                site_samples,
                preemptions,
                trigger,
            });
        }
    }
    rows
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
    resolved: &HashMap<SymbolRequest, Option<String>>,
    inventory: &Inventory,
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
                    .as_deref()?;
                (!symbol.is_empty()
                    && !symbol.contains("<unresolved>")
                    && (!kernel || display_kernel_symbol(symbol)))
                .then(|| compact_function(symbol))
            })
            .collect()
    };
    let user = lookup(&site.user, false);
    let stem = inventory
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
            .and_then(|symbol| symbol.as_deref())
            .filter(|symbol| symbol.contains("+0x") && !symbol.starts_with("0x"))
    }) {
        return Some(clip(&compact_function(symbol), 65));
    }
    let kernel = lookup(&site.kernel, true);
    let chosen = kernel.iter().find(|symbol| {
        !symbol.starts_with("ntoskrnl.exe!") && !symbol.starts_with("kernel_task!")
    })?;
    Some(clip(chosen, 65))
}
