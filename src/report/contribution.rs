use super::*;
use perfeye::{
    Trace,
    contribution::{ContributionInterval, ContributionLocations, InterceptorContributions},
};

pub fn print_contribution(
    trace: &Trace,
    query: &InterceptorContributions<'_>,
    applications: &[i32],
    components: &[i32],
    threads: &[u64],
    limit: usize,
    full_path: bool,
) {
    let index = trace.index();
    let summary = query.summary(limit);
    let groups = summary.group_locations();
    let processes = |pids: &[i32]| {
        let mut names = std::collections::BTreeMap::<&str, Vec<i32>>::new();
        for &pid in pids {
            let name = index
                .threads
                .values()
                .find(|info| info.process_id == pid)
                .map_or("<unknown>", |info| info.process_name.as_str());
            names.entry(name).or_default().push(pid);
        }
        names
            .into_iter()
            .map(|(name, ids)| {
                if ids.len() == 1 {
                    format!("{name}({})", ids[0])
                } else {
                    format!("{name} ({} processes)", ids.len())
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!("\n{}", color("INTERCEPTOR CONTRIBUTION", BOLD));
    println!("  Application: {}", processes(applications));
    if components.is_empty() {
        println!("  Interceptor: selected threads");
    } else {
        println!("  Interceptor: {}", processes(components));
    }
    for &tid in threads {
        println!(
            "    dedicated thread: {} (internal {tid})",
            label(index, tid)
        );
    }
    println!(
        "  Application waits with interceptor activity: {} of {} examined",
        summary.totals.affected, summary.totals.count
    );
    println!(
        "  Interceptor time summed across waits: {}",
        color(format_duration(summary.totals.times.total_ns()), BOLD)
    );
    println!("    {}", times(summary.totals.times));
    println!(
        "  Interceptor time with overlaps counted once: {}",
        color(format_duration(summary.overlap_adjusted_ns), BOLD)
    );
    println!("    This does not estimate application time saved.");
    println!(
        "  Time followed on other threads: {}",
        format_duration(summary.totals.outside_ns)
    );
    println!(
        "  Unattributed application wait time: {}",
        format_duration(summary.totals.unattributed_ns)
    );
    println!("    These totals sum across waits; unattributed time has no followed path.");
    if summary.ungrouped.count > 0 {
        println!(
            "  Ungrouped: {} waits, {} interceptor time; boundary stacks missing.",
            summary.ungrouped.count,
            format_duration(summary.ungrouped.times.total_ns())
        );
    }

    // Only expanded output reconstructs routes. Resolve stacks for displayed rows.
    let paths: Vec<_> = if full_path {
        summary
            .groups()
            .iter()
            .map(|g| g.representative().path())
            .collect()
    } else {
        Vec::new()
    };
    let mut requests = Vec::new();
    for (i, group) in summary.groups().iter().enumerate() {
        append_run_requests(index, group.representative().blocking_run, &mut requests);
        if full_path {
            let wake = &index.wakes[group.representative().ending_wake];
            let (kernel, user) = index.wake_stacks(group.representative().ending_wake);
            append_stack_requests(
                wake.stack_thread_id,
                wake.stack_process_id,
                kernel,
                user,
                &mut requests,
            );
        }
        let total = group.totals.times.total_ns();
        for ri in evidence(&groups[i], REPORTED_CONTRIBUTOR_COUNT, total) {
            append_run_requests(index, ri, &mut requests);
        }
    }
    let total = summary.totals.times.total_ns();
    for ri in evidence(&summary.locations, limit, total) {
        append_run_requests(index, ri, &mut requests);
    }
    let mut seen = HashSet::new();
    requests.retain(|request| seen.insert(*request));
    let symbols = trace
        .prepared_trace()
        .resolve_with(&requests, &mut |message| eprintln!("perfeye: {message}"))
        .unwrap_or_else(|error| {
            eprintln!("perfeye: {error}");
            vec![None; requests.len()]
        });
    let mut stacks = StackPrinter {
        index,
        resolved: requests.into_iter().zip(&symbols).collect(),
        shown: HashMap::new(),
        full: full_path,
    };

    println!(
        "\n{}",
        color("INTERCEPTOR STACKS — all application waits", BOLD)
    );
    println!("  WAIT time is summed across application waits.");
    println!("  CPU stacks are snapshots when interceptor threads stopped running;");
    println!("  snapshot counts do not measure time spent in a stack.");
    print_locations(&summary.locations, limit, total, &mut stacks);
    println!(
        "\n{}",
        color(
            "APPLICATION WAIT GROUPS — matching block and wake stacks",
            BOLD
        )
    );
    for (rank, group) in summary.groups().iter().enumerate() {
        let wait = &group.representative();
        let block = &index.run_slices[wait.blocking_run];
        println!(
            "\n  #{} {} interceptor time · {} of {} waits with interceptor activity",
            rank + 1,
            color(format_duration(group.totals.times.total_ns()), BOLD),
            group.totals.affected,
            group.totals.count
        );
        println!("     {}", times(group.totals.times));
        println!(
            "     Mean interceptor time: {} per wait (all {} waits)",
            format_duration(group.totals.times.total_ns() / group.totals.count as u64),
            group.totals.count
        );
        println!(
            "     Application wait time: {} · interceptor {} · other threads {} · unattributed {}",
            format_duration(group.totals.wait_ns),
            format_duration(group.totals.times.total_ns()),
            format_duration(group.totals.outside_ns),
            format_duration(group.totals.unattributed_ns)
        );
        println!(
            "     Application blocks: {} (example thread)",
            label(index, block.thread_id)
        );
        stacks.run(wait.blocking_run, "       ");
        println!("     Interceptor stacks across this group's waits:");
        print_locations(
            &groups[rank],
            REPORTED_CONTRIBUTOR_COUNT,
            group.totals.times.total_ns(),
            &mut stacks,
        );
        println!(
            "     Largest interceptor example: {}–{} into trace · interceptor {} · full wait {}",
            format_duration(
                wait.start_ns
                    .saturating_sub(index.first_timestamp_ns.unwrap_or(0))
            ),
            format_duration(
                wait.end_ns
                    .saturating_sub(index.first_timestamp_ns.unwrap_or(0))
            ),
            format_duration(wait.times.total_ns()),
            format_duration(wait.end_ns - wait.start_ns)
        );
        if full_path {
            print_path(query, wait, &paths[rank], &mut stacks);
        }
    }
    let shown: u64 = summary
        .groups()
        .iter()
        .map(|g| g.totals.times.total_ns())
        .sum();
    println!(
        "\n  Shown groups: {} of {} summed interceptor time; remaining {}.",
        format_duration(shown),
        format_duration(summary.totals.times.total_ns()),
        format_duration(summary.totals.times.total_ns().saturating_sub(shown))
    );
    if !full_path && !summary.groups().is_empty() {
        println!(
            "  --full-path shows each largest example's complete route, including external threads."
        );
    }
}

fn label(index: &TraceIndex, tid: u64) -> String {
    let info = index.threads.get(&tid);
    format!(
        "{}({}/{})",
        info.map_or("<unknown>", |i| i.process_name.as_str()),
        info.map_or(-1, |i| i.process_id),
        index.native_thread_id(tid)
    )
}

fn append_run_requests(index: &TraceIndex, ri: usize, requests: &mut Vec<SymbolRequest>) {
    let run = &index.run_slices[ri];
    requests.extend(
        run.kernel_stack
            .iter()
            .chain(run.user_stack.iter().take(18))
            .map(|&address| SymbolRequest {
                thread_id: run.thread_id,
                process_id: index.threads[&run.thread_id].process_id,
                address,
            }),
    );
}

// Details must account for at least 5% of the whole displayed scope (all waits or one group).
fn material(time: u64, total: u64) -> bool {
    time > 0 && u128::from(time) * 100 >= u128::from(total) * 5
}

fn evidence(
    locations: &ContributionLocations,
    limit: usize,
    total: u64,
) -> impl Iterator<Item = usize> + '_ {
    locations
        .cpu_sites
        .iter()
        .take(limit)
        .filter(move |_| material(locations.times.run_ns, total))
        .map(|s| s.run)
        .chain(
            locations
                .wait_sites
                .iter()
                .take(limit)
                .filter(move |s| material(s.time_ns, locations.times.wait_ns))
                .map(|s| s.run),
        )
}

fn print_locations(
    locations: &ContributionLocations,
    limit: usize,
    total: u64,
    stacks: &mut StackPrinter<'_>,
) {
    let mut located = 0;
    let captured_wait: u64 = locations.wait_sites.iter().map(|s| s.time_ns).sum();
    for site in locations
        .wait_sites
        .iter()
        .take(limit)
        .filter(|s| material(s.time_ns, locations.times.wait_ns))
    {
        located += site.time_ns;
        println!(
            "      WAIT at this stack: {} across {} application wait{}",
            color(format_duration(site.time_ns), WAIT),
            site.application_waits,
            if site.application_waits == 1 { "" } else { "s" }
        );
        println!(
            "        Contribution per affected wait: median {} · p95 {} · worst {}",
            format_duration(site.contribution_median_ns),
            format_duration(site.contribution_p95_ns),
            format_duration(site.contribution_worst_ns)
        );
        stacks.run(site.run, "        ");
    }
    if captured_wait > located {
        println!(
            "      WAIT at undisplayed stacks: {} (below 5% of WAIT or beyond the display limit)",
            format_duration(captured_wait - located)
        );
    }
    if locations.times.wait_ns > captured_wait {
        println!(
            "      WAIT without a captured stack: {}",
            format_duration(locations.times.wait_ns - captured_wait)
        );
    }
    if material(locations.times.run_ns, total) {
        if locations.cpu_observations == 0 {
            println!("      CPU snapshots: no thread stop recorded within the attributed CPU time");
            return;
        }
        println!(
            "      CPU snapshots: {} of {} thread stops captured a stack",
            locations.cpu_captures, locations.cpu_observations
        );
        let mut shown = 0;
        for sample in locations.cpu_sites.iter().take(limit) {
            shown += sample.observations;
            println!(
                "        {} of {} snapshots ({:.1}%)",
                sample.observations,
                locations.cpu_captures,
                sample.observations as f64 * 100.0 / locations.cpu_captures as f64
            );
            stacks.run(sample.run, "          ");
        }
        if locations.cpu_captures > shown {
            println!(
                "        Undisplayed stacks: {} snapshots",
                locations.cpu_captures - shown
            );
        }
    }
}

// Borrow full captured stacks for exact reuse checks, including frames omitted on screen.
type StackKey<'a> = (i32, &'a [u64], &'a [u64]);
struct StackPrinter<'a> {
    index: &'a TraceIndex,
    resolved: HashMap<SymbolRequest, &'a Option<Symbol>>,
    shown: HashMap<StackKey<'a>, usize>,
    full: bool,
}

impl<'a> StackPrinter<'a> {
    fn run(&mut self, ri: usize, indent: &str) {
        let run = &self.index.run_slices[ri];
        self.frames(
            run.thread_id,
            self.index.threads[&run.thread_id].process_id,
            &run.kernel_stack,
            &run.user_stack,
            indent,
        );
    }

    fn wake(&mut self, wi: usize, indent: &str) {
        let wake = &self.index.wakes[wi];
        let (kernel, user) = self.index.wake_stacks(wi);
        self.frames(
            wake.stack_thread_id,
            wake.stack_process_id,
            kernel,
            user,
            indent,
        );
    }

    fn frames(&mut self, tid: u64, pid: i32, kernel: &'a [u64], user: &'a [u64], indent: &str) {
        if kernel.is_empty() && user.is_empty() {
            println!("{indent}No stack captured");
            return;
        }
        let next = self.shown.len() + 1;
        let number = self.shown.entry((pid, kernel, user)).or_insert(next);
        if *number != next {
            println!("{indent}Stack #{number} (shown above)");
            return;
        }
        let process = self
            .index
            .threads
            .get(&tid)
            .map_or("<unknown>", |i| i.process_name.as_str());
        println!("{indent}Stack #{number} · {process} (pid {pid}, leaf first):");
        if self.full {
            print_compact_stack(tid, pid, kernel, user, &self.resolved, indent);
            return;
        }
        // Keep the leaf and its calling module visible when OS frames occupy the prefix.
        for (frames, kernel) in [(kernel, true), (user, false)] {
            let symbols: Vec<_> = frames
                .iter()
                .take(if kernel { frames.len() } else { 18 })
                .map(|&address| {
                    let request = SymbolRequest {
                        thread_id: tid,
                        process_id: pid,
                        address,
                    };
                    (
                        address,
                        self.resolved.get(&request).and_then(|s| s.as_ref()),
                    )
                })
                .filter(|(_, symbol)| {
                    symbol.is_none_or(|s| {
                        s.matched != SymbolMatch::Capture
                            && (!kernel || s.module.is_none() || display_kernel_symbol(s))
                    })
                })
                .collect();
            fn module<'a>(entry: &(u64, Option<&'a Symbol>)) -> Option<&'a str> {
                entry.1.and_then(|s| s.module.as_deref())
            }
            let next_module = symbols.first().and_then(|first| {
                symbols.iter().position(|s| {
                    module(s) != module(first) || (module(s).is_none() && s.0 != first.0)
                })
            });
            let context = next_module.unwrap_or(2).max(2);
            for (i, symbol) in symbols.iter().enumerate().take(context + 2) {
                if (2..context).contains(&i) {
                    continue;
                }
                if i == context && context > 2 {
                    let omitted = context - 2;
                    println!(
                        "{indent}… {omitted} frame{} omitted …",
                        if omitted == 1 { "" } else { "s" }
                    );
                }
                match symbol {
                    (_, Some(symbol)) => println!("{indent}→ {}", compact_symbol(symbol)),
                    (address, None) => println!(
                        "{indent}→ {}",
                        color(format!("{address:#018x} <unresolved>"), BOLD)
                    ),
                }
            }
        }
    }
}

fn print_path(
    query: &InterceptorContributions<'_>,
    wait: &perfeye::contribution::WaitContribution,
    path: &[ContributionInterval],
    stacks: &mut StackPrinter<'_>,
) {
    let index = stacks.index;
    println!("     Complete route for this example:");
    let mut visits = Vec::<(Option<u64>, StateTimes, u64)>::new();
    let mut cursor = wait.start_ns;
    for part in path {
        if part.start_ns > cursor {
            visits.push((None, StateTimes::default(), part.start_ns - cursor));
        }
        if visits.last().is_none_or(|v| v.0 != Some(part.thread_id)) {
            visits.push((Some(part.thread_id), StateTimes::default(), 0));
        }
        visits
            .last_mut()
            .unwrap()
            .1
            .add(part.kind, part.end_ns - part.start_ns);
        cursor = part.end_ns;
    }
    if cursor < wait.end_ns {
        visits.push((None, StateTimes::default(), wait.end_ns - cursor));
    }
    let last = visits.last().and_then(|v| v.0);
    for (tid, time, gap) in visits {
        let Some(tid) = tid else {
            println!("     → unattributed {}", format_duration(gap));
            continue;
        };
        println!(
            "     → {}{} · {}",
            if query.is_component(tid) {
                "interceptor "
            } else {
                "other thread "
            },
            label(index, tid),
            times(time)
        );
    }
    let wake = &index.wakes[wait.ending_wake];
    if let Some(tid) = wake.waker_thread_id.filter(|tid| Some(*tid) != last) {
        println!("     → {}", label(index, tid));
    }
    println!(
        "     → {} runnable",
        label(index, index.run_slices[wait.blocking_run].thread_id)
    );
    println!("       wake stack:");
    stacks.wake(wait.ending_wake, "       ");
}

fn times(time: StateTimes) -> String {
    let largest = time.run_ns.max(time.ready_ns).max(time.wait_ns);
    [StateKind::Run, StateKind::Ready, StateKind::Wait]
        .into_iter()
        .map(|kind| {
            let text = format!(
                "{} {}",
                if kind == StateKind::Run {
                    "CPU"
                } else {
                    kind.label()
                },
                format_duration(time.get(kind))
            );
            if largest > 0 && time.get(kind) == largest {
                color(format!("[{text}]"), state_color(kind))
            } else {
                text
            }
        })
        .collect::<Vec<_>>()
        .join(" · ")
}
