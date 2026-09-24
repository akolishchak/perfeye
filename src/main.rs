use perfscan::{graph, inventory, reader, report};

use rayon::prelude::*;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;

use graph::GraphBuilder;
use inventory::{Inventory, ProcessSummary, StackTarget};
use perfscan::event::{
    Event, EventConsumer, EventKind, StackKind, StackStatus, StackTiming, WakeReason,
};

#[derive(Default)]
struct Options {
    trace: Option<PathBuf>,
    list_only: bool,
    pids: Vec<i32>,
    processes: Vec<String>,
    top: usize,
    targets: usize,
    jobs: usize,
    from_ns: u64,
}

fn usage() -> &'static str {
    "Usage:\n  perfscan processes TRACE [--top N] [--from SECONDS]\n  perfscan analyze TRACE [--pid PID]... [--process NAME]... [--targets N] [--jobs N] [--top N] [--from SECONDS]\n  perfscan TRACE [analysis options]\n\nRepeated --pid and --process options select several targets. Without either selector, perfscan shows latency and CPU overviews; fallback waits do not count as latency. --targets limits process shortlists and detailed reports; --top controls candidates within each detailed report."
}

fn parse_args() -> Result<Options, String> {
    let mut args = std::env::args_os().skip(1).peekable();
    let mut options = Options {
        top: 3,
        targets: 3,
        jobs: std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(4),
        ..Options::default()
    };
    if let Some(command) = args.peek().and_then(|value| value.to_str()) {
        match command {
            "processes" => {
                options.list_only = true;
                args.next();
            }
            "analyze" => {
                args.next();
            }
            "help" | "--help" | "-h" => return Err(usage().to_owned()),
            _ => {}
        }
    }
    options.trace = args.next().map(PathBuf::from);
    while let Some(argument) = args.next() {
        let argument_text = argument
            .to_str()
            .ok_or_else(|| "options must be valid UTF-8".to_owned())?;
        match argument_text {
            "--pid" => {
                options.pids.push(
                    parse_value(&mut args, "--pid")?
                        .parse()
                        .map_err(|error| format!("invalid --pid value: {error}"))?,
                );
            }
            "--process" => options.processes.push(parse_value(&mut args, "--process")?),
            "--top" => {
                options.top = parse_value(&mut args, "--top")?
                    .parse()
                    .map_err(|error| format!("invalid --top value: {error}"))?;
            }
            "--targets" => {
                options.targets =
                    parse_positive(&parse_value(&mut args, "--targets")?, "--targets")?;
            }
            "--jobs" => {
                options.jobs = parse_positive(&parse_value(&mut args, "--jobs")?, "--jobs")?;
            }
            "--from" => options.from_ns = parse_seconds(&parse_value(&mut args, "--from")?)?,
            "--help" | "-h" => return Err(usage().to_owned()),
            unknown => return Err(format!("unknown option {unknown}\n\n{}", usage())),
        }
    }
    if options.trace.is_none() {
        return Err(usage().to_owned());
    }
    Ok(options)
}

fn parse_positive(value: &str, option: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| format!("{option} requires a positive integer"))
}

fn parse_seconds(value: &str) -> Result<u64, String> {
    let invalid = || "--from requires a finite, nonnegative number of seconds".to_owned();
    let seconds = value.parse::<f64>().map_err(|_| invalid())?;
    let duration = std::time::Duration::try_from_secs_f64(seconds).map_err(|_| invalid())?;
    duration.as_nanos().try_into().map_err(|_| invalid())
}

fn parse_value(
    args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    option: &str,
) -> Result<String, String> {
    parse_value_os(args, option)?
        .into_string()
        .map_err(|_| format!("{option} value must be valid UTF-8"))
}

fn parse_value_os(
    args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    option: &str,
) -> Result<OsString, String> {
    args.next()
        .ok_or_else(|| format!("{option} requires a value"))
}

fn select_processes(
    options: &Options,
    summaries: &[ProcessSummary],
    eligible: &HashSet<i32>,
) -> Result<(Vec<ProcessSummary>, bool), String> {
    let explicit = !options.pids.is_empty() || !options.processes.is_empty();
    let mut selected = HashSet::new();
    for &pid in &options.pids {
        if summaries.iter().any(|process| process.process_id == pid) {
            selected.insert(pid);
        } else {
            return Err(format!(
                "pid {pid} has no complete RUN slices in this trace"
            ));
        }
    }
    for name in &options.processes {
        let exact: Vec<_> = summaries
            .iter()
            .filter(|process| process.process_name.eq_ignore_ascii_case(name))
            .collect();
        let matches = if exact.is_empty() {
            let lowercase = name.to_lowercase();
            summaries
                .iter()
                .filter(|process| process.process_name.to_lowercase().contains(&lowercase))
                .collect::<Vec<_>>()
        } else {
            exact
        };
        if matches.is_empty() {
            return Err(format!(
                "process {name:?} has no complete RUN slices in this trace"
            ));
        }
        selected.extend(matches.into_iter().map(|process| process.process_id));
    }
    if !explicit {
        selected.extend(eligible);
        selected.extend(
            summaries
                .iter()
                .filter(|process| process.process_id > 0)
                .take(options.targets)
                .map(|process| process.process_id),
        );
    }
    let processes: Vec<_> = summaries
        .iter()
        .filter(|process| selected.contains(&process.process_id))
        .cloned()
        .collect();
    if processes.is_empty() {
        Err("no eligible non-kernel process has complete RUN slices in this trace".to_owned())
    } else {
        Ok((processes, !explicit))
    }
}

#[derive(Default)]
struct Discovery {
    inventory: Inventory,
    from_ns: u64,
    first_ns: Option<u64>,
    external_wakes: HashMap<(u64, u64), u64>,
}

impl Discovery {
    fn new(from_ns: u64) -> Self {
        Self {
            from_ns,
            ..Self::default()
        }
    }

    fn eligible_processes(&self) -> HashSet<i32> {
        let user_processes: HashSet<_> = self
            .inventory
            .run_slices
            .iter()
            .filter(|slice| !slice.user_stack.is_empty())
            .filter_map(|slice| self.inventory.threads.get(&slice.thread_id))
            .map(|thread| thread.process_id)
            .collect();
        let last_run: HashMap<_, _> =
            self.inventory
                .run_slices
                .iter()
                .fold(HashMap::new(), |mut runs, slice| {
                    runs.entry(slice.thread_id)
                        .and_modify(|end: &mut u64| *end = (*end).max(slice.end_ns))
                        .or_insert(slice.end_ns);
                    runs
                });
        self.external_wakes
            .iter()
            .filter_map(|(&(waker_tid, wakee_tid), &at_ns)| {
                let waker = self.inventory.threads.get(&waker_tid)?;
                let wakee = self.inventory.threads.get(&wakee_tid)?;
                (waker.process_id > 0
                    && wakee.process_id > 0
                    && waker.process_id != wakee.process_id
                    && user_processes.contains(&wakee.process_id)
                    && last_run.get(&wakee_tid).is_some_and(|end| *end > at_ns))
                .then_some(wakee.process_id)
            })
            .collect()
    }
}

impl EventConsumer for Discovery {
    type StackTarget = StackTarget;

    fn event(&mut self, event: Event) -> Result<Option<Self::StackTarget>, String> {
        let first = *self.first_ns.get_or_insert(event.timestamp_ns);
        if event.timestamp_ns >= first.saturating_add(self.from_ns)
            && let EventKind::Wake {
                wakee,
                waker: Some(waker),
                reason,
            } = event.kind
            && !matches!(
                reason,
                Some(
                    WakeReason::ConditionRecheck
                        | WakeReason::ThreadExit
                        | WakeReason::InterruptContext
                )
            )
        {
            self.external_wakes
                .entry((waker, wakee))
                .or_insert(event.timestamp_ns);
        }
        self.inventory.event(event)
    }

    fn stack(
        &mut self,
        targets: &[Self::StackTarget],
        kind: StackKind,
        frames: Vec<u64>,
        timing: StackTiming,
    ) {
        self.inventory.stack(targets, kind, frames, timing);
    }

    fn stack_status(&mut self, thread_id: u64, targets: &[Self::StackTarget], status: StackStatus) {
        self.inventory.stack_status(thread_id, targets, status);
    }
}

#[derive(Clone)]
struct AnalysisSummary {
    process: ProcessSummary,
    episodes: usize,
    latency_ns: u64,
    worst_ns: u64,
    round_trips: usize,
    round_trip_ns: u64,
    worst_round_trip_ns: u64,
}

struct Analysis {
    summary: AnalysisSummary,
    graph: GraphBuilder,
}

#[derive(Default)]
struct AnalysisBatch {
    winners: Vec<Analysis>,
}

impl AnalysisBatch {
    fn insert(&mut self, analysis: Analysis, limit: usize, automatic: bool) {
        self.winners.push(analysis);
        if automatic {
            let mut ranked: Vec<_> = (0..self.winners.len()).collect();
            let mut keep = vec![false; ranked.len()];
            ranked.sort_by_key(|&index| {
                std::cmp::Reverse(self.winners[index].summary.process.cpu_ns)
            });
            for &index in ranked.iter().take(limit) {
                keep[index] = true;
            }
            ranked
                .sort_by_key(|&index| std::cmp::Reverse(self.winners[index].summary.round_trip_ns));
            for &index in ranked
                .iter()
                .filter(|&&index| self.winners[index].summary.round_trip_ns > 0)
                .take(limit)
            {
                keep[index] = true;
            }
            self.winners = self
                .winners
                .drain(..)
                .enumerate()
                .filter_map(|(index, analysis)| keep[index].then_some(analysis))
                .collect();
        } else {
            self.winners
                .sort_by(|left, right| compare_analysis(&right.summary, &left.summary, false));
            self.winners.truncate(limit);
        }
    }

    fn merge(mut self, other: Self, limit: usize, automatic: bool) -> Self {
        for analysis in other.winners {
            self.insert(analysis, limit, automatic);
        }
        self
    }
}

fn compare_analysis(left: &AnalysisSummary, right: &AnalysisSummary, automatic: bool) -> Ordering {
    let key = |summary: &AnalysisSummary| {
        if automatic {
            (
                summary.process.cpu_ns,
                summary.round_trip_ns,
                summary.round_trips,
                summary.worst_round_trip_ns,
            )
        } else {
            (
                summary.latency_ns,
                summary.worst_ns,
                summary.episodes,
                summary.process.cpu_ns,
            )
        }
    };
    key(left)
        .cmp(&key(right))
        .then_with(|| right.process.process_id.cmp(&left.process.process_id))
}

fn analyze_target(
    trace: &reader::PreparedTrace,
    inventory: &Inventory,
    target: &ProcessSummary,
    start_ns: u64,
    recurring_waits: &Arc<HashSet<(u64, u64)>>,
) -> Result<Analysis, String> {
    let mut graph = GraphBuilder::new(
        target.process_id,
        target.process_name.clone(),
        &inventory.threads,
    )
    .with_recurring_waits(Arc::clone(recurring_waits));
    if start_ns == 0 {
        trace.read(&mut graph)?;
    } else {
        reader::read_prepared_from(trace, &mut graph, start_ns)?;
    }
    graph.finalize();
    let mut episodes = 0;
    let mut latency_ns = 0_u64;
    let mut worst_ns = 0_u64;
    let mut round_trips = 0;
    let mut route_impact = HashMap::new();
    let mut worst_round_trip_ns = 0_u64;
    for trip in graph.confident_round_trips() {
        let Some(latency) = graph.critical_path_ns(trip) else {
            continue;
        };
        round_trips += 1;
        let total = route_impact
            .entry(graph.round_trip_route(trip))
            .or_insert(0_u64);
        *total = total.saturating_add(latency);
        worst_round_trip_ns = worst_round_trip_ns.max(latency);
        episodes += 1;
        latency_ns = latency_ns.saturating_add(latency);
        worst_ns = worst_ns.max(latency);
    }
    for burst in graph.confident_fallback_bursts() {
        if let Some(latency) = graph.fallback_critical_path_ns(burst) {
            episodes += 1;
            latency_ns = latency_ns.saturating_add(latency);
            worst_ns = worst_ns.max(latency);
        }
    }
    Ok(Analysis {
        summary: AnalysisSummary {
            process: target.clone(),
            episodes,
            latency_ns,
            worst_ns,
            round_trips,
            round_trip_ns: route_impact.into_values().max().unwrap_or(0),
            worst_round_trip_ns,
        },
        graph,
    })
}

fn run() -> Result<(), String> {
    let options = parse_args()?;
    let trace = options.trace.as_ref().unwrap();
    if !trace.is_file() {
        return Err(format!("trace file does not exist: {}", trace.display()));
    }

    let mut discovery = Discovery::new(options.from_ns);
    let prepared = reader::prepare_trace(trace, &mut discovery)?;
    let start_ns = if options.from_ns == 0 {
        0
    } else {
        if options.from_ns >= discovery.inventory.duration_ns() {
            return Err("--from is at or beyond the end of this trace".to_owned());
        }
        let start = discovery.inventory.first_timestamp_ns.unwrap() + options.from_ns;
        discovery.inventory.retain_from(start);
        println!(
            "Analysis window starts {} into the recording.",
            graph::format_duration(options.from_ns)
        );
        start
    };
    let eligible = discovery.eligible_processes();
    let inventory = discovery.inventory;
    let processes = inventory.process_summaries();
    if options.list_only {
        report::print_processes(&inventory, &processes, options.top);
        return Ok(());
    }

    let (targets, automatic) = select_processes(&options, &processes, &eligible)?;
    let target_count = targets.len();
    let automatic_counts = automatic.then(|| {
        (
            processes
                .iter()
                .filter(|process| eligible.contains(&process.process_id))
                .count(),
            processes
                .iter()
                .filter(|process| process.process_id > 0)
                .count(),
        )
    });
    let keep = options.targets.min(target_count);
    let recurring_waits = Arc::new(inventory.recurring_waits());
    let mut analyses = if target_count == 1 {
        vec![analyze_target(
            &prepared,
            &inventory,
            &targets[0],
            start_ns,
            &recurring_waits,
        )?]
    } else {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(options.jobs.min(target_count))
            .build()
            .map_err(|error| format!("cannot create analysis worker pool: {error}"))?;
        pool.install(|| {
            targets
                .par_iter()
                .try_fold(AnalysisBatch::default, |mut batch, target| {
                    batch.insert(
                        analyze_target(&prepared, &inventory, target, start_ns, &recurring_waits)?,
                        keep,
                        automatic,
                    );
                    Ok::<_, String>(batch)
                })
                .try_reduce(AnalysisBatch::default, |left, right| {
                    Ok::<_, String>(left.merge(right, keep, automatic))
                })
        })?
        .winners
    };
    analyses.sort_by(|left, right| compare_analysis(&right.summary, &left.summary, automatic));

    if let Some((eligible, observed)) = automatic_counts {
        println!(
            "\nAnalyzed {target_count} candidates ({eligible} of {observed} running processes passed the latency filter); showing up to {} leading CPU and latency targets.",
            options.targets
        );
    } else if target_count > 1 {
        println!("\nAnalyzed {target_count} selected processes.");
    }
    let detailed: Vec<_> = if automatic {
        let mut latency: Vec<_> = analyses.iter().collect();
        latency.sort_by_key(|analysis| std::cmp::Reverse(analysis.summary.round_trip_ns));
        let mut selected = HashSet::new();
        let mut detailed = Vec::new();
        for rank in 0..options.targets {
            for candidate in [analyses.get(rank), latency.get(rank).copied()] {
                if let Some(analysis) = candidate
                    && (analysis.summary.process.cpu_ns > 0 || analysis.summary.round_trip_ns > 0)
                    && selected.insert(analysis.summary.process.process_id)
                {
                    detailed.push(analysis);
                    if detailed.len() == options.targets {
                        break;
                    }
                }
            }
            if detailed.len() == options.targets {
                break;
            }
        }
        detailed
    } else {
        analyses.iter().collect()
    };
    if automatic || target_count > 1 {
        let overview_targets: Vec<_> = analyses
            .iter()
            .map(|analysis| (&analysis.summary.process, &analysis.graph))
            .collect();
        let detail_ids: Vec<_> = detailed
            .iter()
            .map(|analysis| analysis.summary.process.process_id)
            .collect();
        report::print_overview(
            &prepared,
            &inventory,
            &overview_targets,
            options.targets,
            &detail_ids,
        );
    }

    for (index, analysis) in detailed.into_iter().enumerate() {
        if automatic || target_count > 1 {
            println!("\nDETAIL #{}", index + 1);
        }
        print_analysis(
            &prepared,
            &inventory,
            &analysis.graph,
            options.top,
            automatic,
        );
    }

    Ok(())
}

fn print_analysis(
    trace: &reader::PreparedTrace,
    inventory: &Inventory,
    graph: &GraphBuilder,
    top: usize,
    automatic: bool,
) {
    let prepared = if automatic {
        report::prepare_automatic_analysis(inventory, graph, top)
    } else {
        report::prepare_analysis(inventory, graph, top)
    };
    let symbol_requests = report::reported_stack_requests(graph, &prepared);
    let symbols = resolve_symbols(trace, &symbol_requests);
    report::print_analysis(inventory, graph, &prepared, &symbol_requests, &symbols);
}

fn resolve_symbols(
    trace: &reader::PreparedTrace,
    requests: &[reader::SymbolRequest],
) -> Vec<Option<String>> {
    match trace.symbolicate(requests) {
        Ok(symbols) => symbols,
        Err(error) => {
            eprintln!("perfscan: warning: {error}; displaying raw stack addresses");
            vec![None; requests.len()]
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("perfscan: {error}");
        if error.starts_with("Usage:") {
            std::process::exit(0);
        }
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: i32, name: &str, cpu_ns: u64) -> ProcessSummary {
        ProcessSummary {
            process_id: pid,
            process_name: name.into(),
            cpu_ns,
            run_slices: 1,
            threads: 1,
        }
    }

    #[test]
    fn analysis_start_seconds_are_checked() {
        assert_eq!(parse_seconds("0").unwrap(), 0);
        assert_eq!(parse_seconds("0.125").unwrap(), 125_000_000);
        for value in ["-1", "NaN", "inf", "1e100", "later"] {
            assert!(parse_seconds(value).is_err(), "{value}");
        }
    }

    #[test]
    fn repeated_name_and_pid_selectors_form_one_pid_set() {
        let summaries = vec![
            process(10, "msedge.exe", 30),
            process(20, "msedge.exe", 20),
            process(30, "helper.exe", 10),
        ];
        let options = Options {
            pids: vec![20, 30],
            processes: vec!["MSEDGE.EXE".into()],
            ..Options::default()
        };
        let (selected, automatic) =
            select_processes(&options, &summaries, &HashSet::new()).unwrap();
        assert!(!automatic);
        assert_eq!(
            selected
                .iter()
                .map(|process| process.process_id)
                .collect::<Vec<_>>(),
            [10, 20, 30]
        );
    }

    #[test]
    fn automatic_selection_adds_leading_cpu_consumers() {
        let summaries = vec![process(10, "busy", 30), process(20, "latency", 20)];
        let options = Options {
            targets: 1,
            ..Options::default()
        };
        let (selected, automatic) =
            select_processes(&options, &summaries, &HashSet::from([20])).unwrap();
        assert!(automatic);
        assert_eq!(
            selected
                .iter()
                .map(|process| process.process_id)
                .collect::<Vec<_>>(),
            [10, 20]
        );
    }

    #[test]
    fn automatic_reports_keep_cpu_and_completed_path_leaders() {
        let mut batch = AnalysisBatch::default();
        for (pid, cpu, round_trip, fallback) in
            [(10, 100, 1, 1), (20, 1, 100, 100), (30, 2, 0, 1_000)]
        {
            batch.insert(
                Analysis {
                    summary: AnalysisSummary {
                        process: process(pid, "test", cpu),
                        episodes: 1,
                        latency_ns: fallback,
                        worst_ns: fallback,
                        round_trips: usize::from(round_trip > 0),
                        round_trip_ns: round_trip,
                        worst_round_trip_ns: round_trip,
                    },
                    graph: GraphBuilder::new(pid, "test".into(), &HashMap::new()),
                },
                1,
                true,
            );
        }
        let mut kept: Vec<_> = batch
            .winners
            .iter()
            .map(|analysis| analysis.summary.process.process_id)
            .collect();
        kept.sort_unstable();
        assert_eq!(kept, [10, 20]);
    }
}
