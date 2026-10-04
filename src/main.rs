use perfscan::{Trace, event, graph, inventory, reader};

mod report;
mod selection;

use inventory::Inventory;
use selection::{DetailKind, SelectionOptions};

use std::ffi::OsString;
use std::path::PathBuf;

struct Options {
    trace: Option<PathBuf>,
    list_only: bool,
    analysis: SelectionOptions,
    top: usize,
    from_ns: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            trace: None,
            list_only: false,
            analysis: SelectionOptions::default(),
            top: 3,
            from_ns: 0,
        }
    }
}

fn usage() -> &'static str {
    "Usage:\n  perfscan processes TRACE [--top N] [--from SECONDS]\n  perfscan analyze TRACE [--pid PID]... [--process NAME]... [--targets N] [--jobs N] [--top N] [--from SECONDS]\n  perfscan TRACE [analysis options]\n\nRepeated --pid and --process options select several targets. Without either selector, perfscan shows latency and CPU overviews; fallback waits do not count as latency. --targets limits process shortlists and detailed reports; --top controls candidates within each detailed report."
}

fn parse_args() -> Result<Options, String> {
    let mut args = std::env::args_os().skip(1).peekable();
    let mut options = Options::default();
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
                options.analysis.pids.push(
                    parse_value(&mut args, "--pid")?
                        .parse()
                        .map_err(|error| format!("invalid --pid value: {error}"))?,
                );
            }
            "--process" => options
                .analysis
                .processes
                .push(parse_value(&mut args, "--process")?),
            "--top" => {
                options.top = parse_value(&mut args, "--top")?
                    .parse()
                    .map_err(|error| format!("invalid --top value: {error}"))?;
            }
            "--targets" => {
                options.analysis.targets =
                    parse_positive(&parse_value(&mut args, "--targets")?, "--targets")?;
            }
            "--jobs" => {
                options.analysis.jobs =
                    parse_positive(&parse_value(&mut args, "--jobs")?, "--jobs")?;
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
    args.next()
        .ok_or_else(|| format!("{option} requires a value"))?
        .into_string()
        .map_err(|_| format!("{option} value must be valid UTF-8"))
}

fn run() -> Result<(), String> {
    let options = parse_args()?;
    let scan = Trace::open(options.trace.as_ref().unwrap(), options.from_ns)?;
    if options.from_ns > 0 {
        println!(
            "Analysis window starts {} into the recording.",
            graph::format_duration(options.from_ns)
        );
    }
    let processes = scan.processes();
    if options.list_only {
        report::print_processes(scan.inventory(), processes, options.top);
        return Ok(());
    }
    let result = selection::analyze(&scan, &options.analysis)?;
    if result.automatic {
        println!(
            "\nAnalyzed {} candidates ({} of {} running processes passed the latency filter); showing up to {} leading CPU and latency targets.",
            result.candidate_count,
            result.eligible_count,
            result.observed_count,
            options.analysis.targets
        );
    } else if result.candidate_count > 1 {
        println!("\nAnalyzed {} selected processes.", result.candidate_count);
    }
    if result.automatic || result.candidate_count > 1 {
        let overview_targets: Vec<_> = result
            .analyses
            .iter()
            .map(|analysis| (&analysis.summary.process, &analysis.graph))
            .collect();
        let detail_ids: Vec<_> = result
            .details
            .iter()
            .map(|detail| {
                (
                    result.analyses[detail.index].summary.process.process_id,
                    detail.kind == DetailKind::Cpu || !result.automatic,
                )
            })
            .collect();
        report::print_overview(
            scan.prepared_trace(),
            scan.inventory(),
            &overview_targets,
            &result.subpaths,
            options.analysis.targets,
            &detail_ids,
        );
    }
    for (rank, detail) in result.details.iter().enumerate() {
        if result.automatic || result.candidate_count > 1 {
            let reason = if result.automatic {
                match detail.kind {
                    DetailKind::Latency => " — selected for latency",
                    DetailKind::Cpu => " — selected for CPU",
                }
            } else {
                ""
            };
            println!("\nDETAIL #{}{reason}", rank + 1);
        }
        print_analysis(
            scan.prepared_trace(),
            scan.inventory(),
            &result.analyses[detail.index].graph,
            options.top,
            result.automatic,
            detail.kind == DetailKind::Cpu,
            detail.finding.map(|index| &result.subpaths[index]),
        );
    }
    Ok(())
}

fn print_analysis(
    trace: &reader::PreparedTrace,
    inventory: &Inventory,
    graph: &graph::GraphBuilder,
    top: usize,
    automatic: bool,
    cpu_first: bool,
    finding: Option<&perfscan::findings::LatencyFinding>,
) {
    let prepared = if let Some(finding) = finding {
        report::prepare_latency_finding(inventory, graph, finding)
    } else if automatic {
        report::prepare_automatic_cpu_analysis(inventory, graph, top)
    } else {
        report::prepare_analysis(inventory, graph, top)
    };
    let symbol_requests = report::reported_stack_requests(graph, &prepared);
    let symbols = match trace.symbolicate_with(&symbol_requests, &mut |message| {
        eprintln!("perfscan: {message}");
    }) {
        Ok(symbols) => symbols,
        Err(error) => {
            eprintln!("perfscan: warning: {error}; displaying raw stack addresses");
            vec![None; symbol_requests.len()]
        }
    };
    report::print_analysis(
        inventory,
        graph,
        &prepared,
        &symbol_requests,
        &symbols,
        cpu_first,
    );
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

    #[test]
    fn analysis_start_seconds_are_checked() {
        assert_eq!(parse_seconds("0").unwrap(), 0);
        assert_eq!(parse_seconds("0.125").unwrap(), 125_000_000);
        for value in ["-1", "NaN", "inf", "1e100", "later"] {
            assert!(parse_seconds(value).is_err(), "{value}");
        }
    }
}
