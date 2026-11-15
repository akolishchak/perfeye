use perfeye::{Trace, event, graph, reader, trace_index};

mod report;
mod selection;

use selection::SelectionOptions;
use trace_index::TraceIndex;

use std::ffi::OsString;
use std::path::PathBuf;

struct Options {
    trace: Option<PathBuf>,
    list_only: bool,
    contribution: bool,
    full_path: bool,
    components: SelectionOptions,
    component_threads: Vec<u64>,
    analysis: SelectionOptions,
    top: usize,
    from_ns: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            trace: None,
            list_only: false,
            contribution: false,
            full_path: false,
            components: SelectionOptions::default(),
            component_threads: Vec::new(),
            analysis: SelectionOptions::default(),
            top: 3,
            from_ns: 0,
        }
    }
}

fn usage() -> &'static str {
    "Usage:\n  perfeye processes TRACE [--top N] [--from SECONDS]\n  perfeye analyze TRACE [--pid PID]... [--process NAME]... [--targets N] [--top N] [--from SECONDS]\n  perfeye contribution TRACE [--pid PID | --process NAME]... [--component NAME | --component-pid PID]... [--component-thread INTERNAL_ID]... [--top N] [--full-path] [--from SECONDS]\n  perfeye TRACE [analysis options]\n\nSelected processes form one joined target. Without selectors, perfeye selects processes automatically and shows latency and CPU overviews; fallback waits do not count as latency. --targets limits automatic call groups and CPU processes; --top limits findings and threads in a detail. For contribution, --top limits stack locations and wait groups; --full-path expands complete example routes. --jobs N remains accepted for existing scripts and has no effect on the single graph pass."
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
            "contribution" => {
                options.contribution = true;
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
            "--component" => options
                .components
                .processes
                .push(parse_value(&mut args, "--component")?),
            "--component-pid" => options.components.pids.push(
                parse_value(&mut args, "--component-pid")?
                    .parse()
                    .map_err(|error| format!("invalid --component-pid value: {error}"))?,
            ),
            "--component-thread" => options.component_threads.push(
                parse_value(&mut args, "--component-thread")?
                    .parse()
                    .map_err(|error| format!("invalid --component-thread value: {error}"))?,
            ),
            "--full-path" => options.full_path = true,
            "--top" => {
                options.top = parse_value(&mut args, "--top")?
                    .parse()
                    .map_err(|error| format!("invalid --top value: {error}"))?;
            }
            "--targets" => {
                options.analysis.targets =
                    parse_positive(&parse_value(&mut args, "--targets")?, "--targets")?;
            }
            // Accepted for existing scripts; the joined graph uses one event pass.
            "--jobs" => {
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
    if !options.contribution
        && (!options.components.pids.is_empty()
            || !options.components.processes.is_empty()
            || !options.component_threads.is_empty())
    {
        return Err("component selectors require the contribution command".into());
    }
    if options.full_path && !options.contribution {
        return Err("--full-path requires the contribution command".into());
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
            report::format_duration(options.from_ns)
        );
    }
    report::print_trace_coverage(scan.index());
    let processes = scan.processes();
    if options.list_only {
        report::print_processes(scan.index(), processes, options.top);
        return Ok(());
    }
    if options.contribution {
        let resolve = |options: &SelectionOptions| -> Result<Vec<i32>, String> {
            if options.pids.is_empty() && options.processes.is_empty() {
                return Ok(Vec::new());
            }
            Ok(
                selection::select_processes(options, scan.processes(), scan.eligible_processes())?
                    .0
                    .iter()
                    .map(|process| process.process_id)
                    .collect(),
            )
        };
        let applications = resolve(&options.analysis)?;
        let components = resolve(&options.components)?;
        let query =
            scan.interceptor_contributions(perfeye::contribution::InterceptorSelection {
                applications: &applications,
                interceptors: &components,
                threads: &options.component_threads,
            })?;
        report::print_contribution(
            &scan,
            &query,
            &applications,
            &components,
            &options.component_threads,
            options.top,
            options.full_path,
        );
        return Ok(());
    }
    let result = selection::analyze(&scan, &options.analysis)?;
    if result.automatic {
        println!(
            "\nAnalyzed {} processes as one target ({} of {} running processes passed the latency filter); showing up to {} CPU processes and latency groups.",
            result.candidate_count,
            result.eligible_count,
            result.observed_count,
            options.analysis.targets
        );
    } else if result.candidate_count > 1 {
        println!("\nAnalyzed {} selected processes.", result.candidate_count);
    }
    if result.automatic {
        report::print_overview(
            &scan,
            &result.analysis,
            &result.findings(),
            &result.cpu_pids,
            options.top,
        );
        for (rank, finding) in result.findings().iter().enumerate() {
            println!("\nDETAIL #{} — selected for latency", rank + 1);
            print_analysis(
                scan.prepared_trace(),
                scan.index(),
                &result.analysis,
                options.top,
                None,
                Some(finding),
            );
        }
        for (rank, &pid) in result.cpu_pids.iter().enumerate() {
            println!(
                "\nDETAIL #{} — selected for CPU",
                result.findings().len() + rank + 1
            );
            print_analysis(
                scan.prepared_trace(),
                scan.index(),
                &result.analysis,
                options.top,
                Some(pid),
                None,
            );
        }
    } else {
        print_analysis(
            scan.prepared_trace(),
            scan.index(),
            &result.analysis,
            options.top,
            None,
            None,
        );
    }
    Ok(())
}

fn print_analysis(
    trace: &reader::PreparedTrace,
    trace_index: &TraceIndex,
    analysis: &perfeye::Analysis<'_>,
    top: usize,
    cpu_process: Option<i32>,
    finding: Option<&perfeye::CallGroup<'_>>,
) {
    let graph = analysis.graph();
    let measured: Vec<_> = if finding.is_none() {
        analysis
            .cpu_usage(usize::MAX)
            .threads()
            .map(|thread| (*thread).clone())
            .collect()
    } else {
        Vec::new()
    };
    let prepared = if let Some(finding) = finding {
        report::prepare_latency_details(trace_index, finding.details(), Some(analysis.scheduling()))
    } else if let Some(pid) = cpu_process {
        report::prepare_automatic_cpu_analysis(trace_index, &measured, top, pid)
    } else {
        report::prepare_analysis(
            trace_index,
            graph,
            top,
            Some(analysis.scheduling()),
            &measured,
        )
    };
    let symbol_requests = report::reported_stack_requests(trace_index, graph, &prepared);
    let symbols = match trace.resolve_with(&symbol_requests, &mut |message| {
        eprintln!("perfeye: {message}");
    }) {
        Ok(symbols) => symbols,
        Err(error) => {
            eprintln!("perfeye: warning: {error}; displaying raw stack addresses");
            vec![None; symbol_requests.len()]
        }
    };
    report::print_analysis(
        trace_index,
        graph,
        &prepared,
        &symbol_requests,
        &symbols,
        cpu_process.is_some(),
    );
}

fn main() {
    if let Err(error) = run() {
        eprintln!("perfeye: {error}");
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
