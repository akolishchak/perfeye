use perfscan::{graph, inventory, reader, report};

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::PathBuf;

use graph::GraphBuilder;
use inventory::{Inventory, ProcessSummary};

#[derive(Default)]
struct Options {
    trace: Option<PathBuf>,
    list_only: bool,
    pid: Option<i32>,
    process: Option<String>,
    top: usize,
    from_ns: u64,
    dot: Option<PathBuf>,
}

fn usage() -> &'static str {
    "Usage:\n  perfscan processes TRACE [--top N] [--from SECONDS]\n  perfscan analyze TRACE [--pid PID | --process NAME] [--top N] [--from SECONDS] [--dot FILE]\n  perfscan TRACE [analysis options]\n\n--from starts analysis that many seconds after the beginning of the trace.\nWithout a selector, analyze chooses the highest-CPU non-kernel process and says which one it chose."
}

fn parse_args() -> Result<Options, String> {
    let mut args = std::env::args_os().skip(1).peekable();
    let mut options = Options {
        top: 3,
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
                options.pid = Some(
                    parse_value(&mut args, "--pid")?
                        .parse()
                        .map_err(|error| format!("invalid --pid value: {error}"))?,
                );
            }
            "--process" => options.process = Some(parse_value(&mut args, "--process")?),
            "--top" => {
                options.top = parse_value(&mut args, "--top")?
                    .parse()
                    .map_err(|error| format!("invalid --top value: {error}"))?;
            }
            "--from" => options.from_ns = parse_seconds(&parse_value(&mut args, "--from")?)?,
            "--dot" => options.dot = Some(PathBuf::from(parse_value_os(&mut args, "--dot")?)),
            "--help" | "-h" => return Err(usage().to_owned()),
            unknown => return Err(format!("unknown option {unknown}\n\n{}", usage())),
        }
    }
    if options.trace.is_none() {
        return Err(usage().to_owned());
    }
    if options.pid.is_some() && options.process.is_some() {
        return Err("--pid and --process are mutually exclusive".to_owned());
    }
    Ok(options)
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

fn select_process<'a>(
    options: &Options,
    processes: &'a [ProcessSummary],
) -> Result<(&'a ProcessSummary, bool), String> {
    if let Some(pid) = options.pid {
        return processes
            .iter()
            .find(|process| process.process_id == pid)
            .map(|process| (process, false))
            .ok_or_else(|| format!("pid {pid} has no complete RUN slices in this trace"));
    }
    if let Some(name) = &options.process {
        if let Some(process) = processes
            .iter()
            .find(|process| process.process_name == *name)
        {
            return Ok((process, false));
        }
        let lowercase = name.to_lowercase();
        let matches: Vec<_> = processes
            .iter()
            .filter(|process| process.process_name.to_lowercase().contains(&lowercase))
            .collect();
        return match matches.as_slice() {
            [process] => Ok((process, false)),
            [] => Err(format!(
                "process {name:?} has no complete RUN slices in this trace"
            )),
            _ => Err(format!(
                "process name {name:?} is ambiguous; select one of these pids: {}",
                matches
                    .iter()
                    .map(|process| format!("{} ({})", process.process_id, process.process_name))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        };
    }
    processes
        .iter()
        .find(|process| process.process_id > 0)
        .map(|process| (process, true))
        .ok_or_else(|| "no non-kernel process has complete RUN slices in this trace".to_owned())
}

fn run() -> Result<(), String> {
    let options = parse_args()?;
    let trace = options.trace.as_ref().unwrap();
    if !trace.is_file() {
        return Err(format!("trace file does not exist: {}", trace.display()));
    }

    let mut inventory = Inventory::default();
    reader::read_trace(trace, &mut inventory)?;
    let start_ns = if options.from_ns == 0 {
        0
    } else {
        if options.from_ns >= inventory.duration_ns() {
            return Err("--from is at or beyond the end of this trace".to_owned());
        }
        let start = inventory.first_timestamp_ns.unwrap() + options.from_ns;
        inventory.retain_from(start);
        println!(
            "Analysis window starts {} into the recording.",
            graph::format_duration(options.from_ns)
        );
        start
    };
    let processes = inventory.process_summaries();
    if options.list_only {
        report::print_processes(&inventory, &processes, options.top);
        return Ok(());
    }

    let (target, automatic) = select_process(&options, &processes)?;
    if automatic {
        println!(
            "\nAuto-selected pid {} ({}) for analysis; use --pid or --process to choose another.",
            target.process_id, target.process_name
        );
    }
    let mut graph = GraphBuilder::new(
        target.process_id,
        target.process_name.clone(),
        &inventory.threads,
    );
    if start_ns == 0 {
        reader::read_trace(trace, &mut graph)?;
    } else {
        reader::read_trace_from(trace, &mut graph, start_ns)?;
    }
    graph.finalize();
    let mut symbol_requests = report::grouping_stack_requests(&graph);
    let mut symbols = resolve_symbols(trace, &symbol_requests);
    let mut diagnosis_requests = report::reported_stack_requests(
        &inventory,
        &graph,
        options.top,
        &symbol_requests,
        &symbols,
    );
    let grouping_requests: HashSet<_> = symbol_requests.iter().copied().collect();
    diagnosis_requests.retain(|request| !grouping_requests.contains(request));
    let known_symbols: HashMap<_, _> = symbol_requests
        .iter()
        .zip(&symbols)
        .filter_map(|(request, symbol)| {
            symbol
                .as_ref()
                .map(|symbol| ((request.process_id, request.address), symbol.clone()))
        })
        .collect();
    diagnosis_requests.retain(|request| {
        if let Some(symbol) = known_symbols.get(&(request.process_id, request.address)) {
            symbol_requests.push(*request);
            symbols.push(Some(symbol.clone()));
            false
        } else {
            true
        }
    });
    let diagnosis_symbols = resolve_symbols(trace, &diagnosis_requests);
    symbol_requests.extend(diagnosis_requests);
    symbols.extend(diagnosis_symbols);
    report::print_analysis(&inventory, &graph, options.top, &symbol_requests, &symbols);

    if let Some(dot) = &options.dot {
        graph.write_dot(dot)?;
        println!("Graphviz graph written to {}", dot.display());
    }
    Ok(())
}

fn resolve_symbols(
    trace: &std::path::Path,
    requests: &[reader::SymbolRequest],
) -> Vec<Option<String>> {
    match reader::symbolicate_trace(trace, requests) {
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

    #[test]
    fn analysis_start_seconds_are_checked() {
        assert_eq!(parse_seconds("0").unwrap(), 0);
        assert_eq!(parse_seconds("0.125").unwrap(), 125_000_000);
        for value in ["-1", "NaN", "inf", "1e100", "later"] {
            assert!(parse_seconds(value).is_err(), "{value}");
        }
    }
}
