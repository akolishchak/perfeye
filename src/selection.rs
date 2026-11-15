use perfeye::CallGroup;
use perfeye::{Analysis, Trace, trace_index::ProcessSummary};
use std::collections::HashSet;

pub struct SelectionOptions {
    pub pids: Vec<i32>,
    pub processes: Vec<String>,
    pub targets: usize,
}

impl Default for SelectionOptions {
    fn default() -> Self {
        Self {
            pids: Vec::new(),
            processes: Vec::new(),
            targets: 3,
        }
    }
}

pub struct SelectionResult<'a> {
    pub analysis: Analysis<'a>,
    finding_limit: usize,
    pub cpu_pids: Vec<i32>,
    pub automatic: bool,
    pub candidate_count: usize,
    pub eligible_count: usize,
    pub observed_count: usize,
}

impl SelectionResult<'_> {
    pub fn findings(&self) -> Vec<CallGroup<'_>> {
        self.analysis.completed_calls(self.finding_limit).collect()
    }
}

pub fn analyze<'a>(
    trace: &'a Trace,
    options: &SelectionOptions,
) -> Result<SelectionResult<'a>, String> {
    let processes = trace.processes();
    let (targets, automatic) = select_processes(options, processes, trace.eligible_processes())?;
    let pids: Vec<_> = targets.iter().map(|process| process.process_id).collect();
    let analysis = trace.analyze_targets(&pids)?;
    let cpu_pids = targets
        .iter()
        .filter(|process| process.cpu_ns > 0 && process.cpu_ns >= trace.index().duration_ns() / 100)
        .take(options.targets)
        .map(|process| process.process_id)
        .collect();
    Ok(SelectionResult {
        analysis,
        finding_limit: if automatic { options.targets } else { 0 },
        cpu_pids,
        automatic,
        candidate_count: targets.len(),
        eligible_count: processes
            .iter()
            .filter(|process| trace.eligible_processes().contains(&process.process_id))
            .count(),
        observed_count: processes
            .iter()
            .filter(|process| process.process_id > 0)
            .count(),
    })
}

pub(crate) fn select_processes<'a>(
    options: &SelectionOptions,
    summaries: &'a [ProcessSummary],
    eligible: &HashSet<i32>,
) -> Result<(Vec<&'a ProcessSummary>, bool), String> {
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
        .collect();
    if processes.is_empty() {
        Err("no eligible non-kernel process has complete RUN slices in this trace".to_owned())
    } else {
        Ok((processes, !explicit))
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
    fn repeated_name_and_pid_selectors_form_one_pid_set() {
        let summaries = vec![
            process(10, "msedge.exe", 30),
            process(20, "msedge.exe", 20),
            process(30, "helper.exe", 10),
        ];
        let options = SelectionOptions {
            pids: vec![20, 30],
            processes: vec!["MSEDGE.EXE".into()],
            targets: 1,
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
        let options = SelectionOptions {
            targets: 1,
            ..SelectionOptions::default()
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
}
