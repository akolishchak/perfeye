use crate::report::subpaths::{Finding, SubpathAccumulator};
use perfscan::{AnalysisSummary, TargetAnalysis, Trace, inventory::ProcessSummary};
use rayon::prelude::*;
use std::cmp::Ordering;
use std::collections::HashSet;

pub struct SelectionOptions {
    pub pids: Vec<i32>,
    pub processes: Vec<String>,
    pub targets: usize,
    pub jobs: usize,
}

impl Default for SelectionOptions {
    fn default() -> Self {
        Self {
            pids: Vec::new(),
            processes: Vec::new(),
            targets: 3,
            jobs: std::thread::available_parallelism()
                .map_or(1, usize::from)
                .min(4),
        }
    }
}

pub struct SelectionResult {
    pub analyses: Vec<TargetAnalysis>,
    pub subpaths: Vec<Finding>,
    pub details: Vec<DetailSelection>,
    pub automatic: bool,
    pub candidate_count: usize,
    pub eligible_count: usize,
    pub observed_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DetailKind {
    Latency,
    Cpu,
}

#[derive(Clone, Copy)]
pub struct DetailSelection {
    pub index: usize,
    pub kind: DetailKind,
}

pub fn analyze(scan: &Trace, options: &SelectionOptions) -> Result<SelectionResult, String> {
    let processes = scan.processes();
    let (targets, automatic) = select_processes(options, processes, scan.eligible_processes())?;
    let candidate_count = targets.len();
    let keep = options.targets.min(candidate_count);
    let batch = if candidate_count == 1 {
        let mut batch = AnalysisBatch::default();
        batch.insert(scan.analyze_target(targets[0].process_id)?, keep, automatic);
        batch
    } else {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(options.jobs.min(candidate_count))
            .build()
            .map_err(|error| format!("cannot create analysis worker pool: {error}"))?;
        pool.install(|| {
            targets
                .par_iter()
                .try_fold(AnalysisBatch::default, |mut batch, target| {
                    batch.insert(scan.analyze_target(target.process_id)?, keep, automatic);
                    Ok::<_, String>(batch)
                })
                .try_reduce(AnalysisBatch::default, |left, right| {
                    Ok::<_, String>(left.merge(right, keep, automatic))
                })
        })?
    };
    let mut analyses = batch.winners;
    let subpaths = batch.subpaths.findings(scan.inventory(), options.targets);
    analyses.sort_by(|left, right| compare_analysis(&right.summary, &left.summary, automatic));

    let details = choose_details(
        &analyses,
        options.targets,
        automatic,
        scan.inventory().duration_ns() / 100,
    );
    Ok(SelectionResult {
        analyses,
        subpaths,
        details,
        automatic,
        candidate_count,
        eligible_count: processes
            .iter()
            .filter(|process| scan.eligible_processes().contains(&process.process_id))
            .count(),
        observed_count: processes
            .iter()
            .filter(|process| process.process_id > 0)
            .count(),
    })
}

fn choose_details(
    analyses: &[TargetAnalysis],
    limit: usize,
    automatic: bool,
    min_cpu_ns: u64,
) -> Vec<DetailSelection> {
    if automatic {
        let mut latency: Vec<_> = (0..analyses.len()).collect();
        latency.sort_by_key(|&index| std::cmp::Reverse(analyses[index].summary.round_trip_ns));
        let mut selected = HashSet::new();
        let mut details = Vec::new();
        for rank in 0..limit {
            for (index, kind) in [
                (analyses.get(rank).map(|_| rank), DetailKind::Cpu),
                (latency.get(rank).copied(), DetailKind::Latency),
            ] {
                if let Some(index) = index
                    && match kind {
                        DetailKind::Cpu => {
                            analyses[index].summary.process.cpu_ns > 0
                                && analyses[index].summary.process.cpu_ns >= min_cpu_ns
                        }
                        DetailKind::Latency => analyses[index].summary.round_trip_ns > 0,
                    }
                    && selected.insert(analyses[index].summary.process.process_id)
                {
                    details.push(DetailSelection { index, kind });
                    if details.len() == limit {
                        break;
                    }
                }
            }
            if details.len() == limit {
                break;
            }
        }
        details.sort_by_key(|detail| {
            let summary = &analyses[detail.index].summary;
            match detail.kind {
                DetailKind::Latency => (0, std::cmp::Reverse(summary.round_trip_ns)),
                DetailKind::Cpu => (1, std::cmp::Reverse(summary.process.cpu_ns)),
            }
        });
        details
    } else {
        (0..analyses.len())
            .map(|index| DetailSelection {
                index,
                kind: DetailKind::Latency,
            })
            .collect()
    }
}

fn select_processes<'a>(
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

#[derive(Default)]
struct AnalysisBatch {
    winners: Vec<TargetAnalysis>,
    subpaths: SubpathAccumulator,
}

impl AnalysisBatch {
    fn insert(&mut self, analysis: TargetAnalysis, limit: usize, automatic: bool) {
        self.subpaths.add_graph(&analysis.graph);
        self.winners.push(analysis);
        self.trim(limit, automatic);
    }

    fn trim(&mut self, limit: usize, automatic: bool) {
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
        self.subpaths.merge(other.subpaths);
        self.winners.extend(other.winners);
        self.trim(limit, automatic);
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
            ..SelectionOptions::default()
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

    #[test]
    fn automatic_reports_keep_cpu_and_completed_path_leaders() {
        let mut batch = AnalysisBatch::default();
        for (pid, cpu, round_trip, fallback) in
            [(10, 100, 1, 1), (20, 1, 100, 100), (30, 2, 0, 1_000)]
        {
            batch.insert(
                TargetAnalysis {
                    summary: AnalysisSummary {
                        process: process(pid, "test", cpu),
                        episodes: 1,
                        latency_ns: fallback,
                        worst_ns: fallback,
                        round_trips: usize::from(round_trip > 0),
                        round_trip_ns: round_trip,
                        worst_round_trip_ns: round_trip,
                    },
                    graph: perfscan::graph::GraphBuilder::new(
                        pid,
                        "test".into(),
                        &Default::default(),
                    ),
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

    #[test]
    fn automatic_details_follow_overview_sections() {
        let analyses: Vec<_> = [(10, 100, 1), (20, 50, 200), (30, 30, 0)]
            .into_iter()
            .map(|(pid, cpu, round_trip)| TargetAnalysis {
                summary: AnalysisSummary {
                    process: process(pid, "test", cpu),
                    episodes: 0,
                    latency_ns: 0,
                    worst_ns: 0,
                    round_trips: usize::from(round_trip > 0),
                    round_trip_ns: round_trip,
                    worst_round_trip_ns: round_trip,
                },
                graph: perfscan::graph::GraphBuilder::new(pid, "test".into(), &Default::default()),
            })
            .collect();
        let details = choose_details(&analyses, 3, true, 0);
        assert_eq!(
            details
                .iter()
                .map(|detail| (
                    analyses[detail.index].summary.process.process_id,
                    detail.kind
                ))
                .collect::<Vec<_>>(),
            [
                (20, DetailKind::Latency),
                (10, DetailKind::Cpu),
                (30, DetailKind::Cpu),
            ]
        );
    }
}
