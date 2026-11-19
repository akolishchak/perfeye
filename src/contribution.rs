//! Interceptor time on recorded dependencies that end an application's waits.
//!
//! Select application PIDs, interceptor PIDs, and optional dedicated interceptor
//! thread lifetimes through [`crate::Trace::interceptor_contributions`]. Measurements
//! include CPU, READY and retained WAIT within each application wait. External
//! threads are followed but contribute zero interceptor time. [`ContributionSummary`]
//! also merges interceptor intervals across waits to count overlapping time once.
//! These attributed timings do not predict application time saved.

use crate::{findings::StateTimes, graph::StateKind, trace_index::TraceIndex, workers::Workers};
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::thread_index::ThreadIndex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Why a dependency walk left time unattributed.
pub enum ContributionStop {
    /// Reached the beginning of the application's wait.
    WaitStart,
    /// A wake has no identified source thread.
    UnknownWake,
    /// Required execution or wake records are missing.
    MissingState,
    /// A worker returned to receiving new work; its earlier job is separate.
    WorkerBoundary,
    /// Recorded links would loop at the same timestamp or contradict thread state.
    InconsistentState,
}

#[derive(Clone, Copy)]
/// Contribution to one actual application wait, with references into the trace index.
pub struct WaitContribution {
    /// Index of the application's blocking execution interval.
    pub blocking_run: usize,
    /// Index of the first wake ending that wait; identifies this occurrence.
    pub ending_wake: usize,
    /// Application's blocking timestamp, in nanoseconds on the trace clock.
    pub start_ns: u64,
    /// Timestamp when the application became runnable, excluding its later READY time.
    pub end_ns: u64,
    /// Component CPU, READY and retained WAIT on the followed sequence.
    pub times: StateTimes,
    /// Followed time on threads outside the component.
    pub outside_ns: u64,
    /// Earlier time for which no dependency was followed.
    pub unattributed_ns: u64,
    /// First reason time could not be attributed, or `WaitStart` when fully covered.
    pub stop: ContributionStop,
}

#[derive(Clone, Copy)]
/// One half-open timed interval in a reconstructed dependency sequence.
pub struct ContributionInterval {
    /// Internal thread lifetime identity.
    pub thread_id: u64,
    /// CPU execution, READY, or retained WAIT.
    pub kind: StateKind,
    /// Inclusive timestamp on the trace clock.
    pub start_ns: u64,
    /// Exclusive timestamp on the trace clock.
    pub end_ns: u64,
    /// Execution record supplying CPU or blocking-stack evidence, when available.
    pub run: Option<usize>,
    /// Wake that ended a WAIT or started READY, when available.
    pub wake: Option<usize>,
}

#[derive(Clone, Copy, Default)]
/// Accumulated values across waits; overlapping waits can count the same work again.
pub struct ContributionTotals {
    /// Number of actual application waits, including zero component contributions.
    pub count: usize,
    /// Number of examined waits containing a positive component contribution.
    pub affected: usize,
    /// Sum of component CPU, READY and retained WAIT.
    pub times: StateTimes,
    /// Sum of the complete application wait durations.
    pub wait_ns: u64,
    /// Sum of followed durations outside the component.
    pub outside_ns: u64,
    /// Sum of unattributed durations.
    pub unattributed_ns: u64,
}

impl ContributionTotals {
    fn add(&mut self, wait: &WaitContribution) {
        self.count += 1;
        self.affected += usize::from(wait.times.total_ns() > 0);
        for kind in [StateKind::Run, StateKind::Ready, StateKind::Wait] {
            self.times.add(kind, wait.times.get(kind));
        }
        self.wait_ns = self.wait_ns.saturating_add(wait.end_ns - wait.start_ns);
        self.outside_ns = self.outside_ns.saturating_add(wait.outside_ns);
        self.unattributed_ns = self.unattributed_ns.saturating_add(wait.unattributed_ns);
    }
}

/// Waits with matching application block and final wake stacks and process identities.
pub struct ContributionGroup<'query, 'trace> {
    /// Summed measurements for every matching wait, including zero contributions.
    pub totals: ContributionTotals,
    /// Actual occurrence with the greatest component contribution, for detail.
    representative: ApplicationWait<'query, 'trace>,
}

impl<'query, 'trace> ContributionGroup<'query, 'trace> {
    /// Actual wait with the greatest interceptor contribution in this group.
    pub fn representative(&self) -> &ApplicationWait<'query, 'trace> {
        &self.representative
    }
}

/// Component locations across measured application waits, combining threads within each process.
#[derive(Default)]
pub struct ContributionLocations {
    /// Summed CPU, READY and retained WAIT, including repeated attribution across waits.
    pub times: StateTimes,
    /// Distinct switch-outs observed within attributed CPU intervals, including missing stacks.
    pub cpu_observations: usize,
    /// Those switch-outs with a captured stack. Repeated attribution counts once.
    pub cpu_captures: usize,
    /// Full CPU stacks ranked by distinct observations, then execution-record order.
    /// Observations do not assign CPU duration to a function.
    pub cpu_sites: Vec<ContributionSample>,
    /// Captured WAIT locations, ranked by accumulated duration at each full stack.
    /// Waits without captured stacks remain included in `times`.
    pub wait_sites: Vec<ContributionSite>,
}

/// Distinct switch-out observations sharing a full user and kernel stack.
pub struct ContributionSample {
    /// Execution record containing representative frames.
    pub run: usize,
    /// Number of distinct captured switch-outs at this stack.
    pub observations: usize,
}

/// Time accumulated at a full captured WAIT stack across threads in one process.
#[derive(Default)]
pub struct ContributionSite {
    /// Execution record containing the blocking stack, borrowed through its index.
    pub run: usize,
    /// Summed attributed WAIT duration at this location.
    pub time_ns: u64,
    /// Application waits with a positive contribution at this stack.
    pub application_waits: usize,
    /// Median contribution per affected application wait.
    pub contribution_median_ns: u64,
    /// 95th percentile of contribution per affected application wait.
    pub contribution_p95_ns: u64,
    /// Largest contribution to one application wait.
    pub contribution_worst_ns: u64,
}

/// Measurements across all selected application waits. No stack collection is required.
pub struct InterceptorTotals {
    /// All selected waits, including those with zero interceptor time.
    pub totals: ContributionTotals,
    /// Duration covered by interceptor intervals, counting overlapping time once.
    pub overlap_adjusted_ns: u64,
    /// Waits missing the boundary stacks required for grouping.
    pub ungrouped: ContributionTotals,
}

/// Overall component measurements and groups ranked by summed component time.
pub struct ContributionSummary<'query, 'trace> {
    query: &'query InterceptorContributions<'trace>,
    /// All selected application waits, before grouping and display limits.
    pub totals: ContributionTotals,
    /// Component interval union across all waits, threads and state kinds.
    /// Parallel or repeated attribution of the same time counts once.
    /// This overlap-adjusted duration does not predict application time saved.
    pub overlap_adjusted_ns: u64,
    /// Waits missing the boundary stacks required for grouping.
    pub ungrouped: ContributionTotals,
    /// Highest contributing groups; only this list is affected by the result limit.
    groups: Vec<ContributionGroup<'query, 'trace>>,
    /// Component stacks across all waits, before display limits.
    pub locations: ContributionLocations,
}

impl<'query, 'trace> ContributionSummary<'query, 'trace> {
    /// Selected groups in descending order of summed interceptor contribution.
    pub fn groups(&self) -> &[ContributionGroup<'query, 'trace>] {
        &self.groups
    }

    /// Stack measurements for the selected groups, in the same order.
    /// Matching waits are revisited without retaining all reconstructed paths.
    pub fn group_locations(&self) -> Vec<ContributionLocations> {
        self.query.group_locations(&self.groups)
    }
}

#[derive(Hash, PartialEq, Eq)]
struct WaitKey<'a>(i32, &'a [u64], &'a [u64], i32, i32, &'a [u64], &'a [u64]);

/// Processes and additional internal thread lifetimes included in an interceptor query.
pub struct InterceptorSelection<'a> {
    /// Application processes whose actual blocked intervals are measured.
    pub applications: &'a [i32],
    /// Processes performing interception work.
    pub interceptors: &'a [i32],
    /// Additional dedicated threads, using internal lifetime identities.
    pub threads: &'a [u64],
}
impl InterceptorSelection<'_> {
    pub(crate) fn validate(&self, index: &TraceIndex) -> Result<(), String> {
        if self.applications.is_empty() || (self.interceptors.is_empty() && self.threads.is_empty())
        {
            return Err("select application processes and component processes or threads".into());
        }
        for pid in self.applications.iter().chain(self.interceptors) {
            if !index.threads.values().any(|info| info.process_id == *pid) {
                return Err(format!("pid {pid} is absent from the trace"));
            }
        }
        for tid in self.threads {
            if !index.threads.contains_key(tid) {
                return Err(format!("internal thread {tid} is absent from the trace"));
            }
        }
        Ok(())
    }
}

/// A reusable query borrowing a trace's records and cached worker information.
/// Construct with [`crate::Trace::interceptor_contributions`]. No symbols are resolved.
pub struct InterceptorContributions<'a> {
    index: &'a TraceIndex,
    threads: &'a ThreadIndex,
    workers: &'a Workers,
    applications: HashSet<i32>,
    components: HashSet<i32>,
    component_threads: HashSet<u64>,
}

/// One application's measured wait, tied to the query that supplies its path.
/// Fields of the measurement can be inspected through Deref; the view is read-only.
pub struct ApplicationWait<'query, 'trace> {
    query: &'query InterceptorContributions<'trace>,
    measurement: WaitContribution,
}
impl std::ops::Deref for ApplicationWait<'_, '_> {
    type Target = WaitContribution;
    fn deref(&self) -> &WaitContribution {
        &self.measurement
    }
}
impl ApplicationWait<'_, '_> {
    /// Reconstruct this wait's intervals using the owning query.
    pub fn path(&self) -> Vec<ContributionInterval> {
        self.query.path(&self.measurement)
    }
}

impl<'a> InterceptorContributions<'a> {
    pub(crate) fn new(
        index: &'a TraceIndex,
        threads: &'a ThreadIndex,
        workers: &'a Workers,
        applications: &[i32],
        components: &[i32],
        component_threads: &[u64],
    ) -> Self {
        Self {
            index,
            threads,
            workers,
            applications: applications.iter().copied().collect(),
            components: components.iter().copied().collect(),
            component_threads: component_threads.iter().copied().collect(),
        }
    }

    /// Whether this internal thread belongs to the selected component.
    pub fn is_component(&self, thread: u64) -> bool {
        self.component_threads.contains(&thread)
            || self
                .index
                .threads
                .get(&thread)
                .is_some_and(|info| self.components.contains(&info.process_id))
    }

    fn run_before(&self, tid: u64, at: u64) -> Option<usize> {
        let runs = &self.threads.0.get(&tid)?.runs;
        runs.partition_point(|&i| self.index.run_slices[i].start_ns < at)
            .checked_sub(1)
            .map(|p| runs[p])
    }

    fn first_wake(&self, tid: u64, at: u64) -> Option<usize> {
        let wakes = &self.threads.0.get(&tid)?.wakes;
        wakes
            .get(wakes.partition_point(|&i| self.index.wakes[i].timestamp_ns < at))
            .copied()
    }

    fn wait(&self, wi: usize) -> Option<WaitContribution> {
        let wake = &self.index.wakes[wi];
        if !self
            .index
            .threads
            .get(&wake.wakee_thread_id)
            .is_some_and(|info| self.applications.contains(&info.process_id))
        {
            return None;
        }
        let ri = self.run_before(wake.wakee_thread_id, wake.timestamp_ns)?;
        let run = &self.index.run_slices[ri];
        // Only the first wake after an actual blocking switch ends this wait.
        // This rejects old blocks, wakes before switch-out, and repeated wake records.
        if !run.blocked
            || run.end_ns >= wake.timestamp_ns
            || self.first_wake(run.thread_id, run.end_ns) != Some(wi)
        {
            return None;
        }
        Some(WaitContribution {
            blocking_run: ri,
            ending_wake: wi,
            start_ns: run.end_ns,
            end_ns: wake.timestamp_ns,
            times: StateTimes::default(),
            outside_ns: 0,
            unattributed_ns: 0,
            stop: ContributionStop::WaitStart,
        })
    }

    /// Measure each actual application wait once, including wholly unattributed waits.
    /// Results borrow no paths; reconstruct selected details with [`ApplicationWait::path`].
    pub fn waits(&self) -> impl Iterator<Item = ApplicationWait<'_, 'a>> + '_ {
        (0..self.index.wakes.len())
            .filter_map(|wi| self.wait(wi))
            .map(|wait| ApplicationWait {
                query: self,
                measurement: self.measure(wait, |_| {}),
            })
    }

    fn measure(
        &self,
        mut wait: WaitContribution,
        mut component: impl FnMut(ContributionInterval),
    ) -> WaitContribution {
        let boundary = wait;
        let (unattributed, stop) = self.walk(&boundary, |part| {
            let duration = part.end_ns - part.start_ns;
            if self.is_component(part.thread_id) {
                wait.times.add(part.kind, duration);
                component(part);
            } else {
                wait.outside_ns += duration;
            }
        });
        wait.unattributed_ns = unattributed;
        wait.stop = stop;
        wait
    }

    /// Reconstruct one measurement's followed intervals in timestamp order.
    /// Gaps between intervals are unattributed time.
    /// Pass a measurement produced by this query; stacks remain in the trace index.
    fn path(&self, wait: &WaitContribution) -> Vec<ContributionInterval> {
        let mut parts = Vec::new();
        self.walk(wait, |part| parts.push(part));
        parts.reverse();
        parts
    }

    fn walk(
        &self,
        wait: &WaitContribution,
        mut emit: impl FnMut(ContributionInterval),
    ) -> (u64, ContributionStop) {
        let mut lo = wait.start_ns;
        let mut at = wait.end_ns;
        let Some(mut tid) = self.index.wakes[wait.ending_wake].waker_thread_id else {
            return (at - lo, ContributionStop::UnknownWake);
        };
        let mut same_time = HashSet::new();
        let mut previous = at;
        let mut stop = ContributionStop::WaitStart;
        let mut unattributed = 0;
        // Each entry returns to a waiting thread at the start of its wait.
        let mut waiting = Vec::<(u64, u64)>::new();
        macro_rules! missing {
            ($reason:expr) => {{
                unattributed += at - lo;
                if stop == ContributionStop::WaitStart {
                    stop = $reason;
                }
                at = lo;
                continue;
            }};
        }
        loop {
            if at == lo {
                if let Some((parent, parent_lo)) = waiting.pop() {
                    tid = parent;
                    lo = parent_lo;
                    // Before a receive wait lies the worker's previous job.
                    if at > lo && self.workers.job_ends.contains(&(tid, at)) {
                        missing!(ContributionStop::WorkerBoundary);
                    }
                    continue;
                }
                break;
            }
            if at < previous {
                same_time.clear();
                previous = at;
            }
            if !same_time.insert(tid) {
                missing!(ContributionStop::InconsistentState);
            }
            let mut part = |kind, start_ns: u64, run, wake| {
                let start_ns = start_ns.max(lo);
                if at > start_ns {
                    emit(ContributionInterval {
                        thread_id: tid,
                        kind,
                        start_ns,
                        end_ns: at,
                        run,
                        wake,
                    });
                }
                start_ns
            };
            let Some(ri) = self.run_before(tid, at) else {
                // A new thread can have a recorded READY prefix before its first RUN.
                let Some(events) = self.threads.0.get(&tid) else {
                    missing!(ContributionStop::MissingState);
                };
                let pos = events
                    .wakes
                    .partition_point(|&i| self.index.wakes[i].timestamp_ns <= at);
                let Some(wi) = pos.checked_sub(1).map(|p| events.wakes[p]) else {
                    missing!(ContributionStop::MissingState);
                };
                let wake = &self.index.wakes[wi];
                at = part(StateKind::Ready, wake.timestamp_ns, None, Some(wi));
                if at == lo {
                    continue;
                }
                let Some(source) = wake.waker_thread_id else {
                    missing!(ContributionStop::UnknownWake);
                };
                tid = source;
                continue;
            };
            let run = &self.index.run_slices[ri];
            if at <= run.end_ns {
                at = part(StateKind::Run, run.start_ns, Some(ri), None);
            } else if !run.blocked {
                at = part(StateKind::Ready, run.end_ns, Some(ri), None);
            } else {
                let Some(wi) = self
                    .first_wake(tid, run.end_ns)
                    .filter(|&wi| self.index.wakes[wi].timestamp_ns <= at)
                else {
                    missing!(ContributionStop::MissingState);
                };
                let wake = &self.index.wakes[wi];
                at = part(StateKind::Ready, wake.timestamp_ns, None, Some(wi));
                if at == lo {
                    continue;
                }
                if let Some(source) = wake.waker_thread_id {
                    waiting.push((tid, lo));
                    lo = run.end_ns.max(lo);
                    tid = source;
                    continue;
                }
                if !self.workers.job_waits.contains(&(tid, run.end_ns)) {
                    missing!(ContributionStop::UnknownWake);
                }
                // Worker evidence allows retaining this wait; a known waker above
                // instead replaces it with the waker's history, including external work.
                let start = run.end_ns.max(lo);
                if at > start {
                    emit(ContributionInterval {
                        thread_id: tid,
                        kind: StateKind::Wait,
                        start_ns: start,
                        end_ns: at,
                        run: Some(ri),
                        wake: Some(wi),
                    });
                }
                at = start;
            }
        }
        (unattributed, stop)
    }

    /// Group and rank waits by summed component time. Overall totals and overlap-adjusted time
    /// cover every selected wait, including ungrouped results and groups beyond `limit`.
    pub fn summary(&self, limit: usize) -> ContributionSummary<'_, 'a> {
        let mut locations = Locations::default();
        let (all, groups) = self.summarize(limit, Some(&mut locations));
        ContributionSummary {
            query: self,
            totals: all.totals,
            overlap_adjusted_ns: all.overlap_adjusted_ns,
            ungrouped: all.ungrouped,
            groups,
            locations: locations.finish(),
        }
    }

    /// Measure totals and overlap-adjusted time without accumulating stack statistics.
    pub fn totals(&self) -> InterceptorTotals {
        self.summarize(0, None).0
    }

    fn summarize(
        &self,
        limit: usize,
        mut locations: Option<&mut Locations<'a>>,
    ) -> (InterceptorTotals, Vec<ContributionGroup<'_, 'a>>) {
        // Borrow full stack slices for collision-safe grouping without stack copies.
        let mut groups = HashMap::<WaitKey<'_>, ContributionGroup>::new();
        let mut totals = ContributionTotals::default();
        let mut ungrouped = ContributionTotals::default();
        let mut wall = IntervalUnion::default();
        for wi in 0..self.index.wakes.len() {
            let Some(wait) = self.wait(wi) else {
                continue;
            };
            let wait = self.measure(wait, |part| {
                wall.insert(part.start_ns, part.end_ns);
                if let Some(locations) = &mut locations {
                    locations.add(self.index, part);
                }
            });
            if let Some(locations) = &mut locations {
                locations.end_wait();
            }
            totals.add(&wait);
            let Some(key) = self.key(&wait) else {
                ungrouped.add(&wait);
                continue;
            };
            if limit == 0 {
                continue;
            }
            let group = groups.entry(key).or_insert_with(|| ContributionGroup {
                totals: ContributionTotals::default(),
                representative: ApplicationWait {
                    query: self,
                    measurement: wait,
                },
            });
            group.totals.add(&wait);
            if wait.times.total_ns() > group.representative.times.total_ns() {
                group.representative.measurement = wait;
            }
        }
        let mut groups: Vec<_> = groups
            .into_values()
            .filter(|g| g.totals.times.total_ns() > 0)
            .collect();
        groups.sort_unstable_by_key(|g| {
            (
                std::cmp::Reverse(g.totals.times.total_ns()),
                g.representative.start_ns,
                g.representative.ending_wake,
            )
        });
        groups.truncate(limit);
        (
            InterceptorTotals {
                totals,
                overlap_adjusted_ns: wall.total,
                ungrouped,
            },
            groups,
        )
    }

    /// Accumulate component stacks for selected groups, in the supplied group order.
    /// Only matching waits are traversed; no complete paths or stack copies are stored.
    fn group_locations(&self, groups: &[ContributionGroup<'_, '_>]) -> Vec<ContributionLocations> {
        let selected: HashMap<_, _> = groups
            .iter()
            .enumerate()
            .filter_map(|(i, group)| self.key(&group.representative).map(|key| (key, i)))
            .collect();
        let mut locations: Vec<_> = groups.iter().map(|_| Locations::default()).collect();
        if !selected.is_empty() {
            for wi in 0..self.index.wakes.len() {
                let Some(wait) = self.wait(wi) else { continue };
                if let Some(i) = self.key(&wait).and_then(|key| selected.get(&key)) {
                    self.measure(wait, |part| locations[*i].add(self.index, part));
                    locations[*i].end_wait();
                }
            }
        }
        locations.into_iter().map(Locations::finish).collect()
    }

    fn key(&self, wait: &WaitContribution) -> Option<WaitKey<'_>> {
        let run = &self.index.run_slices[wait.blocking_run];
        let wake = &self.index.wakes[wait.ending_wake];
        let (kernel, user) = self.index.wake_stacks(wait.ending_wake);
        if (run.kernel_stack.is_empty() && run.user_stack.is_empty())
            || (kernel.is_empty() && user.is_empty())
        {
            return None;
        }
        let pid = |tid| {
            self.index
                .threads
                .get(&tid)
                .map_or(-1, |info| info.process_id)
        };
        Some(WaitKey(
            pid(run.thread_id),
            &run.kernel_stack,
            &run.user_stack,
            wake.waker_thread_id.map_or(-1, pid),
            wake.stack_process_id,
            kernel,
            user,
        ))
    }
}

#[derive(Default)]
struct Locations<'a> {
    result: ContributionLocations,
    observed: HashSet<usize>,
    samples: HashMap<ProcessStack<'a>, ContributionSample>,
    waits: HashMap<ProcessStack<'a>, WaitLocation>,
    current_wait: HashMap<ProcessStack<'a>, u64>,
}

// Raw addresses share an address space within a process; thread identity is irrelevant.
type ProcessStack<'a> = (i32, &'a [u64], &'a [u64]);

#[derive(Default)]
struct WaitLocation {
    site: ContributionSite,
    contributions: Vec<u64>,
}

impl<'a> Locations<'a> {
    fn add(&mut self, index: &'a TraceIndex, part: ContributionInterval) {
        let duration = part.end_ns - part.start_ns;
        self.result.times.add(part.kind, duration);
        let Some(ri) = part.run else { return };
        let run = &index.run_slices[ri];
        let captured = !run.kernel_stack.is_empty() || !run.user_stack.is_empty();
        let key = (
            index.threads[&part.thread_id].process_id,
            run.kernel_stack.as_slice(),
            run.user_stack.as_slice(),
        );
        match part.kind {
            // Never attach a switch-out stack recorded after the path left this RUN.
            StateKind::Run if run.end_ns <= part.end_ns && self.observed.insert(ri) => {
                // Several application waits can traverse this same switch-out.
                self.result.cpu_observations += 1;
                if captured {
                    self.result.cpu_captures += 1;
                    let sample = self.samples.entry(key).or_insert(ContributionSample {
                        run: ri,
                        observations: 0,
                    });
                    sample.observations += 1;
                    sample.run = sample.run.min(ri);
                }
            }
            StateKind::Wait if captured => {
                let location = self.waits.entry(key).or_insert_with(|| WaitLocation {
                    site: ContributionSite {
                        run: ri,
                        ..Default::default()
                    },
                    ..Default::default()
                });
                location.site.time_ns += duration;
                *self.current_wait.entry(key).or_default() += duration;
            }
            _ => {}
        }
    }

    // Combine all visits to a stack within one application wait before ranking it.
    fn end_wait(&mut self) {
        for (key, duration) in self.current_wait.drain() {
            self.waits
                .get_mut(&key)
                .unwrap()
                .contributions
                .push(duration);
        }
    }

    fn finish(mut self) -> ContributionLocations {
        self.end_wait();
        for (_, mut location) in self.waits {
            let stats = crate::statistics::DurationStats::from_samples(&mut location.contributions);
            let site = &mut location.site;
            site.application_waits = stats.count;
            site.contribution_median_ns = stats.median_ns;
            site.contribution_p95_ns = stats.p95_ns;
            site.contribution_worst_ns = stats.max_ns;
            self.result.wait_sites.push(location.site);
        }
        self.result.cpu_sites = self.samples.into_values().collect();
        self.result
            .cpu_sites
            .sort_unstable_by_key(|s| (std::cmp::Reverse(s.observations), s.run));
        self.result
            .wait_sites
            .sort_unstable_by_key(|s| (std::cmp::Reverse(s.time_ns), s.run));
        self.result
    }
}

#[derive(Default)]
struct IntervalUnion {
    ranges: BTreeMap<u64, u64>,
    total: u64,
}

impl IntervalUnion {
    fn insert(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        if let Some((&s, &e)) = self.ranges.range(..=start).next_back() {
            if e >= end {
                return;
            }
            if e >= start {
                start = s;
            }
        }
        while let Some((&s, &e)) = self.ranges.range(start..).next() {
            if s > end {
                break;
            }
            self.total -= e - s;
            self.ranges.remove(&s);
            end = end.max(e);
        }
        self.ranges.insert(start, end);
        self.total += end - start;
    }
}

#[cfg(test)]
mod tests;
