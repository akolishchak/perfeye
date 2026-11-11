//! Thread states and recorded wake links for selected processes and their dependencies.
//!
//! RUN means executing, READY means able to run but waiting for CPU time, and
//! WAIT means unable to run until woken. Times use the trace's clock in
//! nanoseconds; thread IDs identify lifetimes rather than reusable OS IDs.
//! A critical path follows recorded wakes through a request's thread states.
//! Separate requests retain separate histories when they share a thread.

use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::num::NonZeroUsize;
use std::sync::Arc;

pub use crate::event::RunEnd;
use crate::event::{
    Event, EventConsumer, EventKind, StackKind, StackStatus, StackTiming, WakeReason,
};
use crate::trace_index::ThreadInfo;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
/// Whether a thread is executing, waiting for CPU time, or waiting to be woken.
pub enum StateKind {
    /// Executing on a CPU.
    Run,
    /// Runnable but not executing.
    Ready,
    /// Blocked until a wake makes it runnable.
    Wait,
}

impl StateKind {
    /// Uppercase state name: `RUN`, `READY`, or `WAIT`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Run => "RUN",
            Self::Ready => "READY",
            Self::Wait => "WAIT",
        }
    }
}

#[derive(Clone, Copy, Debug)]
/// Relationship between two recorded thread states.
pub enum EdgeKind {
    /// Consecutive states of the same thread.
    Continuation,
    /// A recorded wake, indexed into [`GraphBuilder::wake_sites`].
    Wake(usize),
}

#[derive(Clone, Debug)]
/// A directed link between indices in [`GraphBuilder::nodes`].
pub struct Edge {
    /// Source node index.
    pub from: usize,
    /// Destination node index.
    pub to: usize,
    /// Timestamp of the transition or wake.
    pub at_ns: u64,
    /// Same-thread transition or recorded wake.
    pub kind: EdgeKind,
}

#[derive(Clone, Debug)]
/// Stack context and recipient of a wake relevant to this graph.
pub struct WakeSite {
    /// Identity of the recorded context, also used for symbol lookup.
    pub thread_id: u64,
    /// Process owning the recorded stack context.
    pub process_id: i32,
    /// True when `thread_id` identifies the thread that caused the wake.
    /// False for a trace context with no identified waking thread.
    pub has_waker: bool,
    /// Internal identity of the thread made runnable.
    pub wakee_thread_id: u64,
    /// Process owning the recipient.
    pub wakee_process_id: i32,
    /// Raw leaf-first kernel frames; empty if unavailable.
    pub kernel_stack: Vec<u64>,
    /// Raw leaf-first user frames; retained only for an identified waking thread.
    pub user_stack: Vec<u64>,
    /// Capture timing of the user frames, if available.
    pub user_stack_timing: Option<StackTiming>,
}

#[derive(Clone, Debug)]
struct Predecessor {
    // Previous state traversed by this particular request, not any incoming graph edge.
    node: usize,
    // Stop at the wake's timestamp, even if this RUN continued after sending it.
    until_ns: u64,
    // Index into that node's paths: shared states can hold several request histories.
    path: usize,
}

#[derive(Clone, Debug)]
struct PreviousPath {
    // One-based node index lets Option use zero for an initial activation.
    node: NonZeroUsize,
    path: usize,
}

#[derive(Clone, Debug)]
struct PathInfo {
    // Accumulated state time up to the start of the containing node.
    score_before_ns: u64,
    // Index in GraphBuilder::roots. Keeping it to 32 bits reduces per-state storage.
    root: u32,
    ambiguous: bool,
    // Thread awaiting this branch's return. For A -> B -> C, C's caller is B,
    // while root still identifies A's request. Returning to B restores B's caller.
    caller: u64,
    // Whether this branch may extend. A reply stops the returning branch but keeps
    // its saved predecessors; other branches of the same open request may continue.
    active: bool,
    // Whether this history still passes the WAIT-continuation rules. Once cleared,
    // it remains available as context but cannot enter completed_call_paths.
    linked: bool,
    // The predecessor ends at this state's start, so no per-entry timestamp is needed.
    predecessor: Option<PreviousPath>,
}

#[derive(Clone, Debug)]
/// One uninterrupted scheduler state of a thread.
/// Stacks belong to RUN switch-outs; WAIT stacks are found on the preceding RUN.
pub struct Node {
    /// Index in [`GraphBuilder::nodes`].
    pub id: usize,
    /// Internal thread identity.
    pub thread_id: u64,
    /// Owning process, or a negative value if unknown.
    pub process_id: i32,
    /// Scheduler state during this interval.
    pub kind: StateKind,
    /// Start timestamp.
    pub start_ns: u64,
    /// End timestamp, or `None` if the state has not ended in the trace.
    pub end_ns: Option<u64>,
    /// Logical CPU for RUN states, otherwise `None`.
    pub cpu_id: Option<u32>,
    /// Raw leaf-first kernel frames associated with this state's switch-out.
    pub kernel_stack: Vec<u64>,
    /// Raw leaf-first user frames associated with this state's switch-out.
    pub user_stack: Vec<u64>,
    /// Capture timing of the user frames, if available.
    pub user_stack_timing: Option<StackTiming>,
    /// A user capture was expected, even if no frames arrived.
    pub user_stack_expected: bool,
    /// Why a RUN state ended. A RUN without a recorded switch-out contributes
    /// no measured CPU, even if another switch-in closes its graph state.
    pub run_end: Option<RunEnd>,
    /// Recorded cause of the wake ending a WAIT, if available.
    pub wake_reason: Option<WakeReason>,
    paths: Box<[PathInfo]>,
}

impl Node {
    /// State duration, or `None` if its end was not recorded.
    pub fn duration_ns(&self) -> Option<u64> {
        self.end_ns.map(|end| end.saturating_sub(self.start_ns))
    }
}

#[derive(Clone, Debug)]
struct Candidate {
    // A PathInfo advanced through its node up to the current event.
    score_ns: u64,
    root: usize,
    ambiguous: bool,
    caller: u64,
    linked: bool,
    predecessor: Predecessor,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
struct PathEnd {
    score_ns: u64,
    root: usize,
    node: usize,
    until_ns: u64,
    path: usize,
}

#[derive(Clone, Debug)]
struct ClientRoot {
    start_ns: u64,
    client_thread_id: u64,
    client_process_id: i32,
    client_waiting: bool,
    client_resumed: bool,
    client_recheck_pending: bool,
    completed: bool,
    fallback_completed: bool,
    // Whether any branch of this request may continue; active is per-branch instead.
    open: bool,
    // Linked RUN/READY branches and waits inside worker jobs, across all processes.
    live_branches: usize,
    // Active, linked target RUN/READY histories carrying this request. Zero records
    // a possible fallback end; a later linked activation clears that saved time.
    target_active_count: usize,
    target_dormant_since_ns: Option<u64>,
    target_terminal: Option<Candidate>,
    activation_wake_site: usize,
    // A nested call is a separate candidate, not a second outer request.
    nested: bool,
    // Learned delegated reply: (waking thread, recipient, timestamp).
    // Earlier acknowledgements leave this work pending.
    return_wake: Option<(u64, u64, u64)>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
/// A linked call ending when a reply wakes its starting thread.
/// Stored timestamps measure wall time; [`GraphBuilder::critical_path_ns`]
/// measures the accumulated state time of the selected linked sequence.
pub struct RoundTrip {
    /// Timestamp of the wake starting the call.
    pub start_ns: u64,
    /// Timestamp of the reply waking the caller.
    pub response_wake_ns: u64,
    /// Timestamp when the caller next ran, if observed.
    pub client_run_ns: Option<u64>,
    /// Internal identity of the starting thread.
    pub client_thread_id: u64,
    /// Process owning the starting thread.
    pub client_process_id: i32,
    /// The saved history was marked ambiguous during reconstruction.
    pub ambiguous: bool,
    /// The recorded wake history stays within the call's worker jobs.
    pub request_scoped: bool,
    /// Index of the starting wake in [`GraphBuilder::wake_sites`].
    pub activation_wake_site: usize,
    /// Index of the reply wake in [`GraphBuilder::wake_sites`].
    pub completion_wake_site: usize,
    terminal: Option<PathEnd>,
}

#[allow(dead_code)]
impl RoundTrip {
    /// Elapsed nanoseconds from activation to reply wake, unlike the timestamp field.
    pub fn response_wake_ns(&self) -> u64 {
        self.response_wake_ns.saturating_sub(self.start_ns)
    }

    /// Elapsed nanoseconds until the caller ran again, including its post-reply READY time.
    pub fn client_resume_ns(&self) -> Option<u64> {
        self.client_run_ns
            .map(|at_ns| at_ns.saturating_sub(self.start_ns))
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
/// Target activity without a confirmed reply, ending at its saved blocking boundary.
pub struct FallbackBurst {
    /// Timestamp of the wake starting the activity.
    pub start_ns: u64,
    /// Timestamp of the saved end boundary.
    pub end_ns: u64,
    /// Internal identity of the thread starting the activity.
    pub client_thread_id: u64,
    /// Process owning that starting thread.
    pub client_process_id: i32,
    /// The saved history was marked ambiguous during reconstruction.
    pub ambiguous: bool,
    /// Index of the starting wake in [`GraphBuilder::wake_sites`].
    pub activation_wake_site: usize,
    terminal: Option<PathEnd>,
}

#[allow(dead_code)]
impl FallbackBurst {
    /// Wall time between activation and the saved end boundary, in nanoseconds.
    pub fn elapsed_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }
}

#[derive(Default, Clone, Debug)]
/// Trace-quality counters and unusual transitions encountered while building the graph.
/// Counts describe observed records, not inferred performance problems.
pub struct GraphIntegrity {
    /// Lost-event markers received.
    pub loss_markers: u64,
    /// Reader-reported out-of-order markers.
    pub retrograde_markers: u64,
    /// Reader-reported out-of-range time markers.
    pub past_event_markers: u64,
    /// Stack-capture error markers.
    pub stack_errors: u64,
    /// Non-self switch-outs of target threads.
    pub target_switches: u64,
    /// Target switch records with identical outgoing and incoming threads.
    pub target_self_switches: u64,
    /// Kernel-stack headers matched to target RUN nodes.
    pub target_kernel_headers: u64,
    /// User-stack headers matched to target RUN nodes.
    pub target_user_headers: u64,
    /// Unmatched kernel-stack headers for target threads.
    pub orphan_kernel_headers: u64,
    /// Unmatched user-stack headers for target threads.
    pub orphan_user_headers: u64,
    /// New captures replacing unfinished stack blocks.
    pub replaced_stack_blocks: u64,
    /// Stack blocks ending before all frames arrived.
    pub incomplete_stack_blocks: u64,
    /// Repeated state endings or transitions inconsistent with the tracked state.
    pub unexpected_state_transitions: u64,
    /// Wakes received while a tracked thread was already READY.
    pub duplicate_runnable_events: u64,
    /// Wakes received while a tracked thread was already RUN.
    pub runnable_while_running: u64,
    /// Kernel-stack handoff switches involving a tracked thread.
    pub target_stack_handoff_switches: u64,
    /// Target wakes explicitly marked as timeout expiration.
    pub target_timer_expirations: u64,
    /// Tracked wakes between different processes, including completed client returns.
    pub cross_process_wakes: u64,
    /// Attempts to start a request with an unknown or ineligible caller process.
    pub unattributed_target_activations: u64,
    /// Possible replies whose caller had no open waiting request.
    pub unconfirmed_client_returns: u64,
    /// Meetings of separate request histories, which remain separate candidates.
    pub root_merges: u64,
    /// Switch-outs of tracked threads whose prior state was not RUN.
    pub switch_out_not_running: u64,
    /// Switch-ins without a preceding READY state for the tracked thread.
    pub implicit_ready_switches: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Destination for a stack capture delivered to a [`GraphBuilder`].
pub enum StackTarget {
    /// RUN node index in [`GraphBuilder::nodes`].
    Run(usize),
    /// Wake index in [`GraphBuilder::wake_sites`].
    Wake(usize),
}

/// Builds target states and request paths from ordered events via [`EventConsumer`].
/// Prefer [`crate::Trace::analyze_target`] for analysis with automatically discovered
/// worker-job boundaries. Node and wake indices belong only to this graph.
pub struct GraphBuilder {
    /// Processes treated as one target. Actual process identities remain on nodes.
    pub target_pids: HashSet<i32>,
    target_threads: HashSet<u64>,
    thread_process: HashMap<u64, i32>,
    process_names: HashMap<i32, String>,
    // Non-target threads carrying request paths; retired when their last request ends.
    dependency_threads: HashSet<u64>,
    // Calls made before a request history exists still have identifiable replies.
    unrooted_calls: HashSet<(u64, u64)>,
    roots: Vec<ClientRoot>,
    open_root_by_client: HashMap<u64, Vec<usize>>,
    // (stored in call_paths, index); both kinds can await the caller's switch-in.
    pending_client_resumes: HashMap<u64, Vec<(bool, usize)>>,
    /// Recorded thread-state intervals, indexed by [`Node::id`].
    pub nodes: Vec<Node>,
    /// Same-thread transitions and recorded wake links.
    pub edges: Vec<Edge>,
    /// Stack contexts for relevant wakes.
    pub wake_sites: Vec<WakeSite>,
    wake_site_by_ready: HashMap<usize, usize>,
    /// Completed outer calls started by another process waking the target.
    pub round_trips: Vec<RoundTrip>,
    /// Nested calls from outside the target and provisional local returns.
    pub call_paths: Vec<RoundTrip>,
    /// Activity ended at a blocking boundary without a confirmed reply.
    pub fallback_bursts: Vec<FallbackBurst>,
    /// Trace quality and transition counters.
    pub integrity: GraphIntegrity,
    // Current state per tracked thread. Closed states stay in nodes for reconstruction.
    active_by_thread: HashMap<u64, usize>,
    pending_block: HashSet<u64>,
    recurring_waits: Arc<HashSet<(u64, u64)>>,
    workers: Arc<crate::workers::Workers>,
    // Worker discovery enables nested calls and worker-aware reply handling.
    track_calls: bool,
    // Coverage notifications can refer to a thread after its RUN has closed.
    last_closed_run: HashMap<u64, usize>,
    total_cpu_work_ns: u64,
    target_cpu_work_ns: u64,
    dependency_cpu_work_ns: u64,
    exited_targets: HashSet<i32>,
    /// Additional wait markers for target threads.
    pub target_wait_events: u64,
    /// Explicit blocking announcements for target threads.
    pub target_block_events: u64,
    /// Wake events naming a target thread as recipient.
    pub target_runnable_events: u64,
    /// Outer requests started for the target.
    pub client_roots: u64,
    /// Wake edges connecting threads of the same process.
    pub internal_wakes: u64,
    /// Greatest event timestamp accepted before target termination.
    pub last_timestamp_ns: u64,
}

#[allow(dead_code)]
impl GraphBuilder {
    /// Create a low-level event consumer using known thread-to-process identities.
    /// Feed ordered events, then call [`Self::finalize`]. Worker discovery is provided
    /// by [`crate::Trace::analyze_target`], rather than this constructor.
    pub fn new(target_pid: i32, target_name: String, threads: &HashMap<u64, ThreadInfo>) -> Self {
        let mut graph = Self::for_targets(&[target_pid], threads);
        graph.process_names.insert(target_pid, target_name);
        graph
    }

    /// Create one graph whose target includes every supplied process ID.
    /// Dependencies outside this set are followed through recorded wakes.
    pub fn for_targets(target_pids: &[i32], threads: &HashMap<u64, ThreadInfo>) -> Self {
        let target_pids: HashSet<_> = target_pids.iter().copied().collect();
        let target_threads = threads
            .iter()
            .filter_map(|(&thread_id, info)| {
                target_pids.contains(&info.process_id).then_some(thread_id)
            })
            .collect();
        let thread_process = threads
            .iter()
            .map(|(&thread_id, info)| (thread_id, info.process_id))
            .collect();
        let mut process_names = HashMap::new();
        for info in threads.values() {
            if !info.process_name.is_empty() {
                process_names.insert(info.process_id, info.process_name.clone());
            }
        }
        Self {
            target_pids,
            target_threads,
            thread_process,
            process_names,
            dependency_threads: HashSet::new(),
            unrooted_calls: HashSet::new(),
            roots: Vec::new(),
            open_root_by_client: HashMap::new(),
            pending_client_resumes: HashMap::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            wake_sites: Vec::new(),
            wake_site_by_ready: HashMap::new(),
            round_trips: Vec::new(),
            call_paths: Vec::new(),
            fallback_bursts: Vec::new(),
            integrity: GraphIntegrity::default(),
            active_by_thread: HashMap::new(),
            pending_block: HashSet::new(),
            recurring_waits: Arc::new(HashSet::new()),
            workers: Arc::new(crate::workers::Workers::default()),
            track_calls: false,
            last_closed_run: HashMap::new(),
            total_cpu_work_ns: 0,
            target_cpu_work_ns: 0,
            dependency_cpu_work_ns: 0,
            exited_targets: HashSet::new(),
            target_wait_events: 0,
            target_block_events: 0,
            target_runnable_events: 0,
            client_roots: 0,
            internal_wakes: 0,
            last_timestamp_ns: 0,
        }
    }

    /// Supply repeated blocking sites as `(internal_thread_id, wait_start_ns)`.
    /// Obtain these from [`crate::trace_index::TraceIndex::recurring_waits`].
    pub fn with_recurring_waits(mut self, waits: Arc<HashSet<(u64, u64)>>) -> Self {
        self.recurring_waits = waits;
        self
    }

    pub(crate) fn with_workers(mut self, workers: Arc<crate::workers::Workers>) -> Self {
        self.workers = workers;
        self.track_calls = true;
        self
    }

    fn is_target(&self, thread_id: u64) -> bool {
        self.target_threads.contains(&thread_id)
    }

    fn is_tracked(&self, thread_id: u64) -> bool {
        self.is_target(thread_id) || self.dependency_threads.contains(&thread_id)
    }

    fn process_id_for_thread(&self, thread_id: u64) -> i32 {
        self.thread_process.get(&thread_id).copied().unwrap_or(-1)
    }

    /// Recorded process name, or `<unknown>` when unavailable.
    pub fn process_name(&self, process_id: i32) -> &str {
        self.process_names
            .get(&process_id)
            .map(String::as_str)
            .unwrap_or("<unknown>")
    }

    /// Whether a state's process belongs to the joined target.
    pub fn is_target_node(&self, node: &Node) -> bool {
        self.target_pids.contains(&node.process_id)
    }

    fn candidates(&self, node_id: usize, until_ns: u64) -> Vec<Candidate> {
        let node = &self.nodes[node_id];
        // Advance each live history only to this event. A wake may carry the
        // request elsewhere before the current state eventually ends.
        node.paths
            .iter()
            .enumerate()
            .filter(|(_, path)| path.active && self.roots[path.root as usize].open)
            .map(|(index, path)| Candidate {
                score_ns: path
                    .score_before_ns
                    .saturating_add(until_ns.saturating_sub(node.start_ns)),
                root: path.root as usize,
                ambiguous: path.ambiguous,
                caller: path.caller,
                linked: path.linked,
                predecessor: Predecessor {
                    node: node_id,
                    until_ns,
                    path: index,
                },
            })
            .collect()
    }

    fn new_node(
        &mut self,
        thread_id: u64,
        kind: StateKind,
        start_ns: u64,
        cpu_id: Option<u32>,
        paths: Vec<PathInfo>,
    ) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node {
            id,
            thread_id,
            process_id: self.process_id_for_thread(thread_id),
            kind,
            start_ns,
            end_ns: None,
            cpu_id,
            kernel_stack: Vec::new(),
            user_stack: Vec::new(),
            user_stack_timing: None,
            user_stack_expected: false,
            run_end: None,
            wake_reason: None,
            // Closed states retain these entries for reconstruction. Avoid
            // carrying temporary Vec growth capacity through the whole graph.
            paths: paths.into_boxed_slice(),
        });
        self.active_by_thread.insert(thread_id, id);
        if self.continues_job(id) {
            let target = self.is_target_node(&self.nodes[id]) && kind != StateKind::Wait;
            for path in self.nodes[id]
                .paths
                .iter()
                .filter(|path| path.active && path.linked)
            {
                let root = &mut self.roots[path.root as usize];
                if root.open {
                    root.live_branches += 1;
                    if target {
                        root.target_active_count += 1;
                        root.target_dormant_since_ns = None;
                    }
                }
            }
        }
        id
    }

    fn continues_job(&self, node: usize) -> bool {
        let node = &self.nodes[node];
        node.kind != StateKind::Wait
            || self
                .workers
                .job_waits
                .contains(&(node.thread_id, node.start_ns))
    }

    fn finish_node(&mut self, node_id: usize, end_ns: u64, measure_cpu: bool) {
        let node = &mut self.nodes[node_id];
        if node.end_ns.is_some() {
            self.integrity.unexpected_state_transitions += 1;
            return;
        }
        node.end_ns = Some(end_ns.max(node.start_ns));
        if node.kind == StateKind::Run && measure_cpu {
            self.last_closed_run.insert(node.thread_id, node_id);
            let duration = end_ns.saturating_sub(node.start_ns);
            self.total_cpu_work_ns = self.total_cpu_work_ns.saturating_add(duration);
            if self.target_pids.contains(&node.process_id) {
                self.target_cpu_work_ns = self.target_cpu_work_ns.saturating_add(duration);
            } else {
                self.dependency_cpu_work_ns = self.dependency_cpu_work_ns.saturating_add(duration);
            }
        }
    }

    fn transition(
        &mut self,
        thread_id: u64,
        kind: StateKind,
        at_ns: u64,
        cpu_id: Option<u32>,
        explicit_paths: Option<Vec<PathInfo>>,
    ) -> (Option<usize>, usize) {
        // Close the thread's current state and carry its live request paths
        // into the new state unless a wake supplied explicit paths.
        let previous = self.active_by_thread.remove(&thread_id);
        let previous_is_target = previous.is_some_and(|id| self.is_target_node(&self.nodes[id]));
        let candidates = if explicit_paths.is_none() || previous_is_target {
            previous
                .map(|id| self.candidates(id, at_ns))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if previous_is_target {
            // An unrelated wake ends this branch at its preceding block. Keep
            // that saved endpoint instead of adding the wait or later work.
            for candidate in &candidates {
                if !candidate.linked
                    || explicit_paths.as_ref().is_some_and(|paths| {
                        !paths
                            .iter()
                            .any(|path| path.root as usize == candidate.root && path.linked)
                    })
                {
                    continue;
                }
                let terminal = &mut self.roots[candidate.root].target_terminal;
                if terminal
                    .as_ref()
                    .is_none_or(|current| candidate.score_ns >= current.score_ns)
                {
                    *terminal = Some(candidate.clone());
                }
            }
        }
        if let Some(id) = previous {
            if self.continues_job(id) {
                let target =
                    self.is_target_node(&self.nodes[id]) && self.nodes[id].kind != StateKind::Wait;
                for path in self.nodes[id]
                    .paths
                    .iter()
                    .filter(|path| path.active && path.linked)
                {
                    let root = &mut self.roots[path.root as usize];
                    root.live_branches = root.live_branches.saturating_sub(1);
                    if target {
                        root.target_active_count = root.target_active_count.saturating_sub(1);
                        if root.open
                            && root.target_active_count == 0
                            && root.target_dormant_since_ns.is_none()
                        {
                            root.target_dormant_since_ns = Some(at_ns);
                        }
                    }
                }
            }
            // A second switch-in can follow a missing switch-out at capture
            // boundaries. It closes the state without establishing CPU duration.
            let measure_cpu = kind != StateKind::Run || self.nodes[id].kind != StateKind::Run;
            self.finish_node(id, at_ns, measure_cpu);
        }

        let paths = match explicit_paths {
            Some(paths) => paths,
            None => candidates.into_iter().map(Self::path_from).collect(),
        };
        let node = self.new_node(thread_id, kind, at_ns, cpu_id, paths);
        if kind == StateKind::Wait && self.workers.job_ends.contains(&(thread_id, at_ns)) {
            // The worker has returned to receiving jobs. Keep its preceding
            // work for reconstruction, but do not carry a job through idle time.
            self.nodes[node].paths = Box::default();
        }
        if let Some(previous) = previous {
            self.edges.push(Edge {
                from: previous,
                to: node,
                at_ns,
                kind: EdgeKind::Continuation,
            });
            // A saved reply remains complete when the remaining workers finish
            // without another reply. Their next jobs start with fresh histories.
            for index in 0..self.nodes[previous].paths.len() {
                let root = self.nodes[previous].paths[index].root as usize;
                if self.roots[root].completed && self.roots[root].live_branches == 0 {
                    self.close_root(root, at_ns, false);
                }
            }
        }
        (previous, node)
    }

    fn start_root(
        &mut self,
        client_thread_id: u64,
        at_ns: u64,
        waited: bool,
        activation_wake_site: usize,
        nested: bool,
    ) -> Option<PathInfo> {
        let client_process_id = self.process_id_for_thread(client_thread_id);
        if client_process_id <= 0 || self.target_pids.contains(&client_process_id) {
            self.integrity.unattributed_target_activations += 1;
            return None;
        }
        // A new call can close an older dormant fallback from this client.
        // Keep the older request open when a learned worker result is still pending.
        for previous in self
            .open_root_by_client
            .get(&client_thread_id)
            .cloned()
            .unwrap_or_default()
        {
            if !nested
                && !self.roots[previous].nested
                && !(self.roots[previous].completed && self.roots[previous].live_branches > 0)
                && !self.roots[previous]
                    .return_wake
                    .is_some_and(|end| end.2 > at_ns)
                && let Some(end_ns) = self.roots[previous].target_dormant_since_ns
            {
                self.close_root(previous, end_ns, true);
            }
        }
        let root = self.roots.len();
        self.roots.push(ClientRoot {
            start_ns: at_ns,
            client_thread_id,
            client_process_id,
            client_waiting: waited,
            client_resumed: false,
            client_recheck_pending: false,
            completed: false,
            fallback_completed: false,
            open: true,
            live_branches: 0,
            target_active_count: 0,
            target_dormant_since_ns: None,
            target_terminal: None,
            activation_wake_site,
            nested,
            return_wake: self
                .workers
                .returns
                .get(&(
                    client_thread_id,
                    self.wake_sites[activation_wake_site].wakee_thread_id,
                    at_ns,
                ))
                .copied(),
        });
        self.open_root_by_client
            .entry(client_thread_id)
            .or_default()
            .push(root);
        if !nested {
            self.client_roots += 1;
        }
        Some(PathInfo {
            score_before_ns: 0,
            root: u32::try_from(root).expect("too many calls in one graph"),
            ambiguous: false,
            caller: client_thread_id,
            active: true,
            linked: true,
            predecessor: None,
        })
    }

    fn note_client_block(&mut self, thread_id: u64) {
        if let Some(roots) = self.open_root_by_client.get(&thread_id) {
            for &root in roots {
                self.roots[root].client_waiting = true;
            }
        }
    }

    fn choose_candidates(
        &mut self,
        mut waiting: Vec<Candidate>,
        waking: Vec<Candidate>,
    ) -> Vec<Candidate> {
        if waiting.len() + waking.len() <= 1 {
            waiting.extend(waking);
            return waiting;
        }
        let mut by_root: HashMap<(usize, bool), Candidate> = HashMap::new();
        // Both histories cover the same request start through this wake. Insert
        // the waking thread last so its work explains the recipient's wait.
        // Separate requests and linked/unlinked histories keep their own entries.
        for candidate in waiting.into_iter().chain(waking) {
            by_root.insert(
                (candidate.root, self.track_calls && candidate.linked),
                candidate,
            );
        }
        if by_root.len() > 1 {
            // Different requests may use the same worker. Their recorded
            // paths remain separate rather than invalidating each other.
            self.integrity.root_merges += 1;
        }
        let mut candidates: Vec<_> = by_root.into_values().collect();
        candidates.sort_by_key(|candidate| (candidate.root, candidate.linked));
        candidates
    }

    fn path_from(candidate: Candidate) -> PathInfo {
        PathInfo {
            score_before_ns: candidate.score_ns,
            root: u32::try_from(candidate.root).expect("too many calls in one graph"),
            ambiguous: candidate.ambiguous,
            caller: candidate.caller,
            active: true,
            linked: candidate.linked,
            predecessor: Some(PreviousPath {
                node: NonZeroUsize::new(candidate.predecessor.node + 1).unwrap(),
                path: candidate.predecessor.path,
            }),
        }
    }

    fn unregister_root(&mut self, root: usize) {
        let client = self.roots[root].client_thread_id;
        if let Entry::Occupied(mut entry) = self.open_root_by_client.entry(client) {
            entry.get_mut().retain(|&id| id != root);
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }

    fn stop_branch(&mut self, candidate: &Candidate, at_ns: u64) {
        let live = self.continues_job(candidate.predecessor.node);
        let node = &mut self.nodes[candidate.predecessor.node];
        let path = &mut node.paths[candidate.predecessor.path];
        if !path.active {
            return;
        }
        path.active = false;
        if live && path.linked {
            let root = &mut self.roots[candidate.root];
            root.live_branches = root.live_branches.saturating_sub(1);
        }
        if self.target_pids.contains(&node.process_id)
            && matches!(node.kind, StateKind::Run | StateKind::Ready)
            && path.linked
        {
            let root = &mut self.roots[candidate.root];
            root.target_active_count = root.target_active_count.saturating_sub(1);
            if root.target_active_count == 0 {
                root.target_dormant_since_ns = Some(at_ns);
            }
            if root
                .target_terminal
                .as_ref()
                .is_none_or(|current| candidate.score_ns >= current.score_ns)
            {
                root.target_terminal = Some(candidate.clone());
            }
        }
    }

    fn complete_round_trip(
        &mut self,
        candidate: Candidate,
        at_ns: u64,
        resumed: bool,
        completion_wake_site: usize,
        close: bool,
    ) -> bool {
        let root = &self.roots[candidate.root];
        if !root.open || !root.client_waiting {
            self.integrity.unconfirmed_client_returns += 1;
            return false;
        }
        let client_thread_id = root.client_thread_id;
        let nested = root.nested;
        let local = nested || (!close && root.return_wake.is_none());
        let trip = if local {
            self.call_paths.len()
        } else {
            self.round_trips.len()
        };
        let result = RoundTrip {
            start_ns: root.start_ns,
            response_wake_ns: at_ns,
            client_run_ns: resumed.then_some(at_ns),
            client_thread_id,
            client_process_id: root.client_process_id,
            ambiguous: candidate.ambiguous,
            request_scoped: candidate.linked,
            activation_wake_site: root.activation_wake_site,
            completion_wake_site,
            terminal: Some(PathEnd {
                score_ns: candidate.score_ns,
                root: candidate.root,
                node: candidate.predecessor.node,
                until_ns: candidate.predecessor.until_ns,
                path: candidate.predecessor.path,
            }),
        };
        // Save this return even when other worker branches still have work.
        if local {
            self.call_paths.push(result);
        } else {
            self.round_trips.push(result);
        }
        self.roots[candidate.root].completed |= close || root.return_wake.is_some();
        if !resumed {
            self.pending_client_resumes
                .entry(client_thread_id)
                .or_default()
                .push((local, trip));
        }
        if !close {
            return true;
        }
        self.roots[candidate.root].open = false;
        self.unregister_root(candidate.root);
        self.retire_root(candidate.root, at_ns);
        self.roots[candidate.root].target_active_count = 0;
        self.roots[candidate.root].live_branches = 0;
        true
    }

    fn close_root(&mut self, root: usize, at_ns: u64, fallback: bool) {
        if !self.roots[root].open {
            return;
        }
        self.roots[root].open = false;
        if fallback && !self.roots[root].nested {
            let state = &self.roots[root];
            self.fallback_bursts.push(FallbackBurst {
                start_ns: state.start_ns,
                end_ns: at_ns,
                client_thread_id: state.client_thread_id,
                client_process_id: state.client_process_id,
                ambiguous: state
                    .target_terminal
                    .as_ref()
                    .is_some_and(|terminal| terminal.ambiguous),
                activation_wake_site: state.activation_wake_site,
                terminal: state.target_terminal.as_ref().map(|candidate| PathEnd {
                    score_ns: candidate.score_ns,
                    root: candidate.root,
                    node: candidate.predecessor.node,
                    until_ns: candidate.predecessor.until_ns,
                    path: candidate.predecessor.path,
                }),
            });
            self.roots[root].fallback_completed = true;
        }
        self.unregister_root(root);
        self.retire_root(root, at_ns);
        self.roots[root].target_active_count = 0;
        self.roots[root].live_branches = 0;
    }

    fn update_dormant_roots(&mut self, at_ns: u64) {
        for root in &mut self.roots {
            if root.open && root.target_active_count == 0 && root.target_dormant_since_ns.is_none()
            {
                root.target_dormant_since_ns = Some(at_ns);
            }
        }
    }

    fn retire_root(&mut self, root: usize, at_ns: u64) {
        let threads: Vec<_> = self
            .dependency_threads
            .iter()
            .copied()
            .filter(|thread_id| {
                self.active_by_thread.get(thread_id).is_some_and(|node| {
                    self.nodes[*node]
                        .paths
                        .iter()
                        .any(|path| path.root as usize == root)
                })
            })
            .collect();
        for thread_id in threads {
            let Some(&node) = self.active_by_thread.get(&thread_id) else {
                continue;
            };
            let has_live_path = self.nodes[node]
                .paths
                .iter()
                .any(|path| path.active && self.roots[path.root as usize].open);
            if !has_live_path {
                self.dependency_threads.remove(&thread_id);
                self.active_by_thread.remove(&thread_id);
                self.finish_node(node, at_ns, true);
                self.pending_block.remove(&thread_id);
            }
        }
    }

    fn note_client_resume(&mut self, thread_id: u64, at_ns: u64) {
        if let Some(roots) = self.open_root_by_client.get(&thread_id) {
            for &root in roots {
                // A recorded recheck may resume and block again; other resumes end the wait.
                if self.roots[root].client_waiting {
                    self.roots[root].client_waiting = false;
                    if !self.roots[root].client_recheck_pending {
                        self.roots[root].client_resumed = true;
                    }
                }
                self.roots[root].client_recheck_pending = false;
            }
        }
        if let Some(trips) = self.pending_client_resumes.remove(&thread_id) {
            for (local, trip) in trips {
                let calls = if local {
                    &mut self.call_paths
                } else {
                    &mut self.round_trips
                };
                calls[trip].client_run_ns = Some(at_ns);
            }
        }
    }

    fn complete_client_returns(
        &mut self,
        wakee: u64,
        at_ns: u64,
        episode_boundary: bool,
        wake_site: Option<usize>,
        candidates: &mut Vec<Candidate>,
    ) -> bool {
        if !episode_boundary {
            return false;
        }
        let mut returns: Vec<_> = candidates
            .iter()
            .filter(|candidate| self.roots[candidate.root].client_thread_id == wakee)
            .cloned()
            .collect();
        if returns.is_empty() {
            return false;
        }
        let wake_site = wake_site.expect("a tracked ordinary wake has a stack site");
        returns.sort_by_key(|candidate| (candidate.root, candidate.score_ns, candidate.linked));
        for (index, candidate) in returns.iter().enumerate() {
            let root = &self.roots[candidate.root];
            let deferred = root.return_wake.is_some_and(|end| end.2 > at_ns);
            if deferred {
                self.stop_branch(candidate, at_ns);
                continue;
            }
            if !root.client_waiting {
                self.integrity.unconfirmed_client_returns += 1;
                continue;
            }
            // This return ends its branch. Other live branches keep their own
            // histories until a reply or the worker's next receive wait.
            self.stop_branch(candidate, at_ns);
            let root = &self.roots[candidate.root];
            let receiver = self.wake_sites[root.activation_wake_site].wakee_thread_id;
            let pending = self.track_calls
                && if root.return_wake.is_some() {
                    root.live_branches > 0
                } else {
                    receiver != self.wake_sites[wake_site].thread_id
                        && self.active_by_thread.get(&receiver).is_some_and(|&node| {
                            self.continues_job(node)
                                && self.nodes[node]
                                    .paths
                                    .iter()
                                    .any(|path| path.root as usize == candidate.root && path.active)
                        })
                };
            // Linked and unlinked histories can reach the same reply. Save each
            // before closing their shared root, or later histories would be lost.
            let close = returns
                .get(index + 1)
                .is_none_or(|next| next.root != candidate.root)
                && !pending;
            self.complete_round_trip(candidate.clone(), at_ns, false, wake_site, close);
        }
        candidates.retain(|candidate| self.roots[candidate.root].open);
        true
    }

    fn close_dormant_request(
        &mut self,
        client_thread_id: u64,
        candidates: &mut Vec<Candidate>,
    ) -> bool {
        let roots: Vec<_> = candidates
            .iter()
            .filter_map(|candidate| {
                let root = &self.roots[candidate.root];
                (root.client_thread_id == client_thread_id
                    && !(root.completed && root.live_branches > 0)
                    && root
                        .return_wake
                        .is_none_or(|end| end.2 <= self.last_timestamp_ns))
                .then_some((candidate.root, root.target_dormant_since_ns?))
            })
            .collect();
        for &(root, end_ns) in &roots {
            self.close_root(root, end_ns, true);
        }
        if !roots.is_empty() {
            candidates.retain(|candidate| self.roots[candidate.root].open);
        }
        !roots.is_empty()
    }

    fn add_wake_edge(&mut self, from: usize, to: usize, at_ns: u64, wake_site: usize) {
        if self.nodes[from].process_id == self.nodes[to].process_id {
            self.internal_wakes += 1;
        } else {
            self.integrity.cross_process_wakes += 1;
        }
        self.edges.push(Edge {
            from,
            to,
            at_ns,
            kind: EdgeKind::Wake(wake_site),
        });
    }

    fn begin_wake_stack(&mut self, wakee: u64, waker: u64, has_waker: bool) -> Option<usize> {
        let relevant = self.is_tracked(wakee) || (has_waker && self.is_tracked(waker));
        relevant.then(|| {
            let site = self.wake_sites.len();
            self.wake_sites.push(WakeSite {
                thread_id: waker,
                process_id: self.process_id_for_thread(waker),
                has_waker,
                wakee_thread_id: wakee,
                wakee_process_id: self.process_id_for_thread(wakee),
                kernel_stack: Vec::new(),
                user_stack: Vec::new(),
                user_stack_timing: None,
            });
            site
        })
    }

    fn handle_switch(
        &mut self,
        event: &Event,
        incoming: u64,
        reason: RunEnd,
        handoff: bool,
    ) -> Option<StackTarget> {
        let at_ns = event.timestamp_ns;
        let outgoing = event.thread_id;
        if outgoing == incoming {
            if self.is_target(outgoing) {
                self.integrity.target_self_switches += 1;
            }
            return None;
        }
        if handoff && (self.is_tracked(outgoing) || self.is_tracked(incoming)) {
            self.integrity.target_stack_handoff_switches += 1;
        }
        self.note_client_resume(incoming, at_ns);
        if reason == RunEnd::Blocked {
            self.note_client_block(outgoing);
        }

        let mut stack_target = None;

        if self.is_tracked(outgoing) {
            if self.is_target(outgoing) {
                self.integrity.target_switches += 1;
            }
            let announced_block = self.pending_block.remove(&outgoing);
            let blocked = announced_block || reason == RunEnd::Blocked;
            let next_kind = if blocked {
                StateKind::Wait
            } else {
                StateKind::Ready
            };
            let (previous, _) = self.transition(outgoing, next_kind, at_ns, None, None);
            if let Some(previous) = previous {
                if self.nodes[previous].kind != StateKind::Run {
                    self.integrity.unexpected_state_transitions += 1;
                    self.integrity.switch_out_not_running += 1;
                } else {
                    self.nodes[previous].run_end =
                        Some(if blocked { RunEnd::Blocked } else { reason });
                    stack_target = Some(StackTarget::Run(previous));
                }
            }
        }

        if self.is_tracked(incoming) {
            let (previous, _) =
                self.transition(incoming, StateKind::Run, at_ns, Some(event.cpu_id), None);
            if let Some(previous) = previous
                && self.nodes[previous].kind != StateKind::Ready
            {
                self.integrity.implicit_ready_switches += 1;
            }
        }
        stack_target
    }

    fn handle_runnable(
        &mut self,
        event: &Event,
        wakee: u64,
        waker: Option<u64>,
        reason: Option<WakeReason>,
    ) -> Option<StackTarget> {
        let at_ns = event.timestamp_ns;
        let has_waker = waker.is_some();
        // Without an identified waker, event.thread_id supplies stack context only.
        // Its request history must not become the source of this wake.
        let waker = waker.unwrap_or(event.thread_id);
        if self.is_target(wakee) {
            self.target_runnable_events += 1;
            if reason == Some(WakeReason::TimedOut) {
                self.integrity.target_timer_expirations += 1;
            }
        }
        let wake_site = self.begin_wake_stack(wakee, waker, has_waker);
        let waker_node = if has_waker {
            self.active_by_thread.get(&waker).copied()
        } else {
            None
        };
        let mut wake_candidates = waker_node
            .map(|node| self.candidates(node, at_ns))
            .unwrap_or_default();
        let client_return = wake_candidates
            .iter()
            .any(|candidate| self.roots[candidate.root].client_thread_id == wakee);
        if let Some(roots) = self.open_root_by_client.get(&wakee) {
            for &root in roots {
                self.roots[root].client_recheck_pending = reason
                    == Some(WakeReason::ConditionRecheck)
                    && wake_candidates
                        .iter()
                        .any(|candidate| candidate.root == root);
            }
        }
        let key = (waker, wakee, at_ns);
        let worker_activation = self.workers.activations.contains(&key);
        let episode_boundary = reason != Some(WakeReason::ConditionRecheck);
        // Handle replies before classifying new calls. Otherwise a worker's return
        // to its caller could incorrectly start a request in the opposite direction.
        if has_waker
            && self.complete_client_returns(
                wakee,
                at_ns,
                episode_boundary,
                wake_site,
                &mut wake_candidates,
            )
            && wake_candidates.is_empty()
            && !self.is_tracked(wakee)
        {
            self.integrity.cross_process_wakes += 1;
            return wake_site.map(StackTarget::Wake);
        }

        if client_return {
            wake_candidates
                .retain(|candidate| self.roots[candidate.root].client_thread_id != wakee);
        }
        let old = self.active_by_thread.get(&wakee).copied();
        if let Some(node) = old {
            match self.nodes[node].kind {
                StateKind::Ready => {
                    self.integrity.duplicate_runnable_events += 1;
                    return wake_site.map(StackTarget::Wake);
                }
                StateKind::Run => {
                    self.integrity.runnable_while_running += 1;
                    return wake_site.map(StackTarget::Wake);
                }
                StateKind::Wait => {}
            }
        }
        let mut continuation = old
            .map(|node| self.candidates(node, at_ns))
            .unwrap_or_default();
        // Preserve linked status only for an in-job wait, a non-repeated wait with
        // no identified waker, or a wake carrying this same linked request. Losing
        // that status is permanent for this history; another linked branch can coexist.
        for path in &mut continuation {
            path.linked &= old.is_some_and(|node| {
                let wait = (wakee, self.nodes[node].start_ns);
                self.workers.job_waits.contains(&wait)
                    || (!has_waker && !self.recurring_waits.contains(&wait))
            }) || (has_waker
                && wake_candidates
                    .iter()
                    .any(|waker| waker.root == path.root && waker.linked));
        }
        let unrooted_return = has_waker
            && episode_boundary
            && (self.unrooted_calls.remove(&(waker, wakee)) || self.workers.replies.contains(&key));
        let mut returning = false;
        if waker_node.is_some() {
            wake_candidates.retain_mut(|candidate| {
                let parent = continuation.iter().find(|path| path.root == candidate.root);
                if candidate.caller != wakee || worker_activation {
                    candidate.caller = waker;
                    return true;
                }
                if !episode_boundary {
                    if let Some(parent) = parent {
                        candidate.caller = parent.caller;
                    }
                    return true;
                }
                // Reply: stop the worker's branch. A waiting caller restores
                // its enclosing request; an unrelated caller gets no old path.
                returning = true;
                if self.roots[candidate.root]
                    .return_wake
                    .is_some_and(|end| end.2 > at_ns)
                {
                    // This helper reply is inside a recorded delegated job.
                    // Keep both branches until that job's final return or a
                    // receive wait; the dispatcher may have acknowledged it.
                    candidate.caller = parent.map_or(waker, |parent| parent.caller);
                    return true;
                }
                self.stop_branch(candidate, at_ns);
                if let Some(parent) = parent {
                    candidate.caller = parent.caller;
                    true
                } else {
                    false
                }
            });
        }
        if client_return {
            // A reply ends its own call, not the enclosing job carried by a
            // delegate. Its dispatcher may already be back at a receive wait.
            wake_candidates.retain(|candidate| {
                self.roots[candidate.root].client_thread_id != wakee
                    && (worker_activation
                        || self.roots[candidate.root]
                            .return_wake
                            .is_some_and(|end| end.2 > at_ns)
                        || continuation
                            .iter()
                            .any(|parent| parent.root == candidate.root))
            });
        }
        if !self.track_calls
            && has_waker
            && old.is_some_and(|node| {
                self.recurring_waits
                    .contains(&(wakee, self.nodes[node].start_ns))
            })
        {
            // A known waker cannot establish a link to an unrelated path
            // through a recurring wait. Learned dispatch waits already end
            // their job's branch; an internal I/O wait can retain its history.
            continuation.retain(|candidate| {
                let linked = wake_candidates
                    .iter()
                    .any(|waker| waker.root == candidate.root);
                linked || (self.is_target(wakee) && !candidate.ambiguous && !worker_activation)
            });
        }
        let external_target_wake = has_waker
            && episode_boundary
            && reason != Some(WakeReason::ThreadExit)
            && self.is_target(wakee)
            && !self.is_target(waker);
        let start_client_root = external_target_wake
            && (worker_activation
                || (!client_return
                    && !returning
                    && !unrooted_return
                    && !wake_candidates.iter().any(|candidate| {
                        !self.roots[candidate.root].nested
                            && self.roots[candidate.root].client_thread_id == waker
                    })));
        if start_client_root {
            self.close_dormant_request(waker, &mut continuation);
        }
        let mut chosen: Vec<_> = self
            .choose_candidates(continuation, wake_candidates)
            .into_iter()
            .map(Self::path_from)
            .collect();
        if self.track_calls {
            for path in &mut chosen {
                let root = &self.roots[path.root as usize];
                if self.wake_sites[root.activation_wake_site].wakee_thread_id == wakee {
                    // A helper returning to the original callee cannot change
                    // who called that callee within this request.
                    path.caller = root.client_thread_id;
                }
            }
        }
        let inherited_roots = chosen.len();
        if start_client_root
            && let Some(path) = self.start_root(
                waker,
                at_ns,
                false,
                wake_site.expect("an external target wake has a stack site"),
                false,
            )
        {
            chosen.push(path);
        }
        // Start at the actual call, even when its sender carries an older
        // request. Returns remain returns; a new job on a worker is a new call.
        if self.track_calls
            && !start_client_root
            && has_waker
            && episode_boundary
            && reason != Some(WakeReason::ThreadExit)
            && ((worker_activation && self.is_tracked(waker))
                || (!client_return
                    && !returning
                    && !unrooted_return
                    && self.is_target(waker)
                    && !self.is_target(wakee)))
            && waker != wakee
            && let Some(site) = wake_site
            && let Some(path) = self.start_root(waker, at_ns, false, site, true)
        {
            chosen.push(path);
        }
        if inherited_roots > 0 && chosen.len() > inherited_roots {
            // A new request and an older continuation can coexist here.
            self.integrity.root_merges += 1;
        }
        if !self.is_target(wakee) {
            if chosen.is_empty() || self.process_id_for_thread(wakee) <= 0 {
                if chosen.is_empty()
                    && has_waker
                    && episode_boundary
                    && self.is_target(waker)
                    && !client_return
                    && !returning
                    && reason != Some(WakeReason::ThreadExit)
                {
                    self.unrooted_calls.insert((wakee, waker));
                }
                if let Some(previous) = self.active_by_thread.remove(&wakee) {
                    self.finish_node(previous, at_ns, true);
                }
                self.dependency_threads.remove(&wakee);
                self.pending_block.remove(&wakee);
                return wake_site.map(StackTarget::Wake);
            }
            self.dependency_threads.insert(wakee);
        }

        let (previous, ready) = self.transition(wakee, StateKind::Ready, at_ns, None, Some(chosen));
        if let Some(site) = wake_site {
            self.wake_site_by_ready.insert(ready, site);
        }
        if let Some(previous) = previous {
            if self.nodes[previous].kind == StateKind::Wait {
                self.nodes[previous].wake_reason = reason;
            } else {
                self.integrity.unexpected_state_transitions += 1;
            }
        }
        if let Some(waker) = waker_node {
            self.add_wake_edge(
                waker,
                ready,
                at_ns,
                wake_site.expect("a tracked ordinary wake has a stack site"),
            );
        }
        wake_site.map(StackTarget::Wake)
    }

    /// Mark requests with no runnable target branch at the final recorded timestamp.
    /// Unfinished states remain open; no missing switch or reply is invented.
    pub fn finalize(&mut self) {
        self.update_dormant_roots(self.last_timestamp_ns);
    }

    /// States of `kind` with a recorded end, in node insertion order.
    pub fn complete_nodes(&self, kind: StateKind) -> impl Iterator<Item = &Node> {
        self.nodes
            .iter()
            .filter(move |node| node.kind == kind && node.end_ns.is_some())
    }

    /// CPU nanoseconds in all closed target and tracked dependency RUN states.
    pub fn total_cpu_work_ns(&self) -> u64 {
        self.total_cpu_work_ns
    }

    /// CPU nanoseconds in closed RUN states of the target process.
    pub fn target_cpu_work_ns(&self) -> u64 {
        self.target_cpu_work_ns
    }

    /// CPU nanoseconds in closed RUN states of tracked non-target threads.
    pub fn dependency_cpu_work_ns(&self) -> u64 {
        self.dependency_cpu_work_ns
    }

    /// Number of known thread identities belonging to the target process.
    pub fn target_thread_count(&self) -> usize {
        self.target_threads.len()
    }

    /// Completed outer calls whose saved histories are not marked ambiguous.
    pub fn confident_round_trips(&self) -> impl Iterator<Item = &RoundTrip> {
        self.round_trips.iter().filter(|trip| !trip.ambiguous)
    }

    /// Completed calls whose histories stay within recorded worker jobs and wake links.
    /// Includes nested calls from outside the target; excludes ambiguous histories.
    pub fn completed_call_paths(&self) -> impl Iterator<Item = &RoundTrip> {
        self.round_trips
            .iter()
            .chain(&self.call_paths)
            .filter(|trip| !trip.ambiguous && trip.request_scoped)
    }

    /// Fallback bursts whose saved histories are not marked ambiguous.
    pub fn confident_fallback_bursts(&self) -> impl Iterator<Item = &FallbackBurst> {
        self.fallback_bursts.iter().filter(|burst| !burst.ambiguous)
    }

    /// Outer requests with neither a completed reply nor a saved fallback end.
    pub fn unmatched_root_count(&self) -> usize {
        self.roots
            .iter()
            .filter(|root| !root.nested && !root.completed && !root.fallback_completed)
            .count()
    }

    /// Unmatched outer requests that have been closed and cannot receive more events.
    pub fn abandoned_root_count(&self) -> usize {
        self.roots
            .iter()
            .filter(|root| {
                !root.nested && !root.completed && !root.fallback_completed && !root.open
            })
            .count()
    }

    /// Outer requests still open when the trace ends.
    pub fn censored_root_count(&self) -> usize {
        self.roots
            .iter()
            .filter(|root| !root.nested && root.open)
            .count()
    }

    /// Completed outer calls and fallback bursts marked ambiguous.
    pub fn ambiguous_root_count(&self) -> usize {
        self.round_trips
            .iter()
            .filter(|trip| trip.ambiguous)
            .count()
            + self
                .fallback_bursts
                .iter()
                .filter(|burst| burst.ambiguous)
                .count()
    }

    /// Reconstruct this graph's saved sequence for `trip`, in forward order.
    /// Each segment ends where its request continued; no saved sequence yields an empty vector.
    pub fn critical_path(&self, trip: &RoundTrip) -> Vec<PathSegment> {
        self.path_to(trip.terminal.as_ref())
    }

    /// Ordered `(process_id, internal_thread_id)` route of the saved timed states.
    /// Includes the starting caller at both ends and combines consecutive identical threads.
    pub fn round_trip_route(&self, trip: &RoundTrip) -> Vec<(i32, u64)> {
        let caller = (trip.client_process_id, trip.client_thread_id);
        let mut route = vec![caller];
        for segment in self.critical_path(trip) {
            let node = &self.nodes[segment.node];
            let thread = (node.process_id, node.thread_id);
            if route.last() != Some(&thread) {
                route.push(thread);
            }
        }
        if route.last() != Some(&caller) {
            route.push(caller);
        }
        route
    }

    /// Reconstruct this graph's saved fallback sequence, in forward order.
    pub fn fallback_critical_path(&self, burst: &FallbackBurst) -> Vec<PathSegment> {
        self.path_to(burst.terminal.as_ref())
    }

    /// Wake-site index that began this READY node, if it began with a recorded wake.
    pub fn wake_site_for_ready(&self, node: usize) -> Option<usize> {
        self.wake_site_by_ready.get(&node).copied()
    }

    /// Wake-site index for a READY node only when a waking thread was identified.
    pub fn thread_wake_site_for_ready(&self, node: usize) -> Option<usize> {
        self.wake_site_for_ready(node)
            .filter(|&site| self.wake_sites[site].has_waker)
    }

    fn path_to(&self, terminal: Option<&PathEnd>) -> Vec<PathSegment> {
        let Some(terminal) = terminal else {
            return Vec::new();
        };
        let mut node_id = terminal.node;
        let mut until_ns = terminal.until_ns;
        let root = terminal.root;
        let mut path_index = terminal.path;
        let mut path = Vec::new();
        // Follow the saved branch of this request, not arbitrary graph edges.
        // A shared node may carry several requests with different predecessors.
        loop {
            let node = &self.nodes[node_id];
            path.push(PathSegment {
                node: node_id,
                start_ns: node.start_ns,
                end_ns: until_ns.max(node.start_ns),
            });
            let Some(info) = node
                .paths
                .get(path_index)
                .filter(|info| info.root as usize == root)
            else {
                break;
            };
            let Some(predecessor) = &info.predecessor else {
                break;
            };
            node_id = predecessor.node.get() - 1;
            until_ns = node.start_ns;
            path_index = predecessor.path;
        }
        path.reverse();
        path
    }

    /// Accumulated state time of the saved path, or `None` if no path was saved.
    pub fn critical_path_ns(&self, trip: &RoundTrip) -> Option<u64> {
        trip.terminal.as_ref().map(|end| end.score_ns)
    }

    /// Wait time ended by a timer or interrupt rather than an identified thread.
    pub fn unlinked_wait_ns(&self, trip: &RoundTrip) -> u64 {
        self.critical_path(trip)
            .iter()
            .filter(|segment| {
                let node = &self.nodes[segment.node];
                node.kind == StateKind::Wait
                    && matches!(
                        node.wake_reason,
                        Some(WakeReason::TimedOut | WakeReason::InterruptContext)
                    )
            })
            .map(PathSegment::duration_ns)
            .sum()
    }

    /// Accumulated fallback state time, or `None` if no path was saved.
    pub fn fallback_critical_path_ns(&self, burst: &FallbackBurst) -> Option<u64> {
        burst.terminal.as_ref().map(|end| end.score_ns)
    }
}

impl EventConsumer for GraphBuilder {
    type StackTarget = StackTarget;

    fn event(&mut self, event: Event) -> Result<Option<StackTarget>, String> {
        if self.exited_targets.len() == self.target_pids.len() {
            return Ok(None);
        }
        self.last_timestamp_ns = self.last_timestamp_ns.max(event.timestamp_ns);
        let target = match event.kind {
            EventKind::ProcessExit if self.target_pids.contains(&event.process_id) => {
                self.exited_targets.insert(event.process_id);
                // A joined target remains live while any selected process remains.
                if self.exited_targets.len() != self.target_pids.len() {
                    return Ok(None);
                }
                for root in 0..self.roots.len() {
                    if let Some(end_ns) = self.roots[root]
                        .target_terminal
                        .as_ref()
                        .map(|terminal| terminal.predecessor.until_ns)
                    {
                        self.close_root(root, end_ns, true);
                    }
                }
                None
            }
            EventKind::Lost => {
                self.integrity.loss_markers += 1;
                None
            }
            EventKind::OutOfOrder => {
                self.integrity.retrograde_markers += 1;
                None
            }
            EventKind::Past => {
                self.integrity.past_event_markers += 1;
                None
            }
            EventKind::StackError => {
                self.integrity.stack_errors += 1;
                None
            }
            EventKind::Wait => {
                if self.is_target(event.thread_id) {
                    self.target_wait_events += 1;
                }
                None
            }
            EventKind::Block => {
                self.note_client_block(event.thread_id);
                if self.is_tracked(event.thread_id) {
                    if self.is_target(event.thread_id) {
                        self.target_block_events += 1;
                    }
                    self.pending_block.insert(event.thread_id);
                }
                None
            }
            EventKind::Wake {
                wakee,
                waker,
                reason,
            } => self.handle_runnable(&event, wakee, waker, reason),
            EventKind::Switch {
                incoming,
                reason,
                handoff,
            } => self.handle_switch(&event, incoming, reason, handoff),
            _ => None,
        };
        Ok(target)
    }

    fn stack(
        &mut self,
        targets: &[StackTarget],
        kind: StackKind,
        mut frames: Vec<u64>,
        timing: StackTiming,
    ) {
        for (index, &target) in targets.iter().enumerate() {
            let destination = match (target, kind) {
                (StackTarget::Run(node), StackKind::Kernel) => &mut self.nodes[node].kernel_stack,
                (StackTarget::Run(node), StackKind::User) => {
                    self.nodes[node].user_stack_timing = Some(timing);
                    &mut self.nodes[node].user_stack
                }
                (StackTarget::Wake(site), StackKind::Kernel) => {
                    &mut self.wake_sites[site].kernel_stack
                }
                (StackTarget::Wake(site), StackKind::User) => {
                    // An interrupted thread's user code did not perform the wake.
                    if !self.wake_sites[site].has_waker {
                        continue;
                    }
                    self.wake_sites[site].user_stack_timing = Some(timing);
                    &mut self.wake_sites[site].user_stack
                }
            };
            *destination = if index + 1 == targets.len() {
                std::mem::take(&mut frames)
            } else {
                frames.clone()
            };
        }
    }

    fn stack_status(&mut self, thread_id: u64, targets: &[StackTarget], status: StackStatus) {
        match status {
            StackStatus::Expected(StackKind::User) => {
                if targets.is_empty() && self.is_tracked(thread_id)
                    && let Some(&node) = self.last_closed_run.get(&thread_id) {
                    self.nodes[node].user_stack_expected = true;
                }
                for target in targets {
                    if let StackTarget::Run(node) = target {
                        self.nodes[*node].user_stack_expected = true;
                    }
                }
            }
            StackStatus::Header(kind) if targets.iter().any(|target|
                matches!(target, StackTarget::Run(node) if self.is_target_node(&self.nodes[*node]))) => {
                match kind {
                    StackKind::Kernel => self.integrity.target_kernel_headers += 1,
                    StackKind::User => self.integrity.target_user_headers += 1,
                }
            }
            StackStatus::Orphan(kind) if self.is_target(thread_id) => match kind {
                StackKind::Kernel => self.integrity.orphan_kernel_headers += 1,
                StackKind::User => self.integrity.orphan_user_headers += 1,
            },
            StackStatus::Replaced => self.integrity.replaced_stack_blocks += 1,
            StackStatus::Incomplete => self.integrity.incomplete_stack_blocks += 1,
            _ => {}
        }
    }
}

#[derive(Clone, Debug)]
/// The portion of one graph state traversed by a saved request path.
/// Bounds may stop before the full state's end when the request wakes another thread.
pub struct PathSegment {
    /// Index in [`GraphBuilder::nodes`].
    pub node: usize,
    /// Inclusive start timestamp.
    pub start_ns: u64,
    /// Exclusive end timestamp for this path's portion of the state.
    pub end_ns: u64,
}

impl PathSegment {
    /// Nanoseconds contributed by this portion of the state.
    pub fn duration_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }
}

/// Format nanoseconds as `ns`, `us`, `ms`, or `s`, with three fractional digits above `ns`.
pub fn format_duration(ns: u64) -> String {
    if ns >= 1_000_000_000 {
        format!("{:.3} s", ns as f64 / 1_000_000_000.0)
    } else if ns >= 1_000_000 {
        format!("{:.3} ms", ns as f64 / 1_000_000.0)
    } else if ns >= 1_000 {
        format!("{:.3} us", ns as f64 / 1_000.0)
    } else {
        format!("{ns} ns")
    }
}

#[cfg(test)]
mod tests;
