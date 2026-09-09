use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

pub use crate::event::RunEnd;
use crate::event::{
    Event, EventConsumer, EventKind, StackKind, StackStatus, StackTiming, WakeReason,
};
use crate::inventory::ThreadInfo;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StateKind {
    Run,
    Ready,
    Wait,
}

impl StateKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Run => "RUN",
            Self::Ready => "READY",
            Self::Wait => "WAIT",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum EdgeKind {
    Continuation,
    Wake(usize),
}

#[derive(Clone, Debug)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub at_ns: u64,
    pub kind: EdgeKind,
}

#[derive(Clone, Debug)]
pub struct WakeSite {
    /// Identity of the recorded context, also used for symbol lookup.
    pub thread_id: u64,
    pub process_id: i32,
    pub has_waker: bool,
    pub wakee_thread_id: u64,
    pub wakee_process_id: i32,
    pub kernel_stack: Vec<u64>,
    pub user_stack: Vec<u64>,
    pub user_stack_timing: Option<StackTiming>,
}

impl WakeSite {
    pub fn stack_signature(&self) -> Option<u64> {
        if !self.user_stack.is_empty() {
            Some(stack_hash(b'U', &self.user_stack))
        } else if !self.kernel_stack.is_empty() {
            Some(stack_hash(b'K', &self.kernel_stack))
        } else {
            None
        }
    }
}

#[derive(Clone, Debug)]
struct Predecessor {
    node: usize,
    until_ns: u64,
}

#[derive(Clone, Debug)]
struct PathInfo {
    score_before_ns: u64,
    root: usize,
    ambiguous: bool,
    predecessor: Option<Predecessor>,
}

#[derive(Clone, Debug)]
pub struct Node {
    pub id: usize,
    pub thread_id: u64,
    pub process_id: i32,
    pub kind: StateKind,
    pub start_ns: u64,
    pub end_ns: Option<u64>,
    pub cpu_id: Option<u32>,
    pub kernel_stack: Vec<u64>,
    pub user_stack: Vec<u64>,
    pub user_stack_timing: Option<StackTiming>,
    pub user_stack_expected: bool,
    pub run_end: Option<RunEnd>,
    pub wake_reason: Option<WakeReason>,
    paths: Vec<PathInfo>,
}

impl Node {
    pub fn duration_ns(&self) -> Option<u64> {
        self.end_ns.map(|end| end.saturating_sub(self.start_ns))
    }

    pub fn stack_signature(&self) -> Option<u64> {
        if !self.user_stack.is_empty() {
            Some(stack_hash(b'U', &self.user_stack))
        } else if !self.kernel_stack.is_empty() {
            Some(stack_hash(b'K', &self.kernel_stack))
        } else {
            None
        }
    }
}

#[derive(Clone, Debug)]
struct Candidate {
    score_ns: u64,
    root: usize,
    ambiguous: bool,
    predecessor: Predecessor,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
struct PathEnd {
    score_ns: u64,
    root: usize,
    node: usize,
    until_ns: u64,
}

#[derive(Clone, Debug)]
struct ClientRoot {
    start_ns: u64,
    client_thread_id: u64,
    client_process_id: i32,
    client_waiting: bool,
    // Conflicts seen while open. Completed results use their selected path.
    ambiguous: bool,
    completed: bool,
    fallback_completed: bool,
    open: bool,
    target_active_count: usize,
    target_dormant_since_ns: Option<u64>,
    target_terminal: Option<Candidate>,
    activation_wake_site: usize,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct RoundTrip {
    pub start_ns: u64,
    pub response_wake_ns: u64,
    pub client_run_ns: Option<u64>,
    pub client_thread_id: u64,
    pub client_process_id: i32,
    pub ambiguous: bool,
    pub activation_wake_site: usize,
    pub completion_wake_site: usize,
    terminal: Option<PathEnd>,
}

#[allow(dead_code)]
impl RoundTrip {
    pub fn response_wake_ns(&self) -> u64 {
        self.response_wake_ns.saturating_sub(self.start_ns)
    }

    pub fn client_resume_ns(&self) -> Option<u64> {
        self.client_run_ns
            .map(|at_ns| at_ns.saturating_sub(self.start_ns))
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct FallbackBurst {
    pub start_ns: u64,
    pub end_ns: u64,
    pub client_thread_id: u64,
    pub client_process_id: i32,
    pub ambiguous: bool,
    pub activation_wake_site: usize,
    terminal: Option<PathEnd>,
}

#[allow(dead_code)]
impl FallbackBurst {
    pub fn elapsed_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }
}

#[derive(Default, Clone, Debug)]
pub struct GraphIntegrity {
    pub loss_markers: u64,
    pub retrograde_markers: u64,
    pub past_event_markers: u64,
    pub stack_errors: u64,
    pub target_switches: u64,
    pub target_self_switches: u64,
    pub target_kernel_headers: u64,
    pub target_user_headers: u64,
    pub orphan_kernel_headers: u64,
    pub orphan_user_headers: u64,
    pub replaced_stack_blocks: u64,
    pub incomplete_stack_blocks: u64,
    pub unexpected_state_transitions: u64,
    pub duplicate_runnable_events: u64,
    pub runnable_while_running: u64,
    pub target_stack_handoff_switches: u64,
    pub target_timer_expirations: u64,
    pub cross_process_wakes: u64,
    pub unattributed_target_activations: u64,
    pub unconfirmed_client_returns: u64,
    pub root_merges: u64,
    pub switch_out_not_running: u64,
    pub implicit_ready_switches: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackTarget {
    Run(usize),
    Wake(usize),
}

pub struct GraphBuilder {
    pub target_pid: i32,
    pub target_name: String,
    target_threads: HashSet<u64>,
    thread_process: HashMap<u64, i32>,
    process_names: HashMap<i32, String>,
    dependency_threads: HashSet<u64>,
    roots: Vec<ClientRoot>,
    open_root_by_client: HashMap<u64, usize>,
    pending_client_resumes: HashMap<u64, usize>,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub wake_sites: Vec<WakeSite>,
    wake_site_by_ready: HashMap<usize, usize>,
    pub round_trips: Vec<RoundTrip>,
    pub fallback_bursts: Vec<FallbackBurst>,
    pub integrity: GraphIntegrity,
    active_by_thread: HashMap<u64, usize>,
    pending_block: HashSet<u64>,
    // Coverage notifications can refer to a thread after its RUN has closed.
    last_closed_run: HashMap<u64, usize>,
    total_cpu_work_ns: u64,
    target_cpu_work_ns: u64,
    dependency_cpu_work_ns: u64,
    target_exited: bool,
    pub target_wait_events: u64,
    pub target_block_events: u64,
    pub target_runnable_events: u64,
    pub client_roots: u64,
    pub internal_wakes: u64,
    pub last_timestamp_ns: u64,
}

#[allow(dead_code)]
impl GraphBuilder {
    pub fn new(target_pid: i32, target_name: String, threads: &HashMap<u64, ThreadInfo>) -> Self {
        let target_threads = threads
            .iter()
            .filter_map(|(&thread_id, info)| (info.process_id == target_pid).then_some(thread_id))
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
        process_names.insert(target_pid, target_name.clone());
        Self {
            target_pid,
            target_name,
            target_threads,
            thread_process,
            process_names,
            dependency_threads: HashSet::new(),
            roots: Vec::new(),
            open_root_by_client: HashMap::new(),
            pending_client_resumes: HashMap::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            wake_sites: Vec::new(),
            wake_site_by_ready: HashMap::new(),
            round_trips: Vec::new(),
            fallback_bursts: Vec::new(),
            integrity: GraphIntegrity::default(),
            active_by_thread: HashMap::new(),
            pending_block: HashSet::new(),
            last_closed_run: HashMap::new(),
            total_cpu_work_ns: 0,
            target_cpu_work_ns: 0,
            dependency_cpu_work_ns: 0,
            target_exited: false,
            target_wait_events: 0,
            target_block_events: 0,
            target_runnable_events: 0,
            client_roots: 0,
            internal_wakes: 0,
            last_timestamp_ns: 0,
        }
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

    pub fn process_name(&self, process_id: i32) -> &str {
        self.process_names
            .get(&process_id)
            .map(String::as_str)
            .unwrap_or("<unknown>")
    }

    pub fn is_target_node(&self, node: &Node) -> bool {
        node.process_id == self.target_pid
    }

    fn candidates(&self, node_id: usize, until_ns: u64) -> Vec<Candidate> {
        let node = &self.nodes[node_id];
        node.paths
            .iter()
            .filter(|path| self.roots[path.root].open)
            .map(|path| Candidate {
                score_ns: path
                    .score_before_ns
                    .saturating_add(until_ns.saturating_sub(node.start_ns)),
                root: path.root,
                ambiguous: path.ambiguous,
                predecessor: Predecessor {
                    node: node_id,
                    until_ns,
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
            paths,
        });
        self.active_by_thread.insert(thread_id, id);
        if self.nodes[id].process_id == self.target_pid
            && matches!(kind, StateKind::Run | StateKind::Ready)
        {
            for path in &self.nodes[id].paths {
                let root = &mut self.roots[path.root];
                if root.open {
                    root.target_active_count += 1;
                    root.target_dormant_since_ns = None;
                }
            }
        }
        id
    }

    fn finish_node(&mut self, node_id: usize, end_ns: u64) {
        let node = &mut self.nodes[node_id];
        if node.end_ns.is_some() {
            self.integrity.unexpected_state_transitions += 1;
            return;
        }
        node.end_ns = Some(end_ns.max(node.start_ns));
        if node.kind == StateKind::Run {
            self.last_closed_run.insert(node.thread_id, node_id);
            let duration = end_ns.saturating_sub(node.start_ns);
            self.total_cpu_work_ns = self.total_cpu_work_ns.saturating_add(duration);
            if node.process_id == self.target_pid {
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
    ) -> (Option<usize>, usize, Vec<Candidate>) {
        let previous = self.active_by_thread.remove(&thread_id);
        let candidates = previous
            .map(|id| self.candidates(id, at_ns))
            .unwrap_or_default();
        if previous.is_some_and(|id| self.nodes[id].process_id == self.target_pid) {
            for candidate in &candidates {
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
            if self.nodes[id].process_id == self.target_pid
                && matches!(self.nodes[id].kind, StateKind::Run | StateKind::Ready)
            {
                for path in &self.nodes[id].paths {
                    self.roots[path.root].target_active_count =
                        self.roots[path.root].target_active_count.saturating_sub(1);
                }
            }
            self.finish_node(id, at_ns);
        }

        let paths = match explicit_paths {
            Some(paths) => paths,
            None => candidates.iter().cloned().map(Self::path_from).collect(),
        };
        let node = self.new_node(thread_id, kind, at_ns, cpu_id, paths);
        if let Some(previous) = previous {
            self.edges.push(Edge {
                from: previous,
                to: node,
                at_ns,
                kind: EdgeKind::Continuation,
            });
        }
        (previous, node, candidates)
    }

    fn start_root(
        &mut self,
        client_thread_id: u64,
        at_ns: u64,
        waited: bool,
        activation_wake_site: usize,
    ) -> Option<PathInfo> {
        let client_process_id = self.process_id_for_thread(client_thread_id);
        if client_process_id <= 0 || client_process_id == self.target_pid {
            self.integrity.unattributed_target_activations += 1;
            return None;
        }
        if let Some(&previous) = self.open_root_by_client.get(&client_thread_id) {
            if let Some(end_ns) = self.roots[previous].target_dormant_since_ns {
                self.close_root(previous, end_ns, true);
            } else {
                self.roots[previous].ambiguous = true;
                self.integrity.root_merges += 1;
                self.close_root(previous, at_ns, false);
            }
        }
        let root = self.roots.len();
        self.roots.push(ClientRoot {
            start_ns: at_ns,
            client_thread_id,
            client_process_id,
            client_waiting: waited,
            ambiguous: false,
            completed: false,
            fallback_completed: false,
            open: true,
            target_active_count: 0,
            target_dormant_since_ns: None,
            target_terminal: None,
            activation_wake_site,
        });
        self.open_root_by_client.insert(client_thread_id, root);
        self.client_roots += 1;
        Some(PathInfo {
            score_before_ns: 0,
            root,
            ambiguous: false,
            predecessor: None,
        })
    }

    fn note_client_block(&mut self, thread_id: u64) {
        if let Some(&root) = self.open_root_by_client.get(&thread_id) {
            self.roots[root].client_waiting = true;
        }
    }

    fn choose_candidates(
        &mut self,
        left: Vec<Candidate>,
        right: Vec<Candidate>,
        reaches_target: bool,
    ) -> Vec<Candidate> {
        let mut by_root: HashMap<usize, Candidate> = HashMap::new();
        for candidate in left.into_iter().chain(right) {
            let entry = by_root
                .entry(candidate.root)
                .or_insert_with(|| candidate.clone());
            if candidate.score_ns >= entry.score_ns {
                *entry = candidate;
            }
        }
        if by_root.len() > 1 {
            // An external side branch cannot invalidate target latency unless
            // its merged history returns to the target. Retain both paths so
            // that return still exposes the conflict when it actually happens.
            for candidate in by_root.values_mut() {
                candidate.ambiguous = true;
                if reaches_target {
                    self.roots[candidate.root].ambiguous = true;
                }
            }
            self.integrity.root_merges += 1;
        }
        let mut candidates: Vec<_> = by_root.into_values().collect();
        candidates.sort_by_key(|candidate| candidate.root);
        candidates
    }

    fn path_from(candidate: Candidate) -> PathInfo {
        PathInfo {
            score_before_ns: candidate.score_ns,
            root: candidate.root,
            ambiguous: candidate.ambiguous,
            predecessor: Some(candidate.predecessor),
        }
    }

    fn complete_round_trip(
        &mut self,
        candidate: Candidate,
        at_ns: u64,
        resumed: bool,
        completion_wake_site: usize,
    ) -> bool {
        let root = &self.roots[candidate.root];
        if !root.open || !root.client_waiting {
            self.integrity.unconfirmed_client_returns += 1;
            return false;
        }
        let client_thread_id = root.client_thread_id;
        let trip = self.round_trips.len();
        self.round_trips.push(RoundTrip {
            start_ns: root.start_ns,
            response_wake_ns: at_ns,
            client_run_ns: resumed.then_some(at_ns),
            client_thread_id,
            client_process_id: root.client_process_id,
            ambiguous: candidate.ambiguous,
            activation_wake_site: root.activation_wake_site,
            completion_wake_site,
            terminal: Some(PathEnd {
                score_ns: candidate.score_ns,
                root: candidate.root,
                node: candidate.predecessor.node,
                until_ns: candidate.predecessor.until_ns,
            }),
        });
        self.roots[candidate.root].completed = true;
        self.roots[candidate.root].open = false;
        if self.open_root_by_client.get(&client_thread_id) == Some(&candidate.root) {
            self.open_root_by_client.remove(&client_thread_id);
        }
        if !resumed {
            self.pending_client_resumes.insert(client_thread_id, trip);
        }
        self.retire_root(candidate.root, at_ns);
        self.roots[candidate.root].target_active_count = 0;
        true
    }

    fn close_root(&mut self, root: usize, at_ns: u64, fallback: bool) {
        if !self.roots[root].open {
            return;
        }
        self.roots[root].open = false;
        if fallback {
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
                }),
            });
            self.roots[root].fallback_completed = true;
        }
        let client = self.roots[root].client_thread_id;
        if self.open_root_by_client.get(&client) == Some(&root) {
            self.open_root_by_client.remove(&client);
        }
        self.retire_root(root, at_ns);
        self.roots[root].target_active_count = 0;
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
                    self.nodes[*node].paths.iter().any(|path| path.root == root)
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
                .any(|path| self.roots[path.root].open);
            if !has_live_path {
                self.dependency_threads.remove(&thread_id);
                self.active_by_thread.remove(&thread_id);
                self.finish_node(node, at_ns);
                self.pending_block.remove(&thread_id);
            }
        }
    }

    fn note_client_resume(&mut self, thread_id: u64, at_ns: u64) {
        if let Some(&root) = self.open_root_by_client.get(&thread_id) {
            // A wake racing with its next block cannot complete the old wait.
            self.roots[root].client_waiting = false;
        }
        if let Some(trip) = self.pending_client_resumes.remove(&thread_id) {
            self.round_trips[trip].client_run_ns = Some(at_ns);
        }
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
            let (previous, _, _) = self.transition(outgoing, next_kind, at_ns, None, None);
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
            let (previous, incoming_run, _) =
                self.transition(incoming, StateKind::Run, at_ns, Some(event.cpu_id), None);
            if let Some(previous) = previous
                && self.nodes[previous].kind != StateKind::Ready
            {
                self.integrity.implicit_ready_switches += 1;
            }
            let _ = incoming_run;
        }
        self.update_dormant_roots(at_ns);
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
        let normal_wake = waker.is_some();
        let waker = waker.unwrap_or(event.thread_id);
        if self.is_target(wakee) {
            self.target_runnable_events += 1;
            if reason == Some(WakeReason::TimedOut) {
                self.integrity.target_timer_expirations += 1;
            }
        }
        let wake_site = self.begin_wake_stack(wakee, waker, normal_wake);
        let waker_node = normal_wake
            .then(|| self.active_by_thread.get(&waker).copied())
            .flatten();
        let mut wake_candidates = waker_node
            .map(|node| self.candidates(node, at_ns))
            .unwrap_or_default();
        let episode_boundary = reason != Some(WakeReason::ConditionRecheck);
        let return_candidates: Vec<_> = if self.is_target(waker) && episode_boundary {
            wake_candidates
                .iter()
                .filter(|candidate| self.roots[candidate.root].client_thread_id == wakee)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        if !return_candidates.is_empty() {
            for candidate in return_candidates {
                self.complete_round_trip(
                    candidate,
                    at_ns,
                    false,
                    wake_site.expect("a tracked ordinary wake has a stack site"),
                );
            }
            wake_candidates.retain(|candidate| self.roots[candidate.root].open);
            if wake_candidates.is_empty() && !self.is_tracked(wakee) {
                self.integrity.cross_process_wakes += 1;
                return wake_site.map(StackTarget::Wake);
            }
        }

        // The initiating caller bounds this request; it is not its descendant.
        // A recheck (or an unconfirmed return) must not carry the root through
        // the caller's between-request work into a later request.
        wake_candidates.retain(|candidate| self.roots[candidate.root].client_thread_id != wakee);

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
        let external_target_wake = normal_wake
            && episode_boundary
            && reason != Some(WakeReason::ThreadExit)
            && self.is_target(wakee)
            && !self.is_target(waker);
        let next_request_from_same_client = external_target_wake
            && wake_candidates.is_empty()
            && continuation.iter().any(|candidate| {
                let root = &self.roots[candidate.root];
                root.client_thread_id == waker && root.target_dormant_since_ns.is_some()
            });
        if next_request_from_same_client {
            let previous_roots: Vec<_> = continuation
                .iter()
                .filter_map(|candidate| {
                    let root = &self.roots[candidate.root];
                    (root.client_thread_id == waker)
                        .then_some((candidate.root, root.target_dormant_since_ns?))
                })
                .collect();
            for (root, end_ns) in previous_roots {
                self.close_root(root, end_ns, true);
            }
            continuation.retain(|candidate| self.roots[candidate.root].open);
        }

        let start_client_root = external_target_wake
            && wake_candidates.is_empty()
            && (continuation.is_empty() || next_request_from_same_client);
        let mut chosen: Vec<_> = self
            .choose_candidates(continuation, wake_candidates, self.is_target(wakee))
            .into_iter()
            .map(Self::path_from)
            .collect();
        let inherited_roots = chosen.len();
        if start_client_root
            && let Some(path) = self.start_root(
                waker,
                at_ns,
                false,
                wake_site.expect("an external target wake has a stack site"),
            )
        {
            chosen.push(path);
        }
        if inherited_roots > 0 && chosen.len() > inherited_roots {
            for path in &mut chosen {
                path.ambiguous = true;
                self.roots[path.root].ambiguous = true;
            }
            self.integrity.root_merges += 1;
        }
        if !self.is_target(wakee) {
            if chosen.is_empty() || self.process_id_for_thread(wakee) <= 0 {
                return wake_site.map(StackTarget::Wake);
            }
            self.dependency_threads.insert(wakee);
        }

        let (previous, ready, _) =
            self.transition(wakee, StateKind::Ready, at_ns, None, Some(chosen));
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
        self.update_dormant_roots(at_ns);
        wake_site.map(StackTarget::Wake)
    }

    pub fn finalize(&mut self) {
        self.update_dormant_roots(self.last_timestamp_ns);
    }

    pub fn complete_nodes(&self, kind: StateKind) -> impl Iterator<Item = &Node> {
        self.nodes
            .iter()
            .filter(move |node| node.kind == kind && node.end_ns.is_some())
    }

    pub fn total_cpu_work_ns(&self) -> u64 {
        self.total_cpu_work_ns
    }

    pub fn target_cpu_work_ns(&self) -> u64 {
        self.target_cpu_work_ns
    }

    pub fn dependency_cpu_work_ns(&self) -> u64 {
        self.dependency_cpu_work_ns
    }

    pub fn target_thread_count(&self) -> usize {
        self.target_threads.len()
    }

    pub fn confident_round_trips(&self) -> impl Iterator<Item = &RoundTrip> {
        self.round_trips.iter().filter(|trip| !trip.ambiguous)
    }

    pub fn confident_fallback_bursts(&self) -> impl Iterator<Item = &FallbackBurst> {
        self.fallback_bursts.iter().filter(|burst| !burst.ambiguous)
    }

    pub fn unmatched_root_count(&self) -> usize {
        self.roots
            .iter()
            .filter(|root| !root.completed && !root.fallback_completed)
            .count()
    }

    pub fn abandoned_root_count(&self) -> usize {
        self.roots
            .iter()
            .filter(|root| !root.completed && !root.fallback_completed && !root.open)
            .count()
    }

    pub fn censored_root_count(&self) -> usize {
        self.roots.iter().filter(|root| root.open).count()
    }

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
            + self
                .roots
                .iter()
                .filter(|root| root.ambiguous && !root.completed && !root.fallback_completed)
                .count()
    }

    pub fn critical_path(&self, trip: &RoundTrip) -> Vec<PathSegment> {
        self.path_to(trip.terminal.as_ref())
    }

    pub fn fallback_critical_path(&self, burst: &FallbackBurst) -> Vec<PathSegment> {
        self.path_to(burst.terminal.as_ref())
    }

    pub fn wake_site_for_ready(&self, node: usize) -> Option<usize> {
        self.wake_site_by_ready.get(&node).copied()
    }

    /// Only thread-caused wakes participate in the causal thread route.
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
        let mut path = Vec::new();
        loop {
            let node = &self.nodes[node_id];
            path.push(PathSegment {
                node: node_id,
                start_ns: node.start_ns,
                end_ns: until_ns.max(node.start_ns),
            });
            let Some(info) = node.paths.iter().find(|path| path.root == root) else {
                break;
            };
            let Some(predecessor) = &info.predecessor else {
                break;
            };
            node_id = predecessor.node;
            until_ns = predecessor.until_ns;
        }
        path.reverse();
        path
    }

    pub fn critical_path_ns(&self, trip: &RoundTrip) -> Option<u64> {
        trip.terminal.as_ref().map(|end| end.score_ns)
    }

    pub fn fallback_critical_path_ns(&self, burst: &FallbackBurst) -> Option<u64> {
        burst.terminal.as_ref().map(|end| end.score_ns)
    }

    pub fn write_dot(&self, path: &Path) -> Result<(), String> {
        let mut dot = String::from(
            "digraph scheduler {\n  rankdir=LR;\n  node [shape=box,fontname=Menlo,fontsize=9];\n",
        );
        for node in &self.nodes {
            let end = node.end_ns.unwrap_or(self.last_timestamp_ns);
            let duration = end.saturating_sub(node.start_ns);
            let color = match node.kind {
                StateKind::Run => "#b8e6b8",
                StateKind::Ready => "#ffe29a",
                StateKind::Wait => "#c8d8f0",
            };
            let stack = node
                .stack_signature()
                .map(|signature| format!("\\nstack={signature:016x}"))
                .unwrap_or_default();
            let cpu = node
                .cpu_id
                .map(|cpu| format!(" cpu={cpu}"))
                .unwrap_or_default();
            let process = self.process_name(node.process_id).replace('"', "\\\"");
            let _ = writeln!(
                dot,
                "  n{} [label=\"{} pid={} {} tid={}{}\\n{}{}\",style=filled,fillcolor=\"{}\"];",
                node.id,
                node.kind.label(),
                node.process_id,
                process,
                node.thread_id,
                cpu,
                format_duration(duration),
                stack,
                color
            );
        }
        for edge in &self.edges {
            let (color, style, label) = match edge.kind {
                EdgeKind::Continuation => ("#666666", "solid", String::new()),
                EdgeKind::Wake(site) => {
                    let stack = self.wake_sites[site]
                        .stack_signature()
                        .map(|signature| format!("\\nstack={signature:016x}"))
                        .unwrap_or_default();
                    ("#2369bd", "dashed", format!("wake{stack}"))
                }
            };
            let _ = writeln!(
                dot,
                "  n{} -> n{} [color=\"{}\",style={},label=\"{}\",tooltip=\"+{}\"];",
                edge.from,
                edge.to,
                color,
                style,
                label,
                format_duration(edge.at_ns)
            );
        }
        dot.push_str("}\n");
        std::fs::write(path, dot)
            .map_err(|error| format!("could not write {}: {error}", path.display()))
    }
}

impl EventConsumer for GraphBuilder {
    type StackTarget = StackTarget;

    fn event(&mut self, event: Event) -> Result<Option<StackTarget>, String> {
        if self.target_exited {
            return Ok(None);
        }
        self.last_timestamp_ns = self.last_timestamp_ns.max(event.timestamp_ns);
        let target = match event.kind {
            EventKind::ProcessExit if event.process_id == self.target_pid => {
                for root in 0..self.roots.len() {
                    if let Some(end_ns) = self.roots[root]
                        .target_terminal
                        .as_ref()
                        .map(|terminal| terminal.predecessor.until_ns)
                    {
                        self.close_root(root, end_ns, true);
                    }
                }
                self.target_exited = true;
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
                matches!(target, StackTarget::Run(node) if self.nodes[*node].process_id == self.target_pid)) => {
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
pub struct PathSegment {
    pub node: usize,
    pub start_ns: u64,
    pub end_ns: u64,
}

impl PathSegment {
    pub fn duration_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }
}

pub fn stack_hash(kind: u8, frames: &[u64]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    hash ^= u64::from(kind);
    hash = hash.wrapping_mul(0x100_0000_01b3);
    for &frame in frames {
        for byte in frame.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
    }
    hash
}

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
mod tests {
    use super::*;
    use crate::event::test_events::{event, wake};

    fn switch(timestamp_ns: u64, outgoing: u64, incoming: u64) -> Event {
        switch_with_reason(timestamp_ns, outgoing, incoming, RunEnd::RunnableOther)
    }
    fn switch_with_reason(
        timestamp_ns: u64,
        outgoing: u64,
        incoming: u64,
        reason: RunEnd,
    ) -> Event {
        event(
            timestamp_ns,
            outgoing,
            EventKind::Switch {
                incoming,
                reason,
                handoff: false,
            },
        )
    }

    #[test]
    fn direct_blocking_switch_and_explicit_waker_need_no_platform_markers() {
        let mut threads = HashMap::from([(
            10,
            ThreadInfo {
                process_id: 1,
                process_name: "target".into(),
            },
        )]);
        threads.insert(
            20,
            ThreadInfo {
                process_id: 2,
                process_name: "caller".into(),
            },
        );
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        // Recording context differs from the causal waker, and no wake reason is available.
        graph
            .event(event(
                10,
                99,
                EventKind::Wake {
                    wakee: 10,
                    waker: Some(20),
                    reason: None,
                },
            ))
            .unwrap();
        graph
            .event(switch_with_reason(12, 20, 10, RunEnd::Blocked))
            .unwrap();
        graph.event(wake(20, 10, 20)).unwrap();
        let handle = graph
            .event(switch_with_reason(21, 10, 20, RunEnd::Blocked))
            .unwrap()
            .unwrap();
        graph.stack(
            &[handle],
            StackKind::User,
            vec![0x1234],
            StackTiming::AtEvent,
        );
        assert_eq!(graph.round_trips.len(), 1);
        assert_eq!(graph.round_trips[0].client_thread_id, 20);
        assert_eq!(graph.round_trips[0].response_wake_ns(), 10);
        let run = graph.complete_nodes(StateKind::Run).next().unwrap();
        assert_eq!(run.run_end, Some(RunEnd::Blocked));
        assert_eq!(run.user_stack, [0x1234]);
        assert_eq!(run.user_stack_timing, Some(StackTiming::AtEvent));
        assert!(!run.user_stack_expected); // Only the reader knows capture coverage.
    }

    #[test]
    fn read_recheck_does_not_carry_a_request_into_its_callers_next_request() {
        let threads = [(10, 1), (20, 2)]
            .into_iter()
            .map(|(tid, pid)| {
                (
                    tid,
                    ThreadInfo {
                        process_id: pid,
                        process_name: "test".into(),
                    },
                )
            })
            .collect();
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        for event in [
            wake(10, 20, 10),
            switch_with_reason(12, 20, 10, RunEnd::Blocked),
            event(
                20,
                10,
                EventKind::Wake {
                    wakee: 20,
                    waker: Some(10),
                    reason: Some(WakeReason::ConditionRecheck),
                },
            ),
            // The reply arrives while the caller is READY: no second wake.
            switch_with_reason(30, 10, 20, RunEnd::Blocked),
            // Caller receives the reply and sleeps between requests.
            switch_with_reason(34, 20, 0, RunEnd::Blocked),
            event(
                100,
                0,
                EventKind::Wake {
                    wakee: 20,
                    waker: None,
                    reason: Some(WakeReason::InterruptContext),
                },
            ),
            switch(102, 0, 20),
            wake(110, 20, 10),
            switch_with_reason(112, 20, 10, RunEnd::Blocked),
            wake(120, 10, 20),
            switch_with_reason(122, 10, 20, RunEnd::Blocked),
        ] {
            graph.event(event).unwrap();
        }
        graph.finalize();
        assert_eq!(graph.client_roots, 2);
        assert_eq!(graph.fallback_bursts.len(), 1);
        let fallback = &graph.fallback_bursts[0];
        assert_eq!((fallback.start_ns, fallback.end_ns), (10, 30));
        assert_eq!(graph.round_trips.len(), 1);
        let trip = &graph.round_trips[0];
        assert_eq!(trip.start_ns, 110);
        assert_eq!(trip.response_wake_ns(), 10);
        for path in [
            graph.fallback_critical_path(fallback),
            graph.critical_path(trip),
        ] {
            assert!(
                path.iter()
                    .all(|segment| graph.nodes[segment.node].thread_id == 10)
            );
        }
    }

    #[test]
    fn a_wake_while_the_client_is_running_cannot_complete_its_old_wait() {
        let threads = [(10, 1), (20, 2)]
            .into_iter()
            .map(|(tid, pid)| {
                (
                    tid,
                    ThreadInfo {
                        process_id: pid,
                        process_name: "test".into(),
                    },
                )
            })
            .collect();
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        for event in [
            wake(10, 20, 10),
            switch_with_reason(12, 20, 10, RunEnd::Blocked),
            event(
                20,
                10,
                EventKind::Wake {
                    wakee: 20,
                    waker: Some(10),
                    reason: Some(WakeReason::ConditionRecheck),
                },
            ),
            switch(22, 0, 20),
            // Another notification races with the caller's next switch-out.
            // The reader has no completed blocking stack for this new wait.
            wake(24, 10, 20),
        ] {
            graph.event(event).unwrap();
        }
        assert!(graph.round_trips.is_empty());
        graph
            .event(switch_with_reason(26, 20, 0, RunEnd::Blocked))
            .unwrap();
        graph.event(wake(40, 10, 20)).unwrap();
        assert_eq!(graph.round_trips.len(), 1);
        assert_eq!(graph.round_trips[0].response_wake_ns(), 30);
    }

    #[test]
    fn wait_end_retains_recorded_reason_without_inventing_wake_edges() {
        for result in [
            None,
            Some(WakeReason::Awakened),
            Some(WakeReason::TimedOut),
            Some(WakeReason::Interrupted),
            Some(WakeReason::InterruptContext),
            Some(WakeReason::Restart),
            Some(WakeReason::Other(99)),
        ] {
            let threads = HashMap::from([(
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".into(),
                },
            )]);
            let mut graph = GraphBuilder::new(1, "target".into(), &threads);
            graph.event(switch(1, 20, 10)).unwrap();
            graph.event(event(4, 10, EventKind::Block)).unwrap();
            graph.event(switch(5, 10, 20)).unwrap();
            let expected = result.inspect(|&result| {
                let waker = (result == WakeReason::Awakened).then_some(20);
                graph
                    .event(event(
                        10,
                        20,
                        EventKind::Wake {
                            wakee: 10,
                            waker,
                            reason: Some(result),
                        },
                    ))
                    .unwrap();
            });
            graph.event(switch(10, 20, 10)).unwrap();
            let wait = graph.complete_nodes(StateKind::Wait).next().unwrap();
            assert_eq!(wait.wake_reason, expected);
            assert_eq!(wait.duration_ns(), Some(5));
            if result != Some(WakeReason::Awakened) {
                assert!(graph.wake_sites.iter().all(|site| !site.has_waker));
                assert!(
                    graph
                        .edges
                        .iter()
                        .all(|e| matches!(e.kind, EdgeKind::Continuation))
                );
                assert_eq!(graph.client_roots, 0);
            }
        }
    }

    #[test]
    fn stack_handoff_switch_is_not_a_wake_or_client_root() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "external".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);
        let handoff = event(
            10,
            20,
            EventKind::Switch {
                incoming: 10,
                reason: RunEnd::RunnableOther,
                handoff: true,
            },
        );

        graph.event(handoff).unwrap();

        assert_eq!(graph.client_roots, 0);
        assert_eq!(graph.integrity.cross_process_wakes, 0);
        assert_eq!(graph.integrity.target_stack_handoff_switches, 1);
        assert!(graph.edges.is_empty());
        assert_eq!(graph.nodes.len(), 1);
        assert_eq!(graph.nodes[0].kind, StateKind::Run);
        assert!(graph.nodes[0].paths.is_empty());
    }

    #[test]
    fn timer_expiration_does_not_attribute_interrupted_thread_as_waker() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "external".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);
        let timeout = event(
            10,
            20,
            EventKind::Wake {
                wakee: 10,
                waker: None,
                reason: Some(WakeReason::TimedOut),
            },
        );

        graph.event(timeout).unwrap();

        assert_eq!(graph.client_roots, 0);
        assert_eq!(graph.integrity.cross_process_wakes, 0);
        assert_eq!(graph.integrity.target_timer_expirations, 1);
        assert!(graph.edges.is_empty());
        assert_eq!(graph.nodes.len(), 1);
        assert_eq!(graph.nodes[0].kind, StateKind::Ready);
        assert!(graph.nodes[0].paths.is_empty());
    }

    #[test]
    fn classifies_preemption_and_gives_blocking_precedence() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "external".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

        graph.event(switch(0, 20, 10)).unwrap();
        graph
            .event(switch_with_reason(10, 10, 20, RunEnd::Preempted))
            .unwrap();
        graph.event(switch(20, 20, 10)).unwrap();
        graph.event(event(25, 10, EventKind::Block)).unwrap();
        graph
            .event(switch_with_reason(30, 10, 20, RunEnd::Preempted))
            .unwrap();

        let runs: Vec<_> = graph.complete_nodes(StateKind::Run).collect();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].run_end, Some(RunEnd::Preempted));
        assert_eq!(runs[1].run_end, Some(RunEnd::Blocked));
    }

    #[test]
    fn follows_nested_service_work_and_returns_to_exact_client() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "external".to_owned(),
                },
            ),
            (
                30,
                ThreadInfo {
                    process_id: 3,
                    process_name: "service".to_owned(),
                },
            ),
            (
                40,
                ThreadInfo {
                    process_id: 4,
                    process_name: "other-service".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

        graph.event(wake(10, 20, 10)).unwrap();
        graph.event(event(11, 20, EventKind::Block)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(wake(15, 10, 30)).unwrap();
        graph.event(event(20, 10, EventKind::Block)).unwrap();
        graph.event(switch(21, 10, 30)).unwrap();
        graph.event(wake(25, 30, 10)).unwrap();
        graph.event(event(26, 30, EventKind::Block)).unwrap();
        graph.event(switch(27, 30, 10)).unwrap();
        graph.event(wake(30, 10, 40)).unwrap();
        graph.event(event(35, 10, EventKind::Block)).unwrap();
        graph.event(switch(36, 10, 40)).unwrap();
        graph.event(wake(40, 40, 10)).unwrap();
        graph.event(event(41, 40, EventKind::Block)).unwrap();
        graph.event(switch(42, 40, 10)).unwrap();
        graph.event(wake(45, 10, 30)).unwrap();
        graph.event(event(50, 10, EventKind::Block)).unwrap();
        graph.event(switch(51, 10, 30)).unwrap();
        graph.event(wake(55, 30, 10)).unwrap();
        graph.event(event(56, 30, EventKind::Block)).unwrap();
        graph.event(switch(57, 30, 10)).unwrap();
        graph.event(wake(60, 10, 20)).unwrap();
        graph.event(switch(61, 10, 20)).unwrap();
        graph.finalize();

        let trip = graph.confident_round_trips().next().unwrap();
        assert_eq!(graph.round_trips.len(), 1);
        assert_eq!(trip.start_ns, 10);
        assert_eq!(trip.response_wake_ns(), 50);
        assert_eq!(trip.client_resume_ns(), Some(51));
        assert_eq!(trip.client_thread_id, 20);
        assert_eq!(graph.target_cpu_work_ns(), 31);
        assert_eq!(graph.dependency_cpu_work_ns(), 18);
        assert_eq!(graph.integrity.cross_process_wakes, 7);
        assert_eq!(graph.client_roots, 1);
        assert!(graph.fallback_bursts.is_empty());
        let processes: HashSet<_> = graph
            .critical_path(trip)
            .iter()
            .map(|segment| graph.nodes[segment.node].process_id)
            .collect();
        assert!(processes.contains(&3));
        assert!(processes.contains(&4));
    }

    #[test]
    fn one_way_descendant_does_not_extend_target_fallback() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "external".to_owned(),
                },
            ),
            (
                30,
                ThreadInfo {
                    process_id: 3,
                    process_name: "service".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

        graph.event(wake(10, 20, 10)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(wake(15, 10, 30)).unwrap();
        graph.event(event(20, 10, EventKind::Block)).unwrap();
        graph.event(switch(21, 10, 30)).unwrap();
        graph.event(event(50, 30, EventKind::Block)).unwrap();
        graph.event(switch(51, 30, 20)).unwrap();
        graph.event(wake(60, 20, 10)).unwrap();
        graph.finalize();

        assert!(graph.round_trips.is_empty());
        assert_eq!(graph.fallback_bursts.len(), 1);
        let burst = &graph.fallback_bursts[0];
        assert_eq!(burst.start_ns, 10);
        assert_eq!(burst.end_ns, 21);
        assert!(
            graph
                .fallback_critical_path(burst)
                .iter()
                .all(|segment| graph.nodes[segment.node].process_id != 3)
        );
        assert_eq!(graph.client_roots, 2);
        assert_eq!(graph.unmatched_root_count(), 1);
        assert_eq!(graph.censored_root_count(), 1);
        assert!(!graph.roots[0].open);
    }

    #[test]
    fn returning_descendant_extends_fallback_to_later_target_quiescence() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "client".to_owned(),
                },
            ),
            (
                30,
                ThreadInfo {
                    process_id: 3,
                    process_name: "service".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

        graph.event(wake(10, 20, 10)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(wake(15, 10, 30)).unwrap();
        graph.event(event(20, 10, EventKind::Block)).unwrap();
        graph.event(switch(21, 10, 30)).unwrap();
        graph.event(wake(30, 30, 10)).unwrap();
        graph.event(event(31, 30, EventKind::Block)).unwrap();
        graph.event(switch(32, 30, 10)).unwrap();
        graph.event(event(40, 10, EventKind::Block)).unwrap();
        graph.event(switch(41, 10, 20)).unwrap();
        graph.event(wake(60, 20, 10)).unwrap();
        graph.finalize();

        assert_eq!(graph.fallback_bursts.len(), 1);
        let burst = &graph.fallback_bursts[0];
        assert_eq!(burst.start_ns, 10);
        assert_eq!(burst.end_ns, 41);
        assert!(
            graph
                .fallback_critical_path(burst)
                .iter()
                .any(|segment| graph.nodes[segment.node].process_id == 3)
        );
    }

    #[test]
    fn trace_end_does_not_turn_a_dormant_root_into_a_fallback() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "client".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

        graph.event(wake(10, 20, 10)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(event(20, 10, EventKind::Block)).unwrap();
        graph.event(switch(21, 10, 20)).unwrap();
        graph.finalize();

        assert!(graph.fallback_bursts.is_empty());
        assert_eq!(graph.censored_root_count(), 1);
    }

    #[test]
    fn marks_concurrent_roots_ambiguous_when_their_paths_merge() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                11,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                12,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "client".to_owned(),
                },
            ),
            (
                21,
                ThreadInfo {
                    process_id: 2,
                    process_name: "client".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

        graph.event(wake(10, 20, 10)).unwrap();
        graph.event(event(11, 20, EventKind::Block)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(wake(13, 21, 11)).unwrap();
        graph.event(event(14, 21, EventKind::Block)).unwrap();
        graph.event(switch(15, 21, 11)).unwrap();
        graph.event(wake(16, 11, 12)).unwrap();
        graph.event(event(17, 11, EventKind::Block)).unwrap();
        graph.event(switch(18, 11, 12)).unwrap();
        graph.event(wake(19, 10, 11)).unwrap();

        assert_eq!(graph.client_roots, 2);
        assert_eq!(graph.ambiguous_root_count(), 2);
        assert_eq!(graph.integrity.root_merges, 1);
    }

    #[test]
    fn external_merge_only_invalidates_roots_if_it_returns_to_target() {
        let threads = [(10, 1), (11, 1), (20, 2), (21, 3), (30, 4)]
            .into_iter()
            .map(|(tid, pid)| {
                (
                    tid,
                    ThreadInfo {
                        process_id: pid,
                        process_name: format!("p{pid}"),
                    },
                )
            })
            .collect();
        for returns in [false, true] {
            let mut graph = GraphBuilder::new(1, "target".into(), &threads);
            for e in [
                wake(1, 20, 10),
                switch_with_reason(2, 20, 10, RunEnd::Blocked),
                wake(3, 10, 30),
                switch_with_reason(4, 10, 30, RunEnd::Blocked),
                switch_with_reason(5, 30, 21, RunEnd::Blocked),
                wake(6, 21, 11),
                switch_with_reason(7, 21, 11, RunEnd::Blocked),
                wake(8, 11, 30),
            ] {
                graph.event(e).unwrap();
            }
            assert_eq!(graph.ambiguous_root_count(), 0);
            if returns {
                graph
                    .event(switch_with_reason(9, 11, 30, RunEnd::Blocked))
                    .unwrap();
                graph.event(wake(10, 30, 10)).unwrap();
                assert_eq!(graph.ambiguous_root_count(), 2);
            } else {
                // Target A resumes independently, then returns to its caller.
                graph.event(wake(9, 40, 10)).unwrap();
                graph
                    .event(switch_with_reason(10, 11, 10, RunEnd::Blocked))
                    .unwrap();
                graph.event(wake(11, 10, 20)).unwrap();
                graph.event(wake(12, 40, 11)).unwrap();
                graph
                    .event(switch_with_reason(13, 10, 11, RunEnd::Blocked))
                    .unwrap();
                graph.event(wake(14, 11, 21)).unwrap();
                assert_eq!(graph.confident_round_trips().count(), 2);
                assert_eq!(graph.ambiguous_root_count(), 0);
            }
        }
    }

    #[test]
    fn preserves_both_roots_after_a_shared_worker_merge() {
        let threads = HashMap::from([
            (
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                11,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                12,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".to_owned(),
                },
            ),
            (
                20,
                ThreadInfo {
                    process_id: 2,
                    process_name: "client-a".to_owned(),
                },
            ),
            (
                21,
                ThreadInfo {
                    process_id: 3,
                    process_name: "client-b".to_owned(),
                },
            ),
        ]);
        let mut graph = GraphBuilder::new(1, "target".to_owned(), &threads);

        graph.event(wake(10, 20, 10)).unwrap();
        graph.event(event(11, 20, EventKind::Block)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(wake(15, 10, 12)).unwrap();
        graph.event(event(16, 10, EventKind::Block)).unwrap();
        graph.event(switch(17, 10, 12)).unwrap();
        graph.event(event(18, 12, EventKind::Block)).unwrap();
        graph.event(switch(19, 12, 21)).unwrap();

        graph.event(wake(20, 21, 11)).unwrap();
        graph.event(event(21, 21, EventKind::Block)).unwrap();
        graph.event(switch(22, 21, 11)).unwrap();
        graph.event(wake(25, 11, 12)).unwrap();
        graph.event(event(26, 11, EventKind::Block)).unwrap();
        graph.event(switch(27, 11, 12)).unwrap();
        graph.event(wake(30, 12, 10)).unwrap();
        graph.event(event(31, 12, EventKind::Block)).unwrap();
        graph.event(switch(32, 12, 10)).unwrap();
        graph.event(wake(35, 10, 20)).unwrap();
        graph.event(wake(36, 10, 21)).unwrap();
        graph.finalize();

        assert_eq!(graph.round_trips.len(), 2);
        assert!(graph.round_trips.iter().all(|trip| trip.ambiguous));
        assert_eq!(graph.ambiguous_root_count(), 2);
        assert!(
            graph
                .round_trips
                .iter()
                .all(|trip| !graph.critical_path(trip).is_empty())
        );
    }

    #[test]
    fn waking_another_request_does_not_taint_the_senders_separate_return() {
        let threads = [(10, 1), (11, 1), (20, 2), (21, 3)]
            .into_iter()
            .map(|(tid, pid)| {
                (
                    tid,
                    ThreadInfo {
                        process_id: pid,
                        process_name: format!("p{pid}"),
                    },
                )
            })
            .collect();
        let mut graph = GraphBuilder::new(1, "target".into(), &threads);
        for e in [
            wake(1, 20, 10),
            switch_with_reason(2, 20, 10, RunEnd::Blocked),
            wake(3, 21, 11),
            switch_with_reason(4, 21, 11, RunEnd::Blocked),
            switch_with_reason(5, 11, 30, RunEnd::Blocked),
            wake(6, 10, 11), // A releases a lock awaited by B.
            wake(7, 10, 20), // A's own return did not pass through the conflict.
            switch_with_reason(8, 10, 11, RunEnd::Blocked),
            wake(9, 11, 21),
        ] {
            graph.event(e).unwrap();
        }
        assert_eq!(graph.round_trips.len(), 2);
        assert!(!graph.round_trips[0].ambiguous);
        assert!(graph.round_trips[1].ambiguous);
        assert_eq!(graph.ambiguous_root_count(), 1);
    }
}
