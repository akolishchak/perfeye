use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::sync::Arc;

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

#[derive(Clone, Debug)]
struct Predecessor {
    node: usize,
    until_ns: u64,
}

#[derive(Clone, Debug)]
struct PathInfo {
    // Longest path for this request up to the start of the containing node.
    score_before_ns: u64,
    root: usize,
    ambiguous: bool,
    caller: u64,
    // A reply keeps this history available for reconstruction, but ends
    // the returning thread's branch before its next job or idle wait.
    active: bool,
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
}

#[derive(Clone, Debug)]
struct Candidate {
    // A PathInfo advanced through its node up to the current event.
    score_ns: u64,
    root: usize,
    ambiguous: bool,
    caller: u64,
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
    client_resumed: bool,
    client_recheck_pending: bool,
    completed: bool,
    fallback_completed: bool,
    open: bool,
    // Target RUN/READY nodes currently carrying this request.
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
    // Calls made before a request history exists still have identifiable replies.
    unrooted_calls: HashSet<(u64, u64)>,
    roots: Vec<ClientRoot>,
    open_root_by_client: HashMap<u64, Vec<usize>>,
    pending_client_resumes: HashMap<u64, Vec<usize>>,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub wake_sites: Vec<WakeSite>,
    wake_site_by_ready: HashMap<usize, usize>,
    pub round_trips: Vec<RoundTrip>,
    pub fallback_bursts: Vec<FallbackBurst>,
    pub integrity: GraphIntegrity,
    active_by_thread: HashMap<u64, usize>,
    pending_block: HashSet<u64>,
    recurring_waits: Arc<HashSet<(u64, u64)>>,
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
            unrooted_calls: HashSet::new(),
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
            recurring_waits: Arc::new(HashSet::new()),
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

    pub fn with_recurring_waits(mut self, waits: Arc<HashSet<(u64, u64)>>) -> Self {
        self.recurring_waits = waits;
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
            .filter(|path| path.active && self.roots[path.root].open)
            .map(|path| Candidate {
                score_ns: path
                    .score_before_ns
                    .saturating_add(until_ns.saturating_sub(node.start_ns)),
                root: path.root,
                ambiguous: path.ambiguous,
                caller: path.caller,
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
    ) -> (Option<usize>, usize) {
        // Close the thread's current state and carry its live request paths
        // into the new state unless a wake supplied explicit paths.
        let previous = self.active_by_thread.remove(&thread_id);
        let previous_is_target =
            previous.is_some_and(|id| self.nodes[id].process_id == self.target_pid);
        let candidates = if explicit_paths.is_none() || previous_is_target {
            previous
                .map(|id| self.candidates(id, at_ns))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if previous_is_target {
            for candidate in &candidates {
                if explicit_paths
                    .as_ref()
                    .is_some_and(|paths| !paths.iter().any(|path| path.root == candidate.root))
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
            if self.nodes[id].process_id == self.target_pid
                && matches!(self.nodes[id].kind, StateKind::Run | StateKind::Ready)
            {
                for path in self.nodes[id].paths.iter().filter(|path| path.active) {
                    let root = &mut self.roots[path.root];
                    root.target_active_count = root.target_active_count.saturating_sub(1);
                    if root.open
                        && root.target_active_count == 0
                        && root.target_dormant_since_ns.is_none()
                    {
                        root.target_dormant_since_ns = Some(at_ns);
                    }
                }
            }
            self.finish_node(id, at_ns);
        }

        let paths = match explicit_paths {
            Some(paths) => paths,
            None => candidates.into_iter().map(Self::path_from).collect(),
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
        (previous, node)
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
        for previous in self
            .open_root_by_client
            .get(&client_thread_id)
            .cloned()
            .unwrap_or_default()
        {
            if let Some(end_ns) = self.roots[previous].target_dormant_since_ns {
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
            target_active_count: 0,
            target_dormant_since_ns: None,
            target_terminal: None,
            activation_wake_site,
        });
        self.open_root_by_client
            .entry(client_thread_id)
            .or_default()
            .push(root);
        self.client_roots += 1;
        Some(PathInfo {
            score_before_ns: 0,
            root,
            ambiguous: false,
            caller: client_thread_id,
            active: true,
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
        mut left: Vec<Candidate>,
        right: Vec<Candidate>,
    ) -> Vec<Candidate> {
        if left.len() + right.len() <= 1 {
            left.extend(right);
            return left;
        }
        let mut by_root: HashMap<usize, Candidate> = HashMap::new();
        for candidate in left.into_iter().chain(right) {
            match by_root.entry(candidate.root) {
                Entry::Vacant(entry) => {
                    entry.insert(candidate);
                }
                Entry::Occupied(mut entry) if candidate.score_ns >= entry.get().score_ns => {
                    entry.insert(candidate);
                }
                Entry::Occupied(_) => {}
            }
        }
        if by_root.len() > 1 {
            // Different requests may use the same worker. Their recorded
            // paths remain separate rather than invalidating each other.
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
            caller: candidate.caller,
            active: true,
            predecessor: Some(candidate.predecessor),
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
        self.unregister_root(candidate.root);
        if !resumed {
            self.pending_client_resumes
                .entry(client_thread_id)
                .or_default()
                .push(trip);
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
        self.unregister_root(root);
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
                .any(|path| path.active && self.roots[path.root].open);
            if !has_live_path {
                self.dependency_threads.remove(&thread_id);
                self.active_by_thread.remove(&thread_id);
                self.finish_node(node, at_ns);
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
            for trip in trips {
                self.round_trips[trip].client_run_ns = Some(at_ns);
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
        let returns: Vec<_> = candidates
            .iter()
            .filter(|candidate| self.roots[candidate.root].client_thread_id == wakee)
            .cloned()
            .collect();
        if returns.is_empty() {
            return false;
        }
        let wake_site = wake_site.expect("a tracked ordinary wake has a stack site");
        for candidate in returns {
            self.complete_round_trip(candidate, at_ns, false, wake_site);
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
                (root.client_thread_id == client_thread_id)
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
        let episode_boundary = reason != Some(WakeReason::ConditionRecheck);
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

        // The initiating caller bounds this request; it is not its descendant.
        // A recheck (or an unconfirmed return) must not carry the root through
        // the caller's between-request work into a later request.
        if client_return {
            wake_candidates.clear();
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
        let unrooted_return =
            has_waker && episode_boundary && self.unrooted_calls.remove(&(waker, wakee));
        let mut returning = false;
        if let Some(node) = waker_node {
            let target_active = self.is_target_node(&self.nodes[node])
                && matches!(self.nodes[node].kind, StateKind::Run | StateKind::Ready);
            wake_candidates.retain_mut(|candidate| {
                let parent = continuation.iter().find(|path| path.root == candidate.root);
                if candidate.caller != wakee {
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
                let path = self.nodes[node]
                    .paths
                    .iter_mut()
                    .find(|path| path.root == candidate.root)
                    .unwrap();
                path.active = false;
                if target_active {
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
                if let Some(parent) = parent {
                    candidate.caller = parent.caller;
                    true
                } else {
                    false
                }
            });
        }
        if has_waker
            && old.is_some_and(|node| {
                self.recurring_waits
                    .contains(&(wakee, self.nodes[node].start_ns))
            })
        {
            // A known waker cannot establish a link to an unrelated path
            // through a recurring wait. Keep an otherwise unambiguous target
            // path: a repeated I/O wait may still belong to that request.
            continuation.retain(|candidate| {
                let linked = wake_candidates
                    .iter()
                    .any(|waker| waker.root == candidate.root);
                linked || (self.is_target(wakee) && !candidate.ambiguous)
            });
        }
        let external_target_wake = has_waker
            && episode_boundary
            && reason != Some(WakeReason::ThreadExit)
            && self.is_target(wakee)
            && !self.is_target(waker);
        let start_client_root = external_target_wake
            && !returning
            && !unrooted_return
            && !wake_candidates
                .iter()
                .any(|candidate| self.roots[candidate.root].client_thread_id == waker);
        if start_client_root {
            self.close_dormant_request(waker, &mut continuation);
        }
        let mut chosen: Vec<_> = self
            .choose_candidates(continuation, wake_candidates)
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
                    self.finish_node(previous, at_ns);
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
    }

    pub fn critical_path(&self, trip: &RoundTrip) -> Vec<PathSegment> {
        self.path_to(trip.terminal.as_ref())
    }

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

    pub fn fallback_critical_path_ns(&self, burst: &FallbackBurst) -> Option<u64> {
        burst.terminal.as_ref().map(|end| end.score_ns)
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
