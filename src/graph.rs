use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use crate::event::{
    AST_PREEMPTION, AST_YIELD, Event, MACH_BLOCK, MACH_MKRUNNABLE, MACH_STKHANDOFF, MACH_WAIT,
    PERF_SAMPLE, PERF_STK_ERROR, PERF_STK_KDATA, PERF_STK_KHDR, PERF_STK_UDATA, PERF_STK_UHDR,
    THREAD_AWAKENED, THREAD_TIMED_OUT, TRACE_LOST_EVENTS, TRACE_PAST_EVENTS,
    TRACE_RETROGRADE_EVENTS, WakeReason, is_switch,
};
use crate::inventory::ThreadInfo;
use crate::reader::EventConsumer;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StateKind {
    Run,
    Ready,
    Wait,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunEnd {
    Blocked,
    Preempted,
    Yielded,
    RunnableOther,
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
    pub thread_id: u64,
    pub process_id: i32,
    pub wakee_thread_id: u64,
    pub wakee_process_id: i32,
    pub kernel_stack: Vec<u64>,
    pub user_stack: Vec<u64>,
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
    client_waited: bool,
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
enum StackTarget {
    Run(usize),
    Wake(usize),
    Ignore,
}

#[derive(Clone, Copy, Debug)]
struct StackTrigger {
    thread_id: u64,
    target: StackTarget,
}

struct PendingStack {
    targets: Vec<StackTarget>,
    remaining: usize,
    frames: Vec<u64>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum StackKind {
    Kernel,
    User,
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
    last_closed_run: HashMap<u64, usize>,
    pending_stacks: HashMap<(u32, StackKind), PendingStack>,
    stack_trigger_by_cpu: HashMap<u32, StackTrigger>,
    deferred_user_stacks: HashMap<u64, Vec<StackTarget>>,
    total_cpu_work_ns: u64,
    target_cpu_work_ns: u64,
    dependency_cpu_work_ns: u64,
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
            pending_stacks: HashMap::new(),
            stack_trigger_by_cpu: HashMap::new(),
            deferred_user_stacks: HashMap::new(),
            total_cpu_work_ns: 0,
            target_cpu_work_ns: 0,
            dependency_cpu_work_ns: 0,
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
            let duration = end_ns.saturating_sub(node.start_ns);
            self.total_cpu_work_ns = self.total_cpu_work_ns.saturating_add(duration);
            if node.process_id == self.target_pid {
                self.target_cpu_work_ns = self.target_cpu_work_ns.saturating_add(duration);
            } else {
                self.dependency_cpu_work_ns = self.dependency_cpu_work_ns.saturating_add(duration);
            }
            self.last_closed_run.insert(node.thread_id, node_id);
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
            client_waited: waited,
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
            predecessor: None,
        })
    }

    fn note_client_block(&mut self, thread_id: u64) {
        if let Some(&root) = self.open_root_by_client.get(&thread_id) {
            self.roots[root].client_waited = true;
        }
    }

    fn choose_candidates(&mut self, left: Vec<Candidate>, right: Vec<Candidate>) -> Vec<Candidate> {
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
            for &root in by_root.keys() {
                self.roots[root].ambiguous = true;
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
        if !root.open || !root.client_waited {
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
            ambiguous: root.ambiguous,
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
                ambiguous: state.ambiguous,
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

    fn begin_wake_stack(&mut self, event: &Event, relevant: bool) -> Option<usize> {
        let site = relevant.then(|| {
            let site = self.wake_sites.len();
            self.wake_sites.push(WakeSite {
                thread_id: event.thread_id,
                process_id: self.process_id_for_thread(event.thread_id),
                wakee_thread_id: event.args[0],
                wakee_process_id: self.process_id_for_thread(event.args[0]),
                kernel_stack: Vec::new(),
                user_stack: Vec::new(),
            });
            site
        });
        self.stack_trigger_by_cpu.insert(
            event.cpu_id,
            StackTrigger {
                thread_id: event.thread_id,
                target: site.map_or(StackTarget::Ignore, StackTarget::Wake),
            },
        );
        site
    }

    fn handle_switch(&mut self, event: &Event) {
        let at_ns = event.timestamp_ns;
        let outgoing = event.thread_id;
        let incoming = event.args[1];
        if outgoing == incoming {
            if self.is_target(outgoing) {
                self.integrity.target_self_switches += 1;
            }
            self.stack_trigger_by_cpu.insert(
                event.cpu_id,
                StackTrigger {
                    thread_id: outgoing,
                    target: StackTarget::Ignore,
                },
            );
            return;
        }
        if event.event_id() == MACH_STKHANDOFF
            && (self.is_tracked(outgoing) || self.is_tracked(incoming))
        {
            self.integrity.target_stack_handoff_switches += 1;
        }
        self.note_client_resume(incoming, at_ns);

        let mut stack_target = StackTarget::Ignore;

        if self.is_tracked(outgoing) {
            if self.is_target(outgoing) {
                self.integrity.target_switches += 1;
            }
            let blocked = self.pending_block.remove(&outgoing);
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
                    self.nodes[previous].run_end = Some(if blocked {
                        RunEnd::Blocked
                    } else if event.args[0] & AST_PREEMPTION != 0 {
                        RunEnd::Preempted
                    } else if event.args[0] & AST_YIELD != 0 {
                        RunEnd::Yielded
                    } else {
                        RunEnd::RunnableOther
                    });
                    stack_target = StackTarget::Run(previous);
                }
            }
        }

        if self.is_tracked(incoming) {
            if let Some(&previous_run) = self.last_closed_run.get(&incoming) {
                self.nodes[previous_run].user_stack_expected = true;
            }
            let (previous, incoming_run, _) =
                self.transition(incoming, StateKind::Run, at_ns, Some(event.cpu_id), None);
            if let Some(previous) = previous
                && self.nodes[previous].kind != StateKind::Ready
            {
                self.integrity.implicit_ready_switches += 1;
            }
            let _ = incoming_run;
        }
        self.stack_trigger_by_cpu.insert(
            event.cpu_id,
            StackTrigger {
                thread_id: outgoing,
                target: stack_target,
            },
        );
        self.update_dormant_roots(at_ns);
    }

    fn handle_runnable(&mut self, event: &Event) {
        let at_ns = event.timestamp_ns;
        let wakee = event.args[0];
        if self.is_target(wakee) {
            self.target_runnable_events += 1;
            if event.args[2] == THREAD_TIMED_OUT {
                self.integrity.target_timer_expirations += 1;
            }
        }
        let normal_wake = event.args[2] == THREAD_AWAKENED;
        let wake_site = self.begin_wake_stack(
            event,
            normal_wake && (self.is_tracked(event.thread_id) || self.is_tracked(wakee)),
        );
        let waker_node = normal_wake
            .then(|| self.active_by_thread.get(&event.thread_id).copied())
            .flatten();
        let mut wake_candidates = waker_node
            .map(|node| self.candidates(node, at_ns))
            .unwrap_or_default();
        let return_candidates: Vec<_> = if self.is_target(event.thread_id) {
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
                return;
            }
        }

        let old = self.active_by_thread.get(&wakee).copied();
        if let Some(node) = old {
            match self.nodes[node].kind {
                StateKind::Ready => {
                    self.integrity.duplicate_runnable_events += 1;
                    return;
                }
                StateKind::Run => {
                    self.integrity.runnable_while_running += 1;
                    return;
                }
                StateKind::Wait => {}
            }
        }
        let mut continuation = old
            .map(|node| self.candidates(node, at_ns))
            .unwrap_or_default();
        let external_target_wake =
            normal_wake && self.is_target(wakee) && !self.is_target(event.thread_id);
        let next_request_from_same_client = external_target_wake
            && wake_candidates.is_empty()
            && continuation.iter().any(|candidate| {
                let root = &self.roots[candidate.root];
                root.client_thread_id == event.thread_id && root.target_dormant_since_ns.is_some()
            });
        if next_request_from_same_client {
            let previous_roots: Vec<_> = continuation
                .iter()
                .filter_map(|candidate| {
                    let root = &self.roots[candidate.root];
                    (root.client_thread_id == event.thread_id)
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
            .choose_candidates(continuation, wake_candidates)
            .into_iter()
            .map(Self::path_from)
            .collect();
        let inherited_roots = chosen.len();
        if start_client_root
            && let Some(path) = self.start_root(
                event.thread_id,
                at_ns,
                false,
                wake_site.expect("an external target wake has a stack site"),
            )
        {
            chosen.push(path);
        }
        if inherited_roots > 0 && chosen.len() > inherited_roots {
            for path in &chosen {
                self.roots[path.root].ambiguous = true;
            }
            self.integrity.root_merges += 1;
        }
        if !self.is_target(wakee) {
            if chosen.is_empty() || self.process_id_for_thread(wakee) <= 0 {
                return;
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
                self.nodes[previous].wake_reason = Some(event.wake_reason());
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
    }

    fn start_stack(&mut self, event: &Event, kind: StackKind) {
        let deferred = (kind == StackKind::User)
            .then(|| self.deferred_user_stacks.remove(&event.thread_id))
            .flatten();
        if deferred.as_ref().is_some_and(Vec::is_empty) {
            return;
        }
        let targets = deferred.unwrap_or_else(|| {
            self.stack_trigger_by_cpu
                .get(&event.cpu_id)
                .filter(|trigger| trigger.thread_id == event.thread_id)
                .map(|trigger| trigger.target)
                .or_else(|| {
                    (kind == StackKind::User)
                        .then(|| self.last_closed_run.get(&event.thread_id).copied())
                        .flatten()
                        .map(StackTarget::Run)
                })
                .into_iter()
                .collect()
        });
        if targets.is_empty() {
            if self.is_target(event.thread_id) {
                match kind {
                    StackKind::Kernel => self.integrity.orphan_kernel_headers += 1,
                    StackKind::User => self.integrity.orphan_user_headers += 1,
                }
            }
            return;
        }
        if matches!(targets.as_slice(), [StackTarget::Ignore]) {
            return;
        }
        if targets.iter().any(|target| matches!(target, StackTarget::Run(node) if self.nodes[*node].process_id == self.target_pid))
        {
            match kind {
                StackKind::Kernel => self.integrity.target_kernel_headers += 1,
                StackKind::User => self.integrity.target_user_headers += 1,
            }
        }
        let key = (event.cpu_id, kind);
        if self.pending_stacks.contains_key(&key) {
            self.integrity.replaced_stack_blocks += 1;
        }
        let remaining = usize::try_from(event.args[1]).unwrap_or(usize::MAX);
        if remaining == 0 {
            self.assign_stack(targets, kind, Vec::new());
        } else {
            self.pending_stacks.insert(
                key,
                PendingStack {
                    targets,
                    remaining,
                    frames: Vec::with_capacity(remaining.min(256)),
                },
            );
        }
    }

    fn add_stack_data(&mut self, event: &Event, kind: StackKind) {
        let key = (event.cpu_id, kind);
        let Some(mut pending) = self.pending_stacks.remove(&key) else {
            return;
        };
        let take = pending.remaining.min(event.args.len());
        for &address in &event.args[..take] {
            if address != 0 {
                pending.frames.push(address);
            }
        }
        pending.remaining -= take;
        if pending.remaining == 0 {
            self.assign_stack(pending.targets, kind, pending.frames);
        } else {
            self.pending_stacks.insert(key, pending);
        }
    }

    fn assign_stack(&mut self, targets: Vec<StackTarget>, kind: StackKind, frames: Vec<u64>) {
        let mut frames = frames;
        let count = targets.len();
        for (index, target) in targets.into_iter().enumerate() {
            let destination = match (target, kind) {
                (StackTarget::Run(node), StackKind::Kernel) => &mut self.nodes[node].kernel_stack,
                (StackTarget::Run(node), StackKind::User) => &mut self.nodes[node].user_stack,
                (StackTarget::Wake(site), StackKind::Kernel) => {
                    &mut self.wake_sites[site].kernel_stack
                }
                (StackTarget::Wake(site), StackKind::User) => &mut self.wake_sites[site].user_stack,
                (StackTarget::Ignore, _) => continue,
            };
            *destination = if index + 1 == count {
                std::mem::take(&mut frames)
            } else {
                frames.clone()
            };
        }
    }

    pub fn finalize(&mut self) {
        self.integrity.incomplete_stack_blocks += self.pending_stacks.len() as u64;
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
        self.roots.iter().filter(|root| root.ambiguous).count()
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
    fn event(&mut self, event: Event) -> Result<(), String> {
        self.last_timestamp_ns = self.last_timestamp_ns.max(event.timestamp_ns);
        let event_id = event.event_id();
        match event_id {
            TRACE_LOST_EVENTS => {
                self.integrity.loss_markers += 1;
                self.deferred_user_stacks.clear();
            }
            TRACE_RETROGRADE_EVENTS => self.integrity.retrograde_markers += 1,
            TRACE_PAST_EVENTS => self.integrity.past_event_markers += 1,
            PERF_STK_ERROR => self.integrity.stack_errors += 1,
            PERF_SAMPLE if event.finishes_kernel_user_sample() => {
                // User sampling runs before return to user space. Boundaries
                // sampled while that request is pending share its user context.
                let target = self
                    .stack_trigger_by_cpu
                    .get(&event.cpu_id)
                    .filter(|trigger| trigger.thread_id == event.thread_id)
                    .map_or(StackTarget::Ignore, |trigger| trigger.target);
                if event.pends_user_stack() {
                    self.deferred_user_stacks
                        .insert(event.thread_id, Vec::new());
                }
                if !matches!(target, StackTarget::Ignore)
                    && let Some(targets) = self.deferred_user_stacks.get_mut(&event.thread_id)
                    && targets.last() != Some(&target)
                {
                    targets.push(target);
                }
            }
            MACH_WAIT if self.is_tracked(event.thread_id) => {
                if self.is_target(event.thread_id) {
                    self.target_wait_events += 1;
                }
            }
            MACH_BLOCK => {
                self.note_client_block(event.thread_id);
                if self.is_tracked(event.thread_id) {
                    if self.is_target(event.thread_id) {
                        self.target_block_events += 1;
                    }
                    self.pending_block.insert(event.thread_id);
                }
            }
            MACH_MKRUNNABLE => self.handle_runnable(&event),
            PERF_STK_KHDR => self.start_stack(&event, StackKind::Kernel),
            PERF_STK_UHDR => self.start_stack(&event, StackKind::User),
            PERF_STK_KDATA => self.add_stack_data(&event, StackKind::Kernel),
            PERF_STK_UDATA => self.add_stack_data(&event, StackKind::User),
            _ if is_switch(event_id) => self.handle_switch(&event),
            _ => {}
        }
        Ok(())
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
    use crate::event::{
        DBG_FUNC_END, MACH_SCHED, PERF_STK_KDATA, PERF_STK_KHDR, PERF_STK_UDATA, PERF_STK_UHDR,
        SAMPLE_META_UPEND,
    };

    fn event(timestamp_ns: u64, thread_id: u64, debug_id: u32, arg1: u64) -> Event {
        Event {
            timestamp_ns,
            args: [arg1, 0, 0, 0],
            thread_id,
            debug_id,
            cpu_id: 0,
            process_id: if matches!(thread_id, 10 | 11) { 1 } else { 2 },
            process_name: String::new(),
            thread_name: String::new(),
        }
    }

    fn switch(timestamp_ns: u64, outgoing: u64, incoming: u64) -> Event {
        let mut event = event(timestamp_ns, outgoing, MACH_SCHED, 0);
        event.args[1] = incoming;
        event
    }

    fn switch_with_reason(timestamp_ns: u64, outgoing: u64, incoming: u64, reason: u64) -> Event {
        let mut event = switch(timestamp_ns, outgoing, incoming);
        event.args[0] = reason;
        event
    }

    #[test]
    fn attaches_context_switch_stacks_to_target_runs() {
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

        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(event(20, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(21, 10, 20)).unwrap();
        let mut header = event(22, 10, PERF_STK_KHDR, 0);
        header.args[1] = 2;
        graph.event(header).unwrap();
        let mut data = event(23, 10, PERF_STK_KDATA, 0xaaaa);
        data.args[1] = 0xbbbb;
        graph.event(data).unwrap();

        graph.event(event(30, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(switch(32, 20, 10)).unwrap();
        let mut header = event(33, 10, PERF_STK_UHDR, 0);
        header.args[1] = 2;
        graph.event(header).unwrap();
        let mut data = event(34, 10, PERF_STK_UDATA, 0x1111);
        data.args[1] = 0x2222;
        graph.event(data).unwrap();
        graph.event(event(40, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(41, 10, 20)).unwrap();
        let mut header = event(42, 10, PERF_STK_KHDR, 0);
        header.args[1] = 1;
        graph.event(header).unwrap();
        graph.event(event(43, 10, PERF_STK_KDATA, 0xcccc)).unwrap();
        graph.finalize();

        let runs: Vec<_> = graph.complete_nodes(StateKind::Run).collect();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].kernel_stack, [0xaaaa, 0xbbbb]);
        assert_eq!(runs[0].user_stack, [0x1111, 0x2222]);
        assert_eq!(runs[1].kernel_stack, [0xcccc]);
        assert!(runs[1].user_stack.is_empty());
        assert_eq!(graph.client_roots, 2);
        assert!(graph.round_trips.is_empty());
        assert_eq!(graph.total_cpu_work_ns(), 18);
        assert_eq!(graph.integrity.stack_errors, 0);
    }

    #[test]
    fn attaches_wake_stack_to_the_wake_instead_of_the_previous_run() {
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
        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        let mut header = event(11, 20, PERF_STK_UHDR, 0);
        header.args[1] = 2;
        graph.event(header).unwrap();
        let mut data = event(12, 20, PERF_STK_UDATA, 0xaaaa);
        data.args[1] = 0xbbbb;
        graph.event(data).unwrap();

        assert_eq!(graph.wake_sites.len(), 1);
        assert_eq!(graph.wake_sites[0].user_stack, [0xaaaa, 0xbbbb]);
        assert!(graph.nodes[0].user_stack.is_empty());
    }

    #[test]
    fn deferred_user_stacks_cover_coalesced_requests_in_both_passes() {
        // Sampled boundaries before return to user space share one user context.
        // Migration and an unsampled wake must not steal that pending sample.
        for wake_requested in [false, true] {
            for resume_cpu in [0, 1] {
                let threads = HashMap::from([(
                    10,
                    ThreadInfo {
                        process_id: 1,
                        process_name: "target".into(),
                    },
                )]);
                let mut graph = GraphBuilder::new(1, "target".into(), &threads);
                let mut inventory = crate::inventory::Inventory::default();
                let sample_end = |time, requested| {
                    let mut e = event(time, 10, PERF_SAMPLE | DBG_FUNC_END, 0xc);
                    e.args[1] = if requested { SAMPLE_META_UPEND } else { 0 };
                    e
                };
                let header = |time| {
                    let mut e = event(time, 10, PERF_STK_UHDR, 0);
                    e.args[1] = 1;
                    e
                };
                for e in [
                    switch(1, 20, 10),
                    event(3, 10, MACH_MKRUNNABLE, 30),
                    sample_end(4, wake_requested),
                    event(5, 10, MACH_BLOCK, 0),
                    switch(6, 10, 20),
                    sample_end(7, !wake_requested),
                ]
                .into_iter()
                .chain(
                    [
                        switch(10, 20, 10),
                        event(11, 10, MACH_BLOCK, 0),
                        switch(12, 10, 20),
                        sample_end(13, false),
                        switch(16, 20, 10),
                        event(17, 10, MACH_MKRUNNABLE, 30),
                        sample_end(18, false),
                        event(19, 10, MACH_MKRUNNABLE, 30),
                        header(20),
                        event(21, 10, PERF_STK_UDATA, 0xaaaa),
                        event(22, 10, MACH_MKRUNNABLE, 30),
                        sample_end(23, true),
                        header(24),
                        event(25, 10, PERF_STK_UDATA, 0xbbbb),
                    ]
                    .into_iter()
                    .map(|mut e| {
                        e.cpu_id = resume_cpu;
                        e
                    }),
                ) {
                    inventory.event(e.clone()).unwrap();
                    graph.event(e).unwrap();
                }
                let runs: Vec<_> = graph.complete_nodes(StateKind::Run).collect();
                assert_eq!(runs.len(), 2);
                assert!(runs.iter().all(|run| run.user_stack == [0xaaaa]));
                assert!(
                    inventory
                        .run_slices
                        .iter()
                        .filter(|slice| slice.thread_id == 10)
                        .all(|slice| slice.user_stack == [0xaaaa])
                );
                assert_eq!(
                    graph.wake_sites[0].user_stack,
                    if wake_requested { vec![0xaaaa] } else { vec![] }
                );
                assert_eq!(graph.wake_sites[1].user_stack, [0xaaaa]);
                assert!(graph.wake_sites[2].user_stack.is_empty());
                assert_eq!(graph.wake_sites[3].user_stack, [0xbbbb]);
                assert!(graph.deferred_user_stacks.is_empty());
                assert_eq!(runs[0].duration_ns(), Some(5));
                assert_eq!(runs[1].duration_ns(), Some(2));
                assert_eq!(
                    inventory.run_slices[0].end_ns - inventory.run_slices[0].start_ns,
                    5
                );
            }
        }
    }

    #[test]
    fn wait_end_retains_recorded_reason_without_inventing_wake_edges() {
        for result in [None, Some(0), Some(1), Some(2), Some(3), Some(99)] {
            let threads = HashMap::from([(
                10,
                ThreadInfo {
                    process_id: 1,
                    process_name: "target".into(),
                },
            )]);
            let mut graph = GraphBuilder::new(1, "target".into(), &threads);
            graph.event(switch(1, 20, 10)).unwrap();
            graph.event(event(4, 10, MACH_BLOCK, 0)).unwrap();
            graph.event(switch(5, 10, 20)).unwrap();
            let expected = result.map(|result| {
                let mut wake = event(10, 20, MACH_MKRUNNABLE, 10);
                wake.args[2] = result;
                let reason = wake.wake_reason();
                graph.event(wake).unwrap();
                reason
            });
            graph.event(switch(10, 20, 10)).unwrap();
            let wait = graph.complete_nodes(StateKind::Wait).next().unwrap();
            assert_eq!(wait.wake_reason, expected);
            assert_eq!(wait.duration_ns(), Some(5));
            if result != Some(THREAD_AWAKENED) {
                assert!(graph.wake_sites.is_empty());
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
        let mut handoff = event(10, 20, MACH_STKHANDOFF, 0);
        handoff.args[1] = 10;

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
        let mut timeout = event(10, 20, MACH_MKRUNNABLE, 10);
        timeout.args[2] = THREAD_TIMED_OUT;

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
            .event(switch_with_reason(10, 10, 20, AST_PREEMPTION))
            .unwrap();
        graph.event(switch(20, 20, 10)).unwrap();
        graph.event(event(25, 10, MACH_BLOCK, 0)).unwrap();
        graph
            .event(switch_with_reason(30, 10, 20, AST_PREEMPTION))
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

        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(11, 20, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(event(15, 10, MACH_MKRUNNABLE, 30)).unwrap();
        graph.event(event(20, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(21, 10, 30)).unwrap();
        graph.event(event(25, 30, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(26, 30, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(27, 30, 10)).unwrap();
        graph.event(event(30, 10, MACH_MKRUNNABLE, 40)).unwrap();
        graph.event(event(35, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(36, 10, 40)).unwrap();
        graph.event(event(40, 40, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(41, 40, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(42, 40, 10)).unwrap();
        graph.event(event(45, 10, MACH_MKRUNNABLE, 30)).unwrap();
        graph.event(event(50, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(51, 10, 30)).unwrap();
        graph.event(event(55, 30, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(56, 30, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(57, 30, 10)).unwrap();
        graph.event(event(60, 10, MACH_MKRUNNABLE, 20)).unwrap();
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

        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(event(15, 10, MACH_MKRUNNABLE, 30)).unwrap();
        graph.event(event(20, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(21, 10, 30)).unwrap();
        graph.event(event(50, 30, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(51, 30, 20)).unwrap();
        graph.event(event(60, 20, MACH_MKRUNNABLE, 10)).unwrap();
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

        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(event(15, 10, MACH_MKRUNNABLE, 30)).unwrap();
        graph.event(event(20, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(21, 10, 30)).unwrap();
        graph.event(event(30, 30, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(31, 30, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(32, 30, 10)).unwrap();
        graph.event(event(40, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(41, 10, 20)).unwrap();
        graph.event(event(60, 20, MACH_MKRUNNABLE, 10)).unwrap();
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

        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(event(20, 10, MACH_BLOCK, 0)).unwrap();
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

        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(11, 20, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(event(13, 21, MACH_MKRUNNABLE, 11)).unwrap();
        graph.event(event(14, 21, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(15, 21, 11)).unwrap();
        graph.event(event(16, 11, MACH_MKRUNNABLE, 12)).unwrap();
        graph.event(event(17, 11, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(18, 11, 12)).unwrap();
        graph.event(event(19, 10, MACH_MKRUNNABLE, 11)).unwrap();

        assert_eq!(graph.client_roots, 2);
        assert_eq!(graph.ambiguous_root_count(), 2);
        assert_eq!(graph.integrity.root_merges, 1);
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

        graph.event(event(10, 20, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(11, 20, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(12, 20, 10)).unwrap();
        graph.event(event(15, 10, MACH_MKRUNNABLE, 12)).unwrap();
        graph.event(event(16, 10, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(17, 10, 12)).unwrap();
        graph.event(event(18, 12, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(19, 12, 21)).unwrap();

        graph.event(event(20, 21, MACH_MKRUNNABLE, 11)).unwrap();
        graph.event(event(21, 21, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(22, 21, 11)).unwrap();
        graph.event(event(25, 11, MACH_MKRUNNABLE, 12)).unwrap();
        graph.event(event(26, 11, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(27, 11, 12)).unwrap();
        graph.event(event(30, 12, MACH_MKRUNNABLE, 10)).unwrap();
        graph.event(event(31, 12, MACH_BLOCK, 0)).unwrap();
        graph.event(switch(32, 12, 10)).unwrap();
        graph.event(event(35, 10, MACH_MKRUNNABLE, 20)).unwrap();
        graph.event(event(36, 10, MACH_MKRUNNABLE, 21)).unwrap();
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
}
