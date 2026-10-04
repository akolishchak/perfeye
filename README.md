# perfscan

`perfscan` explains latency involving one process from recorded scheduler activity. It reconstructs when threads executed, waited for a CPU, or were blocked; follows work handed between threads and processes; and finds the sequence of work that determined how long an activation took.

The process being investigated is called the **target**.

An external thread whose wake starts new target work is called a **client**. The work followed from one such activation to its completion is an **episode**.

## Use as a library

The `perfscan` package also provides a library. `Trace::open` reads a recording once; `Trace::analyze_target` can then analyze a chosen PID without reparsing it. `AnalysisSummary` provides the per-process overview. The `findings` module returns grouped latency contributions, CPU measurements, and raw stack evidence. Automatic target selection and terminal reporting belong to the binary.

```rust,no_run
use perfscan::{Trace, findings::{latency_findings, cpu_findings, SchedulingIndex}};
use std::path::Path;

let trace = Trace::open(Path::new("trace.data"), 0)?;
let target = trace.analyze_target(1234)?;
assert_eq!(target.summary.process.process_id, 1234);
let mut latency = latency_findings(&target.graph);
let cpu = cpu_findings(&target.graph); // All target threads, without CLI display limits.

// Inspect READY evidence only for the segments your application needs.
let scheduling = SchedulingIndex::new(trace.inventory());
for group in &mut latency.patterns {
    for segment in &mut group.visits {
        if segment.times.ready_ns > 0 {
            scheduling.analyze_segment(trace.inventory(), segment);
        }
    }
}
# Ok::<(), String>(())
```

`LatencyCollector` merges completed calls from several target graphs, counts each recorded call once, and ranks groups by total time. `latency_finding_details` returns a group's contributing segments and the same p95 route used in its summary. `thread_cpu_usage` provides per-thread CPU, burst statistics, direct displacement and observed wake triggers from the inventory. Durations are nanoseconds; graph node and wake indices belong to the supplied graph. Thread IDs identify recorded thread lifetimes; use `Inventory::native_thread_id` for display.

Analysis and grouping never load symbols. After choosing the stack addresses to show, call `trace.prepared_trace().symbolicate` with `reader::SymbolRequest` values. Symbol resolution is an explicit library operation; formatting, colors, frame limits and truncation remain in the CLI. Library calls do not print; symbol-resolution diagnostics can be delivered to a caller-provided callback.

For custom processing, `event`, `reader`, `inventory`, and `graph` expose lower-level normalized events and analysis structures. Platform-specific decoders remain internal.

## Build and run

```sh
cargo build --release

# List processes found in a trace.
cargo run --release --bin perfscan -- processes TRACE

# Analyze one process by PID.
cargo run --release --bin perfscan -- analyze TRACE --pid 1234

# Analyze every process whose name is an exact or partial match.
cargo run --release --bin perfscan -- analyze TRACE --process application

# Combine selectors. Repeating a name or PID adds its matches.
cargo run --release --bin perfscan -- analyze TRACE \
  --process firefox --process chrome --pid 1234

# Find and rank target processes automatically.
cargo run --release --bin perfscan -- analyze TRACE

# Start at a known request boundary after initialization (seconds into TRACE).
cargo run --release --bin perfscan -- analyze TRACE --pid 1234 --from 0.5

```

Windows `.etl` recordings can be read on Linux, Windows, and macOS. Other trace formats use the reader available for the build platform. An exact process name selects every process with that name. If there is no exact match, a case-insensitive substring match is used. Repeated `--process` and `--pid` options are combined and duplicate PIDs are removed.

Without a selector, `perfscan` considers processes that received a causal wake from another positive-PID process and subsequently ran, plus the leading measured CPU consumers. The CPU candidates do not need an external wake or a captured user stack. Duplicate PIDs are removed before analysis.

Automatic and multi-target analyses start with separate compact `LATENCY` and `CPU USAGE` summaries; single-target analysis keeps its existing detailed report. The latency summary includes completed scheduler-linked caller-to-target-to-caller wake-return paths, grouped by thread route and ranked by total observed path time. A bidirectional event loop can make the gap before the next request look like a reverse round trip, so these are candidates rather than proven application requests. Each path shows total time, count, median, p95, and worst; `CPU`, `READY`, and `WAIT` are measured on the same p95 occurrence. The largest state time is highlighted, and a largest-segment location appears only when one is available. A dominant wait ended by a timer or interrupt-context wake is marked as having no identified waking thread; this does not determine whether the wait was deliberate request work or unrelated idle time. The CPU summary ranks processes by measured CPU, shows their leading threads and CPU-work bursts between blocks, and identifies a repeated sampled location or observed wake trigger when supported. A sampled location does not attribute the thread's full CPU time to that function.

Fallback paths remain in the detailed reports, but their unconfirmed `WAIT` and `READY` time does not enter the latency overview. CPU spent on fallback work still appears in the CPU overview. The summaries do not combine CPU and latency into a single priority score; a long path is not, by itself, proof of user-visible slowdown. Explicit PID or name selection retains elapsed-latency ranking for detailed round trips and fallbacks.

Automatic ranking cannot determine which same-name process is the application's intended main process. A caller, worker, or service can therefore rank above the process a person would have chosen. Use `--pid` when that application-level identity matters.

`--targets N` defaults to three. In automatic mode, it retains up to N leading CPU processes and N processes with the greatest impact from one completed thread route. The latency summary shows the leading route for each process, using the same ranking as detailed-target selection. It then prints at most N detailed reports, alternating leaders from the independent CPU and latency rankings. Summary entries marked `[detail #]` identify the report number below; unmarked entries are summary-only. With explicit selectors, it retains N processes by detailed latency. `--jobs N` controls concurrent process analyses and defaults to at most four workers. A single selected PID is analyzed directly without creating a worker pool. `--top N` controls how many performance candidates and CPU threads appear inside each process report.

Linux builds read `perf.data` recordings. See [Linux capture](docs/linux.md) for requirements, recording commands, and the event-to-state mapping.

The [Windows reader and capture instructions](docs/windows.md) describe the experimental ETL support and its current validation limits.

`--from` selects an explicit analysis start time. CPU totals and idle intervals are clipped to that window; full-file metadata and integrity checks are retained. Choose a boundary before the activity you want to follow: starting in the middle of a dependency can make its return look like a new activation. This option controls the analysis window; it does not automatically recognize initialization or application requests.

Terminal reports use green for CPU, yellow for READY, magenta for WAIT, and cyan for thread transitions. Set `NO_COLOR=1` to disable colors. Redirected output and saved lab reports stay plain text; `CLICOLOR_FORCE=1` enables colors through a pipe. The Windows launcher keeps its saved report plain and colorizes the copy displayed in PowerShell.

## Scheduler information used by perfscan

A scheduler decides which runnable thread owns each CPU. A thread can therefore spend time in three fundamentally different ways:

- executing on a CPU;
- able to execute but waiting for a CPU;
- blocked until some event makes it runnable.

A **scheduler switch**, also called a context switch, ends one thread's ownership of a CPU and begins another thread's ownership. A context-switch stack is a stack captured at that boundary for the thread that stopped running.

To reconstruct those periods, a platform reader converts its native trace records into these normalized events:

| Event | Information required |
| --- | --- |
| Thread metadata | Thread ID, process ID, process name, and an optional thread name. |
| Scheduler switch | Timestamp, CPU, outgoing thread, incoming thread, and why the outgoing thread stopped running. |
| Block | Optional advance notice that a thread will block. A switch can report the blocked state directly. |
| Runnable | The thread made runnable, the recorded reason (such as a wake or timeout), and the waking thread for an ordinary wake. |
| Context-switch stack | Stack frames captured when a thread stopped running. |
| Wake stack | Stack frames captured from the waker when it made another thread runnable. |
| CPU idle | Timestamp and CPU entering or leaving idle. |
| Integrity marker | Loss, ordering, or stack-capture failure reported by the trace source. |
| Process exit | Optional confirmation that a process has finished, after its last running thread stops. |

The thread that causes a runnable event is the **waker**. The thread made runnable is the **wakee**. Timer expiry and similar events may have a wakee without a meaningful waker.

All graph and latency algorithms operate on these normalized meanings. Native records are decoded incrementally and passed directly to each analysis pass. Event identifiers and file layouts remain inside the reader.

## Analysis passes

The reader first prepares a reusable representation of the recorded events. Later process analyses share this data read-only when the trace reader supports it.

### First pass: inventory

The first pass examines the complete scheduler stream. It builds the thread-to-process map, measures CPU work by thread and process, records the trace time range, and checks global event continuity.

CPU work is reconstructed independently on each CPU. A switch closes the running interval of the outgoing thread and starts one for the incoming thread. If the recorded outgoing thread differs from the thread expected to be running on that CPU, the pass records a continuity mismatch. A switch at the beginning of the trace has no known start time, so that initial interval is treated as incomplete.

A self-switch names the same outgoing and incoming thread. It leaves the existing running interval open because the thread never lost the CPU.

When a trace source provides a separate confirmation of the thread dispatched to a CPU, the first pass checks that it agrees with the incoming thread named by the switch.

The inventory supplies process selection, the complete target thread set, resource totals, and integrity information to later passes. It also records qualifying cross-process wakes for automatic target selection. The filter keeps a process when another positive-PID process made one of its threads runnable during the selected time window, that thread later ran, and the capture contains user-stack evidence for the process.

### Second pass: graph construction

Each selected process gets its own graph pass over the prepared events. One process uses a direct pass. Several processes are analyzed concurrently with a bounded worker pool; each worker owns its graph while sharing the immutable prepared trace and inventory. Only the highest-ranked graphs are retained for detailed stack symbolication and reporting.

The graph pass begins with the target's threads. External threads are added when work carrying a client activation reaches them through a wake.

The graph stores every reconstructable target state and the external states reached while following target activity. The initiating client is also recorded even when its own scheduler states are outside the graph.

## Graph model: from scheduler events to causal latency

The graph connects work that had to occur in a particular order. One state depends on an earlier state when it is the same thread continuing, or when the earlier thread woke the later thread. This ordering is called **causality** here. It describes prerequisites visible to the scheduler; application request identity is a separate kind of information.

The graph contains three kinds of information:

1. **State nodes** describe what one thread was doing during a time interval.
2. **Edges** connect consecutive work on one thread or a wake between threads.
3. **Client roots** label work originating from an external activation of the target.

A client root stores the initiating process, initiating thread, and activation timestamp. Nodes reached from that activation carry the root forward. Several roots can be active at once, and one node can carry more than one root.

### State nodes

Each node represents one uninterrupted state of one thread. It records the thread ID, process ID, process name, start and end timestamps, and the CPU number for running states. A reader can also provide an optional thread name for reports.

| State | Meaning | Starts when | Ends when | Duration measures |
| --- | --- | --- | --- | --- |
| `RUN` | The thread owns a CPU. | The scheduler switches it in. | The scheduler switches it out. | CPU execution. |
| `READY` | The thread can execute and is waiting for a CPU. | A wake makes it runnable, or it is switched out while remaining runnable. | The scheduler switches it in. | Scheduling and CPU-availability delay. |
| `WAIT` | The thread is blocked and cannot execute. | A block is followed by switch-out. | It is made runnable or switched in directly. | Blocked time. |

For example:

```text
READY [0 us, 12 us)  ->  RUN [12 us, 92 us)  ->  WAIT [92 us, ...)
       12 us                    80 us
```

Intervals are half-open: a state ending at timestamp `t` and the next state starting at `t` do not overlap. A node with only one known boundary lies partly outside the trace and is marked incomplete instead of receiving an invented duration.

### State transitions

Events are processed in timestamp order:

| Normalized observation | State change and graph operation |
| --- | --- |
| Block followed by switch-out | Close the outgoing `RUN` and open `WAIT` for the same thread. |
| Switch-out with no preceding block | Close the outgoing `RUN` and open `READY`; the thread remained runnable. |
| Switch-in | Close the incoming thread's previous state and open `RUN` on the event's CPU. |
| Ordinary wake | Change the wakee from `WAIT` to `READY` and add a wake edge from the current state of the waker. |
| Timer or interruption makes a thread runnable | Change the wakee from `WAIT` to `READY` with no wake edge. The currently executing thread is not used as the cause. |
| Switch-in with no preceding runnable event | Change the incoming thread directly from its previous state to `RUN`. Timing is preserved, while the wake source remains unknown. |
| Direct scheduler handoff | Apply the ordinary outgoing and incoming switch transitions. A handoff is a scheduling mechanism, so it supplies no wake edge between those threads. |
| Context-switch stack | Attach the available user and kernel frames to the `RUN` node that just ended. |
| Wake stack | Attach the available user and kernel frames to the corresponding wake edge. |

A completed `RUN` is also labeled by how it ended: blocking, involuntary preemption, voluntary yield, or another runnable switch-out. An **involuntary preemption** means the scheduler removed the thread from its CPU while the thread remained runnable. These labels determine how the switch-out stack can be interpreted later.

A wake for a thread already in `READY`, or for a thread still in `RUN`, is counted as an anomalous or duplicate event and does not create another state transition.

### Edges

The graph has two edge types:

- A **continuation edge** joins consecutive states of the same thread, such as `READY → RUN` or `RUN → WAIT`.
- A **wake edge** joins the waker's current state to the wakee's new `READY` state. The two threads can belong to different processes.

A wake edge stores the wake timestamp and the waker's captured stack. The timestamp can fall in the middle of the waker's `RUN` interval because the waker may continue executing after making another thread runnable.

### Which external work enters the graph

An ordinary wake from an external thread to the target can start a client root. Once a state carries an open root, an ordinary wake from that state transfers the root to the wakee. A previously unseen external thread enters the graph at that point. Its later wakes can extend the same root to more threads or return it to the target.

Reachability controls which external states are tracked. Critical-path calculation, described below, separately determines which of those states contributed to completion latency.

The initiating client defines the boundary of its request. Its process ID, thread ID, and wake time come from the activation event. Block events are observed for all threads, allowing the root to remember whether that client later blocked. A wake back to this client can complete the request, but cannot carry the same root into the client's subsequent work. If the client is already runnable when the reply arrives, the scheduler may record no reply wake; target quiescence supplies the fallback boundary when a later request confirms it.

### Concrete client round trip

In this example, client thread C activates target thread T1. T1 wakes service thread S1 while T1 is running. S1 later wakes T1, and T1 completes the episode by waking the same client thread.

```mermaid
flowchart LR
    R["client root: C wakes target @ 0 ms"] -. "starts" .-> A["target/T1 READY<br/>0-1 ms"]
    A --> B["target/T1 RUN<br/>1-4 ms"]
    B --> C["target/T1 WAIT<br/>4-7 ms"]
    C --> F["target/T1 READY<br/>7-8 ms"]
    F --> G["target/T1 RUN<br/>8-9 ms"]

    D["service/S1 READY<br/>3-4 ms"] --> E["service/S1 RUN<br/>4-8 ms"]
    E --> I["service/S1 WAIT<br/>from 8 ms"]

    B -. "wake S1 @ 3 ms" .-> D
    E -. "wake T1 @ 7 ms" .-> F
    G -. "wake client C @ 9 ms" .-> Z["round-trip completion"]
```

Solid arrows are continuations of one thread. Dashed arrows are wakes or episode boundaries. The client is root and completion metadata in this graph; target and reached service activity are state nodes.

### Client roots and completion

A new root is created when an external thread wakes the target and the target activation has no open root to continue. The client identity must resolve to an ordinary process outside the target; activations with missing or system-process identity are counted as unattributed. The root is identified by:

```text
initiating process ID + initiating thread ID + activation timestamp
```

The target does not need to be idle as a process. Independent roots can begin on different target threads.

#### Exact return to the client

A root completes as a confident round trip when:

1. the initiating client thread is observed blocking after the activation and has not resumed since that block;
2. a target thread carrying that root later makes the exact same client thread runnable through an ordinary wake.

The activation-to-response-wake interval is retained as response latency. If the client is subsequently scheduled, the activation-to-client-`RUN` interval is retained as resume latency.

A target wake of the client without a current observed client block is counted as an unconfirmed return. Resuming clears that waiting state; a later block establishes it again. The root stays open for an unconfirmed return because the required request/response sequence was not established.

A reader can also identify a notification for a different condition than the recipient was waiting for. Such a wake makes the thread runnable so it can check its condition again. The graph keeps that scheduling transition and wake edge, but the notification cannot start a client root or complete a round trip. This distinction requires evidence about both the wait and the notification.

#### Dormant roots and fallback completion

One-way notifications may finish without waking the initiating client. To handle them, every root counts its target states currently in `RUN` or `READY`.

When that count becomes zero, the root becomes **dormant**. Dormancy means the target has reached a possible stopping point. The root records the timestamp and the longest path that has returned to the target by then, and remains open.

External states keep carrying the dormant root. If one later wakes the target, the same episode resumes: the previous stopping point is cleared, target work continues, and a later dormant point can replace it. Continued execution in an external branch leaves the target stopping point unchanged until that branch wakes the target.

When the same client thread later starts a new independent activation, the new activation confirms the preceding dormant point as a **fallback completion**. The earlier episode ends at its latest target-dormancy timestamp, and the new activation starts a new root.

Recorded target-process exit also confirms a final fallback completion. The boundary is the last observed target contribution, so an external branch cannot extend it through later cleanup. A wake issued by a thread already exiting can release a join and continue an existing path, but cannot initiate a new client request.

A dormant root still open at the end of the trace, without either confirmation, is **censored**: the available events do not establish whether more work would have returned later, so no fallback latency is assigned. Ending a recording and observing process exit are different events.

#### Conflicts and merged roots

Each state retains a separate path for every root that reaches it. When different roots meet on one state, their histories through that state become **ambiguous**: the scheduler cannot identify which request owns the shared work. This uncertainty follows those histories forward. At completion, the graph checks the history selected to explain its timing and excludes the result if that history contains a conflict. An independent return can still be measured when the conflict occurred only on a side branch. Later exact returns can still close their matching roots.

An external dependency can also return to a message loop and be awakened for unrelated work. When an ordinary wake resumes such a dependency but its waker does not carry the same root, the scheduler does not prove that the resumed work still belongs to the original episode. That continuation is retained as possible history but marked ambiguous. If it later returns to the target, it is excluded from confident latency results. A timer, interrupt, condition recheck, or thread exit does not create this conflict: it resumes the wait already being measured without claiming that another application request owns it.

If an untracked external thread wakes a target `WAIT` already carrying a root, the existing root continues through the target. The waker has no state node to attach as a predecessor, so its contribution and relationship to the application request remain unknown.

If the same client starts a new root while its earlier root is still active and has no dormant boundary, the earlier root is closed as abandoned and ambiguous. The overlapping activity provides no supported completion point for it.

### Timestamp-aware critical path

The **critical path** is the longest ordered chain of scheduler states from a client activation to its exact return or fallback completion. It represents the sequence whose timing determined completion.

For every root carried by a node, the node stores:

- accumulated duration before entering the node;
- the preceding node on the longest path for that root;
- the exact timestamp through which that preceding node contributes.

At a continuation, the prior state contributes through the transition timestamp. At a wake, the new `READY` state has two possible histories for each root:

1. the wakee's previous `WAIT` history;
2. the waker's history through the exact wake timestamp.

The longer history becomes the predecessor for that root. One best predecessor is retained independently for every root, so a longer path from another root never displaces it.

Exact wake time is essential. In the example, T1 wakes S1 at 3 ms and keeps running until 4 ms. A path following the wake contains T1's `RUN` only through 3 ms. Adding the complete `RUN [1,4)` would place overlapping work in sequence and overstate latency.

The same rule handles parallel branches. If two branches run concurrently for 8 ms and 7 ms before joining, their join selects the longer prerequisite history rather than adding 15 ms of serial work.

Completion stores the final path record. Following its predecessor links backward reconstructs the critical path, including partial nodes cut at wake timestamps. Its segments are then divided by scheduler state:

- `RUN` is CPU execution;
- `READY` is scheduling or CPU-availability delay;
- `WAIT` is blocked time.

Resource accounting remains separate from episode attribution. Target CPU work and reached-external CPU work sum every complete `RUN` node once. Critical paths use only the portions assigned to individual episodes. When several roots share a node, CPU work over the complete recording is not arbitrarily divided between them. State totals summed across threads can exceed the trace window because threads can overlap; this is especially common for `WAIT`.

For a set of confident completed episodes, overlapping critical-path time ranges are merged into a **critical union**. This is the distinct wall-clock time covered by at least one critical path. The ordinary sum of episode durations counts each episode separately and can therefore be larger.

### Grouping repeated critical paths

Each confident completed episode produces one full critical path. Grouping compares these paths across episodes; it does not group subpaths within one episode.

A path signature describes the stable code boundaries along the causal path. It begins with the client's activation of the target, follows every blocking and waking operation on the critical path, and ends at either the round-trip completion wake or the fallback stopping point.

Every boundary contributes:

- the kind of operation: activation, block, wake, or completion;
- the process performing the operation and, for a wake, the receiving process;
- a fingerprint of the complete captured stack.

The initiating client process and the completion mode are also part of the signature. Two episodes enter the same group only when this complete ordered signature matches. Different blocking code, different handoff code, or a different dependency process creates a different group even if the scheduler-state sequence happens to be identical.

Thread IDs and thread names are execution instances rather than code identity, so they do not enter the signature. Equivalent work can therefore group across workers in a thread pool. Perfscan retains the concrete thread route of every occurrence. It reports the most frequent route, its frequency when alternatives exist, and the process, thread ID, and available name for each participant. The route is assembled directly from the recorded waker and wakee of each boundary; blocking boundaries identify the thread that blocked.

The diagnosis follows this route and places each thread's latency contribution beside its work. A **visit** is one continuous phase on a thread along the critical path. It ends when the path moves to another thread or when the thread blocks. The wait belongs to the visit that blocked; resuming starts a new visit, even on the same thread. A preemption does not end a visit because the thread remains runnable. The waker responsible for ending a measured wait is retained with that visit's blocking-stack evidence.

Visits align across occurrences by their position in the ordered boundary sequence used for grouping. This allows equivalent work to aggregate across different pool workers. Thread IDs illustrate the most common route; when other routes occur, the report states that the averages cover the whole group. Evidence from another worker identifies that worker explicitly. An incoming waker with no recorded preceding connection is identified separately. Round-trip completion and the fallback stopping point are labeled.

Every visit retains its position, timing, and stack evidence. For a path longer than 32 visits, the terminal report may replace consecutive small visits with an explicit gap that reports their count and combined time. It never moves that time into a displayed visit. The first visit, final visit, and every visit contributing at least 20% of the group's latency remain visible.

Grouping uses the captured addresses directly. A boundary signature contains the complete ordered stack, its user-or-kernel kind, and the process that executed it. Symbols do not affect group identity. Two boundaries therefore match only when the same process has the same captured stack; stacks from different processes never merge, even when their addresses happen to be equal.

Each boundary uses its user stack when one was captured and otherwise uses its kernel stack. The stack kind is part of the signature. If neither stack is available, the episode is counted as unclassified and is not combined with other incomplete episodes.

The signature retains the order of these operations. Involuntary preemptions do not enter it because their number and location depend on scheduler timing. Their stacks remain code evidence inside the resulting group, and their `READY` intervals remain part of its latency. A preemption stack is a point observation; it does not assign the preceding `RUN` duration to that function.

### Automated latency diagnosis

For every path group, the analysis accumulates:

- occurrence count;
- summed critical duration;
- p95 duration, meaning 95% of occurrences are no slower than this value;
- maximum duration;
- total `RUN`, `READY`, and `WAIT` contribution;
- concrete contributors within each state category.

Confident round trips and confident fallback completions enter one ranking. Selection reserves places for three different questions:

1. Which group accounts for the most total critical time?
2. Which group has the worst p95?
3. Which group contains the worst single occurrence?

Duplicate selections are removed, and unused places are filled by total critical time. At most three groups are selected by default; a different `--top` value changes that limit.

In automatic mode, the same selection structure uses full critical duration for round trips and `RUN` time only for fallbacks. A fallback with no CPU contribution is omitted from automatic candidates. The displayed path still retains its complete CPU, READY, and WAIT measurements. Explicit target analysis uses the elapsed-latency ranking described above.

Each critical-path segment contributes once to its visit's CPU, scheduling, or wait time. A segment ending at a wake remains clipped at that timestamp. Visit times sum to the group's critical duration; dividing each by the group's occurrence count produces the average contribution shown beside each step. Percentages use the whole path's latency as their denominator. Display rounding can produce a small difference between the sum of printed values and the printed average.

Stack and scheduling evidence appears directly beneath the visits responsible for most of the latency. The target is always shown. The largest visit and every visit contributing at least 20% of the group's latency are expanded with evidence. Within an expanded visit, the largest state contribution and other states contributing at least 20% of that visit are examined. Their contributors are aggregated as follows:

| State | Contributor identity | Evidence retained |
| --- | --- | --- |
| `RUN` | Process and exact thread | Combined CPU time and the strongest observed preemption stack for that thread. |
| `READY` | Exact delayed thread, with its owning process | Combined scheduling delay, direct replacement threads, periods when every observed CPU was busy, and the threads running in those periods. |
| `WAIT` | Process and blocking-stack signature at one ordered visit | Combined wait time across matching episodes, representative blocked thread, blocking stack, and later waker. |

The largest contributor is always retained. Up to two more are retained when each accounts for at least 20% of its state category.

This ranking compares observations inside the trace. It uses no latency requirement or historical baseline. Expanded evidence identifies large measured contributions; it does not establish that an episode violates a latency requirement.

## Stack attachment and interpretation

Perfscan uses stacks triggered by context switches and wakes rather than periodic samples. A context-switch stack is paired with the outgoing `RUN` that just ended. A wake stack is paired with the runnable event emitted by the waker. Immediate stacks are paired using the triggering event's CPU and thread identity.

A trace source can defer user-stack collection until the thread is about to return to application code. Several sampled switches and wakes inside that kernel execution can share the same pending user sample. Perfscan retains those sampling requests per thread, across CPU migration, and attaches the returned user stack to their boundaries. Each boundary keeps its separately captured kernel stack. An intervening event without a sampling request does not acquire the pending stack. Captures without request markers retain pairing based on the current trigger or the thread's last completed `RUN`.

Captured stacks can contain application-level **user frames** and operating-system **kernel frames**. User frames identify application code. Kernel frames identify the operating-system path executing for that thread and remain valid boundary evidence when no user stack is available. CPU and wait evidence can belong to the target or to an external dependency. Scheduling evidence can also come from unrelated threads occupying CPUs while the target is ready.

A wake can also run in interrupt context, for example when I/O finishes. Its kernel stack describes the operation that resumed the waiting thread. Perfscan retains that stack as wait evidence, separately from the causal thread route. The interrupted thread's user stack describes unrelated code and is excluded from this wake evidence.

### Blocking stacks

For `RUN → WAIT`, the switch-out stack identifies the code executing when the thread blocked. The following `WAIT` interval is associated with that blocking site and remains a separate ordered visit from later waits in the same episode. Equivalent waits at the same position can aggregate across matching episodes and pool workers because thread identity is outside the signature. A user stack identifies application code; when it is absent, an available kernel stack still identifies the boundary. The episode is unclassified only when neither stack was captured. The wake into the following state identifies the observed waker when a wake edge exists.

The recorded wake reason distinguishes ordinary wakes, timeout expiry, interruption, and operation restart. A timeout ends the wait without adding a waking-thread dependency. The report displays the recorded reason; when waits at the same site ended for different reasons, it identifies that variation. A wait resumed without a recorded wake retains an unknown reason.

When no causal waking thread exists, the report shows the captured kernel wake stack for the longest observed wait at the reported blocking site. This is one concrete observation: other waits grouped at that site may have ended through different operations. A displayed stack is one leaf-first sequence with at most seven frames from each part. Known tracing and context-switch frames are removed before that limit is applied, so they cannot hide the captured kernel or user code beneath them.

When an otherwise untracked thread ends a material wait, perfscan examines that thread's recorded execution before the wake, bounded by the target's wait. It follows earlier wakes for at most six links and reports the observed CPU, READY, and WAIT time plus blocking and wake stacks. This is preceding waker context, not proof that all earlier activity belonged to the target request. Nested times explain the same target wait and are not added to it.

The scheduler records the blocking code and, for ordinary wakes, the waking thread. Identifying the particular message, file, socket, timer, or synchronization object requires events that identify that object.

### CPU preemption stacks

For a `RUN` ending in involuntary preemption, the switch-out stack is a point observation of code executing when the scheduler removed the thread from the CPU.

Path-specific CPU evidence uses the stack only when the critical path includes that `RUN` through its actual switch-out timestamp. When a path follows a wake from the middle of the `RUN`, the later switch-out stack is outside the selected segment and is not used for that segment.

The duration of the preceding `RUN` is never assigned to its switch-out stack because other code may have executed earlier. For each CPU-contributing thread, stacks from its preempted endings are grouped by their complete raw address sequence. The most frequent signature is selected first; only that selected stack is then symbolized and reported as a preemption site. It is a point observation rather than attribution of the measured CPU duration. One observation is labeled low confidence; repeated observations provide stronger evidence. A CPU phase with no observed preemption still has exact scheduler duration, but context-switch stacks cannot localize its code.

Perfscan also measures target CPU usage independently of latency paths. It sums every complete target `RUN` interval by exact thread. The summary reports total target CPU time and the average number of CPU cores used during the trace.

Detailed CPU candidates are reported only when the target averaged at least 1% of one CPU core during the trace. Threads are ranked by measured CPU time; the largest is retained, followed by up to two threads that each account for at least 20% of target CPU time. A preemption site is shown only when the same stack signature was captured at least twice for that thread. It is evidence of code observed while the thread was executing, while the measured CPU duration remains attributed only to the thread. This removes low-CPU traces and one-off preemption stacks from the CPU-candidate list. Short CPU work that matters to a latency path remains visible in the latency diagnosis even when it is below this overall threshold.

### READY states

A thread in `READY` wants to run but is not executing. It therefore has no current stack, and another thread running at the same time is not automatically the cause of its delay.

Perfscan analyzes each `READY` interval as follows:

1. Select the parts of the interval where no observed CPU is idle.
2. Use context switches to find the exact threads running during those selected parts.
3. Accumulate their CPU time by thread. If several target threads were delayed at the same time, overlapping intervals are merged before measuring competing CPU work, so that work is not counted twice.
4. Group preemption stacks from those running threads. A stack is accepted only when its preemption timestamp is inside the selected period; merely overlapping the period is insufficient. The strongest preemption site is displayed.

This selected time is reported as **full CPU occupancy**. It is evidence that CPU capacity was exhausted while the target was ready. Time with an idle CPU remains part of the target's latency, but it is not blamed on threads running elsewhere.

There is one separate, stronger observation. If the target entered `READY` because it was preempted, the same context switch identifies the exact thread that replaced it on that CPU. Perfscan reports only that replacement thread's immediate `RUN` time as **direct displacement**; it does not assign the target's entire later delay to that thread.

Full CPU occupancy does not explain every scheduling decision. Priority, affinity, throttling, CPU eligibility, or incomplete platform evidence can keep a thread in `READY` even when an observed CPU is idle. Perfscan leaves that time unattributed.

### Symbol resolution

**Symbol resolution** converts captured instruction addresses into function names and source locations. It runs after grouping, ranking, and contributor selection. Only the stack frames that the final latency and CPU reports may display are sent to the platform resolver; symbols are never needed to construct groups.

The reader supplies a mapping from each process address to the executable or library loaded there. The resolver first uses symbols stored with the trace, then matching local binaries and debug artifacts when available. Stable image identifiers prevent an address from being resolved against the wrong binary. Unresolved frames retain a module-relative location when the image mapping is known, and otherwise retain the raw address.

Local binaries used for source-level resolution must keep debug information and must be available to the resolver from the analysis workspace.

## Capture integrity

Integrity is evaluated independently from latency. Some trace sources encode one captured stack as a header followed by several frame records. The reader treats that sequence as one stack block and pairs it with its triggering context switch or wake. The analysis records:

- trace loss and out-of-order markers;
- stack-capture error records;
- timestamp regressions;
- outgoing-thread continuity on each CPU;
- disagreement between a switch's incoming thread and a separate dispatch confirmation, when present;
- total switches, self-switches, and stack headers;
- kernel- and user-stack coverage for complete target `RUN` nodes;
- stack headers that could not be paired with a `RUN`;
- stack blocks that were replaced or ended before all frames arrived;
- unexpected state transitions;
- duplicate runnable events and runnable events for threads already running;
- switch-outs where the tracked outgoing state was not `RUN`;
- direct handoffs, timer expirations, and implicit `WAIT → RUN` transitions;
- cross-process wake edges and target activations without usable client identity;
- unconfirmed returns, merged roots, abandoned roots, and roots still open at trace end.

The first and last state of a thread can extend beyond the capture window. These prefix and suffix states are marked incomplete and excluded wherever a complete duration or switch-out stack is required.

Global switch and stack-header counts are reported separately because a capture may request stacks for only part of the scheduler stream. User-stack coverage is separate from kernel-stack coverage because a user context may be unavailable at a switch.

Passing the loss, ordering, continuity, transition, and target stack-coverage checks establishes that the enabled scheduler stream can be reconstructed consistently. It cannot establish that event classes omitted by the capture configuration were recorded.

## Limits of scheduler causality

An ordinary wake proves that one observed thread made another thread runnable at a recorded time. It does not identify an application request, IPC message, queue entry, lock, file, or socket.

This creates several limits:

- Work delivered to an already-runnable service thread creates no new wake and therefore no new graph edge.
- A shared service thread can mix unrelated requests before waking the target, causing roots to merge.
- Timer-driven and implicit `WAIT → RUN` transitions preserve state timing without identifying a waker.
- A scheduler-only input cannot distinguish a genuine dependency response from unrelated work that happens to wake a rooted target thread.
- Exact request identity cannot be recovered after roots merge without an additional correlation source.

The current graph input has no IPC message, lock, or application activity identifiers. Missing relationships remain unattributed, overlapping relationships remain ambiguous, and unfinished relationships remain censored.

## Platform adapter contract

`src/event.rs` defines the shared event meanings and the interface used by both analysis passes. Each platform implementation translates its native records into that interface. `src/reader.rs` exposes trace reading and symbol resolution, with the implementation selected in `src/platform/mod.rs`.

The shared analysis is a Rust library (`src/lib.rs`); the command-line entry point selects a trace and invokes it. The code is divided by responsibility:

- `src/platform/`: native readers, record decoding, stack-packet assembly, sample association, symbol resolution, and native build requirements.
- `src/inventory.rs`: CPU intervals, thread and process metadata, and scheduler continuity checks.
- `src/graph.rs`: thread states, wake dependencies, client roots, completion, and critical paths.
- `src/report.rs`: grouping, contributor analysis, and presentation.
- `src/bin/lab/`: platform operations used by the test programs, including transport, thread priority, and the thread CPU clock.
- `scripts/platform/`: recording and capture-start synchronization for the lab launcher.

A platform reader must provide:

- stable process and thread identities, with optional thread names;
- timestamped scheduler switches with CPU, outgoing thread, incoming thread, and switch reason;
- the outgoing state at a switch; a separate block announcement is optional;
- runnable events, with the causal waker and wake reason each optional;
- CPU idle intervals when occupancy analysis is supported;
- loss and ordering markers;
- context-switch stack records with well-defined attachment timing;
- wake-stack records with well-defined attachment timing;
- loaded-image metadata and a symbol resolver when symbolic stacks are required.

A reader can leave a field unavailable when its source cannot provide it. The graph preserves the corresponding uncertainty through unknown wake sources, incomplete stack evidence, censored intervals, or ambiguous roots instead of fabricating the missing relationship.

Stack attachment uses a small streaming interface. When an analysis pass receives a switch or wake, it returns a handle for the location where an associated stack should be stored. The reader keeps that handle while assembling and matching stack records, then delivers the frames to it. Several handles can receive a shared deferred sample. The reader also supplies capture-coverage expectations and whether a user stack was collected at the event, deferred, or has unknown timing. Raw packet formats and deferred-sampling rules are handled once in the platform decoder, shared by both passes.

Readers deliver scheduler events in timestamp order and retain pending samples and per-thread/per-CPU associations. The ETL reader loads the file and sorts lightweight record offsets because its buffers are stored separately for each CPU. Other readers consume an ordered stream incrementally. Frames are transferred to the consumer, with copying when several retained boundaries share a deferred sample. A reader either rejects a recording with event loss or discards unfinished associations at the loss marker so stacks cannot cross a gap.

Readers are under `src/platform/macos/`, `src/platform/linux/`, and `src/platform/windows/`. The Linux reader directly decodes `perf.data`, unwinds recorded user-stack snapshots in-process, and resolves only report-selected addresses. The portable Windows reader decodes uncompressed 64-bit ETL records and resolves addresses using matching local PDBs. All readers feed the same inventory and graph algorithms.
