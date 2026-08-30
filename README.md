# perfscan

`perfscan` reads an Apple `.atrc` file directly, reconstructs scheduler state for one selected process and the external threads reached through its wake chain, attaches context-switch stacks to RUN slices, and reports CPU work and scheduler-visible latency contributions.

It does not expand the trace to JSON.

## Build and run

```sh
cargo build --release

# Find candidate processes.
target/release/perfscan processes trace.atrc

# Analyze one process.
target/release/perfscan analyze trace.atrc --pid 1234
target/release/perfscan analyze trace.atrc --process WindowServer --top 10

# Also export the detailed scheduler graph.
target/release/perfscan analyze trace.atrc \
  --pid 1234 \
  --dot trace.dot
```

If no process is selected, the highest-CPU non-kernel process is selected and identified in the output. `--top N` controls process, dependency, and stack result limits.

## Validation workload

`perfscan-fixture` is a synthetic target for validating capture and analysis semantics before trusting results from a real application:

```sh
cargo build --release --bin perfscan-fixture

# Run every scenario (about two seconds, including brief CPU oversubscription).
target/release/perfscan-fixture all

# Or isolate one scenario in a short trace.
target/release/perfscan-fixture blocking
target/release/perfscan-fixture cpu
target/release/perfscan-fixture terminal-stack
target/release/perfscan-fixture parallel
target/release/perfscan-fixture preemption
```

The program prints its ground truth. Its deliberately named, non-inlined functions test blocking and wake-site stacks, a 70/30 CPU attribution split, the difference between CPU work and a terminal blocking stack, and parallel 100/90 ms branches whose ideal removal benefit is only 10 ms. The `preemption` scenario briefly oversubscribes the available CPUs; use the individual scenarios when minimizing capture overhead.

Context-switch stacks can show where execution stopped and explain block sites. A capture with few preemptions provides limited evidence about how CPU time was split between functions.

## Latency laboratory

`perfscan-lab` generates concurrent request paths for testing the complete latency analysis. Its default `mix` preset uses one target process and shared worker pool, several external caller processes, and separate external helpers:

```sh
scripts/run-lab.sh                    # build, record mix.atrc, and analyze it
scripts/run-lab.sh chain              # isolate the external process chain
scripts/run-lab.sh pool 8             # pool preset for eight seconds

target/release/perfscan-lab          # mixed workload, four seconds
target/release/perfscan-lab rt       # round trips only
target/release/perfscan-lab fb       # fallback bursts only
target/release/perfscan-lab controls # paths with no intended bottleneck
target/release/perfscan-lab chain    # two external dependency hops
target/release/perfscan-lab pool     # local worker handoffs
target/release/perfscan-lab mix 8    # optional duration
target/release/perfscan-lab list     # every individual scenario name
```

The launcher builds optimized release binaries with full DWARF information, records only scheduling and context-switch stacks, extracts the printed target PID, and writes the trace, recorder log, and perfscan report below `lab-output/`. It omits Apple's eager `Symbolication` provider to avoid its expensive post-processing pass; perfscan resolves only reported frames on demand. The binary prints the target PID followed by the role of every caller and helper PID. Public arguments stay deliberately small; child-process modes are internal implementation details.

The workload names describe the scheduler path directly:

| Workload | Path or delay introduced |
| --- | --- |
| `rt-cpu` | Caller → target CPU → caller. |
| `rt-pool` | Caller → target → pool worker → target → caller. |
| `rt-pool-chain` | Target passes work through pool workers A and B in series. |
| `rt-parallel` | Two pool workers run 8 ms and 7 ms branches concurrently. |
| `rt-wait` | A pool worker blocks on a 7 ms timer before returning. |
| `rt-chain` | Target → external middle process → external leaf process, then back through the same chain. |
| `rt-net` | Target blocks on a delayed loopback-socket helper. |
| `rt-file` | Target writes and synchronizes a small temporary file. |
| `rt-ready` | A quick pool return overlaps low-duty-cycle, unrelated CPU pressure to expose READY delay. |
| `fb-*` | The corresponding work reaches quiescence without waking the initiating caller. |
| `rt-fast`, `fb-fast`, `rt-pool-fast` | Fast controls that should not be presented as meaningful bottlenecks. |
| `rt-offcritical` | Target replies after dispatching slower detached pool work; that work is not on the response path. |

All workload functions that should appear in stacks are deliberately named `lab_*` and are not inlined. Each caller keeps only one request in flight, so a mixed run overlaps independent episodes without building an artificial unbounded queue. The READY workload's pressure process is not awakened by a request and therefore must not become a causal dependency of the target.

Fresh isolated validation after the graph-lifecycle changes produced these results:

- `scripts/run-lab.sh rt-chain 1`: 33 confident exact returns, one additional 83.7 us activation closed by the fallback rule, zero ambiguous returns or root merges, one final live root censored at trace end, and a roughly 7 ms critical path whose largest CPU contributor is the external leaf's 5 ms `lab_external_leaf_cpu` work;
- `scripts/run-lab.sh fb-chain 1`: 43 confident fallback boundaries, zero exact returns or root merges, and one final dormant root censored rather than assigned a fabricated latency;
- `scripts/run-lab.sh chain 2`: the simultaneous round-trip and fallback streams share the same helper threads, so all 60 observed returns are retained but marked ambiguous. This is the intended result when scheduler events cannot identify which request owns shared service work.

Both isolated captures had matching switch/kernel-stack counts and zero loss, stack-error, timestamp-regression, or CPU-continuity markers. Reported local frames resolved through the release dSYM to the named lab functions and source lines.

## Graph model: from scheduler events to causal latency

The graph answers three questions around one selected process:

1. During every reconstructable interval, was each thread running, runnable, or blocked?
2. When work crossed from one thread to another, which thread made the other thread runnable?
3. Did work return to the exact blocked client, or otherwise reach causal quiescence as a fallback burst?

It is a **target-centered, cross-process causal graph**, not a collection of independent thread timelines. Each thread has its own sequence of state nodes, while timestamped wake edges connect work across threads and process boundaries. Every node records its PID and process name. Durations come from scheduler transitions, not samples.

The graph is deliberately not built for every thread on the machine. Construction has two bounded passes:

1. The inventory pass reconstructs scheduler integrity, CPU work, and the thread-to-process map. It does not infer dependencies from trace-wide process reachability.
2. The graph pass starts a causal root when an external thread makes a target thread runnable and that target activation has no live rooted continuation. That root follows chronological wakes from the target into external services and back. A wake that resumes a rooted target `WAIT` continues the existing episode instead of becoming a new client root. Kernel PID 0 is never admitted as a client.

Consequently, the report distinguishes:

- **client root**: an observed external-client-to-target wake;
- **reached external work**: a chronological wake descendant of that root;
- **exact-thread return**: the target later makes the same initiating client thread runnable after that client was observed blocking;
- **dormant root**: every currently known descendant is blocked, but the episode remains open because a dependency may still wake it;
- **fallback burst**: a dormant root is later delimited by a new activation from the same initiating client without an intervening exact return;
- **critical-path contributor**: external work lies on the longest causal chain from the client root to its exact-thread return or fallback quiescence.

If independently rooted work merges on one scheduler path, the node retains every live root rather than choosing one. All involved roots are marked ambiguous and excluded from confident latency distributions. An exact return can still complete its matching root later. The graph never turns a trace-wide process cycle into a request dependency.

### State nodes

A node is one uninterrupted scheduler state for one thread:

| State | Exact meaning | Starts when | Ends when | What its duration measures |
| --- | --- | --- | --- | --- |
| `RUN` | The thread owns a CPU. | The scheduler switches the thread in. | The scheduler switches it out. | CPU work. |
| `READY` | The thread can run but does not currently own a CPU. | It is made runnable, or it is switched out without blocking. | It is scheduled onto a CPU. | Scheduler/CPU-availability delay. |
| `WAIT` | The thread cannot run because it is blocked. | A blocking thread is switched out. | A runnable/wake event makes it READY; a later scheduler switch makes it RUNNING. | Blocking/dependency delay. |

For example, a thread that is awakened, waits 12 microseconds for a CPU, runs for 80 microseconds, and then blocks produces:

```text
READY [0 us, 12 us)  ->  RUN [12 us, 92 us)  ->  WAIT [92 us, ...)
       12 us                    80 us
```

Intervals are half-open: the state ending at timestamp `t` and the next state starting at `t` do not overlap. RUN nodes also record the CPU number. A scheduler event whose outgoing and incoming thread are identical is a self-switch and does not split the RUN interval.

The state transition rules are:

| Trace observation | Graph operation |
| --- | --- |
| A normal scheduler switch | Close the outgoing `RUN`. Open `WAIT` if it had a preceding block marker; otherwise open `READY`. Close the incoming thread's old state and open `RUN`. |
| `MACH_BLOCK` followed by switch-out | Mark the outgoing thread as blocked, producing `RUN -> WAIT`. |
| Normal `MACH_MKRUNNABLE` (`THREAD_AWAKENED`) | Change the wakee from `WAIT -> READY` and add a wake edge from the current waker. An external-to-target wake starts a root only if there is no live continuation; otherwise it resumes the existing root. A live rooted path can admit a previously untracked external service thread. |
| Timeout/interruption `MACH_MKRUNNABLE` | Change the wakee from `WAIT -> READY` without assigning the currently interrupted thread as its waker. Timer expiry can execute while an unrelated user thread is current. |
| `MACH_STKHANDOFF` | A context switch implemented by transferring a kernel stack to the incoming thread. It has the same state-transition role as `MACH_SCHED`; it does **not** mean the outgoing thread woke the incoming thread. |
| Context-switch stack records | Attach the kernel and, when present, user stack to the `RUN` node that just ended. |

### Edges

There are only two edge types:

- A **continuation edge** connects consecutive states of the same thread, such as `READY -> RUN` or `RUN -> WAIT`. It means “this is the same thread continuing through a scheduler transition.”
- A **wake edge** connects the waker's current node to the wakee's new `READY` or `RUN` node. It means “the scheduler observed this thread making that thread runnable.” The two nodes may have different PIDs.

Wake edges are timestamped independently of node boundaries. A thread can wake another thread in the middle of its RUN node and continue running afterward.

### Concrete client round trip

In this example client thread C activates target thread T1 and blocks. T1 calls service thread S1, receives the nested return, and finally makes that same C thread runnable. The response wake, rather than target quiescence, ends the measured round trip.

```mermaid
flowchart LR
    C0["client/C RUN"] -. "wake target @ 0 ms" .-> A["target/T1 READY<br/>0-1 ms"]
    C0 --> CW["client/C WAIT<br/>0-9 ms"]
    A --> B["target/T1 RUN<br/>1-4 ms"]
    B --> C["target/T1 WAIT<br/>4-7 ms"]
    C --> F["target/T1 READY<br/>7-8 ms"]
    F --> G["target/T1 RUN<br/>8-9 ms"]

    W["service/S1 WAIT<br/>before 3 ms"] --> D["service/S1 READY<br/>3-4 ms"]
    D --> E["service/S1 RUN<br/>4-8 ms"]
    E --> I["service/S1 WAIT<br/>from 8 ms"]

    B -. "cross-process wake S1 @ 3 ms" .-> D
    E -. "wake T1 @ 7 ms" .-> F
    G -. "response: wake same C @ 9 ms" .-> CR["client/C READY"]
    CR --> CJ["client/C RUN @ 10 ms"]
```

Solid arrows are same-thread continuation. Dashed arrows are wakes. Notice that `wake S1 @ 3 ms` leaves the middle of T1's `RUN [1,4)` node. The graph stores the exact wake timestamp rather than pretending that the whole RUN node preceded S1.

### Client roots and completion

An external thread that makes a target thread runnable creates a candidate root only when the target activation has no existing rooted continuation. The root is identified by client PID, client TID, and timestamp. The target need not be process-wide idle: several client roots may coexist on different target threads.

A root becomes a **confident scheduler round trip** only when the initiating client thread is observed blocking and a causally rooted target thread later changes that exact client TID from `WAIT` to `READY` through a normal scheduler wake event.

For exact-thread returns, the report measures both:

- **response-wake latency**: client-to-target wake until the target wakes the same client;
- **client-resume latency**: client-to-target wake until that client is actually scheduled to RUN.

If all causal descendants become `WAIT` before an exact return, the root becomes **dormant**, not complete. Its provenance remains attached to those `WAIT` nodes. A dependency wake can therefore resume the same episode and its blocked duration becomes part of the critical path.

For one-way activity, a later independent activation from the same initiating client confirms that the previous dormant interval was a fallback boundary. The fallback ends retroactively at the first rooted quiescence timestamp, not at the later activation. The new activation then starts a new root. A dormant root at trace end remains live and censored: the trace boundary cannot prove whether it had finished or was still awaiting a response.

This fallback rule covers repeated notifications and similar streams without imposing an arbitrary timeout. A single one-way episode at the very end of a trace cannot receive a confident latency from scheduler events alone.

When two live roots reach the same scheduler state, scheduler events cannot identify which request owns the subsequent work. The state carries both roots forward, both are marked ambiguous, and later exact returns complete the matching roots. Completed ambiguous returns are reported but excluded from confident distributions. An unrooted external wake of a target `WAIT` continues its existing root conservatively rather than inventing a new client root; scheduler events alone cannot prove whether that wake was a dependency response or unrelated input.

For every confident round trip or fallback burst, the report calculates:

- response-wake and, when observed, client-resume latency;
- the longest causal chain through target and external RUN, READY, and WAIT states;
- recurring critical-path signatures and an automated diagnosis of their latency contribution.

Whole-trace target and reached-external CPU work remain separate resource metrics. They are not attributed to individual concurrent roots. WAIT totals can exceed the trace window because they are summed over threads.

### Timestamp-aware critical path

At each continuation or wake, the builder retains the longest causal predecessor separately for every live client root. At a wake, the new node can depend on both the wakee's prior WAIT history and the waker's execution history; the longer predecessor for that root becomes its critical predecessor. Roots are never discarded merely because another root has a longer path through the same node.

The calculation uses an edge's exact timestamp. In the example, T1 wakes S1 at 3 ms but keeps running until 4 ms. A critical path following the wake includes only T1's RUN prefix through 3 ms. Counting the entire `RUN [1,4)` node before S1's work would incorrectly serialize time that can overlap.

The resulting critical path explains the longest scheduler-visible chain ending either at the target's response wake to the initiating client or at rooted quiescence for a fallback burst. Its RUN, READY, and WAIT components distinguish:

- execution time that could potentially be reduced by doing less CPU work;
- runnable delay caused by scheduling or CPU contention;
- blocked time on the scheduler-visible causal chain.

Recurring critical paths are grouped by initiating process, state/process sequence, and blocking-site stack signature rather than thread ID, so equivalent behavior from different worker threads of the same source is aggregated. Paths from different initiating processes are never combined into one diagnosis. Terminal RUN stacks are deliberately excluded from path identity because a stack captured after a RUN prefix is not necessarily code that executed throughout that prefix. The “observation critical union” merges overlapping critical-path time ranges before summing them; it does not double-count concurrent round trips.

### Automated latency diagnosis

The default report does not stop at naming a path or printing its state chain. It ranks recurring critical-path patterns by summed critical latency, separately for exact client round trips and fallback bursts, and diagnoses at most three in each category to keep the output focused (`--top` can lower that count). That sum ranks repeated observations; the separately reported critical union is the non-overlapping wall-clock total. For each selected pattern it reports:

- total occurrence count, total critical latency, p95, and maximum;
- the single initiating process represented by that group;
- the complete latency split into CPU execution, READY scheduling delay, and WAIT blocking time;
- the dominant category and its largest concrete contributor.

The actionable detail depends on the dominant category:

| Dominant contribution | Detail shown |
| --- | --- |
| CPU (`RUN`) | Process, representative thread, accumulated/largest RUN time, plus the most frequently observed symbolicated preemption site from that same process whenever one exists. Exact observation and RUN coverage are shown; RUN time is not assigned to that site. |
| Scheduling (`READY`) | Delayed process and representative thread, accumulated/largest runnable delay, and the scheduler-observed waking thread when available. |
| Blocking (`WAIT`) | Blocked process and representative thread, accumulated/largest wait, the symbolicated stack captured when that thread blocked, and the scheduler-observed thread that later woke it. |

If no single process or blocking site accounts for at least half of the dominant category, the report says that the time is distributed instead of presenting a weak contributor as the bottleneck. CPU preemption sites use the separate evidence rules described below. A WAIT wake source is scheduler evidence only: without IPC, lock, or syscall events it is not proof of the semantic object being awaited.

“Dominant contribution” means only the largest component of the observed path. It is not, by itself, a claim that the latency violates a requirement. `perfscan` has no application latency budget or baseline, so a fast control may still be ranked when it is the largest available observation, but it is not labeled a performance issue.

This is scheduler causality, not application semantics. It can prove that one observed thread made another runnable and that a rooted target path later woke the initiating client thread, but it cannot prove which IPC message, request, queue item, or lock connected those events. In particular, IPC delivered to an already-runnable shared service thread has no new scheduler wake and is invisible here; a busy service thread may also mix unrelated requests. No Mach IPC events are parsed. An implicit `WAIT -> RUN` preserves timing but cannot identify its source.

### DOT export

With `--dot FILE`, each graph node includes its PID, process name, state, thread ID, duration, CPU for RUN nodes, and terminal stack signature. In the DOT file:

- green nodes are RUN;
- yellow nodes are READY;
- blue nodes are WAIT;
- solid gray edges are continuation;
- dashed blue edges are wakes.

Large captures can produce very large DOT files because every scheduler interval is represented. Exporting does not render the graph; rendering the entire file with Graphviz can be substantially more expensive than the analysis itself.

## What “complete” means

The report checks independent invariants:

- no `TRACE_LOST_EVENTS`, `TRACE_RETROGRADE_EVENTS`, or `TRACE_PAST_EVENTS` markers;
- no `PERF_STK_Error` records;
- the global scheduler-switch count and captured kernel-stack-header count are reported separately; a process-targeted stack action is not expected to sample every system-wide switch;
- scheduler continuity on every CPU;
- the selected process has a terminal kernel stack on every complete RUN slice;
- user-stack coverage is reported separately because macOS conditionally omits user stacks when no user context is available;
- stack-handoff context switches and rare `WAIT -> RUN` transitions without a separate runnable marker are counted separately; neither supplies the identity of a waker;
- prefix and suffix states are treated as censored rather than invented.

Passing these checks establishes that the recorded scheduler stream can be reconstructed without observed transport gaps. It cannot prove that events disabled by the capture plan existed in the file.

## Stack interpretation

This capture uses context-switch stacks only—there are no periodic samples. A stack decorates the RUN slice that ended at that switch, but its interpretation depends on why the RUN ended:

- after `RUN -> WAIT`, it identifies the code that blocked and is used as blocking-site evidence;
- after an involuntary preemption, it is a point observation of code executing at preemption and is used as CPU-code evidence;
- it never receives the duration of the preceding RUN slice, because that slice may have executed other code.

The whole-target section ranks involuntary-preemption sites by observation count and shows preceding RUN duration only as context. For a latency-path diagnosis, the most frequently observed site is displayed whenever at least one valid stack exists, including sparse evidence. It must come from the process identified as the largest CPU contributor. The report prints both `site observations / preempted RUN endings` and `preempted RUNs / all contributor RUNs`; neither ratio is CPU-time attribution.

Stack scope follows the state being diagnosed and is not limited to the selected target process. A RUN preemption site belongs to the reported CPU-contributing process, which may be the target or a causally reached external process. A WAIT stack belongs to the blocked thread's process and is taken from its immediately preceding `RUN -> WAIT` switch. READY has no stack belonging to the delayed thread because that thread is not running. The current capture can report the scheduler-observed waker's identity, but it has no stack captured at the wake timestamp; using the waker's later switch-out stack would associate the wrong moment.

The report displays the representative stack for each selected diagnosis with both raw addresses and symbols. It performs symbolication as a small on-demand pass over only those reported frames; it does not expand or symbolicate every stack in the trace. The macOS resolver first uses the trace's UUID/process maps and system symbols. If that API returns only `UUID\`offset`, perfscan treats it as unresolved, finds a matching local Mach-O or dSYM by UUID below the current working directory, and resolves the offset with the local debug information. Cargo dSYM symlinks are followed. Run the analyzer from a narrow build workspace that contains the captured binaries. Addresses that still cannot be resolved remain explicitly marked `<unresolved>`.

## Portability

The event model, graph construction, validation, and analysis are Rust and platform-independent. `src/reader.rs` is the adapter boundary. The first backend is macOS and uses a small C shim over Apple's private `ktrace` framework so `.atrc` is read efficiently in binary form. That private API may change between macOS releases.

Future backends can feed the same normalized events from Linux scheduler tracepoints/perf/eBPF or Windows ETW. They must provide switch, block, runnable/wake with waker and wakee identities, thread-to-process metadata, loss markers, and context-switch stack records with equivalent semantics.
