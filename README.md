# perfeye

Perfeye reconstructs CPU execution, scheduling delay, and blocking waits from
scheduler recordings. It follows recorded wakes between threads, finds completed
calls and one-way work, groups repeated calls, and reports their largest
contributions. CPU usage is measured separately from call latency.

A **target** is the process whose graph is being analyzed. A **caller** is the
thread whose wake starts a call. A **waker** makes another thread, the **wakee**,
runnable. A **path** is an ordered sequence of thread states joined by
continuations and recorded wakes. These terms describe scheduler observations;
the recording does not supply an application request ID.

## Analysis algorithm

### 1. Prepare the recording and inventory

A platform reader converts native records into timestamped events shared by
the analysis code:

| Input | Information used |
| --- | --- |
| Thread metadata | Process identity, thread-lifetime identity, native TID, optional names. |
| Context switch | CPU, outgoing and incoming threads, outgoing state and switch reason. |
| Block / wait | Optional block announcement or recorded wait information. |
| Wake | Recipient, optional waking thread, optional reason, captured stack. |
| Dispatch confirmation | Optional independent confirmation of the incoming thread. |
| CPU idle | CPU entering or leaving idle. |
| Process exit | Confirmation that the process has finished. |
| Integrity records | Lost events, ordering problems, or stack-capture failures. |

Context-switch and wake stacks contain raw instruction addresses. Native event
layouts and stack-packet matching remain inside the reader. Internal thread IDs
distinguish recorded lifetimes; the native TID is retained for display.

The inventory reconstructs execution independently on each CPU. A switch closes
the outgoing thread's RUN interval and opens one for the incoming thread.
An outgoing thread different from the CPU's expected owner records a continuity
mismatch. A self-switch leaves the existing interval open. The first outgoing
interval has no known start and receives no invented duration. Separate dispatch
records, when available, are checked against the switch's incoming thread.

The inventory also saves thread/process metadata, execution slices, blocking
stacks, wakes, idle intervals, and integrity counters. CPU totals count each
recorded execution interval once, regardless of subsequent path selection.

Preparation is reused: Linux replays a decoded cache, Windows replays sorted
record offsets, and macOS rereads the recording. Worker discovery is cached once
per inventory. Target graphs share this data and are built independently; a
bounded worker pool handles multiple targets.

### 2. Build thread states and wake links

A graph initially tracks every target thread. External threads are added when
a wake carrying an open call reaches them. The initiating caller's identity and
blocking/resume events are observed even if its own states are outside the graph.

Each node describes one uninterrupted state, with thread, process, start/end
times, and CPU for RUN. Intervals are half-open: `[start, end)`.

| State | Starts | Ends | Time measured |
| --- | --- | --- | --- |
| RUN | Switch-in | Switch-out | CPU execution. |
| READY | Wake or runnable switch-out | Switch-in | Waiting to be scheduled. |
| WAIT | Blocking switch-out | Wake or switch-in | Blocked time. |

A block announcement followed by switch-out opens WAIT; a runnable switch-out
opens READY. RUN endings distinguish blocking, involuntary preemption, voluntary
yield, and other runnable switch-outs. Switch-in closes the preceding state
and opens RUN. If a blocked thread switches in without a recorded wake, its
timing is kept but the waking thread is unknown.

Two kinds of edges connect nodes:

- **Continuation:** consecutive states of the same thread.
- **Wake:** the waker's current state to the recipient's new READY state, at the
  exact wake timestamp. The waker can keep running afterward.

A timer or interrupt-context wake changes WAIT to READY without assigning a
wake edge to the interrupted user thread. Its kernel wake stack remains evidence.
A direct scheduler handoff changes CPU ownership but supplies no wake dependency
by itself. Wakes of an already-READY or running thread are counted without
creating another state transition.

### 3. Start calls and keep their histories separate

A qualifying ordinary wake from outside the target starts an **outer call**.
The saved start contains the caller, first recipient, and activation timestamp.
An older, unrelated call carried by either thread can coexist with the new call.
Different starts and overlapping calls from the same caller remain separate.

A demonstrated new worker job can also start a call within existing activity.
The target calling an external thread can start a **nested call**. Recognized
replies continue the existing call instead of starting a reversed call.
Condition-recheck notifications and exit-cleanup wakes change scheduling state
but do not initiate calls; a condition recheck cannot complete one either.
The caller must have a known positive PID; Windows System (PID 4) is not excluded.

Each state stores a separate history for each call reaching it. At a wake, the
recipient's preceding WAIT and the waking thread can both carry that call.
The graph retains the history with the greatest accumulated state time **within
that call**, along with its exact predecessor node, predecessor-history index,
and timestamp. Different calls meeting on the same worker are retained
independently, rather than being discarded merely because their starts differ.

There are separate retained histories for linked and unlinked waits. A WAIT
keeps linked status when:

- it is an internal wait of a demonstrated worker job;
- its waking thread carries the same linked call; or
- there is no identified waking thread and the wait is not a recurring wait.

An unmatched recurring wait loses that status. Keeping both versions prevents
a longer, unlinked history from displacing a shorter linked completion.
The completed-call collector accepts histories that retain linked status.

### 4. Identify workers and delegated completion

A **receive wait** is where a worker blocks for its next job. An **internal wait**
occurs inside a job. This distinction keeps idle time and later jobs out of a
completed call.

Discovery requires a repeated full blocking stack, at least three frames, with
a recorded incoming wake and a return wake to its caller or an earlier caller
in the delegation chain between occurrences. Every demonstrated receive stack
is retained. Full user stacks can identify the same receive loop on other
threads in the same process; kernel stacks remain thread-specific.

Caller reply waits are excluded. Discovery checks the direction of the earlier
calls and follows captured wake links backward to the preceding blocking wait.
If an outgoing call's full stack matches that blocking stack, its indirect
return is a reply, not a new worker job. This check applies to each wait even
when the same stack was learned as a receive site elsewhere.

A second chronological pass records jobs. A wake at a learned receive wait
starts a job with its caller and any parent job. Returning to that receive wait
ends the worker's branch. Other blocking stacks with sufficient frames and the
same user/kernel kind can remain internal waits.

For `A → B → C`, B may acknowledge A and return to its receive queue before C
finishes. Discovery retains the original job on C and records the later result.
B's acknowledgement then does not end A's call. Completion can be `C → A` or
`C → B → A`; the latter restores B's original job when C wakes it.

Suppose a caller starts a request, a dispatcher delegates it, and the caller
blocks again after the acknowledgement.

```text
Caller → Dispatcher         Request
Dispatcher → Worker         Delegated work
Dispatcher → Caller         Acknowledgement
Worker → Caller             Result
```

The worker's result completes the request. The work after acknowledgement
belongs to that same request.

Later wakes without new delegated work do not extend that completed job.
Unrecognized workers use the normal graph rules; missing or short stacks
cannot establish receive/internal-wait classification.
[Worker boundaries](docs/worker-boundaries.md) gives the recorded checks.

### 5. Save completions and fallback boundaries

A completed call requires an ordinary recorded return to the **exact caller
thread**, observed blocked after activation and not resumed since that block.
Tracked external dependencies can return it too. Caller resume clears the
waiting condition; a later block establishes it again.

A known later delegated result postpones completion past an acknowledgement.
Without that learned result, a helper notification can be saved as a provisional
candidate while the original recipient continues working. Nested calls and
their returns are saved separately. A final completion stops that call's
branches; subsequent caller work cannot extend it.

The graph stores activation-to-response-wake time and, when the caller later
runs, activation-to-resume time. A return without an observed caller block is
counted as unconfirmed and leaves the call open.

An outer call without a reply may have a **fallback** end:

1. Count target branches of that call in RUN or READY.
2. When none remain, save the last target contribution as a possible end.
3. A later independent activation from the same caller, or recorded target exit,
   confirms that end.

A dependency returning to the target before confirmation resumes the call and
replaces the possible end. External work alone cannot extend the target's
stopping point through cleanup. An open call at recording end is **censored**:
ending the recording does not establish completion.

### 6. Reconstruct the longest saved path

Accumulated time equals predecessor time plus the current state portion.
A wake cuts the waker's contribution at that timestamp, not at its later
switch-out. For example:

```text
T runs [1, 4) ms and wakes S at 3 ms.
A path following T → S includes T's [1, 3) ms, not [1, 4) ms.
```

At a join, an 8 ms branch and a concurrent 7 ms branch contribute the longer
history, not 15 ms of serial time. This selection is performed separately for
each call and its linked/unlinked histories.

From each saved completion, the algorithm follows predecessor indices repeatedly
back to the initial wake, through every intervening dependency, then reverses
the complete sequence for display. The saved history index matters: one node
may belong to several calls with different predecessors.

**Path time** is the sum of these clipped RUN, READY, and WAIT portions. It is
distinct from the separately stored response/resume timestamp differences.
**Resource totals** count each complete RUN once, including work on branches
not selected for a path. Nested calls and overlapping calls can contain the same
work; sums across their groups are not distinct elapsed time or total CPU.

### 7. Group repeated calls and select findings

A group key contains the initial caller PID, completion mode, and the ordered
activation, blocking, waking, and completion boundaries. Each boundary includes
its operation, performing PID, receiving PID for wakes, and a fingerprint of
the **full raw stack**. User frames are preferred; otherwise kernel frames are
used, with the stack kind included in the key. Missing both prevents grouping.

Different processes never share a boundary signature just because addresses
match. TIDs and names are not keys, allowing equivalent calls across pool workers
within the same process. Preemption stacks are evidence, not grouping boundaries.
Display limits and symbol names do not affect grouping.

Identical displayed routes can belong to different groups: deeper stack frames
or another blocking/waking boundary can distinguish them.

The graph supplies outer and nested completed calls, rather than only one
outer path per activation. `LatencyCollector` accepts linked completed calls
from all supplied graphs. Within a graph, observations with the same caller,
first recipient, start, and end are counted once, keeping the longest path.
When graphs supply the same group, the collector keeps the graph view with the
greatest summed path time, rather than counting the views as additional calls.

Automatic groups rank by **summed path time**. Median averages the middle two
durations for an even count; p95 selects index `ceil(0.95 × (n − 1))` after
sorting. CPU/READY/WAIT and the route come from that **same actual p95 occurrence**.
Its summary and numbered detail refer to the same group and analysis view.
A process's appearance elsewhere in the route does not assign that group to
another graph.

Explicit process details also include fallback groups. Their limited selection
covers greatest total time, greatest p95, and worst single occurrence; duplicate
choices are removed and remaining places filled by total time. Their representative
route is the most frequent one, with route frequency shown when alternatives exist.

### 8. Build ordered contributions and explain their time

Adjacent selected states on one thread form a report step. Moving to another
thread, or a recorded wake from another thread into READY, starts a new step.
If that waker is missing from the timed predecessor sequence, its identity is
inserted immediately before the recipient as an **untimed** step. Thus a
recorded `B → A` wake remains visible even when the longest timed history came
through A's preceding wait.

All steps stay in path order. Within each step, CPU and READY contributors are
identified by exact thread; WAIT contributors by process and full blocking stack.
Different blocking sites retain separate evidence even when their times share
one thread step. Matching positions aggregate across grouped occurrences.

Detail times are group averages: each selected state portion contributes once,
and the step averages sum to the average path time. Percentages use the whole
path as denominator. Summary state times instead describe its p95 occurrence.
Printed rounding can make sums differ slightly.

The largest step and steps contributing at least 20% of path time receive
expanded evidence. Within an expanded step, the largest state and other states
contributing at least 20% are examined. Each state keeps its largest contributor
and up to two others contributing at least 20% of that state's time.

The summary's `most time` identifies the leading process in its largest state;
`largest single segment` identifies one uninterrupted interval and its captured
location. Those need not identify the same contributor. The initial caller's
activation stack supplies the summary's call location and the detail's caller
stack; latency details describe the selected call, while process CPU has its
own details.

## Stack evidence and symbols

### Attachment

Readers assemble stack packets and associate them with the triggering switch
or wake using thread, CPU, and timestamp information. Context-switch evidence
belongs to the outgoing RUN; some platforms deliver it later. In Windows,
switch-in stacks describe that thread's previous switch-out and attach back to
it, including across CPU migration.

Kernel and user fragments may arrive separately. Pending user samples are kept
per thread, so several requested boundaries can share a deferred sample across
migration while retaining their individual kernel stacks. An intervening event
without a sampling request does not acquire that sample. Capture timing is
marked at-event, deferred, or unknown.

### Interpretation

- **WAIT:** the preceding blocking RUN supplies the blocking stack. The later
  wake supplies its recorded reason and, when known, waking thread. A wait with
  no recorded wake has an unknown reason. Mixed reasons are identified; for a
  material wait without a waker, the longest observed wait supplies its kernel
  wake stack. An interrupt-context wake can be a timer or I/O completion, not
  a reply from the interrupted user thread.
- **CPU:** a preemption stack observes code at switch-out, not every instruction
  executed during that RUN. Path evidence uses it only if the selected portion
  reaches that actual switch-out. A path leaving earlier through a wake cannot
  use a later preemption stack. Full raw sites are counted; the most frequent
  site is preferred. When none repeats, detail can retain a single capture,
  including unresolved frames. With no capture, measured CPU remains valid
  but its code is not localized.
- **READY:** the delayed thread is not executing and has no current stack.
  Evidence comes from the scheduler and the threads running during its delay,
  as described below.

One leaf-first stack shows up to **seven kernel frames followed by seven user
frames**, with gaps identified. Selected tracing/context-switch capture frames
are filtered before the limit; kernel operations, interrupt dispatch, and
drivers such as win32k remain. Long symbols are shortened only for display.

Display symbol lookup happens **after grouping, ranking, and evidence selection**,
for the selected stacks. Kernel-frame filtering can require looking up frames
beyond the displayed seven. Image metadata identifies the module;
matching build IDs or PDB GUID/age prevent using a different binary's symbols.
A known module without a function name stays `module+offset <unresolved>`;
an unmapped address stays raw. PDB nearest preceding symbols carry `[nearest]`,
which does not establish function coverage. Symbols are unnecessary for path
construction, worker recognition, and grouping. A reader can use kernel names
to classify native scheduling/notification events, such as the Linux cases in
the capture guide; this is separate from report symbol lookup.

## READY competition and independent CPU usage

READY duration is already included in path latency. Additional analysis explains
observed scheduling conditions; it does not add another dependency duration.

For each READY contribution, `SchedulingIndex` uses inventory execution and idle
intervals:

1. Find parts with no observed CPU idle. Without idle records, saturation is
   unknown rather than assumed.
2. Merge overlapping selected windows before measuring competing execution, so
   several delayed threads do not multiply the same CPU work.
3. Intersect each CPU's RUN slices with those windows and sum by running thread.
4. Accept preemption stacks only when their switch-out falls within a selected
   window, not merely because the RUN overlaps it.

This is full observed CPU occupancy, not attribution of the delayed thread's
entire wait to the busiest process. Concurrent competitors on multiple CPUs can
sum to more than the READY duration. Time with an observed idle CPU remains
unattributed: priority, affinity, throttling, or incomplete scheduling information
can still matter.

For preemption, the same switch gives stronger evidence: the exact thread that
immediately replaced the delayed thread on that CPU. **Direct displacement**
counts only that replacement's immediate RUN, clipped if the delayed thread
runs again. It is separate from total CPU occupancy.

Independent CPU usage sums every target RUN by thread, including work outside
completed calls. The average is relative to one CPU core:
`100 × CPU time / analysis-window time`.

A **burst** sums CPU work between blocking switch-outs; preemption does not end
it, and READY time adds no CPU. An unfinished final burst is excluded from burst
percentiles. `trigger` identifies a recorded waker associated with at least two
bursts accounting for at least half the thread's CPU. `location` in the CPU
summary requires a repeated preemption site; CPU detail also retains single or
unresolved evidence.

The CPU overview shows each leading process's two busiest threads. CPU details
require at least 1% average use of one core. They show up to `--top` threads,
always keeping the busiest; each additional thread must account for at least
20% of process CPU. Short CPU
work still appears in latency contributions below this process-level threshold.

## Capture integrity and limits

Integrity checks are independent of path ranking. Recorded counters cover:

- loss, out-of-order/out-of-range events, stack errors, and timestamp regressions;
- per-CPU outgoing-thread continuity and optional dispatch-confirmation mismatch;
- switches, self-switches, stack headers, and complete target RUN user/kernel
  coverage;
- unpaired, replaced, and incomplete stack records;
- unexpected transitions, runnable events while already READY or RUN, and
  switch-outs without the expected RUN;
- direct handoffs, timer expirations, and implicit WAIT-to-RUN transitions;
- cross-process wake links and activations without usable caller identity;
- unconfirmed returns, histories meeting, abandoned calls, and calls still open
  at recording end.

Prefix/suffix states without both boundaries remain incomplete. Missing
switch-out stacks do not erase measured execution. Stack coverage is separate
from switch counts and separates kernel from user coverage. A reader rejects
unsupported/corrupt inputs or reports the available failure markers; stack
associations cannot cross a known event-loss gap.

Passing these checks establishes consistency of the **recorded event classes**,
not that omitted events or application requests were captured. In particular:

- A wake proves which recorded thread made another runnable, not the identity
  of a message, file, socket, timer, or synchronization object.
- Work sent to an already-runnable thread can have no wake link.
- Shared workers can carry several calls. Separate histories preserve them but
  cannot reveal which application item owns all shared execution.
- Timer and implicit resume events retain timing without an identified waker.
- A completed scheduler path, including one with a long wait, is not by itself
  proof of user-visible slowdown or a violation of a latency requirement.

Retained histories marked ambiguous are excluded by the corresponding completed
path APIs; different call histories meeting alone do not impose that flag.
Unfinished calls remain censored. No baseline or combined CPU/WAIT slowdown
score is inferred.

## Build, capture, and run

Build with a Rust toolchain supporting edition 2024:

```sh
cargo build --release --bin perfeye
target/release/perfeye processes trace.data --top 10
target/release/perfeye analyze trace.data
target/release/perfeye analyze trace.data --pid 1234
target/release/perfeye analyze trace.data --process firefox --pid 1234
target/release/perfeye analyze trace.data --pid 1234 --from 0.5
```

Process selectors can be repeated and their matches are combined without
duplicate PIDs. An exact case-insensitive name match selects all recorded
processes with that name; otherwise a case-insensitive substring match is used.
PIDs must come from the recording. The process list includes Idle.

| Option | Meaning | Default |
| --- | --- | --- |
| `--targets N` | Leading call groups and CPU processes in automatic mode; retained processes with explicit selectors. | 3 |
| `--top N` | Findings/CPU threads per process detail; process-list length. | 3 |
| `--jobs N` | Concurrent target analyses; a single target uses a direct pass. | Available CPUs, capped at 4 |
| `--from SECONDS` | Window beginning this far after the recording's first event. | 0 |

`--from` clips measurements but keeps full-file metadata and integrity checks.
Choose a known boundary before the work: cutting through a call can hide its
start or make its return look like a new activation.

### Automatic selection

Automatic selection analyzes positive-PID processes with a cross-process wake,
subsequent execution, and user-stack evidence, plus the leading CPU consumers
without the wake/stack requirement. It shows up to N completed-call groups in
latency order, then up to N CPU-process details meeting the 1%-core threshold.
There can be 2N details, and several latency groups can involve the same process.
Summary `[detail #N]` markers identify their matching details. With explicit
selectors, up to N graphs are retained by outer-path latency measurements.
Fallbacks do not enter automatic latency ranking; their CPU enters CPU usage.

Automatic and multi-process runs begin with separate `LATENCY` and `CPU USAGE`
summaries. A single explicit target goes directly to details. Colors are green
for CPU, yellow for READY, magenta for WAIT, and cyan for thread transitions.
`NO_COLOR=1` disables colors; redirected reports are plain unless
`CLICOLOR_FORCE=1` is set. Saved lab reports remain plain.

Capture and dependency guides:

- [Linux](docs/linux.md): system-wide scheduler tracepoints captured with `perf`.
  The native uncompressed, little-endian reader supports x86-64 and arm64.
  `perf` is needed for capture, not analysis; GNU `addr2line` is optional for
  report-selected function names and source lines.
- [Windows](docs/windows.md): WPR with the supplied profile; uncompressed 64-bit
  ETL is readable on Windows, Linux, and macOS. Matching local PDBs supply names;
  Windows builds can download selected public PDBs.
- macOS: native `ktrace` reader for `.atrc`; building needs Apple's developer
  tools and framework. From the repository root, capture as administrator:

  ```sh
  sudo /usr/bin/trace record trace.atrc --overwrite --plan custom \
    --add scheduling --add cswitch-sampling --add thread-wakeup-sampling \
    --omit Symbolication --end-after-duration 3s
  target/release/perfeye analyze trace.atrc --pid 1234
  ```

Other than portable ETL, readers follow the build platform. Record a short
system-wide window while reproducing the activity to include dependencies and
CPU competition. Captures can contain sensitive names, paths, and stack memory.

## Library and implementation

The crate provides reading, inventory, graphs, grouped findings, CPU
measurements, and optional READY evidence. Library calls return data/errors and
do not print; automatic selection and terminal presentation belong to the CLI.

```rust,no_run
use perfeye::{
    Trace,
    findings::{latency_findings, cpu_findings, SchedulingIndex},
};
use std::path::Path;

fn main() -> Result<(), String> {
    let trace = Trace::open(Path::new("trace.etl"), 0)?;
    let target = trace.analyze_target(1234)?;
    let mut latency = latency_findings(&target.graph);
    let cpu = cpu_findings(&target.graph);

    // READY duration is already measured; request competition evidence as needed.
    let scheduling = SchedulingIndex::new(trace.inventory());
    for group in &mut latency.patterns {
        for step in &mut group.visits {
            if step.times.ready_ns > 0 {
                scheduling.analyze_segment(trace.inventory(), step);
            }
        }
    }
    println!("Target CPU: {} ns; groups: {}", cpu.total_ns, latency.patterns.len());
    Ok(())
}
```

`AnalysisSummary` measures outer round trips and fallbacks, not the CLI's grouped
nested-call overview. `latency_findings` supplies one graph's completed calls and
fallback groups; `LatencyCollector` merges linked completed calls across graphs.
`latency_finding_details` reconstructs their contributing steps and p95 route.
`cpu_findings` returns all target threads; `thread_cpu_usage` adds bursts,
displacement, and triggers. Durations are nanoseconds; node/wake indices belong
to their graph. Use `Inventory::native_thread_id` to display TIDs.

Symbol resolution is explicit:
`trace.prepared_trace().symbolicate` accepts selected `reader::SymbolRequest`
addresses. Optional diagnostics use a caller-provided callback. Formatting,
colors, frame limits, and symbol truncation remain in the binary.
Generate API examples with `cargo doc --no-deps --open`.

| Code | Responsibility |
| --- | --- |
| `src/event.rs`, `src/reader.rs` | Normalized event/stack contract, trace preparation, explicit symbol requests. |
| `src/platform/` | Native decoding, stack assembly/association, image and symbol lookup. |
| `src/inventory.rs` | CPU intervals, metadata, continuity checks. |
| `src/workers.rs` | Receive waits, jobs, acknowledged delegation and final replies. |
| `src/graph.rs`, `src/analyze.rs` | State/wake graphs, calls, completions, saved paths, per-target summaries. |
| `src/findings/` | Grouping, ordered contributions, CPU and optional READY evidence. |
| `src/selection.rs`, `src/report/` | CLI selection, display, lazy symbol requests. |
| `src/bin/`, `scripts/platform/` | Lab workloads, native transport/priority/clock operations, capture adapters. |

A platform adapter supplies stable identities; ordered switches with outgoing
state; optional block/wake reasons and wakers; idle records when supported;
integrity markers; and stacks with defined ownership and collection timing.
Unavailable information stays unknown rather than being fabricated.

`EventConsumer::event` returns an optional opaque stack-storage handle. The
reader matches/assembles native packets, then delivers frames with `stack`;
several handles can share a deferred sample. `stack_status` carries capture
expectations and orphan/replaced/incomplete status. Consumer errors stop reading.
CPU/thread associations and loss handling stay in the decoder, shared by both
inventory and graph passes. ETL sorts lightweight offsets from per-CPU buffers;
Linux decodes its event stream and unwinds captured user snapshots in-process.

## Development and validation

```sh
cargo test
scripts/run-lab.sh rt-cpu 1
```

Linux/macOS capture uses sudo and reuses existing files for that preset under
`lab-output/`. Windows uses `.\scripts\run-lab.ps1 rt-cpu 4` in Administrator
PowerShell, saving each run separately. Preserve matching binaries/debug files.

Synthetic tests verify state transitions and specific path rules. Saved-recording
checks additionally compare decode counts/CPU, contribution sums, wake order,
and summary/detail identity. Platform guides retain the fixture examples and
commands; passing tests is not proof that every application workflow was found.
[The path guide](docs/path-findings.md) is a shorter walkthrough of the algorithm,
not a replacement for the definitions and accounting rules above.
