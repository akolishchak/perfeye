# perfeye

Perfeye analyzes scheduler traces to measure CPU usage and show what contributes
to latency. It follows recorded wakes between threads,
finds calls that return to their starting thread, and groups repeated calls to
show where most time goes. Work without a recorded return is analyzed separately.

A **trace** contains captured scheduler events and stacks. A **context switch**
stops one thread and starts another on a CPU; a **wake** lets a blocked thread
run again, though it may still wait for a CPU. Captured call stacks show the code at selected
switches and wakes. Perfeye reconstructs scheduler-level calls, whose boundaries
can differ from those of application operations.

## Analysis algorithm

Perfeye first measures execution across the trace and collects thread
and scheduling information. It then builds a graph for each analyzed
process, called the **target**, to follow work between threads.

```mermaid
flowchart TB
    R["Trace<br/>thread events and captured stacks"] --> I["TraceIndex and worker information"]
    R -->|events read again| G["A graph for each target process<br/>running, ready, and blocked states joined by wakes"]
    I --> G
    I --> C["CPU findings<br/>total execution and work between blocks"]
    G --> C
    G --> L["Latency findings<br/>completed paths and repeated-call groups"]
    L --> O["Command-line report<br/>select findings, then look up names for selected stacks"]
    C --> O
```

### 1. Prepare the trace and TraceIndex

The first pass reads the whole trace and builds a **TraceIndex**: thread
and process information, CPU execution intervals, stacks, wakes, idle intervals,
and trace errors. The reader translates the file's records into a common
event format so the same analysis code can handle every supported trace:

| Input | Information used |
| --- | --- |
| Thread information | Process ID (PID), thread ID (TID), optional names, and which lifetime the TID belongs to. |
| Context switch | CPU, thread stopping, thread starting, and why the first thread stopped. |
| Block / wait | A thread announcing that it will block, or additional wait information. |
| Wake | Thread being woken, waking thread and reason when known, captured stack. |
| macOS `MACH_DISPATCH` | Thread confirming that its context switch has completed. |
| CPU idle | CPU entering or leaving idle. |
| Process exit | Confirmation that the process has finished. |
| Trace errors | Lost events, ordering problems, or stack-capture failures. |

User and kernel stacks are stored separately, attached to the switch or wake
they describe. Reused OS thread IDs receive separate internal identities for
each lifetime; reports retain the OS TID.

CPU execution is measured separately on each CPU. If a switch starts B at
10 ms and the next stops B at 14 ms, B used that CPU for 4 ms. The TraceIndex
adds all complete execution intervals to thread and process CPU totals, counting
each interval once. An interval without a recorded start has no measured
duration. A switch naming the same thread before and after leaves the current
execution interval open.

The records are also checked for agreement. If B starts but the next switch
says C stops on that CPU, an intervening switch may be missing; the TraceIndex
counts the discrepancy. The macOS reader additionally checks the thread emitting
`MACH_DISPATCH` against the thread that the preceding switch started.

Before building graphs, perfeye identifies **workers**: threads that handle
requests from other threads. It distinguishes waiting for a new request from
waiting while handling an existing one, so idle time and later requests are kept
separate. The checks in step 4 use the completed TraceIndex once; all target
graphs share the results.

Building each target graph requires two inputs: the trace's events, to
reconstruct thread states and wakes, and the TraceIndex and worker
information, to identify threads and separate requests. Only graph construction
repeats for each target.

### 2. Build thread states and wake links

A graph initially tracks all threads of the target process. It adds threads from
other processes when a wake connects them to an unfinished call. It also watches
whether the thread that started the call blocks or resumes, even when that
thread's own states are outside the graph.

Each graph node records one thread remaining in one state: its process, start
and end times, and CPU if running. An interval includes its start but excludes
its end, written `[start, end)`.

| State | Starts | Ends | Time measured |
| --- | --- | --- | --- |
| RUN | CPU starts running the thread | CPU stops running it | CPU execution. |
| READY | Wake, or thread stops running but can still run | CPU starts running it | Waiting for CPU time. |
| WAIT | Thread stops running because it is blocked | Wake, or CPU starts running it | Blocked time. |

A recorded block announcement also establishes WAIT when the thread stops
running. Otherwise, a thread that can still run enters READY. The graph retains
why RUN ended: blocking, **preemption** (the scheduler stops a runnable thread),
voluntary yield, or another runnable stop. Starting RUN closes the preceding
state. If a blocked thread runs without a recorded wake, its wait duration is
kept but who woke it is unknown.

Nodes are joined in two ways: consecutive states of the same thread, and a
recorded wake from one thread's current state to another's new READY state.
The wake link uses its exact timestamp; the waking thread may keep running.
An ordered sequence through these links is a **path**.

A wake caused by kernel interrupt handling, such as a timer or I/O completion,
changes WAIT to READY without linking the interrupted user thread to the call.
Its kernel stack is retained. A switch that hands the CPU directly to another
thread does not establish a wake link by itself. A wake directed at a thread
already READY or running is counted but creates no additional state transition.

### 3. Start calls and keep their histories separate

A wake from outside the target can start a call. The waking thread is its
**caller**; the call stores that thread, its first recipient, and the wake time.
These **outer calls** are tracked separately, including overlapping calls from
the same thread. A wake can start a new call even when its waking thread or
recipient is already part of an unfinished call; both calls remain tracked.

When a worker is woken for a new request, perfeye can start a separate call.
Step 4 explains how these wakes are distinguished from replies.

The target waking a thread in another process can also start a **nested call**.
A wake identified as a reply is assigned to the call it answers.

A wake from a thread known to be exiting may notify another thread waiting for
it to finish. These wakes are excluded from call creation.

For each call reaching a state, the graph saves accumulated time and a link to
the previous state. When a thread is woken, a call's history can come from that
thread's blocked state before the wake, from the waking thread, or both. For the
same call, the longer accumulated path is retained. Different calls reaching
the same state are kept separately.

### 4. Identify workers and delegated completion

The work a worker handles for one request is called a **job**.
Perfeye identifies workers and job boundaries from repeated waits and replies
in the TraceIndex, before building target graphs.

It looks for a thread blocking repeatedly at the same full stack, with at least
three frames. Between two such blocks, the trace must show
the thread being woken and then waking its caller, or an earlier caller if work
was passed through several threads. All stacks satisfying this check are kept
as places where the worker waits for jobs. A matching full user stack can identify
the same loop on another thread in that process. Kernel stacks are matched only
within the original thread.

A client repeatedly waiting for replies can look similar. If the proposed
worker called the proposed caller first, that exchange is treated as replies.

Replies can also return through other threads: A wakes B and blocks, B wakes C,
then C wakes A. To check for this, perfeye starts at C's wake of A and finds the
most recent earlier wake received by C, then by that wake's sender, and so on.
If it reaches a wake sent by A, it compares A's full stack at that wake with
A's stack when A blocked. An exact match identifies C's wake as a reply.
The search requires captured stacks and known waking threads, and stops at
A's previous block before the wait being checked. That particular wait is
classified as waiting for a reply, even if the same stack identifies a wait
for new jobs elsewhere.

With these job-wait locations known, a second scan follows jobs in time order.
A wake ending a job wait starts a job and records its caller and any job that
passed work to it. Blocking again for the next job ends this worker's part of
the current call. For other waits during an active job, perfeye uses the user
stack if available, otherwise the kernel stack. It treats the wait as part of
that job if this stack has at least three frames and at least one of that
worker's known stacks for receiving new jobs is of the same type (user or
kernel). The frame addresses may differ.

For `A → B → C`, B may notify A and return to waiting for jobs before C finishes
the work. Perfeye keeps C associated with the original job and uses its later
reply to end A's call. C can return directly to A or through B; if it returns
through B, that wake restores B's association with the original job.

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

The finished job's endpoint stays fixed through later
notifications. Missing or short stacks leave a worker unrecognized; ordinary
graph rules still apply.
[Worker boundaries](docs/worker-boundaries.md) describes these checks in detail.

#### Decide whether work after a wake still belongs to the call

A wake identifies the sending and receiving threads.
Suppose A starts a call on B. B does some work, blocks, and is later woken by D.
Is B continuing A's call, or handling different work?

```mermaid
flowchart LR
    B["B works on A's call"] --> W["B blocks"]
    W -->|Still part of A's call?| R["B's work after the wake"]
    D["Thread D"] -->|Wakes B| R
```

Counting B's later work in A's call without this check could join separate
requests into one long call. For a path that passed the checks at earlier
wakes, perfeye allows continuation past this wait if at least one holds:

- B's wait was recognized as part of its current worker job.
- D has a path from A's call that also passed the earlier checks. The wake
  therefore connects B to work already followed from that call.
- The waking thread is unknown, and B has no repeated wait at the same full
  stack in the trace. This is a fallback when the waker is missing; a repeated
  wait could separate requests.

If none holds, the path remains stored and is excluded from completed-call
findings, even if it later returns to A. Another path of A's call that passed
all the checks can still complete the call. Qualifying and rejected paths are
kept separately to preserve the qualifying path for reporting.

### 5. Save completions and fallback boundaries

A call completes when work followed from its start wakes the **same caller
thread**, which must have blocked after starting the call and still be blocked.
The return may come from the first recipient or a thread it called, including
in another process. If the caller resumes before that return, it must block
again to meet the completion check.

A captured caller block after the call began is required to confirm a reply.
Other returns are counted as unconfirmed and leave the call open.

Early notifications are handled according to which thread replies first:

- **The original recipient replies first.** In the PowerShell/Defender example,
  Defender wakes PowerShell before its worker finishes. Before constructing the
  graph, perfeye followed the worker's job through to its reply to PowerShell.
  That later reply ends the call.
- **A helper replies first.** Suppose A called B, and B called C. C wakes A while
  B is still running, ready to run, or waiting within its current job. If worker
  discovery did not identify a final reply, perfeye saves C's return as a possible
  completion but keeps following B. B can later wake A and close the call:

```mermaid
sequenceDiagram
    participant A as Caller A
    participant B as Thread B
    participant C as Thread C
    A->>B: Wakes B: starts the call
    Note over A: A blocks
    B->>C: Wakes C for part of the work
    C->>A: Wakes A
    Note over A,B: Save possible completion while B still has work
    Note over A: A runs, then blocks again
    B->>A: Wakes A
    Note over A,B: Complete and close the call
```

Keeping the call open because B still has work applies only when a helper,
such as C, wakes A. If B itself wakes A, perfeye closes the call unless the
worker's job was followed through to a later reply to A, as in the
PowerShell/Defender example.

A reply ends only the call it answers. If B calls C while handling A's call,
C's reply to B lets B continue; A may still be waiting for B. Each call therefore
has its own end. Once a final reply closes a call, all paths for that call stop
there.

The reply makes the caller ready to run, but it may still wait for a CPU.
Perfeye therefore saves elapsed time from the initial wake to the reply and,
when captured, to the caller's next execution. This separates time waiting for
the reply from time waiting for a CPU afterward.

#### When no reply is captured

Without a reply, perfeye can still report where the target's activity stopped,
using a **fallback** end. A target thread that blocks may still have unfinished
work for the call: it could be waiting for another thread's result before
continuing.

When no target thread belonging to the call is running or ready to run, perfeye
saves the end of the last target contribution as a possible endpoint. If a wake
resumes the same call in the target, perfeye continues following it and
reconsiders the endpoint. Contributions outside the target leave that endpoint
unchanged.

Perfeye can close the old call when the same caller starts a separate call or
the target exits, using the saved endpoint as the fallback end.

### 6. Select the longest path for each call

A call may involve several threads working at once. Perfeye selects one path
through that work, from the initial wake to the reply or fallback end. Its
**path time** is the sum of CPU, READY, and WAIT along that sequence.

The selection happens as events are read:

1. **Extend the paths.** Follow each thread's state changes and the wakes that
   connect it to other threads. When a participating thread A wakes B, the path
   through B includes A's time only up to that wake. A may keep running, but
   that is another branch.
2. **Compare alternatives at a wake.** A resumed thread may already belong to
   the call, and the waking thread may belong to it too. There are then two
   paths to the resumed thread: through its own wait, or through the thread
   that woke it. Compare their total times from the call's start to this wake.
   Keep the longer path; on a tie, keep the path through the waking thread.
   Adding both would count overlapping work and waiting twice.

   ```mermaid
   flowchart TD
       W["Same call through<br/>the waiting thread"] --> P["Compare CPU + READY + WAIT<br/>Keep the greater total"]
       C["Same call through<br/>the waking thread"] --> P
       P --> R["Continue on the resumed thread"]
   ```

3. **Recover the whole sequence.** Once the call ends, follow the selected
   states and wakes backward from its reply or fallback end, all the way to
   the initial wake. Show that sequence in time order.

These comparisons are made separately for each call, even when calls share a
worker. Paths passing step 4's continuation checks are kept separately from
rejected paths, preserving them for completed-call findings.

Path time sums the intervals included in the path. Elapsed time is the
difference between timestamps: the library saves when the call started,
when its reply arrived, and when the caller next ran. These measurements can
differ. Nested or overlapping calls can include the same work, so sums across
calls may count it more than once.

### 7. Group repeated calls and select findings

Repeated short calls can cost more than one slow call. Perfeye groups matching
paths and adds their times: forty 5 ms calls have 200 ms total path time and
rank above one 120 ms call.

To decide whether calls match, compare:

| Part of the call | Must match |
| --- | --- |
| Initial caller | Process ID. |
| End | Reply or fallback. |
| Ordered wakes and blocks | Event type, participating process IDs, and full captured stack addresses. |

Use the full user stack when available, otherwise the full kernel stack;
user and kernel stacks are compared separately. Thread IDs are ignored so
different workers in one process can handle occurrences of the same call.
Different processes remain separate.

Matching uses all captured addresses. This distinguishes callers that share a
syscall. Two displayed groups can look alike while differing in a deeper frame or
another wake or block. Calls missing a required stack are excluded from
grouping. Their measured execution still counts toward CPU usage.

**Count each call once.** The same call may appear in several target graphs.
The completed-call collector includes outer and nested calls
that passed the continuation checks, and removes duplicate views in two steps:

1. Within each graph, count calls with the same caller thread, first recipient,
   start time, and reply time once, retaining the longest path.
2. For each group, choose the target graph with the greatest summed path time.
   Use that graph for both the summary and its numbered detail.

The chosen target identifies the graph used for this finding. The reported path
time includes CPU, READY, and WAIT on threads from all processes along the path.

**Rank the groups.** Automatic mode orders completed-call groups by total path
time. Each group also reports its count, median, p95, and worst duration:
the median is the middle duration; p95 is an observed duration at least as long
as 95% of occurrences. The summary's thread sequence and CPU/READY/WAIT all
come from that one p95 occurrence, so they describe work that actually happened
together.

Explicit process selection includes fallbacks too. It chooses findings with
the greatest total, p95, and worst time, preserving both repeated costs and
isolated slow calls. These details show the most frequent thread sequence and
note alternatives.

<details>
<summary>Exact percentile and explicit-selection rules</summary>

With `n` durations sorted in ascending order, p95 selects zero-based index
`ceil(0.95 × (n − 1))`. The median averages the middle pair for an even count.
Explicit details select greatest total time, then greatest p95, then greatest
worst occurrence, up to `--top`. Duplicate choices count once; remaining places
are filled by decreasing total time. When routes vary, the most frequent route's
occurrence count is shown.

</details>

### 8. Build ordered contributions and explain their time

The report turns the selected path into thread-by-thread **steps**, then shows
which parts account for most of its time:

1. Combine consecutive states on one thread into a step. Returning to that
   thread later starts another step: `A → B → A` stays in that order.
2. Preserve the waking thread. If B wakes A but B's execution is outside the
   selected path, show B immediately before A with no assigned duration.
3. Within each step, add CPU and READY time, and combine waits with the same
   full stack. Keep different wait stacks separate so the blocking locations
   remain visible. Across repeated calls, combine matching step positions.

The summary identifies a finding; the detail explains its contributions:

| Report item | What it measures |
| --- | --- |
| Count, total, median, p95, worst | Durations across all occurrences in the group. |
| Summary thread sequence and CPU/READY/WAIT | One actual occurrence: the p95 call. |
| Detail step times and percentages | Averages across occurrences; the steps sum to average path time. |

Automatic details use the summary's p95 thread sequence. Their times are
averages, so they can differ from the summary's p95 times. Printed sums may also
differ slightly because of rounding.

To focus on the bottlenecks, expand the largest step and other steps taking at
least 20% of path time. Show the main CPU, READY, and WAIT contributions within
those steps; keep smaller steps in path order.

<details>
<summary>Evidence limits within an expanded step</summary>

The largest nonzero state total is always explained, along with other states
accounting for at least 20% of step time. For each selected state, the report
keeps the largest contributor and up to two others, each with at least 20% of
that state's time.

</details>

The summary distinguishes repeated contributions from one long interval:

| Label | Meaning |
| --- | --- |
| `most time` | The process contributing most to whichever of CPU, READY, or WAIT dominates the p95 path. |
| `largest single segment` | The longest uninterrupted interval in that path, with its captured location. |
| `call` | The stack where the caller woke the first recipient; also shown in details. |

Many short intervals can outweigh one long interval, so the first two labels
may name different processes. Process-wide CPU findings cover all execution,
including work outside these latency paths.

## Stack evidence and symbols

Scheduler events measure time; stacks locate the code involved. Measured
durations remain available when their code locations are unknown.

| Time being explained | Evidence used |
| --- | --- |
| WAIT | The blocking stack shows where the thread waited. The wake shows who ended the wait and its cause, when captured. |
| CPU | A stack captured at preemption shows code observed when the thread stopped running. |
| READY | Execution and preemption stacks of threads that ran while this thread waited for a CPU. |

A CPU stack locates code at one captured stop; function-level CPU duration
remains unknown. It is evidence for paths that reach that preemption. A path
leaving through an earlier wake uses evidence available by that wake. Repeated
full stacks are preferred, but details can also show a single capture or
unresolved addresses.

For a WAIT with no identified waking thread, the report can show the kernel
wake stack from its longest occurrence. **Interrupt context** means kernel
interrupt handling ended the wait, for example on timer expiry or I/O
completion. Perfeye attributes these wakes to interrupt handling. A wait resumed
without a captured wake has an unknown cause; differing captured causes within
a group are reported as varying.

### Which event a stack describes

A stack record may arrive after the event it describes. The reader matches it
using thread, CPU, and timestamp information. On Windows, a switch stack can
arrive when the thread next runs, even on another CPU, but describes its earlier
switch-out.

User and kernel stacks may arrive separately. Several events can request one
delayed user capture from a thread; only those events receive it, and each
retains its own kernel capture. Perfeye distinguishes stacks captured at the
event, later, or at an unknown time. Format-specific matching is explained in
the platform guides.

### Names and displayed frames

**Symbols** turn captured addresses into module and function names, sometimes
with source lines. Lookup happens after selecting what to report:

```text
Build paths and groups → Select evidence → Look up names → Format the report
```

Captured addresses determine paths and groups. Lookup is limited to selected
evidence. Separately, the Linux reader can use kernel names already in the trace
to interpret scheduler events; see [its rules](docs/linux.md#scheduler-interpretation).

Display each stack from the innermost function toward its callers: up to
**seven kernel frames followed by seven user frames**. Mark gaps where frames
were omitted. Remove known tracing and generic context-switch capture frames,
while retaining other kernel operations, interrupts, and drivers such as
win32k. Filtering may require names for more kernel frames than are ultimately
shown. Long names are shortened only on screen.

Debug information must match the executable build: an ELF build ID, or a
Windows PDB's GUID and age, identifies the required files. Unresolved output
distinguishes two cases:

- `module+offset <unresolved>`: the module is known, but no function was resolved.
- A raw address: no image mapping identifies its module.

`[nearest]` means a preceding PDB symbol was used; the function containing the
address remains unverified.

## READY competition and independent CPU usage

READY time is already part of path latency. To investigate why a runnable
thread waited, perfeye examines other execution during that time. These
observations explain the scheduling conditions; they add no time to the path.

### Who ran while the thread waited

**Direct displacement identifies the immediate replacement.** If a CPU runs
`A → B → C → A` and A was preempted, the switch proves that B replaced A.
Direct time counts B's first execution, ending when B stops or A runs again,
whichever happens first. A can resume on another CPU.

**All observed CPUs busy identifies competition during the delay.** For the
selected READY intervals:

1. Use the CPU idle records to find periods when no observed CPU was idle.
2. Merge overlapping periods to count each competing execution interval once.
3. Measure other threads' CPU work within those periods. Use a competing
   thread's stack only if its preemption occurred within the period examined.

Multiple CPUs can run simultaneously, so aggregate competing CPU time can
exceed the READY duration. The same execution can appear in both the direct
and all-CPUs-busy observations; their measurements are kept separate.

Without idle records, whether all CPUs were busy is unknown. Even with an
observed idle CPU, the cause of the delay can remain unknown: priority, CPU
restrictions, throttling, or missing data may matter. Library callers can request
these observations for selected READY intervals through `SchedulingIndex`.

### CPU usage beyond completed calls

A busy process may have no completed calls. CPU usage is therefore measured
independently: add all measured execution for each thread, then for its process,
including work outside the reported latency paths.

Percentages are relative to **one core**. One second of execution in a
10-second window is 10%; 100% is one core used throughout that window.

| CPU report field | Meaning |
| --- | --- |
| `CPU` | Total execution time and average use of one core. |
| `burst` | CPU execution between blocks, reported as p95 and worst. Preemption pauses a burst; blocking ends it. READY time is excluded. |
| `direct` | This thread's execution immediately after replacing preempted threads, measured as above. |
| `location` | The most frequent repeated full preemption stack, showing where code was observed. |
| `trigger` | A recorded waking thread associated with recurring bursts responsible for at least half this thread's CPU. |

CPU usage includes unfinished final bursts; burst percentiles use bursts ending
at a captured block.
The overview requires a repeated stack for `location`; details can also show
single captures and unresolved addresses.

The overview shows the two busiest threads per leading process. CPU details
require at least 1% average use of one core. CPU totals and latency paths include
smaller contributions too.

<details>
<summary>CPU thread and trigger selection limits</summary>

Details keep up to `--top` threads, always retaining the busiest. Each additional
thread must account for at least 20% of that process's CPU. An overview location
requires at least two matching full preemption stacks.

A burst has an identified trigger only if exactly one wake was captured between
the preceding block and first execution, and that wake has a known sender.
The report shows a trigger only when it accounts for at least two bursts and
at least half the thread's total CPU.

</details>

## Capture integrity and limits

Missing or inconsistent events can leave durations unknown and paths incomplete.
Perfeye reports trace quality alongside its findings so these gaps are visible.

Checks cover lost or out-of-order events, conflicting accounts of which thread
ran on a CPU, unexpected state changes, and failed or unmatched stack captures.
Coverage counts distinguish user stacks, kernel stacks, and switches. Unknown
wakes, unconfirmed replies, and unfinished calls show where reconstruction
lacked evidence. These counts describe input quality.

An interval stays incomplete if an endpoint is missing; measured CPU time stays
valid when only its stack is missing. Readers reject unsupported or corrupt
inputs, or expose their failure markers, and avoid matching stacks across a
known gap of lost events. Calls still open when capture stops remain unfinished.

Even a trace passing these checks has limits:

- **Wake information.** Wakes identify the sending and receiving threads. The
  associated message, file, socket, timer, or synchronization object remains
  unidentified. Interrupt wakes and resumes without captured wakes may leave
  the sender unknown.
- **Some work has no wake link.** A thread already running or READY can receive
  work without being woken. Keeping shared-worker calls separate cannot identify
  every application request.
- **Interpreting latency.** A long path may be expected work or normal waiting.
  Each finding describes the activity captured in this trace. CPU and WAIT
  remain separate measurements.

The platform guides explain reader checks. [The path guide](docs/path-findings.md)
provides further call and reporting rules.

<details>
<summary>Compatibility flag in completed-path APIs</summary>

The APIs retain an `ambiguous` flag and exclude paths with it set. Current graph
construction leaves the flag unset and keeps separate histories for different
calls meeting on a worker.

</details>

## Build, capture, and run

Build with a Rust toolchain supporting edition 2024. Analyze a trace with
automatic selection, or choose processes by their captured PIDs or names:

```sh
cargo build --release --bin perfeye
target/release/perfeye processes trace.data --top 10
target/release/perfeye analyze trace.data
target/release/perfeye analyze trace.data --pid 1234
target/release/perfeye analyze trace.data --process firefox --pid 1234
target/release/perfeye analyze trace.data --pid 1234 --from 0.5
```

`processes` lists the PIDs and names present in the trace, including Idle.
Use those PIDs even if the processes have since exited. Repeated `--pid` and
`--process` options combine their matches, counting each PID once. Name matching
ignores case and prefers exact matches; if none exist, it uses substring matches.

| Option | Meaning | Default |
| --- | --- | --- |
| `--targets N` | Maximum call groups and CPU processes in automatic mode, or processes kept with explicit selectors. | 3 |
| `--top N` | Maximum findings or CPU threads per process detail; list length for `processes`. | 3 |
| `--jobs N` | Maximum concurrent target analyses; one target is analyzed directly. | Available CPUs, capped at 4 |
| `--from SECONDS` | Window beginning this far after the trace's first event. | 0 |

`--from` starts measurement later in the trace. Perfeye still reads earlier
thread and image information and checks the whole trace. Intervals crossing
the chosen start are clipped to it. Choose a start before the interaction of
interest: starting halfway through a call can hide its request and make the
reply look like a new call.

### Automatic selection

Without `--pid` or `--process`, perfeye selects findings by two independent
criteria:

| Summary | What leads the ranking |
| --- | --- |
| `LATENCY` | Largest total path time across repeated completed calls, including nested calls. |
| `CPU USAGE` | Largest measured process CPU usage, including work with no completed call. |

For latency analysis, consider processes with a positive PID that received a
wake from another process and then ran with a captured user stack. Also analyze
the leading CPU consumers independently. Group the completed calls as described
in step 7 and rank CPU processes by all their measured execution.

With `--targets N`, show up to N latency groups followed by up to N CPU processes
using at least 1% of one core on average. Each summary entry has a matching
`[detail #N]`, in the same order. There can be 2N details; different latency
groups may use the same target graph. Fallback execution contributes to CPU
usage.

Explicit process selectors instead rank the matching processes by their
outer-call and fallback latency totals, retaining up to N target graphs.
Multiple selected targets get summaries; one selected target starts directly
with details.

CPU is green, READY yellow, WAIT magenta, and thread changes cyan. Use
`NO_COLOR=1` to disable color, or `CLICOLOR_FORCE=1` to keep it in redirected
output. Saved lab reports are always plain.

### Capture the whole interaction

Capture a short system-wide trace while reproducing the activity. A trace
limited to one process can miss the other processes it waits for and the CPU
work competing with it. Traces may contain sensitive names, paths, and stack
memory.

- [Linux](docs/linux.md): capture system-wide scheduler events with `perf`.
  The native reader analyzes uncompressed, little-endian x86-64 and arm64 traces.
  GNU `addr2line` is optional for function names and source lines in selected
  report stacks.
- [Windows](docs/windows.md): WPR with the supplied profile; uncompressed 64-bit
  ETL is readable on Windows, Linux, and macOS. Matching local PDBs supply names;
  Windows builds can download selected public PDBs.
- [macOS](docs/macos.md): native `ktrace` reader for `.atrc`; building needs Apple's developer
  tools and `ktrace` framework. From the repository root, capture as administrator:

  ```sh
  sudo /usr/bin/trace record trace.atrc --overwrite --plan custom \
    --add scheduling --add cswitch-sampling --add thread-wakeup-sampling \
    --omit Symbolication --end-after-duration 3s
  target/release/perfeye analyze trace.atrc --pid 1234
  ```

ETL analysis works across the supported platforms. Analyze Linux and macOS
formats with a build for their own platform.

## Library and implementation

The crate supplies measurements, paths, and their evidence as structured data,
returns errors, and leaves printing to its caller. The binary selects targets
and turns those results into a colored report.

The normal library workflow is:

1. Open a trace once to prepare its reader and build the TraceIndex.
2. Analyze a chosen process to construct its graph.
3. Get latency and CPU findings. Optionally examine competing execution during
   selected READY intervals or resolve names for selected addresses.

For example, this obtains latency groups and CPU usage, then adds READY
observations to the groups:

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

    // Optional: examine other threads' execution during each step's READY time.
    let scheduling = SchedulingIndex::new(trace.index());
    for group in &mut latency.patterns {
        for step in &mut group.visits {
            if step.times.ready_ns > 0 {
                scheduling.analyze_segment(trace.index(), step);
            }
        }
    }
    println!("Target CPU: {} ns; groups: {}", cpu.total_ns, latency.patterns.len());
    Ok(())
}
```

The main analysis APIs are:

| Question | API |
| --- | --- |
| What are this target's outer-call and fallback totals? | `AnalysisSummary` |
| Which completed calls and fallbacks repeat in this graph? | `latency_findings` |
| Which completed-call groups lead across several target graphs? | `LatencyCollector` |
| What steps and stacks explain a collected finding? | `latency_finding_details` |
| Which target threads used CPU, and what stacks were captured? | `cpu_findings` |
| What CPU bursts, direct displacement, and triggers were observed? | `thread_cpu_usage` |
| Which execution overlapped selected READY intervals? | `SchedulingIndex` |

`AnalysisSummary` gives outer-call and fallback totals for one target;
`LatencyCollector` builds the grouped completed-call overview across targets,
including nested calls. For collected findings, `target_pid` identifies the
graph supplying the detail. References to nodes and wakes must be used with
that graph.

Durations use nanoseconds. Internal thread IDs distinguish reused TIDs;
`TraceIndex::native_thread_id` returns the OS TID for display.

To resolve names, pass selected addresses and their process/thread identities
as `reader::SymbolRequest` values to `trace.prepared_trace().symbolicate`.
An optional callback receives lookup diagnostics. The binary handles formatting,
colors, displayed frame limits, and shortened names. API examples are available
through `cargo doc --no-deps --open`.

### Code map

| Code | Responsibility |
| --- | --- |
| `src/event.rs`, `src/reader.rs` | Common event/stack interface, trace preparation, explicit symbol requests. |
| `src/platform/` | Format readers, matching stacks to events, module and symbol lookup. |
| `src/trace_index.rs` | CPU intervals, thread/process information, trace checks. |
| `src/workers.rs` | Worker job waits, delegated work, early notifications and final replies. |
| `src/graph.rs`, `src/analyze.rs` | State/wake graphs, calls, completions, saved paths, per-target summaries. |
| `src/findings/` | Grouping, ordered contributions, CPU and optional READY analysis. |
| `src/selection.rs`, `src/report/` | Command-line selection, display, selected-stack symbol requests. |
| `src/bin/`, `scripts/platform/` | Lab workloads, platform communication/priority/clock operations, capture scripts. |

### Adding a trace format

A new reader converts its format into the common events used by TraceIndex and
graph construction. It must order events by time, distinguish thread lifetimes,
and match stacks to the events they describe. Supply switches with the outgoing
thread's next state, wakes with known senders and causes, CPU idle periods when
available, and trace errors. Leave unavailable information unknown.

The event interface supports delayed stacks. `EventConsumer::event` returns an
optional handle for attaching a stack to that event later. After matching a
capture, pass its frames and event handles to `stack`; several events can share
a delayed user capture. Also identify whether capture happened at the event or
later, and use `stack_status` for expected, unmatched, replaced, or incomplete
captures. Stop reading if the consumer returns an error.

The Linux reader reconstructs user stacks directly from captured registers
and stack memory. Platform guides give the existing formats and reader rules.

## Development and validation

```sh
cargo test
scripts/run-lab.sh rt-cpu 1
```

Linux/macOS labs capture with sudo and save each preset to fixed paths under
`lab-output/`. Rerunning a preset replaces those files. On Windows, run
`.\scripts\run-lab.ps1 rt-cpu 4` in Administrator PowerShell; it saves runs
separately. Keep matching binaries and debug files with traces used for validation.

Synthetic tests exercise state transitions and individual path rules. Saved
traces test event counts, CPU totals, contribution sums, wake order, and agreement
between summaries and details. Platform guides provide capture examples and
validation commands; [the path guide](docs/path-findings.md) covers finer call
and reporting rules.
