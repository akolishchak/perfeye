## How perfeye works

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
An ordered sequence through these links is a **path**. When a path follows a
wake to another thread, it includes the waking thread's execution up to the
wake's exact timestamp. That thread may keep running on another branch.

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
thread's blocked state before the wake, from the waking thread, or both.
With continuous records, paths of one call reaching the same wake have equal
CPU + READY + WAIT totals, and perfeye retains the waking thread's path.
Different calls remain separate.

Once a reply or fallback end is identified, perfeye follows the selected states
and wakes backward across threads, all the way to the initial wake. The resulting
sequence is displayed from start to end.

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

### 6. Group repeated calls and select findings

**Path time** is a call's CPU + READY + WAIT along its selected sequence.
For a continuously tracked completed call, this equals elapsed time from
initial wake to reply.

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
Separate calls may overlap and include the same work, so sums across calls may
count that work more than once.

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
