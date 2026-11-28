## How perfeye works

Perfeye measures how threads spend time on the CPU, waiting for a CPU, and
blocked. Scheduler events provide those intervals. Perfeye then uses wakes
and captured stacks to reconstruct the work that connects them.

A **wake** makes a blocked thread able to run. A **call** is the work perfeye
follows from a selected starting wake; the thread causing that wake is its
**caller**. The work can spread across threads and processes. A **path** is one
ordered sequence of thread states and wakes through that work.

Call boundaries are inferred from scheduling activity and can differ from
the boundaries of application operations.
The following sections explain the evidence used and the choices made when
that evidence is incomplete.

### 1. Measure execution and reconstruct thread states

The reader converts each supported trace format into common scheduler events.
Context switches show when a thread starts and stops running on a CPU. If B
starts at 10 ms and stops at 14 ms, B used that CPU for 4 ms. Perfeye counts
each complete execution interval once toward thread and process CPU totals,
including work outside the calls it finds. An interval without a recorded
start has no measured duration.

If the analysis window starts at 12 ms in this example, the CPU overview
counts the remaining 2 ms. CPU details for the selected processes require
both switches inside the window. Those details end when all selected processes
have exited or the trace ends.

Switches and wakes divide each thread's time into three states:

| State | Starts | Ends | Time measured |
| --- | --- | --- | --- |
| RUN | CPU starts running the thread | CPU stops running it | CPU execution. |
| READY | Wake, or thread leaves the CPU while still able to run | CPU starts running it | Waiting for CPU time. |
| WAIT | Thread stops running because it is blocked | Wake, or CPU starts running it | Blocked time. |

Consecutive states describe one thread's activity. A wake connects the
**waking thread**, which causes the wake, to the **woken thread** entering
READY. These connections allow a path to follow work between threads.

Some wakes occur in interrupt handling, for example when a timer expires or
I/O completes. The thread interrupted on that CPU may have been doing unrelated
work. Perfeye retains the wake's timing and kernel stack while leaving that
thread out of the connection. A CPU switch alone supplies no wake connection.
If a blocked thread runs without a recorded wake, its WAIT duration is retained
with no identified waking thread. Work arriving at a thread already RUN or
READY may have no wake transition to follow.

The first pass builds a **TraceIndex** containing thread identities, execution
intervals, wakes, stacks, CPU idle intervals, and trace errors. User and kernel
stacks remain distinct. Reused OS thread IDs receive separate internal
identities; reports retain the original IDs. Lost or inconsistent events are
reported and limit which paths can be reconstructed.

The selected processes form one **target**. A single graph tracks all their
threads and follows calls into processes outside that set. Calls retain the
identity and contribution of every participating process. The graph reads
the events once more, using the TraceIndex, reply checks, and worker information:

```mermaid
flowchart TB
    T["Trace events and stacks"] --> I["TraceIndex"]
    I --> W["Identify replies and worker boundaries"]
    T -->|events read again| G["One graph for the selected processes"]
    I --> G
    W --> G
    I --> C["Measured CPU totals"]
    G --> L["Calls and their CPU, READY, WAIT time"]
```

The interceptor analysis uses the TraceIndex directly. It follows wakes
backward from the end of each application wait and measures the interceptor's
share of that wait. [Interceptor contribution](docs/direct-interceptor-contribution.md)

### 2. Start calls and follow their wake links

The starting wake gives a call a caller, a first woken thread, and a start
time. Subsequent wakes can carry the work to more threads. The caller remains
fixed throughout the call; the thread causing each subsequent wake can change.

The target determines which starting wakes the graph considers:

- A process outside the target waking a selected process can start an **outer call**.
- A wake identified as starting a new worker job can start a call when its
  caller is outside the target. Section 3 explains how jobs are identified.

Wakes between selected processes are internal target activity within an
existing call.

A thread can handle several calls during a trace. When a wake starts a new
call, perfeye tracks it separately from unfinished calls involving the same
threads. This also allows overlapping calls from the same caller.

Within a call, B may wake C and later block. When C wakes B, perfeye can reach
B through its wait or through C's activity. Both paths cover the same elapsed
time from the call's start. Perfeye follows C's path to show the activity that
ended B's wait. That time is counted once. Each call is handled separately.

A path that leaves a running thread through a wake includes execution only up
to that wake. For example, if T runs from 1 to 4 ms and wakes S at 3 ms, the
path through T → S includes T's execution from 1 to 3 ms. If T is preempted
at 4 ms, its stack at that instant is too late to identify what it was executing
before the wake.

**Path time** is the sum of the CPU, READY, and WAIT intervals along the selected sequence. With
no gaps, a completed path's time equals the elapsed time from its starting
wake to its reply.

#### Distinguish replies from new calls

A wake back to the caller can be a **reply** to work already being followed.
Perfeye checks for replies before treating a wake as the start of new work.
For a call being tracked, it looks for a wake back to its blocked caller along
the call's wake links. Section 4 explains which reply ends the call. Wakes
caused by thread exit do not start calls.

Reply checks also run before graph construction. They help recognize replies
even where a target graph has not tracked the original call. Starting at a
wake that ends a wait, perfeye follows earlier wakes backward to see whether
the waiting thread began the exchange. If it finds an outgoing wake from that
thread with the same full stack as its blocking stack, it identifies the
incoming wake as a reply. The graph uses this result to avoid starting a call
in the reverse direction. Worker identification also uses it to distinguish
waiting for a reply from waiting for new work.

The [detailed reply checks](docs/worker-boundaries.md#identify-receive-waits)
describe the backward search and its stopping conditions.

### 3. Recognize workers and separate their jobs

A **worker** handles work started by other threads. Each piece of work it
handles is a **job**; one call can involve jobs on several workers.

Recognizing workers serves two purposes. It lets perfeye follow work passed
to another worker through that worker's final reply, even if the caller was
woken earlier. Recognizing when a worker finishes a request and returns to
waiting for new work tells perfeye where that worker's contribution to the
call ends. The example in section 4 shows a caller receiving an initial reply
and then waiting for a worker's completion event.

#### Find where a worker waits for its next job

A worker commonly returns to the same waiting loop after handling a job.
Repeated blocking at the same full stack suggests such a loop. Perfeye looks
for a cycle: the thread blocks, another thread wakes it, it wakes that thread
back, and it blocks at the same stack again. A reply to an earlier thread in
the call's wake chain also qualifies.

```mermaid
sequenceDiagram
    participant C as Caller
    participant W as Worker
    Note over W: Waiting for new work
    C->>W: Wake
    Note over W: Handles job 1
    W->>C: Reply
    Note over W: Waits for new work at the same full stack
    C->>W: Wake
    Note over W: Handles job 2
```

A caller repeatedly waiting for a service's replies can produce a similar
cycle. Perfeye excludes waits identified as waiting for replies. It also checks
who woke whom first: if the proposed worker was the first to wake the other
thread, their exchanges are excluded from worker identification.

Qualifying blocking stacks must have at least three frames, and all qualifying
locations are retained. The same full user stack can identify workers on other
threads in the same process. Kernel-stack matches apply only to the original
thread.

The same captured stack can occur when waiting for new work or waiting for a
reply. When the wake links show that the thread was waiting for a reply, that
evidence takes precedence over the stack match. Perfeye still accounts for
the wait.

#### Follow jobs through other workers

A worker can ask another worker to do part of the work. The first worker may
then wait for a new job while the second worker is still working on the
existing call. Perfeye keeps following the second worker. Its reply can reach
the caller directly or wake the first worker to continue processing.

A worker can also block during a job. Perfeye retains these waits when their
captured stack has at least three frames and the same user/kernel kind as a
known stack for waiting for new jobs. It uses the user stack when available,
otherwise the kernel stack. This is a broad check for continuing work inside
a job. Missing or short stacks can prevent recognition; ordinary call tracking
still applies to unrecognized workers.

The [worker checks](docs/worker-boundaries.md) describe how jobs and their
delegated replies are reconstructed from the TraceIndex.

#### Keep separate jobs out of one call's latency

A worker can block during a job, or after completing it while waiting for a
new job.
Continuing a call through a wait between jobs could include both idle time
and the next job in its latency.

Perfeye checks each wait before using a path in completed-call ranking.
Continuation is allowed when at least one of these applies:

- **The wait is inside a worker job.** The job boundaries described above
  place this wait within ongoing work.
- **Recorded wakes connect the call to the waking thread.** Perfeye has
  followed wakes from the call's start to the thread that now ends the wait.
  That thread's wake connects the resumed work to the call.
- **No waking thread is identified, and no repeated wait was found.** An
  interrupt can resume work without a waking thread. In this case, perfeye
  permits continuation if the waiting thread has not been observed blocking
  more than once with the same full stack in the trace. Repetition may indicate
  a loop waiting for new jobs. Allowing continuation in its absence is an
  assumption; missing stacks can also hide repetition.

The checks apply from the call's start forward in time, including every wait
on the path through the waking thread. Once a path fails, it remains stored
but is excluded from completed-call ranking. Another path for the same call
can still qualify. Passing and failing paths are kept separate when selecting
the path through a wake, preserving a qualifying alternative.

These checks also bound fallbacks. If a wake fails the check, that thread's
contribution ends where it blocked, before the wait. Work already passed to
another thread can still continue the call.

### 4. Determine replies, delegated completion, and fallback ends

A reply is a wake of the caller caused by a thread followed as part of the
call. The caller must have blocked since starting the call and still be
blocked when the reply arrives. A reply can arrive while other work in the
call is unfinished, so perfeye considers that work when choosing the end.

#### When work was passed to another thread

If worker recognition identified a later reply from delegated work, that
reply supplies a completed path. An earlier wake leaves the call open.

In this sequence, the caller receives an initial reply, then waits for an
event that the worker signals when its work is complete. Each arrow is a
recorded wake:

```mermaid
sequenceDiagram
    participant C as Caller
    participant H as Request handler
    participant W as Worker
    C->>H: Starts the call
    H->>W: Passes work to the worker
    H->>C: Initial reply
    Note over C: Blocks waiting for completion
    W->>C: Signals completion
```

Following the worker includes the work still pending after the initial reply.
[Delegated reply example](docs/worker-boundaries.md#delegated-reply-example)

When no later worker reply is known, a reply from the first woken thread
closes the call. A reply from another thread may arrive while the first woken
thread is still working: RUN, READY, or waiting within its job. Perfeye saves
that reply as a possible end and keeps following the continuing work.
Otherwise, the reply closes the call.

Keeping the possible end preserves the observed response to the caller.
Following the continuing work allows a later reply to supply another end.
Both saved ends can be considered for reporting if their paths pass the wait
and stack checks. A delegated reply ends the returning branch. Other branches
still working on the call continue until their own replies or worker receive
waits. Each later reply supplies another path; the saved paths share their
earlier states. The call closes when these branches have finished.

Nested calls have their own ends. For A → B → C, C's reply to B ends B's call
to C while A may still be waiting for B.

After a reply, the caller may still wait for a CPU. Perfeye saves both the time
to the reply and, when observed, the time until the caller runs again.

#### When no reply is captured

For an outer call, perfeye can use the end of its last target activity as a
**fallback** end. When all target threads working on the call have blocked,
it saves that point as a possible end. Blocking could mean the target is
waiting for another thread's reply, so the point remains provisional.

When the caller starts a new call, perfeye checks whether a worker is still
expected to reply to the previous call:

- If so, perfeye keeps following the previous call until that reply.
- Otherwise, perfeye ends the previous call at the saved point.

Exit of all selected processes also confirms the saved end. The reported
duration stops at the saved point, even when confirmation comes later.

The target may pass work to a helper in another process and then block. If
the call is reported as a fallback, it ends at the target's last activity,
even if the helper keeps working on the call.

Stopping capture provides no evidence that work finished. Calls still open
at the end of the trace remain unfinished.

### 5. Group repeated calls and rank their total time

First retain paths where the selected target and work it invokes account for
at least 5% of CPU + READY + WAIT time. For A → target → helper → target → A,
the target and helper contributions count. Once work returns to an outside
caller, that caller's subsequent work is outside the target's contribution.
Each path is checked separately.

A reply can resume a different outside thread. Perfeye recognizes that return
when its full stack matches a completed reply from the same process; kernel-only
matches also require the same thread. The recipient's later work is excluded
from the target's share, including when that thread also acts as a worker in
other exchanges.

Repeated short calls can accumulate substantial time. Perfeye groups matching
paths and adds their times: forty 5 ms calls have 200 ms total path time and
rank above one 120 ms call.

Calls belong to the same group when they have the same caller process and
the same sequence of wakes and blocks. At each step, the participating process
IDs and full captured stacks must match. Calls ending with a reply are grouped
separately from calls ending with a fallback.

Full-stack matching separates calls that share a syscall but have different
calling code. Matching uses the user stack when available, otherwise the
kernel stack, keeping the two kinds distinct. Calls handled by different
workers in the same process can match. Within the group, perfeye counts how
many calls followed each sequence of threads.

Matching uses addresses, so symbols are needed only for selected evidence
being displayed. Groups can look alike in a report when a deeper frame or
another wake or block differs. Calls missing a required stack are excluded
from grouping; their measured CPU usage remains counted.
The [grouping rules](docs/path-findings.md#7-group-repeated-calls-and-rank-them)
give the exact occurrence matching criteria.

The path time includes CPU, READY, and WAIT on every process in that path.
Separate calls, including nested calls, can overlap and include the same work;
totals across groups are therefore not additive.

Automatic mode ranks completed-call groups by total path time and shows the
thread sequence of the call at the group's 95th percentile (p95). Explicit
process analysis also ranks by total path time, includes fallbacks, and shows
the most frequent thread sequence in each group. [Reading the report](README.md#reading-the-report)
