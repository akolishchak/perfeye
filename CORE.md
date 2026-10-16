## How perfeye works

Perfeye measures CPU usage and follows work between threads using scheduler
events. A **wake** makes a blocked thread able to run, although it may still
wait for a CPU.

A **call** is the work perfeye tracks from a selected starting wake. The thread
causing that wake is the call's **caller**. A **reply** is a wake back to that
caller from a thread followed as part of the call. Perfeye uses replies to
determine when the call finishes; work without a confirmed reply can have a
**fallback** end.

A call can involve several threads and processes. A **worker** handles work
started by other threads and may pass some of it to another worker. Perfeye
separates successive calls while following work passed between workers. These
calls describe recorded scheduling activity; their boundaries can differ from
application operations.

### 1. Measure execution and reconstruct thread states

The reader converts each platform's trace events into a common format. Its first
pass builds a **TraceIndex** containing thread identities, CPU execution
intervals, wakes, stacks, CPU idle intervals, and trace errors. User and kernel
stacks remain distinct. Reused OS thread IDs receive separate internal
identities; reports retain the original IDs.

Context switches show when a thread starts and stops running on a CPU. If B
starts at 10 ms and stops at 14 ms, B used that CPU for 4 ms. Perfeye counts
each complete execution interval once toward thread and process CPU totals,
including work outside the calls it finds. Missing interval starts have no
measured duration. Lost or inconsistent events are reported and limit which
paths can be reconstructed.

Perfeye builds a graph for each analyzed process, called the **target**. Each
graph reads the trace events again, using the TraceIndex and the worker
boundaries described in section 3. The index and worker analysis are computed
once and reused by all target graphs.

```mermaid
flowchart TB
    T["Trace events and stacks"] --> I["TraceIndex"]
    I --> W["Identify worker boundaries"]
    T -->|events read again| G["Graph for each target"]
    I --> G
    W --> G
    I --> C["Measured CPU totals"]
    G --> L["Calls and their CPU, READY, WAIT time"]
```

The graph divides each thread's time into three states:

| State | Starts | Ends | Time measured |
| --- | --- | --- | --- |
| RUN | CPU starts running the thread | CPU stops running it | CPU execution. |
| READY | Wake, or thread leaves the CPU while still able to run | CPU starts running it | Waiting for CPU time. |
| WAIT | Thread stops running because it is blocked | Wake, or CPU starts running it | Blocked time. |

Consecutive states of one thread are connected. A recorded wake also connects
the **waking thread**, which causes the wake, to the **woken thread** entering
READY. A **path** is one ordered sequence of thread states and wakes followed
for a call. One call can have several paths when its work branches between
threads. The graph starts with all target threads and adds threads in other
processes as wakes connect them to calls being followed.

Interrupt handling can wake a thread, for example when a timer expires or I/O
completes. Perfeye keeps the timing and kernel stack, but leaves the interrupted
user thread out of that wake connection. Switching the CPU between two threads
alone establishes no wake connection. If a blocked thread runs without a
recorded wake, its WAIT duration is retained with no known waking thread. Work
arriving while a thread is already RUN or READY may have no new wake transition
to follow.

### 2. Start calls and follow their wake links

A wake into the target from another process can start an **outer call**. When
the target wakes a thread in another process, that can start a **nested call**.
A wake recognized as starting new work on a worker can also start a call,
including within one process. Each call identifies its caller, first woken
thread, and starting timestamp. The caller remains the same throughout the
call; the waking thread can differ at each subsequent wake. Replies are assigned
to the calls they answer. Wakes caused by thread exit do not start new calls.

Each new call is tracked separately from unfinished calls involving the waking
or woken thread. Several calls can therefore pass through the same thread,
including overlapping calls from the same caller.

Within a call, a thread can wake another and keep running itself. This creates
branches. When branches of the same call meet at a wake, perfeye keeps the path
with the greatest accumulated CPU + READY + WAIT; on a tie, it keeps the waking
thread's path. Their times can overlap, so adding them would double-count part
of the call.

A path following a wake includes the waking thread's execution only up to that
wake. For example, if T runs from 1 to 4 ms and wakes S at 3 ms, the path through
T → S includes T's execution from 1 to 3 ms. **Path time** is the sum of the
CPU, READY, and WAIT intervals along the selected sequence. With no gaps in
the captured events, a completed path's time equals the elapsed time from its
starting wake to its reply.

### 3. Recognize workers and separate their jobs

A **job** is the work a worker handles after a wake identified as starting new
work. One call can include jobs on several workers. A worker can block between
jobs or during a job. Distinguishing these waits determines job boundaries and
which blocked time belongs to the call.

Perfeye learns where workers wait for new jobs from the TraceIndex, before
building any target graph:

1. Find a thread blocking repeatedly at the same full stack, with at least
   three frames.
2. Between two such blocks, require another thread to wake the worker and the
   worker to wake that thread back. Waking an earlier thread that passed work
   along the chain also qualifies.
3. Check whether the apparent worker was actually waiting for a reply to its
   own call. If it called the other thread first, that exchange is treated as
   replies. For an indirect reply, follow earlier wakes back to a call started
   by the waiting thread. Compare the full stack at its starting wake with the
   stack where it blocked. An exact match identifies that wait as a reply wait.

All stacks that pass these checks are retained. The same full user stack can
identify another worker in that process; kernel-stack matches apply only to
the original thread. A particular wait identified as waiting for a reply is
excluded even if its stack identifies a wait for new jobs elsewhere.
The [worker checks](docs/worker-boundaries.md#identify-receive-waits) describe
the backward search and its stopping conditions.

Using these locations, perfeye follows jobs and the work they pass to other
threads. A wake ending a wait for new jobs starts a job. Returning to that wait
ends the worker's part of the call. If another worker is still handling work
passed to it, that job continues. Its reply can reach the caller directly or
through the first worker, restoring that worker's part of the call.

Other waits during a job are treated as part of it when their captured stack
has at least three frames and the same user/kernel kind as one of the worker's
stacks for waiting for new jobs. This check uses the user stack when available,
otherwise the kernel stack. Missing or short stacks can prevent recognition;
ordinary call tracking still applies to unrecognized workers.

#### Decide whether resumed work belongs to an earlier call

After a thread blocks, its next wake might start a different call. Continuing
the earlier call through that wake could include the new call's time. When a
wake ends a wait, a path through that wait can be used to report a completed
call if it passed the earlier checks and at least one condition holds:

- The wait is inside the worker's current job.
- The waking thread brings a path from the same call that passed these checks
  at earlier waits.
- The waking thread is unknown and the waiting thread has no repeated wait
  at this full stack in the trace.

The last rule allows continuation when the waking thread is unknown and no
recurring wait suggests a boundary between calls. A path that fails a check
remains stored but cannot later be used to report a completed call. Another
path for the same call can still qualify. Perfeye keeps the two cases separately
when choosing the longest path, preserving the qualifying path.

### 4. Determine replies, delegated completion, and fallback ends

To complete a call, perfeye looks for a reply to its caller. The reply must come
from a thread connected to the call through recorded wakes. The caller must
have blocked since starting the call and still be blocked when the reply
arrives. Which reply ends the call depends on the work still pending.

#### When work was passed to another thread

The first woken thread may wake the caller before another worker finishes.
If worker analysis identified a later reply from work passed to that worker,
the later reply determines the call's end. The earlier wake leaves the call open.

This captured PowerShell/Defender exchange shows why. Each arrow is a recorded
wake:

```mermaid
sequenceDiagram
    participant P as PowerShell
    participant D as Defender dispatcher
    participant W as Defender worker
    P->>D: Starts the call
    D->>W: Passes work to the worker
    D->>P: Early wake
    Note over P: Blocks waiting for the worker's reply
    W->>P: Reply ending the call
```

Following the worker includes the work pending after the initial reply. [Delegated reply example](docs/worker-boundaries.md#captured-example)

When no later worker reply was identified, a reply from the first woken thread
closes the call. If another thread replies, perfeye checks the first woken thread:
while it is still RUN, READY, or waiting within its job, this reply is saved as
a possible call end and that thread's work is followed further. Otherwise,
the reply closes the call.

A saved end can be reported if its path passes the continuation and stack checks.
A later reply can provide another end and close the call; the earlier saved end
remains available.

Nested calls have their own ends. For A → B → C, C's reply to B ends B's call
to C while A may still be waiting for B. Once a final reply closes a call,
all its branches stop. Later wakes leave its end unchanged.

The caller may still need a CPU after the reply wakes it. Perfeye saves both
the time to the reply and, when observed, the time until the caller runs again.

#### When no reply is captured

An outer call can have a **fallback** end at its last followed target activity.
When all target threads working on the call have blocked, perfeye saves the
end of the last target contribution. This remains a possible end because
the target may be waiting for another thread's reply. If the same call resumes
in the target, the end is reconsidered. Work elsewhere leaves it unchanged.

A separate new call from the same caller confirms the saved end, unless
an identified worker reply for the old call is still pending. Target-process
exit also confirms the saved end. The call's time stops at that saved point,
even if confirmation arrives later. Calls still open when the trace ends remain
unfinished.

From a saved reply or fallback end, perfeye follows the chosen thread states
and wakes backward to the initial wake. Reversing the sequence gives the full
path in time order, including work in other processes.

### 5. Group repeated calls and rank their total time

Repeated short calls can cost more than one slow call. Perfeye groups matching
paths and adds their times: forty 5 ms calls have 200 ms total path time and
rank above one 120 ms call.

Calls match when these parts agree:

| Part of the call | Must match |
| --- | --- |
| Caller | Process ID. |
| End | Reply or fallback. |
| Ordered wakes and blocks | Event type, participating process IDs, and full captured stack addresses. |

Matching uses the full user stack when available, otherwise the full kernel
stack, keeping the two kinds distinct. Thread IDs are ignored so workers in
one process can handle occurrences of the same call. Different processes remain
separate. Symbols are unnecessary for matching; names can be resolved later for
selected evidence.

Full-stack matching distinguishes calls that share a syscall but have different
calling code. Groups may look alike in a report because a deeper frame or
another wake or block differs. Calls missing a required stack are excluded from
grouping; their measured CPU usage remains counted.

The same call can appear in several target graphs. To count each occurrence
once, perfeye first removes duplicate paths within a group in each graph:
the caller thread, first woken thread, start time, and reply time must match,
and the longest path is kept. For each group, it then chooses the target graph
with the greatest summed path time. That graph supplies the entire finding.

The target identifies which graph supplied the finding. Its path time includes
CPU, READY, and WAIT on every process along the path. Separate calls, including
nested calls, can overlap and include the same work; totals across groups are
therefore not additive.

Automatic mode ranks completed-call groups by total path time. It selects an
actual occurrence at the group's 95th percentile, keeping that occurrence's
path and CPU/READY/WAIT together. Explicit process analysis includes fallbacks
and also selects findings for unusually slow individual calls. See
[Reading the report](README.md#reading-the-report) for statistics, display
choices, and CPU competition evidence.
