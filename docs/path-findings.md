# How perfeye finds latency paths

This describes the current implementation. The selected processes form one
**target**, analyzed in a single graph. A **call** starts at a recorded wake and stores the caller,
first recipient, and timestamp. Its **history** is an ordered sequence of timed
thread states and wake links. Separate calls can use the same worker.
A **raw stack** is the captured sequence of instruction addresses, before
function-name lookup.

## 1. Read the trace and identify workers

Build a `TraceIndex` of thread identities, CPU intervals, blocking stacks, and
wakes. Internal thread IDs distinguish recorded lifetimes; native TIDs are kept
for display. Full raw stacks identify recurring waits and demonstrated worker
receive loops. Worker discovery is cached once per trace and reused by analysis.
See [worker boundaries](worker-boundaries.md) for its rules.

## 2. Build one graph in timestamp order

Track every selected process's threads and external threads reached through recorded wakes.
Create an interval whenever a tracked thread changes state:

| State | Starts | Ends | Measured time |
| --- | --- | --- | --- |
| RUN | Switch-in | Switch-out | CPU execution |
| READY | Wake or runnable switch-out | Switch-in | Waiting to be scheduled |
| WAIT | Blocking switch-out | Wake or switch-in | Blocked time |

Consecutive states of one thread are linked. An ordinary recorded wake also
links the waking thread's current interval to the recipient's READY interval.
The wake timestamp limits how much of the waking interval can contribute.
The waker may continue running afterward; that later work does not precede the
recipient's activation. Interrupt or timer wakes retain their timing and kernel
stack without linking the interrupted user thread.

## 3. Start and retain separate calls

Wakes between selected processes are internal target activity. An external wake
into the target can start an outer call. A demonstrated new
worker job, or the target waking another thread, can start a separate nested
call. Recognized replies continue existing calls rather than starting reversed
ones. A notification classified as a condition recheck changes thread state but
cannot start or complete a call.

Each interval keeps a separate history for every call reaching it. If a worker
has older activity and is then woken for a new job, the new activation gets its
own history; different starts do not become one call merely because they meet
on that worker. Overlapping calls from the same caller are retained too.

## 4. Choose a predecessor within each call

At a wake, both the recipient's preceding WAIT history and the waking thread's
history can reach the new READY interval. Both cover the same elapsed time from
the call's start. Keep the waking thread's predecessor, with its exact interval
and history index, to explain the activity that ended the recipient's wait.
Each call is handled separately, and its time is counted once. A RUN cut by a
wake contributes only through that wake's timestamp.

The code also keeps histories with linked waits separate from histories that
failed a wait check. A wait remains linked when it is inside a demonstrated
worker job, its waker carries the same linked call, or it has no identified
waker and is not a recurring wait. This preserves each call's qualifying
completion candidate. Histories that lost this linked status do not enter
the collector's completed-call grouping.

## 5. Stop at job and reply boundaries

Returning to a learned worker receive wait ends that job's branch. Other
sufficiently captured waits inside the job retain it. A new activation at the
receive wait starts new work, without carrying the previous job's idle wait.

For A → B → C, B can acknowledge A before C finishes. When worker discovery
identifies the later delegated return, the acknowledgement does not end A's
original call. The result can return C → A or C → B → A; the second route restores
B's original job. An unconfirmed helper notification can be saved as a separate
candidate while the original recipient continues working.

A recorded reply to the original caller, observed blocked after the activation,
supplies a completed-call candidate. Nested calls and separate returns are saved
independently. A completed call cannot extend into the caller's later work.

Outer calls without a reply can have a **fallback** boundary: the last target
activity before all target threads carrying that call are blocked. A subsequent
independent activation from the same caller, or exit of all selected processes, confirms
that stopping point. A linked dependency returning to the target can move the
stopping point later. Ending the trace alone does not confirm completion.

## 6. Reconstruct the saved sequence

From each saved end, follow predecessor indices repeatedly back to the initial
wake, then reverse the entire sequence into timestamp order. This includes
dependencies outside the target, not just one preceding thread. Partial
intervals are clipped at the saved wake timestamps.

Path time is the sum of selected RUN, READY, and WAIT portions. It is not the sum
of all concurrently executing branches. CPU accounting is separate: each recorded
CPU interval is counted once, irrespective of how many paths contain it.

## 7. Group repeated calls and rank them

Before grouping, require at least 5% of each path's CPU + READY + WAIT time to
belong to the selected target or work it invokes, including further delegation.
Returning to an outside caller ends that contribution; its subsequent work
does not inherit the target's contribution. The same filter applies when
collecting summary groups and reconstructing their detailed occurrences.

A group compares the initial caller PID, completion mode, and every ordered
activation, blocking, waking, and completion boundary. Each boundary includes
the participating process IDs and its **full raw stack**: user frames when
available, otherwise kernel frames. The stack kind is part of the key. Missing
both kinds prevents that path from being grouped; it does not erase measured CPU.

TIDs and names are not group keys, so equivalent calls can group across workers
in the same process. Different PIDs never share a boundary signature even if
their addresses match. Preemption stacks are evidence, not grouping boundaries.
Symbols are not loaded for this comparison.

Two displayed routes can look identical yet belong to different groups: omitted
stack frames or another blocking/waking boundary can distinguish them.

`completed_latency_findings` groups completed calls, including nested calls,
from the supplied graph. Repeated saved completions with the same activation
and reply wake count once, using their longest accepted path. Separate
activations remain separate occurrences. Call samples hold references to the
graph; complete routes are reconstructed for the selected p95 occurrences.

Groups rank by summed path time. CPU/READY/WAIT are summed across the group's
occurrences. The ranking selects an actual p95 occurrence for its route. The median
averages the middle two durations for an even count; p95 selects the duration
at index `ceil(0.95 × (count − 1))` in ascending order.

## 8. Present the same finding in summary and detail

The automatic latency summary and its numbered detail use the same group and
p95 route. Summary CPU/READY/WAIT are totals across the group; detail contributions
are averages over the same occurrences. Adjacent intervals on one thread form one step,
split when another thread wakes it. If that waker is not already in the timed
sequence, insert its recorded identity before the resumed thread, without
inventing a duration for it.

All steps remain ordered; large contributions receive stack and scheduling
evidence. The summary shows the initial caller's call location, and the detail
shows its activation stack. Latency details describe the selected call, not all
activity in the joined target. Process CPU totals have separate
details. Explicit process analysis also reports fallback groups. Both modes use
the same completed-call checks and rank their eligible groups by total time.

Nested calls can cover the same work, so totals across groups are not additive.
Scheduler wakes identify who made a thread runnable, not a message or request
ID. Work arriving while a thread is already runnable can have no wake link.
Missing links and stacks limit reconstruction; a completed scheduler path alone
does not establish a user-visible slowdown.
