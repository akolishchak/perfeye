# Worker and delegated-job boundaries

A **worker receive wait** is a repeated blocking site where a thread waits for
its next job. An **internal wait** occurs after a job starts and before it ends.
Distinguishing them prevents a completed job from absorbing the worker's idle
time and subsequent jobs. This discovery runs once over the recording's
inventory; every target graph reuses it. It uses thread identities, explicit
wakes, and full raw stacks, not symbols or process names.

## Identify receive waits

1. Find repeated blocking stacks on a thread, with at least three frames. Between
   two occurrences, require a known incoming wake and a captured wake back to
   that caller or an earlier caller in the recorded delegation chain.
2. Retain every demonstrated receive stack. The same full user stack can identify
   the receive loop on another thread in the same process. Kernel stacks are
   thread-specific; user stacks are not shared across processes.
3. Exclude condition-recheck notifications. Also distinguish a caller's reply
   wait from a worker's receive wait: if the thread called the proposed caller
   before receiving a call from it, that recurring exchange is a reply wait.
4. Check individual waits for indirect replies. Follow captured wakes backward
   from the incoming waker, stopping at the waiting thread's preceding blocking
   wait. Preemptions do not end the search. If the chain reaches an outgoing wake
   whose full raw stack equals that blocking stack, the incoming wake is a reply.
   Exclude this occurrence from receive-wait classification, even if its stack
   was learned as a receive site on another thread. One stack can serve different
   roles on different occasions.

## Reconstruct jobs

Replay waits and wakes in timestamp order. An ordinary explicit wake at a learned
receive wait starts a job; save its activation, caller, and any calling job.
Returning to a receive wait ends that thread's active branch. Other blocking
stacks with at least three frames and the same user/kernel kind as its learned
receive stacks can retain the job as internal waits. Missing or short stacks do
not establish that distinction.

For A → B → C, retain A's original call on C's branch. B can acknowledge A and
return to its receive queue before C finishes. If a later delegated return is
recorded, B's acknowledgement is not the final completion. The result can return
C → A or C → B → A. In the second case, restore B's original job when C wakes it,
even if B was back at its receive wait. Save the exact predecessor indices so
the reported route includes B and C's work in order.

After a result returns, later wakes do not extend that completed job. An ordinary
repeat reply without new delegated work does not move its end. New activations
start separate jobs, including overlapping calls from the same caller. Idle
receive waits do not carry old jobs; process exit does not turn a process
lifetime into one job.

Unrecognized cases use the graph's normal call rules, described in
[the path algorithm](path-findings.md). An unconfirmed helper notification can
be saved separately without closing the original recipient's continuing work.
Missing receive stacks or recorded handoffs can prevent job reconstruction;
this is not a universal application-request identifier.

## Captured example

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

## Check with recorded data

Run `cargo test` for worker and reply checks. The platform guides explain how
to capture lab workloads and run the report checks on a supplied trace.
