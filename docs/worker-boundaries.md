# Worker and delegated-job boundaries

A **worker receive wait** is a repeated blocking site where a thread waits for
its next job. An **internal wait** occurs after a job starts and before it ends.
Distinguishing them prevents a completed job from absorbing the worker's idle
time and subsequent jobs. This discovery runs once over the trace's
TraceIndex; the joined graph reuses it. It uses thread identities, explicit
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

## Delegated reply example

Suppose a caller starts a request, a dispatcher passes it to a worker, and the
caller blocks again after receiving an acknowledgement.

```text
Caller → Dispatcher         Request
Dispatcher → Worker         Delegated work
Dispatcher → Caller         Acknowledgement
Worker → Caller             Result
```

The worker's result ends the call. Both the dispatcher and worker contribute
to the reconstructed sequence. The dispatcher can return to its receive loop
after the acknowledgement while perfeye continues following the worker.

In a chain `A → B → C → A`, the last wake can be an indirect reply to A. If the
backward search reaches A's outgoing wake and its full stack matches A's
blocking stack, perfeye treats the wake as a reply. That keeps A's later
timer-triggered work from being attached to this request.

## Verify on saved traces

Run `cargo test` for tests covering receive loops, delegation, overlapping jobs,
replies, and wait boundaries. Use a trace you recorded to check that the
reported route matches its timed steps.

```sh
PERFEYE_REPORT_TRACE=path/to/trace.etl cargo test --release --bin perfeye \
  recorded_report_routes_match_their_timed_steps -- --ignored
```

The [Linux](linux.md#labs-and-checks) and [Windows](windows.md#capture-labs)
guides show how to capture test workloads.
