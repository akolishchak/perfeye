# Worker and delegated-job boundaries

Worker discovery runs once over the recording's inventory; target graphs reuse
its result. It uses thread identities, explicit wakes and full raw stacks.
Symbols and process names are not needed.

## Recognition

1. Find repeated blocking stacks on a thread (at least three frames). Between
   two occurrences, require a known incoming wake and a captured wake back to
   that caller or an earlier caller in the recorded delegation chain.
2. Retain every demonstrated receive stack, rather than just the shortest one.
   The same full user stack can identify that receive loop on another thread
   in the same process. Kernel stacks are not shared across threads; user stacks
   are not shared across processes.
3. Exclude condition rechecks. If the thread first called the proposed caller
   before receiving a call from it, treat that recurring exchange as a client's
   reply wait rather than learning it as a worker receive loop.
   Also follow captured wakes backward from the waking thread, stopping at the
   waiting thread's preceding blocking wait. Preemptions do not end this search.
   If the chain reaches an outgoing wake whose
   full raw stack equals the blocking stack, the incoming wake is a reply.
   Exclude that individual wait from receive-wait classification, including
   when its stack was learned on another thread. The same stack can serve
   different roles on different occasions.
4. Walk waits and wakes in time order. An explicit wake of a thread at a learned
   receive wait starts a job: save the activation, caller and calling job.
   Returning to a receive wait ends that thread's branch. Other sufficiently
   captured blocking stacks inside the job remain internal waits.

## Delegation and completion

For A → B → C, retain the original A → B job on C's branch. B can acknowledge A
and return to its receive queue before C finishes. Its acknowledgement does not
complete the original job when the recording contains a later delegated return.

A final result can return C → A, or C → B → A. In the second case, restore B's
original job when C wakes it, even if B is already back at its receive wait.
Finish at the recorded final wake of A. Keep the saved predecessor indices so
the reconstructed route includes B and C's timed work.

Once a delegate has returned the result, later wakes cannot extend that completed
job. A new activation starts a separate job, including overlapping calls from the
same caller. Idle receive waits do not carry old job histories. Process exit does
not override these boundaries or turn a process lifetime into one job.

Untrained or short-stack cases keep the existing graph boundary rules. An
unconfirmed helper notification can be saved separately without closing the
callee's continuing work. Recognition is evidence-based, not a universal job
identifier: missing receive stacks or handoffs can still prevent reconstruction.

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
