# How perfscan builds and reports latency paths

1. **Read the inventory.** Record thread identities, CPU intervals, wakes and
   their raw stacks. Identify repeated wait sites and demonstrated worker jobs.
   This information is shared by the target graphs. See
   [worker boundaries](worker-boundaries.md) for the detection rules.
2. **Build a graph for each target process.** Replay events in time order. Track
   every target thread and other threads reached through recorded wakes. Each
   interval is RUN, READY or WAIT. A request stores its initial wake, calling
   thread and called thread; its history follows the intervals and wake links.
3. **Start separate calls.** An external wake into the target can start a
   request. A demonstrated new worker job or a target calling another thread
   can also start an independent, nested call. Recognized replies return to
   existing callers. Different requests reaching the same interval retain
   separate histories.
4. **Choose predecessors at each wake.** The recipient's preceding WAIT and the
   waking thread's history can both reach the new READY interval. For each
   request, retain the predecessor with the greatest accumulated time. Keep a
   separately linked branch when the longer branch includes unmatched recurring
   waits. Save the exact predecessor interval and history index. Overlapping
   branch durations are not added together.
5. **Apply call boundaries.** Returning to a learned worker dispatch wait ends
   that job's branch. Internal job waits retain it. A dispatcher's early reply
   leaves a delegated worker's later reply available. A result returning through
   the dispatcher restores its original job. A helper's unconfirmed notification
   can be saved separately while the original callee continues working. Idle
   receive waits end the worker branch; later jobs do not extend it.
6. **Save completed and unfinished calls.** A recorded wake back to the original
   waiting caller supplies a completion candidate. Nested calls and separate
   returns are saved independently. A request without a confirmed return can
   become a fallback at its last active target interval. Starting another
   request preserves other unfinished histories.
7. **Reconstruct each candidate.** Starting at its saved end, repeatedly follow
   predecessor links back to the initial wake. This walks the whole stored
   chain, including dependencies outside the target. Reverse it into time order.
   The latency is the sum of the selected RUN, READY and WAIT intervals.
8. **Group and rank the completed calls.** A group uses the caller PID and the
   ordered participant PIDs and full raw wake/block stack signatures. Repeated
   observations of the same call are counted once. When several target graphs
   provide views of a group, use the view with the greatest summed call time.
   Rank groups by that total. The summary and its numbered detail use the same
   occurrences and actual p95 route. Details combine adjacent intervals on one
   thread, but split at external wakes and show the waking thread before the
   resumed thread. Significant contributions receive stack detail. CPU usage
   is measured and ranked separately. The summary shows the initial caller's
   call site; each latency detail also shows its caller stack. Latency details
   describe the selected path, not the process graph that supplied it. Process
   CPU totals and stacks have their own numbered details.

Calls can be nested and share work; totals across groups are not additive. A
completed scheduler call describes recorded activity, including its waits. It
does not by itself establish that the activity caused an application slowdown.
