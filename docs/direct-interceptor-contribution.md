# Interceptor contribution

Perfeye measures how much of the activity leading to an application's wake
belongs to an interceptor, such as a filtering service. It measures activity
observed in the trace. Estimating the effect of removing the interceptor would
require a separate comparison.

## Select the processes

Use the names or PIDs recorded in your trace. Replace the example names below
with the application and interceptor you want to analyze.

```sh
cargo run --release --bin perfeye -- contribution trace.etl \
  --process application.exe --component interceptor.exe
```

Use `--process` or `--pid` to select the application and `--component` or
`--component-pid` to select the interceptor. Repeat the options to include
cooperating processes. Kernel work on a selected thread contributes to its CPU
time. For a dedicated worker hosted by another process, use
`--component-thread INTERNAL_ID`. This ID distinguishes thread lifetimes even
when the OS reuses a TID.

## Measure the application's blocked interval

Perfeye pairs each blocking switch-out with its first following wake before
the thread runs again. Starting at that wake, it follows the waking thread's
activity backward, stopping at the application's blocking timestamp.

When the path encounters another wait, it follows that wait's waking thread
within the block-to-wake interval. That thread's work takes the place of the
overlapping WAIT. Perfeye stops at boundaries between worker jobs. A wait
without an identified waking thread can still contribute if perfeye has
identified it as part of an ongoing worker job.

Each measured application wait is divided into interceptor CPU, READY, and
WAIT, time followed on other threads, and unattributed time. Gaps and unknown
wake sources can leave some or all of a wait unattributed.

## Read the results

- **Summed interceptor time** adds the interceptor's contribution across all
  application waits. Several waits can include some of the same activity.
- **Interceptor time with overlaps counted once** measures the portion of the
  trace timeline covered by those contributions. For intervals from 0 to 10 ms
  and 5 to 15 ms, the summed time is 20 ms and the overlap-adjusted time is 15 ms.
- **Interceptor stacks** show WAIT time by blocking location and CPU stack
  observations at switch-out. CPU stack counts show how often a location was
  observed. The CPU durations are measured separately from those observations.
- **Application wait groups** collect waits with matching block and wake
  stacks and process identities. Waits with missing boundary stacks still
  contribute to the overall totals.

Use `--top N` to limit the groups and stack locations displayed. Use
`--full-path` to show the route of the largest contribution in each group,
including activity followed on other threads. Both options preserve the
overall totals.

## Library queries

Call `Trace::interceptor_contributions` with an `InterceptorSelection`. The
query borrows the indexed trace. Use `query.totals()` for overall measurements
or `query.summary(limit)` for ranked groups and stack locations. Use
`query.waits()` to examine individual application waits and `wait.path()` to
reconstruct the timed intervals for one wait.
