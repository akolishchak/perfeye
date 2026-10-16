# macOS reader

Perfeye reads `.atrc` traces on macOS through Apple's `ktrace` framework.
Building requires Apple's developer tools and the `ktrace` framework.

## Capture

From the repository root, capture a 10-second system-wide trace while
reproducing the activity, then analyze it:

```sh
./scripts/capture.sh trace.atrc 10
cargo run --release --bin perfeye -- analyze trace.atrc
```

The script requests sudo, captures switches and wakes with their stacks, and
refuses existing output files. See [Reading the report](../README.md#reading-the-report)
for the output fields.

## Reading passes

The first pass reads the trace and converts its records into common events
to build `TraceIndex`. The current reader retains only the trace's
path, not converted events. For each target graph, it reopens the trace and
converts its records again; the TraceIndex and worker information are shared,
not rebuilt.

## Scheduler checks

Context switches identify the outgoing and incoming threads. The TraceIndex
checks that each outgoing thread matches the one previously started on that
CPU; a mismatch can indicate a missing or incorrect event. A switch naming the
same thread on both sides leaves its execution interval open. Intervals without
a captured start receive no measured duration.

macOS also emits `MACH_DISPATCH` after a context switch. Perfeye checks its
thread against the incoming thread from the preceding switch. Linux and Windows
readers do not supply this additional confirmation.
