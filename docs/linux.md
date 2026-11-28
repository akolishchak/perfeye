# Linux capture and analysis

Perfeye reads uncompressed, little-endian `perf.data` traces on x86-64 and
arm64. It parses the container and scheduler tracepoints directly, using layouts
stored in the trace rather than the analysis host's kernel field offsets.
Recorded user stacks are unwound in-process with `framehop`, using register and
stack snapshots, memory mappings, and matching ELF unwind information.

`perf` is required for **capture**, not analysis. GNU `addr2line` is optional for
function names and source lines selected for display; install GNU binutils if
those are needed. Without it, analysis still works with unresolved addresses.
Python and libtraceevent are not runtime dependencies.

## Record an application

From the repository root, capture a 10-second system-wide trace while
reproducing the activity:

```sh
./scripts/capture.sh trace.data 10
cargo run --release --bin perfeye -- analyze trace.data
```

The script saves kernel symbols alongside the trace and refuses existing output
filenames. To capture directly with `perf` instead:

```sh
cargo build --release --bin perfeye
sudo perf record -a -o trace.data --call-graph dwarf,8192 \
  -m 1024 -c 1 --clockid mono --sample-cpu --timestamp \
  --no-buildid-cache --buildid-all \
  -e sched:sched_switch -e sched:sched_waking -e sched:sched_wakeup_new \
  -- sleep 3

target/release/perfeye processes trace.data --top 10
target/release/perfeye analyze trace.data
target/release/perfeye analyze trace.data --pid 1234
```

Choose a PID from the trace, not a later process list. System-wide capture
includes external dependencies and CPU competition. These events request stacks
at scheduler switches and wakes; they do not enable periodic CPU sampling.
Buffers are 1,024 pages **per CPU**, and each user-stack snapshot can contain up
to 8 KiB. Capture cost grows with scheduler activity; start with short windows.

Capture needs permission to access scheduler tracepoints. The lab launcher uses
sudo without changing system security settings; analysis runs unprivileged.
Traces contain stack memory and can include sensitive data.

## Keep matching symbols and binaries

Keep captured executables and their debug files at their recorded locations.
`--buildid-all` stores image build IDs; perfeye refuses to unwind or symbolize
using a local image with a proven mismatch. Older traces without build IDs
remain readable but cannot detect a binary rebuilt in place.

For kernel names, save the symbol table on the capture host while the same
kernel is running, before rebooting:

```sh
sudo cat /proc/kallsyms > trace.data.kallsyms
chmod 600 trace.data.kallsyms
```

This companion file is optional; the capture script and lab launcher save it automatically.
Zero/hidden addresses cannot resolve frames. Kernel names also support decoding
of the specific preemption and socket-notification cases below. User function
lookup through `addr2line` remains lazy: only selected report addresses are sent
to it. See [the README](../README.md#code-quick-start) for explicit symbol lookup
in code.

Missing files, build-ID mismatches, incomplete unwind information, the stack
snapshot limit, and unavailable debug data can reduce stack coverage even with
complete scheduler events. Raw stack addresses still support grouping.

## Scheduler interpretation

| Recorded event | Meaning used by perfeye |
| --- | --- |
| `sched_switch` | Close the outgoing RUN and start the incoming RUN. Blocked switch-out opens WAIT; runnable switch-out opens READY. |
| Preemption flag | Mark involuntary preemption. Certain unflagged return-to-user rescheduling stacks also qualify; other runnable switches remain unclassified. |
| `sched_waking` | Record the waking context and stack; make the recipient READY. |
| `sched_wakeup_new` | Activate a newly created task. |
| Interrupt-context wake | Retain timing and kernel wake evidence without linking the interrupted user thread or its user stack. |
| Switch to/from TID zero | Begin/end scheduler-idle ownership, using a separate idle identity per CPU. |
| Thread/process metadata | Supply IDs and names without using function symbols. |

`sched_waking` precedes completion of wakeup/enqueue processing, so READY includes
that processing as well as waiting for a CPU. The later `sched_wakeup` may be
emitted in another context and is not substituted as the waker. See the
[Linux scheduler tracepoints](https://github.com/torvalds/linux/blob/v6.8/include/trace/events/sched.h).

Switch stacks belong to the outgoing thread; wake stacks belong to the waking
context. Both are point observations. A preemption stack does not identify the
code responsible for the whole preceding RUN interval.

An unflagged runnable switch is recognized as preemption only when the direct
kernel caller of `schedule` is `irqentry_exit_to_user_mode`,
`syscall_exit_to_user_mode`, or `exit_to_user_mode_loop`. This avoids treating
voluntary scheduling deeper in a call as return-to-user rescheduling. Missing
or unfamiliar kernel frames leave it unclassified. The relevant kernel code is
in the [return-to-user loop](https://github.com/torvalds/linux/blob/v6.8/kernel/entry/common.c)
and [scheduler](https://github.com/torvalds/linux/blob/v6.8/kernel/sched/core.c).

During exit, a sample's thread or process ID can be unavailable (`-1`, encoded
as `4294967295`). The reader recovers the TID from the tracepoint context and
the PID from COMM, FORK, EXIT, or earlier scheduler samples. EXIT metadata
remains usable for the final switch. Missing ownership stays unknown; it does
not assume TID equals PID. Other ownership conflicts remain errors.

These events do not encode a general wake reason. Context flags identify hard
interrupts, soft interrupts, and NMI execution. A wake without an identified
thread or context remains unknown, not automatically a timeout. Kernel wake
stacks can describe I/O completion but do not identify the particular request
or measure device latency. CPU occupancy is scheduler ownership by non-idle
threads, not a separate measurement of hardware sleep or interrupt execution.

### Socket condition rechecks

A Unix-domain socket read can free send-buffer space and notify a peer waiting
for incoming data. The peer checks its condition and blocks again; this does
not deliver a request or reply.

When the peer's blocked kernel stack contains `unix_stream_data_wait` and its
wake stack contains `unix_write_space`, the reader classifies the notification
as a condition recheck. It cannot start or complete a call. Inside an existing
call, its state timing and dependency remain; at the initiating caller, it does
not carry that same call into subsequent caller work. The remembered read wait
is cleared on wake or switch-in. A writer waiting for buffer space retains its
ordinary wake semantics.

The check requires matching resolved kernel frames at both events. Without
these stacks the wake remains unclassified. If a real reply arrives while the
caller is already runnable, no reply wake is recorded; the outer call may use a
fallback boundary instead. General call rules are in
[the path algorithm](path-findings.md).

## Integrity and replay

The reader checks header/feature tables, record sizes, sample layouts, and
bounded timestamp ordering. Loss, throttling, malformed records, unsupported
layouts, compressed traces, and timestamp regressions stop analysis.

During the initial read, the reader converts records into common events and
reconstructs captured user stacks. It sends these to the TraceIndex while also
saving them in a private temporary file. The joined graph reads that file once,
avoiding repeated decoding and stack reconstruction from `perf.data`. Analysis
does not run `perf script`.

Initial intervals without a known start are incomplete. No loss or continuity
errors does not guarantee every stack unwound or every application request
created a scheduler wake.

## Labs and checks

From the repository root:

```sh
scripts/run-lab.sh rt-chain 1
scripts/run-all-labs.sh 1
cargo test
cargo test native_perf_reader
```

The single launcher builds optimized binaries, starts lab processes blocked,
starts capture, waits for perf's acknowledgement, and releases the workload.
It saves `<preset>.data`, `.data.kallsyms`, PID/log files, and a report under
`lab-output/`. The same preset's files are **overwritten on its next run**; save
copies and the matching binary before rebuilding. The lab uses Unix-domain
sockets; READY tests lower worker priority while pressure threads retain normal
priority. The capture includes a short interval around the requested workload.

Native-reader tests use manufactured traces to check decoding, replay, and
stack ownership without tracing permission. Saved-trace report checks can
also run without capture privileges:

```sh
PERFEYE_REPORT_TRACE=lab-output/rt-chain.data cargo test --release --bin perfeye \
  recorded_report_routes_match_their_timed_steps -- --ignored
```

These check report consistency, not capture overhead or every workflow. Live
traces are needed to evaluate event loss and stack coverage on a particular
kernel and workload.
