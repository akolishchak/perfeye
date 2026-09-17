# Linux capture

The Linux backend reads uncompressed, little-endian `perf.data` files directly on x86-64 and arm64. Perfscan parses the container, metadata, tracepoint payloads, scheduler samples, and recorded stack snapshots itself. It uses the tracepoint layouts embedded in each recording instead of assuming the field offsets of the current kernel.

The `perf` command is required to record a trace, but not to analyze one. Analysis does not require Python or libtraceevent. User stacks are unwound in-process from the recorded registers, stack bytes, memory mappings, and ELF unwind information. GNU `addr2line` is used only when a displayed address needs a function name or source line; analysis still works with unresolved addresses when it is unavailable.

## Record and analyze

Build optimized binaries with debug information:

```sh
cargo build --release
```

The existing launcher now selects Linux recording automatically:

```sh
scripts/run-lab.sh rt-chain 1
```

It starts the lab processes blocked, begins system-wide scheduler recording, waits for perf's acknowledgment, and releases the workload. It saves `lab-output/rt-chain.data`, matching kernel symbols in `rt-chain.data.kallsyms`, and the target PID and report alongside them. The lab uses Unix-domain sockets for local interprocess communication. Background workers use a lower Linux thread priority; pressure threads keep their normal priority.

For an already-running application, record a short system-wide window:

```sh
sudo perf record -a -o trace.data --call-graph dwarf,8192 \
  -m 1024 -c 1 --clockid mono --sample-cpu --timestamp \
  --no-buildid-cache --buildid-all \
  -e sched:sched_switch -e sched:sched_waking -e sched:sched_wakeup_new \
  -- sleep 3
target/release/perfscan processes trace.data
target/release/perfscan analyze trace.data --pid 1234
```

System-wide recording preserves external dependencies and CPU competition. These commands request a stack at every selected scheduler event; they do not enable periodic CPU samples. The buffer is 1,024 pages **per CPU**, and each user-stack snapshot can contain up to 8 KiB. Recording cost grows with scheduler activity, so start with short windows.

Recording requires permission to access scheduler tracepoints. The launcher uses sudo and leaves system security settings unchanged. Analysis runs unprivileged. Recordings contain user-stack memory and may contain sensitive data.

## Scheduler meaning

| Recorded event | Meaning used by perfscan |
| --- | --- |
| `sched_switch` | Closes the outgoing RUN and starts the incoming RUN on that CPU. A blocked outgoing state opens WAIT; a runnable state opens READY. |
| Switch preemption flag | Marks an involuntary preemption. An unflagged runnable switch is also recognized when its kernel stack directly identifies rescheduling on return to user code. Other runnable switches remain unclassified. |
| `sched_waking` | Identifies the waking context and supplies its stack. The wakee becomes READY in the reconstructed graph. |
| `sched_wakeup_new` | Records activation of a newly created task. |
| Interrupt-context wake | Makes the wakee READY and retains its kernel wake stack as wait evidence. The interrupted thread is excluded from the causal route and its user stack is excluded from wake evidence. |
| Switch to/from thread ID zero | Starts/ends scheduler-idle ownership on that CPU. Each CPU's idle task gets a separate internal identity. |
| Process/thread metadata | Supplies process IDs, thread IDs, and names independently of stack symbols. |

`sched_waking` occurs before wakeup/enqueue processing finishes. Consequently, Linux READY time includes that processing as well as the subsequent wait for a CPU. The later `sched_wakeup` event can occur in a different context, so it is not substituted for the waker. These distinctions follow the [Linux scheduler tracepoint definitions](https://github.com/torvalds/linux/blob/v6.8/include/trace/events/sched.h).

Switch stacks belong to the outgoing thread. Wake stacks belong to the waking context. Both are point observations captured at the event; neither is a periodic sample. A preemption stack identifies observed code, not the code responsible for an entire preceding RUN interval.

Linux can interrupt CPU work and choose another thread just before returning from the interrupt or a syscall. This path calls `schedule()` with the ordinary scheduling mode, so the recorded state is `R`, not the flagged `R+`. Perfscan recognizes it when the direct kernel caller of `schedule` is `irqentry_exit_to_user_mode`, `syscall_exit_to_user_mode`, or `exit_to_user_mode_loop`. Requiring the direct caller avoids confusing voluntary scheduling inside a deeper call with this rescheduling path. Missing or unfamiliar kernel frames leave an unflagged switch unclassified. See the kernel's [return-to-user loop](https://github.com/torvalds/linux/blob/v6.8/kernel/entry/common.c) and [scheduling modes](https://github.com/torvalds/linux/blob/v6.8/kernel/sched/core.c).

During thread exit, either sample ID can become unavailable (`-1`, exported by perf as unsigned `4294967295`). The reader recovers the TID from the same tracepoint's context field and the process ID from recorded COMM, FORK, EXIT, or earlier scheduler samples. EXIT metadata remains usable for the final switch. If no process ownership was recorded, it stays unknown; the reader does not assume that the TID is also the process ID. Other thread-ownership mismatches remain errors.

The selected Linux events do not encode a general wake reason. Their context flags identify hard-interrupt, soft-interrupt, and NMI execution; the reader preserves this as interrupt context. A wake without a causal thread or identified context remains unknown; it is not automatically labeled a timeout. Kernel wake stacks can identify operations such as writeback or storage-flush completion, but do not establish the specific I/O request or device latency by themselves. CPU occupancy describes scheduler ownership by non-idle threads, not hardware sleep states or interrupt execution separately. As with other readers, initial intervals before an observed switch are incomplete.

### Socket notifications and episode boundaries

Reading from a Unix-domain socket can free send-buffer space and wake a peer that is waiting for incoming data. That peer checks its condition and blocks again: the notification does not deliver a request or response. Treating it as an episode boundary would end the request before the target performs its work, or create a false activation after the response.

The reader checks both recorded kernel stacks. If the peer blocked in `unix_stream_data_wait` and the wake comes through `unix_write_space`, it marks the wake as a condition recheck. This wake cannot start or complete an episode. Within a request, it retains the dependency and state timing; at the initiating client, it cannot transfer that client's own request back into its subsequent work. If the reply arrives while the client is already runnable, there is no separate reply wake: the episode uses the target's fallback boundary. The remembered read wait is cleared when the peer wakes or switches in. A writer blocked for buffer space retains its ordinary wake and dependency.

This distinction requires resolved kernel frames for both events. With absent or unfamiliar stacks, the reader leaves the wake unclassified. The rule addresses this specific observable mismatch; it does not establish application request identity or distinguish every kind of unrelated notification.

## Symbols and capture integrity

Keep the recorded executables and their debug files available at their recorded locations. `--buildid-all` stores their build IDs in the trace. Perfscan compares those IDs with the files it opens and does not unwind or symbolize through a proven mismatch. Older recordings without user build IDs remain readable, but cannot detect that an executable was rebuilt in place.

The launcher also saves the running kernel's symbol table so kernel addresses can be resolved during later unprivileged analysis. For a manual recording, this optional companion file can be created on the recording host before rebooting:

```sh
sudo cat /proc/kallsyms > trace.data.kallsyms
chmod 600 trace.data.kallsyms
```

The reader validates the header and feature tables, reads metadata and samples in bounded timestamp order, and rejects loss, throttling, invalid record sizes, unsupported sample layouts, and compressed recordings. It then stores one compact decoded event stream for the inventory and graph passes. Symbol lookup is lazy: only addresses selected for the final report are sent to `addr2line`.

Missing user stacks remain missing; kernel frames are kept separately. The 8 KiB snapshot limit, unavailable executable files, build-ID mismatches, incomplete unwind information, and unavailable debug information can reduce stack coverage even when scheduler events are complete.

Recorded loss, throttling, malformed records, and timestamp regressions stop Linux analysis. This prevents a known incomplete stream from producing an apparently valid diagnosis. Absence of these errors is a trace-integrity check, not a guarantee that every stack unwound or that scheduler wakes identify application requests.

Decoder tests run with `cargo test`. One test passes a manufactured file directly through the native reader and checks event ordering, replay, stack ownership, interrupt wakes, integrity failures, ELF symbols, and source lines without tracing privileges:

```sh
cargo test native_perf_reader
```

Live recordings are still needed to evaluate capture overhead, event loss, and stack coverage on a particular kernel and workload.
