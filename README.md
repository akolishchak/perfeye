# perfeye

[![crates.io](https://img.shields.io/crates/v/perfeye.svg)](https://crates.io/crates/perfeye)

Perfeye is a scheduler-trace analysis crate with an included `perfeye`
command-line executable. It measures CPU usage and shows what contributes
to latency. It follows recorded wakes between threads, finds calls that return
to their starting thread, and groups repeated calls to show where most time goes.
Work without a recorded return is analyzed separately.

A **trace** contains captured scheduler events and stacks. A **context switch**
stops one thread and starts another on a CPU; a **wake** lets a blocked thread
run again, though it may still wait for a CPU. Captured call stacks show the code
at selected switches and wakes. Perfeye reconstructs scheduler-level calls,
whose boundaries can differ from those of application operations.

## Example output

### Why is a client waiting on a socket?

The Linux client blocks in `recv` waiting for a reply. The service it called is
in `fsync`, waiting for ext4 to flush a file. Perfeye traces **256 ms across
180 client waits** to that flush, with a median of **1.36 ms** per affected wait.
Here `--pid` selects the client and `--component-pid` selects the service.

```sh
perfeye contribution rt-file.data --pid 82446 --component-pid 82441 --top 1
```

![Client stack from recv to unix_stream_data_wait, and service stack from fsync to submit_bio_wait. The service waited 255.853 ms at this stack.](docs/linux-socket-flush.png)

### Which thread held up the reply?

A Linux client calls a service. Its entry thread hands the request to a pool
thread, which sleeps until a timer wakes it. The entry thread then replies
to the client. Across **144 calls** averaging **7.438 ms**, the pool thread
spent **7.086 ms per call** asleep.

```sh
perfeye analyze rt-wait.data --pid 81761 --top 1
```

![Client to entry thread to pool thread and back to the client via the entry thread. The pool thread blocks in do_nanosleep and wakes in hrtimer_wakeup.](docs/linux-worker-timer.png)

### What stands out before choosing a process?

In this Windows lab, automatic analysis finds 27 calls from System to
Microsoft Defender (`MsMpEng.exe`). Of their **247 ms total**, Defender
spent **246 ms ready to run**. The detail shows all observed CPUs were busy
for nearly that entire delay. A competing lab process was running `burn_cpu`.

```sh
perfeye analyze mix.etl --top 1
```

![Automatic latency ranking for System calling Defender, followed by the CPU saturation measurement and a competing thread’s stack in burn_cpu.](docs/windows-ready-latency.png)

## Install

```sh
cargo install perfeye --locked
```

Perfeye requires Rust 1.88 or newer. Building on macOS also requires Apple's
developer tools and the `ktrace` framework. The capture scripts are available
in the [Perfeye repository](https://github.com/akolishchak/perfeye).

## Capture and analyze

From the repository root, run the capture command for your platform. Reproduce
the activity during the 10-second capture; the script stops and saves the trace.

Linux (requires `perf`; the script requests sudo):

```sh
./scripts/capture.sh trace.data 10
```

macOS (the script requests sudo):

```sh
./scripts/capture.sh trace.atrc 10
```

Windows (Administrator PowerShell):

```powershell
.\scripts\capture.ps1 .\trace.etl 10
```

The scripts capture system-wide wakes and switches with stacks. Choose a new
output filename; existing files are kept. Traces may contain sensitive paths,
names, and stack memory.

Analyze the saved trace in a regular terminal, using its filename:

```sh
perfeye analyze trace.data
```

Perfeye selects processes automatically and prints latency and CPU summaries
with numbered details.

To measure an interceptor's contribution while an application waits:

```sh
perfeye contribution trace.etl --process application.exe --component interceptor.exe
```

Replace both example names with process names from your trace.
`--process` or `--pid` selects the application; `--component` or `--component-pid`
selects the interceptor. Repeat selectors to include cooperating processes.

The report shows summed interceptor CPU/READY/WAIT and overlap-adjusted time,
counting overlapping intervals once. It shows how many application waits contain
interceptor time. These measurements do not predict application time saved.
Stacks observed across all waits appear before the leading application-wait
groups; CPU stack counts are snapshots, not time measurements. Matching full
stacks are combined across threads within each process. WAIT stack statistics
describe the contribution to each affected application wait.
`--top` limits stack locations and wait groups without changing overall totals;
`--full-path` adds complete routes for the largest examples, including external
threads. [Component contribution](docs/direct-interceptor-contribution.md) explains
the measurement and kernel-thread selection.

## Reading the report

A **target** is a process chosen for analysis. A latency **path** shows the
threads followed from an initial wake to a reply or fallback end, in order.
The thread that sent the initial wake is the **caller**. A path can involve
several processes.

Reported paths must spend at least 5% of their time in the target or work it
invokes. Work passed to further helpers counts too; an outside caller's work
after the target replies does not. This filter applies before grouping and ranking.

CPU is green, READY yellow, WAIT magenta, and thread changes cyan.

### Start with the summaries

The default report begins with two summaries:

- `LATENCY` ranks groups of repeated completed calls by their total path time.
  Each entry shows a thread sequence as `process(pid/tid) → process(pid/tid)`.
- `CPU USAGE` ranks processes by measured CPU across the analysis window and
  lists their busiest threads. This includes execution outside the latency
  paths; [CPU fields](#cpu-usage-beyond-completed-calls) describe its measurements.

Each `[detail #N]` points to the corresponding numbered detail below, in summary
order. A single explicitly selected process starts directly with its details.
Long summary paths wrap across lines. `[sequence] × N` repeats that exact thread
sequence N times. If the route is still long, the summary shows its beginning
and end with a count of intermediate visits. The detail retains every step in order.

### Read the latency values

An **occurrence** is one call. A group contains calls with matching wakes and
blocking stacks. Its **total** is the sum of their path times; overlapping calls
can include the same work. **Median** is the middle duration, **p95** is an
observed duration at least as long as 95% of occurrences, and **worst** is the
longest duration.

Path time is divided into **CPU** (executing), **READY** (waiting for a CPU), and
**WAIT** (blocked). The summary sums each state across all occurrences; these
three contributions add up to the group's total. Brackets highlight the largest.

| Report item | Occurrences described |
| --- | --- |
| Count, total, median, p95, worst | The whole group. |
| Summary CPU/READY/WAIT | Totals across the group. |
| Summary thread sequence and segment evidence | One actual occurrence: the p95 call. |
| Detail step times and percentages | Averages across the group; the steps sum to average path time. |

Automatic latency details follow the ordered steps of the summary's p95
occurrence. Thread lists cover all calls in the group. Detail step times add up
to the summary totals divided by the occurrence count. Printed sums may differ
slightly because of rounding.

<details>
<summary>Exact percentile and explicit-detail selection rules</summary>

With `n` durations sorted in ascending order, p95 selects zero-based index
`ceil(0.95 × (n − 1))`. The median averages the middle pair for an even count.

Explicit process details include completed calls and fallbacks. They select
up to `--top` groups in decreasing total time. Completed calls pass the same
continuation checks used in automatic mode. Each group follows its most frequent
sequence of steps. A step handled by several threads lists their IDs, or a thread
count for larger sets; its time includes all of them. Caller IDs are shown for
single-occurrence groups.

</details>

### Follow the thread steps

A **step** contains consecutive activity on one thread. Returning to that
thread later starts another step: `A → B → A` shows two visits to A.

Each timed step shows CPU, READY, and WAIT per occurrence, followed by its
percentage of average path time. Repeated waits with the same full stack are
combined within the step; distinct wait locations retain separate evidence.
Intermediate thread lines without durations identify recorded waking threads,
so a wake from B to A remains visible as `B → A`.

A completion line marks the reply to the caller. Explicit process reports can
also include **fallbacks**, ending at the target's last followed activity
without a confirmed reply. [CORE.md](CORE.md#4-determine-replies-delegated-completion-and-fallback-ends)
explains how those boundaries are established.

### Find the largest contributions

The latency summary provides these locations when available:

| Label | Meaning |
| --- | --- |
| `p95 most time` | The process contributing most to whichever of CPU, READY, or WAIT dominates the p95 path. |
| `p95 largest segment` | The longest uninterrupted interval in that path, with its captured location. |
| `call` | The stack where the caller woke the first recipient; also shown as the caller stack in details. |

Many short intervals can outweigh one long interval, so the first two labels
may name different processes.

Detailed evidence pools contributions across all steps, so repeated short visits
can receive CPU stacks or READY explanations. It follows the ordered path and
uses averages across the group's occurrences.

<details>
<summary>Evidence selection limits</summary>

The largest nonzero state total is always explained, along with other states
accounting for at least 20% of path time. For each selected state, the report
keeps the largest contributor and up to two others, each with at least 20% of
that state's time.

</details>

### CPU usage beyond completed calls

A busy process may have no completed calls. CPU usage is therefore measured
independently: add all measured execution for each thread, then for its process,
including work outside the reported latency paths.

Percentages are relative to **one core**. One second of execution in a
10-second window is 10%; 100% is one core used throughout that window.

| CPU report field | Meaning |
| --- | --- |
| `CPU` | Total execution time and average use of one core. |
| `burst` | CPU execution between blocks, reported as p95 and worst. Preemption pauses a burst; blocking ends it. READY time is excluded. |
| `direct` | This thread's execution immediately after replacing preempted threads; see [direct displacement](#who-ran-while-the-thread-waited). |
| `location` | The most frequent repeated full preemption stack, showing where code was observed. |
| `trigger` | A recorded waking thread associated with recurring bursts responsible for at least half this thread's CPU. |

CPU usage includes unfinished final bursts; burst percentiles use bursts ending
at a captured block.
The overview requires a repeated stack for `location`; details can also show
single captures and unresolved addresses.

The overview shows the two busiest threads per leading process. CPU details
require at least 1% average use of one core. CPU totals and latency paths include
smaller contributions too.
The scheduler-switch bounds show which part of the trace has execution events.
CPU percentages use the full analysis window, including any tail after the last
switch. CPU time in that tail is unmeasured.

<details>
<summary>CPU thread and trigger selection limits</summary>

Details keep the busiest threads up to `--top` and state the CPU total left out
of that list. The overview shows up to two of those threads. An overview location
requires at least two matching full preemption stacks.

A burst has an identified trigger only if exactly one wake was captured between
the preceding block and first execution, and that wake has a known sender.
The report shows a trigger only when it accounts for at least two bursts and
at least half the thread's total CPU.

</details>

### Who ran while the thread waited

READY time is already part of path latency. To investigate why a runnable
thread waited, perfeye examines other execution during that time. These
observations explain the scheduling conditions; they add no time to the path.

**Direct displacement identifies the immediate replacement.** If a CPU runs
`A → B → C → A` and A was preempted, the switch proves that B replaced A.
Direct time counts B's first execution, ending when B stops or A runs again,
whichever happens first. A can resume on another CPU.

**All observed CPUs busy identifies competition during the delay.** For the
selected READY intervals:

1. Use the CPU idle records to find periods when no observed CPU was idle.
2. Merge overlapping periods to count each competing execution interval once.
3. Measure other threads' CPU work within those periods. Use a competing
   thread's stack only if its preemption occurred within the period examined.

Multiple CPUs can run simultaneously, so aggregate competing CPU time can
exceed the READY duration. The same execution can appear in both the direct
and all-CPUs-busy observations; their measurements are kept separate.

Without idle records, whether all CPUs were busy is unknown. Even with an
observed idle CPU, the cause of the delay can remain unknown: priority, CPU
restrictions, throttling, or missing data may matter.

### Stack evidence and symbols

Scheduler events measure time; stacks locate the code involved. Measured
durations remain available when their code locations are unknown.

| Time being explained | Evidence used |
| --- | --- |
| WAIT | The blocking stack shows where the thread waited. The wake shows who ended the wait and its cause, when captured. |
| CPU | A stack captured at preemption shows code observed when the thread stopped running. |
| READY | Execution and preemption stacks of threads that ran while this thread waited for a CPU. |

A CPU stack locates code at one captured stop; function-level CPU duration
remains unknown. It is evidence for paths that reach that preemption. A path
leaving through an earlier wake uses evidence available by that wake. Repeated
full stacks are preferred, but details can also show a single capture or
unresolved addresses.

For a WAIT with no identified waking thread, the report can show the kernel
wake stack from its longest occurrence. **Interrupt context** means kernel
interrupt handling ended the wait, for example on timer expiry or I/O
completion. Perfeye attributes these wakes to interrupt handling. A wait resumed
without a captured wake has an unknown cause; differing captured causes within
a group are reported as varying.

#### Names and displayed frames

**Symbols** turn captured addresses into module and function names, sometimes
with source lines. Lookup happens after selecting what to report:

```text
Build paths and groups → Select evidence → Look up names → Format the report
```

Captured addresses determine paths and groups. Lookup is limited to selected
evidence. Separately, the Linux reader can use kernel names already in the trace
to interpret scheduler events; see [its rules](docs/linux.md#scheduler-interpretation).

Display each stack from the innermost function toward its callers: up to
**seven kernel frames followed by seven user frames**. Mark gaps where frames
were omitted. Remove known tracing and generic context-switch capture frames,
while retaining other kernel operations, interrupts, and drivers such as
win32k. Filtering may require names for more kernel frames than are ultimately
shown. Long names are shortened only on screen.

Debug information must match the executable build: an ELF build ID, or a
Windows PDB's GUID and age, identifies the required files. Unresolved output
distinguishes two cases:

- `module+offset <unresolved>`: the module is known, but no function was resolved.
- A raw address: no image mapping identifies its module.

`[nearest]` means a preceding PDB symbol was used; the function containing the
address remains unverified.

For matching debug files and supported trace formats, see the
[Linux](docs/linux.md), [Windows](docs/windows.md), and [macOS](docs/macos.md) guides.

### Capture integrity and limits

Missing or inconsistent events can leave durations unknown and paths incomplete.
Perfeye reports trace quality alongside its findings so these gaps are visible.

Checks cover lost or out-of-order events, conflicting accounts of which thread
ran on a CPU, unexpected state changes, and failed or unmatched stack captures.
Coverage counts distinguish user stacks, kernel stacks, and switches. Unknown
wakes, unconfirmed replies, and unfinished calls show where reconstruction
lacked evidence. These counts describe input quality.

An interval stays incomplete if an endpoint is missing; measured CPU time stays
valid when only its stack is missing. Readers reject unsupported or corrupt
inputs, or expose their failure markers, and avoid matching stacks across a
known gap of lost events. Calls still open when capture stops remain unfinished.

Even a trace passing these checks has limits:

- **Wake information.** Wakes identify the sending and receiving threads. The
  associated message, file, socket, timer, or synchronization object remains
  unidentified. Interrupt wakes and resumes without captured wakes may leave
  the sender unknown.
- **Some work has no wake link.** A thread already running or READY can receive
  work without being woken. Keeping shared-worker calls separate cannot identify
  every application request.
- **Interpreting latency.** A long path may be expected work or normal waiting.
  Each finding describes the activity captured in this trace. CPU and WAIT
  remain separate measurements.

The platform guides explain reader checks. [The path guide](docs/path-findings.md)
provides further call and reporting rules.

## Options

### Choose processes

List the captured processes, or select them by PID or name:

```sh
cargo run --release --bin perfeye -- processes trace.data --top 10
cargo run --release --bin perfeye -- analyze trace.data --pid 1234
cargo run --release --bin perfeye -- analyze trace.data --process application --pid 1234
cargo run --release --bin perfeye -- analyze trace.data --pid 1234 --from 0.5
```

`processes` lists the PIDs and names present in the trace, including Idle.
Use those PIDs even if the processes have since exited. Repeated `--pid` and
`--process` options combine their matches, counting each PID once. Name matching
ignores case and prefers exact matches; if none exist, it uses substring matches.
All selected processes are analyzed together as one target in a single graph.
Wakes between them are internal target activity; paths retain actual process
names and contributions.

### Analysis options

| Option | Meaning | Default |
| --- | --- | --- |
| `--targets N` | Maximum call groups and CPU processes reported in automatic mode. Also sets the leading CPU consumers added to automatic selection. | 3 |
| `--top N` | Maximum findings or CPU threads per detail; list length for `processes`. | 3 |
| `--jobs N` | Accepted for existing scripts; analysis now builds one graph in one event pass. | No effect |
| `--from SECONDS` | Window beginning this far after the trace's first event. | 0 |

`--from` starts measurement later in the trace. Perfeye still reads earlier
thread and image information and checks the whole trace. Intervals crossing
the chosen start are clipped to it. Choose a start before the interaction of
interest: starting halfway through a call can hide its request and make the
reply look like a new call.

### Automatic selection

Without `--pid` or `--process`, perfeye selects findings by two independent
criteria:

| Summary | What leads the ranking |
| --- | --- |
| `LATENCY` | Largest total path time across repeated completed calls that start outside the target. |
| `CPU USAGE` | Largest measured process CPU usage, including work with no completed call. |

For latency analysis, perfeye considers processes with a positive PID that
received a wake from another process and then ran with a captured user stack.
It adds the leading CPU consumers to that set, including those without an
external wake, and analyzes the set as one target. Completed calls are
grouped using the [core grouping rules](CORE.md#5-group-repeated-calls-and-rank-their-total-time).
CPU processes are ranked by all their measured execution.

With `--targets N`, show up to N latency groups followed by up to N CPU processes
using at least 1% of one core on average. There can be 2N details, in summary
order. All latency groups come from the same graph.
Work without a confirmed reply contributes to CPU usage too.

Explicit selectors analyze all matching processes together and show one detailed
report. It includes completed calls and fallback paths ending without a confirmed
reply, with CPU totals across the selected processes. `--top` limits the detailed
findings and threads; `--targets` does not discard explicitly selected members.

### Display

Use `NO_COLOR=1` to disable color, or `CLICOLOR_FORCE=1` to keep it in redirected
output. Saved lab reports are always plain.

## Code quick start

Run `cargo add perfeye` in your project to use the library. See the
[API reference](https://docs.rs/perfeye) for examples.

Open a trace, analyze a PID from it, and obtain latency and CPU findings:

```rust,no_run
use perfeye::{Trace, Error};
use std::path::Path;

fn main() -> Result<(), Error> {
    let trace = Trace::open(Path::new("trace.etl"), 0)?;
    let cpu = trace.cpu_usage(&[1234], 3);
    println!("Target CPU: {} ns", cpu.total_ns());

    let analysis = trace.analyze_target(1234)?;
    for group in analysis.completed_calls(3) {
        let stats = group.statistics();
        println!("{} calls: total {} ns, p95 {} ns",
            stats.count, stats.total_ns, stats.p95_ns);
        let path = group.path();
    }
    Ok(())
}
```

The crate returns structured data and errors; the application controls printing.

`Trace::open` builds a `TraceIndex` containing thread information, measured CPU
intervals, wakes, and captured stacks. Access it through `trace.index()`;
reuse the opened `Trace` to analyze additional processes.

Use `trace.analyze_targets(&[1234, 5678])` to analyze several processes together.
`analysis.processes()` lists the selected processes and their CPU totals.
`analysis.completed_calls(3)` returns leading completed groups. A group provides
statistics and the path of its p95 occurrence. `group.details().routes` gives the
number of calls following each thread route.

For interceptor measurements, pass application PIDs, interceptor PIDs and optional
dedicated threads through `InterceptorSelection` to `trace.interceptor_contributions(...)`.
Use `query.totals()` for summed and overlap-adjusted time. `query.summary(3)` adds
the three leading groups and overall stack locations. `query.waits()` gives
individual waits. `summary.group_locations()` provides stack locations for the
selected groups. Matching full stacks are combined across threads within each process.
`wait.path()` reconstructs that wait's dependency intervals. These queries use
`TraceIndex` directly and do not require a target graph.

Durations use nanoseconds. Internal thread IDs distinguish reused TIDs;
`TraceIndex::native_thread_id` returns the OS TID for display.

To find which threads ran while a thread waited for a CPU, build a
`SchedulingIndex` from `trace.index()`. `trace.prepared_trace().resolve(...)` explicitly resolves selected addresses to
structured module, function, source and resolution information.

[How perfeye works](CORE.md) explains call boundaries and path construction.
Run `cargo doc --no-deps --open` for API documentation and examples, including
READY analysis and symbol lookup.

### Build and test

From a Git checkout, build the executable, run tests, or capture a lab workload:

```sh
cargo build --release --bin perfeye
cargo test
scripts/run-lab.sh rt-cpu 1
```

Linux/macOS labs capture with sudo and save each preset to fixed paths under
`lab-output/`. Rerunning a preset replaces those files. On Windows, run
`.\scripts\run-lab.ps1 rt-cpu 4` in Administrator PowerShell; it saves runs
separately. Keep matching binaries and debug files with traces used for validation.

Tests exercise state transitions and individual path rules. Saved
traces test event counts, CPU totals, contribution sums, wake order, and agreement
between summaries and details. Platform guides provide capture examples and
validation commands; [the path guide](docs/path-findings.md) covers finer call
and reporting rules.
