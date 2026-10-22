# Windows capture and analysis

Perfeye reads uncompressed 64-bit WPR `.etl` traces on Windows, Linux, or
macOS. The Rust reader reconstructs scheduler events and their stacks; Windows
analysis tools and Python are not required to read a trace. Use the supplied
[WPR profile](../scripts/platform/windows.wprp): not every ETL contains the
scheduler events, stack records, and image metadata needed here.

## Record an application

Run these commands from the repository root in **Administrator PowerShell**.
Capture requires Windows Performance Recorder (`wpr.exe`); check availability
with `Get-Command wpr.exe`. Building on Windows requires Rust's
`x86_64-pc-windows-msvc` toolchain and Visual Studio C++ Build Tools with the
Windows SDK.

To capture a 10-second window while reproducing the activity, then analyze it:

```powershell
.\scripts\capture.ps1 .\trace.etl 10
cargo run --release --bin perfeye -- analyze .\trace.etl
```

The script uses its own WPR session and refuses existing output files. For
manual control of when capture starts and stops:

```powershell
cargo build --release --bin perfeye
wpr.exe -start ".\scripts\platform\windows.wprp!Perfeye" -filemode -instancename perfeye-manual

# Reproduce the activity for a short window, then inspect and stop this session.
wpr.exe -status collectors -details -instancename perfeye-manual
wpr.exe -stop .\trace.etl -skipPdbGen -instancename perfeye-manual

.\target\release\perfeye.exe processes .\trace.etl --top 10
.\target\release\perfeye.exe analyze .\trace.etl
.\target\release\perfeye.exe analyze .\trace.etl --pid 1234
```

Choose a PID from this trace. Omit `--pid` for automatic selection, or use
`--process msedge.exe` to select matching recorded names. Analysis itself does
not require Administrator permission. On Linux/macOS, build the same binary
and use `target/release/perfeye analyze path/to/trace.etl`.

`-instancename` identifies this trace session and stays last in each command.
To discard this session without saving, use
`wpr.exe -cancel -instancename perfeye-manual`; do not cancel other traces.
File mode can grow until stopped. `-skipPdbGen` skips generation of extra .NET
native-image PDBs at stop; omit it if those generated symbols are wanted. Do not
request ETL compression. These commands follow Microsoft's
[WPR command-line reference](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options).

The profile records system-wide context switches and thread wakes with stacks,
plus process, thread, and image metadata. It requests a 64 MiB buffer pool and
no periodic CPU samples. Short captures reduce cost and file size. Traces can
contain sensitive paths, names, and stack information.

## Find matching PDBs

Only selected report stacks trigger PDB lookup; filtering kernel frames can
require resolving beyond the visible frame limit. The search roots are:

- the ETL's directory;
- its `symbols/` subdirectory;
- directories in `PERFEYE_SYMBOL_PATH`;
- the temporary `perfeye-symbols` cache (`%TEMP%\perfeye-symbols` on Windows).

Each root is searched for either `root/<name>.pdb` or the symbol-store layout
`root/<name>.pdb/<GUID-and-age>/<name>.pdb`. Arbitrary subdirectories are not
searched recursively. The current working directory is a root only when it is
also the ETL directory, or is supplied explicitly.

```powershell
$env:PERFEYE_SYMBOL_PATH = 'C:\symbols;C:\additional-symbols'
.\target\release\perfeye.exe analyze C:\captures\trace.etl
```

Use `;` between directories on Windows and `:` on Linux/macOS. A PDB's GUID and
age must match the image identity recorded in the ETL. Keep the exact PDB used
by the captured binary; a rebuilt PDB is not a replacement. The CLI reports
loaded/rejected local files and symbol-download failures on stderr.

Perfeye can download selected public PDBs from Microsoft's symbol service,
validate their identities, and cache them for later runs. On Linux/macOS,
downloading requires `curl`. Private third-party symbols are not necessarily
on Microsoft's server.

When no function range covers an address, a nearest preceding symbol may be
shown as `module!symbol+offset [nearest]`. This is a nearby symbol, not proof the
address lies inside that function. A missing or unusable PDB leaves
`module+offset <unresolved>` when the image mapping is known. An address outside
every recorded image remains a raw address; the trace cannot name its module.
Diagnostics distinguish missing PDB identity, conflicting image metadata, and
unmapped addresses. PDB inline call chains are not expanded.

## Reading passes

The reader loads the ETL into memory once. Events are stored in separate CPU
buffers, so it lists their byte positions and sorts that list by event time.
The TraceIndex pass and the joined graph pass follow this same list, reading
the corresponding bytes and converting them into common events. File loading
and sorting happen once; event conversion happens on each pass.

## Scheduler and stack interpretation

`CSwitch` names the outgoing and incoming threads and the outgoing state.
Blocked switch-outs open WAIT; runnable switch-outs open READY. Recorded quantum
expiration, dispatch interruption, and preemption identify involuntary
preemption; explicit yield remains distinct. Thread 0 supplies CPU-idle intervals
with a separate internal idle identity per CPU.

`ReadyThread` identifies the thread made runnable. Its compact header has no
waker TID, so the reader combines the CPU's current thread with the attached
stack's owner; these must agree when both are available. DPC and unrecognized
wake flags retain the transition without attributing it to the interrupted user
thread. An interrupt-context wake is not automatically a timeout. Its kernel
stack can distinguish timer processing from operations such as network receive.

Windows switch stacks arrive with the **incoming** thread and describe its
previous switch-out. Perfeye attaches them back to that earlier RUN, including
across CPU migration. A thread that never resumes can have a final timed RUN
without a switch-out stack. ETW can emit kernel and delayed user parts separately;
matching uses the triggering timestamp and thread. Collisions that cannot be
resolved leave an incomplete stack. This follows the correlation described in
Microsoft's [TraceLog implementation](https://github.com/microsoft/perfview/blob/main/src/TraceEvent/TraceLog.cs).

Reused native TIDs are supported: thread-start timestamps distinguish their
lifetimes internally, while reports keep the actual TID. `ThreadStop` prevents
exit-cleanup wakes from starting new calls; they can still continue an existing
dependency. `ProcessStop` and the final switch-out can confirm the last fallback
boundary at the target's last contribution.

The reader checks framing, buffer counts, loss flags, clock format, event
layouts, thread ownership, and per-CPU switch continuity. Compressed buffers,
stack-key records, and unsupported scheduler layouts are rejected. No loss and
consistent switches do not guarantee complete stacks or identify application
requests. See [the path rules](path-findings.md) for call boundaries and
[the README](../README.md#reading-the-report)
for report contributions and their interpretation.

`--from SECONDS` can exclude initialization when a boundary is known. It clips
measurements, not metadata or integrity checks. Do not choose an arbitrary offset
through a call: that can hide its initial wake and change later interpretation.

## Capture labs

From Administrator PowerShell in the repository:

```powershell
.\scripts\run-lab.ps1 rt-cpu 4
.\scripts\run-all-labs.ps1 4
```

The single-run arguments are preset and seconds (1–60); defaults are `mix 4`.
The suite runs 20 scenarios and then `mix`. It builds optimized binaries and
runs transport, work-limit, and priority self-tests. Lab callers connect and
entry threads exist before WPR starts; capture begins before the start gate
releases requests. Each run owns its WPR instance and unique executable directory,
so cleanup is restricted to that run. If local scripts are blocked, a policy
override can be limited to one process:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-lab.ps1 rt-cpu 4
```

Keep each **whole run directory** under `lab-output/windows/` when transferring:

- `<preset>.etl`, `perfeye-lab.exe`, and `perfeye_lab.pdb`: trace and exact build;
- `.lab.txt`, `.stderr.txt`, and `.pids.txt`: workload roles, IDs, and logs;
- `.record.txt`: WPR status; `.report.txt` and `.analysis-errors.txt`: analysis;
- `windows.wprp` and `build.txt`: capture configuration and build/image identities.

The suite saves a combined log, continues after individual failures, and fails
overall if any run failed. Successful capture/analysis is not confirmation of
its diagnosis; inspect paths against the workload and recorded wakes.

The lab uses local named pipes. READY tests lower worker priority while pressure
threads keep normal priority, with at most 12 pressure threads. Windows CPU-burn
budgets use monotonic **elapsed** time, so descheduling can reduce measured CPU
below the requested duration. Linux/macOS use thread-CPU budgets. Compare actual
recorded work, not nominal budgets, especially for captures made by older builds.

## Repeat checks on saved data

`cargo test` runs synthetic decoder and graph tests. Recorded tests are ignored
by default because captures are not packaged. Report checks need only a supplied
trace:

```sh
PERFEYE_REPORT_TRACE=path/to/trace.etl cargo test --release --bin perfeye recorded_ -- --ignored --nocapture
```

These check contribution sums, wake order, and matching summary/detail groups,
not whether every application request was identified.

The optional development checker uses an independent `etl-parser==1.0.1`
package, not a perfeye runtime dependency. On Linux/macOS, create reference data:

```sh
python3 -m venv /tmp/perfeye-etl-check
/tmp/perfeye-etl-check/bin/pip install etl-parser==1.0.1
/tmp/perfeye-etl-check/bin/python scripts/check-windows-etl.py path/to/trace.etl > path/to/trace.reference.tsv
PERFEYE_WINDOWS_TRACE=path/to/trace.etl cargo test --release --lib windows_recording -- --ignored --nocapture
```

The decoder comparison requires that `.reference.tsv` file and checks scheduler
event counts and CPU accounting. For the 21-capture lab fixture, set
`PERFEYE_WINDOWS_LABS` to the directory containing its run folders and run the
`windows_lab_recordings_match_independent_oracle` ignored library test. It
requires each `.reference.tsv` and compares event counts and every process's CPU.
The `windows_lab_analysis_boundaries` ignored test uses known lab roles and
**writes** each capture's `.analysis-from.txt`; it is a fixture helper, not
production request detection. [Worker checks](worker-boundaries.md#verify-on-saved-traces)
cover recorded acknowledged delegation separately.
