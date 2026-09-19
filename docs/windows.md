# Windows support

The Rust reader opens uncompressed 64-bit WPR `.etl` recordings on Linux, Windows, or macOS. It reconstructs scheduler states and resolves application stacks from matching local PDBs. Neither Windows analysis tools nor Python are required to read the recording.

Windows latency analysis is still experimental. In the supplied full-lifecycle lab captures, startup wakes can carry into later requests. Use `--from SECONDS` with a known boundary before the requests to analyze those existing files after initialization. Automatic startup/request separation remains unresolved. The revised launcher initializes the connected, gated lab before enabling WPR, then releases requests; that capture-order change still requires a native Windows run.

## Read a recording

```sh
cargo build --release --bin perfscan
target/release/perfscan processes path/to/rt-cpu.etl
target/release/perfscan analyze path/to/rt-cpu.etl --pid 1234
```

Use the target PID from that recording's `.lab.txt`, not a PID from a previous run. On Windows the executable is `target\release\perfscan.exe`. Select a PID explicitly: Windows' System process has PID 4 and can otherwise be selected automatically.

Keep private application PDBs beside the ETL. Their GUID and age must match the image identity recorded in the trace; a newly rebuilt PDB cannot replace an older recording's PDB. Additional local directories can be supplied with `PERFSCAN_SYMBOL_PATH` (the operating system's path-list separator).

On Windows, perfscan automatically downloads public symbols required by the reported stacks from Microsoft's symbol service. A status line is printed before and after each download. Exact PDBs are cached under `%TEMP%\perfscan-symbols` and reused by later runs:

```powershell
.\target\release\perfscan.exe analyze .\trace.etl --process msedge.exe
```

Downloaded files are checked against the GUID and age recorded in the ETL before they enter the cache. Private symbols can still be placed beside the trace or supplied through `PERFSCAN_SYMBOL_PATH`. When perfscan runs on Linux or macOS, it does not download Windows symbols. PDB inline call chains are not expanded yet.

Symbol diagnostics identify local PDBs that were loaded or rejected. When an address lies beyond every recorded function range, perfscan reports the nearest preceding PDB symbol and offset with a `[nearest]` marker. Remaining unresolved addresses are distinguished as missing, conflicting, or unmapped ETL image metadata.

## Scheduler and stack mapping

`CSwitch` identifies the outgoing and incoming threads and the outgoing state. A waiting or terminated outgoing thread becomes blocked. Recorded quantum expiration, dispatch interruption, and preemption reasons identify involuntary preemption; an explicit yield remains distinct. Switching to or from thread 0 establishes CPU idle intervals, with a separate idle identity for each CPU.

`ReadyThread` makes the named recipient runnable. Its compact header does not contain a waker TID, so the reader combines the CPU's current thread with the stack record's owner. They must agree when both are available. DPC wakes and wakes with unrecognized flags retain their scheduling transition without attributing it to the interrupted thread.

`ThreadStop` identifies threads already executing exit cleanup. Their subsequent wakes can release joins and carry an existing dependency, but cannot start a new request. `ProcessStop`, followed by the final switch out of that process, confirms the last fallback completion. This prevents exit notifications from creating extra roots that merge with and invalidate real work during shutdown. CPU inventory still covers the complete recording.

Windows context-switch stacks belong to the **incoming** thread. They describe where that thread previously stopped, so the reader attaches them to its previous switch-out, including across CPU migration. A thread that never resumes has no later switch-in sample; its final RUN remains timed but has no switch-out code evidence. Stack-coverage expectations count the runs that did resume.

ETW can emit the kernel and user parts separately. A kernel stack names its triggering event's performance-counter timestamp and thread. The later user fragment, emitted when that thread leaves the kernel, completes its pending kernel fragments. Wake samples attach to the wake, while switch-in samples attach back to the earlier switch-out. Timestamp collisions that cannot distinguish two events leave the stack incomplete. This follows the correlation used by Microsoft's [TraceLog implementation](https://github.com/microsoft/perfview/blob/main/src/TraceEvent/TraceLog.cs).

The reader validates file/buffer framing, declared buffer count, event-loss flags, clock format, supported scheduler layouts, and per-CPU switch continuity. Compressed ETL buffers, stack-key records, and conflicting thread ownership are rejected. Use the supplied profile. Zero reported losses and consistent scheduler sequences are integrity checks, not a guarantee that every requested stack was captured.

## Independent checks

`scripts/check-windows-etl.py` is a development-only checker using the separate `etl-parser==1.0.1` package. It independently parses the recording and calculates switch/wake counts and per-process CPU nanoseconds. Install it in a temporary virtual environment, not as a perfscan dependency:

```sh
python3 -m venv /tmp/perfscan-etl-check
/tmp/perfscan-etl-check/bin/pip install etl-parser==1.0.1
/tmp/perfscan-etl-check/bin/python scripts/check-windows-etl.py path/to/rt-cpu.etl > path/to/rt-cpu.reference.tsv
PERFSCAN_WINDOWS_TRACE=path/to/rt-cpu.etl cargo test --lib windows_recording -- --ignored --nocapture
```

The development test `windows_lab_analysis_boundaries` reads the supplied lab role log and recorded thread names to write each capture's offset to `.analysis-from.txt`. This uses known fixture roles to choose the test window; production analysis does not infer those roles. Run it with `PERFSCAN_WINDOWS_LABS` set to the imported capture directory, using `cargo test --release --lib windows_lab_analysis_boundaries -- --ignored --nocapture`.

Synthetic tests separately check stack ownership across migration, delayed user fragments, interrupt wakes, and rejection of incomplete/corrupt recordings. These tests do not substitute for inspecting the lab's episode paths and contributors. To repeat the complete reference comparison after generating `.reference.tsv` files, set `PERFSCAN_WINDOWS_LABS` to the directory containing all 21 capture folders and run `cargo test --release --lib windows_lab_recordings_match_independent_oracle -- --ignored --nocapture`.

## Capture labs

Use 64-bit Windows 10 or 11 with Rust's `x86_64-pc-windows-msvc` toolchain and Visual Studio C++ Build Tools (including the Windows SDK). Windows Performance Recorder (`wpr.exe`) is included with Windows. Open PowerShell **as Administrator**, enter the repository directory, and run:

```powershell
.\scripts\run-all-labs.ps1 4
```

This runs all 20 individual scenarios sequentially, then `mix`, for four seconds each. It builds both the analyzer and lab, records each scenario, and immediately analyzes its trace using the target PID from that run. Each directory contains the capture, report, and analysis errors; a combined `all-labs-<timestamp>.txt` log is saved under `lab-output/windows/`. A capture or analysis failure is logged and the suite continues; the command fails overall if any run failed. Successful execution does not establish that a scenario's diagnosis is correct: review the saved reports against the lab's behavior. Ctrl+C stops the suite.

For a single scenario, use `.\scripts\run-lab.ps1 rt-cpu 4`. Its arguments match the Linux launcher: scenario or preset, then seconds (1–60). Defaults are `mix 4`.

If PowerShell blocks unsigned local scripts, invoke it with a policy override for this process only:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-all-labs.ps1 4
```

The script builds the optimized lab with full PDB symbols and runs the Windows transport/work-limit/priority self-tests. It launches the lab, waits until callers are connected and entry threads exist, then enables WPR and releases the callers' start gate. Process/thread/image rundown supplies metadata for these already initialized processes. Recording stops after the lab exits. Each run has its own WPR instance; cleanup affects only that instance and processes launched from that run's unique executable directory.

Each recording gets a new directory under `lab-output/windows/`. Keep the **whole directory** when transferring a capture:

- `<scenario>.etl`: the trace;
- `perfscan-lab.exe` and `perfscan_lab.pdb`: the exact executable and symbols used;
- `<scenario>.lab.txt`, `.stderr.txt`, and `.pids.txt`: target, caller, helper IDs and lab output;
- `<scenario>.record.txt`: WPR output, including collector/loss status;
- `<scenario>.report.txt` and `.analysis-errors.txt`: analyzer output and errors;
- `windows.wprp` and `build.txt`: capture configuration, compiler version, OS version, and executable/symbol hashes.

Running the saved executable also keeps its recorded module path tied to the saved symbols when the repository is rebuilt. Successful recording is not proof of complete event or stack coverage; the ETL still needs validation by the Windows reader.

## What is recorded

The [WPR profile](../scripts/platform/windows.wprp) requests system-wide `CSwitch` and `ReadyThread` events with stacks, plus process/thread and image metadata needed to interpret them. It uses file mode with a 64 MiB requested buffer pool. It does not request periodic CPU samples. Short captures limit tracing cost; traces can include sensitive process names, paths, and stack information.

The lab uses local Windows named pipes for caller/target/helper IPC. Pipes are synchronous and byte-oriented, matching the lab's line-based request protocol. READY-test workers use below-normal thread priority while pressure threads retain normal priority. The existing cap of 12 pressure threads remains, so machines with more logical CPUs may not reach full occupancy.

Windows burn phases now use a monotonic **elapsed-time limit**. The loop checks after each batch of arithmetic; descheduling counts toward the limit, so measured CPU work can be lower than the requested duration. Linux and macOS retain their thread-CPU budgets. This deliberately avoids using coarse `GetThreadTimes` increments to stop sub-millisecond work.

Capture configuration follows Microsoft's [system provider documentation](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/systemprovider) and [WPR command-line reference](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options). The transport uses the documented [named-pipe operations](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-operations).
