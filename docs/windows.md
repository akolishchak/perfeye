# Windows capture

The Windows launcher records the lab for development of the Windows reader. `perfscan` cannot analyze `.etl` files yet.

## Run

Use 64-bit Windows 10 or 11 with Rust's `x86_64-pc-windows-msvc` toolchain and Visual Studio C++ Build Tools (including the Windows SDK). Windows Performance Recorder (`wpr.exe`) is included with Windows. Open PowerShell **as Administrator**, enter the repository directory, and run:

```powershell
.\scripts\run-all-labs.ps1 4
```

This runs all 20 individual scenarios sequentially, then `mix`, for four seconds each. It saves each capture in its own directory and a combined `all-labs-<timestamp>.txt` log under `lab-output/windows/`. A failed scenario is logged and the suite continues; the command fails overall if any scenario failed. Ctrl+C stops the suite.

For a single scenario, use `.\scripts\run-lab.ps1 rt-cpu 4`. Its arguments match the Linux launcher: scenario or preset, then seconds (1–60). Defaults are `mix 4`.

If PowerShell blocks unsigned local scripts, invoke it with a policy override for this process only:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-all-labs.ps1 4
```

The script builds the optimized lab with full PDB symbols, runs the Windows transport/clock/priority self-tests, and starts recording before launching the lab. Callers wait for the launcher's start signal. Recording stops after the lab exits. Each run has its own WPR instance; cleanup affects only that instance and processes launched from that run's unique executable directory.

Each recording gets a new directory under `lab-output/windows/`. Keep the **whole directory** when transferring a capture:

- `<scenario>.etl`: the trace;
- `perfscan-lab.exe` and `perfscan_lab.pdb`: the exact executable and symbols used;
- `<scenario>.lab.txt`, `.stderr.txt`, and `.pids.txt`: target, caller, helper IDs and lab output;
- `<scenario>.record.txt`: WPR output, including collector/loss status;
- `windows.wprp` and `build.txt`: capture configuration, compiler version, OS version, and executable/symbol hashes.

Running the saved executable also keeps its recorded module path tied to the saved symbols when the repository is rebuilt. Successful recording is not proof of complete event or stack coverage; the ETL still needs validation by the Windows reader.

## What is recorded

The [WPR profile](../scripts/platform/windows.wprp) requests system-wide `CSwitch` and `ReadyThread` events with stacks, plus process/thread and image metadata needed to interpret them. It uses file mode with a 64 MiB requested buffer pool. It does not request periodic CPU samples. Short captures limit tracing cost; traces can include sensitive process names, paths, and stack information.

The lab uses local Windows named pipes for caller/target/helper IPC. Pipes are synchronous and byte-oriented, matching the lab's line-based request protocol. Thread CPU budgets use `GetThreadTimes`; READY-test workers use below-normal thread priority while pressure threads retain normal priority. The existing cap of 12 pressure threads remains, so machines with more logical CPUs may not reach full occupancy. Windows CPU-clock and timer resolution can also affect very short lab stages; recorded durations must be checked rather than assumed to equal their requested budgets.

Capture configuration follows Microsoft's [system provider documentation](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/systemprovider) and [WPR command-line reference](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options). The transport uses the documented [named-pipe operations](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-operations).
