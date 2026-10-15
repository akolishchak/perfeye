#!/bin/bash
set -euo pipefail
umask 077

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    echo 'Usage: ./scripts/capture.sh [trace-file] [seconds=10]'
    echo 'Capture system-wide scheduler events on Linux or macOS. Existing files are kept.'
    exit 0
fi
if (( $# > 2 )); then
    echo 'Usage: ./scripts/capture.sh [trace-file] [seconds=10]' >&2
    exit 2
fi

system="$(uname -s)"
case "$system" in
    Linux) extension=data; command -v perf >/dev/null || { echo 'capture: install Linux perf first' >&2; exit 1; } ;;
    Darwin) extension=atrc ;;
    *) echo 'capture: use capture.ps1 on Windows' >&2; exit 2 ;;
esac
trace_file="${1:-trace.$extension}"
seconds="${2:-10}"
if [[ ! "$seconds" =~ ^[1-9][0-9]{0,3}$ ]] || (( seconds > 3600 )); then
    echo 'capture: seconds must be an integer from 1 to 3600' >&2
    exit 2
fi
trace_dir="$(cd "$(dirname "$trace_file")" && pwd)"
trace_file="$trace_dir/$(basename "$trace_file")"
if [[ -e "$trace_file" || -L "$trace_file" ]] ||
   [[ "$system" == Linux && ( -e "$trace_file.kallsyms" || -L "$trace_file.kallsyms" ) ]]; then
    echo "capture: output already exists; choose another filename: $trace_file" >&2
    exit 1
fi

sudo -v
echo "Capturing ${seconds}s to $trace_file; reproduce the activity during capture."
status=0
case "$system" in
    Linux)
        # Save kernel names while they still match this capture's addresses.
        sudo -n cat /proc/kallsyms >"$trace_file.kallsyms"
        sudo -n perf record -a -o "$trace_file" --call-graph dwarf,8192 \
            -m 1024 -c 1 --clockid mono --sample-cpu --timestamp \
            --no-buildid-cache --buildid-all \
            -e sched:sched_switch -e sched:sched_waking -e sched:sched_wakeup_new \
            -- sleep "$seconds" || status=$?
        ;;
    Darwin)
        sudo -n /usr/bin/trace record "$trace_file" --plan custom \
            --add scheduling --add cswitch-sampling --add thread-wakeup-sampling \
            --omit Symbolication --end-after-duration "${seconds}s" || status=$?
        ;;
esac
# Capture runs as root; leave its output readable by the invoking user.
if [[ -f "$trace_file" ]]; then
    sudo -n chown "$(id -u):$(id -g)" "$trace_file"
fi
if (( status != 0 )); then exit "$status"; fi
if [[ ! -s "$trace_file" ]]; then
    echo 'capture: no trace was produced' >&2
    exit 1
fi
echo "Trace: $trace_file"
