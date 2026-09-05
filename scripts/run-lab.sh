#!/bin/bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd "$script_dir/.." && pwd)"
preset="${1:-mix}"
seconds="${2:-4}"
output_dir="$repo_dir/lab-output"
trace_file="$output_dir/$preset.atrc"
record_log="$output_dir/$preset.record.txt"
lab_log="$output_dir/$preset.lab.txt"
pid_file="$output_dir/$preset.pids.txt"
report_file="$output_dir/$preset.report.txt"
start_file="$output_dir/.$preset.start"

case "$preset" in
    *[!a-z0-9-]*)
        echo "run-lab: invalid preset: $preset" >&2
        exit 2
        ;;
esac
case "$seconds" in
    ''|*[!0-9]*)
        echo "run-lab: seconds must be an integer" >&2
        exit 2
        ;;
esac

mkdir -p "$output_dir"
cd "$repo_dir"
/bin/rm -f "$start_file"

lab_pid=""
trace_pid=""
cleanup() {
    /bin/rm -f "$start_file"
    if [[ -n "$lab_pid" ]]; then
        kill "$lab_pid" 2>/dev/null || true
    fi
    if [[ -n "$trace_pid" ]]; then
        kill "$trace_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

echo "Building optimized binaries with full DWARF symbols..."
cargo build --release --bin perfscan --bin perfscan-lab

echo "Authenticating for Apple system tracing..."
sudo -v

echo "Starting the lab processes in a blocked state..."
PERFSCAN_LAB_START_FILE="$start_file" \
    "$repo_dir/target/release/perfscan-lab" "$preset" "$seconds" \
    >"$lab_log" 2>&1 &
lab_pid=$!

ready=0
for ((attempt = 0; attempt < 500; attempt++)); do
    if /usr/bin/grep -q '^PERFSCAN_LAB READY' "$lab_log"; then
        ready=1
        break
    fi
    if ! kill -0 "$lab_pid" 2>/dev/null; then
        wait "$lab_pid" || true
        lab_pid=""
        cat "$lab_log"
        echo "run-lab: lab exited before becoming ready" >&2
        exit 1
    fi
    sleep 0.01
done
if [[ "$ready" -ne 1 ]]; then
    echo "run-lab: timed out waiting for lab processes" >&2
    exit 1
fi

sed -n \
    -e 's/^PERFSCAN_LAB BEGIN target_pid=\([0-9][0-9]*\).*/\1/p' \
    -e 's/^  helper pid=\([0-9][0-9]*\).*/\1/p' \
    -e 's/^  caller pid=\([0-9][0-9]*\).*/\1/p' \
    "$lab_log" | sort -n -u >"$pid_file"

target_pid="$(sed -n 's/^PERFSCAN_LAB BEGIN target_pid=\([0-9][0-9]*\).*/\1/p' "$lab_log")"
if [[ -z "$target_pid" || ! -s "$pid_file" ]]; then
    echo "run-lab: failed to inventory lab PIDs" >&2
    exit 1
fi

trace_args=(
    /usr/bin/trace record "$trace_file"
    --overwrite
    --plan custom
    --add scheduling
    --add cswitch-sampling
    --add thread-wakeup-sampling
    --omit Symbolication
    --end-after-duration "$((seconds + 2))s"
)
notification="perfscan-lab-start-$$"
/usr/bin/notifyutil -1 "$notification" &
notify_pid=$!

echo "Recording $preset for ${seconds}s to $trace_file..."
sudo -n "${trace_args[@]}" --notify-after-start "$notification" >"$record_log" 2>&1 &
trace_pid=$!

while kill -0 "$notify_pid" 2>/dev/null; do
    if ! kill -0 "$trace_pid" 2>/dev/null; then
        wait "$trace_pid" || true
        trace_pid=""
        cat "$record_log"
        echo "run-lab: trace exited before recording started" >&2
        exit 1
    fi
    sleep 0.02
done
wait "$notify_pid"
touch "$start_file"

wait "$lab_pid"
lab_pid=""
wait "$trace_pid"
trace_pid=""

cat "$lab_log"
cat "$record_log"

echo "Analyzing target pid $target_pid..."
report_color=0
if [[ -t 1 ]]; then
    report_color=1
fi
CLICOLOR_FORCE="$report_color" \
"$repo_dir/target/release/perfscan" analyze "$trace_file" --pid "$target_pid" \
    | tee "$report_file"
# Keep the saved report plain even when the terminal received colored output.
sed -i '' $'s/\033\\[[0-9;]*m//g' "$report_file"

echo "Trace:  $trace_file"
echo "Report: $report_file"
