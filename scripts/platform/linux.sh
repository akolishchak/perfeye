#!/bin/bash
# Sourced by run-lab.sh. Keep scheduler events system-wide to retain helpers
# and CPU competitors. No periodic CPU sampling is enabled.
authenticate_trace() {
    command -v perf >/dev/null || { echo 'run-lab: install Linux perf first' >&2; exit 1; }
    echo 'Authenticating for Linux scheduler tracing...'
    sudo -v
}

start_recording() {
    control_dir="$(mktemp -d "$output_dir/.perf-control.XXXXXX")"
    mkfifo "$control_dir/control" "$control_dir/ack"
    exec {control_fd}<>"$control_dir/control"
    exec {ack_fd}<>"$control_dir/ack"
    # Preserve the running kernel's symbols for unprivileged offline analysis.
    # This reads symbol names/addresses, not kernel memory.
    sudo -n cat /proc/kallsyms >"$trace_file.kallsyms"
    chmod 600 "$trace_file.kallsyms"
    echo "Recording $preset for ${seconds}s to $trace_file..."
    sudo -n perf record -a -o "$trace_file" --call-graph dwarf,8192 \
        -m 1024 -c 1 --clockid mono --sample-cpu --timestamp --no-buildid-cache --buildid-all \
        -e sched:sched_switch -e sched:sched_waking -e sched:sched_wakeup_new \
        --delay=-1 --control="fifo:$control_dir/control,$control_dir/ack" \
        -- sleep "$((seconds + 2))" >"$record_log" 2>&1 &
    trace_pid=$!
    printf 'enable\n' >&"$control_fd"
    if ! read -r -t 10 -u "$ack_fd" ack || [[ "$ack" != ack ]]; then
        cat "$record_log" >&2
        echo 'run-lab: perf did not acknowledge recording start' >&2
        exit 1
    fi
    touch "$start_file"
}

finish_recording() {
    sudo -n chown "$(id -u):$(id -g)" "$trace_file"
    chmod 600 "$trace_file"
}

cleanup_recording() {
    # Children waiting for the start file must also stop if capture fails.
    if [[ -n "${lab_pid:-}" ]]; then
        while read -r child; do
            kill "$child" 2>/dev/null || true
        done < <(pgrep -P "$lab_pid" || true)
    fi
    if [[ -n "${control_dir:-}" ]]; then
        # Stop collection on an interrupted run even when sudo owns perf.
        if [[ -n "${control_fd:-}" ]]; then
            printf 'stop\n' >&"$control_fd" || true
            exec {control_fd}>&-
        fi
        if [[ -n "${ack_fd:-}" ]]; then
            exec {ack_fd}>&-
        fi
        /bin/rm -f "$control_dir/control" "$control_dir/ack"
        rmdir "$control_dir"
    fi
}
