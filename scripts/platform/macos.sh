#!/bin/bash
# Sourced by run-lab.sh after it establishes paths and the blocked lab processes.
authenticate_trace() {
    echo "Authenticating for Apple system tracing..."
    sudo -v
}

start_recording() {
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
}
