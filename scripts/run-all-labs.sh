#!/bin/bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"
seconds="${1:-4}"
mkdir -p lab-output

run_suite() {
    cargo build --release --bin perfscan --bin perfscan-lab || return
    local scenarios scenario status failed=0
    scenarios="$(target/release/perfscan-lab list | sed -n 's/^  //p')" || return
    if [[ -z "$scenarios" ]]; then
        echo 'run-all-labs: no scenarios were listed' >&2
        return 1
    fi
    for scenario in $scenarios mix; do
        if bash scripts/run-lab.sh "$scenario" "$seconds"; then
            echo "RECORDED: $scenario"
        else
            status=$?
            echo "FAILED: $scenario (exit $status)"
            case "$status" in 130|143) return "$status" ;; esac
            failed=1
        fi
    done
    return "$failed"
}

run_suite 2>&1 | tee lab-output/all-labs.txt
