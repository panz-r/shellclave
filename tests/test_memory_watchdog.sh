#!/bin/bash
# The memory watchdog must stop the descendants of its target as well as the
# target: once the target exits they are reparented and unreachable through it.
# A zero threshold sends the shutdown signal on the first check without
# creating memory pressure.
set -u

[ $# -ge 2 ] || { echo "usage: $0 <work-directory> <watchdog>..." >&2; exit 2; }
work=$1
shift
mkdir -p "$work"

status=0
for watchdog in "$@"; do
    rm -f "$work/child" "$work/log"
    bash -c 'sleep 300 & echo $! > "$1"; wait' _ "$work/child" &
    parent=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ -s "$work/child" ] && break
        sleep 0.2
    done
    child=$(cat "$work/child" 2>/dev/null || echo 0)
    WATCHDOG_TARGET_PID=$parent WATCHDOG_THRESHOLD=0 WATCHDOG_INTERVAL=1 \
        bash "$watchdog" >"$work/log" 2>&1
    sleep 0.5
    if kill -0 "$child" 2>/dev/null; then
        echo "FAIL: $watchdog left child $child running" >&2
        kill -9 "$child" 2>/dev/null
        status=1
    fi
    kill -9 "$parent" 2>/dev/null
    wait "$parent" 2>/dev/null
done
exit "$status"
