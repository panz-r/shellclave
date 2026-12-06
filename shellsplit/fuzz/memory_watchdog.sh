#!/bin/bash
# Memory watchdog - proactively kills fuzzer if memory pressure is too high
# This runs in parallel with fuzzing to provide faster OOM protection than kernel OOM killer

INTERVAL="${WATCHDOG_INTERVAL:-1}"  # Check every N seconds
MEMORY_THRESHOLD="${WATCHDOG_THRESHOLD:-95}"  # Kill at % of cgroup limit
TARGET_PID="${WATCHDOG_TARGET_PID:-}"

if [ -z "$TARGET_PID" ]; then
    echo "Usage: WATCHDOG_TARGET_PID=<pid> $0"
    echo ""
    echo "Environment:"
    echo "  WATCHDOG_TARGET_PID - PID to monitor and kill if needed"
    echo "  WATCHDOG_INTERVAL - Check interval in seconds (default: 1)"
    echo "  WATCHDOG_THRESHOLD - Memory % threshold to kill at (default: 95)"
    echo "  WATCHDOG_MEMORY_TOTAL_KB - Memory the RSS share is taken of (default: MemTotal)"
    exit 1
fi

# A watchdog may only target one real process, never PID 0, -1, a
# negative process-group ID, or init. Bound the number before arithmetic.
if ! [[ "$TARGET_PID" =~ ^[1-9][0-9]{0,9}$ ]] ||
   (( TARGET_PID < 2 || TARGET_PID > 2147483647 )); then
    echo "WATCHDOG_TARGET_PID must be a positive process ID greater than 1" >&2
    exit 1
fi

# Reject invalid monitoring settings before probing or signaling a process.
# A zero threshold intentionally triggers immediate shutdown (used by tests).
if ! [[ "$INTERVAL" =~ ^[0-9]+(\.[0-9]+)?$ && "$INTERVAL" =~ [1-9] ]]; then
    echo "WATCHDOG_INTERVAL must be a positive number of seconds" >&2
    exit 1
fi
if ! [[ "$MEMORY_THRESHOLD" =~ ^(0|[1-9][0-9]{0,2})$ ]] ||
   (( MEMORY_THRESHOLD > 100 )); then
    echo "WATCHDOG_THRESHOLD must be an integer from 0 to 100" >&2
    exit 1
fi
if [ -n "${WATCHDOG_MEMORY_TOTAL_KB:-}" ] &&
   ! [[ "$WATCHDOG_MEMORY_TOTAL_KB" =~ ^[1-9][0-9]{0,17}$ ]]; then
    echo "WATCHDOG_MEMORY_TOTAL_KB must be a positive decimal integer" >&2
    exit 1
fi

# Percentage of its memory limit used by the cgroup of a PID; nothing when
# that cgroup has no limit to compare with.
get_cgroup_memory_percent() {
    local pid=$1 memberships entry hierarchy controllers cgroup_path
    local mem_current mem_max current max
    memberships=$(cat "/proc/$pid/cgroup" 2>/dev/null) || return 0
    while IFS= read -r entry; do
        # Split only the first two delimiters; paths may contain colons.
        hierarchy=${entry%%:*}
        entry=${entry#*:}
        controllers=${entry%%:*}
        cgroup_path=${entry#*:}
        if [ "$hierarchy" = 0 ] && [ -z "$controllers" ]; then
            mem_current="/sys/fs/cgroup$cgroup_path/memory.current"
            mem_max="/sys/fs/cgroup$cgroup_path/memory.max"
        elif [[ ",$controllers," == *,memory,* ]]; then
            # The v1 wrapper uses the memory controller's separate mount.
            mem_current="/sys/fs/cgroup/memory$cgroup_path/memory.usage_in_bytes"
            mem_max="/sys/fs/cgroup/memory$cgroup_path/memory.limit_in_bytes"
        else
            continue
        fi
        # A hybrid hierarchy may have a v2 membership but no v2 memory
        # controller. Continue looking for the v1 controller in that case.
        if [ -f "$mem_current" ] && [ -f "$mem_max" ]; then
            current=$(cat "$mem_current" 2>/dev/null) || continue
            max=$(cat "$mem_max" 2>/dev/null) || continue
            if [ "$max" != "0" ] && [ "$max" != "max" ]; then
                echo "$((current * 100 / max))"
                return 0
            fi
        fi
    done <<< "$memberships"
}

# Find all child PIDs
get_all_children() {
    local parent=$1
    local children
    children=$(pgrep -P "$parent" 2>/dev/null || true)
    echo "$parent $children"
    for child in $children; do
        get_all_children "$child"
    done
}

# Get total RSS of the target's process tree: the target is often only a
# supervisor, such as timeout, of the processes that hold the memory.
get_tree_rss() {
    local total=0
    for pid in $(get_all_children "$TARGET_PID" | tr ' ' '\n' | sort -u); do
        local rss
        rss=$(cat /proc/$pid/status 2>/dev/null | grep VmRSS | awk '{print $2}' || echo 0)
        total=$((total + ${rss:-0}))
    done
    echo "$total"
}

# Memory use of the whole tree as a percentage: the highest of each member's
# cgroup use against its limit, which includes a dedicated workload cgroup
# the target itself is not in, and the tree's RSS against system memory.
get_memory_usage() {
    local highest=0 pid percent kb_total
    for pid in $(get_all_children "$TARGET_PID" | tr ' ' '\n' | sort -u); do
        percent=$(get_cgroup_memory_percent "$pid")
        if [ -n "$percent" ] && [ "$percent" -gt "$highest" ]; then
            highest=$percent
        fi
    done
    kb_total="${WATCHDOG_MEMORY_TOTAL_KB:-$(grep MemTotal /proc/meminfo | awk '{print $2}')}"
    if [ -n "$kb_total" ] && [ "$kb_total" != "0" ]; then
        percent=$(($(get_tree_rss) * 100 / kb_total))
        if [ "$percent" -gt "$highest" ]; then
            highest=$percent
        fi
    fi
    echo "$highest"
}

echo "Memory watchdog started for PID $TARGET_PID"
echo "Threshold: ${MEMORY_THRESHOLD}%"
echo "Interval: ${INTERVAL}s"
echo ""

# The target's descendants as they were when it was told to stop. Once the
# target has exited its children are reparented and can no longer be found
# through it, so they are recorded before the first signal.
TRACKED=""
kill_tracked() {
    local pid
    for pid in $TRACKED; do
        if [ "$pid" != "$TARGET_PID" ] && kill -0 "$pid" 2>/dev/null; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    done
}
while true; do
    sleep "$INTERVAL" || exit 1

    # Check if target still exists
    if ! kill -0 "$TARGET_PID" 2>/dev/null; then
        kill_tracked
        echo "Target PID $TARGET_PID exited, watchdog stopping"
        exit 0
    fi

    # Get memory usage percentage
    mem_pct=$(get_memory_usage)

    if [ "$mem_pct" -ge "$MEMORY_THRESHOLD" ]; then
        echo "WARNING: Memory usage at ${mem_pct}% (threshold: ${MEMORY_THRESHOLD}%)"
        echo "Sending SIGTERM to PID $TARGET_PID and children"
        TRACKED=$(get_all_children "$TARGET_PID" | tr ' ' '\n' | sort -u)
        for pid in $TRACKED; do
            kill -TERM "$pid" 2>/dev/null || true
        done
        sleep 2
        if ! kill -0 "$TARGET_PID" 2>/dev/null; then
            kill_tracked
            echo "Target PID $TARGET_PID exited, watchdog stopping"
            exit 0
        fi

        # Shut down as soon as the grace period ends.
        echo "Sending SIGKILL to PID $TARGET_PID and children"
        for pid in $(get_all_children "$TARGET_PID" | tr ' ' '\n' | sort -u) \
            $TRACKED; do
            kill -9 "$pid" 2>/dev/null || true
        done
        exit 1
    fi

    # Also check if any individual child is using too much memory
    for pid in $(get_all_children "$TARGET_PID" | tr ' ' '\n' | sort -u); do
        child_rss=$(cat /proc/$pid/status 2>/dev/null | grep VmRSS | awk '{print $2}' || echo 0)
        # If any single child uses >1.5GB, it's likely hitting the 2GB limit
        if [ "${child_rss:-0}" -gt 1500000 ]; then  # 1.5GB in KB
            echo "WARNING: Child PID $pid using ${child_rss}KB RSS"
        fi
    done
done
