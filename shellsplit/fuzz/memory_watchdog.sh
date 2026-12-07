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

# Highest memory use relative to a limit on the PID's cgroup or any of
# its ancestors. A child with memory.max=max still shares its parent's limit.
get_cgroup_memory_percent() {
    local pid=$1 memberships entry hierarchy controllers cgroup_path
    local mount usage_file limit_file directory current max percent highest=""
    local first level_hierarchical
    memberships=$(cat "/proc/$pid/cgroup" 2>/dev/null) || return 0
    while IFS= read -r entry; do
        # Split only the first two delimiters; paths may contain colons.
        hierarchy=${entry%%:*}
        entry=${entry#*:}
        controllers=${entry%%:*}
        cgroup_path=${entry#*:}
        if [ "$hierarchy" = 0 ] && [ -z "$controllers" ]; then
            mount=/sys/fs/cgroup
            usage_file=memory.current
            limit_file=memory.max
        elif [[ ",$controllers," == *,memory,* ]]; then
            # The v1 wrapper uses the memory controller's separate mount.
            mount=/sys/fs/cgroup/memory
            usage_file=memory.usage_in_bytes
            limit_file=memory.limit_in_bytes
        else
            continue
        fi
        # Walk within this controller's mount only. A hybrid hierarchy
        # may not have memory files on its v2 side at all.
        cgroup_path=${cgroup_path%/}
        first=true
        while true; do
            directory="$mount$cgroup_path"
            # Older v1 kernels can disable hierarchical memory accounting;
            # such a parent's usage is not an effective limit on this PID.
            level_hierarchical=true
            if [ "$usage_file" = memory.usage_in_bytes ] && [ "$first" = false ] &&
               [ "$(cat "$directory/memory.use_hierarchy" 2>/dev/null)" != 1 ]; then
                level_hierarchical=false
            fi
            if [ "$level_hierarchical" = true ] && [ -f "$directory/$usage_file" ] &&
               [ -f "$directory/$limit_file" ]; then
                current=$(cat "$directory/$usage_file" 2>/dev/null) || current=""
                max=$(cat "$directory/$limit_file" 2>/dev/null) || max=""
                if [[ "$current" =~ ^[0-9]+$ && "$max" =~ ^(0|[1-9][0-9]*)$ ]]; then
                    if [ "$max" = 0 ]; then
                        percent=100
                    else
                        percent=$((current * 100 / max))
                    fi
                    if [ -z "$highest" ] || [ "$percent" -gt "$highest" ]; then
                        highest=$percent
                    fi
                fi
            fi
            [ -n "$cgroup_path" ] || break
            cgroup_path=${cgroup_path%/*}
            first=false
        done
    done <<< "$memberships"
    [ -z "$highest" ] || echo "$highest"
}

# Find all child PIDs
get_all_children() {
    local parent=$1
    # The target may be the supervisor that launched this watchdog. Its
    # monitoring subprocesses are not part of the monitored workload.
    [ "$parent" != "$$" ] || return 0
    local children
    children=$(pgrep -P "$parent" 2>/dev/null || true)
    echo "$parent"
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
        rss=$(cat /proc/$pid/status 2>/dev/null | awk '$1 == "VmRSS:" {print $2}' || echo 0)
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
# kill -0 alone also succeeds for an exited, unreaped (zombie) process.
# Parse the state after the final closing parenthesis: comm may contain
# whitespace, parentheses and even newlines.
target_running() {
    local stat rest
    kill -0 "$TARGET_PID" 2>/dev/null || return 1
    stat=$(cat "/proc/$TARGET_PID/stat" 2>/dev/null) || return 1
    rest=${stat##*) }
    case "${rest%% *}" in
        Z|X|x|"") return 1;;
    esac
    return 0
}

while true; do
    sleep "$INTERVAL" || exit 1

    # Check if the target is still running, not merely awaiting reaping.
    if ! target_running; then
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
        if ! target_running; then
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
        child_rss=$(cat /proc/$pid/status 2>/dev/null | awk '$1 == "VmRSS:" {print $2}' || echo 0)
        # If any single child uses >1.5GB, it's likely hitting the 2GB limit
        if [ "${child_rss:-0}" -gt 1500000 ]; then  # 1.5GB in KB
            echo "WARNING: Child PID $pid using ${child_rss}KB RSS"
        fi
    done
done
