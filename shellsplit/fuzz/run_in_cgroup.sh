#!/bin/bash
# Run fuzzers in a cgroup with proactive memory protection
# This script ensures memory limits are enforced BEFORE the system OOMs

set -e

# Default memory limit: 8GB
MEMORY_LIMIT="${FUZZ_MEMORY_LIMIT:-8G}"
# High-water mark for early kill (80% of limit)
MEMORY_HIGH="${FUZZ_MEMORY_HIGH:-80%}"
CGROUP_NAME="readonlybox_fuzz_$$"
# A PID-derived name can already exist after a crashed session or PID reuse.
# Only directories created by this invocation belong to its EXIT handler.
OWNED_V2=false
OWNED_V1=()

# OOM score adjustment - make fuzzer processes more likely to be killed
OOM_SCORE_ADJ=1000

# Detect cgroup version
CGROUP_VERSION=1
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
    CGROUP_VERSION=2
fi

cleanup_cgroup() {
    if [ "$CGROUP_VERSION" = "2" ]; then
        if [ "$OWNED_V2" = true ] && [ -d "/sys/fs/cgroup/$CGROUP_NAME" ]; then
            # Prefer the kernel's atomic cgroup-wide kill. Older kernels may
            # not have cgroup.kill, and the write can fail. Never release a
            # surviving workload into the unrestricted parent.
            if ! { [ -f "/sys/fs/cgroup/$CGROUP_NAME/cgroup.kill" ] &&
                   echo 1 2>/dev/null > "/sys/fs/cgroup/$CGROUP_NAME/cgroup.kill"; }; then
                for pid in $(cat "/sys/fs/cgroup/$CGROUP_NAME/cgroup.procs" 2>/dev/null || true); do
                    kill -KILL "$pid" 2>/dev/null || true
                done
            fi
            rmdir "/sys/fs/cgroup/$CGROUP_NAME" 2>/dev/null || true
        fi
    else
        # cgroup v1
        for ctrl in "${OWNED_V1[@]}"; do
            if [ -d "/sys/fs/cgroup/$ctrl/$CGROUP_NAME" ]; then
                # Kill all processes
                for pid in $(cat "/sys/fs/cgroup/$ctrl/$CGROUP_NAME/tasks" 2>/dev/null || true); do
                    kill -9 "$pid" 2>/dev/null || true
                done
                rmdir "/sys/fs/cgroup/$ctrl/$CGROUP_NAME" 2>/dev/null || true
            fi
        done
    fi
}

# Cleanup on exit
trap cleanup_cgroup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Require finite, nonnegative values representable by Bash arithmetic.
# numfmt alone also accepts values larger than a signed 64-bit integer.
parse_memory_settings() {
    local LC_ALL=C pct
    if ! LIMIT_BYTES=$(numfmt --from=iec -- "$MEMORY_LIMIT" 2>/dev/null) ||
       ! [[ "$LIMIT_BYTES" =~ ^[1-9][0-9]{0,18}$ ]] ||
       { [ "${#LIMIT_BYTES}" -eq 19 ] && [[ "$LIMIT_BYTES" > 9223372036854775807 ]]; }; then
        echo "ERROR: FUZZ_MEMORY_LIMIT must be a positive finite byte count" >&2
        return 1
    fi
    if [[ "$MEMORY_HIGH" == *% ]]; then
        pct=${MEMORY_HIGH%\%}
        if ! [[ "$pct" =~ ^(0|[1-9][0-9]?|100)$ ]]; then
            echo "ERROR: FUZZ_MEMORY_HIGH percentage must be between 0 and 100" >&2
            return 1
        fi
        # Divide first to avoid overflowing the product at large limits.
        HIGH_BYTES=$((LIMIT_BYTES / 100 * pct + LIMIT_BYTES % 100 * pct / 100))
    elif ! HIGH_BYTES=$(numfmt --from=iec -- "$MEMORY_HIGH" 2>/dev/null) ||
         ! [[ "$HIGH_BYTES" =~ ^(0|[1-9][0-9]{0,18})$ ]] ||
         { [ "${#HIGH_BYTES}" -eq 19 ] && [[ "$HIGH_BYTES" > 9223372036854775807 ]]; } ||
         [ "$HIGH_BYTES" -gt "$LIMIT_BYTES" ]; then
        echo "ERROR: FUZZ_MEMORY_HIGH must be a byte count within the memory limit" >&2
        return 1
    fi
}

setup_cgroup_v2() {
    local limit_bytes=$LIMIT_BYTES high_bytes=$HIGH_BYTES

    # Create cgroup
    mkdir "/sys/fs/cgroup/$CGROUP_NAME"
    OWNED_V2=true

    # Enable memory controller
    if [ -f /sys/fs/cgroup/cgroup.subtree_control ]; then
        echo "+memory" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || {
            echo "WARNING: Could not enable memory controller in cgroup v2"
        }
    fi

    # Set memory limits
    echo "$limit_bytes" > "/sys/fs/cgroup/$CGROUP_NAME/memory.max"
    echo "$high_bytes" > "/sys/fs/cgroup/$CGROUP_NAME/memory.high"
    echo "0" > "/sys/fs/cgroup/$CGROUP_NAME/memory.swap.max"

    # Enable OOM kill for the cgroup
    if [ -f "/sys/fs/cgroup/$CGROUP_NAME/memory.oom.group" ]; then
        echo "1" > "/sys/fs/cgroup/$CGROUP_NAME/memory.oom.group"
    fi

    echo "Created cgroup v2: $CGROUP_NAME"
    echo "  memory.max: $limit_bytes ($(numfmt --to=iec $limit_bytes))"
    echo "  memory.high: $high_bytes ($(numfmt --to=iec $high_bytes))"
}

setup_cgroup_v1() {
    local limit_bytes=$LIMIT_BYTES

    # CPU-only isolation does not enforce the advertised memory limit.
    if [ ! -d /sys/fs/cgroup/memory ]; then
        echo "ERROR: cgroup v1 memory controller is unavailable" >&2
        return 1
    fi

    # Create cgroups in relevant controllers
    for ctrl in memory cpu; do
        if [ -d "/sys/fs/cgroup/$ctrl" ]; then
            mkdir "/sys/fs/cgroup/$ctrl/$CGROUP_NAME"
            OWNED_V1+=("$ctrl")
        fi
    done

    # Set memory limits
    echo "$limit_bytes" > "/sys/fs/cgroup/memory/$CGROUP_NAME/memory.limit_in_bytes"
    echo "0" > "/sys/fs/cgroup/memory/$CGROUP_NAME/memory.swappiness"
    # memory.oom_control stays as it is: writing 1 to it would disable
    # the cgroup OOM killer and leave tasks blocked at the limit.

    # Set CPU limit (prevent CPU exhaustion)
    if [ -d "/sys/fs/cgroup/cpu/$CGROUP_NAME" ]; then
        # Allow 80% of one CPU - prevents runaway CPU usage
        echo "80000" > "/sys/fs/cgroup/cpu/$CGROUP_NAME/cpu.cfs_quota_us" 2>/dev/null || true
        echo "100000" > "/sys/fs/cgroup/cpu/$CGROUP_NAME/cpu.cfs_period_us" 2>/dev/null || true
    fi

    echo "Created cgroup v1: $CGROUP_NAME"
    echo "  memory.limit_in_bytes: $limit_bytes"
}

# The workload runs in a child that joins the cgroup before it replaces itself
# with the command. This supervisor stays outside the cgroup: an exec of the
# supervisor itself would skip its EXIT trap, and cleanup would also kill it.
# It waits, then returns the workload's status; the EXIT trap removes the
# cgroup. Explicitly inherit stdin: without a redirection Bash gives an
# asynchronous command /dev/null when job control is disabled.
run_in_cgroup_v2() {
    (
        # The function is called in an OR-list, which disables errexit.
        # Explicitly abort before exec if membership could not be established.
        echo "$BASHPID" > "/sys/fs/cgroup/$CGROUP_NAME/cgroup.procs" || exit 1
        echo "$OOM_SCORE_ADJ" > /proc/self/oom_score_adj 2>/dev/null || true
        exec -- "$@"
    ) <&0 &
    local workload=$!
    local status=0
    wait "$workload" || status=$?
    return "$status"
}

run_in_cgroup_v1() {
    (
        echo "$BASHPID" > "/sys/fs/cgroup/memory/$CGROUP_NAME/tasks" || exit 1
        if [ -d "/sys/fs/cgroup/cpu/$CGROUP_NAME" ]; then
            echo "$BASHPID" > "/sys/fs/cgroup/cpu/$CGROUP_NAME/tasks" || exit 1
        fi
        echo "$OOM_SCORE_ADJ" > /proc/self/oom_score_adj 2>/dev/null || true
        exec -- "$@"
    ) <&0 &
    local workload=$!
    local status=0
    wait "$workload" || status=$?
    return "$status"
}

# Main
if [ $# -lt 1 ]; then
    echo "Usage: $0 <command> [args...]"
    echo ""
    echo "Environment variables:"
    echo "  FUZZ_MEMORY_LIMIT - Memory limit (default: 8G)"
    echo "  FUZZ_MEMORY_HIGH - High watermark for early pressure (default: 80%)"
    echo ""
    echo "Examples:"
    echo "  $0 build-fuzz/fuzz_shellsplit build-fuzz/fuzz-corpus/shellsplit -max_total_time=60"
    exit 1
fi

# Validate configuration before touching controllers or starting a workload.
parse_memory_settings || exit 1

# Check if we can use cgroups (need root for cgroup creation)
if [ "$(id -u)" != "0" ]; then
    echo "WARNING: cgroups require root. Trying systemd-run fallback..."
    # systemd-run provides similar protection via systemd
    exec systemd-run \
        --scope \
        --property=MemoryMax="$LIMIT_BYTES" \
        --property=MemoryHigh="$HIGH_BYTES" \
        --property=MemorySwapMax=0 \
        --property=CPUQuota=80% \
        --user \
        -- "$@"
fi

# Set up cgroup
status=0
if [ "$CGROUP_VERSION" = "2" ]; then
    setup_cgroup_v2
    run_in_cgroup_v2 "$@" || status=$?
else
    setup_cgroup_v1
    run_in_cgroup_v1 "$@" || status=$?
fi
exit "$status"
