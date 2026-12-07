#!/bin/bash
# The memory watchdog measures the whole tree of its target, a supervisor such
# as timeout holding little memory itself, and must stop the descendants of the
# target as well as the target: once the target exits they are reparented and
# unreachable through it. A zero threshold sends the shutdown signal on the
# first check without creating memory pressure.
set -u

[ $# -ge 2 ] || { echo "usage: $0 <work-directory> <watchdog>..." >&2; exit 2; }
work=$1
shift
mkdir -p "$work"

status=0
# Intercept every kill in an isolated Bash process: invalid PID values
# must be rejected before the watchdog even attempts to probe a process.
cat > "$work/no-signal" <<'EOF'
kill() { printf '%s\n' "unexpected kill: $*" >> "$WATCHDOG_KILL_LOG"; return 1; }
sleep() { :; }
EOF
# A process may disappear, or be a zombie with no VmRSS, between the
# process-tree enumeration and the per-process RSS warning check.
cat > "$work/missing-rss" <<'EOF'
checks=0
kill() {
    [ "$1" = -0 ] || return 1
    checks=$((checks + 1))
    [ "$checks" -eq 1 ]
}
sleep() { :; }
pgrep() { return 1; }
cat() { return 1; }
EOF
for watchdog in "$@"; do
    rc=0
    WATCHDOG_TARGET_PID=12345 WATCHDOG_INTERVAL=1 WATCHDOG_THRESHOLD=95 \
        WATCHDOG_MEMORY_TOTAL_KB=100000 BASH_ENV="$work/missing-rss" \
        timeout 5 bash "$watchdog" >"$work/missing-rss.log" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ] || grep -q 'integer expression expected' "$work/missing-rss.log"; then
        echo "FAIL: $watchdog did not handle missing VmRSS" >&2
        cat "$work/missing-rss.log" >&2
        status=1
    fi
done
# Exercise the actual cgroup lookup in isolation. Colon is legal in a cgroup
# directory name. Stub only the filesystem reads; never signal a process.
for watchdog in "$@"; do
    result=$(bash -c '
        source <(sed -n "/^get_cgroup_memory_percent() {/,/^}/p" "$1")
        cat() {
            case "$1" in
                /proc/123/cgroup) printf "0::/slice:worker\n";;
                /sys/fs/cgroup/slice:worker/memory.current) echo 75;;
                /sys/fs/cgroup/slice:worker/memory.max) echo 100;;
                *) return 1;;
            esac
        }
        function [() {
            if [[ "$1" == -f ]]; then
                [[ "$2" == /sys/fs/cgroup/slice:worker/memory.current ||
                   "$2" == /sys/fs/cgroup/slice:worker/memory.max ]]
            else
                builtin [ "$@"
            fi
        }
        get_cgroup_memory_percent 123
    ' _ "$watchdog")
    if [ "$result" != 75 ]; then
        echo "FAIL: $watchdog truncated the cgroup pathname" >&2
        status=1
    fi
done
# A nested cgroup can have no private limit, or a looser constraint than
# its parent. In both cases the parent's aggregate use must be monitored.
for watchdog in "$@"; do
    for mode in v2-unlimited v2-limited v1-hierarchical v1-flat; do
        result=$(bash -c '
            source <(sed -n "/^get_cgroup_memory_percent() {/,/^}/p" "$1")
            mode=$2
            cat() {
                case "$1" in
                    /proc/123/cgroup)
                        if [[ "$mode" == v1-* ]]; then
                            printf "5:memory:/slice/worker\n"
                        else
                            printf "0::/slice/worker\n"
                        fi;;
                    /sys/fs/cgroup/slice/worker/memory.current|/sys/fs/cgroup/memory/slice/worker/memory.usage_in_bytes)
                        echo 10;;
                    /sys/fs/cgroup/slice/worker/memory.max)
                        if [ "$mode" = v2-unlimited ]; then echo max; else echo 1000; fi;;
                    /sys/fs/cgroup/memory/slice/worker/memory.limit_in_bytes) echo 1000;;
                    /sys/fs/cgroup/slice/memory.current|/sys/fs/cgroup/memory/slice/memory.usage_in_bytes) echo 95;;
                    /sys/fs/cgroup/slice/memory.max|/sys/fs/cgroup/memory/slice/memory.limit_in_bytes) echo 100;;
                    /sys/fs/cgroup/memory/slice/memory.use_hierarchy)
                        if [ "$mode" = v1-flat ]; then echo 0; else echo 1; fi;;
                    *) return 1;;
                esac
            }
            function [() {
                if [[ "$1" == -f ]]; then
                    cat "$2" >/dev/null
                else
                    builtin [ "$@"
                fi
            }
            get_cgroup_memory_percent 123
        ' _ "$watchdog" "$mode")
        expected=95
        [ "$mode" != v1-flat ] || expected=1
        if [ "$result" != "$expected" ]; then
            echo "FAIL: $watchdog $mode memory pressure: expected $expected, got $result" >&2
            status=1
        fi
    done
done
# An unlimited or lightly loaded leaf can still be constrained by a parent.
# Parent memory.current includes sibling usage as well as the target's usage.
for watchdog in "$@"; do
    for leaf_limit in max 200 50; do
        result=$(bash -c '
            source <(sed -n "/^get_cgroup_memory_percent() {/,/^}/p" "$1")
            leaf_limit=$2
            cat() {
                case "$1" in
                    /proc/123/cgroup) printf "0::/slice:worker/leaf\n";;
                    /sys/fs/cgroup/slice:worker/leaf/memory.current) echo 48;;
                    /sys/fs/cgroup/slice:worker/leaf/memory.max) echo "$leaf_limit";;
                    /sys/fs/cgroup/slice:worker/memory.current) echo 95;;
                    /sys/fs/cgroup/slice:worker/memory.max) echo 100;;
                    *) return 1;;
                esac
            }
            function [() {
                if [[ "$1" == -f ]]; then
                    [[ "$2" == /sys/fs/cgroup/slice:worker*/memory.current ||
                       "$2" == /sys/fs/cgroup/slice:worker*/memory.max ]]
                else
                    builtin [ "$@"
                fi
            }
            get_cgroup_memory_percent 123
        ' _ "$watchdog" "$leaf_limit")
        expected=95
        [ "$leaf_limit" != 50 ] || expected=96
        if [ "$result" != "$expected" ]; then
            echo "FAIL: $watchdog ignored ancestor/leaf maximum ($leaf_limit): $result != $expected" >&2
            status=1
        fi
    done
done
# The wrappers also support cgroup v1. A v2 membership on a hybrid host
# does not imply that the memory controller is on the v2 hierarchy.
for watchdog in "$@"; do
    for mode in v1 hybrid; do
        result=$(bash -c '
            source <(sed -n "/^get_cgroup_memory_percent() {/,/^}/p" "$1")
            mode=$2
            cat() {
                case "$1" in
                    /proc/123/cgroup)
                        [ "$mode" != hybrid ] || printf "0::/unified\n"
                        printf "5:cpu,memory:/slice:worker:\n";;
                    /sys/fs/cgroup/memory/slice:worker:/memory.usage_in_bytes) echo 95;;
                    /sys/fs/cgroup/memory/slice:worker:/memory.limit_in_bytes) echo 100;;
                    *) return 1;;
                esac
            }
            function [() {
                if [[ "$1" == -f ]]; then
                    [[ "$2" == /sys/fs/cgroup/memory/slice:worker:/memory.usage_in_bytes ||
                       "$2" == /sys/fs/cgroup/memory/slice:worker:/memory.limit_in_bytes ]]
                else
                    builtin [ "$@"
                fi
            }
            get_cgroup_memory_percent 123
        ' _ "$watchdog" "$mode")
        if [ "$result" != 95 ]; then
            echo "FAIL: $watchdog ignored $mode memory usage" >&2
            status=1
        fi
    done
done
# Hierarchical v1 accounting includes descendants in ancestor usage.
# Non-hierarchical parents do not constrain their children's memory usage.
for watchdog in "$@"; do
    for hierarchical in 0 1; do
        result=$(bash -c '
            source <(sed -n "/^get_cgroup_memory_percent() {/,/^}/p" "$1")
            hierarchical=$2
            cat() {
                case "$1" in
                    /proc/123/cgroup) printf "5:memory:/slice:worker/leaf\n";;
                    /sys/fs/cgroup/memory/slice:worker/leaf/memory.usage_in_bytes) echo 48;;
                    /sys/fs/cgroup/memory/slice:worker/leaf/memory.limit_in_bytes) echo 200;;
                    /sys/fs/cgroup/memory/slice:worker/memory.usage_in_bytes) echo 95;;
                    /sys/fs/cgroup/memory/slice:worker/memory.limit_in_bytes) echo 100;;
                    /sys/fs/cgroup/memory/slice:worker/memory.use_hierarchy) echo "$hierarchical";;
                    *) return 1;;
                esac
            }
            function [() {
                if [[ "$1" == -f ]]; then
                    [[ "$2" == /sys/fs/cgroup/memory/slice:worker*/memory.usage_in_bytes ||
                       "$2" == /sys/fs/cgroup/memory/slice:worker*/memory.limit_in_bytes ]]
                else
                    builtin [ "$@"
                fi
            }
            get_cgroup_memory_percent 123
        ' _ "$watchdog" "$hierarchical")
        expected=24
        [ "$hierarchical" != 1 ] || expected=95
        if [ "$result" != "$expected" ]; then
            echo "FAIL: $watchdog v1 hierarchy ($hierarchical): $result != $expected" >&2
            status=1
        fi
    done
done
# A zero hard limit is not unlimited. It leaves no headroom, even when
# current usage is zero. Test the actual lookup against synthetic procfs and
# cgroup files without changing a host's limits.
for watchdog in "$@"; do
    for version in v1 v2; do
        for current in 0 95; do
            result=$(bash -c '
                source <(sed -n "/^get_cgroup_memory_percent() {/,/^}/p" "$1")
                version=$2 current_bytes=$3
                cat() {
                    case "$1" in
                        /proc/123/cgroup)
                            if [ "$version" = v1 ]; then
                                echo "5:memory:/worker"
                            else
                                echo "0::/worker"
                            fi;;
                        /sys/fs/cgroup/worker/memory.current|/sys/fs/cgroup/memory/worker/memory.usage_in_bytes)
                            echo "$current_bytes";;
                        /sys/fs/cgroup/worker/memory.max|/sys/fs/cgroup/memory/worker/memory.limit_in_bytes)
                            echo 0;;
                        *) return 1;;
                    esac
                }
                function [() {
                    if [[ "$1" == -f ]]; then
                        case "$2" in
                            /sys/fs/cgroup/worker/memory.current|/sys/fs/cgroup/worker/memory.max|/sys/fs/cgroup/memory/worker/memory.usage_in_bytes|/sys/fs/cgroup/memory/worker/memory.limit_in_bytes) return 0;;
                            *) return 1;;
                        esac
                    else
                        builtin [ "$@"
                    fi
                }
                get_cgroup_memory_percent 123
            ' _ "$watchdog" "$version" "$current")
            if [ "$result" != 100 ]; then
                echo "FAIL: $watchdog ignored zero $version limit (usage $current): $result" >&2
                status=1
            fi
        done
    done
done
# Zombies and processes exiting during collection have no VmRSS field.
# Exercise one monitoring iteration with a synthetic procfs response.
cat > "$work/missing-rss" <<'EOF'
sleep_calls=0
sleep() { sleep_calls=$((sleep_calls + 1)); [ "$sleep_calls" -eq 1 ]; }
kill() { return 0; }
pgrep() { return 1; }
cat() {
    case "$1" in
        /proc/12345/stat) printf '12345 (supervisor) R 1 1 1 0 0\n';;
        /proc/12345/status) printf 'Name:\tsupervisor\nState:\tR (running)\n';;
        /proc/12345/cgroup) return 1;;
        *) command cat "$@";;
    esac
}
EOF
for watchdog in "$@"; do
    WATCHDOG_TARGET_PID=12345 WATCHDOG_INTERVAL=1 WATCHDOG_THRESHOLD=95 \
        WATCHDOG_MEMORY_TOTAL_KB=100000 BASH_ENV="$work/missing-rss" \
        bash "$watchdog" >"$work/missing-rss.log" 2>"$work/missing-rss.err"
    if [ -s "$work/missing-rss.err" ]; then
        cat "$work/missing-rss.err" >&2
        echo "FAIL: $watchdog interpreted a missing RSS as an integer" >&2
        status=1
    fi
done
for watchdog in "$@"; do
    for invalid in 0 1 -1 -123 bogus 2147483648; do
        rm -f "$work/kill.log"
        rc=0
        WATCHDOG_TARGET_PID="$invalid" BASH_ENV="$work/no-signal" \
            WATCHDOG_KILL_LOG="$work/kill.log" timeout 5 bash "$watchdog" \
            >"$work/log" 2>&1 || rc=$?
        if [ "$rc" -ne 1 ] || [ -e "$work/kill.log" ]; then
            echo "FAIL: $watchdog accepted invalid target $invalid" >&2
            status=1
        fi
    done
done
for watchdog in "$@"; do
    for setting in WATCHDOG_INTERVAL=0 WATCHDOG_INTERVAL=-1 \
        WATCHDOG_INTERVAL=oops WATCHDOG_THRESHOLD=oops \
        WATCHDOG_THRESHOLD=101 WATCHDOG_MEMORY_TOTAL_KB=0 \
        WATCHDOG_MEMORY_TOTAL_KB=oops; do
        rm -f "$work/kill.log"
        rc=0
        WATCHDOG_TARGET_PID=12345 WATCHDOG_INTERVAL=1 WATCHDOG_THRESHOLD=95 \
            WATCHDOG_MEMORY_TOTAL_KB=100000 BASH_ENV="$work/no-signal" \
            WATCHDOG_KILL_LOG="$work/kill.log" \
            timeout 5 env "$setting" bash "$watchdog" \
            >"$work/log" 2>&1 || rc=$?
        if [ "$rc" -ne 1 ] || [ -e "$work/kill.log" ]; then
            echo "FAIL: $watchdog accepted invalid setting $setting" >&2
            status=1
        fi
    done
done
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
    # PID 0 names the caller's own process group: never signal it.
    if [ "$child" -le 0 ]; then
        echo "FAIL: $watchdog: the child never recorded its pid" >&2
        status=1
    elif kill -0 "$child" 2>/dev/null; then
        echo "FAIL: $watchdog left child $child running" >&2
        kill -9 "$child" 2>/dev/null
        status=1
    fi
    kill -9 "$parent" 2>/dev/null
    wait "$parent" 2>/dev/null
done
# A child holding 60 MB under a supervisor is 60% of a nominal 100 MB, past a
# threshold of 50%, though the supervisor alone is not.
for watchdog in "$@"; do
    rm -f "$work/log"
    bash -c 'python3 -c "
import time
data = bytearray(60 << 20)
data[::4096] = b\"x\" * len(data[::4096])
time.sleep(300)
" & echo $! > "$1"; wait' _ "$work/holder" &
    parent=$!
    sleep 2
    WATCHDOG_TARGET_PID=$parent WATCHDOG_THRESHOLD=50 WATCHDOG_INTERVAL=1 \
        WATCHDOG_MEMORY_TOTAL_KB=100000 \
        timeout 30 bash "$watchdog" >"$work/log" 2>&1
    grep -q "Memory usage at" "$work/log" ||
        { echo "FAIL: $watchdog ignored the memory of its target's child" >&2; status=1; }
    holder=$(cat "$work/holder" 2>/dev/null || echo 0)
    kill -9 "$parent" 2>/dev/null
    [ "$holder" -gt 0 ] && kill -9 "$holder" 2>/dev/null
    wait "$parent" 2>/dev/null
done
exit "$status"
