#!/bin/bash
# Run fuzzing session for 4 hours with memory protection and isolation
# Matches the pattern used by shellsplit and c-dfa fuzzing
#
# Usage: ./run_fuzzing_4h.sh [workers] [duration_seconds]
# Default: 2 workers, 4 hours

set -euo pipefail

# A detected sanitizer defect must fail the session, even when the caller's
# environment specifies a successful exit status or recovery.
export ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}halt_on_error=1:exitcode=1"
export LSAN_OPTIONS="${LSAN_OPTIONS:+$LSAN_OPTIONS:}exitcode=1"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}halt_on_error=1:exitcode=1"

WORKERS="${1-2}"
DURATION="${2-14400}"
# libFuzzer accepts signed integer options; zero disables the time limit.
# Limit the values to nine decimal digits, leaving room for timeout's grace
# period without overflow or Bash's leading-zero octal interpretation.
if (( $# > 2 )) || [[ ! "$WORKERS" =~ ^[1-9][0-9]{0,8}$ ]] ||
    [[ ! "$DURATION" =~ ^[1-9][0-9]{0,8}$ ]]; then
    echo "usage: $0 [workers] [duration_seconds] (positive decimal integers, at most 9 digits)" >&2
    exit 2
fi
MEMORY_LIMIT="${FUZZ_MEMORY_LIMIT:-8G}"

WATCHDOG_PID=""
FUZZER_PID=""
SESSION_DIR=""

# Resolve the script itself as well as symlinked directories.
script_path=$(readlink -f -- "${BASH_SOURCE[0]}" && printf '.')
script_path=${script_path%$'\n.'}
script_parent=${script_path%/*}
SCRIPT_DIR="$(CDPATH= cd -P -- "$script_parent/." && printf '%s.' "$PWD")"
SCRIPT_DIR=${SCRIPT_DIR%.}
REPO_ROOT="$(CDPATH= cd -P -- "$SCRIPT_DIR/../.." && printf '%s.' "$PWD")"
REPO_ROOT=${REPO_ROOT%.}
BUILD_DIR="${FUZZ_BUILD_DIR:-$REPO_ROOT/build-fuzz}"
# libFuzzer's -jobs logs are relative to its working directory. Resolve the
# build path before changing into the private session log directory.
case "$BUILD_DIR" in
  /*) ;;
  *) BUILD_DIR="$PWD/$BUILD_DIR" ;;
esac
mkdir -p -- "$BUILD_DIR"
BUILD_DIR="$(CDPATH= cd -P -- "$BUILD_DIR" && printf '%s.' "$PWD")"
BUILD_DIR=${BUILD_DIR%.}

# A timestamp alone repeats within a second: the unique suffix keeps two
# sessions' logs apart.
mkdir -p "$SCRIPT_DIR/logs"
LOG_DIR="$(mktemp -d "$SCRIPT_DIR/logs/$(date +%Y%m%d_%H%M%S)_XXXXXX")"

echo "========================================"
echo "Shellgate Fuzzing Session"
echo "========================================"
echo "Fuzzer: shellgate_fuzzer"
echo "Workers: $WORKERS"
echo "Duration: $DURATION seconds"
echo "Memory limit: $MEMORY_LIMIT"
echo "Log directory: $LOG_DIR"
echo "========================================"

# Ensure crashes directory exists (libFuzzer requires it for artifact_prefix)
mkdir -p "$SCRIPT_DIR/crashes"

fuzzer_child_active() {
    jobs -pr | grep -Fx "$FUZZER_PID" >/dev/null ||
      jobs -ps | grep -Fx "$FUZZER_PID" >/dev/null
}
cleanup() {
    echo ""
    echo "========================================"
    echo "Fuzzing session ending"
    echo "========================================"
    if [ -n "$WATCHDOG_PID" ]; then
        # Fall back to the child PID if setsid has not yet established its group.
        kill -TERM -- "-$WATCHDOG_PID" 2>/dev/null ||
            kill -TERM "$WATCHDOG_PID" 2>/dev/null || true
        wait "$WATCHDOG_PID" 2>/dev/null || true
    fi
    # The fuzzer was started in a process group of its own, so this session's
    # processes, and only they, are the members of that group. No command-line
    # match is used: it would also reach other sessions' fuzzers.
    if [ -n "$FUZZER_PID" ]; then
        # setsid may not yet have established the new process group. Only
        # fall back to the positive PID while it is still our own job.
        if ! kill -TERM -- "-$FUZZER_PID" 2>/dev/null &&
            fuzzer_child_active; then
            kill -TERM "$FUZZER_PID" 2>/dev/null || true
        fi
        for _ in 1 2 3 4 5; do
            if ! kill -0 -- "-$FUZZER_PID" 2>/dev/null &&
                ! fuzzer_child_active; then
                break
            fi
            sleep 1
        done
        if ! kill -KILL -- "-$FUZZER_PID" 2>/dev/null &&
            fuzzer_child_active; then
            kill -KILL "$FUZZER_PID" 2>/dev/null || true
        fi
        wait "$FUZZER_PID" 2>/dev/null || true
    fi
    rm -f -- "$LOG_DIR"/{fuzz-target,session-corpus,seed-corpus,artifacts,fuzz-dictionary}
    if [ -n "$SESSION_DIR" ]; then
        rm -rf "$SESSION_DIR"
    fi
}
# A signal ends the script: running the handler alone would let it carry on.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

FUZZER_BIN="$BUILD_DIR/fuzz_shellgate"
echo "Configuring and rebuilding fuzz_shellgate (clang required for libFuzzer)..."
compiler_changed=false
if [ -f "$BUILD_DIR/CMakeCache.txt" ]; then
    fuzz_cc=$(command -v clang)
    fuzz_cxx=$(command -v clang++)
    cached_cc=$(sed -n 's/^CMAKE_C_COMPILER:[^=]*=//p' "$BUILD_DIR/CMakeCache.txt")
    cached_cxx=$(sed -n 's/^CMAKE_CXX_COMPILER:[^=]*=//p' "$BUILD_DIR/CMakeCache.txt")
    if { [ -n "$cached_cc" ] && [ "$cached_cc" != "$fuzz_cc" ]; } ||
       { [ -n "$cached_cxx" ] && [ "$cached_cxx" != "$fuzz_cxx" ]; }; then
        compiler_changed=true
    fi
fi
configure_fuzzer() {
    cmake -S "$REPO_ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Debug \
        "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_DEBUG=$BUILD_DIR" \
        -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
        -DBUILD_TESTING=OFF -DSHELLCLAVE_BUILD_TOOLS=OFF \
        -DSHELLCLAVE_ENABLE_TSAN=OFF -DSHELLCLAVE_ENABLE_COVERAGE=OFF \
        -DSHELLCLAVE_BUILD_FUZZERS=ON
}
if [ "$compiler_changed" = true ]; then
    configure_fuzzer || true
fi
configure_fuzzer
cmake --build "$BUILD_DIR" --config Debug --target fuzz_shellgate

SEED_DIR="$SCRIPT_DIR/smoke-seeds"
SESSION_ROOT="$BUILD_DIR/fuzz-session-shellgate"
mkdir -p "$SESSION_ROOT"
SESSION_DIR="$(mktemp -d "$SESSION_ROOT/XXXXXX")"

# In -jobs mode libFuzzer builds worker shell commands from argv without
# quoting pathnames. Use shell-safe relative aliases in the private log
# directory; the real corpus and crash paths can contain arbitrary bytes.
ln -s -- "$FUZZER_BIN" "$LOG_DIR/fuzz-target"
ln -s -- "$SESSION_DIR" "$LOG_DIR/session-corpus"
ln -s -- "$SEED_DIR" "$LOG_DIR/seed-corpus"
ln -s -- "$SCRIPT_DIR/crashes" "$LOG_DIR/artifacts"

FUZZER_ARGS=(
    "./session-corpus"
    "./seed-corpus"
    "-artifact_prefix=./artifacts/shellgate_"
    "-max_len=4096"
    "-max_total_time=$DURATION"
    "-jobs=$WORKERS"
    "-workers=$WORKERS"
    "-print_final_stats=1"
    "-rss_limit_mb=4096"
)

if [ -f "$SCRIPT_DIR/shell_dict.txt" ]; then
    ln -s -- "$SCRIPT_DIR/shell_dict.txt" "$LOG_DIR/fuzz-dictionary"
    FUZZER_ARGS+=("-dict=./fuzz-dictionary")
fi

echo ""
echo "Starting fuzzer: $FUZZER_BIN ${FUZZER_ARGS[*]}"
echo ""

# Detect whether the fuzzer has libFuzzer linked
# libFuzzer supports -help=1; standalone driver does not (reads stdin and hangs)
HAS_LIBFUZZER=false
timeout -s KILL 3 "$FUZZER_BIN" -help=1 > /dev/null 2>&1 && HAS_LIBFUZZER=true

if [ "$HAS_LIBFUZZER" = "false" ]; then
    echo "ERROR: $FUZZER_BIN was not built with libFuzzer."
    echo "Use a fresh FUZZ_BUILD_DIR or configure it with Clang."
    exit 1
fi

# The memory limit is enforced by a cgroup (root) or a systemd scope (other
# users, when a user manager answers). Without either, only libFuzzer's own
# RSS limit applies, and the limit shown above is not enforced: say so.
# Wrap with timeout as safety net, allowing libFuzzer the same shutdown
# margin with or without isolation after its -max_total_time expires.
ISOLATION=""
if [ -f "$SCRIPT_DIR/run_in_cgroup.sh" ]; then
    if [ "$(id -u)" = "0" ]; then
        ISOLATION=cgroup
    elif command -v systemd-run >/dev/null 2>&1 &&
        systemd-run --user --scope --quiet true >/dev/null 2>&1; then
        ISOLATION=systemd
    fi
fi
cd "$LOG_DIR"
if [ -n "$ISOLATION" ]; then
    echo "Memory limit $MEMORY_LIMIT enforced through $ISOLATION"
    setsid timeout --kill-after=5s "$((DURATION + 60))" "$SCRIPT_DIR/run_in_cgroup.sh" ./fuzz-target "${FUZZER_ARGS[@]}" > "$LOG_DIR/fuzzer.log" 2>&1 &
else
    echo "WARNING: memory limit $MEMORY_LIMIT is NOT enforced (no cgroup or" \
        "systemd scope available); only libFuzzer's rss_limit_mb applies"
    setsid timeout --kill-after=5s "$((DURATION + 60))" ./fuzz-target "${FUZZER_ARGS[@]}" > "$LOG_DIR/fuzzer.log" 2>&1 &
fi
FUZZER_PID=$!

# Start memory watchdog if available
if [ -f "$SCRIPT_DIR/memory_watchdog.sh" ]; then
    # Track the watchdog itself, not the last process in a tee pipeline.
    WATCHDOG_TARGET_PID=$FUZZER_PID setsid "$SCRIPT_DIR/memory_watchdog.sh" > "$LOG_DIR/watchdog.log" 2>&1 &
    WATCHDOG_PID=$!
    echo "Watchdog PID: $WATCHDOG_PID"
fi

echo "Fuzzer PID: $FUZZER_PID"
echo ""
echo "Monitor: tail -f $LOG_DIR/fuzzer.log"
echo "Stop gracefully: kill -TERM $FUZZER_PID"
echo ""

if wait "$FUZZER_PID"; then
    FUZZER_EXIT=0
else
    FUZZER_EXIT=$?
fi

echo ""
echo "Fuzzer exited with code: $FUZZER_EXIT"

if [ -f "$LOG_DIR/fuzzer.log" ]; then
    echo ""
    echo "Final statistics:"
    grep -E "(Done|runs|cov|corp|units|slowest|max|rss)" "$LOG_DIR/fuzzer.log" | tail -20 || true
fi

echo ""
echo "Crash summary:"
crash_count=$(find "$SCRIPT_DIR/crashes/" -type f 2>/dev/null | wc -l)
echo "  $crash_count crash files"

exit $FUZZER_EXIT
