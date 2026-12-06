#!/bin/bash
# Run the Shellsplit libFuzzer harness. Defaults to two workers for four hours.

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
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && printf '%s.' "$PWD")"
SCRIPT_DIR=${SCRIPT_DIR%.}
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && printf '%s.' "$PWD")"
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
FUZZER_BIN="$BUILD_DIR/fuzz_shellsplit"
SEED_DIR="$SCRIPT_DIR/smoke-seeds"
SESSION_ROOT="$BUILD_DIR/fuzz-session-shellsplit"

mkdir -p "$LOG_DIR" "$SCRIPT_DIR/crashes" "$SESSION_ROOT"
SESSION_DIR="$(mktemp -d "$SESSION_ROOT/XXXXXX")"
FUZZER_PID=""
# The fuzzer runs in a process group of its own: cancelling the session stops
# that group, and only it, before the session directory is removed.
fuzzer_child_active() {
  jobs -pr | grep -Fx "$FUZZER_PID" >/dev/null ||
    jobs -ps | grep -Fx "$FUZZER_PID" >/dev/null
}
cleanup() {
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
  rm -rf "$SESSION_DIR"
}
# A signal ends the script: running the handler alone would let it carry on.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cmake -S "$REPO_ROOT" -B "$BUILD_DIR" \
  -DCMAKE_BUILD_TYPE=Debug \
  "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_DEBUG=$BUILD_DIR" \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++ \
  -DBUILD_TESTING=OFF \
  -DSHELLCLAVE_BUILD_TOOLS=OFF \
  -DSHELLCLAVE_BUILD_FUZZERS=ON
cmake --build "$BUILD_DIR" --config Debug --target fuzz_shellsplit

FUZZER_ARGS=(
  "$SESSION_DIR"
  "$SEED_DIR"
  "-artifact_prefix=$SCRIPT_DIR/crashes/tokenizer_"
  "-max_len=4096"
  "-max_total_time=$DURATION"
  "-jobs=$WORKERS"
  "-workers=$WORKERS"
  "-print_final_stats=1"
  "-rss_limit_mb=4096"
)

echo "Running $FUZZER_BIN for $DURATION seconds with $WORKERS workers"
cd "$LOG_DIR"
# Supervise the actual fuzzer, not an intermediate tee pipeline whose
# early exit could stop timeout before it escalates to SIGKILL.
echo "Fuzzer output: $LOG_DIR/fuzzer.log"
setsid timeout --kill-after=5s "$((DURATION + 60))" "$FUZZER_BIN" \
  "${FUZZER_ARGS[@]}" > "$LOG_DIR/fuzzer.log" 2>&1 &
FUZZER_PID=$!
fuzzer_status=0
wait "$FUZZER_PID" || fuzzer_status=$?
# Keep the process-group ID for EXIT cleanup even if its leader has exited.
exit "$fuzzer_status"
