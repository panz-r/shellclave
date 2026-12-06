#!/bin/bash
# Cancelling a fuzz launcher ends it, with the status of the signal, and stops
# the fuzzer it started: the workload is not launched after a cancelled build,
# and a running one does not outlive the launcher. Other fuzzers stay alone.
# Both launchers run in a scratch tree with a mock cmake and a mock fuzzer.
set -u

[ $# -eq 2 ] || { echo "usage: $0 <work-directory> <repository>" >&2; exit 2; }
work=$1
repo=$2
status=0
fail() { echo "FAIL: $*" >&2; status=1; }

for component in shellsplit shellgate; do
    tree="$work/$component"
    rm -rf "$tree"
    mkdir -p "$tree/bin" "$tree/$component/fuzz" "$tree/other"
    cp "$repo/$component/fuzz/run_fuzzing_4h.sh" "$tree/$component/fuzz/"
    mkdir -p "$tree/$component/fuzz/smoke-seeds"
    launcher="$tree/$component/fuzz/run_fuzzing_4h.sh"
    fuzzer="$tree/build/fuzz_$component"

    # The mock cmake builds the mock fuzzer: it answers -help=1, records its
    # start and then sleeps. BUILD_DELAY lets a test cancel during the build.
    cat > "$tree/bin/cmake" <<MOCK
#!/bin/bash
if [ -n "\${MOCK_CONFIG_ONLY:-}" ]; then
    printf '%s\n' "\$@" > "$tree/configure-args"
    exit 77
fi
sleep "\${BUILD_DELAY:-0}"
case "\$*" in
*--build*)
    mkdir -p "$tree/build"
    cat > "$fuzzer" <<'FUZZER'
#!/bin/bash
case "\$*" in *-help=1*) exit 0 ;; esac
echo started >> "$tree/started"
# Check the actual environment of the launched workload.
printf '%s\n' "\${ASAN_OPTIONS:-}" "\${LSAN_OPTIONS:-}" "\${UBSAN_OPTIONS:-}" > "$tree/sanitizer-options"
echo \$\$ > "$tree/fuzzer.pid"
echo "run \$MOCK_RUN" 
[ -z "\${MOCK_QUICK:-}" ] || exit 0
exec sleep 300
FUZZER
    chmod +x "$fuzzer" ;;
esac
exit 0
MOCK
    chmod +x "$tree/bin/cmake"
    # Zero disables libFuzzer's duration limit. Negative, nondecimal and
    # oversized values must not reach either libFuzzer or timeout arithmetic.
    for args in '1 0' '0 60' '1 -1' '1 08' '1 99999999999999999999999' '1 60 extra'; do
        rm -rf "$tree/build"
        rm -f "$tree/started"
        MOCK_QUICK=1 PATH="$tree/bin:$PATH" FUZZ_BUILD_DIR="$tree/build" \
            bash "$launcher" $args >"$tree/invalid.log" 2>&1
        code=$?
        [ "$code" -eq 2 ] || fail "$component: invalid arguments ($args) exited $code"
        [ ! -e "$tree/build" ] || fail "$component: invalid arguments ($args) entered setup"
        [ ! -e "$tree/started" ] || fail "$component: invalid arguments ($args) started workload"
    done
    # mkdir follows the physical symlink traversal. The configure call must
    # use that same directory, not an existing logical sibling.
    mkdir -p "$tree/physical/child" "$tree/build"
    ln -s "$tree/physical/child" "$tree/linked"
    MOCK_CONFIG_ONLY=1 PATH="$tree/bin:$PATH" \
        FUZZ_BUILD_DIR="$tree/linked/../build" bash "$launcher" 1 60 \
        >"$tree/physical-path.log" 2>&1
    code=$?
    [ "$code" -eq 77 ] || fail "$component: configure-only mock exited $code"
    grep -Fxq "$tree/physical/build" "$tree/configure-args" ||
        fail "$component: configure used the wrong physical build directory"
    [ -d "$tree/physical/build" ] || fail "$component: physical build directory missing"
    rm -rf "$tree/build"

    # An unrelated process whose command line resembles a session's.
    (exec -a "fuzz_$component fuzz-session-$component bystander" sleep 300) &
    bystander=$!

    # Cancelled during the build: no workload, status 143.
    rm -f "$tree/started"
    PATH="$tree/bin:$PATH" BUILD_DELAY=3 FUZZ_BUILD_DIR="$tree/build" \
        bash "$launcher" 1 60 >"$tree/build.log" 2>&1 &
    pid=$!
    sleep 1
    kill -TERM "$pid"
    wait "$pid"; code=$?
    [ "$code" -eq 143 ] || fail "$component: cancelled build exited $code"
    [ ! -e "$tree/started" ] || fail "$component: workload started after cancel"

    # Cancel between spawning setsid and establishing its new process group.
    # Hold the actual launcher child at this boundary, without spawning any
    # further subprocesses or touching a real cgroup.
    cat > "$tree/bin/setsid" <<'SETSID'
#!/usr/bin/env python3
import os
import time
from pathlib import Path
Path(os.environ["SETSID_READY"]).write_text(str(os.getpid()))
while True:
    time.sleep(0.1)
SETSID
    chmod +x "$tree/bin/setsid"
    rm -f "$tree/setsid-ready"
    PATH="$tree/bin:$PATH" SETSID_READY="$tree/setsid-ready" FUZZ_BUILD_DIR="$tree/build" \
        bash "$launcher" 1 60 >"$tree/pre-session.log" 2>&1 &
    pid=$!
    for _ in {1..100}; do [ -s "$tree/setsid-ready" ] && break; sleep 0.05; done
    pending=$(cat "$tree/setsid-ready" 2>/dev/null || echo 0)
    kill -TERM "$pid"
    wait "$pid"; code=$?
    [ "$code" -eq 143 ] || fail "$component: pre-session cancellation exited $code"
    if [ "$pending" -le 1 ]; then
        fail "$component: setsid fixture never started"
    else
        state=$(ps -o stat= -p "$pending" 2>/dev/null || true)
        if [ -n "$state" ] && [[ "$state" != Z* ]]; then
            fail "$component: setsid child $pending survived pre-session cancellation"
            kill -KILL "$pending" 2>/dev/null || true
        fi
    fi
    rm -f "$tree/bin/setsid"

    # Cancelled while the fuzzer runs: the fuzzer and its group are gone.
    rm -f "$tree/started" "$tree/fuzzer.pid"
    PATH="$tree/bin:$PATH" FUZZ_BUILD_DIR="$tree/build" \
        bash "$launcher" 1 60 >"$tree/run.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 50); do [ -s "$tree/fuzzer.pid" ] && break; sleep 0.2; done
    fuzzer_pid=$(cat "$tree/fuzzer.pid" 2>/dev/null || echo 0)
    kill -TERM "$pid"
    wait "$pid"; code=$?
    [ "$code" -eq 143 ] || fail "$component: cancelled run exited $code"
    sleep 1
    if [ "$fuzzer_pid" -ne 0 ] && kill -0 "$fuzzer_pid" 2>/dev/null; then
        fail "$component: fuzzer $fuzzer_pid outlived its launcher"
        kill -9 "$fuzzer_pid" 2>/dev/null
    fi
    kill -0 "$bystander" 2>/dev/null ||
        fail "$component: cancelling ended an unrelated process"
    kill -9 "$bystander" 2>/dev/null
    wait "$bystander" 2>/dev/null

    # Two sessions within one second keep separate logs.
    cat > "$tree/bin/date" <<'DATE'
#!/bin/bash
echo 20200101_000000
DATE
    chmod +x "$tree/bin/date"
    rm -rf "$tree/$component/fuzz/logs"
    for run in first second; do
        MOCK_RUN=$run MOCK_QUICK=1 PATH="$tree/bin:$PATH" \
            FUZZ_BUILD_DIR="$tree/build" bash "$launcher" 1 60 \
            >"$tree/quick-$run.log" 2>&1 || fail "$component: $run run failed"
    done
    logs=$(find "$tree/$component/fuzz/logs" -name fuzzer.log | wc -l)
    [ "$logs" -eq 2 ] || fail "$component: $logs session logs for two runs"
    rm -f "$tree/bin/date"

    # Follow the same physical traversal as mkdir when '..' follows a link.
    mkdir -p "$tree/build/nested"
    ln -s build/nested "$tree/build-link"
    rm -f "$tree/started"
    (cd "$tree" && MOCK_QUICK=1 PATH="$tree/bin:$PATH" \
        FUZZ_BUILD_DIR="build-link/.." bash "$launcher" 1 60) \
        >"$tree/pathname.log" 2>&1 || fail "$component: symlink build path failed"
    [ -e "$tree/started" ] || fail "$component: symlink build path was not used"

    # Explicitly inherited exitcode=0 must not turn a sanitizer failure
    # into a successful session. The real runtime uses the last setting.
    ASAN_OPTIONS=exitcode=0 LSAN_OPTIONS=exitcode=0 UBSAN_OPTIONS=exitcode=0 \
        MOCK_QUICK=1 PATH="$tree/bin:$PATH" FUZZ_BUILD_DIR="$tree/build" \
        bash "$launcher" 1 60 >"$tree/sanitizer.log" 2>&1 ||
        fail "$component: sanitizer options run failed"
    if [ "$(grep -c 'exitcode=1$' "$tree/sanitizer-options")" -ne 3 ]; then
        fail "$component: inherited sanitizer exitcode was not overridden"
    fi

    # Resolve relative option-like paths and preserve trailing newlines.
    for name in '-build' '-' $'build trailing\n'; do
        mkdir -p -- "$tree/$name"
        cp "$fuzzer" "$tree/$name/fuzz_$component"
        rm -f "$tree/started"
        (cd "$tree" && MOCK_QUICK=1 PATH="$tree/bin:$PATH" \
            FUZZ_BUILD_DIR="$name" bash "$launcher" 1 60) \
            >"$tree/path.log" 2>&1 || fail "$component: build path $(printf %q "$name") failed"
        [ -e "$tree/started" ] || fail "$component: configured build path was not used"
    done

    # An unprivileged shellgate session goes through a systemd scope when one
    # is available, and says so when it is not; it never silently shows a
    # limit it does not enforce.
    if [ "$component" = shellgate ] && [ "$(id -u)" != 0 ]; then
        cp "$repo/shellgate/fuzz/run_in_cgroup.sh" "$tree/shellgate/fuzz/"
        cat > "$tree/bin/systemd-run" <<SYSTEMD
#!/bin/bash
echo "\$*" >> "$tree/systemd-run.log"
while [ \$# -gt 0 ] && [ "\${1#-}" != "\$1" ]; do shift; done
exec "\$@"
SYSTEMD
        chmod +x "$tree/bin/systemd-run"
        rm -f "$tree/systemd-run.log"
        MOCK_RUN=scope MOCK_QUICK=1 PATH="$tree/bin:$PATH" \
            FUZZ_BUILD_DIR="$tree/build" FUZZ_MEMORY_LIMIT=64M \
            bash "$launcher" 1 60 >"$tree/scope.log" 2>&1 ||
            fail "$component: scoped run failed"
        grep -q "MemoryMax=67108864" "$tree/systemd-run.log" 2>/dev/null ||
            fail "$component: the memory limit did not reach systemd-run"
        grep -q "enforced through systemd" "$tree/scope.log" ||
            fail "$component: the isolation was not reported"
        # No user manager answers: the probe fails.
        printf '#!/bin/bash\nexit 1\n' > "$tree/bin/systemd-run"
        MOCK_RUN=direct MOCK_QUICK=1 PATH="$tree/bin:$PATH" \
            FUZZ_BUILD_DIR="$tree/build" FUZZ_MEMORY_LIMIT=64M \
            bash "$launcher" 1 60 >"$tree/direct.log" 2>&1 ||
            fail "$component: unisolated run failed"
        grep -q "NOT enforced" "$tree/direct.log" ||
            fail "$component: the missing isolation was not reported"
    fi
done
exit "$status"
