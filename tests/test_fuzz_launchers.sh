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
sleep "\${BUILD_DELAY:-0}"
case "\$*" in
*--build*)
    mkdir -p "$tree/build"
    cat > "$fuzzer" <<'FUZZER'
#!/bin/bash
case "\$*" in *-help=1*) exit 0 ;; esac
echo started >> "$tree/started"
echo \$\$ > "$tree/fuzzer.pid"
exec sleep 300
FUZZER
    chmod +x "$fuzzer" ;;
esac
exit 0
MOCK
    chmod +x "$tree/bin/cmake"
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
done
exit "$status"
