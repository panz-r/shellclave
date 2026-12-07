#!/bin/bash
# Exercise the cgroup wrappers against a fake filesystem and the launchers
# against small mock workloads. No real cgroup or OOM setting is changed.
set -u
[ $# -eq 2 ] || { echo "usage: $0 <work-directory> <repository>" >&2; exit 2; }
mkdir -p "$1"
work=$(cd "$1" && pwd)
repo=$(cd "$2" && pwd)
status=0
check() {
    local label=$1
    shift
    if "$@"; then echo "PASS: $label"; else echo "FAIL: $label" >&2; status=1; fi
}
# A reparented dead child may remain a zombie on systems without a reaper.
live() {
    local state
    [ -n "$1" ] && [ "$1" -gt 1 ] &&
        state=$(ps -o stat= -p "$1" 2>/dev/null) && [[ "$state" != Z* ]]
}
stopped() { ! live "$1"; }
no_file() { [ ! -e "$1" ]; }
nonzero() { [ "$1" -ne 0 ]; }

for component in shellsplit shellgate; do
    tree="$work/$component"
    rm -rf "$tree"
    mkdir -p "$tree/bin"
    # The mock id permits the root-only branch even for unprivileged tests.
    printf '#!/bin/bash\necho 0\n' > "$tree/bin/id"
    cat > "$tree/bin/mkdir" <<'MOCK'
#!/bin/bash
/bin/mkdir "$@" || exit $?
for path in "$@"; do
    case "$path" in
        */readonlybox_fuzz_*)
            if [ "${FAIL_JOIN:-}" = 1 ]; then
                /bin/mkdir "$path/${JOIN_FILE:?}"
            fi ;;
    esac
done
MOCK
    cat > "$tree/bin/numfmt" <<'MOCK'
#!/bin/bash
if [ "${SEND_TERM:-}" = 1 ] && [ "$1" = --from=iec ]; then
    kill -TERM "$TEST_SUPERVISOR_PID"
fi
exec /usr/bin/numfmt "$@"
MOCK
    chmod +x "$tree/bin/"*
    fake="$tree/cgroup"
    wrapper="$tree/wrapper.sh"
    sed -e "s|/sys/fs/cgroup|$fake|g" \
        -e "s|/proc/self/oom_score_adj|$tree/oom_score_adj|g" \
        -e '/^set -e$/a export TEST_SUPERVISOR_PID=$$' \
        "$repo/$component/fuzz/run_in_cgroup.sh" > "$wrapper"

    # An executable name can start with a dash. Bash exec must not consume
    # its name as an option and accidentally run one of its arguments.
    printf '#!/bin/bash\n[ "$1" = label ] && [ "$2" = true ] || exit 99\nexit 37\n' > "$tree/bin/-a"
    chmod +x "$tree/bin/-a"

    for version in 1 2; do
        rm -rf "$fake" "$tree/started"
        mkdir -p "$fake"
        if [ "$version" = 1 ]; then
            mkdir -p "$fake/memory" "$fake/cpu"
            join=tasks
        else
            touch "$fake/cgroup.controllers"
            join=cgroup.procs
        fi
        PATH="$tree/bin:$PATH" FAIL_JOIN=1 JOIN_FILE=$join \
            bash "$wrapper" touch "$tree/started" >"$tree/join-$version.log" 2>&1
        code=$?
        check "$component v$version failed membership returns error" nonzero "$code"
        check "$component v$version failed membership prevents exec" no_file "$tree/started"

        # Both controller versions must preserve the workload's stdin.
        rm -rf "$fake"
        mkdir -p "$fake"
        if [ "$version" = 1 ]; then
            mkdir -p "$fake/memory" "$fake/cpu"
        else
            touch "$fake/cgroup.controllers"
        fi
        printf 'piped payload\n' | PATH="$tree/bin:$PATH" \
            bash "$wrapper" bash -c 'IFS= read -r line && [[ "$line" == "piped payload" ]]' \
            >"$tree/stdin-$version.log" 2>&1
        code=$?
        check "$component v$version preserves workload stdin" test "$code" -eq 0

        rm -rf "$fake"
        mkdir -p "$fake"
        if [ "$version" = 1 ]; then
            mkdir -p "$fake/memory" "$fake/cpu"
        else
            touch "$fake/cgroup.controllers"
        fi
        PATH="$tree/bin:$PATH" bash "$wrapper" -a label true >"$tree/dash-command-$version.log" 2>&1
        code=$?
        check "$component v$version runs dash-prefixed executable" test "$code" -eq 37
    done

    rm -rf "$fake" "$tree/started"
    mkdir -p "$fake/cpu"
    PATH="$tree/bin:$PATH" bash "$wrapper" touch "$tree/started" >"$tree/no-memory.log" 2>&1
    code=$?
    check "$component v1 missing memory controller returns error" nonzero "$code"
    check "$component v1 missing memory controller prevents exec" no_file "$tree/started"

    rm -rf "$fake" "$tree/started"
    mkdir -p "$fake"
    touch "$fake/cgroup.controllers"
    PATH="$tree/bin:$PATH" SEND_TERM=1 \
        bash "$wrapper" touch "$tree/started" >"$tree/term.log" 2>&1
    code=$?
    check "$component TERM during setup returns 143" test "$code" -eq 143
    check "$component TERM during setup prevents exec" no_file "$tree/started"

    # Simulate the absence of cgroup.kill, recording a real test child in the
    # synthetic cgroup.procs. Do not send signals to any unrelated process.
    rm -rf "$fake"
    mkdir -p "$fake/test"
    touch "$fake/cgroup.controllers"
    sleep 300 &
    child=$!
    echo "$child" > "$fake/test/cgroup.procs"
    sed '/^# Main$/,$d' "$wrapper" > "$tree/cleanup.sh"
    printf '\nCGROUP_NAME=test\nOWNED_V2=true\ncleanup_cgroup\ntrap - EXIT\n' >> "$tree/cleanup.sh"
    bash "$tree/cleanup.sh" >"$tree/cleanup.log" 2>&1
    sleep 0.1
    check "$component v2 cleanup kills survivors without cgroup.kill" stopped "$child"
    check "$component v2 cleanup never migrates survivors" no_file "$fake/cgroup.procs"
    kill -KILL "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true

    # A stale PID-named directory belongs to another session. Refuse it
    # without changing its settings or asking the kernel to kill its members.
    # The v1 CPU collision happens after creating our own memory directory.
    for controller in v2 memory cpu; do
        rm -rf "$fake" "$tree/started" "$tree/stale-path"
        mkdir -p "$fake/memory" "$fake/cpu"
        [ "$controller" != v2 ] || touch "$fake/cgroup.controllers"
        cat > "$tree/preexisting.sh" <<'MOCK'
if [ "$STALE_CONTROLLER" = v2 ]; then
    stale="$FAKE_CGROUP/$CGROUP_NAME"
else
    stale="$FAKE_CGROUP/$STALE_CONTROLLER/$CGROUP_NAME"
fi
/bin/mkdir "$stale"
printf '%s' "$stale" > "$STALE_PATH"
printf 'unchanged\n' > "$stale/cgroup.kill"
printf 'unchanged\n' > "$stale/tasks"
# The synthetic controller must not deliver signals to any real PID.
kill() { :; }
MOCK
        sed '/^CGROUP_NAME=/r '"$tree/preexisting.sh" "$wrapper" > "$tree/stale.sh"
        PATH="$tree/bin:$PATH" STALE_CONTROLLER=$controller FAKE_CGROUP="$fake" \
            STALE_PATH="$tree/stale-path" bash "$tree/stale.sh" \
            touch "$tree/started" >"$tree/stale-$controller.log" 2>&1
        code=$?
        stale=$(cat "$tree/stale-path")
        check "$component $controller existing cgroup returns error" nonzero "$code"
        check "$component $controller existing cgroup prevents exec" no_file "$tree/started"
        check "$component $controller leaves foreign kill control alone" grep -qx unchanged "$stale/cgroup.kill"
        check "$component $controller leaves foreign tasks alone" grep -qx unchanged "$stale/tasks"
    done

    # Invalid settings must not start a workload, even on a fake controller
    # whose ordinary files accept writes a real kernel might reject. Disable
    # signaling in this isolated variant of the wrapper.
    sed '/^# Main$/a kill() { :; }' "$wrapper" > "$tree/memory-settings.sh"
    for spec in "max 80%" "64M nonsense" "64M 101%" "64M 128M" \
                "0 80%" "9223372036854775808 80%"; do
        read -r limit high <<< "$spec"
        rm -rf "$fake" "$tree/started"
        mkdir -p "$fake"
        touch "$fake/cgroup.controllers"
        PATH="$tree/bin:$PATH" FUZZ_MEMORY_LIMIT="$limit" FUZZ_MEMORY_HIGH="$high" \
            bash "$tree/memory-settings.sh" touch "$tree/started" >"$tree/memory-settings.log" 2>&1
        code=$?
        check "$component rejects memory settings $spec" nonzero "$code"
        check "$component invalid memory settings prevent exec $spec" no_file "$tree/started"
    done
    # Large finite limits must not overflow the percentage calculation.
    for spec in "64M 80% 53687091" "9223372036854775807 100% 9223372036854775807"; do
        read -r limit high expected <<< "$spec"
        rm -rf "$fake" "$tree/started"
        mkdir -p "$fake"
        touch "$fake/cgroup.controllers"
        PATH="$tree/bin:$PATH" FUZZ_MEMORY_LIMIT="$limit" FUZZ_MEMORY_HIGH="$high" \
            bash "$tree/memory-settings.sh" touch "$tree/started" >"$tree/memory-settings.log" 2>&1
        code=$?
        check "$component accepts memory settings $limit $high" test "$code" -eq 0
        actual=$(cat "$fake"/readonlybox_fuzz_*/memory.high 2>/dev/null)
        check "$component calculates watermark $limit $high" test "$actual" = "$expected"
    done

    # The normal success path and the workload's exit status still work.
    rm -rf "$fake" "$tree/started"
    mkdir -p "$fake"
    touch "$fake/cgroup.controllers"
    PATH="$tree/bin:$PATH" bash "$wrapper" bash -c 'exit 42' >"$tree/status.log" 2>&1
    code=$?
    check "$component preserves workload status" test "$code" -eq 42

    # A workload name can begin with '-'; it is not an exec option.
    printf '#!/bin/sh\nexit 42\n' > "$tree/bin/-workload"
    chmod +x "$tree/bin/-workload"
    rm -rf "$fake"
    mkdir -p "$fake"
    touch "$fake/cgroup.controllers"
    PATH="$tree/bin:$PATH" bash "$wrapper" -workload >"$tree/option-workload.log" 2>&1
    code=$?
    check "$component preserves option-like workload name" test "$code" -eq 42

    # The unprivileged systemd scope must use the same validated watermark
    # as a directly managed cgroup. Only intercept arguments; never create a
    # real scope in this test.
    printf '#!/bin/bash\necho 1234\n' > "$tree/bin/id"
    cat > "$tree/bin/systemd-run" <<'MOCK'
#!/bin/bash
printf '%s\n' "$@"
MOCK
    chmod +x "$tree/bin/systemd-run"
    PATH="$tree/bin:$PATH" FUZZ_MEMORY_LIMIT=64M FUZZ_MEMORY_HIGH=50% \
        bash "$wrapper" true >"$tree/systemd.log" 2>&1
    code=$?
    check "$component systemd scope accepted" test "$code" -eq 0
    check "$component systemd hard limit" grep -qx -- '--property=MemoryMax=67108864' "$tree/systemd.log"
    check "$component systemd high watermark" grep -qx -- '--property=MemoryHigh=33554432' "$tree/systemd.log"

    # systemd-run must also receive an explicit end of its options.
    PATH="$tree/bin:$PATH" bash "$wrapper" --version >"$tree/systemd-command.log" 2>&1
    check "$component systemd workload option boundary" grep -A1 -x -- '--' "$tree/systemd-command.log"

    # Launcher fixtures: private build directory and a mock fuzzer which writes
    # the same relative worker-log filename libFuzzer uses with -jobs.
    rm -rf "$tree/bin"
    mkdir -p "$tree/bin" "$tree/build" "$tree/$component/fuzz/smoke-seeds"
    printf '#!/bin/bash\nexit 0\n' > "$tree/bin/cmake"
    cp "$repo/$component/fuzz/run_fuzzing_4h.sh" "$tree/$component/fuzz/"
    launcher="$tree/$component/fuzz/run_fuzzing_4h.sh"
    cat > "$tree/build/fuzz_$component" <<'MOCK'
#!/bin/bash
case "$*" in *-help=1*) exit 0 ;; esac
printf '%s\n' "$MOCK_RUN" > fuzz-0.log
case "$MOCK_RUN" in
    orphan)
        sleep 300 </dev/null >/dev/null 2>&1 &
        echo $! > "$FIXTURE/orphan.pid" ;;
    watchdog)
        for i in {1..100}; do
            [ ! -s "$FIXTURE/watchdog.pid" ] || exit 0
            sleep 0.05
        done
        exit 1 ;;
    finishing)
        # Like libFuzzer, finish after the requested fuzzing duration.
        sleep 1.2 ;;
    timeout)
        trap '' TERM
        echo "$$" > "$FIXTURE/timeout-fuzzer.pid"
        exec sleep 300 ;;
esac
exit 0
MOCK
    chmod +x "$tree/bin/cmake" "$tree/build/fuzz_$component"
    launch() {
        (cd "$tree" && PATH="$tree/bin:$PATH" FIXTURE="$tree" MOCK_RUN=$1 \
            FUZZ_BUILD_DIR=build bash "$launcher" 1 1) >"$tree/launch-$1.log" 2>&1
    }
    for run in first second; do
        check "$component $run session exits successfully" launch "$run"
    done
    log_root="$tree/$component/fuzz/logs"
    log_count=$(find "$log_root" -name fuzz-0.log | wc -l)
    check "$component has a private worker log per session" test "$log_count" -eq 2
    check "$component first worker log retained" grep -rqlx first "$log_root" --include=fuzz-0.log
    check "$component second worker log retained" grep -rqlx second "$log_root" --include=fuzz-0.log
    check "$component no worker log leaked into caller cwd" no_file "$tree/fuzz-0.log"

    # The caller's CDPATH must not redirect a relative FUZZ_BUILD_DIR or
    # inject the selected pathname into the launcher's captured output.
    mkdir -p "$tree/alternate/build"
    CDPATH="$tree/alternate" check "$component ignores CDPATH for relative build path" launch cdpath

    # Resolve relative build directories literally, even if they look like
    # options or end in a newline. A cached fuzzer lives in each actual path.
    for unusual in -build - $'build trailing\n'; do
        mkdir -p -- "$tree/$unusual"
        cp "$tree/build/fuzz_$component" "$tree/$unusual/fuzz_$component"
        unusual_launch() {
            (cd "$tree" && PATH="$tree/bin:$PATH" FIXTURE="$tree" MOCK_RUN=unusual \
                FUZZ_BUILD_DIR="$unusual" bash "$launcher" 1 1) \
                >"$tree/unusual.log" 2>&1
        }
        check "$component preserves build path $(printf %q "$unusual")" unusual_launch
    done

    if [ "$component" = shellsplit ]; then
        check "$component orphan session exits successfully" launch orphan
        orphan=$(cat "$tree/orphan.pid" 2>/dev/null || echo 0)
        check "$component orphan was started" test "$orphan" -gt 1
        check "$component normal exit kills residual process group" stopped "$orphan"
        live "$orphan" && kill -KILL "$orphan" 2>/dev/null
    else
        cat > "$tree/$component/fuzz/memory_watchdog.sh" <<'MOCK'
#!/bin/bash
echo "$$" > "$FIXTURE/watchdog.pid"
exec sleep 300
MOCK
        chmod +x "$tree/$component/fuzz/memory_watchdog.sh"
        launch watchdog &
        runner=$!
        for _ in {1..100}; do
            [ -s "$tree/watchdog.pid" ] && ! live "$runner" && break
            sleep 0.05
        done
        watchdog=$(cat "$tree/watchdog.pid" 2>/dev/null || echo 0)
        check "$component watchdog started" test "$watchdog" -gt 1
        check "$component cleanup stops actual watchdog" stopped "$watchdog"
        check "$component watchdog cleanup does not hang launcher" stopped "$runner"
        live "$watchdog" && kill -KILL "$watchdog" 2>/dev/null
        wait "$runner"
        code=$?
        check "$component watchdog session exits successfully" test "$code" -eq 0
        rm -f "$tree/$component/fuzz/memory_watchdog.sh"

        # Force the isolated branch without a real cgroup. The duration is
        # one second, but successful finalization takes a little longer.
        printf '#!/bin/bash\necho 0\n' > "$tree/bin/id"
        printf '#!/bin/bash\nexec "$@"\n' > "$tree/$component/fuzz/run_in_cgroup.sh"
        chmod +x "$tree/bin/id" "$tree/$component/fuzz/run_in_cgroup.sh"
        check "$component isolated session permits normal finalization" launch finishing
        rm -f "$tree/bin/id" "$tree/$component/fuzz/run_in_cgroup.sh"
    fi

    # Shorten GNU timeout's durations without changing its signal policy.
    # The old launcher leaves a TERM-ignoring workload running forever.
    cat > "$tree/bin/timeout" <<'MOCK'
#!/bin/bash
if [ "${MOCK_RUN:-}" != timeout ] || [ "$1" = -s ]; then
    exec /usr/bin/timeout "$@"
fi
echo "$$" > "$FIXTURE/timeout.pid"
opts=()
if [[ "$1" == --kill-after=* ]]; then
    opts+=(--kill-after=0.2s)
    shift
fi
shift
exec /usr/bin/timeout "${opts[@]}" 0.5s "$@"
MOCK
    chmod +x "$tree/bin/timeout"
    launch timeout &
    runner=$!
    for _ in {1..60}; do
        [ -s "$tree/timeout-fuzzer.pid" ] && break
        sleep 0.05
    done
    sleep 1.5
    timed=$(cat "$tree/timeout-fuzzer.pid" 2>/dev/null || echo 0)
    check "$component timeout workload started" test "$timed" -gt 1
    check "$component timeout escalates past ignored TERM" stopped "$timed"
    # Clean up the old behavior too, so this regression never leaks jobs.
    timeout_pid=$(cat "$tree/timeout.pid" 2>/dev/null || echo 0)
    if live "$timed"; then kill -KILL "$timed" 2>/dev/null || true; fi
    if live "$timeout_pid"; then kill -KILL "$timeout_pid" 2>/dev/null || true; fi
    wait "$runner" 2>/dev/null || true
done
exit "$status"
