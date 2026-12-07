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

# Exercise actual CMake output paths and configuration selection. A small
# stand-in executable fails unless compiled in Debug, then exits immediately.
if command -v ninja >/dev/null && command -v clang >/dev/null &&
    command -v clang++ >/dev/null &&
    cmake --help | grep -q 'Ninja Multi-Config'; then
    for component in shellsplit shellgate; do
        tree="$work/multi-config-$component"
        rm -rf "$tree"
        mkdir -p "$tree/$component/fuzz/smoke-seeds"
        launcher="$tree/$component/fuzz/run_fuzzing_4h.sh"
        cp "$repo/$component/fuzz/run_fuzzing_4h.sh" "$launcher"
        cat > "$tree/CMakeLists.txt" <<CMAKE
cmake_minimum_required(VERSION 3.17)
project(LauncherProbe C)
set(CMAKE_CONFIGURATION_TYPES "Release;Debug" CACHE STRING "" FORCE)
add_executable(fuzz_$component probe.c)
CMAKE
        cat > "$tree/probe.c" <<'PROBE'
int main(void) {
#ifdef NDEBUG
    return 3;
#else
    return 0;
#endif
}
PROBE
        CMAKE_GENERATOR='Ninja Multi-Config' FUZZ_BUILD_DIR="$tree/build" \
            bash "$launcher" 1 1 >"$tree/launcher.log" 2>&1 ||
            fail "$component: multi-config Debug launcher failed (see $tree/launcher.log)"
    done
fi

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
*-S*) printf '%s\n' "\$@" > "$tree/configure.args" ;;
*--build*)
    mkdir -p "$tree/build"
    cat > "$fuzzer" <<'FUZZER'
#!/bin/bash
case "\$*" in *-help=1*) exit 0 ;; esac
# libFuzzer reconstructs worker commands from these arguments. Ensure the
# aliases contain only shell-safe bytes and still name the intended objects.
if [ -n "\${MOCK_CHECK_WORKER_PATHS:-}" ]; then
    for arg in "\$0" "\$@"; do
        [[ "\$arg" =~ ^[A-Za-z0-9_./=-]+\$ ]] || exit 91
        case "\$arg" in
            -artifact_prefix=*) [ -d "\$(dirname "\${arg#*=}")" ] || exit 92 ;;
            -dict=*) [ -f "\${arg#*=}" ] || exit 93 ;;
        esac
    done
    [ -d "\$1" ] && [ -d "\$2" ] || exit 94
fi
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

    # A symlinked fuzz directory is not under the alias's lexical parent.
    # Also preserve a newline at the end of the alias name during dirname.
    mkdir -p "$tree/alias/other"
    for link_name in tools $'tools trailing\n'; do
        link="$tree/alias/other/$link_name"
        ln -s "$tree/$component/fuzz" "$link"
        rm -f "$tree/configure-args"
        MOCK_CONFIG_ONLY=1 PATH="$tree/bin:$PATH" \
            FUZZ_BUILD_DIR="$tree/build" bash "$link/run_fuzzing_4h.sh" 1 60 \
            >"$tree/script-path.log" 2>&1
        code=$?
        [ "$code" -eq 77 ] || fail "$component: symlinked launcher exited $code"
        [ "$(sed -n '2p' "$tree/configure-args" 2>/dev/null)" = "$tree" ] ||
            fail "$component: symlinked launcher selected the wrong source tree"
    done
    rm -rf "$tree/build"

    # A symlink to the executable itself must also use the real source tree.
    mkdir -p "$tree/alias/other/deeper"
    link="$tree/alias/other/deeper/launcher"
    ln -s "$launcher" "$link"
    rm -f "$tree/configure-args"
    MOCK_CONFIG_ONLY=1 PATH="$tree/bin:$PATH" \
        FUZZ_BUILD_DIR="$tree/build" bash "$link" 1 60 \
        >"$tree/file-alias.log" 2>&1
    code=$?
    [ "$code" -eq 77 ] || fail "$component: symlinked executable exited $code"
    [ "$(sed -n '2p' "$tree/configure-args" 2>/dev/null)" = "$tree" ] ||
        fail "$component: symlinked executable selected the wrong source tree"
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

    # -jobs reconstructs a shell command, so the argv seen by libFuzzer
    # must not contain the caller's space/quote-bearing build pathname.
    name="build space'quote"
    mkdir -p "$tree/$name"
    cp "$fuzzer" "$tree/$name/fuzz_$component"
    if [ "$component" = shellgate ]; then
        printf 'word="example"\n' > "$tree/$component/fuzz/shell_dict.txt"
    fi
    rm -f "$tree/started"
    MOCK_CHECK_WORKER_PATHS=1 MOCK_QUICK=1 PATH="$tree/bin:$PATH" \
        FUZZ_BUILD_DIR="$tree/$name" bash "$launcher" 1 60 \
        >"$tree/worker-path.log" 2>&1 || fail "$component: unsafe worker paths"
    [ -e "$tree/started" ] || fail "$component: worker path fixture did not run"
    # CMake retains options across reconfiguration; the launcher must
    # explicitly reset modes incompatible with fuzz-only builds.
    for flag in SHELLCLAVE_ENABLE_TSAN SHELLCLAVE_ENABLE_COVERAGE; do
        grep -Fxq -- "-D$flag=OFF" "$tree/configure.args" ||
            fail "$component: cached $flag not disabled"
    done

    # mkdir follows symlinks before '..'. The later cd must not select a
    # different (logical) build directory or fail to find the built fuzzer.
    mkdir -p "$tree/physical/inner" "$tree/physical/linked-build" "$tree/linked-build"
    rm -f "$tree/build-link"
    ln -s "$tree/physical/inner" "$tree/build-link"
    cp "$fuzzer" "$tree/physical/linked-build/fuzz_$component"
    rm -f "$tree/started"
    MOCK_QUICK=1 PATH="$tree/bin:$PATH" \
        FUZZ_BUILD_DIR="$tree/build-link/../linked-build" bash "$launcher" 1 60 \
        >"$tree/path.log" 2>&1 || fail "$component: symlink/.. build path failed"
    [ -e "$tree/started" ] || fail "$component: physical build path was not used"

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
    # Real CMake compiler migration: changing an existing compiler can
    # discard the requested cache options, even if configure returns zero.
    if command -v gcc >/dev/null && command -v g++ >/dev/null &&
       command -v clang >/dev/null && command -v clang++ >/dev/null; then
        migration="$tree/migration"
        mkdir -p "$migration/$component/fuzz/smoke-seeds"
        cp "$launcher" "$migration/$component/fuzz/"
        cat > "$migration/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(compiler_migration C CXX)
include(CTest)
option(SHELLCLAVE_BUILD_TOOLS "Tools" ON)
option(SHELLCLAVE_BUILD_FUZZERS "Fuzzers" OFF)
if(SHELLCLAVE_BUILD_FUZZERS)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "Fuzzers require Clang")
  endif()
  add_executable(fuzz_shellsplit fixture.c)
  add_executable(fuzz_shellgate fixture.c)
endif()
CMAKE
        printf 'int main(void) { return 0; }\n' > "$migration/fixture.c"
        if cmake -S "$migration" -B "$migration/build" \
            -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ \
            -DBUILD_TESTING=OFF >"$tree/migration-initial.log" 2>&1; then
            FUZZ_BUILD_DIR="$migration/build" \
                bash "$migration/$component/fuzz/run_fuzzing_4h.sh" 1 1 \
                >"$tree/migration.log" 2>&1 || fail "$component: compiler migration failed"
            for setting in BUILD_TESTING:BOOL=OFF SHELLCLAVE_BUILD_TOOLS:BOOL=OFF SHELLCLAVE_BUILD_FUZZERS:BOOL=ON; do
                grep -Fxq "$setting" "$migration/build/CMakeCache.txt" ||
                    fail "$component: compiler migration lost $setting"
            done
        else
            echo "SKIP: $component: GCC/G++ configuration unavailable"
        fi
    fi
done
# libFuzzer's -jobs driver joins argv into a shell command for re-exec.
# Test whitespace and a single quote in both source and build paths. A
# stand-in reproduces the joining behavior even in non-fuzz builds.
fixture_root=$(cd -- "$work" && pwd)
worker_fixture="$fixture_root/reexec-fixture"
cat > "$worker_fixture" <<'PYTHON'
#!/usr/bin/env python3
import os
from pathlib import Path
import subprocess
import sys

if "-help=1" in sys.argv:
    sys.exit(0)
if any(arg.startswith("-jobs=") for arg in sys.argv):
    child = [arg for arg in sys.argv
             if not arg.startswith(("-jobs=", "-workers="))]
    sys.exit(subprocess.call(" ".join(child), shell=True))
corpus, seeds = map(Path, sys.argv[1:3])
assert (seeds / "selected").read_bytes() == b"worker seed"
(corpus / "discovery").write_bytes(b"new input")
artifact = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("-artifact_prefix="))
Path(artifact + "probe").write_bytes(b"saved artifact")
if os.environ["FUZZ_TEST_COMPONENT"] == "shellgate":
    dictionary = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("-dict="))
    assert Path(dictionary).read_text() == '"x"\n'
Path(os.environ["FUZZ_WORKER_MARKER"]).write_text("worker started")
PYTHON
chmod +x "$worker_fixture"
# When the actual runtime is installed, also verify that its worker receives
# the selected seed. This probe has no dependency on the repository libraries.
cat > "$fixture_root/reexec-probe.c" <<'C'
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 11 && memcmp(data, "worker seed", 11) == 0) {
    FILE *marker = fopen(getenv("FUZZ_WORKER_MARKER"), "w");
    if (!marker) abort();
    if (fputs("worker started", marker) == EOF || fclose(marker) != 0) abort();
  }
  return 0;
}
C
real_probe=""
if command -v clang >/dev/null 2>&1 &&
   clang -fsanitize=fuzzer "$fixture_root/reexec-probe.c" -o "$fixture_root/reexec-probe" \
       >"$fixture_root/reexec-compile.log" 2>&1; then
    real_probe="$fixture_root/reexec-probe"
fi
for component in shellsplit shellgate; do
    tree="$fixture_root/worker paths '$component"
    rm -rf -- "$tree"
    mkdir -p "$tree/bin" "$tree/$component/fuzz/smoke-seeds"
    cp "$repo/$component/fuzz/run_fuzzing_4h.sh" "$tree/$component/fuzz/"
    launcher="$tree/$component/fuzz/run_fuzzing_4h.sh"
    printf 'worker seed' > "$tree/$component/fuzz/smoke-seeds/selected"
    printf '"x"\n' > "$tree/$component/fuzz/shell_dict.txt"
    cat > "$tree/bin/cmake" <<'MOCK'
#!/bin/bash
if [ "$1" = --build ]; then
    cp -- "$FUZZ_WORKER_FIXTURE" "$FUZZ_BUILD_DIR/fuzz_$FUZZ_TEST_COMPONENT"
fi
MOCK
    chmod +x "$tree/bin/cmake"
    for fixture in "$worker_fixture" "$real_probe"; do
        [ -n "$fixture" ] || continue
        rm -f -- "$tree/worker-started"
        FUZZ_WORKER_FIXTURE="$fixture" FUZZ_TEST_COMPONENT="$component" \
            FUZZ_WORKER_MARKER="$tree/worker-started" PATH="$tree/bin:$PATH" \
            FUZZ_BUILD_DIR="$tree/build directory" \
            bash "$launcher" 1 1 >"$tree/worker.log" 2>&1 ||
            fail "$component: multi-worker re-exec failed for $(basename -- "$fixture")"
        [ -s "$tree/worker-started" ] || fail "$component: worker did not exercise selected seed"
        [ "$(cat "$tree/$component/fuzz/smoke-seeds/selected")" = 'worker seed' ] ||
            fail "$component: selected seed changed"
        [ -z "$(find "$tree/$component/fuzz/logs" -type l -print)" ] ||
            fail "$component: session pathname aliases were not cleaned up"
        if [ "$fixture" = "$worker_fixture" ]; then
            [ "$component" = shellsplit ] && prefix=tokenizer_ || prefix=shellgate_
            [ "$(cat "$tree/$component/fuzz/crashes/${prefix}probe" 2>/dev/null)" = 'saved artifact' ] ||
                fail "$component: worker artifact was not preserved"
        fi
    done
done
exit "$status"
