#!/usr/bin/env bash
# Real Git and CTest regressions, without downloading the reference Bash.
set -euo pipefail
[ "$#" -eq 3 ] || { echo "usage: $0 <work-directory> <verify-push> <pre-push>" >&2; exit 2; }
mkdir -p "$1"
work=$(mktemp -d "$(cd "$1" && pwd)/run.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
verify=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
hook=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export LC_ALL=C
# The fixture uses no C or C++ language. Where Clang is not installed, these
# names satisfy the script's presence check without pretending to compile.
mkdir "$work/compilers"
for compiler in clang clang++; do
  if ! command -v "$compiler" >/dev/null 2>&1; then
    printf '#!/bin/sh\nexit 1\n' > "$work/compilers/$compiler"
    chmod +x "$work/compilers/$compiler"
  fi
done
export PATH="$work/compilers:$PATH"
status=0
expect_failure() {
  local description=$1
  shift
  if "$@"; then
    echo "FAIL: $description" >&2
    status=1
  fi
}
g() { git -c protocol.file.allow=always -c init.defaultBranch=main "$@"; }
# A valid update from a subdirectory must reach the stamp check at the
# repository root, even when the pathname ends in a newline.
if ! (
  newline_repo="$work/"$'repo trailing\n'
  g init -q "$newline_repo" || exit 1
  cd "$newline_repo" || exit 1
  echo original > source || exit 1
  g add source || exit 1
  g commit -qm initial || exit 1
  commit=$(g rev-parse HEAD) || exit 1
  zero=$(g hash-object --stdin </dev/null | tr '0-9a-f' 0) || exit 1
  mkdir sub && cd sub || exit 1
  if printf 'refs/heads/main %s refs/heads/main %s\n' "$commit" "$zero" |
      "$hook" >"$work/newline-hook.log" 2>&1; then
    exit 1
  fi
  grep -q '^pre-push: no verified commit;' "$work/newline-hook.log"
); then
  echo 'FAIL: pre-push did not inspect the newline-path repository' >&2
  status=1
fi
# Source verification must inspect that same repository, rather than fail
# during root resolution (or accidentally inspect a similarly named one).
if ! (
  cd "$work/"$'repo trailing\n' || exit 1
  echo modified > source || exit 1
  # Some Git releases' git-submodule shell script has its own trailing
  # newline bug. This fixture has no submodules; bypass only that no-op
  # command to exercise the verifier's own pathname handling.
  git() {
    if [ "$1" = submodule ]; then
      [ ! -e .gitmodules ]
    else
      command git "$@"
    fi
  }
  export -f git
  if "$verify" >"$work/newline-verify.log" 2>&1; then
    exit 1
  fi
  grep -q 'tracked files must be committed' "$work/newline-verify.log"
); then
  echo 'FAIL: verification did not inspect the newline-path repository' >&2
  status=1
fi

# An explicitly configured Git directory can start with a dash. The stamp
# must be published under that directory, not parsed as an option to dirname.
if ! (
  mkdir -p "$work/dash-git"
  cd "$work/dash-git" || exit 1
  export GIT_DIR=-git GIT_WORK_TREE=.
  export SHELLCLAVE_PREPUSH_BUILD_ROOT="$work/dash-git-build"
  g init -q || exit 1
  mkdir scripts
  printf '#!/bin/sh\nprintf "%%s\\n" /bin/bash\n' > scripts/prepare-reference-bash
  chmod +x scripts/prepare-reference-bash
  cat > CMakeLists.txt <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(stamp_fixture NONE)
include(CTest)
add_test(NAME baseline COMMAND ${CMAKE_COMMAND} -E true)
add_custom_target(format-check)
add_custom_target(clang-analyze)
add_custom_target(fuzz-smoke)
CMAKE
  g add scripts CMakeLists.txt && g commit -qm initial || exit 1
  "$verify" >"$work/dash-git-verify.log" 2>&1 || { cat "$work/dash-git-verify.log"; exit 1; }
  [ -f ./-git/shellclave-pre-push-verification ] || exit 1
  commit=$(g rev-parse HEAD) || exit 1
  zero=$(g hash-object --stdin </dev/null | tr '0-9a-f' 0) || exit 1
  printf 'refs/heads/main %s refs/heads/main %s\n' "$commit" "$zero" | "$hook"
); then
  echo 'FAIL: stamp publication with a dash-prefixed Git directory' >&2
  status=1
fi

g init -q "$work/dep"
(cd "$work/dep" && echo a > source && g add source && g commit -qm initial)
g init -q "$work/super"
cd "$work/super"
g submodule -q add "$work/dep" dep
mkdir scripts
cat > scripts/prepare-reference-bash <<'SH'
#!/bin/sh
printf '%s\n' /bin/bash
SH
chmod +x scripts/prepare-reference-bash
# These options and conditional registration mirror the relevant part of
# the real project. A failure in a tool test must prevent verification.
cat > CMakeLists.txt <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(verify_fixture NONE)
include(CTest)
option(SHELLCLAVE_BUILD_TOOLS "Build tools" ON)
option(SHELLCLAVE_ENABLE_SANITIZERS "Sanitizers" OFF)
option(SHELLCLAVE_ENABLE_TSAN "TSan" OFF)
option(SHELLCLAVE_ENABLE_COVERAGE "Coverage" OFF)
option(SHELLCLAVE_BUILD_FUZZERS "Fuzzers" OFF)
add_custom_target(format-check)
add_custom_target(clang-analyze)
add_custom_target(fuzz-smoke)
add_test(NAME baseline COMMAND ${CMAKE_COMMAND} -E true)
if(SHELLCLAVE_BUILD_TOOLS)
  add_test(NAME tool COMMAND ${CMAKE_COMMAND} -E false)
endif()
CMAKE
echo original > source
g add .
g commit -qm initial
function_text=$(sed -n '/^require_clean_sources() {/,/^}/p' "$verify")
[ -n "$function_text" ]
check_sources() { (eval "$function_text"; require_clean_sources); }
check_sources
for flag in assume-unchanged skip-worktree; do
  g update-index --"$flag" source
  echo modified > source
  expect_failure "root $flag concealed modified source" check_sources
  g update-index --no-"$flag" source
  g restore source
  g -C dep update-index --"$flag" source
  echo modified > dep/source
  expect_failure "submodule $flag concealed modified source" check_sources
  g -C dep update-index --no-"$flag" source
  g -C dep restore source
  check_sources
done

commit=$(g rev-parse HEAD)
zero=$(g hash-object --stdin </dev/null | tr '0-9a-f' 0)
stamp=$(g rev-parse --git-path shellclave-pre-push-verification)
digest=$(printf '%s\n' shellclave-pre-push-v1 "$commit" fuzz-runs=1000 fuzz-max-len=8192 | sha256sum | awk '{print $1}')
mkdir "$work/bin"
cat > "$work/bin/sha256sum" <<'SH'
#!/bin/sh
cat >/dev/null
[ -z "${TEST_DIGEST:-}" ] || printf '%s  -\n' "$TEST_DIGEST"
exit 1
SH
chmod +x "$work/bin/sha256sum"
run_hook() {
  printf 'refs/heads/main %s refs/heads/main %s\n' "$commit" "$zero" | "$hook"
}
printf 'shellclave-pre-push-v1 %s %s\n' "$commit" "$digest" > "$stamp"
run_hook
# Bash's line reader discards bytes after an embedded NUL. The stamp is
# generated as exactly one textual record, not a NUL-terminated prefix.
printf 'shellclave-pre-push-v1 %s %s\0garbage\n' "$commit" "$digest" > "$stamp"
expect_failure 'stamp with trailing NUL and hidden bytes was accepted' run_hook
printf 'shellclave-pre-push-v1 %s\n' "$commit" > "$stamp"
expect_failure 'missing digest accepted after hash failure' env PATH="$work/bin:$PATH" bash -c 'printf "refs/heads/main %s refs/heads/main %s\n" "$1" "$2" | "$3"' bash "$commit" "$zero" "$hook"
printf 'shellclave-pre-push-v1 %s %s\n' "$commit" "$digest" > "$stamp"
expect_failure 'hash output accepted despite nonzero hash exit' env PATH="$work/bin:$PATH" TEST_DIGEST="$digest" bash -c 'printf "refs/heads/main %s refs/heads/main %s\n" "$1" "$2" | "$3"' bash "$commit" "$zero" "$hook"
rm -f "$stamp"

export SHELLCLAVE_PREPUSH_BUILD_ROOT="$work/build"
for stage in normal asan; do
  cmake -S . -B "$SHELLCLAVE_PREPUSH_BUILD_ROOT/$stage" -DSHELLCLAVE_BUILD_TOOLS=OFF >/dev/null
done
# Both cached builds omit the failing tool test unless verification explicitly
# enables it. Do not rely on the default value of the CMake option.
expect_failure 'verification certified a build with tool tests disabled' "$verify"
if [ -e "$stamp" ]; then
  echo 'FAIL: stamp published despite failing tool test' >&2
  status=1
  rm -f "$stamp"
fi
# CTest reads custom configuration left in a reused build directory, even
# in ordinary test mode. Its ignore list can conceal a failing test while
# another test still satisfies --no-tests=error. Both supported custom
# filenames must be rejected at the certification boundary.
for custom in CTestCustom.cmake CTestCustom.ctest; do
  for stage in normal asan; do
    printf 'set(CTEST_CUSTOM_TESTS_IGNORE tool)\n' > "$SHELLCLAVE_PREPUSH_BUILD_ROOT/$stage/$custom"
  done
  expect_failure "verification accepted custom CTest ignore file ($custom)" "$verify"
  if [ -e "$stamp" ]; then
    echo "FAIL: stamp published with ignored failing CTest test ($custom)" >&2
    status=1
    rm -f "$stamp"
  fi
  for stage in normal asan; do
    rm "$SHELLCLAVE_PREPUSH_BUILD_ROOT/$stage/$custom"
  done
done
# The sanitizer configuration must independently restore the tool tests.
sed 's/if(SHELLCLAVE_BUILD_TOOLS)/if(SHELLCLAVE_BUILD_TOOLS AND SHELLCLAVE_ENABLE_SANITIZERS)/' CMakeLists.txt > "$work/CMakeLists.txt"
mv "$work/CMakeLists.txt" CMakeLists.txt
g commit -qam 'fail only in sanitizer tool test'
expect_failure 'sanitizer verification omitted its tool test' "$verify"
if [ -e "$stamp" ]; then
  echo 'FAIL: stamp published despite failing sanitizer tool test' >&2
  status=1
  rm -f "$stamp"
fi
# Independently exercise the sanitizer boundary: the normal suite is now
# passing, and only the sanitizer tool test fails.
for custom in CTestCustom.cmake CTestCustom.ctest; do
  printf 'set(CTEST_CUSTOM_TESTS_IGNORE tool)\n' > "$SHELLCLAVE_PREPUSH_BUILD_ROOT/asan/$custom"
  expect_failure "sanitizer verification accepted custom CTest ignore file ($custom)" "$verify"
  if [ -e "$stamp" ]; then
    echo "FAIL: stamp published with ignored sanitizer test ($custom)" >&2
    status=1
    rm -f "$stamp"
  fi
  rm "$SHELLCLAVE_PREPUSH_BUILD_ROOT/asan/$custom"
done
# With the tool test fixed, the script reaches stamp generation. Hash failures
# must not publish a malformed stamp, even if they print plausible output.
sed 's/-E false)/-E true)/' CMakeLists.txt > "$work/CMakeLists.txt"
mv "$work/CMakeLists.txt" CMakeLists.txt
g commit -qam 'repair tool test'
expect_failure 'verification published stamp despite hash failure' \
  env PATH="$work/bin:$PATH" TEST_DIGEST="$digest" "$verify"
if [ -e "$stamp" ]; then
  echo 'FAIL: stamp exists after digest failure' >&2
  status=1
fi
# A directory at the destination must not turn publication into a successful
# move *into* that directory: the hook needs a stamp at the exact pathname.
mkdir "$stamp"
expect_failure 'verification reported success without publishing a usable stamp' "$verify"
if [ -n "$(ls -A "$stamp")" ]; then
  echo 'FAIL: stamp moved into a directory' >&2
  status=1
fi
rm -rf -- "$stamp"
# Deliver TERM precisely while the atomic publication command is active.
# The rename may already have completed, but cancellation must not be
# reported as a successful verification.
mkdir "$work/publication-bin"
cat > "$work/publication-bin/mv" <<'SH'
#!/bin/bash
/bin/mv "$@" || exit $?
kill -TERM "$PPID"
SH
chmod +x "$work/publication-bin/mv"
publication_status=0
PATH="$work/publication-bin:$PATH" "$verify" || publication_status=$?
if [ "$publication_status" -ne 143 ]; then
  echo "FAIL: TERM during stamp publication exited $publication_status" >&2
  status=1
fi
rm -f "$work/publication-bin/mv"
"$verify"
commit=$(g rev-parse HEAD)
run_hook

# CMake's -B treats a dash-leading relative pathname as an option even when
# the shell quotes it. A caller-selected build root is a directory.
rm -f "$stamp"
if ! SHELLCLAVE_PREPUSH_BUILD_ROOT=-verification-build "$verify"; then
  echo 'FAIL: verification rejected a dash-leading build root' >&2
  status=1
else
  for stage in normal asan fuzz; do
    if [ ! -f "./-verification-build/$stage/CMakeCache.txt" ]; then
      echo "FAIL: verification did not configure -verification-build/$stage" >&2
      status=1
    fi
  done
  if [ ! -f "$stamp" ]; then
    echo 'FAIL: verification did not publish the requested build stamp' >&2
    status=1
  else
    run_hook
  fi
fi

# A signal received during stamp publication must not be handled as success.
cat > "$work/bin/mv" <<'SH'
#!/bin/bash
if [ "$1" = -T ]; then
  kill -TERM "$PPID"
fi
exec /bin/mv "$@"
SH
chmod +x "$work/bin/mv"
# Keep the fixture's failing sha256sum out of this PATH.
mkdir "$work/publish-bin"
mv "$work/bin/mv" "$work/publish-bin/mv"
code=0
PATH="$work/publish-bin:$PATH" "$verify" >"$work/cancel-publish.log" 2>&1 || code=$?
if [ "$code" -ne 143 ] || grep -q '^verify-push: all checks passed' "$work/cancel-publish.log"; then
  echo 'FAIL: verification continued after cancellation during publication' >&2
  status=1
fi

# CTest requires a configuration when the generator supports several.
if command -v ninja >/dev/null 2>&1 &&
   cmake --help | grep 'Ninja Multi-Config' >/dev/null; then
  rm -f "$stamp"
  if ! CMAKE_GENERATOR='Ninja Multi-Config' \
       SHELLCLAVE_PREPUSH_BUILD_ROOT="$work/multi-build" "$verify"; then
    echo 'FAIL: multi-config verification did not select Debug' >&2
    status=1
  elif [ ! -f "$stamp" ]; then
    echo 'FAIL: multi-config verification did not publish its stamp' >&2
    status=1
  fi
fi

# An inherited sanitizer environment must not disable failure detection
# in the certification build. Use a real leaking binary when Clang/LSan
# are available (the no-language fixture above also runs without Clang).
cat > "$work/leak.c" <<'C'
#include <stdlib.h>
static __attribute__((noinline)) void leak(void) {
  volatile unsigned char *p = malloc(64);
  if (p) p[0] = 1;
}
int main(void) { leak(); return 0; }
C
if clang -O0 -fsanitize=address "$work/leak.c" -o "$work/leak-probe" 2>/dev/null &&
   ASAN_OPTIONS=detect_leaks=0 LSAN_OPTIONS=detect_leaks=0 "$work/leak-probe" &&
   ! ASAN_OPTIONS=detect_leaks=1:symbolize=0 LSAN_OPTIONS=detect_leaks=1 "$work/leak-probe" >"$work/leak.log" 2>&1 &&
   grep -q 'LeakSanitizer: detected memory leaks' "$work/leak.log"; then
  cp CMakeLists.txt "$work/no-leak.cmake"
  cat >> CMakeLists.txt <<'CMAKE'
if(SHELLCLAVE_ENABLE_SANITIZERS)
  add_test(NAME leak COMMAND sh -c
    [=[ASAN_OPTIONS="$ASAN_OPTIONS:symbolize=0" exec "$1"]=]
    sh "$ENV{SHELLCLAVE_TEST_LEAK_PROBE}")
  set_tests_properties(leak PROPERTIES TIMEOUT 15)
endif()
CMAKE
  g commit -qam 'register leaking sanitizer test'
  rm -f "$stamp"
  expect_failure 'inherited sanitizer options hid a real memory leak' \
    env ASAN_OPTIONS=detect_leaks=0 LSAN_OPTIONS=detect_leaks=0 \
    SHELLCLAVE_TEST_LEAK_PROBE="$work/leak-probe" "$verify" >"$work/leak-verify.log" 2>&1
  if ! grep -q 'LeakSanitizer: detected memory leaks' "$work/leak-verify.log"; then
    cat "$work/leak-verify.log" >&2
    echo 'FAIL: verification did not report the probe leak' >&2
    status=1
  fi
  if [ -e "$stamp" ]; then
    echo 'FAIL: stamp published despite suppressed memory leak' >&2
    status=1
    rm -f "$stamp"
  fi
  cp "$work/no-leak.cmake" CMakeLists.txt
  g commit -qam 'remove leaking sanitizer test'
else
  echo 'SKIP: Clang/LeakSanitizer probe unavailable'
fi

# The real project registers consumer tests only in a non-instrumented
# build. A cached coverage, sanitizer or fuzz configuration must not silently
# turn the normal verification build into a profile that omits those tests.
cat >> CMakeLists.txt <<'CMAKE'
if(NOT SHELLCLAVE_ENABLE_SANITIZERS AND NOT SHELLCLAVE_ENABLE_TSAN
    AND NOT SHELLCLAVE_ENABLE_COVERAGE AND NOT SHELLCLAVE_BUILD_FUZZERS)
  add_test(NAME consumer COMMAND ${CMAKE_COMMAND} -E false)
endif()
CMAKE
g commit -qam 'fail ordinary consumer integration test'
for option in SHELLCLAVE_ENABLE_COVERAGE SHELLCLAVE_ENABLE_SANITIZERS SHELLCLAVE_ENABLE_TSAN SHELLCLAVE_BUILD_FUZZERS; do
  rm -f "$stamp"
  cmake -S . -B "$SHELLCLAVE_PREPUSH_BUILD_ROOT/normal" \
    -DSHELLCLAVE_ENABLE_COVERAGE=OFF -DSHELLCLAVE_ENABLE_SANITIZERS=OFF \
    -DSHELLCLAVE_ENABLE_TSAN=OFF -DSHELLCLAVE_BUILD_FUZZERS=OFF >/dev/null
  cmake -S . -B "$SHELLCLAVE_PREPUSH_BUILD_ROOT/normal" -D"$option"=ON >/dev/null
  expect_failure "cached $option bypassed consumer tests" "$verify"
  if [ -e "$stamp" ]; then
    echo "FAIL: stamp published with cached $option" >&2
    status=1
  fi
done
# Restored or backdated source files can be older than objects produced for
# a different commit. The verification stamp must describe a fresh build.
if command -v cc >/dev/null 2>&1 && cc --version >/dev/null 2>&1 &&
   clang --version >/dev/null 2>&1; then
  g init -q "$work/stale"
  cd "$work/stale"
  mkdir scripts
  cp "$work/super/scripts/prepare-reference-bash" scripts/
  cat > CMakeLists.txt <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(stale_fixture C)
include(CTest)
add_executable(probe probe.c)
add_test(NAME probe COMMAND probe)
add_custom_target(format-check)
add_custom_target(clang-analyze)
add_custom_target(fuzz-smoke)
CMAKE
  printf 'int main(void) { return 0; }\n' > probe.c
  g add .
  g commit -qm passing
  export SHELLCLAVE_PREPUSH_BUILD_ROOT="$work/stale-build"
  "$verify" >"$work/stale-good.log" 2>&1 || { cat "$work/stale-good.log"; exit 1; }
  printf 'int main(void) { return 1; }\n' > probe.c
  g commit -qam failing
  touch -t 200001010000 probe.c
  stamp=$(g rev-parse --git-path shellclave-pre-push-verification)
  rm -f "$stamp"
  expect_failure 'verification reused a stale passing executable' \
    "$verify" >"$work/stale-bad.log" 2>&1
  if [ -e "$stamp" ] || ! grep -q 'probe.*Failed' "$work/stale-bad.log"; then
    cat "$work/stale-bad.log" >&2
    echo 'FAIL: stale source was not rebuilt and rejected' >&2
    status=1
  fi
fi
exit "$status"
