cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# A malformed option before -p never reaches the variable assignment.
# Conversely, bytes after p in a cluster can themselves name the destination.
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C"
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
set -eu
winner=stale
if wait -nzp winner 2>/dev/null; then exit 90; else rc=$?; fi
[[ $rc == 2 && $winner == stale ]] || exit 91
if builtin wait --pack 2>/dev/null; then exit 92; else rc=$?; fi
[[ $rc == 2 && $winner == stale ]] || exit 93
z=stale
wait -pz
[[ ! -v z ]] || exit 94
if wait -np 2>/dev/null >/dev/null; then exit 95; else rc=$?; fi
[[ $rc == 2 && $winner == stale ]] || exit 96
if wait -np -- 2>/dev/null; then exit 97; else rc=$?; fi
[[ $rc == 1 && $winner == stale ]] || exit 98
if wait -np invalid/name -- 123 2>/dev/null; then exit 99; else rc=$?; fi
[[ $rc == 1 && $winner == stale ]] || exit 100
wait -p invalid/name -p winner
[[ ! -v winner ]] || exit 101
winner=stale
if wait -np winner -- '' '' 2>/dev/null; then exit 102; else rc=$?; fi
[[ $rc == 127 && ! -v winner ]] || exit 103
winner=stale
if wait -np winner -- '' 2>/dev/null </dev/null/no-such-child; then exit 104; else rc=$?; fi
[[ $rc == 1 && $winner == stale ]] || exit 105
if winner=local wait -np winner -- '' 2>/dev/null; then exit 106; else rc=$?; fi
[[ $rc == 127 && ! -v winner ]] || exit 107
# Hold the candidate live long enough to make it eligible at wait entry.
( sleep 1; exit 127 ) &
child=$!
winner=stale
if wait -fn -p winner -- "$!" 2>/dev/null; then exit 108; else rc=$?; fi
[[ $rc == 127 && $winner == "$child" ]] || exit 109
# Which child wins is scheduler-dependent. The returned status must match
# the winning PID, and the other child must retain its independent result.
( sleep 1; exit 0 ) &
a=$!
( sleep 1; exit 7 ) &
b=$!
if wait -fn -p winner -- "$a" "$b" 2>/dev/null; then rc=0; else rc=$?; fi
if [[ $winner == "$a" ]]; then
  [[ $rc == 0 ]] || exit 110
  if wait "$b"; then exit 111; else [[ $? == 7 ]] || exit 112; fi
elif [[ $winner == "$b" ]]; then
  [[ $rc == 7 ]] || exit 113
  wait "$a" || exit 114
else
  exit 115
fi
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash wait option control failed (${status}): ${diagnostic}")
endif()
