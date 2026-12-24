cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
for order in invalid-first valid-first; do
  shopt -u nullglob
  if [[ $order == invalid-first ]]; then
    names=(fixture_not_a_bash_option nullglob)
  else
    names=(nullglob fixture_not_a_bash_option)
  fi
  if shopt -s "${names[@]}" 2>/dev/null; then exit 90; else rc=$?; fi
  [[ $rc == 1 ]] && shopt -q nullglob || exit 91
done
shopt -u nullglob
if shopt -s nullglob 2>/dev/null <''; then exit 92; else rc=$?; fi
[[ $rc == 1 ]] || exit 93
if shopt -q nullglob; then exit 94; fi
(shopt -s nullglob; shopt -q nullglob)
if shopt -q nullglob; then exit 95; fi
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash option transfer control failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
shopt -q
shopt -qo --
shopt '-q' -p -o --
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash quiet option probe failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
for pair in 'nullglob' 'failglob' 'nocasematch'; do
  if shopt -q "$pair"; then exit 96; fi
done
for pair in 'pipefail' 'noglob'; do
  if shopt -qo "$pair"; then exit 97; fi
done
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash quiet option probe failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
if shopt -qo nullglob 2>/dev/null; then exit 96; fi
if shopt -q pipefail 2>/dev/null; then exit 97; fi
if shopt -q -- -o 2>/dev/null; then exit 98; fi
if shopt -q globasciiranges nocasematch; then exit 99; fi
if shopt -q nocasematch globasciiranges; then exit 100; fi
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash quiet option probe failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
if builtin shopt -q 2>/dev/null <''; then exit 96; fi
if command -- shopt -qo pipefail; then exit 97; fi
if ! shopt -q nullglob | :; then exit 98; fi
if : | shopt -q failglob; then exit 99; fi
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash quiet option probe failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
shopt -s globasciiranges
shopt -u nullglob
initial=$BASHOPTS
shopt -p >/dev/null
shopt -po braceexpand >/dev/null
if builtin shopt -p -- nullglob >/dev/null; then exit 101; fi
shopt -q globasciiranges
[[ $BASHOPTS == "$initial" ]] || exit 102
shopt -u globasciiranges
if shopt -q globasciiranges; then exit 103; fi
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash option listing control failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
flags=$-
options=$SHELLOPTS
set -o >/dev/null
command -- set '+o' >/dev/null
( builtin set +o >/dev/null )
[[ $- == "$flags" && $SHELLOPTS == "$options" ]] || exit 104
if set -o 2>/dev/null <''; then exit 105; fi
[[ $- == "$flags" && $SHELLOPTS == "$options" ]] || exit 106
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash option listing control failed (${status}): ${diagnostic}")
endif()
