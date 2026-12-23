cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Use only the Bash child and its stdout pipe. Zero bounds are no greater
# than any hard core/file limit and no write to a regular file is attempted.
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
ulimit -S -c 0
ulimit -S -f 0
if ulimit -S -f '1bad' 2>/dev/null; then exit 90; else rc=$?; fi
[[ $rc == 1 ]] || exit 91
[[ $(ulimit -S -c) == 0 && $(ulimit -S -f) == 0 ]] || exit 92
if ulimit -S -c 1 2>/dev/null <''; then exit 93; fi
[[ $(ulimit -S -c) == 0 ]] || exit 94
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash resource transfer control failed (${status}): ${diagnostic}")
endif()
