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

# The pinned NOFILE backend uses paired, unscaled counts. Keep the lowered
# bounds in a child; all values leave enough descriptors for the oracle.
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
ulimit -Sn24
ulimit -Hn32
[[ $(ulimit -Sn) == 24 && $(ulimit -Hn) == 32 ]] || exit 121
if ulimit -Hn16 2>/dev/null; then exit 122; fi
[[ $(ulimit -Sn) == 24 && $(ulimit -Hn) == 32 ]] || exit 123
(
  builtin ulimit -Hn soft
  [[ $(ulimit -Sn) == 24 && $(ulimit -Hn) == 24 ]] || exit 124
)
[[ $(ulimit -Hn) == 32 ]] || exit 125
ulimit -Sn hard
[[ $(ulimit -Sn) == 32 && $(ulimit -Hn) == 32 ]] || exit 126
if ulimit -Sn40 -n24 2>/dev/null; then exit 127; fi
[[ $(ulimit -Sn) == 32 ]] || exit 128
ulimit -Sn24
if ulimit -Hn28 -n16 2>/dev/null; then exit 129; fi
[[ $(ulimit -Sn) == 24 && $(ulimit -Hn) == 28 ]] || exit 130
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash descriptor bounds control failed (${status}): ${diagnostic}")
endif()

# A query is read-only, but its redirections are not. Use a fresh directory
# so the certain failure here is an oracle fact, not a static pathname claim.
set(setup_dir "${CMAKE_CURRENT_BINARY_DIR}/bash-resource-ordered-open-fixture")
file(REMOVE_RECURSE "${setup_dir}")
file(MAKE_DIRECTORY "${setup_dir}")
set(ordered_cases [=[
umask 077
if umask >created 2>missing/err; then exit 101; fi
[[ -f created && ! -s created && $(umask) == 0077 ]] || exit 102
if umask 2>missing/err >not-created; then exit 103; fi
[[ ! -e not-created && $(umask) == 0077 ]] || exit 104
# Its installed stderr captures the later setup error, not report bytes.
if builtin umask -p &>combined 3>missing/err; then exit 105; fi
[[ -s combined && $(umask) == 0077 ]] || exit 106
if builtin umask -p 3>missing/err &>no-combined; then exit 107; fi
[[ ! -e no-combined && $(umask) == 0077 ]] || exit 108
ulimit -S -c 0
if command -- ulimit -S -c >>appended 2>missing/err; then exit 109; fi
[[ -f appended && ! -s appended && $(ulimit -S -c) == 0 ]] || exit 110
if command -- ulimit -S -c 2>missing/err >>no-append; then exit 111; fi
[[ ! -e no-append && $(ulimit -S -c) == 0 ]] || exit 112
]=])
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          "( ${ordered_cases} ) 2>/dev/null"
  WORKING_DIRECTORY "${setup_dir}"
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
file(REMOVE_RECURSE "${setup_dir}")
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash ordered setup control failed (${status}): ${diagnostic}")
endif()
