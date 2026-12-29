cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Compare persistent stores, temporary prefixes, and isolated child scope.
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C"
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
set -eu
getopts q item -q
[[ $OPTIND == 2 && $item == q ]] || exit 90
if getopts q item -q; then exit 91; fi
OPTIND='1'
getopts q item -q
[[ $OPTIND == 2 && $item == q ]] || exit 92
OPTIND=$'\x31'
getopts q item -q
[[ $OPTIND == 2 && $item == q ]] || exit 93
OPTIND=1 getopts q item -q
[[ $OPTIND == 2 && $item == q ]] || exit 94
if getopts q item -q; then exit 95; fi
( OPTIND=1; getopts q item -q; [[ $item == q ]] )
if getopts q item -q; then exit 96; fi
OPTIND=1
set -- -q
getopts q item
[[ $OPTIND == 2 && $item == q ]] || exit 97
set -- -q
if getopts q item; then exit 98; fi
OPTIND=1
getopts q item
[[ $OPTIND == 2 && $item == q ]] || exit 99
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash getopts cursor failed (${status}): ${diagnostic}")
endif()
