cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Record framing on known inputs, independently of the read's shell status.
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C"
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
set -eu
value=sentinel
if IFS= read -r value <<<x; then rc=0; else rc=$?; fi
[[ $rc == 0 && $value == x ]] || exit 90
value=sentinel
if IFS= read -r value < <(printf x); then rc=0; else rc=$?; fi
[[ $rc == 1 && $value == x ]] || exit 91
value=sentinel
if IFS= read -r value <<'END'
END
then rc=0; else rc=$?; fi
[[ $rc == 1 && -z $value ]] || exit 92
value=sentinel
if IFS= read -r value 2>/dev/null </dev/null/no-such-child; then rc=0; else rc=$?; fi
[[ $rc == 1 && $value == sentinel ]] || exit 93
if IFS= read -r value < <(printf 'a\xAg'); then rc=0; else rc=$?; fi
[[ $rc == 0 && $value == a ]] || exit 94
if IFS= read -r value < <(printf '\x25%%\xA'); then rc=0; else rc=$?; fi
[[ $rc == 0 && $value == %% ]] || exit 95
if IFS= read -r value < <(printf 'a\0123'); then rc=0; else rc=$?; fi
[[ $rc == 0 && $value == a ]] || exit 96
if IFS= read -r value < <(printf 'a\12'); then rc=0; else rc=$?; fi
[[ $rc == 0 && $value == a ]] || exit 97
if IFS= read -r value < <(printf 'a\u25%%\UAz'); then rc=0; else rc=$?; fi
[[ $rc == 0 && $value == a%% ]] || exit 98
value=$(printf 'row\u000a\U0000000A')
[[ $value == row ]] || exit 99
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash final record failed (${status}): ${diagnostic}")
endif()
