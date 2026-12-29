cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Compare only the byte-stable decimal regex slice under clean C settings.
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C"
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
set -eu
shopt -u nocasematch
[[ 'xinv42 inv999' =~ inv([0-9]+) ]]
[[ ${BASH_REMATCH[0]} == inv42 && ${BASH_REMATCH[1]} == 42 ]] || exit 90
[[ inv4242 =~ ^inv([0-9]+)$ ]]
[[ ${BASH_REMATCH[0]} == inv4242 && ${BASH_REMATCH[1]} == 4242 ]] || exit 91
[[ 18k002z =~ ([0-9]+)z ]]
[[ ${BASH_REMATCH[0]} == 002z && ${BASH_REMATCH[1]} == 002 ]] || exit 92
if [[ xinv42 =~ ^inv([0-9]+)$ ]]; then exit 93; fi
if [[ Inv42 =~ inv([0-9]+) ]]; then exit 94; fi
if [[ '' =~ ([0-9]+) ]]; then exit 95; fi
[[ inv4242 =~ inv([0-9]+)2 ]]
[[ ${BASH_REMATCH[1]} == 424 ]] || exit 96
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash decimal capture failed (${status}): ${diagnostic}")
endif()
