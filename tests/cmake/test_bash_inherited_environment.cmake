cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# The child prints only fixed nonsecret fixture settings. Compare presence
# independently of value so an empty local assignment cannot look absent.
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
set -eu
read_child() {
  "$1" --noprofile --norc -p -c 'printf "%s:%s" "${VERIFY+x}" "${VERIFY-}"'
}
export VERIFY=o'n'
[[ $(read_child "$1") == x:on ]]
[[ $(VERIFY=off read_child "$1") == x:off ]]
[[ $(VERIFY='' read_child "$1") == x: ]]
(export VERIFY=other)
[[ $(read_child "$1") == x:on ]]
export -n VERIFY
[[ $(read_child "$1") == : ]]
]=]
          bash "${SHELLCLAVE_BASH}"
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash environment transfer control failed (${status}): ${diagnostic}")
endif()
