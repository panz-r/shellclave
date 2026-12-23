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
export VERIFY=off OTHER_FIXTURE=other VERIFY=o'n'
[[ $(read_child "$1") == x:on ]]
[[ $OTHER_FIXTURE == other ]]
export VERIFY=off OTHER_FIXTURE=value
export -n OTHER_FIXTURE VERIFY
[[ $(read_child "$1") == : && $VERIFY == off ]]
export OTHER_FIXTURE=value VERIFY=on
unset -v OTHER_FIXTURE VERIFY
[[ $(read_child "$1") == : && ! ${VERIFY+x} && ! ${OTHER_FIXTURE+x} ]]
# Neither a not-run builtin nor a partially failed batch is equivalent
# to a successful transfer of every operand.
export VERIFY=on
if export VERIFY=off OTHER_FIXTURE=value 2>/dev/null </dev/null/shellclave-env-fixture; then
  exit 1
fi
[[ $(read_child "$1") == x:on ]]
readonly LOCKED_FIXTURE=old
set +e
export VERIFY=off LOCKED_FIXTURE=new LAST_FIXTURE=done 2>/dev/null
transfer_status=$?
set -e
[[ $transfer_status == 1 ]]
[[ $(read_child "$1") == x:off && $LOCKED_FIXTURE == old && $LAST_FIXTURE == done ]]
# Check launch inputs only. The setting precedence remains a declaration
# of the policy, not knowledge about any external program.
unset -v PRIMARY_FIXTURE
export FALLBACK_FIXTURE=on
read_ordered_child() {
  "$1" --noprofile --norc -p -c 'printf "%s" "${PRIMARY_FIXTURE:-${FALLBACK_FIXTURE-}}"'
}
[[ $(read_ordered_child "$1") == on ]]
export PRIMARY_FIXTURE=off
[[ $(read_ordered_child "$1") == off ]]
[[ $(PRIMARY_FIXTURE='' read_ordered_child "$1") == on ]]
[[ $(PRIMARY_FIXTURE=local read_ordered_child "$1") == local ]]
# Quoted scalar pieces concatenate into one field even with spaces and
# wildcard bytes in the variable. Use inert data and inspect only argc/argv.
(
  fixture_word='two words *'
  set -- --label="$fixture_word" tail"$fixture_word"'end'
  [[ $# == 2 && $1 == '--label=two words *' && $2 == 'tailtwo words *end' ]]
)
export -n VERIFY
[[ $(read_child "$1") == : ]]
]=]
          bash "${SHELLCLAVE_BASH}"
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash environment transfer control failed (${status}): ${diagnostic}")
endif()
