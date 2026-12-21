cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Only fixed fixtures. Both children use the same test-only priority contract;
# Bash supplies command-local bindings, and the pipe carries the first value.
function(check_profile expected source)
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
            --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
            --unset=BASH_COMPAT --unset=BASH_XTRACEFD --unset=JOB_ALL
            --unset=JOB_COLLATE --unset=JOB_LANG "LC_ALL=C" "PATH="
            "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
            "readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL; ${source}"
    RESULT_VARIABLE reported ERROR_VARIABLE diagnostic
    OUTPUT_VARIABLE result TIMEOUT 5)
  if(NOT "${reported}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "" OR
     NOT "${result}" STREQUAL "${expected}")
    message(FATAL_ERROR
      "Profile fixture returned ${reported}, '${result}', expected '${expected}': ${source}\n${diagnostic}")
  endif()
endfunction()

check_profile("C:C" [=[JOB_ALL=C JOB_COLLATE=X "$BASH" -p -c 'printf "%s\n" "${JOB_ALL:-${JOB_COLLATE:-${JOB_LANG:-unset}}}"' | JOB_ALL='' JOB_COLLATE=C "$BASH" -p -c 'IFS= read -r prev; printf "%s:%s" "$prev" "${JOB_ALL:-${JOB_COLLATE:-${JOB_LANG:-unset}}}"']=])
check_profile("alpha:beta" [=[JOB_ALL=ignored JOB_ALL= JOB_COLLATE=alpha "$BASH" -p -c 'printf "%s\n" "${JOB_ALL:-${JOB_COLLATE:-${JOB_LANG:-unset}}}"' | JOB_ALL= JOB_COLLATE= JOB_LANG=beta "$BASH" -p -c 'IFS= read -r prev; printf "%s:%s" "$prev" "${JOB_ALL:-${JOB_COLLATE:-${JOB_LANG:-unset}}}"']=])
