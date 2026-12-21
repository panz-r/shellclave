cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Record attempts through fixed builtins, including calls that return
# failure. No command models or submitted shell source run in this test.
function(check_attempts expected source)
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
            --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
            --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
            "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
            "readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL; ${source}"
    RESULT_VARIABLE status OUTPUT_VARIABLE actual ERROR_VARIABLE diagnostic
    TIMEOUT 5)
  if(NOT "${status}" STREQUAL "0" OR NOT "${actual}" STREQUAL "${expected}" OR
     NOT "${diagnostic}" STREQUAL "")
    message(FATAL_ERROR "Expected [${expected}], got [${actual}] (status=${status}): ${source}\n${diagnostic}")
  endif()
endfunction()

check_attempts("<release 1><release 1>"
  [=[printf '<%s>' 'release 1'; printf '<%s>' release\ 1]=])
check_attempts("<A><./A>" [=[printf '<%s>' A; printf '<%s>' ./A]=])
check_attempts("<Key><key>" [=[printf '<%s>' Key; printf '<%s>' key]=])
check_attempts("<A>"
  [=[if true; then printf '<%s>' A; else printf '<%s>' A; fi]=])
check_attempts("<A>"
  [=[if false; then printf '<%s>' A; else printf '<%s>' A; fi]=])
check_attempts("<A>"
  [=[if true; then printf '<%s>' A; exit 0; fi; printf '<%s>' A]=])
check_attempts("<A><A>"
  [=[{ printf '<%s>' A; false; } || printf '<%s>' A]=])
