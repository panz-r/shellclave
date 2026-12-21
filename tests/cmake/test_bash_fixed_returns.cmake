cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

string(RANDOM LENGTH 16 directory_suffix)
set(fixture "${CMAKE_CURRENT_BINARY_DIR}/fixed-returns-${directory_suffix}")
file(MAKE_DIRECTORY "${fixture}")
file(WRITE "${fixture}/present" "")

# Each source is a fixed fixture of the documented clean executor; no
# executable search, environment-supplied script or submitted source runs here.
function(check_return expected diagnostic_required source)
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
            --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
            --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
            "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
            "readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL; ${source}"
    WORKING_DIRECTORY "${fixture}" RESULT_VARIABLE actual
    OUTPUT_QUIET ERROR_VARIABLE diagnostic TIMEOUT 5)
  if(NOT "${actual}" STREQUAL "${expected}")
    message(FATAL_ERROR "Expected ${expected}, got ${actual}: ${source}\n${diagnostic}")
  endif()
  if((diagnostic_required AND "${diagnostic}" STREQUAL "") OR
     (NOT diagnostic_required AND NOT "${diagnostic}" STREQUAL ""))
    message(FATAL_ERROR "Unexpected diagnostic state: ${source}\n${diagnostic}")
  endif()
endfunction()

check_return(0 FALSE "true --help")
check_return(1 FALSE "false --help")
check_return(0 FALSE ": -n ordinary text")
check_return(0 FALSE "builtin command -p true")
check_return(1 FALSE "command builtin false")
check_return(0 FALSE "command -v false")
check_return(0 FALSE "! ! true")
check_return(1 FALSE "! builtin true")
check_return(0 FALSE "builtin false && false || true")
check_return(1 FALSE "command true || true && false")
check_return(0 FALSE "true <present")
check_return(1 TRUE "true <missing")
check_return(0 TRUE "! true <missing")
check_return(1 TRUE "! { true; } <missing")
file(REMOVE_RECURSE "${fixture}")
