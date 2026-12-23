cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Fixed builtin fixtures check logical field boundaries, never command
# options or application behavior. No analyzed script is executed.
function(check_fields expected source)
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
            --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
            --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
            "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
            "readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL; ${source}"
    RESULT_VARIABLE reported ERROR_VARIABLE diagnostic
    OUTPUT_VARIABLE result TIMEOUT 5)
  if(NOT "${reported}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "" OR
     NOT "${result}" STREQUAL "${expected}")
    message(FATAL_ERROR
      "Field fixture returned ${reported}, '${result}', expected '${expected}': ${source}\n${diagnostic}")
  endif()
endfunction()

check_fields("<--><-data><tail>" [=[fields='-- -data'; printf '<%s>' $fields tail]=])
check_fields("<-- -data><tail>" [=[fields='-- -data'; printf '<%s>' "$fields" tail]=])
check_fields("<--><-data><tail>" [=[fields=; printf '<%s>' -- $fields -data tail]=])
check_fields("<--><><-data><tail>" [=[fields=; printf '<%s>' -- "$fields" -data tail]=])

# A tail starts in argv, not at a lexical index. Verify that a split
# word crosses that boundary and that a later empty unquoted word vanishes.
check_fields("<right><last>" [=[
  pair='left right'; erase=; set -- -- $pair $erase last
  shift 2; printf '<%s>' "$@"
]=])
check_fields("<literal><pre:fixture><>" [=[
  label=fixture; erase=; set -- -- "$erase" literal "pre:${label}" ""
  shift 2; printf '<%s>' "$@"
]=])
