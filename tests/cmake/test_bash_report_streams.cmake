cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Execute only the constant builtin fixtures below. Distinct marker bytes
# identify each producer descriptor without assuming process scheduling.
function(check_streams expected source)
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
      "Report fixture returned ${reported}, '${result}', expected '${expected}': ${source}\n${diagnostic}")
  endif()
endfunction()

check_streams("data" [=[{ printf 'data\n'; printf 'diagnostic\n' >&2; } 2>/dev/null | { while IFS= read -r line; do printf %s "$line"; done; }]=])
check_streams("datadiagnostic" [=[{ printf 'data\n'; printf 'diagnostic\n' >&2; } 2>/dev/null |& { while IFS= read -r line; do printf %s "$line"; done; }]=])
check_streams("diagnostic" [=[{ printf 'data\n'; printf 'diagnostic\n' >&2; } 2>&1 >/dev/null | { while IFS= read -r line; do printf %s "$line"; done; }]=])
check_streams("" [=[{ printf 'data\n'; printf 'diagnostic\n' >&2; } >/dev/null 2>&1 | { while IFS= read -r line; do printf %s "$line"; done; }]=])
check_streams("replacement" [=[{ printf 'data\n'; printf 'diagnostic\n' >&2; } |& { while IFS= read -r line; do printf %s "$line"; done; } <<<replacement]=])
