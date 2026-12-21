cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Execute only fixed local predicates and shell builtins. The option-on
# reference cases are not a claim that the current CFG admits that setting.
function(check_pipeline option expected source)
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
            --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
            --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
            "${SHELLCLAVE_BASH}" --noprofile --norc -p "${option}" pipefail -c
            "readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL; ${source}"
    RESULT_VARIABLE reported ERROR_VARIABLE diagnostic TIMEOUT 5)
  if(NOT "${reported}" STREQUAL "${expected}" OR NOT "${diagnostic}" STREQUAL "")
    message(FATAL_ERROR
      "Pipeline fixture (${option} pipefail) returned ${reported}, expected ${expected}: ${source}\n${diagnostic}")
  endif()
endfunction()

check_pipeline(+o 0 "[[ a != a ]] | [[ b == b ]]")
check_pipeline(-o 1 "[[ a != a ]] | [[ b == b ]]")
check_pipeline(+o 1 "! [[ a != a ]] | [[ b == b ]]")
check_pipeline(-o 0 "! [[ a != a ]] | [[ b == b ]]")
check_pipeline(+o 1 "(( 1 )) | (( 0 ))")
check_pipeline(-o 1 "(( 1 )) | (( 0 ))")
check_pipeline(+o 0 "[[ a != a ]] | [[ b != b ]] | [[ c == c ]]")
check_pipeline(-o 1 "[[ a != a ]] | [[ b != b ]] | [[ c == c ]]")
check_pipeline(+o 0
  "if [[ a == a ]] | [[ b != b ]]; then false; else true; fi")
check_pipeline(+o 0 "case a in a) [[ a == a ]] | [[ b != b ]] || true;; esac")
