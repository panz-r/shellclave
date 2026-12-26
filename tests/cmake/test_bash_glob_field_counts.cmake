cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Only fixed Bash fixtures run, in a directory created for this test.
string(RANDOM LENGTH 16 ALPHABET abcdef0123456789 fixture_id)
set(fixture "${CMAKE_CURRENT_BINARY_DIR}/glob-field-count-${fixture_id}")
file(MAKE_DIRECTORY "${fixture}")

function(check_glob expected_status expected_output source)
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
            --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
            --unset=BASH_COMPAT --unset=BASH_XTRACEFD --unset=GLOBIGNORE
            "LC_ALL=C" "PATH="
            "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
            "set +f; shopt -u nullglob failglob dotglob nocaseglob; ${source}"
    WORKING_DIRECTORY "${fixture}"
    RESULT_VARIABLE reported ERROR_VARIABLE diagnostic
    OUTPUT_VARIABLE result TIMEOUT 5)
  if(NOT "${reported}" STREQUAL "${expected_status}" OR
     NOT "${result}" STREQUAL "${expected_output}")
    file(REMOVE_RECURSE "${fixture}")
    message(FATAL_ERROR
      "Glob fixture returned ${reported}, '${result}', expected "
      "${expected_status}, '${expected_output}': ${source}\n${diagnostic}")
  endif()
endfunction()

check_glob(0 "1:./*.fixture" [=[set -- ./*.fixture; printf '%s:%s' "$#" "$*"]=])
check_glob(0 "0:" [=[shopt -s nullglob; set -- ./*.fixture; printf '%s:%s' "$#" "$*"]=])
check_glob(1 "" [=[shopt -s failglob; set -- ./*.fixture; printf '%s:%s' "$#" "$*"]=])
check_glob(1 "" [=[shopt -s nullglob failglob; set -- ./*.fixture; printf '%s:%s' "$#" "$*"]=])
# Bash may really match a filename identical to the original pattern.
# Exact argv bytes alone cannot distinguish that result from fallback.
file(WRITE "${fixture}/*.fixture" "")
check_glob(0 "1:./*.fixture" [=[shopt -s failglob; set -- ./*.fixture; printf '%s:%s' "$#" "$*"]=])
file(REMOVE "${fixture}/*.fixture")
file(WRITE "${fixture}/a.fixture" "")
file(WRITE "${fixture}/b.fixture" "")
check_glob(0 "2:./a.fixture ./b.fixture" [=[set -- ./*.fixture; printf '%s:%s' "$#" "$*"]=])
# One brace-expanded source word can keep a fallback and a real match
# side by side. Repeating with a same-spelling filename gives the same
# argv, but failglob now succeeds, proving that both names really match.
check_glob(0 "2:./missing*.fixture ./absent*.fixture" [=[set -- ./{missing,absent}*.fixture; printf '%s:%s' "$#" "$*"]=])
check_glob(0 "2:./a.fixture ./missing*.fixture" [=[set -- ./{a,missing}*.fixture; printf '%s:%s' "$#" "$*"]=])
check_glob(1 "" [=[shopt -s failglob; set -- ./{a,missing}*.fixture; printf '%s:%s' "$#" "$*"]=])
file(WRITE "${fixture}/missing*.fixture" "")
check_glob(0 "2:./a.fixture ./missing*.fixture" [=[shopt -s failglob; set -- ./{a,missing}*.fixture; printf '%s:%s' "$#" "$*"]=])
file(REMOVE_RECURSE "${fixture}")
