cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Fixed, bounded fixtures. They observe descriptor binding and EOF under the
# same Bash pin; they do not execute parsed repository or user input.
function(check_stdin expected source)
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
      "stdin fixture returned ${reported}, output '${result}', expected '${expected}': ${source}\n${diagnostic}")
  endif()
endfunction()
check_stdin("pipe" [=[printf 'pipe
' | { IFS= read -r line; printf %s "$line"; }]=])
check_stdin("EOF" [=[printf 'ignored
' >/dev/null | { IFS= read -r line || printf EOF; }]=])
check_stdin("replacement" [=[printf 'pipe
' | { IFS= read -r line; printf %s "$line"; } <<<replacement]=])
check_stdin("copied" [=[{ IFS= read -r line; printf %s "$line"; } 3<<<copied 0<&3 3<&-]=])
check_stdin("closed" [=[{ IFS= read -r line || printf closed; } <<<replacement 0<&- 2>/dev/null]=])

# A document can be moved through auxiliary descriptors, and an explicit
# fd-0 replacement wins over pipe setup. Only fixed builtins are executed.
check_stdin("right" [=[{ IFS= read -r line; printf %s "$line"; } 3<<<left 4<<<right 0<&3 0<&4]=])
check_stdin("document" [=[printf 'pipe
' | { IFS= read -r line; printf %s "$line"; } 3<<<document 0<&3 3<&-]=])
check_stdin("EOF" [=[{ IFS= read -r line || printf EOF; } <<<replacement </dev/null]=])

# Reinstating a saved stdout pipe differs from keeping only the stderr
# route. These controls trace the fixed builtin descriptors.
check_stdin("restored" [=[printf 'restored
' 3>&1 >/dev/null 1>&3 3>&- | { IFS= read -r line; printf %s "$line"; }]=])
check_stdin("diagnostic" [=[{ printf 'diagnostic
' >&2; } 2>&1 >/dev/null | { IFS= read -r line; printf %s "$line"; }]=])


# Only the fixed reference Bash subprocess is invoked. Its descriptor
# observations confirm aliasing, independent rebinding, and closed input.
check_stdin("outer" [=[( ( "$BASH" -p -c 'IFS= read -r line; printf %s "$line"' ) ) <<<outer]=])
check_stdin("inner" [=[( "$BASH" -p -c 'IFS= read -r line; printf %s "$line"' <<<inner ) <<<outer]=])
check_stdin("child/parent" [=[{ ( "$BASH" -p -c 'IFS= read -r line; printf %s "$line"' ) <<<child
    IFS= read -r line
    printf '/%s' "$line"
  } <<<parent]=])
check_stdin("outer" [=[( ( "$BASH" -p -c 'IFS= read -r line <&3; printf %s "$line"' ) ) 3<<<outer]=])
check_stdin("inner" [=[( "$BASH" -p -c 'IFS= read -r line <&3; printf %s "$line"' 3<<<inner ) 3<<<outer]=])
check_stdin("moved/closed" [=[( "$BASH" -p -c 'IFS= read -r line <&9; printf %s "$line"; if ! { : <&8; } 2>/dev/null; then printf /closed; fi' ) 8<<<moved 9<&8-]=])
check_stdin("data/diagnostic" [=[{ ( "$BASH" -p -c 'printf data/; printf diagnostic >&2' ) 2>&1; } | { IFS= read -r line || :; printf %s "$line"; }]=])
check_stdin("data" [=[( "$BASH" -p -c 'printf data; printf diagnostic >&2' ) 2>/dev/null]=])
check_stdin("data/diagnostic" [=[( "$BASH" -p -c 'printf data/; printf diagnostic >&2' 2>/dev/null |& { IFS= read -r line || :; printf %s "$line"; } )]=])
check_stdin("pipe/aux" [=[( printf 'pipe
' | "$BASH" -p -c 'IFS= read -r line; IFS= read -r aux <&3; printf "%s/%s" "$line" "$aux"' ) 3<<<aux]=])
check_stdin("pipe/aux/closed" [=[( printf 'pipe
' | "$BASH" -p -c 'IFS= read -r line; IFS= read -r aux <&9; printf "%s/%s" "$line" "$aux"; if ! { : <&8; } 2>/dev/null; then printf /closed; fi' ) 8<<<aux 9<&8-]=])
check_stdin("pipe/brace" [=[{ printf 'pipe
' | "$BASH" -p -c 'IFS= read -r line; IFS= read -r aux <&5; printf "%s/%s" "$line" "$aux"'; } 5<<<brace]=])
check_stdin("pipe/local" [=[{ { printf 'pipe
' | "$BASH" -p -c 'IFS= read -r line; IFS= read -r aux <&5; printf "%s/%s" "$line" "$aux"' 5<<<local; }; } 5<<<outer]=])
check_stdin("first/second" [=[command -- "$BASH" -p -c '
  IFS= read -r first
  IFS= read -r second <&8
  printf "%s/%s" "$first" "$second"
' 8<<<first 0<&8- 8<<<second]=])
check_stdin("inherited" [=[{ builtin command -- "$BASH" -p -c '
  IFS= read -r line <&3
  printf %s "$line"
'; } 3<<<inherited]=])
check_stdin("closed" [=[command -- "$BASH" -p -c '
  IFS= read -r line || printf closed
' <<<ignored 0<&- 2>/dev/null]=])

# Only fixed reference-shell fixtures: an empty upstream still supplies a
# pipe, which can be replaced by literal input before the child is called.
check_stdin("EOF" [=[[[ a == a ]] | command -- "$BASH" -p -c '
  IFS= read -r line || printf EOF
']=])
check_stdin("literal/aux" [=[[[ a == a ]] | builtin command -- "$BASH" -p -c '
  IFS= read -r first
  IFS= read -r second <&8
  printf "%s/%s" "$first" "$second"
' <<<literal 8<<<aux]=])
check_stdin("closed" [=[[[ a == a ]] | command -- "$BASH" -p -c '
  IFS= read -r line || printf closed
' <<<ignored 0<&- 2>/dev/null]=])

# A producer and the reference child both run; this confirms stream
# binding only and does not prescribe a control order between them.
check_stdin("stream" [=[printf 'stream\n' | command -- "$BASH" -p -c '
  IFS= read -r line; printf %s "$line"
']=])
check_stdin("inline" [=[printf 'stream\n' | builtin command -- "$BASH" -p -c '
  IFS= read -r line; printf %s "$line"
' <<<inline]=])
