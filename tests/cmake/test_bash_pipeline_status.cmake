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

# A fixed builtin's raw result can disagree with the whole pipeline.
check_pipeline(+o 0 "false | [[ a == a ]]")
check_pipeline(-o 1 "false | [[ a == a ]]")
check_pipeline(+o 1 "true | [[ a != a ]]")
check_pipeline(+o 0 "! [[ a == a ]] | false")
check_pipeline(+o 0 "[[ a != a ]] | true")
check_pipeline(+o 1 "[[ a == a ]] | true | [[ b != b ]]")
check_pipeline(+o 0 ": |& (( 1 ))")
check_pipeline(+o 0 "if false | [[ a == a ]]; then true; else false; fi")

# The fixed builtin still runs after static wrappers; lookup-only commands
# are not evidence of a raw invocation. ENOTDIR exercises setup, not return.
check_pipeline(+o 1 "command -- true | [[ a != a ]]")
check_pipeline(+o 0 "builtin false | [[ a == a ]]")
check_pipeline(+o 0 "[[ a != a ]] | command -p true")
check_pipeline(+o 0 "! [[ a == a ]] | builtin false")
check_pipeline(+o 0 "[[ a == a ]] | builtin command -p command -- false | [[ z == z ]]")
check_pipeline(+o 0 [=[[[ a == a ]] | command -- true signed </dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | command -- true signed </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ command -- true signed </dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | command -- true signed </dev/null/missing; } 2>/dev/null]=])

# Literal documents share the wrapper's setup. A later binding cannot
# erase an earlier open failure, and only the tail controls default status.
check_pipeline(+o 0 [=[[[ a == a ]] | command -- true <<<literal]=])
check_pipeline(+o 1 [=[! [[ a == a ]] | builtin command -p true <<<literal]=])
check_pipeline(+o 0 [=[command -- false <<<literal | (( 1 ))]=])
check_pipeline(+o 0 [=[[[ a == a ]] | builtin true <<-'EOF'
	$literal
EOF
]=])
check_pipeline(+o 0 [=[[[ a == a ]] | command -p true 8<<<one 0<&8- 8<<<two]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | command -p true 8</dev/null/missing 8<<<later 0<&8; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | command -p true 8<<<first 8</dev/null/missing 0<&8; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ command -p true 8</dev/null/missing 8<<<later 0<&8 | [[ a == a ]]; } 2>/dev/null]=])

# A child Bash executable supplies a controllable opaque command result
# without relying on third-party programs or running a submitted script.
check_pipeline(+o 0 [=[[[ a == a ]] | "$BASH" -p -c 'exit 0']=])
check_pipeline(+o 1 [=[[[ a == a ]] | "$BASH" -p -c 'exit 1']=])
check_pipeline(+o 1 [=[! [[ a == a ]] | "$BASH" -p -c 'exit 0']=])
check_pipeline(+o 0 [=[! [[ a == a ]] | "$BASH" -p -c 'exit 1']=])
check_pipeline(+o 0 [=["$BASH" -p -c 'exit 1' | [[ a == a ]]]=])
check_pipeline(+o 1 [=["$BASH" -p -c 'exit 0' | [[ a != a ]]]=])

# The command wrapper preserves the external result and runs only after setup.
check_pipeline(+o 0 [=[[[ a == a ]] | command -- "$BASH" -p -c 'exit 0' <<<literal]=])
check_pipeline(+o 1 [=[[[ a == a ]] | command -p "$BASH" -p -c 'exit 1']=])
check_pipeline(+o 0 [=[builtin command -- "$BASH" -p -c 'exit 1' | [[ a == a ]]]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | command -- "$BASH" -p -c 'exit 0' 8</dev/null/missing 8<<<later 0<&8; } 2>/dev/null]=])
check_pipeline(+o 0 [=[[[ a == a ]] | command -- "$BASH" -p -c 'read -r word && [[ $word == one ]]' 8<<<one 0<&8- 8<<<two]=])

# ENOTDIR is deterministic here. Suppress only the expected setup diagnostic.
check_pipeline(+o 1 [=[{ [[ a == a ]] | "$BASH" -p -c 'exit 0' </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | "$BASH" -p -c 'exit 0' </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ "$BASH" -p -c 'exit 0' </dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])
check_pipeline(+o 0 [=[[[ a == a ]] | "$BASH" -p -c '[[ "$1" == "two words" && "$2" == "" ]]' child 'two words' '' </dev/null]=])

# A failed tail open is part of pipeline status, but never a builtin return.
check_pipeline(+o 1 [=[{ [[ a == a ]] | true </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | true </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ true </dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ true </dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])
check_pipeline(-o 0 [=[{ ! true </dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! true </dev/null/missing | [[ a == a ]]; } 2>/dev/null; [[ $? == 1 ]]]=])
check_pipeline(+o 0 [=[[[ a == a ]] | true </dev/null]=])

# A passive tail open can fail before its test. Upstream setup is
# independent of the last predicate with pipefail off.
check_pipeline(+o 1 [=[{ [[ a == a ]] | [[ b == b ]] </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | [[ b == b ]] </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ [[ a == a ]] </dev/null/missing | (( 1 )); } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ [[ a == a ]] </dev/null/missing | (( 1 )); } 2>/dev/null]=])
check_pipeline(+o 0 [=[[[ a == a ]] | (( 1 )) </dev/null]=])

# A redirect-only stage returns setup status, with no executable command.
check_pipeline(+o 0 [=[[[ a == a ]] | >/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | >/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | >/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ >/dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ >/dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])

# Literal arguments (including option-like words) do not change these raw returns.
check_pipeline(+o 0 [=[[[ a != a ]] | true --help 'two words' '']=])
check_pipeline(+o 1 [=[[[ a == a ]] | false --help '[set]*']=])
check_pipeline(+o 0 [=[! [[ a == a ]] | false --help '[set]*']=])
check_pipeline(+o 0 [=[false --help |& (( 1 ))]=])
check_pipeline(-o 1 [=[false --help |& (( 1 ))]=])
check_pipeline(+o 0 [=[(( 0 )) | : 'row value' ""]=])

# The same argv returns normally only when the stage's setup completes.
check_pipeline(+o 0 [=[[[ a != a ]] | true --tag 'two words' </dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true --tag 'two words' </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | true --tag 'two words' </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ true --tag 'two words' </dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ true --tag 'two words' </dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])

# Both combined output spellings perform setup even without a command.
check_pipeline(+o 0 [=[[[ a == a ]] | &>/dev/null]=])
check_pipeline(+o 0 [=[[[ a == a ]] | &>>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | &>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | &>>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ &>>/dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ &>>/dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])

# The result of a command or predicate follows combined setup when the open succeeds.
check_pipeline(+o 0 [=[[[ a != a ]] | true row &>/dev/null]=])
check_pipeline(+o 1 [=[[[ a == a ]] | false row &>>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true row &>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ true row &>>/dev/null/missing | (( 1 )); } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | (( 1 )) &>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | (( 1 )) &>/dev/null/missing; } 2>/dev/null]=])

# Read-write setup can determine the tail status, but not an unrelated tail.
check_pipeline(+o 0 [=[[[ a == a ]] | 1<>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | 1<>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | 2<>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ 0<>/dev/null/missing | (( 1 )); } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ 1<>/dev/null/missing | (( 1 )); } 2>/dev/null]=])
# A commandless fd-0 open can run in another child. Its failure is not
# reported as the pipeline member’s result, even with pipefail enabled.
check_pipeline(-o 0 [=[{ 0<>/dev/null/missing | (( 1 )); } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ [[ a == a ]] | <>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ [[ a == a ]] | </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true row 2<>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 1 [=[[[ a == a ]] | false row 1<>/dev/null]=])

# An open without any subsequent write neither appends nor truncates.
# Use a private, harness-created relative filename with no shell metacharacters.
string(RANDOM LENGTH 24 ALPHABET "0123456789abcdef" rw_nonce)
set(rw_path "shellclave-rw-${rw_nonce}.txt")
file(WRITE "${rw_path}" "original contents")
check_pipeline(+o 0 "[[ a == a ]] | : <>${rw_path}")
file(READ "${rw_path}" contents)
file(REMOVE "${rw_path}")
if(NOT contents STREQUAL "original contents")
  message(FATAL_ERROR "Read-write setup changed an existing fixture without writing")
endif()
# A missing pathname is created, even when the stage has no invocation.
check_pipeline(+o 0 "[[ a == a ]] | 1<>${rw_path}")
if(NOT EXISTS "${rw_path}")
  message(FATAL_ERROR "The read-write setup did not create its fixture")
endif()
file(SIZE "${rw_path}" new_size)
file(REMOVE "${rw_path}")
if(NOT new_size EQUAL 0)
  message(FATAL_ERROR "A commandless read-write open wrote to its fixture")
endif()

# Open flags and descriptor number are independent for standard descriptors.
check_pipeline(+o 0 [=[[[ a == a ]] | true row 0>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true row 0>>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true row 2</dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | true row 2</dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ true row 0>/dev/null/missing | (( 1 )); } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ true row 0>/dev/null/missing | (( 1 )); } 2>/dev/null]=])

# A commandless fd-0 redirect can detach even when the open is for writing;
# an input redirect on fd 1 or 2 does not take that fd-0 path.
check_pipeline(+o 0 [=[{ [[ a == a ]] | 0>/dev/null/missing; } 2>/dev/null]=])
check_pipeline(-o 0 [=[{ 0>>/dev/null/missing | (( 1 )); } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | 1</dev/null/missing; } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ 2</dev/null/missing | (( 1 )); } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ 2</dev/null/missing | (( 1 )); } 2>/dev/null]=])

# Open-and-copy setup takes place before either the return or the predicate.
check_pipeline(+o 0 [=[[[ a == a ]] | true row >/dev/null 2>&1]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true row >/dev/null/missing 2>&1; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | true row >/dev/null/missing 2>&1; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ >/dev/null/missing 2>&1 | (( 1 )); } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ >/dev/null/missing 2>&1 | (( 1 )); } 2>/dev/null]=])

# Use only harness-owned names. A second open of the same path does not
# share the first file description's offset, but a copy does.
string(RANDOM LENGTH 24 ALPHABET "0123456789abcdef" copy_nonce)
set(copy_path "shellclave-copy-${copy_nonce}.txt")
check_pipeline(+o 0 "{ printf AB; printf Z >&2; } &>${copy_path}")
file(READ "${copy_path}" combined)
check_pipeline(+o 0 "{ printf AB; printf Z >&2; } >${copy_path} 2>&1")
file(READ "${copy_path}" copied)
check_pipeline(+o 0 "{ printf AB; printf Z >&2; } >${copy_path} 2>${copy_path}")
file(READ "${copy_path}" separate)
file(REMOVE "${copy_path}")
if(NOT combined STREQUAL "ABZ" OR NOT copied STREQUAL "ABZ" OR
   NOT separate STREQUAL "ZB")
  message(FATAL_ERROR "Combined, copied, and separate opens did not retain their distinct bindings")
endif()

# A local input copy is part of setup, not the raw builtin return.
check_pipeline(+o 0 [=[[[ a == a ]] | true row 2</dev/null 0<&2]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true row 2</dev/null/missing 0<&2; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | true row 2</dev/null/missing 0<&2; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ true row 2</dev/null/missing 0<&2 | (( 1 )); } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ true row 2</dev/null/missing 0<&2 | (( 1 )); } 2>/dev/null]=])

# The commandless fd-zero restriction applies to copies as well as opens.
check_pipeline(+o 0 [=[{ [[ a == a ]] | 2</dev/null/missing 0<&2; } 2>/dev/null]=])
check_pipeline(-o 0 [=[{ 2</dev/null/missing 0<&2 | (( 1 )); } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | 2</dev/null/missing 1<&2; } 2>/dev/null]=])

# Two descriptors copied from one input advance the same file description.
string(RANDOM LENGTH 24 ALPHABET "0123456789abcdef" copy_read_nonce)
set(copy_read_path "shellclave-copy-read-${copy_read_nonce}.txt")
file(WRITE "${copy_read_path}" "first\nsecond\n")
check_pipeline(+o 0
  "[[ a == a ]] | { read -r first; read -r second <&1; [[ \"\$first\" == first && \"\$second\" == second ]]; } 2<${copy_read_path} 1<&2 0<&1")
file(REMOVE "${copy_read_path}")

# A local close does not undo a successful pathname open or its status.
check_pipeline(+o 0 [=[[[ a == a ]] | true row >/dev/null 1>&-]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true row >/dev/null/missing 1>&-; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | true row >/dev/null/missing 1>&-; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ >/dev/null/missing 1>&- | (( 1 )); } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ >/dev/null/missing 1>&- | (( 1 )); } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ [[ a == a ]] | </dev/null/missing 0<&-; } 2>/dev/null]=])

# Closing one descriptor leaves another alias readable; the path remains open.
string(RANDOM LENGTH 24 ALPHABET "0123456789abcdef" copy_close_nonce)
set(copy_close_path "shellclave-copy-close-${copy_close_nonce}.txt")
file(WRITE "${copy_close_path}" "retained\n")
check_pipeline(+o 0
  "[[ a == a ]] | { read -r line; [[ \"\$line\" == retained ]]; } 2<${copy_close_path} 0<&2 2<&-")
file(REMOVE "${copy_close_path}")

# A move happens during setup, before the selected invocation can return.
check_pipeline(+o 0 [=[[[ a == a ]] | true row 2</dev/null 0<&2-]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true row 2</dev/null/missing 0<&2-; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | true row 2</dev/null/missing 0<&2-; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ > /dev/null/missing 2>&1- | (( 1 )); } 2>/dev/null]=])
check_pipeline(-o 1 [=[{ > /dev/null/missing 2>&1- | (( 1 )); } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | 2</dev/null/missing 1<&2-; } 2>/dev/null]=])
# Commandless move spelling has its own Bash fork behavior. Do not infer
# its status from this bounded certificate when destination fd 0 is used.

# Private reference fixture: read from the destination and prove the source
# descriptor no longer accepts a read without disturbing the live alias.
string(RANDOM LENGTH 24 ALPHABET "0123456789abcdef" move_nonce)
set(move_path "shellclave-local-move-${move_nonce}.txt")
file(WRITE "${move_path}" "retained\nstill-here\n")
check_pipeline(+o 0
  "[[ a == a ]] | { read -r line && [[ \"\$line\" == retained ]] && ! { read -r other <&2; } 2>/dev/null; } 2<${move_path} 0<&2-")
file(REMOVE "${move_path}")

# Outside a pipeline, a simple command inverts failed setup but a
# compound predicate does not invert failure that occurs before its body.
check_pipeline(+o 0 [=[{ ! true >/dev/null/missing 2>&1; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ ! [[ -z ready ]] >/dev/null/missing 2>&1; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ ! (( 0 )) 2</dev/null/missing 0<&2-; } 2>/dev/null]=])
check_pipeline(+o 0 [=[! (( 0 )) 2</dev/null 0<&2-]=])

check_pipeline(+o 0 [=[if true 2</dev/null 0<&2-; then true; else false; fi]=])
check_pipeline(+o 1 [=[{ if true 2</dev/null/missing 0<&2-; then true; else false; fi; } 2>/dev/null]=])
check_pipeline(+o 0 [=[case build in build) true >/dev/null 1>&- && true;; esac]=])
check_pipeline(+o 1 [=[{ case build in build) true >/dev/null/missing 1>&- && true;; esac; } 2>/dev/null]=])

# Group setup failure is outside the body status, even with outer negation.
check_pipeline(+o 0 [=[! { false; } >/dev/null 2>&1]=])
check_pipeline(+o 1 [=[{ ! { false; } >/dev/null/missing 2>&1; } 2>/dev/null]=])
check_pipeline(+o 0 [=[! case build in build) false;; esac >/dev/null 1>&-]=])
check_pipeline(+o 1 [=[{ ! case build in build) false;; esac >/dev/null/missing 1>&-; } 2>/dev/null]=])

check_pipeline(+o 0 [=[if true; then true; else false; fi 2</dev/null 0<&2-]=])
check_pipeline(+o 1 [=[{ if true; then true; else false; fi 2</dev/null/missing 0<&2-; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ { false; } >/dev/null/missing 1>&- || true; } 2>/dev/null]=])

# The body inherits a moved input from group setup and the original source
# descriptor is already closed, although another input line is available.
string(RANDOM LENGTH 24 ALPHABET "0123456789abcdef" group_move_nonce)
set(group_move_path "shellclave-group-move-${group_move_nonce}.txt")
file(WRITE "${group_move_path}" "retained\nstill-here\n")
check_pipeline(+o 0
  "{ read -r line && [[ \"\$line\" == retained ]] && ! { read -r other <&2; } 2>/dev/null; } 2<${group_move_path} 0<&2-")
file(REMOVE "${group_move_path}")

# Auxiliary descriptor setup failure remains distinct from body negation.
check_pipeline(+o 0 [=[! [[ -z ready ]] 9</dev/null 8<&9-]=])
check_pipeline(+o 1 [=[{ ! [[ -z ready ]] 9</dev/null/missing 8<&9-; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! true 9</dev/null/missing 8<&9-; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ ! { false; } 9</dev/null/missing 8<&9-; } 2>/dev/null]=])

# Read from the retained copy and then the original before closure.
string(RANDOM LENGTH 24 ALPHABET "0123456789abcdef" aux_nonce)
set(aux_path "shellclave-aux-copy-${aux_nonce}.txt")
file(WRITE "${aux_path}" "first\nsecond\n")
check_pipeline(+o 0
  "{ read -r a <&8 && read -r b <&9 && [[ \"\$a\" == first && \"\$b\" == second ]]; } 9<${aux_path} 8<&9")
file(REMOVE "${aux_path}")

# Moving twice leaves a readable destination and a closed source.
string(RANDOM LENGTH 24 ALPHABET "0123456789abcdef" aux_move_nonce)
set(aux_move_path "shellclave-aux-move-${aux_move_nonce}.txt")
file(WRITE "${aux_move_path}" "first\nstill-available\n")
check_pipeline(+o 0
  "{ read -r a && [[ \"\$a\" == first ]] && ! { read -r b <&8; } 2>/dev/null; } 9<${aux_move_path} 8<&9- 0<&8-")
file(REMOVE "${aux_move_path}")

# A here string overrides the pipeline input and supplies one literal line.
check_pipeline(+o 0 [=[false | { read -r line && [[ "$line" == "one two" ]]; } <<<"one two"]=])
check_pipeline(+o 0 [=[read -r line 8<<<literal <&8 && [[ "$line" == literal ]] ]=])
check_pipeline(+o 0 [=[read -r line <<<'' && [[ -z "$line" ]] ]=])
check_pipeline(+o 0 [=[read -r line <<<a* && [[ "$line" == "a*" ]] ]=])

# Quoting the delimiter preserves dollar signs; <<- strips leading tabs.
check_pipeline(+o 0 [=[read -r line <<-'EOF'
	$literal
	EOF
[[ "$line" == '$literal' ]] ]=])
check_pipeline(+o 0 [=[if true <<<literal; then true; else false; fi]=])

# A rejected compound pipeline still has Bash's ordinary tail status.
check_pipeline(+o 0 [=[{ false; false; } | true]=])
check_pipeline(-o 1 [=[{ false; false; } | true]=])
check_pipeline(+o 1 [=[{ true; true; } | false]=])

# Compound here-string input is installed before the condition or body.
check_pipeline(+o 0 [=[{ read -r line && [[ "$line" == "one two" ]]; } <<<"one two"]=])
check_pipeline(+o 0 [=[if read -r line; then [[ "$line" == condition ]]; else false; fi <<<condition]=])
check_pipeline(+o 0 [=[case build in build) read -r line && [[ "$line" == build ]];; esac <<<build]=])
check_pipeline(+o 0 [=[! { false; } <<<literal]=])

# The literal group body and tab stripping use the same Bash document.
check_pipeline(+o 0 [=[{ read -r line && [[ "$line" == '$literal' ]]; } <<-'EOF'
	$literal
	EOF
]=])
check_pipeline(+o 0 [=[case build in build) read -r line && [[ "$line" == build ]];; esac <<'EOF'
build
EOF
]=])
check_pipeline(+o 0 [=[case skipped in build) false;; esac <<'EOF'
EOF
]=])

# Independent descriptors keep the same routing in either source order.
check_pipeline(+o 0 [=[{ read -r line && [[ "$line" == literal ]]; } <<<literal >/dev/null]=])
check_pipeline(+o 0 [=[{ read -r line && [[ "$line" == literal ]]; } >/dev/null <<<literal]=])
check_pipeline(+o 1 [=[{ ! { false; } <<<literal >/dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ ! { false; } >/dev/null/missing <<<literal; } 2>/dev/null]=])

# A failing later setup does not undo an earlier output open.
string(RANDOM LENGTH 24 ALPHABET "0123456789abcdef" mixed_nonce)
set(mixed_path "shellclave-mixed-${mixed_nonce}.txt")
check_pipeline(+o 1 "{ { false; } >${mixed_path} <<<literal 9</dev/null/missing; } 2>/dev/null")
if(NOT EXISTS "${mixed_path}")
  message(FATAL_ERROR "Earlier output open was not retained")
endif()
file(REMOVE "${mixed_path}")
check_pipeline(+o 1 "{ { false; } <<<literal 9</dev/null/missing >${mixed_path}; } 2>/dev/null")
if(EXISTS "${mixed_path}")
  file(REMOVE "${mixed_path}")
  message(FATAL_ERROR "Later output open ran after setup failure")
endif()

# Independent literal inputs stay bound to the selected numbered slots.
check_pipeline(+o 0 [=[{ read -r a && read -r b <&9 && [[ "$a" == stdin && "$b" == aux ]]; } <<<stdin 9<<<aux]=])
check_pipeline(+o 0 [=[{ read -r a && read -r b <&9 && [[ "$a" == stdin && "$b" == aux ]]; } 9<<<aux <<<stdin]=])
check_pipeline(+o 0 [=[if read -r a && read -r b <&9; then [[ "$a" == stdin && "$b" == aux ]]; else false; fi 9<<<aux <<<stdin]=])

# Quoted documents and here-strings share the same setup, not their data.
check_pipeline(+o 0 [=[{ read -r a && read -r b <&9 && [[ "$a" == '$literal' && "$b" == aux ]]; } <<-'EOF' 9<<<aux
	$literal
	EOF
]=])
check_pipeline(+o 0 [=[! case build in build) false;; esac <<'ONE' 9<<'TWO'
first
ONE
second
TWO
]=])
check_pipeline(+o 1 [=[{ ! { false; } <<<stdin 9<<<aux 8</dev/null/missing; } 2>/dev/null]=])

# A copy and a move draw from the previously established literal input.
check_pipeline(+o 0 [=[read -r value 8<<<word 0<&8 8<&- && [[ "$value" == word ]]]=])
check_pipeline(+o 0 [=[read -r value 8<<<word 9<&8- 0<&9 9<&- && [[ "$value" == word ]]]=])
check_pipeline(+o 0 [=[read -r value 8<<'EOF' 0<&8- && [[ "$value" == '$literal' ]]
$literal
EOF
]=])

# Setup failure, command negation and compound-predicate negation differ.
check_pipeline(+o 0 [=[{ ! true 8<<<word 0<&8 9</dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ ! [[ -z word ]] 8<<<word 0<&8- 9</dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[[[ a == a ]] | read -r value 8<<<word 0<&8-]=])
check_pipeline(+o 1 [=[! [[ a == a ]] | read -r value 8<<<word 0<&8-]=])

# Compound setup moves or copies the existing literal input before entry.
check_pipeline(+o 0 [=[{ read -r value && [[ "$value" == word ]]; } 8<<<word 0<&8 8<&-]=])
check_pipeline(+o 0 [=[if read -r value; then [[ "$value" == word ]]; else false; fi 8<<<word 0<&8-]=])
check_pipeline(+o 0 [=[case a in a) read -r value && [[ "$value" == '$literal' ]];; esac 8<<'EOF' 0<&8-
$literal
EOF
]=])

# Failure of the setup skips the compound, including negated bodies.
check_pipeline(+o 1 [=[{ ! { false; } 8<<<word 0<&8- 9</dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[! { false; } 8<<<word 0<&8-]=])
check_pipeline(+o 0 [=[{ { read -r inner && [[ "$inner" == inner ]]; } 8<<<inner 0<&8- && read -r outer && [[ "$outer" == outer ]]; } <<<outer]=])

# Independent literal inputs may follow a completed transfer in source order.
check_pipeline(+o 0 [=[read -r value 8<<<side 7<&8- <<<main && [[ "$value" == main ]]]=])
check_pipeline(+o 0 [=[{ read -r a && read -r b <&7 && [[ "$a" == one && "$b" == two ]]; } 8<<<one 0<&8- 9<<<two 7<&9-]=])
check_pipeline(+o 0 [=[{ read -r a && read -r b <&7 && [[ "$a" == one && "$b" == '$two' ]]; } 8<<<one 0<&8- 9<<'EOF' 7<&9-
$two
EOF
]=])

# An interleaved file failure stops setup and does not invert a compound.
check_pipeline(+o 1 [=[{ ! { false; } 8<<<one 0<&8 9</dev/null/missing 7<<<late; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! true 8<<<one 0<&8 9</dev/null/missing 7<<<late; } 2>/dev/null]=])
check_pipeline(+o 0 [=[[[ a == a ]] | read -r value 8<<<side 7<&8- <<<main]=])

# Reopening a released slot does not redirect an existing alias.
check_pipeline(+o 0 [=[read -r a 8<<<old 0<&8- 8<<<new && [[ "$a" == old ]]]=])
check_pipeline(+o 0 [=[{ read -r a && read -r b <&8 && [[ "$a" == old && "$b" == new ]]; } 8<<<old 0<&8 8<&- 8<<<new]=])
check_pipeline(+o 0 [=[{ read -r a && read -r b <&8 && [[ "$a" == old && "$b" == '$new' ]]; } 8<<<old 0<&8- 8<<'EOF'
$new
EOF
]=])

# Reopening a released slot can fail before the simple or compound body.
check_pipeline(+o 0 [=[{ ! true 8<<<old 0<&8- 8</dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ ! { false; } 8<<<old 0<&8- 8</dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[[[ a == a ]] | read -r value 8<<<old 0<&8- 8<<<new]=])

# A status observation can have the same continuation for either outcome.
# Keep these controls separate from the shell command's final status.
check_pipeline(+o 0 [=[[[ a == a ]] | [[ b != b ]]; [[ "$?" == 1 ]]]=])
check_pipeline(+o 0 [=[! [[ a == a ]] | [[ b != b ]]; [[ "$?" == 0 ]]]=])
check_pipeline(+o 0 [=[! [[ a != a ]]; [[ "$?" == 0 ]]]=])
check_pipeline(+o 0 [=[! (( 1 )); [[ "$?" == 1 ]]]=])
check_pipeline(+o 0 [=[if [[ a == a ]] | [[ b != b ]]; then false; else [[ "$?" == 1 ]]; fi]=])
check_pipeline(+o 0 [=[if ! [[ a == a ]] | [[ b != b ]]; then [[ "$?" == 0 ]]; else false; fi]=])

# Status at pipeline completion is independent of later recovery or
# replacement of its stdout byte route.
check_pipeline(+o 0 [=[false >/dev/null | [[ a == a ]]]=])
check_pipeline(+o 1 [=[false >/dev/null |& [[ a != a ]]]=])
check_pipeline(+o 0 [=[false | [[ a != a ]] || [[ "$?" == 1 ]]]=])
check_pipeline(+o 0 [=[! false | [[ a != a ]]; [[ "$?" == 0 ]]]=])

# A failed open skips the body; only the aggregate outcome is observed.
check_pipeline(+o 0 [=[{ true </dev/null/missing | [[ a == a ]]; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ [[ a == a ]] | true </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 0 [=[{ ! [[ a == a ]] | true </dev/null/missing; } 2>/dev/null]=])
check_pipeline(+o 1 [=[{ true </dev/null/missing | [[ a != a ]]; } 2>/dev/null]=])

# Same failing member, varying the aggregate outcome by the tail and !.
check_pipeline(+o 0 [=[false | [[ -e /dev/null ]]]=])
check_pipeline(+o 1 [=[false | [[ -e /dev/null/missing ]]]=])
check_pipeline(+o 1 [=[! false | [[ -e /dev/null ]]]=])
check_pipeline(+o 0 [=[! false | [[ -e /dev/null/missing ]]]=])
