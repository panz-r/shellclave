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

file(MAKE_DIRECTORY "${fixture}/search/workspace")
file(MAKE_DIRECTORY "${fixture}/search/.hidden")
# Privileged mode suppresses CDPATH. Check both raw outcomes and exercise
# a non-privileged lookup separately with the same clean test environment.
check_return(1 TRUE [==[CDPATH=search cd workspace]==])
check_return(0 FALSE [==[set +p; CDPATH=search cd workspace && [[ "$PWD" == */search/workspace ]]]==])
check_return(0 FALSE [==[set +p; CDPATH=search builtin cd .hidden && [[ "$PWD" == */search/.hidden ]]]==])
check_return(1 TRUE [==[CDPATH=search cd absent-directory]==])
file(MAKE_DIRECTORY "${fixture}/workspace")
check_return(0 FALSE [==[set +p; export CDPATH=search; CDPATH= cd workspace && [[ "$PWD" == "$OLDPWD/workspace" ]]]==])
check_return(0 FALSE [==[set +p; export CDPATH=search; CDPATH=search CDPATH='' command -- cd workspace && [[ "$PWD" == "$OLDPWD/workspace" ]]]==])

check_return(0 FALSE [==[cd / && builtin cd -Pe ./../. && [[ "$PWD" == / ]]]==])
check_return(0 FALSE [==[cd -P . && [[ -d "$PWD" ]]]==])

check_return(0 FALSE [==[HOME="$PWD/workspace" cd && [[ "$PWD" == "$OLDPWD/workspace" ]]]==])
check_return(0 FALSE [==[OLDPWD="$PWD/workspace" builtin cd -- - && [[ "$PWD" == */workspace ]]]==])
check_return(1 TRUE [==[unset HOME; cd]==])
check_return(1 TRUE [==[unset OLDPWD; cd -]==])

check_return(0 FALSE [==[shopt -s histverify histreedit; shopt -q histverify histreedit]==])
check_return(1 FALSE [==[shopt -s histverify; shopt -u histverify; shopt -q histverify]==])
check_return(1 TRUE [==[shopt -u histverify; shopt -s missing_flag histverify; rc=$?; shopt -q histverify && exit "$rc"; exit 91]==])

check_return(1 FALSE [==[shopt -u histverify; shopt -s histverify | [[ a == a ]]; shopt -q histverify]==])
check_return(0 FALSE [==[shopt -s histverify; [[ a == a ]] | shopt -u histverify; shopt -q histverify]==])

check_return(1 FALSE [==[test ready '<' ready]==])
check_return(1 FALSE [==[[ 'work tree' '>' 'work tree' ]]==])
check_return(0 FALSE [==[test B '<' a]==])
check_return(1 FALSE [==[test a '<' B]==])
check_return(1 FALSE [==[test same \< same]==])
check_return(1 FALSE [==[test '(' x '<' x ')']==])
check_return(0 FALSE [==[test ! x '>' x]==])
check_return(1 FALSE [==[[ a '>' B -a -z nonempty ]]==])
check_return(0 FALSE [==[test a '<' B -o -n fallback]==])
check_return(1 TRUE [==[command -- test x '>' x <missing]==])
check_return(0 FALSE [==[test ready '<' ready | [[ x == x ]]]==])
check_return(1 FALSE [==[[[ x == x ]] | [ a '<' B ]]==])
check_return(0 FALSE [==[! [[ x == x ]] | [ a '<' B ]]==])
check_return(0 FALSE [==[test -v 0]==])
check_return(0 FALSE [==[command -- test -v +0]==])
check_return(0 FALSE [==[builtin [ -v -0 ]]==])
check_return(0 FALSE [==[test -v ' 0 ']==])
check_return(1 FALSE [==[test -v -9223372036854775808]==])
check_return(1 FALSE [==[set --; test -v 1]==])
check_return(0 FALSE [==[set -- ''; test -v 1]==])
check_return(1 FALSE [==[set -- ''; test -v 2]==])
check_return(0 FALSE [==[test -v -1 | [[ x == x ]]]==])
check_return(1 FALSE [==[set -- x; ! [[ x == x ]] | builtin [ -v 1 ]]==])
check_return(0 FALSE [==[set --; ! [[ x == x ]] | builtin [ -v 1 ]]==])
check_return(0 FALSE [==[name=''; test -v name]==])
check_return(1 FALSE [==[unset -v name; test -v name]==])
check_return(1 FALSE [==[test -v 9223372036854775808]==])
check_return(1 FALSE [==[[[ -e present && -f artifact ]]]==])
check_return(0 FALSE [==[: >artifact; [[ -e present && -f artifact ]]]==])
check_return(0 FALSE [==[[[ present -ef present || -e absent ]]]==])
check_return(1 TRUE [==[! [[ -e absent || -f absent ]] <missing]==])
check_return(0 FALSE [==[[[ ! (-e present && -e absent) ]]]==])
check_return(0 FALSE [==[[[ (-n yes || -e "$path") && -e present ]]]==])
check_return(0 FALSE [==[unset -v target; declare -n ref=target; [[ -R ref && -e present ]]]==])
check_return(1 FALSE [==[ref=target; [[ -R ref && -e present ]]]==])
check_return(0 FALSE [==[declare -n ref=absent; [[ -R ref && ! -v ref ]]]==])
check_return(0 FALSE [==[false | [[ -e present && -f present ]]]==])
check_return(1 FALSE [==[false | [[ -e present && -f absent ]]]==])
check_return(1 FALSE [==[! false | [[ -e present && -f present ]]]==])
check_return(0 FALSE [==[! false | [[ -e present && -f absent ]]]==])
check_return(0 TRUE [==[[[ -e present && -f present ]] <missing | [[ x == x ]]]==])
check_return(1 TRUE [==[[[ x == x ]] | [[ -e present && -f present ]] <missing]==])
check_return(0 FALSE [==[( [[ -n x ]] )]==])
check_return(1 FALSE [==[! ( [[ -n x ]] )]==])
check_return(0 FALSE [==[( [[ -z x ]] || [[ -n y ]] )]==])
check_return(1 TRUE [==[! ( [[ -z x ]] ) <missing]==])
check_return(0 FALSE [==[( [[ -e present ]] ) <present]==])
check_return(0 FALSE [==[( [[ -e present ]] >isolated-output ); [[ -e isolated-output ]]]==])
check_return(0 FALSE [==[( if [[ -e absent ]]; then [[ -z x ]]; else [[ -n x ]]; fi )]==])
check_return(0 FALSE [==[( [[ -z x ]] | [[ -e present ]] )]==])
check_return(1 FALSE [==[( [[ -n x ]] | [[ -e absent ]] )]==])
check_return(0 FALSE [==[( true )]==])
check_return(1 FALSE [==[( false )]==])
check_return(0 FALSE [==[! ( command -- false )]==])
check_return(0 FALSE [==[( builtin test -e present )]==])
check_return(1 TRUE [==[( builtin test -e present <missing )]==])
check_return(1 TRUE [==[! ( builtin test -e present ) <missing]==])
check_return(0 FALSE [==[( [[ -n yes ]] | builtin test -e present )]==])
check_return(1 FALSE [==[( [[ -n yes ]] | builtin test -e absent )]==])
check_return(127 TRUE [==[( command -- shellclave_fixture_missing )]==])
check_return(0 FALSE "( command -- \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c 'exit 0' )")
check_return(0 FALSE [==[export TRACK=demo; ( builtin true ); [[ $TRACK == demo ]]]==])
check_return(7 FALSE [==[( ! exit 7; true )]==])
check_return(0 FALSE [==[! ( exit 7; true )]==])
check_return(0 FALSE [==[( exit -- -256; false )]==])
check_return(0 FALSE [==[( ( exit 7 ); true )]==])
check_return(7 FALSE [==[( { exit 7; }; true )]==])
check_return(7 FALSE [==[( if exit 7; then true; else false; fi )]==])
check_return(7 FALSE [==[( case x in x) exit 7;; esac; true )]==])
check_return(7 FALSE [==[( builtin exit 7 )]==])
check_return(0 FALSE [==[( command -p exit 0 )]==])
check_return(7 FALSE [==[( builtin command -- exit 7 )]==])
check_return(7 FALSE [==[( exit 7 <present || true )]==])
check_return(0 TRUE [==[( exit 7 <missing || true )]==])
check_return(7 FALSE [==[( ! command -- exit 7 <present )]==])
check_return(0 TRUE [==[( ! command -- exit 7 <missing )]==])
check_return(1 TRUE [==[! ( exit 7 ) <missing]==])
check_return(0 FALSE [==[! ( exit 7 <present )]==])
check_return(7 FALSE [==[( exit 7 <<<'data' )]==])
check_return(7 FALSE [==[( exit 0 ) && exit 7]==])
check_return(0 FALSE "( \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c 'exit 0' )")
check_return(7 FALSE "( \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c 'exit 7' )")
check_return(127 TRUE [==[( shellclave_fixture_missing )]==])
check_return(0 TRUE [==[( shellclave_fixture_missing ) || true]==])
check_return(0 FALSE [==[umask 0022; ( umask 0077; [[ $(umask) == 0077 ]] ) && [[ $(umask) == 0022 ]]]==])
check_return(0 FALSE [==[umask 0077; ( umask 0000; ( umask 0022; exit 7 ) || [[ $(umask) == 0000 ]] ) && [[ $(umask) == 0077 ]]]==])
check_return(0 TRUE [==[umask 0077; ( umask 0000; exit 0 ) <missing || [[ $(umask) == 0077 ]]]==])
check_return(0 FALSE [==[umask 0007; ( builtin umask g=o; [[ $(umask) == 0077 ]] ) && [[ $(umask) == 0007 ]]]==])
check_return(0 TRUE [==[umask 0077; ( command -p umask 0000 <missing || [[ $(umask) == 0077 ]] ) && [[ $(umask) == 0077 ]]]==])
check_return(0 FALSE [==[umask 0022; ( command -- umask go= <present && [[ $(umask) == 0077 ]] ) && [[ $(umask) == 0022 ]]]==])
check_return(0 FALSE [==[before=$(ulimit -S -c); ( ulimit -S -c 0 && [[ $(ulimit -S -c) == 0 ]] ) && [[ $(ulimit -S -c) == "$before" ]]]==])
check_return(0 FALSE [==[before=$(ulimit -S -f); ( ( ulimit -S -f 0 && exit 7 ) || [[ $(ulimit -S -f) == "$before" ]] ) && [[ $(ulimit -S -f) == "$before" ]]]==])
check_return(0 FALSE [==[before=$(ulimit -S -c); ( command -- ulimit -S -c 0 <present && [[ $(ulimit -S -c) == 0 ]] ) && [[ $(ulimit -S -c) == "$before" ]]]==])
check_return(0 TRUE [==[before=$(ulimit -S -f); ( builtin ulimit -S -f 0 <missing || [[ $(ulimit -S -f) == "$before" ]] ) && [[ $(ulimit -S -f) == "$before" ]]]==])
check_return(0 FALSE [==[umask 0022; before=$(ulimit -S -f); ( umask 0077; ulimit -S -f 0 && [[ $(ulimit -S -f) == 0 && $(umask) == 0077 ]] ) && [[ $(ulimit -S -f) == "$before" && $(umask) == 0022 ]]]==])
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
# Static wrappers still perform their local redirections before invoking
# the fixed-return target, in source order. A later binding cannot
# erase an earlier attempted open.
check_return(0 FALSE [=[command -- true signed >receipt 2>&1]=])
check_return(1 FALSE [=[builtin false 9<present 0<&9-]=])
check_return(0 TRUE [=[! command -p true 8<missing 8<<<later 0<&8]=])
check_return(1 TRUE [=[builtin true 8<<<literal 8<missing 0<&8 >wrapped-skipped]=])
check_return(0 FALSE [=[builtin command -- true <<-'DOC'
	literal
DOC
]=])
check_return(0 FALSE [=[command -- true 8<<<data 0<&8- 8<<<again]=])
if(NOT EXISTS "${fixture}/receipt" OR EXISTS "${fixture}/wrapped-skipped")
  message(FATAL_ERROR "Unexpected lifetime or order of wrapped file opens")
endif()
# Redirect failure precedes predicate evaluation and is not inverted by
# compound-command negation. Successful opens are not undone by false results.
check_return(0 FALSE "! [[ -z x ]] <present")
check_return(1 TRUE "! [[ -z x ]] <missing")
check_return(0 FALSE "! (( 0 )) <present")
check_return(1 TRUE "! (( 0 )) <missing")
check_return(0 FALSE "[[ -n x && ( -z x || -n y ) ]] <present")
check_return(1 FALSE "[[ -f present && -z y ]] >metadata-output")
check_return(1 FALSE "(( 0 )) >arithmetic-output")
check_return(1 TRUE "[[ -n x ]] <missing >skipped-output")
if(NOT EXISTS "${fixture}/metadata-output" OR
   NOT EXISTS "${fixture}/arithmetic-output" OR
   EXISTS "${fixture}/skipped-output")
  message(FATAL_ERROR "Unexpected lifetime or order of predicate file opens")
endif()
# Current-shell masks change only when the builtin runs. These cases reset
# entry explicitly and use only builtins; no ambient launcher mask is assumed.
check_return(0 FALSE "umask 000; umask -- 077; [[ $(umask) == 0077 ]]")
check_return(0 FALSE "umask 022; command -p umask 077; [[ $(umask) == 0077 ]]")
check_return(0 FALSE "umask 077; umask -Sp; [[ $(umask) == 0077 ]]")
check_return(0 FALSE "umask 077; umask -S 027; [[ $(umask) == 0027 ]]")
check_return(0 TRUE "umask 077; umask 008; [[ $(umask) == 0077 ]]")
check_return(0 TRUE "umask 077; umask 000 <missing; [[ $(umask) == 0077 ]]")
check_return(0 FALSE "umask 022; ( umask 077 ); [[ $(umask) == 0022 ]]")
check_return(0 FALSE "umask 022; umask 077 | :; [[ $(umask) == 0022 ]]")
check_return(0 FALSE "umask 000; ! umask 077 || [[ $(umask) == 0077 ]]")
# Executing command and builtin wrappers return their target's status and
# change the same shell. Introspection, children and failed setup do not.
check_return(0 FALSE "unset -v SC_WRAPPED; command -- export SC_WRAPPED=demo; [[ $(export -p) == *'declare -x SC_WRAPPED='* ]]")
check_return(0 FALSE "builtin command -p command -- export SC_WRAPPED=demo; [[ $(export -p) == *'declare -x SC_WRAPPED='* ]]")
check_return(0 FALSE "export SC_WRAPPED=demo; builtin export -n SC_WRAPPED; [[ $(export -p) != *'declare -x SC_WRAPPED='* && $SC_WRAPPED == demo ]]")
check_return(0 FALSE "export SC_WRAPPED=demo; command -p unset -v SC_WRAPPED; [[ ! -v SC_WRAPPED ]]")
check_return(0 TRUE "unset -v SC_WRAPPED; command export SC_WRAPPED=demo <missing; [[ ! -v SC_WRAPPED ]]")
check_return(0 FALSE "unset -v SC_WRAPPED; command -v export; [[ ! -v SC_WRAPPED ]]")
check_return(0 FALSE "unset -v SC_WRAPPED; command export SC_WRAPPED=demo | true; [[ ! -v SC_WRAPPED ]]")
check_return(0 FALSE "export SC_WRAPPED=original; SC_WRAPPED=temporary command export -n SC_WRAPPED; [[ $(export -p) == *'declare -x SC_WRAPPED='* && $SC_WRAPPED == original ]]")
check_return(0 FALSE "umask 077; command -p umask -S 022; [[ $(umask) == 0022 ]]")
check_return(0 TRUE "umask 077; builtin umask 022 <missing; [[ $(umask) == 0077 ]]")
# Only the fixed reference Bash subprocess is invoked as an opaque command.
check_return(0 FALSE [=[command -- "$BASH" -p -c 'exit 0' <<<literal]=])
check_return(1 FALSE [=[builtin command -p "$BASH" -p -c 'exit 1']=])
check_return(0 FALSE [=[! command -- "$BASH" -p -c 'exit 1']=])
check_return(0 TRUE [=[! command -- "$BASH" -p -c 'exit 0' 8<missing 8<<<later 0<&8]=])
check_return(0 FALSE [=[command -- "$BASH" -p -c 'read -r word && [[ $word == one ]]' 8<<<one 0<&8- 8<<<two]=])

# Literal symbolic edits refer to allowed permissions, not blocked bits.
check_return(0 FALSE "umask 000; umask go-rwx; [[ $(umask) == 0077 ]]")
check_return(0 FALSE "umask 777; umask u+x; [[ $(umask) == 0677 ]]")
check_return(0 FALSE "umask 432; umask u=rwx,go=; [[ $(umask) == 0077 ]]")
check_return(0 FALSE "umask 777; umask =rw; [[ $(umask) == 0111 ]]")
check_return(0 FALSE "umask 000; umask -- -x; [[ $(umask) == 0111 ]]")
check_return(0 TRUE "umask 000; umask -x; [[ $(umask) == 0000 ]]")
check_return(0 FALSE "umask 777; umask go-rwx+r; [[ $(umask) == 0733 ]]")
check_return(0 FALSE "umask 215; umask u+,o-; [[ $(umask) == 0215 ]]")
check_return(0 FALSE "umask 077; [[ -z $(umask -p 022) ]]")
check_return(0 FALSE "umask 077; umask g=u; [[ $(umask) == 0007 ]]")
check_return(0 FALSE "umask 072; umask u=,g=u; [[ $(umask) == 0702 ]]")
check_return(0 FALSE "umask 077; umask u=,u=u; [[ $(umask) == 0077 ]]")
check_return(0 TRUE "umask 077; umask u=rwx,go=,; [[ $(umask) == 0077 ]]")
# Common clear bits and mutually exclusive mask settings. These fixed
# traces check the concrete values that the static branch tests join.
check_return(0 FALSE "if true; then umask 037; else umask 040; fi; [[ $(umask) == 0037 ]]")
check_return(0 FALSE "if false; then umask 037; else umask 040; fi; [[ $(umask) == 0040 ]]")
check_return(0 FALSE "if false; then umask 022; else umask 000; fi; [[ $(umask) == 0000 ]]")
check_return(0 FALSE "umask 000; umask g=o; [[ $(umask) == 0000 ]]")
check_return(0 TRUE "umask 000; umask 077 <missing || [[ $(umask) == 0000 ]]")
check_return(0 FALSE "umask 022 <present && [[ $(umask) == 0022 ]]")

# Redirect-only commands have the status of setup, including inversion.
# A setter with its own redirection cannot change the prior setup phase.
check_return(1 FALSE "! >redirect-only")
check_return(0 TRUE "! >missing-dir/failed")
check_return(0 FALSE "umask 000; umask 077 >setter-output; >after-setter; [[ $(umask) == 0077 ]]")
check_return(0 TRUE "umask 077; umask 000 >missing-dir/failed; [[ $(umask) == 0077 ]]")
if(NOT EXISTS "${fixture}/redirect-only" OR
   NOT EXISTS "${fixture}/setter-output" OR
   NOT EXISTS "${fixture}/after-setter")
  message(FATAL_ERROR "Expected output pathname opens were not performed")
endif()
# Overall setup can fail after an earlier open; only the setter is skipped.
# Reversing the redirections skips that same open, not just the setter.
file(WRITE "${fixture}/partial-first" "original")
file(WRITE "${fixture}/partial-reverse" "original")
check_return(0 TRUE "umask 022; umask go= >partial-first >missing-dir/failed || :; : >partial-next; [[ $(umask) == 0022 ]]")
check_return(0 TRUE "umask 022; umask go= >missing-dir/failed >partial-reverse || :; : >reverse-next; [[ $(umask) == 0022 ]]")
file(READ "${fixture}/partial-first" partial_first)
file(READ "${fixture}/partial-reverse" partial_reverse)
if(NOT "${partial_first}" STREQUAL "" OR
   NOT "${partial_reverse}" STREQUAL "original" OR
   NOT EXISTS "${fixture}/partial-next" OR
   NOT EXISTS "${fixture}/reverse-next")
  message(FATAL_ERROR "Earlier successful opens must survive failed setup")
endif()
# Empty exported values still establish presence. A command-local
# assignment reaches only its child and does not change the next launch.
check_return(0 FALSE "unset -v TRACK; if true; then export TRACK=; else export TRACK=nonempty; fi; \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c '[[ -v TRACK && -z $TRACK ]]'")
check_return(0 FALSE "unset -v TRACK; TRACK=local \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c '[[ -v TRACK ]]' && \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c '[[ ! -v TRACK ]]'")
check_return(0 FALSE "export TRACK=visible; export -n TRACK; \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c '[[ ! -v TRACK ]]'")
# The shell applies the rightmost explicit assignment in a command prefix.
check_return(0 FALSE "TRACK=first TRACK=second \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c '[[ $TRACK == second ]]'")

# Verify witnessed pathname setup is not the final byte route. All paths
# are disposable fixture files and every command is a Bash builtin.
check_return(0 FALSE "printf existing >open-before; : >open-before >open-final; [[ -e open-before && ! -s open-before && -e open-final ]]")
check_return(0 FALSE "printf a >append-combined; printf b &>>append-combined; [[ $(<append-combined) == ab ]]")
check_return(0 FALSE "false && : >skipped-open; [[ ! -e skipped-open ]]")
check_return(0 FALSE "printf existing >closed-open; : >closed-open 1>&-; [[ -e closed-open && ! -s closed-open ]]")

# Check exported-name presence without depending on an installed utility.
# The same pinned Bash in a new process observes only the child's environment.
# Pass the absolute path as fixed fixture data, not through executable search.
check_return(0 FALSE "unset -v FIXTURE_EXPORT; export FIXTURE_EXPORT=''; \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c '[[ -v FIXTURE_EXPORT ]]'")
check_return(0 FALSE "export FIXTURE_EXPORT=demo; export -n FIXTURE_EXPORT; [[ -v FIXTURE_EXPORT ]] && \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c '[[ ! -v FIXTURE_EXPORT ]]'")
check_return(0 FALSE "export FIXTURE_EXPORT=demo; unset -v FIXTURE_EXPORT; [[ ! -v FIXTURE_EXPORT ]] && \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c '[[ ! -v FIXTURE_EXPORT ]]'")
check_return(0 FALSE "unset -v FIXTURE_EXPORT; FIXTURE_EXPORT=local \"${SHELLCLAVE_BASH}\" --noprofile --norc -p -c '[[ -v FIXTURE_EXPORT ]]' && [[ ! -v FIXTURE_EXPORT ]]")

# A command cannot verify its own setup, nor can a compound body.
# A failed setup may still have truncated an earlier pathname.
check_return(0 FALSE "printf old >prior-self; false >prior-self || :; [[ -e prior-self && ! -s prior-self ]]")
check_return(0 FALSE "printf old >prior-group; { false; } >prior-group || :; [[ -e prior-group && ! -s prior-group ]]")
check_return(0 FALSE "false && : >prior-skipped; [[ ! -e prior-skipped ]]")
check_return(0 TRUE ": >prior-first >missing-dir/prior-fail || :; [[ -e prior-first ]]")
check_return(0 FALSE "true && : >prior-guarded; [[ -e prior-guarded ]]")

# A failed later open leaves earlier files behind and skips the body.
# These fixtures record cleanup timing without using an external utility.
check_return(0 TRUE "{ : >cleanup-body; } >cleanup-open >missing-dir/cleanup-fail || :; [[ -e cleanup-open && ! -e cleanup-body ]]")
check_return(0 TRUE "{ : >conditional-clean; } >conditional-open >missing-dir/conditional-fail && : >cleanup-and; [[ -e conditional-open && ! -e conditional-clean && ! -e cleanup-and ]]")
check_return(0 TRUE "{ :; } >unconditional-open >missing-dir/unconditional-fail; : >cleanup-after; [[ -e unconditional-open && -e cleanup-after ]]")
check_return(0 FALSE ": >cleanup-scope; ! false; [[ -e cleanup-scope ]]")

# A temporary absence of byte output does not preserve prior contents.
# Use only the fixture directory and Bash builtins.
check_return(0 FALSE "printf version >fresh-overwritten; : >fresh-overwritten >fresh-receipt; [[ -e fresh-overwritten && ! -s fresh-overwritten ]]")
check_return(0 FALSE "printf version >fresh-closed; : >fresh-closed 1>&-; [[ -e fresh-closed && ! -s fresh-closed ]]")
check_return(0 TRUE "printf version >fresh-partial; : >fresh-partial >missing-dir/fresh-fail || :; [[ -e fresh-partial && ! -s fresh-partial ]]")
check_return(0 FALSE "printf version >fresh-skipped; false && : >fresh-skipped 1>&-; [[ $(<fresh-skipped) == version ]]")

# Independent concrete observations of setups that the policy counts.
# Overwritten/closed opens still affect their pathname, while a branch
# that is not taken performs no open. Do not rely on an external tracer.
check_return(0 FALSE "printf old >budget-log; : >budget-log >budget-receipt 1>&-; [[ -e budget-log && ! -s budget-log && -e budget-receipt ]]")
check_return(0 FALSE "if false; then : >budget-left; else : >budget-right; fi; [[ ! -e budget-left && -e budget-right ]]")
check_return(0 TRUE ": >budget-partial >missing-dir/budget-fail || :; [[ -e budget-partial ]]")

# Separate pathname occurrences remain observable even after replacement.
check_return(0 FALSE "printf old >scope-first; printf final >scope-first >scope-second; [[ -e scope-first && ! -s scope-first && $(<scope-second) == final ]]")
check_return(0 FALSE "if false; then : >scope-skipped; else : >scope-reached >scope-other; fi; [[ ! -e scope-skipped && -e scope-reached && -e scope-other ]]")

# Distinct requests to two paths within one setup can both affect files;
# in an exclusive branch only the chosen pair is observable.
check_return(0 FALSE "if true; then : >budget-distinct-a >budget-distinct-b; else : >budget-distinct-c >budget-distinct-d; fi; [[ -e budget-distinct-a && -e budget-distinct-b && ! -e budget-distinct-c && ! -e budget-distinct-d ]]")
check_return(0 FALSE "printf old >budget-distinct-shared; : >budget-distinct-shared >./budget-distinct-shared; [[ -e budget-distinct-shared && ! -s budget-distinct-shared ]]")

# A later setup failure can leave more than one earlier target present.
check_return(0 TRUE ": >scoped-clean-a >scoped-clean-b >missing-dir/scoped-clean; [[ -e scoped-clean-a && -e scoped-clean-b ]]")
check_return(0 FALSE "if false; then : >scoped-clean-absent; else : >scoped-clean-present; fi; [[ ! -e scoped-clean-absent && -e scoped-clean-present ]]")

# A failed or skipped verifier body does not undo its own pathname setup.
check_return(0 FALSE "false >verify-own-output || :; [[ -e verify-own-output ]]")
check_return(0 TRUE "true <missing-dir/verify-input && : >verify-guarded; [[ ! -e verify-guarded ]]")
# Returning failure does not roll back an earlier observable change.
# Failing input setup prevents the invocation body from running at all.
check_return(0 FALSE "change() { printf changed >reset-target; return 1; }; change || :; [[ $(<reset-target) == changed ]]")
check_return(0 TRUE "change() { printf wrong >reset-skipped; }; change <missing-dir/reset-input || :; [[ ! -e reset-skipped ]]")
# Different lexical spellings can open the same path. A later descriptor
# replacement does not undo that open; a skipped route creates no file.
check_return(0 FALSE "printf old >exact-receipt; printf current >./exact-receipt >exact-other; [[ -e exact-receipt && ! -s exact-receipt && $(<exact-other) == current ]]")
check_return(0 FALSE "false && : >./exact-skipped; [[ ! -e exact-skipped ]]")
# A later open recreates an obligation after an intervening action.
# An independent attempted action after setup failure still runs.
check_return(0 FALSE ": &>reopened; printf marker >reopened; : >./reopened 1>&-; [[ -e reopened && ! -s reopened ]]")
check_return(0 TRUE ": >cleanup-scratch >missing-dir/failed || :; printf attempted >cleanup-attempt; [[ -e cleanup-scratch && $(<cleanup-attempt) == attempted ]]")
# Nonappend read-write opens preserve contents; the truncating path can
# be blocked by noclobber, so a syntax request is not a successful open.
file(WRITE "${fixture}/mode-fixture" "old")
check_return(0 FALSE ": <>mode-fixture; : >>mode-fixture; [[ $(<mode-fixture) == old ]]")
check_return(0 TRUE "set -C; : >mode-fixture || :; [[ $(<mode-fixture) == old ]]")
check_return(0 FALSE "set -C; : >|mode-fixture; [[ -e mode-fixture && ! -s mode-fixture ]]")
# Inspect the actual streams of a fixed two-output fixture. |& copies
# stderr after the explicit redirect; a later stdout rebinding cannot
# change the target that stderr copied earlier.
check_return(0 FALSE [=[emit() { printf json; printf diag >&2; }; observed=$(emit 2>diag-stream | { IFS= read -r -d '' x || :; printf '%s' "$x"; }); [[ $observed == json && $(<diag-stream) == diag ]]]=])
check_return(0 FALSE [=[emit() { printf json; printf diag >&2; }; observed=$(emit 2>diag-overridden |& { IFS= read -r -d '' x || :; printf '%s' "$x"; }); [[ $observed == jsondiag && -e diag-overridden && ! -s diag-overridden ]]]=])
check_return(0 FALSE [=[emit() { printf json; printf diag >&2; }; emit >copied-data 2>&1 >new-data; [[ $(<copied-data) == diag && $(<new-data) == json ]]]=])
# Equal actual argv does not imply equal source origin. An unquoted expansion
# of two simple fields may take the code-bearing argument position.
check_return(0 FALSE [=[same() { [[ $# == 3 && $1 == label && $2 == --code && $3 == 'say hi' ]]; }; same label --code 'say hi' && { text='say hi'; same label --code "$text"; }]=])
check_return(0 FALSE [=[same() { [[ $# == 3 && $1 == label && $2 == --code && $3 == 'say hi' ]]; }; fields='label --code'; same $fields 'say hi' && { unset missing; same label --code $missing 'say hi'; }]=])
# Soft CPU seconds are a caller-shell property, not an elapsed timer.
# A child scope and a failed setup leave the caller's soft bound alone.
check_return(0 FALSE "ulimit -S -t 7 && [[ $(ulimit -S -t) == 7 ]]")
# Success observes the final queued value. A later invalid setting can
# fail after an earlier operation changed the live limit.
check_return(0 FALSE [==[ulimit -St8 -t7 && [[ $(ulimit -St) == 7 ]]]==])
check_return(0 TRUE [==[ulimit -t8 && ulimit -St7 && { ulimit -St8 -t9; [[ $? == 1 && $(ulimit -St) == 8 && $(ulimit -Ht) == 8 ]]; }]==])
check_return(0 FALSE "ulimit -S -t 7 && { (ulimit -S -t 3) && [[ $(ulimit -S -t) == 7 ]]; }")
check_return(0 TRUE "ulimit -S -t 7 && { ulimit -S -t 3 <missing-dir/no-input || [[ $(ulimit -S -t) == 7 ]]; }")
# Soft descriptor and CPU limits are independent. Mutate limits only in
# these reference-shell subprocesses, not in the driving environment.
check_return(0 FALSE "ulimit -S -n 64 && ulimit -S -t 7 && [[ $(ulimit -S -n) == 64 && $(ulimit -S -t) == 7 ]]")
check_return(0 FALSE "ulimit -S -t 7 && ulimit -S -n 64 && [[ $(ulimit -S -n) == 64 && $(ulimit -S -t) == 7 ]]")
check_return(0 TRUE "ulimit -S -n 64 && { ulimit -S -n 32 <missing-dir/no-input || [[ $(ulimit -S -n) == 64 ]]; }")
check_return(0 FALSE [==[set +o pipefail; false | true]==])
check_return(0 FALSE [==[command -- set +f; [[ ! -o noglob ]]]==])
check_return(0 FALSE [==[set +ff -BB +o pipefail; false | true]==])
check_return(0 FALSE [==[command -- set "+fo" pipefail -Bo interactive-comments; [[ -o interactive-comments && -o braceexpand ]]]==])
check_return(0 FALSE [==[set +ff -BB -o >report; [[ -s report && -o braceexpand ]]]==])
check_return(0 FALSE [==[( builtin set +o pipefail -Bo >report ); [[ -s report && ! -o pipefail ]]]==])
check_return(2 TRUE [==[command -- set +ff -Bo missing-option]==])
check_return(0 TRUE [==[! builtin set +of pipefail -Bo missing-option]==])
check_return(0 FALSE [==[set -- a b; builtin set +o ''; [[ $# == 1 && -z $1 ]]]==])
check_return(1 TRUE [==[builtin set +of pipefail -B <missing]==])
check_return(0 FALSE [==[( builtin set -B ); [[ -o braceexpand ]]]==])
check_return(1 TRUE [==[set +o pipefail <missing]==])
check_return(0 FALSE [==[shopt -u nullglob failglob nocasematch; [[ ! -o pipefail ]]]==])
check_return(0 FALSE [==[builtin shopt -u -o pipefail; false | true]==])
check_return(0 FALSE [==[command -- shopt -uq nullglob]==])
check_return(0 TRUE [==[shopt -uo -- -junk pipefail]==])
check_return(0 TRUE [==[builtin shopt -pou -- -junk >report; [[ ! -s report && ! -o pipefail ]]]==])
check_return(1 TRUE [==[! shopt -oqs -- -junk braceexpand]==])
check_return(1 TRUE [==[shopt -qo -- -junk braceexpand]==])
check_return(0 FALSE [==[shopt -up nullglob failglob >report; [[ ! -s report && ! -o pipefail ]]]==])
check_return(1 TRUE [==[shopt -u nullglob bad/name failglob]==])
check_return(0 TRUE [==[command -- shopt -uo -- '' pipefail]==])
check_return(1 TRUE [==[shopt -u aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/b]==])
check_return(1 TRUE [==[shopt -u missing_opt nullglob]==])
check_return(0 TRUE [==[command -- shopt -uo nullglob pipefail]==])
check_return(1 TRUE [==[builtin shopt -s pipefail]==])
check_return(0 FALSE [==[shopt -s missing_opt nullglob 2>/dev/null; [[ $? == 1 ]]; shopt -q nullglob]==])
check_return(0 FALSE [==[shopt -s login_shell restricted_shell]==])
check_return(1 FALSE [==[shopt -s login_shell; shopt -q login_shell]==])
check_return(1 FALSE [==[shopt -s restricted_shell; shopt -q restricted_shell]==])
check_return(1 TRUE [==[shopt -u nullglob -junk]==])
check_return(0 FALSE [==[shopt -q -o braceexpand]==])
check_return(0 FALSE [==[shopt -q -o -- interactive-comments]==])
check_return(1 TRUE [==[shopt -q braceexpand]==])
check_return(0 FALSE [==[shopt -q -o braceexpand interactive-comments]==])
check_return(0 FALSE [==[shopt -qo -- interactive-comments && cd /tmp; [[ $PWD == /tmp ]]]==])
check_return(0 FALSE [==[builtin shopt -oq -- interactive-comments || cd /; [[ $PWD == */fixed-returns-* ]]]==])
check_return(1 FALSE [==[shopt -q -o braceexpand pipefail]==])
check_return(0 FALSE [==[shopt -q -p -o braceexpand]==])
check_return(1 FALSE [==[shopt -q -o braceexpand nounset]==])
check_return(0 FALSE [==[test -o braceexpand]==])
check_return(1 FALSE [==[test -o pipefail]==])
check_return(0 FALSE [==[[ -o interactive-comments ]]==])
check_return(1 FALSE [==[test -o nounset]==])
check_return(1 FALSE [==[test -o '']==])
check_return(1 FALSE [==[test -o nullglob]==])
check_return(0 FALSE [==[command -- test -o braceexpand]==])
check_return(1 FALSE [==[builtin [ -o noglob ]]==])
check_return(1 FALSE [==[! test -o braceexpand]==])
check_return(1 FALSE [==[test -o braceexpand -a -o pipefail]==])
check_return(0 FALSE [==[test -o braceexpand -o -o pipefail]==])
check_return(0 FALSE [==[test '(' -o braceexpand ')']==])
check_return(0 FALSE [==[test '!' '(' -o pipefail ')']==])
check_return(0 FALSE [==[[ -o braceexpand -a -o interactive-comments ]]==])
check_return(0 FALSE [==[test -o pipefail | [[ a == a ]]]==])
check_return(1 FALSE [==[[[ a == a ]] | [ -o noglob ]]==])
check_return(0 FALSE [==[[[ -o braceexpand ]]]==])
check_return(1 FALSE [==[[[ ! -o interactive-comments ]]]==])
check_return(1 FALSE [==[[[ -o 'noglob' ]]]==])
check_return(0 FALSE [==[[[ -o pipefail && -o $(: > skipped-right) ]]; [[ ! -e skipped-right ]]]==])
check_return(0 FALSE [==[[[ -o braceexpand || -o $(: > skipped-or) ]]; [[ ! -e skipped-or ]]]==])
check_return(0 FALSE [==[[[ -o braceexpand && -o $(: > ran-right; printf pipefail) ]]; [[ -e ran-right ]]]==])
check_return(0 FALSE [==[test ! -o braceexpand]==])
check_return(0 FALSE [==[[ ! -o braceexpand ]]==])
check_return(0 FALSE [==[test -n '-o']==])
check_return(0 FALSE [==[test -o braceexpand -a -n label]==])
check_return(1 FALSE [==[test -o braceexpand -a -o nounset]==])
check_return(0 FALSE [==[test -o braceexpand -a -o braceexpand -a -o braceexpand -a -o braceexpand -a -o braceexpand -a -o braceexpand]==])
check_return(1 FALSE [==[test]==])
check_return(1 FALSE [==[[ ]]==])
check_return(1 FALSE [==[test '']==])
check_return(1 FALSE [==[[ -n '' ]]==])
check_return(0 FALSE [==[test -z '']==])
check_return(0 FALSE [==[test 'release ready' = 'release ready']==])
check_return(1 FALSE [==[test 'a*' == 'ab']==])
check_return(0 FALSE [==[test 'release:a' != 'release:b']==])
check_return(1 FALSE [==[test ! -a '']==])
check_return(0 FALSE [==[[ ! -a fallback ]]==])
check_return(0 FALSE [==[test -n '[']==])
check_return(0 FALSE [==[test -o braceexpand -a -z '']==])
check_return(0 FALSE [==[test '(' x = x ')']==])
check_return(0 FALSE [==[command -- [ 'work tree' = 'work tree' ]]==])
check_return(0 FALSE [==[builtin test ready <present || false]==])
check_return(0 FALSE [==[test 01 -eq +1]==])
check_return(0 FALSE [==[[ -10 -lt -2 ]]==])
check_return(1 FALSE [==[test 0 -ne -0]==])
check_return(0 FALSE [==[test 9 -ge 9]==])
check_return(1 FALSE [==[test 2 -gt 3]==])
check_return(2 TRUE [==[test '3x' -eq 3]==])
check_return(0 FALSE [==[test -o braceexpand -o -o nounset]==])
check_return(1 FALSE [==[[ -o pipefail -a -o nounset ]]==])
check_return(1 FALSE [==[test -o pipefail -o -o nounset]==])
check_return(0 FALSE [==[test -o nounset -o -o braceexpand]==])
check_return(1 FALSE [==[test -e '']==])
check_return(0 FALSE [==[[ -e present ]]==])
check_return(0 FALSE [==[test -e present -o -n fallback]==])
check_return(1 FALSE [==[test present -ef '']==])
check_return(1 FALSE [==[[ '' -nt present ]]==])
check_return(1 FALSE [==[test -t -1]==])
check_return(1 FALSE [==[[ -t 2147483648 ]]==])
check_return(1 FALSE [==[test -t 0 </dev/null]==])
check_return(0 FALSE [==[[ -e present ] && :]==])
check_return(0 FALSE [==[[ -f present ] || false]==])
check_return(0 FALSE [==[printf x > 'two words'; test -e 'two words']==])
check_return(0 FALSE [==[test -e ./present]==])
check_return(1 FALSE [==[test -L dangling && :]==])
check_return(1 FALSE [==[command -- test -e present -a -z nonempty && :]==])
check_return(0 TRUE [==[builtin [ -e present -o -n fallback ] <missing || :]==])
check_return(1 FALSE [==[! test -e present -o -n fallback && :]==])
check_return(1 FALSE [==[test a -ef b]==])
check_return(0 FALSE [==[printf x > a; test a -nt b]==])
check_return(1 FALSE [==[test a -ot b]==])
check_return(0 FALSE [==[test a -nt b -o -n fallback]==])
check_return(0 FALSE [==[! test present -ef '' && :]==])
check_return(0 FALSE [==[if test -e present; then :; else false; fi]==])
check_return(0 FALSE [==[{ test -e present -o -n fallback; } && :]==])
check_return(0 FALSE [==[test -e present -o -n fallback | [[ x == x ]]]==])
check_return(0 FALSE [==[test -e present -a -z fallback | [[ x == x ]]]==])
check_return(0 FALSE [==[[[ x == x ]] | test -e present -o -n fallback]==])
check_return(1 FALSE [==[[[ x == x ]] | test -e present -a -z fallback]==])
check_return(0 FALSE [==[[[ x == x && y == y ]] | test -e present -o -n fallback]==])
check_return(0 FALSE [==[command -- test -e present -o -n fallback | [[ x == x ]]]==])
check_return(1 TRUE [==[[[ x == x ]] | builtin [ -e present -o -n fallback ] <missing]==])
check_return(1 FALSE [==[! [[ x == x ]] | test -e present -o -n fallback]==])
check_return(0 FALSE [==[test present -ef '' | [[ x == x ]]]==])
check_return(0 FALSE [==[[[ x == x ]] | test present -ot absent -o -n fallback]==])
check_return(1 FALSE [==[[[ x == x ]] | [ '' -nt present ]]==])
check_return(0 FALSE [==[test -e present -o -n fallback |& [[ x == x ]]]==])
check_return(1 FALSE [==[test -e present -o -n fallback | [[ -e probe ]]]==])
check_return(0 FALSE [==[[[ x == x ]] | [ -e present -o -n fallback ] >output; test -f output]==])
check_return(0 FALSE [==[command -- test -e present]==])
check_return(0 FALSE [==[builtin [ -e present ]]==])
check_return(0 FALSE [==[command builtin test -e present]==])
check_return(1 FALSE [==[! command -- test -e present]==])
check_return(1 FALSE [==[builtin test present -ef absent]==])
check_return(0 FALSE [==[command -- [ present -nt absent ]]==])
check_return(0 FALSE [==[command -- test -e present && :]==])
check_return(0 FALSE [==[command -- test -e absent || :]==])
check_return(0 TRUE [==[builtin test -e present <missing || :]==])
check_return(0 FALSE [==[command -- [ -e present ] >receipt; test -e receipt]==])
check_return(0 FALSE [==[builtin test -e present <<<word]==])
check_return(0 FALSE [==[if command -- test -e present; then :; else false; fi]==])
check_return(0 FALSE [==[{ builtin test -e present; } && :]==])
check_return(1 FALSE [==[builtin [ -t 0 ] </dev/null]==])
check_return(1 FALSE [==[command -- test -o nounset]==])
check_return(2 TRUE [==[command -- test malformed -eq 1]==])
check_return(2 TRUE [==[test -e present -a malformed -eq 1]==])
check_return(0 FALSE [==[command -- test -e present | [[ x == x ]]]==])
check_return(1 FALSE [==[test -e present | [[ x != x ]]]==])
check_return(1 FALSE [==[test -e present | [[ -e probe ]]]==])
check_return(0 FALSE [==[[[ x == x ]] | [ -e present ]]==])
check_return(1 FALSE [==[! [[ x == x ]] | test -e present]==])
check_return(1 TRUE [==[[[ x == x ]] | builtin [ -e present ] <missing]==])
check_return(0 FALSE [==[[[ x == x ]] | test -e present <<<word]==])
check_return(0 FALSE [==[[[ x == x ]] | test -e present >output && test -f output]==])
check_return(0 FALSE [==[test present -ef absent | [[ x == x ]]]==])
check_return(1 FALSE [==[[[ x == x ]] | test -o nounset]==])
check_return(1 FALSE [==[[[ x == x ]] | test -t 0 </dev/null]==])
check_return(0 FALSE [==[test -e present |& [[ x == x ]]]==])
check_return(0 FALSE [==[( umask 077; builtin umask '-SSp' -- >mask-report; [[ $(umask) == 0077 ]] )]==])
check_return(0 FALSE [==[( umask 077; command -- umask -p -S >mask-report; [[ -s mask-report && $(umask) == 0077 ]] )]==])
check_return(0 TRUE [==[( umask 077; umask -S <missing || [[ $(umask) == 0077 ]] )]==])
check_return(0 FALSE [==[( ulimit -S -c 0; ulimit -Hc >hard-report; [[ $(ulimit -S -c) == 0 ]] )]==])
check_return(0 FALSE [==[( ulimit -S -c 0; ulimit -Sc >soft-report; [[ -s soft-report && $(ulimit -Sc) == 0 ]] )]==])
check_return(2 TRUE [==[help --type true]==])
check_return(2 TRUE [==[help -all]==])
check_return(1 TRUE [==[help -- --type]==])
check_return(1 TRUE [==[help -- -all]==])
file(REMOVE_RECURSE "${fixture}")

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( true && exit; exit 93 ) || exit 94
( false || exit; exit 95 )
[[ $? == 1 ]] || exit 96
( false || ! builtin exit --; exit 97 )
[[ $? == 1 ]] || exit 98
! ( false || command -- exit ) || exit 99
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash child exit control failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( true && exit </dev/null; exit 93 ) || exit 94
( true && exit 2>/dev/null <'' || exit 7 )
[[ $? == 7 ]] || exit 95
( ( false || exit ); true ) || exit 96
( { false || exit; }; exit 97 )
[[ $? == 1 ]] || exit 98
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash child exit control failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( false && true; exit )
[[ $? == 1 ]] || exit 91
( true || false; exit ) || exit 92
( ! true; exit )
[[ $? == 1 ]] || exit 93
( false | [[ -n ready ]]; exit ) || exit 94
( ! true | [[ -n ready ]]; exit )
[[ $? == 1 ]] || exit 95
( [[ -n ready ]] | true 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 96
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash child status control failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( false; { exit; } )
[[ $? == 1 ]] || exit 91
( false; ( exit ) )
[[ $? == 1 ]] || exit 92
( if true; then exit; else exit 93; fi ) || exit 94
( if false; then exit 95; else exit; fi )
[[ $? == 1 ]] || exit 96
( if false; then exit 97; elif exit; then exit 98; fi )
[[ $? == 1 ]] || exit 99
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash child status control failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( false; case x in y) exit 91;; x) exit;; esac; exit 92 )
[[ $? == 1 ]] || exit 93
( true; case x in 'x'|y) exit;; esac; exit 94 ) || exit 95
( false; case x in y) exit 96;; esac; exit ) || exit 97
( true; ! case x in x) ;; esac; exit )
[[ $? == 1 ]] || exit 98
( ! case x in y) exit 99;; esac 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 100
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash case status control failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( case x in x) false;& y) ;& z) exit;; esac; exit 91 )
[[ $? == 1 ]] || exit 92
( case x in x) true;;& y) exit 93;; x) ;;& x) exit;; esac )
[[ $? == 0 ]] || exit 94
( case x in x) true 2>/dev/null <'';& y) exit;; esac )
[[ $? == 1 ]] || exit 95
( case x in x) false | [[ -n ready ]];& y) exit;; esac; exit 96 )
[[ $? == 0 ]] || exit 97
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash case status control failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( case x in x) false;& y) ;; esac; exit ) || exit 91
( case x in x) false;;& y) ;; esac; exit )
[[ $? == 1 ]] || exit 92
( ( case x in x) false;& y) exit;; esac ); true ) || exit 93
( case x in x) true && exit;& y) exit 94;; esac ) || exit 95
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash case status control failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( { false || true; }; exit; exit 93 ) || exit 94
( { true || false && false; }; exit; exit 95 )
[[ $? == 1 ]] || exit 96
( ! { false; }; exit ) || exit 97
( ! { false; } 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 98
( ! { false; exit; }; exit 99 )
[[ $? == 1 ]] || exit 100
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash compound completion failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( ( exit 7; exit 90 ); exit; exit 91 )
[[ $? == 7 ]] || exit 92
( ( exit 0; exit 93 ); exit; exit 94 ) || exit 95
( false; ( exit ); exit )
[[ $? == 1 ]] || exit 96
( ! ( exit 7 ); exit ) || exit 97
( ( exit 0 ) 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 98
( ( umask 077; exit 7 ); exit )
[[ $? == 7 ]] || exit 99
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash compound completion failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( case x in x) false;; esac; exit )
[[ $? == 1 ]] || exit 101
( case x in x) false;& y) ;& z) ;; esac; exit ) || exit 102
( case x in x) exit 7;& y) ;; esac; exit )
[[ $? == 7 ]] || exit 103
( ! case x in x) false;; esac; exit ) || exit 104
( ! case x in x) false;; esac 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 105
( case x in x) true;;& x) false;; esac; builtin exit )
[[ $? == 1 ]] || exit 106
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash case completion failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( if false; then false; fi; exit ) || exit 111
( if false; then true; elif true; then false; else true; fi; exit )
[[ $? == 1 ]] || exit 112
( if exit 7; then true; else true; fi; exit )
[[ $? == 7 ]] || exit 113
( ! if true; then false; fi; exit ) || exit 114
( ! if true; then false; fi 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 115
( if if true; then false; fi; then true; else false; fi; exit )
[[ $? == 1 ]] || exit 116
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash if completion failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
before=$(builtin pwd -L)
test "$(command -- pwd '--')" = "$before" || exit 121
test "$(pwd '-LL')" = "$before" || exit 122
test "$(pwd -L ignored -P)" = "$before" || exit 127
test "$(pwd -- -P)" = "$before" || exit 128
times ignored -Q >/dev/null || exit 129
times -- -Q >/dev/null || exit 130
mask=$(umask)
( pwd -L; times -- ) >/dev/null || exit 123
test "$(umask)" = "$mask" || exit 124
( times > /dev/null; exit ) || exit 125
( pwd -L 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 126
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash report reports failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
type -P || exit 131
builtin type --type || exit 132
type -- || exit 133
hash -p /dev/null shellclave_reference_fixture || exit 134
before=$(hash -t shellclave_reference_fixture)
hash -l >/dev/null || exit 135
test "$(hash -t -- shellclave_reference_fixture)" = "$before" || exit 136
hash -t shellclave_reference_missing 2>/dev/null && exit 137
test "$(hash -t shellclave_reference_fixture)" = "$before" || exit 138
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash lookup reports failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
declare -f shellclave_reference_fn >/dev/null && exit 141
shellclave_reference_fn() { printf '%s' called; }
test "$(type -t shellclave_reference_fn)" = function || exit 142
test "$(type --type true)" = builtin || exit 143
type -P shellclave_reference_missing >/dev/null 2>&1 && exit 144
type -- -t >/dev/null 2>&1 && exit 145
builtin type -- true >/dev/null || exit 146
( command -- type -P shellclave_reference_missing 2>/dev/null; exit )
[[ $? == 1 ]] || exit 147
test "$(type -t shellclave_reference_fn)" = function || exit 148
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash type reports failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
dirs -c
before=$PWD
test "$(dirs -l +0)" = "$before" || exit 151
test "$(builtin dirs -l '++0')" = "$before" || exit 152
dirs -p -v >/dev/null || exit 153
dirs +2 >/dev/null 2>&1 && exit 154
test "$PWD" = "$before" || exit 155
( command -- dirs -0 >/dev/null; exit ) || exit 156
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash dirs reports failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
help -d true >/dev/null || exit 161
command -- help -s -- true >/dev/null || exit 162
( builtin help -d shellclave_reference_missing 2>/dev/null; exit )
[[ $? == 1 ]] || exit 163
( help -s true 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 164
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash help reports failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
( caller -- 0; exit ) >/dev/null
[[ $? == 1 ]] || exit 171
report_frame() { builtin caller -- '+00' >/dev/null; }
outer_frame() { report_frame; }
outer_frame || exit 172
report_missing_frame() { command -- caller 9 >/dev/null; }
report_missing_frame && exit 173
( caller 0 <''; exit ) 2>/dev/null
[[ $? == 1 ]] || exit 174
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash caller reports failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
test "$(builtin printf -- '-%4.2s' row)" = '-  ro' || exit 181
test "$(printf '%%n')" = '%n' || exit 182
test "$(printf '%s' '%n')" = '%n' || exit 183
test "$(command -- printf '%s:%d' ready 2)" = ready:2 || exit 184
( printf '%s' row 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 185
( printf '%s' row >/dev/null; exit ) || exit 186
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash printf emission failed (${status}): ${diagnostic}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
          --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
          --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
          "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
          [=[
readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL
test "$(builtin echo -- row)" = '-- row' || exit 191
test "$(command -p echo -n 'row one' two)" = 'row one two' || exit 192
test "$(echo -E 'row\t')" = 'row\t' || exit 193
( echo row 2>/dev/null <''; exit )
[[ $? == 1 ]] || exit 194
( echo row >/dev/null; exit ) || exit 195
]=]
  RESULT_VARIABLE status ERROR_VARIABLE diagnostic TIMEOUT 5)
if(NOT "${status}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "")
  message(FATAL_ERROR "Pinned Bash echo emission failed (${status}): ${diagnostic}")
endif()
