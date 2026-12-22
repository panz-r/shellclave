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

# A successful check depends on the raw status, not its enclosing !.
# The trace distinguishes a reached publish from one skipped by the list.
check_attempts("<verify:A><publish:A>"
  [=[! { printf '<verify:%s>' A; true; } || printf '<publish:%s>' A]=])
check_attempts("<verify:A><publish:B>"
  [=[{ printf '<verify:%s>' A; true; } && printf '<publish:%s>' B]=])
check_attempts("<verify:A>"
  [=[{ printf '<verify:%s>' A; false; } && printf '<publish:%s>' A; :]=])
check_attempts("<verify:B><publish:A>"
  [=[if false; then printf '<verify:%s>' A; else printf '<verify:%s>' B; fi && printf '<publish:%s>' A]=])

# A reached revision attempt can fail, whereas bypassing the selected arm
# produces no attempt. These traces only exercise fixed benign builtins.
check_attempts("<verify:A><reset:A><publish:A>"
  [=[printf '<verify:%s>' A; { printf '<reset:%s>' A; false; } || printf '<publish:%s>' A]=])
check_attempts("<verify:A><reset:B><publish:A>"
  [=[printf '<verify:%s>' A; if true; then printf '<reset:%s>' B; else printf '<reset:%s>' A; fi; printf '<publish:%s>' A]=])
check_attempts("<verify:A><reset:A><verify:A><publish:A>"
  [=[printf '<verify:%s>' A; printf '<reset:%s>' A; printf '<verify:%s>' A && printf '<publish:%s>' A]=])

# Same-key attempts in alternatives are not both reached; after the join
# a second attempt can follow either branch. Compare fixed builtin traces.
check_attempts("<publish:A>"
  [=[if true; then printf '<publish:%s>' A; else printf '<archive:%s>' A; fi]=])
check_attempts("<archive:A><publish:A>"
  [=[if false; then printf '<publish:%s>' B; else printf '<archive:%s>' A; fi; printf '<publish:%s>' A]=])
check_attempts("<publish:A><archive:A>"
  [=[{ printf '<publish:%s>' A; false; } || printf '<archive:%s>' A]=])

# Creation success and cleanup attempts are separate. A failed cleanup
# still appears in the trace, and a branch can exit before any attempt.
check_attempts("<reserve:A><release:A>"
  [=[{ printf '<reserve:%s>' A; true; } && { printf '<release:%s>' A; false; }; :]=])
check_attempts("<reserve:A>"
  [=[if { printf '<reserve:%s>' A; false; }; then printf '<release:%s>' A; fi]=])
check_attempts("<reserve:A><exit>"
  [=[printf '<reserve:%s>' A; if true; then printf '<exit>'; exit 0; fi; printf '<release:%s>' A]=])

# Status of the latest modeled attempt determines which observation route
# is taken. These controls trace attempts and do not model utility behavior.
check_attempts("<build:A><rebuild:A><send:A>"
  [=[{ printf '<build:%s>' A; true; } && { { printf '<rebuild:%s>' A; false; } || printf '<send:%s>' A; }]=])
check_attempts("<build:A><change:B><send:A>"
  [=[printf '<build:%s>' A && { if false; then printf '<change:%s>' A; else printf '<change:%s>' B; fi; printf '<send:%s>' A; }]=])
check_attempts("<build:A><change:A><repair:A><send:A>"
  [=[printf '<build:%s>' A; printf '<change:%s>' A; { printf '<repair:%s>' A; true; } && printf '<send:%s>' A]=])

# Repeated key observations and mutually exclusive arms remain separate.
check_attempts("<A><B><A>"
  [=[printf '<%s>' A; if true; then printf '<%s>' B; else printf '<%s>' C; fi; printf '<%s>' A]=])
check_attempts("<A><C><B>"
  [=[printf '<%s>' A; if false; then printf '<%s>' B; else printf '<%s>' C; fi; printf '<%s>' B]=])
check_attempts("<A><B>"
  [=[{ printf '<%s>' A; false; } || printf '<%s>' B; exit 0; printf '<%s>' C]=])

# A failed or inverted status changes route selection, not the fact that
# the attempt happened. Use only deterministic builtin traces.
check_attempts("<A><A><A>"
  [=[{ printf '<%s>' A; false; } || { printf '<%s>' A; false; } || printf '<%s>' A]=])
check_attempts("<A><A>"
  [=[if true; then printf '<%s>' A; else printf '<%s>' A; fi; printf '<%s>' A]=])
check_attempts("<A><B><A>"
  [=[printf '<%s>' A; if false; then printf '<%s>' A; else printf '<%s>' B; fi; printf '<%s>' A]=])

# A fourth attempt may follow either arm of a longer workflow, but an
# exit from the longer arm can keep both concrete routes within budget.
check_attempts("<A><A><A><A>"
  [=[printf '<%s>' A; if true; then printf '<%s>' A; printf '<%s>' A; else printf '<%s>' B; fi; printf '<%s>' A]=])
check_attempts("<A><B><A>"
  [=[printf '<%s>' A; if false; then printf '<%s>' A; printf '<%s>' A; else printf '<%s>' B; fi; printf '<%s>' A]=])
check_attempts("<A><A><A>"
  [=[printf '<%s>' A; if true; then printf '<%s>' A; printf '<%s>' A; exit 0; else printf '<%s>' B; fi; printf '<%s>' A]=])
