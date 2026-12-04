cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED SHELLCLAVE_ENV_SCREENER_DEMO)
  message(FATAL_ERROR "Missing env_screener_demo test input")
endif()

# The explanatory calculation ends in the library's own score: each evidence
# factor updates the posterior with its own likelihood.
execute_process(
  COMMAND "${SHELLCLAVE_ENV_SCREENER_DEMO}" -m 1 TEST=aaaaabbbbbcc
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT result EQUAL 0 OR
   NOT output MATCHES "FINAL SCORE: ([0-9.]+)\n")
  message(FATAL_ERROR "env_screener_demo failed (${result}): ${output}${error}")
endif()
set(explained "${CMAKE_MATCH_1}")
if(NOT output MATCHES "\n  Score: ${explained}\n")
  message(FATAL_ERROR
    "the explained score ${explained} differs from the library score: ${output}")
endif()

# A recognized prefix is a recognized prefix whatever its suffix entropy: a
# zero-entropy suffix must not be reported as having no prefix.
execute_process(
  COMMAND "${SHELLCLAVE_ENV_SCREENER_DEMO}" -m 1 TEST_KEY=sk_live_aaaaaaaa
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT result EQUAL 0 OR output MATCHES "Has secret prefix: NO")
  message(FATAL_ERROR
    "env_screener_demo denied a recognized prefix (${result}): ${output}${error}")
endif()

# Thresholds and lengths that the library would reject are refused up front.
foreach(options IN ITEMS "-t;nan" "-t;abc" "-t;2" "-t;-0.1" "-t;0.5x"
    "-m;-1" "-m;x" "-m;1.5")
  execute_process(
    COMMAND "${SHELLCLAVE_ENV_SCREENER_DEMO}" ${options} TEST=aaaaabbbbbcc
    RESULT_VARIABLE result OUTPUT_QUIET ERROR_VARIABLE error)
  if(result EQUAL 0)
    message(FATAL_ERROR "env_screener_demo accepted ${options}")
  endif()
endforeach()
execute_process(
  COMMAND "${SHELLCLAVE_ENV_SCREENER_DEMO}" -t 0.7 -m 1 TEST=aaaaabbbbbcc
  RESULT_VARIABLE result OUTPUT_QUIET ERROR_VARIABLE error)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "env_screener_demo rejected valid options: ${error}")
endif()

# A custom minimum below eight must not explain a different Bayesian score
# from the scoring function's unconditional short-value result.
execute_process(
  COMMAND "${SHELLCLAVE_ENV_SCREENER_DEMO}" -m 1 TEST=abcde
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT result EQUAL 0 OR NOT output MATCHES "FINAL SCORE: 0[.]0000\n" OR
   NOT output MATCHES "\n  Score: 0[.]0000\n")
  message(FATAL_ERROR "short value score differs from library: ${output}${error}")
endif()
