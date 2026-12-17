cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED SHELLCLAVE_ANOMALY_DEMO OR NOT DEFINED SHELLCLAVE_ANOMALY_TEMP)
  message(FATAL_ERROR "Missing anomaly-demo test inputs")
endif()

file(REMOVE_RECURSE "${SHELLCLAVE_ANOMALY_TEMP}")
file(MAKE_DIRECTORY "${SHELLCLAVE_ANOMALY_TEMP}")
set(commands "${SHELLCLAVE_ANOMALY_TEMP}/commands.txt")
set(model "${SHELLCLAVE_ANOMALY_TEMP}/model.bin")
set(empty_model "${SHELLCLAVE_ANOMALY_TEMP}/empty.bin")
file(WRITE "${commands}"
  "cat a | grep b | sort\n"
  "cat c | grep d | sort\n")

# Training with -u -s reads standard input and saves what it learned. The
# first commands have three stages, and an empty model scores them INFINITY:
# that is nothing known, not an anomaly, so they are learned.
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -u -s "${model}"
  INPUT_FILE "${commands}"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "anomaly_demo training failed (${result}): ${error}")
endif()
if(output MATCHES "ANOMALOUS")
  message(FATAL_ERROR "an empty model flagged a command: ${output}")
endif()
string(REGEX MATCHALL "\\(learned\\)" learned "${output}")
list(LENGTH learned learned_count)
if(NOT learned_count EQUAL 2)
  message(FATAL_ERROR "anomaly_demo learned ${learned_count} of 2 commands: ${output}")
endif()

# An untrained model saved the same way is smaller than the trained one.
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -s "${empty_model}"
  INPUT_FILE /dev/null
  RESULT_VARIABLE result OUTPUT_QUIET ERROR_VARIABLE error)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "anomaly_demo empty save failed (${result}): ${error}")
endif()
file(SIZE "${model}" trained_size)
file(SIZE "${empty_model}" empty_size)
if(NOT trained_size GREATER empty_size)
  message(FATAL_ERROR "the saved model is untrained (${trained_size} <= ${empty_size} bytes)")
endif()

# The saved model scores a learned command with a finite score.
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -m "${model}"
  INPUT_FILE "${commands}"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT result EQUAL 0 OR output MATCHES "score=inf")
  message(FATAL_ERROR "the saved model does not score learned commands: ${output} ${error}")
endif()

# A line is the source exactly as read: a trailing escaped blank belongs to
# its word, and a blank line is nothing to score.
set(escaped "${SHELLCLAVE_ANOMALY_TEMP}/escaped.txt")
file(WRITE "${escaped}" "foo\\ \n   \n")
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}"
  INPUT_FILE "${escaped}"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
string(FIND "${output}" "[foo\\ ]" escaped_position)
if(NOT result EQUAL 0 OR escaped_position EQUAL -1)
  message(FATAL_ERROR "anomaly_demo altered a trailing escaped blank: ${output} ${error}")
endif()

# A read error is not the end of the input: it fails the run and publishes no
# model.
set(unread_model "${SHELLCLAVE_ANOMALY_TEMP}/unread.bin")
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -u -s "${unread_model}"
  INPUT_FILE "${SHELLCLAVE_ANOMALY_TEMP}"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(result EQUAL 0 OR NOT error MATCHES "Cannot read input" OR
   EXISTS "${unread_model}")
  message(FATAL_ERROR "anomaly_demo took a read error for end of input: ${result} ${output} ${error}")
endif()

# A model that exists but cannot be loaded is an error, not an empty start:
# maintenance would otherwise replace it with an empty model and succeed.
set(corrupt_model "${SHELLCLAVE_ANOMALY_TEMP}/corrupt.bin")
file(WRITE "${corrupt_model}" "not a model")
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -m "${corrupt_model}" -d 0.99
          -s "${corrupt_model}"
  INPUT_FILE /dev/null
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
file(READ "${corrupt_model}" corrupt_after)
if(result EQUAL 0 OR NOT error MATCHES "could not load model" OR
   NOT corrupt_after STREQUAL "not a model")
  message(FATAL_ERROR
    "anomaly_demo replaced an unreadable model (${result}): ${output}${error}")
endif()

# A model file that does not exist yet starts a new model, as documented.
set(new_model "${SHELLCLAVE_ANOMALY_TEMP}/new.bin")
file(REMOVE "${new_model}")
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -m "${new_model}" -s "${new_model}"
  INPUT_FILE /dev/null
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT result EQUAL 0 OR NOT EXISTS "${new_model}")
  message(FATAL_ERROR
    "anomaly_demo did not start a model for a missing file (${result}): ${error}")
endif()

# A stage name over the learning limit can be scored but not learned: the
# record is reported, the run fails, and the partial model is not published
# unless it is asked for.
string(REPEAT "x" 1024 long_name)
set(long_commands "${SHELLCLAVE_ANOMALY_TEMP}/long-commands.txt")
file(WRITE "${long_commands}" "echo ok\n${long_name}\n")
set(partial_model "${SHELLCLAVE_ANOMALY_TEMP}/partial.bin")
file(REMOVE "${partial_model}")
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -u -s "${partial_model}"
  INPUT_FILE "${long_commands}"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(result EQUAL 0 OR NOT error MATCHES "Not learned" OR
   EXISTS "${partial_model}")
  message(FATAL_ERROR
    "anomaly_demo hid a record it could not learn (${result}): ${output}${error}")
endif()
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -u -k -s "${partial_model}"
  INPUT_FILE "${long_commands}"
  RESULT_VARIABLE result OUTPUT_QUIET ERROR_QUIET)
if(result EQUAL 0 OR NOT EXISTS "${partial_model}")
  message(FATAL_ERROR "anomaly_demo -k did not keep the partial model")
endif()

# A physically overlong line or a non-blank source that could not be parsed
# also loses an observation, even though no update was attempted.
string(REPEAT "x" 4096 overlong_line)
foreach(rejected IN ITEMS "${overlong_line}" "echo '")
  file(WRITE "${long_commands}" "echo ok\n${rejected}\n")
  file(WRITE "${partial_model}" "preserve me")
  execute_process(
    COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -u -s "${partial_model}"
    INPUT_FILE "${long_commands}"
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
  file(READ "${partial_model}" after)
  if(result EQUAL 0 OR NOT error MATCHES "1 command[(]s[)] were not learned" OR
     NOT after STREQUAL "preserve me")
    message(FATAL_ERROR "anomaly_demo published an incomplete model: ${result} ${output}${error}")
  endif()
  execute_process(
    COMMAND "${SHELLCLAVE_ANOMALY_DEMO}" -u -k -s "${partial_model}"
    INPUT_FILE "${long_commands}"
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
  file(READ "${partial_model}" after LIMIT 19)
  if(result EQUAL 0 OR NOT after MATCHES "^# anomaly-model-v8")
    message(FATAL_ERROR "anomaly_demo did not keep the requested partial model")
  endif()
endforeach()

file(WRITE "${long_commands}" "while read line; do :; done\n")
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}"
  INPUT_FILE "${long_commands}"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(result EQUAL 0 OR NOT error MATCHES "Cannot model command sequence")
  message(FATAL_ERROR "anomaly_demo misclassified an unmodeled loop: ${error}")
endif()

string(ASCII 1 invalid_byte)
file(WRITE "${long_commands}"
  "echo ${invalid_byte}\n"
  "for f in a b c d e f g h i j k l m n o p; do cat /a /b; cat /c /d; cat /e /f; done\n")
execute_process(
  COMMAND "${SHELLCLAVE_ANOMALY_DEMO}"
  INPUT_FILE "${long_commands}"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(result EQUAL 0 OR NOT error MATCHES "Invalid command input" OR
   NOT error MATCHES "exceeds an analysis or output limit" OR
   error MATCHES "Could not parse")
  message(FATAL_ERROR "anomaly_demo misclassified a sequence failure: ${error}")
endif()

# Scoring-only mode must also report failed input, rather than returning a
# successful status for a run that did not score every nonblank record.
foreach(rejected IN ITEMS "${overlong_line}" "echo '")
  file(WRITE "${long_commands}" "echo ok\n${rejected}\n")
  execute_process(
    COMMAND "${SHELLCLAVE_ANOMALY_DEMO}"
    INPUT_FILE "${long_commands}"
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
  if(result EQUAL 0 OR NOT output MATCHES "score=" OR
     NOT error MATCHES "Skipped a line|Could not parse")
    message(FATAL_ERROR "anomaly_demo hid an unscored record: ${result} ${output}${error}")
  endif()
endforeach()
