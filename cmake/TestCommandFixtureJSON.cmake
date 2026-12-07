cmake_minimum_required(VERSION 3.20)
include("${CMAKE_CURRENT_LIST_DIR}/CommandFixtureValidation.cmake")

# Test invalid JSON values in separate processes because validation is fatal.
if(DEFINED CASE)
  if(CASE STREQUAL "nul")
    set(fixture_json [=[{"commands":["echo ok\u0000tail"]}]=])
  elseif(CASE STREQUAL "escaped_nul")
    set(fixture_json [=[{"commands":["echo ok\\\u0000tail"]}]=])
  elseif(CASE STREQUAL "document")
    shellclave_read_command_fixture_file(fixture_json "${FIXTURE_PATH}"
      "${Python3_EXECUTABLE}")
  elseif(CASE STREQUAL "object")
    set(fixture_json [=[{"commands":{"0":"echo ok"}}]=])
  elseif(CASE STREQUAL "blank")
    set(fixture_json [=[{"commands":["   "]}]=])
  else()
    message(FATAL_ERROR "Unknown fixture test case")
  endif()
  shellclave_read_command_fixture(fixture "${fixture_json}" 0)
  shellclave_validate_command_fixture("${fixture}" 0)
  return()
endif()

foreach(case IN ITEMS nul escaped_nul object blank)
  execute_process(COMMAND "${CMAKE_COMMAND}" "-DCASE=${case}"
    -P "${CMAKE_CURRENT_LIST_FILE}" RESULT_VARIABLE status ERROR_VARIABLE error)
  if("${status}" STREQUAL "0")
    message(FATAL_ERROR "Fixture ${case} unexpectedly passed validation")
  endif()
  if(case STREQUAL "object")
    set(expected "must be a JSON array")
  elseif(case STREQUAL "blank")
    set(expected "must not be empty or whitespace-only")
  else()
    set(expected "must not contain NUL bytes")
  endif()
  if(NOT error MATCHES "${expected}")
    message(FATAL_ERROR "Fixture ${case} failed for the wrong reason: ${error}")
  endif()
endforeach()

# Literal backslashes and a literal u0000 sequence are legal source bytes.
set(fixture_json [=[{"commands":["echo \\u0000","echo \\\\u0000"]}]=])
shellclave_read_command_fixture(fixture "${fixture_json}" 0)
set(expected [=[echo \u0000]=])
if(NOT fixture STREQUAL expected)
  message(FATAL_ERROR "Literal escape was changed: ${fixture}")
endif()
shellclave_validate_command_fixture("${fixture}" 0)
shellclave_read_command_fixture(fixture "${fixture_json}" 1)
set(expected [=[echo \\u0000]=])
if(NOT fixture STREQUAL expected)
  message(FATAL_ERROR "Literal double escape was changed: ${fixture}")
endif()
shellclave_validate_command_fixture("${fixture}" 1)

# The JSON input is a complete document, not a prefix ending at the first
# closing brace. Generate raw NUL bytes with Python (CMake cannot represent an
# ASCII 0 via string(ASCII)). Test the same file loader used at configuration.
if(NOT DEFINED Python3_EXECUTABLE)
  find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
endif()
set(document "${CMAKE_CURRENT_BINARY_DIR}/command-fixture-document-test.json")
foreach(case IN ITEMS valid trailing_text trailing_nul trailing_object comment)
  execute_process(COMMAND "${Python3_EXECUTABLE}" -c [=[
import pathlib, sys
body = b'{"commands":["echo ok"]}'
variants = {"valid": body + b"\n \t", "trailing_text": body + b"garbage",
            "trailing_nul": body + b"\x00tail",
            "trailing_object": body + b"{}", "comment": body + b"/* extra */"}
pathlib.Path(sys.argv[1]).write_bytes(variants[sys.argv[2]])
]=] "${document}" "${case}" RESULT_VARIABLE written)
  if(NOT "${written}" STREQUAL "0")
    message(FATAL_ERROR "Could not create fixture document ${case}")
  endif()
  execute_process(COMMAND "${CMAKE_COMMAND}" -DCASE=document
    "-DFIXTURE_PATH=${document}" "-DPython3_EXECUTABLE=${Python3_EXECUTABLE}"
    -P "${CMAKE_CURRENT_LIST_FILE}" RESULT_VARIABLE status ERROR_VARIABLE error)
  file(REMOVE "${document}")
  if(case STREQUAL "valid")
    if(NOT "${status}" STREQUAL "0")
      message(FATAL_ERROR "Valid fixture document rejected: ${error}")
    endif()
  elseif("${status}" STREQUAL "0" OR NOT error MATCHES "Invalid command fixture JSON")
    message(FATAL_ERROR "Invalid fixture document ${case} not rejected: ${error}")
  endif()
endforeach()
