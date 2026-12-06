cmake_minimum_required(VERSION 3.20)

# A parent project that supplies its own draugr and xxHash targets and embeds
# Shellclave as static libraries must still install archives a consumer can
# link: the installed export cannot name the parent's targets, so Shellgate
# keeps its pinned private copies.
foreach(required IN ITEMS SHELLCLAVE_SOURCE_DIR SHELLCLAVE_BINARY_DIR
    SHELLCLAVE_GENERATOR SHELLCLAVE_C_COMPILER SHELLCLAVE_CXX_COMPILER
    SHELLCLAVE_BASH_EXECUTABLE)
  if(NOT DEFINED ${required})
    message(FATAL_ERROR "Missing ${required}")
  endif()
endforeach()

set(root "${SHELLCLAVE_BINARY_DIR}/parent-dependencies")
file(REMOVE_RECURSE "${root}")
file(MAKE_DIRECTORY "${root}/parent" "${root}/consumer")
file(WRITE "${root}/parent/CMakeLists.txt" "
cmake_minimum_required(VERSION 3.20)
project(parent C CXX)
set(shellclave \"${SHELLCLAVE_SOURCE_DIR}\")
add_library(draugr STATIC
  \${shellclave}/deps/draugr/src/ht.c \${shellclave}/deps/draugr/src/ht_cache.c
  \${shellclave}/deps/draugr/src/util.c)
target_include_directories(draugr PUBLIC \${shellclave}/deps/draugr/include)
target_compile_definitions(draugr PUBLIC DRAUGR_USE_MALLOC)
add_library(xxhash STATIC \${shellclave}/deps/xxhash/xxhash.c)
target_include_directories(xxhash PUBLIC \${shellclave}/deps/xxhash)
add_library(xxHash::xxhash ALIAS xxhash)
set(BUILD_TESTING OFF)
add_subdirectory(\${shellclave} shellclave)
")
file(WRITE "${root}/consumer/CMakeLists.txt" "
cmake_minimum_required(VERSION 3.20)
project(consumer C)
find_package(Shellclave REQUIRED)
add_executable(consumer main.c)
target_link_libraries(consumer PRIVATE Shellclave::shellgate)
")
file(WRITE "${root}/consumer/main.c" "
#include \"shellgate.h\"
int main(void) {
  sg_gate_t *gate = sg_gate_new();
  if (!gate || sg_gate_enable_anomaly(gate, 3.0, NULL) != SG_OK)
    return 1;
  sg_gate_free(gate);
  return 0;
}
")

function(run_step description)
  execute_process(COMMAND ${ARGN} RESULT_VARIABLE result
    OUTPUT_VARIABLE output ERROR_VARIABLE error)
  if(result)
    message(FATAL_ERROR "${description} failed (${result}):\n${output}${error}")
  endif()
endfunction()

set(type "")
set(config "")
if(SHELLCLAVE_BUILD_TYPE)
  set(type "-DCMAKE_BUILD_TYPE=${SHELLCLAVE_BUILD_TYPE}")
  set(config --config "${SHELLCLAVE_BUILD_TYPE}")
endif()
run_step("parent configuration" "${CMAKE_COMMAND}" -S "${root}/parent"
  -B "${root}/parent-build" -G "${SHELLCLAVE_GENERATOR}" ${type}
  "-DCMAKE_C_COMPILER=${SHELLCLAVE_C_COMPILER}"
  "-DCMAKE_CXX_COMPILER=${SHELLCLAVE_CXX_COMPILER}"
  "-DSHELLCLAVE_BASH_EXECUTABLE=${SHELLCLAVE_BASH_EXECUTABLE}")
run_step("parent build" "${CMAKE_COMMAND}" --build "${root}/parent-build"
  --target shellgate ${config})
run_step("parent installation" "${CMAKE_COMMAND}" --install
  "${root}/parent-build" --prefix "${root}/prefix" ${config})
run_step("consumer configuration" "${CMAKE_COMMAND}" -S "${root}/consumer"
  -B "${root}/consumer-build" -G "${SHELLCLAVE_GENERATOR}" ${type}
  "-DCMAKE_C_COMPILER=${SHELLCLAVE_C_COMPILER}"
  "-DCMAKE_PREFIX_PATH=${root}/prefix")
run_step("consumer build against the installed static archives"
  "${CMAKE_COMMAND}" --build "${root}/consumer-build" ${config})
include("${CMAKE_CURRENT_LIST_DIR}/consumer_common.cmake")
consumer_executable(executable "${root}/consumer-build" consumer)
run_step("consumer execution" "${executable}")
