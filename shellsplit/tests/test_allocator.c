#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "test_allocator.h"
#include "shell_source_runtime_internal.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static _Thread_local size_t fail_at;
static _Thread_local bool persistent;
static _Thread_local size_t allocation_count;
static _Thread_local size_t max_request;
static _Thread_local size_t after_resource_failure;

static int allocation_fails(size_t size) {
  if (size > max_request)
    max_request = size;
  allocation_count++;
  if (shell_source_resource_error() != SHELL_OK)
    after_resource_failure++;
  if (fail_at != 0 && (allocation_count == fail_at ||
                       (persistent && allocation_count > fail_at))) {
    errno = ENOMEM;
    return 1;
  }
  return 0;
}

void shellsplit_test_alloc_fail_at(size_t allocation_index) {
  fail_at = allocation_index;
  persistent = false;
  allocation_count = 0;
  max_request = 0;
  after_resource_failure = 0;
}

void shellsplit_test_alloc_fail_from(size_t allocation_index) {
  shellsplit_test_alloc_fail_at(allocation_index);
  persistent = true;
}

void shellsplit_test_alloc_reset(void) {
  fail_at = 0;
  persistent = false;
  allocation_count = 0;
  max_request = 0;
  after_resource_failure = 0;
}

size_t shellsplit_test_alloc_count(void) { return allocation_count; }

size_t shellsplit_test_alloc_max_request(void) { return max_request; }

size_t shellsplit_test_alloc_after_resource_failure(void) {
  return after_resource_failure;
}

void *shellsplit_test_malloc(size_t size) {
  return allocation_fails(size) ? NULL : malloc(size);
}

void *shellsplit_test_calloc(size_t count, size_t size) {
  size_t bytes = size && count > SIZE_MAX / size ? SIZE_MAX : count * size;
  return allocation_fails(bytes) ? NULL : calloc(count, size);
}

void *shellsplit_test_realloc(void *pointer, size_t size) {
  return allocation_fails(size) ? NULL : realloc(pointer, size);
}

char *shellsplit_test_strdup(const char *value) {
  return allocation_fails(strlen(value) + 1) ? NULL : strdup(value);
}

char *shellsplit_test_strndup(const char *value, size_t length) {
  return allocation_fails(strnlen(value, length) + 1) ? NULL
                                                      : strndup(value, length);
}
