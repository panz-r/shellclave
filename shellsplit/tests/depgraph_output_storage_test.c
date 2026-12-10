/* Standalone glibc integration regression. Link against the shellsplit static
 * library without allocator sanitizers. The test intercepts libc's heap entry
 * points and verifies that graph output remains caller-owned as command count
 * grows. The traversal stack is the parser's one heap client: it allocates the
 * blocks that hold nested frames and the records of queued work, sized by
 * what the source needs. Any other allocation during a graph parse is a
 * regression and fails the test with the name of the function that made it.
 * This test is not part of the portable unit-test runner because these entry
 * points are implementation-specific. */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__GLIBC__)
#include "depgraph_test_workspace.h"
#include <dlfcn.h>
extern void *__libc_malloc(size_t size);
extern void *__libc_calloc(size_t count, size_t size);
extern void *__libc_realloc(void *ptr, size_t size);

static bool observing;
static unsigned frame_allocations, record_allocations, other_allocations;
static size_t largest_request;
static char offender[128];

/* The graph parse allocates through the traversal stack and nothing else.
 * Its frame blocks return into shell_source_stack_push and its records into
 * shell_source_record_push; a caller anywhere else is an allocation that
 * found its way back into the parser. The two are counted apart, so that a
 * queued task found in frame storage cannot pass for a record. */
static void count_allocation(const void *caller, size_t bytes) {
  if (bytes > largest_request)
    largest_request = bytes;
  Dl_info info;
  bool named = dladdr(caller, &info) && info.dli_sname;
  if (named && strcmp(info.dli_sname, "shell_source_stack_push") == 0) {
    ++frame_allocations;
    return;
  }
  if (named && strcmp(info.dli_sname, "shell_source_record_push") == 0) {
    ++record_allocations;
    return;
  }
  if (!other_allocations++)
    snprintf(offender, sizeof(offender), "%s", named ? info.dli_sname : "?");
}

static unsigned traversal_allocations(void) {
  return frame_allocations + record_allocations;
}

static void reset_allocations(void) {
  frame_allocations = record_allocations = other_allocations = 0;
}

void *malloc(size_t size) {
  if (observing)
    count_allocation(__builtin_return_address(0), size);
  return __libc_malloc(size);
}
void *calloc(size_t count, size_t size) {
  if (observing)
    count_allocation(__builtin_return_address(0), count * size);
  return __libc_calloc(count, size);
}
void *realloc(void *ptr, size_t size) {
  if (observing)
    count_allocation(__builtin_return_address(0), size);
  return __libc_realloc(ptr, size);
}

static shell_dep_graph_t graph;

int main(void) {
  static const char *const separators[] = {"; cat", " | cat"};
  unsigned failures = 0;
  unsigned most_allocations = 0;
  for (size_t kind = 0; kind < sizeof(separators) / sizeof(separators[0]);
       ++kind) {
    char source[4096] = "cat";
    for (unsigned count = 1; count <= 64; ++count) {
      reset_allocations();
      observing = true;
      shell_dep_error_t status =
          shell_dep_graph_parse(source, strlen(source), "/base", NULL, &graph);
      observing = false;
      if (traversal_allocations() > most_allocations)
        most_allocations = traversal_allocations();
      if (status != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid ||
          other_allocations) {
        fprintf(stderr,
                "kind=%zu commands=%u status=%d traversal allocations=%u "
                "other allocations=%u",
                kind, count, (int)status, traversal_allocations(),
                other_allocations);
        if (other_allocations)
          fprintf(stderr, " (first from %s)", offender);
        fputc('\n', stderr);
        ++failures;
      }
      strcat(source, separators[kind]);
    }
  }
  /* A small substitution needs only its live rows on the traversal stack.
   * Include a third level so the innermost graph reuses an earlier result. */
  static const char nested[] = "echo $(echo $(echo $(cat)))";
  reset_allocations();
  largest_request = 0;
  observing = true;
  shell_dep_error_t status =
      shell_dep_graph_parse(nested, sizeof(nested) - 1, "/base", NULL, &graph);
  observing = false;
  if (status != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid ||
      other_allocations || largest_request >= sizeof(graph)) {
    fprintf(stderr,
            "nested graph status=%d other allocations=%u largest request=%zu\n",
            status, other_allocations, largest_request);
    failures++;
  }
  /* A wide list queues a task per substitution. Past the room beside the
   * frames their records take blocks of their own, through the record
   * allocator and no other. Requiring a record allocation keeps a queued
   * task found in frame storage from passing for a record. */
  static char wide[10 * 300 + 8] = "echo";
  size_t length = 4;
  for (unsigned i = 0; i < 300; ++i) {
    memcpy(wide + length, " $(echo x)", 10);
    length += 10;
  }
  reset_allocations();
  largest_request = 0;
  observing = true;
  status = shell_dep_graph_parse(wide, length, "/base", NULL, &graph);
  observing = false;
  unsigned wide_records = record_allocations;
  if ((status != SHELL_DEP_OK && status != SHELL_DEP_ETRUNC) ||
      !record_allocations || other_allocations ||
      largest_request >= sizeof(graph)) {
    fprintf(stderr,
            "wide list status=%d frame allocations=%u record allocations=%u "
            "other allocations=%u largest request=%zu\n",
            status, frame_allocations, record_allocations, other_allocations,
            largest_request);
    if (other_allocations)
      fprintf(stderr, " (first from %s)", offender);
    fputc('\n', stderr);
    failures++;
  }
  printf("130 output-storage checks, at most %u flat traversal allocations, "
         "%u record allocations in the wide list, %u failures\n",
         most_allocations, wide_records, failures);
  return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
#else
int main(void) {
  puts("SKIP: requires glibc");
  return 77;
}
#endif
