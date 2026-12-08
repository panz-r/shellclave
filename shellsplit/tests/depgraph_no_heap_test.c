/* Standalone glibc integration regression. Link against the shellsplit
 * static library (without allocator sanitizers). The test intercepts libc's
 * heap entry points as well as direct allocations from the parser. It is not
 * part of the portable unit-test runner because these entry points are
 * implementation-specific. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__GLIBC__)
#include "depgraph_test_workspace.h"
extern void *__libc_malloc(size_t size);
extern void *__libc_calloc(size_t count, size_t size);
extern void *__libc_realloc(void *ptr, size_t size);

static bool observing;
static unsigned allocations;

void *malloc(size_t size) {
  if (observing)
    ++allocations;
  return __libc_malloc(size);
}
void *calloc(size_t count, size_t size) {
  if (observing)
    ++allocations;
  return __libc_calloc(count, size);
}
void *realloc(void *ptr, size_t size) {
  if (observing)
    ++allocations;
  return __libc_realloc(ptr, size);
}

static shell_dep_graph_t graph;

int main(void) {
  static const char *const separators[] = {"; cat", " | cat"};
  unsigned failures = 0;
  for (size_t kind = 0; kind < sizeof(separators) / sizeof(separators[0]);
       ++kind) {
    char source[4096] = "cat";
    for (unsigned count = 1; count <= 64; ++count) {
      allocations = 0;
      observing = true;
      shell_dep_error_t status =
          shell_dep_graph_parse(source, strlen(source), "/base", NULL, &graph);
      observing = false;
      if (status != SHELL_DEP_OK || !shell_dep_graph_validate(&graph).valid ||
          allocations != 0) {
        fprintf(stderr, "kind=%zu commands=%u status=%d allocations=%u\n", kind,
                count, (int)status, allocations);
        ++failures;
      }
      strcat(source, separators[kind]);
    }
  }
  printf("128 allocation checks, %u failures\n", failures);
  return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
#else
int main(void) {
  puts("SKIP: requires glibc");
  return 77;
}
#endif
