/* Exercise the real demo's handling of entropy allocation failures. */
#include "test_allocator.h"
#include <stdlib.h>

#define main relative_entropy_demo_main
#include "../tools/relative_entropy_demo.c"
#undef main

int main(void) {
  shellsplit_test_alloc_reset();
  if (relative_entropy_demo_main() != 0)
    return EXIT_FAILURE;
  size_t allocations = shellsplit_test_alloc_count();
  if (allocations == 0)
    return EXIT_FAILURE;
  for (size_t i = 1; i <= allocations; i++) {
    shellsplit_test_alloc_fail_at(i);
    int result = relative_entropy_demo_main();
    shellsplit_test_alloc_reset();
    if (result == 0) {
      fprintf(stderr, "Ignored entropy allocation failure at %zu\n", i);
      return EXIT_FAILURE;
    }
  }
  return EXIT_SUCCESS;
}
