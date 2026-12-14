#ifndef SHELLSPLIT_TEST_ALLOCATOR_H
#define SHELLSPLIT_TEST_ALLOCATOR_H

#include <stddef.h>

void shellsplit_test_alloc_fail_at(size_t allocation_index);
/* Fail this and every subsequent allocation until reset. */
void shellsplit_test_alloc_fail_from(size_t allocation_index);
void shellsplit_test_alloc_reset(void);
size_t shellsplit_test_alloc_count(void);
/* Largest single allocation request since the last reset. */
size_t shellsplit_test_alloc_max_request(void);

#endif
