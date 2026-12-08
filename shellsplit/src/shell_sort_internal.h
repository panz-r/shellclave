#ifndef SHELL_SORT_INTERNAL_H
#define SHELL_SORT_INTERNAL_H

#include "shell_contract.h"
#include <stddef.h>
#include <string.h>

/* Internal bounded-array heapsort. The base references count complete,
 * size-byte elements, with size > 0 and a representable count * size.
 * Comparison has qsort semantics; equal elements have no specified order.
 * Unlike libc qsort, this implementation never requests heap storage.
 * It uses O(1) temporary storage and O(count log count) comparisons. */
static SHELL_NONNULL(1, 2) inline void shell_sort_swap(unsigned char *a,
                                                       unsigned char *b,
                                                       size_t size) {
  unsigned char scratch[64];
  while (size != 0) {
    size_t chunk = size < sizeof(scratch) ? size : sizeof(scratch);
    memcpy(scratch, a, chunk);
    memcpy(a, b, chunk);
    memcpy(b, scratch, chunk);
    a += chunk;
    b += chunk;
    size -= chunk;
  }
}

static SHELL_NONNULL(1, 5) inline void shell_sort_sift(
    unsigned char *base, size_t count, size_t size, size_t root,
    int (*compare)(const void *, const void *)) {
  while (root < count / 2) {
    size_t child = root * 2 + 1;
    if (child + 1 < count &&
        compare(base + child * size, base + (child + 1) * size) < 0)
      ++child;
    if (compare(base + root * size, base + child * size) >= 0)
      return;
    shell_sort_swap(base + root * size, base + child * size, size);
    root = child;
  }
}

static SHELL_NONNULL(1, 4) inline void shell_sort_inplace(
    void *base, size_t count, size_t size,
    int (*compare)(const void *, const void *)) {
  unsigned char *bytes = base;
  for (size_t root = count / 2; root != 0;) {
    --root;
    shell_sort_sift(bytes, count, size, root, compare);
  }
  for (size_t end = count; end > 1;) {
    --end;
    shell_sort_swap(bytes, bytes + end * size, size);
    shell_sort_sift(bytes, end, size, 0, compare);
  }
}

#endif
