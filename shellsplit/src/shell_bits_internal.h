#ifndef SHELL_BITS_INTERNAL_H
#define SHELL_BITS_INTERNAL_H

#include "shell_contract.h"
#include <stdbool.h>
#include <stdint.h>

/* Bit and overflow helpers over fixed-width integers. GNU C and Clang supply
 * the builtins; every other C11 compiler takes the portable branches. A
 * translation unit may define SHELL_BIT_BUILTINS as 0 before including this
 * header to compile the portable branches. */
#ifndef SHELL_BIT_BUILTINS
#if defined(__GNUC__) || defined(__clang__)
#define SHELL_BIT_BUILTINS 1
#else
#define SHELL_BIT_BUILTINS 0
#endif
#endif

/* value is nonzero: the number of zero bits below its lowest set bit. */
static inline unsigned shell_ctz32(uint32_t value) {
#if SHELL_BIT_BUILTINS
  return (unsigned)__builtin_ctz((unsigned)value);
#else
  unsigned zeros = 0;
  while (!(value & 1u)) {
    value >>= 1;
    ++zeros;
  }
  return zeros;
#endif
}

/* value is nonzero: the number of zero bits below its lowest set bit. */
static inline unsigned shell_ctz64(uint64_t value) {
#if SHELL_BIT_BUILTINS
  return (unsigned)__builtin_ctzll((unsigned long long)value);
#else
  if (value & UINT32_MAX)
    return shell_ctz32((uint32_t)value);
  return 32u + shell_ctz32((uint32_t)(value >> 32));
#endif
}

/* value is nonzero: the number of zero bits above its highest set bit. */
static inline unsigned shell_clz64(uint64_t value) {
#if SHELL_BIT_BUILTINS
  return (unsigned)__builtin_clzll((unsigned long long)value);
#else
  unsigned zeros = 0;
  while (!(value & (UINT64_C(1) << 63))) {
    value <<= 1;
    ++zeros;
  }
  return zeros;
#endif
}

/* The number of set bits in value. */
static inline unsigned shell_popcount64(uint64_t value) {
#if SHELL_BIT_BUILTINS
  return (unsigned)__builtin_popcountll((unsigned long long)value);
#else
  unsigned count = 0;
  for (; value; value &= value - 1u)
    ++count;
  return count;
#endif
}

/* Store a * b in *out and return false, or return true and leave *out
 * unchanged when the product does not fit int64_t. */
static inline SHELL_NONNULL(3) bool shell_mul_overflow64(int64_t a, int64_t b,
                                                         int64_t *out) {
#if SHELL_BIT_BUILTINS
  int64_t product;
  if (__builtin_mul_overflow(a, b, &product))
    return true;
  *out = product;
  return false;
#else
  if (a > 0
          ? (b > 0 ? a > INT64_MAX / b : b < INT64_MIN / a)
          : (a < 0 && (b > 0 ? a < INT64_MIN / b : b < 0 && a < INT64_MAX / b)))
    return true;
  *out = a * b;
  return false;
#endif
}

#endif /* SHELL_BITS_INTERNAL_H */
