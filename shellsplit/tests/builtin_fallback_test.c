/* The portable branches of shell_bits_internal.h: what a compiler without the
 * GNU builtins runs. Each is checked against a plain loop. */
#define SHELL_BIT_BUILTINS 0
#include "shell_bits_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#if SHELL_BIT_BUILTINS
#error "This suite compiles the portable branches."
#endif

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "fallback check failed at %d: %s\n", __LINE__,           \
              #condition);                                                     \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

static unsigned reference_ctz64(uint64_t value) {
  unsigned zeros = 0;
  while (!(value >> zeros & 1u))
    ++zeros;
  return zeros;
}

static unsigned reference_clz64(uint64_t value) {
  unsigned zeros = 0;
  while (!(value >> (63u - zeros) & 1u))
    ++zeros;
  return zeros;
}

static unsigned reference_popcount64(uint64_t value) {
  unsigned count = 0;
  for (; value; value >>= 1)
    count += (unsigned)(value & 1u);
  return count;
}

static uint64_t state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t next(void) {
  state ^= state << 13;
  state ^= state >> 7;
  state ^= state << 17;
  return state;
}

static void check_bits(uint64_t value) {
  if (value) {
    CHECK(shell_ctz64(value) == reference_ctz64(value));
    CHECK(shell_clz64(value) == reference_clz64(value));
  }
  CHECK(shell_popcount64(value) == reference_popcount64(value));
  if (value & UINT32_MAX) {
    CHECK(shell_ctz32((uint32_t)value) == reference_ctz64(value));
    check_bits(value << 32);
    uint32_t upper = (uint32_t)(value >> 32) | (UINT32_C(1) << 31);
    CHECK(shell_ctz32(upper) == reference_ctz64(upper));
  }
}

static void test_single_bits(void) {
  CHECK(shell_popcount64(0) == 0);
  for (unsigned bit = 0; bit < 64; ++bit) {
    uint64_t value = UINT64_C(1) << bit;
    CHECK(shell_ctz64(value) == bit);
    CHECK(shell_clz64(value) == 63u - bit);
    CHECK(shell_popcount64(value) == 1);
  }
}

/* Every pair of a lowest and a highest set bit, with interior bits between
 * them. */
static void test_bit_runs(void) {
  for (unsigned low = 0; low < 64; ++low)
    for (unsigned high = low; high < 64; ++high) {
      uint64_t value = (UINT64_C(1) << low) | (UINT64_C(1) << high);
      for (unsigned bit = low + 1u; bit < high; bit += 5u)
        value |= UINT64_C(1) << bit;
      CHECK(shell_ctz64(value) == low);
      CHECK(shell_clz64(value) == 63u - high);
      check_bits(value);
    }
}

/* A lowest set bit in either half of a 32-bit value, over every pattern of
 * the bits below it. */
static void test_ctz32(void) {
  for (uint32_t low = 0; low <= UINT16_MAX; ++low) {
    uint32_t value = low | UINT32_C(0x80000000);
    CHECK(shell_ctz32(value) == reference_ctz64(value));
    value = (low << 16) | UINT32_C(0x10000);
    CHECK(shell_ctz32(value) == reference_ctz64(value));
  }
}

static void test_random_values(void) {
  for (unsigned round = 0; round < 20000; ++round) {
    uint64_t value = next();
    check_bits(value);
    check_bits(value & next());
    check_bits(next() << 32);
    check_bits(value & (next() | next()));
  }
}

int main(void) {
  test_single_bits();
  test_bit_runs();
  test_ctz32();
  test_random_values();
  return 0;
}
