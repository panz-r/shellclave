/* The portable branches of shell_bits_internal.h: what a compiler without the
 * GNU builtins runs. Each is checked against a plain loop, and the multiply
 * overflow check against an exact product of the magnitudes. */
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

/* The exact product of two 64-bit values, in 32-bit halves. */
static void reference_product(uint64_t a, uint64_t b, uint64_t *high,
                              uint64_t *low) {
  const uint64_t base = UINT64_C(1) << 32;
  uint64_t a0 = a % base, a1 = a / base, b0 = b % base, b1 = b / base;
  uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
  uint64_t middle = p01 + p10, middle_carry = middle < p01;
  uint64_t sum = p00 + (middle % base) * base, low_carry = sum < p00;
  *low = sum;
  *high = p11 + middle / base + low_carry + middle_carry * base;
}

/* Sign and magnitude, so that it shares no division with the helper. */
static bool reference_multiply(int64_t a, int64_t b, int64_t *out) {
  uint64_t magnitude_a = a < 0 ? UINT64_C(0) - (uint64_t)a : (uint64_t)a;
  uint64_t magnitude_b = b < 0 ? UINT64_C(0) - (uint64_t)b : (uint64_t)b;
  bool negative = (a < 0) != (b < 0);
  uint64_t high, low;
  reference_product(magnitude_a, magnitude_b, &high, &low);
  uint64_t limit = (UINT64_C(1) << 63) - (negative ? 0u : 1u);
  if (high || low > limit)
    return false;
  if (!negative)
    *out = (int64_t)low;
  else if (low == UINT64_C(1) << 63)
    *out = INT64_MIN;
  else
    *out = -(int64_t)low;
  return true;
}

static uint64_t state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t next(void) {
  state ^= state << 13;
  state ^= state >> 7;
  state ^= state << 17;
  return state;
}

static int64_t as_signed(uint64_t value) {
  union {
    uint64_t unsigned_value;
    int64_t signed_value;
  } bits = {value};
  return bits.signed_value;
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

static void check_multiply(int64_t a, int64_t b) {
  const int64_t untouched = INT64_C(0x5555555555555555);
  int64_t expected = 0, actual = untouched;
  bool fits = reference_multiply(a, b, &expected);
  CHECK(shell_mul_overflow64(a, b, &actual) == !fits);
  CHECK(fits ? actual == expected : actual == untouched);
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

static void test_multiply_corners(void) {
  static const int64_t corners[] = {
      0, 1, -1, 2, -2, 3, -3, INT64_MAX, INT64_MAX - 1, INT64_MIN,
      INT64_MIN + 1,
      /* The last value whose square is below 2^63, and the first above. */
      INT64_C(3037000499), INT64_C(3037000500), INT64_C(-3037000499),
      INT64_C(-3037000500), INT64_C(1) << 32, -(INT64_C(1) << 32),
      INT64_C(1) << 62, -(INT64_C(1) << 62)};
  for (size_t i = 0; i < sizeof(corners) / sizeof(corners[0]); ++i)
    for (size_t j = 0; j <= i; ++j)
      check_multiply(corners[i], corners[j]);
}

static void test_multiply_powers(void) {
  for (unsigned i = 0; i < 63; ++i)
    for (unsigned j = 0; j < 63; ++j) {
      int64_t a = INT64_C(1) << i, b = INT64_C(1) << j;
      check_multiply(a, b);
      check_multiply(-a, b);
      check_multiply(a, -b);
      check_multiply(-a, -b);
    }
}

static void test_multiply_small(void) {
  for (int64_t a = -300; a <= 300; ++a)
    for (int64_t b = -300; b <= 300; ++b)
      check_multiply(a, b);
}

static void test_multiply_random(void) {
  for (unsigned round = 0; round < 200000; ++round) {
    int64_t a = as_signed(next()), b = as_signed(next());
    check_multiply(a, b);
    check_multiply(a >> (unsigned)(next() % 64u), b);
    check_multiply(a >> (unsigned)(next() % 64u),
                   b >> (unsigned)(next() % 32u));
  }
}

int main(void) {
  test_single_bits();
  test_bit_runs();
  test_ctz32();
  test_random_values();
  test_multiply_corners();
  test_multiply_powers();
  test_multiply_small();
  test_multiply_random();
  return 0;
}
