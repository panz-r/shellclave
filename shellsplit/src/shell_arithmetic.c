#include "shell_arithmetic_internal.h"
#include "shell_bits_internal.h"
#include "shell_builtin_internal.h"
#include "shell_conditional_internal.h"
#include "shell_source_internal.h"
#include "shell_word_internal.h"

typedef struct {
  const char *source;
  size_t length, position;
  bool valid;
  bool uncertain_expansion;
  bool scalar_names, references, evaluating, mutation;
  shell_arithmetic_reference_fn visitor;
  shell_arithmetic_lookup_fn lookup;
  void *context;
} arithmetic_parser_t;

typedef struct {
  bool known;
  /* Bash returns -2^63 or +2^63 for the guarded division, depending
   * on intmax_t width. This is narrower than a general nonzero fact. */
  bool boundary_quotient;
  bool nonzero;
  /* The value is defined but its truth is not established. */
  bool defined;
  /* A defined inexact Boolean holds either zero or one. */
  bool boolean;
  /* A defined inexact value in the nonnegative interval [0,2]. */
  bool upper_two;
  /* A defined inexact value in the nonpositive interval [-2,0]. */
  bool lower_two;
  /* Optional low-bit proof for a defined, inexact result. Zero means absent. */
  enum { PARITY_UNKNOWN, PARITY_EVEN, PARITY_ODD } parity;
  /* For a nonzero inexact value, value may hold its positive magnitude. */
  bool magnitude_known;
  int64_t value;
} arithmetic_value_t;

typedef enum {
  OP_OR,
  OP_AND,
  OP_BITOR,
  OP_XOR,
  OP_BITAND,
  OP_EQ,
  OP_NE,
  OP_LE,
  OP_GE,
  OP_LEFT,
  OP_RIGHT,
  OP_LT,
  OP_GT,
  OP_ADD,
  OP_SUB,
  OP_POWER,
  OP_MUL,
  OP_DIV,
  OP_MOD,
} arithmetic_operator_t;

static const struct {
  const char *text;
  unsigned precedence;
  bool right;
  arithmetic_operator_t op;
} operators[] = {
    {"||", 1, false, OP_OR},    {"&&", 2, false, OP_AND},
    {"|", 3, false, OP_BITOR},  {"^", 4, false, OP_XOR},
    {"&", 5, false, OP_BITAND}, {"==", 6, false, OP_EQ},
    {"!=", 6, false, OP_NE},    {"<=", 7, false, OP_LE},
    {">=", 7, false, OP_GE},    {"<<", 8, false, OP_LEFT},
    {">>", 8, false, OP_RIGHT}, {"<", 7, false, OP_LT},
    {">", 7, false, OP_GT},     {"+", 9, false, OP_ADD},
    {"-", 9, false, OP_SUB},    {"**", 11, true, OP_POWER},
    {"*", 10, false, OP_MUL},   {"/", 10, false, OP_DIV},
    {"%", 10, false, OP_MOD},
};

/* Bash arithmetic skips only space, tab and LF, after removing backslash-LF.
 * CR, VT and FF are significant bytes and must reach grammar rejection.
 * Cursor and output storage are established by the arithmetic boundary. */
static SHELL_NONNULL(1) void skip_space(arithmetic_parser_t *p) {
  for (;;) {
    if (!p->valid || shell_source_resource_error() != SHELL_OK) {
      p->valid = false;
      return;
    }
    p->position = shell_source_skip_escaped_line_endings_cancellable(
        p->source, p->length, p->position);
    if (shell_source_resource_error() != SHELL_OK) {
      p->valid = false;
      return;
    }
    if (p->position == p->length ||
        !shell_source_space((unsigned char)p->source[p->position]))
      return;
    size_t start = p->position;
    size_t end = start + shell_source_work_probe_limit(p->length - start);
    while (p->position < end &&
           shell_source_space((unsigned char)p->source[p->position]))
      ++p->position;
    SHELL_SOURCE_WORD_SCAN(p->position - start);
  }
}

static SHELL_NONNULL(1, 2) bool match(arithmetic_parser_t *p,
                                      const char *text) {
  if (!p->valid || shell_source_resource_error() != SHELL_OK) {
    p->valid = false;
    return false;
  }
  size_t saved = p->position;
  for (size_t i = 0; text[i]; ++i) {
    SHELL_SOURCE_WORD_SCAN(1);
    p->position = shell_source_skip_escaped_line_endings_cancellable(
        p->source, p->length, p->position);
    if (shell_source_resource_error() != SHELL_OK) {
      p->position = saved;
      p->valid = false;
      return false;
    }
    if (p->position == p->length || p->source[p->position] != text[i]) {
      p->position = saved;
      return false;
    }
    ++p->position;
  }
  return true;
}

static arithmetic_value_t known(int64_t value) {
  return (arithmetic_value_t){.known = true, .value = value};
}

static int64_t signed_bits(uint64_t bits) {
  return bits <= INT64_MAX ? (int64_t)bits : -1 - (int64_t)(UINT64_MAX - bits);
}

static SHELL_NONNULL(3) bool multiply(int64_t a, int64_t b, int64_t *out);

/* The shared lexical scanner establishes valid digits, radix and extent.
 * Conversion supplies proof facts without deriving that metadata again. */
static SHELL_NONNULL(1) arithmetic_value_t number(arithmetic_parser_t *p) {
  shell_source_arithmetic_number_t literal;
  if (!shell_source_scan_arithmetic_number(p->source, p->length, p->position,
                                           &literal)) {
    p->valid = false;
    return (arithmetic_value_t){0};
  }
  unsigned base = literal.base;
  uint64_t max_prefix = (uint64_t)INT64_MAX / base;
  unsigned max_digit = (unsigned)((uint64_t)INT64_MAX % base);
  int64_t value = 0;
  bool fits = true;
  for (size_t i = literal.digits; i < literal.after;) {
    SHELL_SOURCE_WORD_SCAN(1);
    i = shell_source_skip_escaped_line_endings_cancellable(p->source,
                                                           literal.after, i);
    if (shell_source_resource_error() != SHELL_OK) {
      p->valid = false;
      return (arithmetic_value_t){0};
    }
    if (i == literal.after)
      break;
    unsigned char c = (unsigned char)p->source[i++];
    if (!fits)
      continue;
    unsigned digit = c >= '0' && c <= '9'   ? (unsigned)(c - '0')
                     : c >= 'a' && c <= 'z' ? 10u + c - 'a'
                     : c >= 'A' && c <= 'Z' ? (base <= 36 ? 10u : 36u) + c - 'A'
                     : c == '@'             ? 62u
                                            : 63u;
    if ((uint64_t)value < max_prefix ||
        ((uint64_t)value == max_prefix && digit <= max_digit))
      value = (int64_t)((uint64_t)value * base + digit);
    else
      fits = false;
  }
  p->position = literal.after;
  return (arithmetic_value_t){.known = fits, .value = fits ? value : 0};
}

static SHELL_NONNULL(3) bool multiply(int64_t a, int64_t b, int64_t *out) {
  return !shell_mul_overflow64(a, b, out);
}

static bool truth_known(arithmetic_value_t value) {
  return value.known || value.boundary_quotient || value.nonzero;
}

static bool evaluation_defined(arithmetic_value_t value) {
  return truth_known(value) || value.defined;
}

static bool boolean_range(arithmetic_value_t value) {
  return value.boolean ||
         (value.known && (value.value == 0 || value.value == 1));
}

static bool truth_nonzero(arithmetic_value_t value) {
  return value.boundary_quotient || value.nonzero ||
         (value.known && value.value != 0);
}

/* The sign of a fixed magnitude does not change parity. */
static arithmetic_value_t nonzero_magnitude(uint64_t magnitude) {
  return (arithmetic_value_t){
      .nonzero = true, .parity = (magnitude & 1) ? PARITY_ODD : PARITY_EVEN};
}

/* Used only for positive magnitudes representable in int64_t. */
static arithmetic_value_t signed_magnitude(uint64_t magnitude) {
  arithmetic_value_t result = nonzero_magnitude(magnitude);
  result.magnitude_known = true;
  result.value = (int64_t)magnitude;
  return result;
}

static uint64_t defined_magnitude(arithmetic_value_t value) {
  if (value.known) {
    uint64_t bits = (uint64_t)value.value;
    return value.value < 0 ? UINT64_C(0) - bits : bits;
  }
  if (value.boundary_quotient)
    return UINT64_C(1) << 63;
  return (uint64_t)value.value;
}

static bool magnitude_known(arithmetic_value_t value) {
  return value.known || value.boundary_quotient || value.magnitude_known;
}

static int parity(arithmetic_value_t value) {
  if (value.known)
    return ((uint64_t)value.value & 1) ? PARITY_ODD : PARITY_EVEN;
  return value.boundary_quotient ? PARITY_EVEN : value.parity;
}

static arithmetic_value_t binary_value(arithmetic_operator_t op,
                                       arithmetic_value_t left,
                                       arithmetic_value_t right) {
  /* The executor has one integer width, so these two quotients
   * coincide even when neither has a portable exact value. */
  if (left.boundary_quotient && right.boundary_quotient) {
    if (op == OP_BITAND || op == OP_BITOR)
      return left;
    /* The shared value is nonzero, making self-division exact. */
    if (op == OP_DIV)
      return known(1);
    if (op == OP_SUB || op == OP_XOR || op == OP_MOD)
      return known(0);
  }
  /* The divisor has magnitude 2^63 at every executor width.
   * Truncation yields zero for a smaller numerator, or signed
   * one for the equally large numerator (depending on width). */
  if (right.boundary_quotient && left.known) {
    if (op == OP_DIV)
      return left.value == INT64_MIN ? signed_magnitude(1) : known(0);
    if (op == OP_MOD)
      return known(left.value == INT64_MIN ? 0 : left.value);
  }
  if (op == OP_DIV && left.boundary_quotient && right.known) {
    if (right.value == 1)
      return left;
    /* At width 64 Bash's guard keeps INT64_MIN; at larger widths
     * the actual +2^63 divided by -1 is also INT64_MIN. */
    if (right.value == -1)
      return known(INT64_MIN);
    /* Every other signed 64-bit nonzero divisor has magnitude at
     * most that of the dividend, so truncation cannot give zero. */
    if (right.value) {
      uint64_t magnitude = (uint64_t)right.value;
      if (right.value < 0)
        magnitude = UINT64_C(0) - magnitude;
      return signed_magnitude((UINT64_C(1) << 63) / magnitude);
    }
  }
  if (op == OP_MOD && left.boundary_quotient && right.known) {
    /* Either sign of 2^63 is divisible by every representable power
     * of two. Take the divisor's magnitude without negating INT64_MIN. */
    uint64_t magnitude = (uint64_t)right.value;
    if (right.value < 0)
      magnitude = UINT64_C(0) - magnitude;
    if (magnitude) {
      uint64_t remainder = (UINT64_C(1) << 63) % magnitude;
      return remainder ? signed_magnitude(remainder) : known(0);
    }
  }
  /* The quotient has only bit 63 set: at width 64 it is the
   * signed minimum, while at larger widths it is positive 2^63.
   * In either case an exact signed 64-bit mask sets bit 63 iff negative. */
  if (op == OP_BITAND) {
    if (left.boundary_quotient && right.known)
      return right.value < 0 ? left : known(0);
    if (right.boundary_quotient && left.known)
      return left.value < 0 ? right : known(0);
  }
  if (op == OP_OR || op == OP_AND) {
    if (!evaluation_defined(left) || !evaluation_defined(right))
      return (arithmetic_value_t){0};
    /* An absorbing Boolean on either side fixes a defined result. */
    bool is_or = op == OP_OR;
    if ((truth_known(left) && truth_nonzero(left) == is_or) ||
        (truth_known(right) && truth_nonzero(right) == is_or))
      return known(is_or);
    if (!truth_known(left) || !truth_known(right))
      return (arithmetic_value_t){.defined = true, .boolean = true};
    return known(op == OP_OR ? truth_nonzero(left) || truth_nonzero(right)
                             : truth_nonzero(left) && truth_nonzero(right));
  }
  if (!left.known || !right.known) {
    if (op == OP_BITAND) {
      if (left.known && left.value == 1 && parity(right) != PARITY_UNKNOWN)
        return known(parity(right) == PARITY_ODD);
      if (right.known && right.value == 1 && parity(left) != PARITY_UNKNOWN)
        return known(parity(left) == PARITY_ODD);
    }
    /* Both operands must evaluate successfully even if zero
     * annihilates the result of the operation. */
    if ((op == OP_MUL || op == OP_BITAND) &&
        ((left.known && left.value == 0 && evaluation_defined(right)) ||
         (right.known && right.value == 0 && evaluation_defined(left))))
      return known(0);
    /* Preserve the original value or status fact through an identity,
     * not through a reassociation which could overflow. */
    if (right.known && evaluation_defined(left) &&
        ((right.value == 0 &&
          (op == OP_ADD || op == OP_SUB || op == OP_BITOR || op == OP_XOR)) ||
         (right.value == 1 && (op == OP_MUL || op == OP_DIV))))
      return left;
    if (left.known && evaluation_defined(right) &&
        ((left.value == 0 &&
          (op == OP_ADD || op == OP_BITOR || op == OP_XOR)) ||
         (left.value == 1 && op == OP_MUL)))
      return right;
    if (op == OP_BITAND &&
        ((left.lower_two && right.known && right.value == -2) ||
         (right.lower_two && left.known && left.value == -2))) {
      arithmetic_value_t bound = left.lower_two ? left : right;
      if (truth_nonzero(bound))
        return known(-2);
      return (arithmetic_value_t){
          .defined = true, .lower_two = true, .parity = PARITY_EVEN};
    }
    if (op == OP_BITAND && left.lower_two && right.lower_two) {
      /* All nonzero members of [-2,0] share every high set bit. */
      bool nonzero = truth_nonzero(left) && truth_nonzero(right);
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .defined = !nonzero,
          .nonzero = nonzero,
          .lower_two = true,
          .parity = a == PARITY_EVEN || b == PARITY_EVEN ? PARITY_EVEN
                    : a == PARITY_ODD && b == PARITY_ODD ? PARITY_ODD
                                                         : PARITY_UNKNOWN};
    }
    /* The only difference between -1 and -2 is bit zero. Either
     * value leaves a defined operand with a clear low bit unchanged. */
    if (op == OP_BITAND) {
      if (left.lower_two && truth_nonzero(left) && evaluation_defined(right) &&
          parity(right) == PARITY_EVEN)
        return right;
      if (right.lower_two && truth_nonzero(right) && evaluation_defined(left) &&
          parity(left) == PARITY_EVEN)
        return left;
    }
    /* Both -1 and -2 have all bits above bit zero set. A positive
     * mask greater than one retains at least one of those bits. */
    if (op == OP_BITAND && ((left.lower_two && truth_nonzero(left) &&
                             right.known && right.value > 1) ||
                            (right.lower_two && truth_nonzero(right) &&
                             left.known && left.value > 1)))
      return (arithmetic_value_t){.nonzero = true};
    /* A negative mask retains the sign bit of a strictly negative
     * small operand. Its low bit survives only if both low bits are set. */
    if (op == OP_BITAND && ((left.lower_two && truth_nonzero(left) &&
                             right.known && right.value < -2) ||
                            (right.lower_two && truth_nonzero(right) &&
                             left.known && left.value < -2))) {
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .nonzero = true,
          .parity = a == PARITY_EVEN || b == PARITY_EVEN ? PARITY_EVEN
                    : a == PARITY_ODD && b == PARITY_ODD ? PARITY_ODD
                                                         : PARITY_UNKNOWN};
    }
    /* Odd operands share a set low bit. Keep this after exact masks
     * and identities so stronger facts are not replaced. */
    if (op == OP_BITAND && parity(left) == PARITY_ODD &&
        parity(right) == PARITY_ODD && !(left.known && left.value == -1) &&
        !(right.known && right.value == -1))
      return nonzero_magnitude(1);
    /* The all-ones mask changes neither the value nor its proof. */
    if (op == OP_BITAND) {
      if (left.known && left.value == -1 && evaluation_defined(right))
        return right;
      if (right.known && right.value == -1 && evaluation_defined(left))
        return left;
    }
    /* OR with all ones gives the exact signed value -1. */
    if (op == OP_BITOR &&
        ((left.known && left.value == -1 && evaluation_defined(right)) ||
         (right.known && right.value == -1 && evaluation_defined(left))))
      return known(-1);
    /* The only bit a Boolean can set is already set in an odd mask. */
    if (op == OP_BITOR) {
      /* Only bit zero can differ from an all-ones value. */
      if (left.lower_two && truth_nonzero(left) && right.known)
        return parity(right) == PARITY_ODD ? known(-1) : left;
      if (right.lower_two && truth_nonzero(right) && left.known)
        return parity(left) == PARITY_ODD ? known(-1) : right;
      if (left.boolean && parity(right) == PARITY_ODD)
        return right;
      if (right.boolean && parity(left) == PARITY_ODD)
        return left;
      /* The only even values in [-2,0] are -2 and zero. */
      if ((left.lower_two && parity(left) == PARITY_EVEN && right.known &&
           right.value == -2) ||
          (right.lower_two && parity(right) == PARITY_EVEN && left.known &&
           left.value == -2))
        return known(-2);
      if ((left.lower_two && right.known && right.value == -2) ||
          (right.lower_two && left.known && left.value == -2))
        return (arithmetic_value_t){.nonzero = true,
                                    .lower_two = true,
                                    .parity =
                                        parity(left.lower_two ? left : right)};
      /* Every possible set bit of [0,2] is already set in this mask. */
      if (left.upper_two && right.known && ((uint64_t)right.value & 3u) == 3u)
        return right;
      if (right.upper_two && left.known && ((uint64_t)left.value & 3u) == 3u)
        return left;
      /* An even member of that interval can only set bit one. */
      if (left.upper_two && parity(left) == PARITY_EVEN && right.known &&
          ((uint64_t)right.value & 2u))
        return right;
      if (right.upper_two && parity(right) == PARITY_EVEN && left.known &&
          ((uint64_t)left.value & 2u))
        return left;
    }
    if (op == OP_BITOR && left.lower_two && right.lower_two) {
      /* OR combines any two members of [-2,0] within the same interval. */
      bool nonzero = truth_nonzero(left) || truth_nonzero(right);
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .defined = !nonzero,
          .nonzero = nonzero,
          .lower_two = true,
          .parity = a == PARITY_ODD || b == PARITY_ODD     ? PARITY_ODD
                    : a == PARITY_EVEN && b == PARITY_EVEN ? PARITY_EVEN
                                                           : PARITY_UNKNOWN};
    }
    /* OR cannot clear any set bit of -1 or -2. An arbitrary defined
     * operand can change only the low bit of this negative mask. */
    if (op == OP_BITOR) {
      bool reverse = right.lower_two && truth_nonzero(right);
      arithmetic_value_t negative = reverse ? right : left;
      arithmetic_value_t other = reverse ? left : right;
      if (negative.lower_two && truth_nonzero(negative) &&
          evaluation_defined(other)) {
        int a = parity(negative), b = parity(other);
        if (a == PARITY_ODD || b == PARITY_ODD)
          return known(-1);
        if (a == PARITY_EVEN && b == PARITY_EVEN)
          return known(-2);
        return (arithmetic_value_t){.nonzero = true, .lower_two = true};
      }
    }
    /* OR cannot clear a set bit, but both inputs must be defined. */
    if (op == OP_BITOR && evaluation_defined(left) &&
        evaluation_defined(right) &&
        (truth_nonzero(left) || truth_nonzero(right)))
      return (arithmetic_value_t){
          .nonzero = true,
          .upper_two = left.upper_two && right.upper_two &&
                       parity(left) == PARITY_EVEN &&
                       parity(right) == PARITY_EVEN,
          .parity =
              parity(left) == PARITY_ODD || parity(right) == PARITY_ODD
                  ? PARITY_ODD
              : parity(left) == PARITY_EVEN && parity(right) == PARITY_EVEN
                  ? PARITY_EVEN
                  : PARITY_UNKNOWN};
    /* The nonpositive small interval excludes the signed minimum. */
    if (((op == OP_DIV || op == OP_MUL) && left.lower_two && right.known &&
         right.value == -1) ||
        (op == OP_MUL && right.lower_two && left.known && left.value == -1)) {
      arithmetic_value_t bound = left.lower_two ? left : right;
      bool nonzero = truth_nonzero(bound);
      return (arithmetic_value_t){.defined = !nonzero,
                                  .nonzero = nonzero,
                                  .upper_two = true,
                                  .parity = parity(bound)};
    }
    /* Reflect [0,2]; neither sign reaches the signed minimum. */
    if (op == OP_MUL && ((left.upper_two && right.known && right.value == -1) ||
                         (right.upper_two && left.known && left.value == -1))) {
      arithmetic_value_t bound = left.upper_two ? left : right;
      bool nonzero = truth_nonzero(bound);
      return (arithmetic_value_t){.defined = !nonzero,
                                  .nonzero = nonzero,
                                  .lower_two = true,
                                  .parity = parity(bound)};
    }
    /* A Boolean times either signed two is even and stays within
     * the corresponding small interval. */
    if (op == OP_MUL && ((left.boolean && right.known &&
                          (right.value == 2 || right.value == -2)) ||
                         (right.boolean && left.known &&
                          (left.value == 2 || left.value == -2)))) {
      arithmetic_value_t bit = left.boolean ? left : right;
      int64_t scale = left.boolean ? right.value : left.value;
      if (truth_nonzero(bit))
        return known(scale);
      return (arithmetic_value_t){.defined = true,
                                  .upper_two = scale > 0,
                                  .lower_two = scale < 0,
                                  .parity = PARITY_EVEN};
    }
    /* Multiplication by either zero or one cannot overflow. */
    if (op == OP_MUL) {
      if (left.boolean && right.boolean)
        return (arithmetic_value_t){.defined = true, .boolean = true};
      if ((left.boolean && right.lower_two) ||
          (right.boolean && left.lower_two))
        return (arithmetic_value_t){.defined = true,
                                    .lower_two = true,
                                    .parity =
                                        parity(left) == PARITY_EVEN ||
                                                parity(right) == PARITY_EVEN
                                            ? PARITY_EVEN
                                            : PARITY_UNKNOWN};
      if ((left.boolean && evaluation_defined(right)) ||
          (right.boolean && evaluation_defined(left)))
        return (arithmetic_value_t){
            .upper_two = left.upper_two || right.upper_two,
            .defined = true,
            .parity =
                parity(left) == PARITY_EVEN || parity(right) == PARITY_EVEN
                    ? PARITY_EVEN
                    : PARITY_UNKNOWN};
    }
    if (op == OP_MUL && (left.upper_two || left.lower_two) &&
        (right.upper_two || right.lower_two)) {
      bool nonzero = truth_nonzero(left) && truth_nonzero(right);
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .defined = !nonzero,
          .nonzero = nonzero,
          .parity = a == PARITY_EVEN || b == PARITY_EVEN ? PARITY_EVEN
                    : a == PARITY_ODD && b == PARITY_ODD ? PARITY_ODD
                                                         : PARITY_UNKNOWN};
    }
    /* Both signs of a bounded product fit every supported width. */
    if (op == OP_MUL && magnitude_known(left) && magnitude_known(right)) {
      uint64_t a = defined_magnitude(left), b = defined_magnitude(right);
      if (b != 0 && a <= INT64_MAX / b)
        return a ? signed_magnitude(a * b) : known(0);
    }
    bool small_left = left.upper_two || left.lower_two;
    bool small_right = right.upper_two || right.lower_two;
    if (op == OP_MUL &&
        ((small_left && right.known) || (small_right && left.known))) {
      arithmetic_value_t bound = small_left ? left : right;
      int64_t n = small_left ? right.value : left.value;
      /* Bound the product at magnitude two, including the sign. */
      int64_t minimum = bound.lower_two ? -(INT64_MAX / 2) : INT64_MIN / 2;
      if (n >= minimum && n <= INT64_MAX / 2) {
        bool nonzero = truth_nonzero(bound);
        return (arithmetic_value_t){.defined = !nonzero,
                                    .nonzero = nonzero,
                                    .parity = n % 2 == 0 ? PARITY_EVEN
                                                         : parity(bound)};
      }
    }
    /* The sum is in [0,2] and the difference in [-1,1]. */
    if ((op == OP_ADD || op == OP_SUB) && left.boolean && right.boolean)
      return (arithmetic_value_t){.defined = true, .upper_two = op == OP_ADD};
    /* One minus either possible Boolean is another Boolean. */
    if (op == OP_SUB && left.known && left.value == 1 && right.boolean)
      return right;
    if (op == OP_ADD && ((left.lower_two && right.known && right.value == 2) ||
                         (right.lower_two && left.known && left.value == 2)))
      return (arithmetic_value_t){
          .defined = true,
          .boolean = truth_nonzero(left.lower_two ? left : right),
          .upper_two = !truth_nonzero(left.lower_two ? left : right),
          .parity = parity(left.lower_two ? left : right)};
    /* Translating either small interval by its width preserves its
     * low bit and places it on the opposite side of zero. */
    if ((op == OP_ADD &&
         ((left.upper_two && right.known && right.value == -2) ||
          (right.upper_two && left.known && left.value == -2)))) {
      arithmetic_value_t bound = left.upper_two ? left : right;
      return (arithmetic_value_t){
          .defined = true, .lower_two = true, .parity = parity(bound)};
    }
    if (op == OP_SUB && left.lower_two && right.known && right.value == -2)
      return (arithmetic_value_t){
          .defined = true, .upper_two = true, .parity = parity(left)};
    /* An even member of [0,2] is zero or two. Subtracting it from
     * one, or subtracting one from it, yields exactly magnitude one. */
    if (op == OP_SUB && ((left.upper_two && parity(left) == PARITY_EVEN &&
                          right.known && right.value == 1) ||
                         (right.upper_two && parity(right) == PARITY_EVEN &&
                          left.known && left.value == 1)))
      return signed_magnitude(1);
    /* An even member of [-2,0] is -2 or zero. Its difference
     * from -1 has magnitude one in either operand order. */
    if (op == OP_SUB && ((left.lower_two && parity(left) == PARITY_EVEN &&
                          right.known && right.value == -1) ||
                         (right.lower_two && parity(right) == PARITY_EVEN &&
                          left.known && left.value == -1)))
      return signed_magnitude(1);
    /* Reflecting the strict negative pair {-2,-1} about -1
     * produces a Boolean and flips its low bit. */
    if (op == OP_SUB && left.known && left.value == -1 && right.lower_two &&
        truth_nonzero(right)) {
      int bit = parity(right);
      if (bit != PARITY_UNKNOWN)
        return known(bit == PARITY_EVEN);
      return (arithmetic_value_t){.defined = true, .boolean = true};
    }
    /* Offsetting [1,2] down by one leaves a Boolean and flips parity. */
    if (((op == OP_SUB || op == OP_ADD) && left.upper_two &&
         truth_nonzero(left) && right.known &&
         right.value == (op == OP_SUB ? 1 : -1)) ||
        (op == OP_ADD && right.upper_two && truth_nonzero(right) &&
         left.known && left.value == -1)) {
      int bit = parity(left.upper_two ? left : right);
      if (bit != PARITY_UNKNOWN)
        return known(bit == PARITY_EVEN);
      return (arithmetic_value_t){.defined = true, .boolean = true};
    }
    /* One minus a member of [1,2] is either zero or -1. */
    if (op == OP_SUB && left.known && left.value == 1 && right.upper_two &&
        truth_nonzero(right)) {
      int bit = parity(right);
      if (bit != PARITY_UNKNOWN)
        return known(bit == PARITY_EVEN ? -1 : 0);
      return (arithmetic_value_t){.defined = true, .lower_two = true};
    }
    /* Two minus either member of [1,2] is Boolean. */
    if (op == OP_SUB && left.known && left.value == 2 && right.upper_two &&
        truth_nonzero(right)) {
      int bit = parity(right);
      if (bit != PARITY_UNKNOWN)
        return known(bit == PARITY_ODD);
      return (arithmetic_value_t){.defined = true, .boolean = true};
    }
    /* Reflect the interval around 1 without widening it. */
    if (op == OP_SUB && left.known && left.value == 2 &&
        (right.upper_two || right.boolean))
      return (arithmetic_value_t){.defined = true,
                                  .upper_two = true,
                                  .nonzero = right.boolean,
                                  .parity = parity(right)};
    if (op == OP_SUB && left.known && left.value == -2 && right.lower_two)
      return (arithmetic_value_t){
          .defined = true, .lower_two = true, .parity = parity(right)};
    if (op == OP_SUB && left.upper_two && right.known && right.value == 2)
      return (arithmetic_value_t){
          .defined = true, .lower_two = true, .parity = parity(left)};
    if (op == OP_SUB && left.upper_two && right.known && right.value == -1) {
      /* Adding one to [0,2] cannot overflow or give zero. */
      int bit = parity(left);
      return (arithmetic_value_t){.nonzero = true,
                                  .parity = bit == PARITY_EVEN ? PARITY_ODD
                                            : bit == PARITY_ODD
                                                ? PARITY_EVEN
                                                : PARITY_UNKNOWN};
    }
    if (((op == OP_ADD || op == OP_SUB) && left.lower_two && right.known &&
         right.value == (op == OP_ADD ? -1 : 1)) ||
        (op == OP_ADD && right.lower_two && left.known && left.value == -1)) {
      /* Shifting [-2,0] down by one excludes zero. */
      int bit = parity(left.lower_two ? left : right);
      return (arithmetic_value_t){.nonzero = true,
                                  .parity = bit == PARITY_EVEN ? PARITY_ODD
                                            : bit == PARITY_ODD
                                                ? PARITY_EVEN
                                                : PARITY_UNKNOWN};
    }
    /* The sum of two nonpositive small values cannot cancel. Between
     * them at least one must exclude zero before proving nonzero. */
    if (op == OP_ADD && left.lower_two && right.lower_two &&
        (truth_nonzero(left) || truth_nonzero(right))) {
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .nonzero = true,
          .parity = a == PARITY_UNKNOWN || b == PARITY_UNKNOWN ? PARITY_UNKNOWN
                    : a == b                                   ? PARITY_EVEN
                                                               : PARITY_ODD};
    }
    /* Nonnegative operands add without cancellation or overflow. */
    if (op == OP_ADD && (left.boolean || left.upper_two) &&
        (right.boolean || right.upper_two) &&
        (truth_nonzero(left) || truth_nonzero(right))) {
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .nonzero = true,
          .parity = a == PARITY_UNKNOWN || b == PARITY_UNKNOWN ? PARITY_UNKNOWN
                    : a == b                                   ? PARITY_EVEN
                                                               : PARITY_ODD};
    }
    /* Opposite small intervals meet only at zero, and subtraction
     * cannot overflow at their endpoints. */
    if (op == OP_SUB &&
        ((left.lower_two && (right.boolean || right.upper_two)) ||
         (right.lower_two && (left.boolean || left.upper_two))) &&
        (truth_nonzero(left) || truth_nonzero(right))) {
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .nonzero = true,
          .parity = a == PARITY_UNKNOWN || b == PARITY_UNKNOWN ? PARITY_UNKNOWN
                    : a == b                                   ? PARITY_EVEN
                                                               : PARITY_ODD};
    }
    /* A strictly negative small value plus one stays nonpositive
     * and cannot be less than -1. When its low bit is known the
     * input is precisely -2 or -1, so the sum is exact. */
    if (op == OP_ADD && ((left.lower_two && truth_nonzero(left) &&
                          right.known && right.value == 1) ||
                         (right.lower_two && truth_nonzero(right) &&
                          left.known && left.value == 1))) {
      int bit = parity(left.lower_two ? left : right);
      if (bit != PARITY_UNKNOWN)
        return known(bit == PARITY_EVEN ? -1 : 0);
      return (arithmetic_value_t){.defined = true, .lower_two = true};
    }
    /* With either sign, two small operands combine within [-4,4]. */
    if ((op == OP_ADD || op == OP_SUB) && (left.lower_two || right.lower_two) &&
        (left.boolean || left.upper_two || left.lower_two) &&
        (right.boolean || right.upper_two || right.lower_two)) {
      int a = parity(left), b = parity(right);
      bool odd = a != PARITY_UNKNOWN && b != PARITY_UNKNOWN && a != b;
      return (arithmetic_value_t){
          .defined = !odd,
          .nonzero = odd,
          .parity = a == PARITY_UNKNOWN || b == PARITY_UNKNOWN ? PARITY_UNKNOWN
                    : odd                                      ? PARITY_ODD
                                                               : PARITY_EVEN};
    }
    /* Both operations fit with small nonnegative operands. The
     * difference is in [-2,2] and the sum is in [0,4]. */
    if ((op == OP_ADD || op == OP_SUB) && (left.boolean || left.upper_two) &&
        (right.boolean || right.upper_two)) {
      int a = parity(left), b = parity(right);
      bool odd = a != PARITY_UNKNOWN && b != PARITY_UNKNOWN && a != b;
      return (arithmetic_value_t){
          .defined = !odd,
          .nonzero = odd,
          .parity = a == PARITY_UNKNOWN || b == PARITY_UNKNOWN ? PARITY_UNKNOWN
                    : odd                                      ? PARITY_ODD
                                                               : PARITY_EVEN};
    }
    /* Evaluate the two possible endpoints of an arithmetic
     * offset. Neither operation may cross the signed 64-bit bounds. */
    if ((op == OP_ADD || op == OP_SUB) &&
        ((left.known && right.boolean) || (right.known && left.boolean))) {
      int64_t n = left.known ? left.value : right.value;
      bool reflect = op == OP_SUB && left.boolean;
      bool descend = op == OP_SUB && right.boolean;
      /* For 0 - n and 1 - n, the extreme bound is n >= MIN+2. */
      if (reflect   ? n >= INT64_MIN + 2
          : descend ? n > INT64_MIN
                    : n < INT64_MAX) {
        int64_t first = reflect ? -n : n;
        int64_t second = descend ? first - 1 : first + 1;
        if (first != 0 && second != 0)
          return (arithmetic_value_t){.nonzero = true};
        return (arithmetic_value_t){.defined = true};
      }
    }
    if ((op == OP_ADD || op == OP_SUB) &&
        ((left.upper_two && right.known) || (right.upper_two && left.known))) {
      int64_t n = left.upper_two ? right.value : left.value;
      bool reflect = op == OP_SUB && left.upper_two;
      bool descend = op == OP_SUB && right.upper_two;
      if (reflect   ? n >= INT64_MIN + 3
          : descend ? n >= INT64_MIN + 2
                    : n <= INT64_MAX - 2) {
        int64_t first = reflect ? -n : n;
        int64_t last = descend ? first - 2 : first + 2;
        if ((first < 0 && last < 0) || (first > 0 && last > 0))
          return (arithmetic_value_t){.nonzero = true};
        return (arithmetic_value_t){.defined = true};
      }
    }
    /* Unequal operand magnitudes cannot cancel. Bound both
     * signs of the result before retaining even a truth-only proof. */
    if ((op == OP_ADD || op == OP_SUB) && magnitude_known(left) &&
        magnitude_known(right)) {
      uint64_t a = defined_magnitude(left), b = defined_magnitude(right);
      if (a != b && b <= INT64_MAX && a <= INT64_MAX - b) {
        if (a == 0)
          return signed_magnitude(b);
        /* Addition and subtraction share the XOR of operand low bits. */
        return nonzero_magnitude(a ^ b);
      }
    }
    /* The largest possible result is 2 << 61, still representable. */
    if (op == OP_LEFT && left.upper_two && right.known && right.value >= 0 &&
        right.value <= 61) {
      if (right.value == 0)
        return left;
      bool nonzero = truth_nonzero(left);
      return (arithmetic_value_t){
          .defined = !nonzero, .nonzero = nonzero, .parity = PARITY_EVEN};
    }
    /* A positive count in [1,2] shifts [0,2] into [0,1]. */
    if (op == OP_RIGHT && (left.boolean || left.upper_two) && right.upper_two &&
        truth_nonzero(right))
      return left.boolean
                 ? known(0)
                 : (arithmetic_value_t){.defined = true, .boolean = true};
    if (op == OP_RIGHT && left.upper_two) {
      if (right.boolean)
        return (arithmetic_value_t){.defined = true, .upper_two = true};
      if (right.known && right.value >= 0 && right.value < 64) {
        if (right.value == 0)
          return left;
        if (right.value == 1)
          return (arithmetic_value_t){.defined = true, .boolean = true};
        return known(0);
      }
    }
    /* Shifting zero or one by zero or one always stays in range.
     * A right shift also preserves the Boolean result interval. */
    if (left.boolean && right.boolean && (op == OP_LEFT || op == OP_RIGHT))
      return (arithmetic_value_t){.defined = true,
                                  .boolean = op == OP_RIGHT,
                                  .upper_two = op == OP_LEFT};
    if (op == OP_LEFT && left.upper_two && right.boolean) {
      bool nonzero = truth_nonzero(left);
      return (arithmetic_value_t){
          .defined = !nonzero,
          .nonzero = nonzero,
          .parity = parity(left) == PARITY_EVEN ? PARITY_EVEN : PARITY_UNKNOWN};
    }
    if (left.boolean && right.known && right.value >= 0 && right.value < 64 &&
        (op == OP_LEFT || op == OP_RIGHT)) {
      if (right.value == 0)
        return left;
      if (op == OP_RIGHT)
        return known(0);
      if (right.value < 63)
        return (arithmetic_value_t){.defined = true,
                                    .parity = PARITY_EVEN,
                                    .upper_two = right.value == 1};
    }
    /* Shifting by either one or two can only decrease an exact
     * nonnegative value. For values below four the result is Boolean. */
    if (op == OP_RIGHT && left.known && left.value >= 0 && left.value < 4 &&
        right.upper_two && truth_nonzero(right))
      return left.value < 2
                 ? known(0)
                 : (arithmetic_value_t){.defined = true, .boolean = true};
    /* A small nonnegative shift count is at most two. Preserve the
     * defined result only when the largest possible result fits. */
    if (right.upper_two) {
      if (op == OP_RIGHT && (left.boolean || left.upper_two))
        return left.boolean
                   ? (arithmetic_value_t){.defined = true, .boolean = true}
                   : (arithmetic_value_t){.defined = true, .upper_two = true};
      if (op == OP_LEFT && (left.boolean || left.upper_two)) {
        bool nonzero = truth_nonzero(left);
        return (arithmetic_value_t){.defined = !nonzero,
                                    .nonzero = nonzero,
                                    .parity = parity(left) == PARITY_EVEN
                                                  ? PARITY_EVEN
                                                  : PARITY_UNKNOWN};
      }
      if (left.known && left.value >= 0 &&
          (op == OP_RIGHT || (op == OP_LEFT && left.value <= INT64_MAX / 4))) {
        if (left.value == 0)
          return known(0);
        bool nonzero = op == OP_LEFT || left.value >= 4;
        int low = parity(left);
        /* All admissible shifts preserve the low bit only when each
         * source bit that can reach it is the same. A left shift can
         * preserve a known low bit only when that bit is already zero. */
        /* A strictly positive count excludes source bit zero. */
        int64_t selected = truth_nonzero(right) ? left.value >> 1 : left.value;
        int64_t mask = truth_nonzero(right) ? 3 : 7;
        bool same_right_bit = op == OP_RIGHT && ((selected & mask) == 0 ||
                                                 (selected & mask) == mask);
        return (arithmetic_value_t){
            .defined = !nonzero,
            .nonzero = nonzero,
            .parity = same_right_bit ? (selected & 1 ? PARITY_ODD : PARITY_EVEN)
                      : op == OP_LEFT && low == PARITY_EVEN ? PARITY_EVEN
                                                            : PARITY_UNKNOWN};
      }
    }
    /* Both Boolean shift counts are valid. Keep left shifts within
     * the signed range even for the larger possible count. */
    if (left.known && left.value >= 0 && right.boolean &&
        (op == OP_RIGHT || (op == OP_LEFT && left.value <= INT64_MAX / 2))) {
      if (left.value == 0)
        return known(0);
      if (op == OP_RIGHT && left.value == 1)
        return (arithmetic_value_t){.defined = true, .boolean = true};
      int low = parity(left);
      bool same_right_bit =
          op == OP_RIGHT && ((left.value & 1) == ((left.value >> 1) & 1));
      return (arithmetic_value_t){
          .nonzero = true,
          .parity = same_right_bit                        ? low
                    : op == OP_LEFT && low == PARITY_EVEN ? PARITY_EVEN
                                                          : PARITY_UNKNOWN};
    }
    /* Even the larger possible dividend is smaller than the divisor. */
    if ((op == OP_DIV || op == OP_MOD) && left.boolean &&
        magnitude_known(right) && defined_magnitude(right) > 1)
      return op == OP_DIV ? known(0) : left;
    if ((op == OP_DIV || op == OP_MOD) && left.upper_two &&
        magnitude_known(right) && defined_magnitude(right) > 2)
      return op == OP_DIV ? known(0) : left;
    if ((op == OP_DIV || op == OP_MOD) && left.lower_two &&
        magnitude_known(right) && defined_magnitude(right) > 2)
      return op == OP_DIV ? known(0) : left;
    /* Division of [0,2] by -2 yields either zero or -1. When the
     * dividend is Boolean, even its larger endpoint truncates to zero. */
    if (op == OP_DIV && right.known && right.value == -2) {
      if (left.boolean)
        return known(0);
      if (left.upper_two)
        return (arithmetic_value_t){.defined = true, .lower_two = true};
    }
    if (op == OP_DIV && left.upper_two && right.known && right.value == 2)
      return (arithmetic_value_t){.defined = true, .boolean = true};
    if (op == OP_DIV && left.lower_two && right.known &&
        (right.value == 2 || right.value == -2))
      return (arithmetic_value_t){.defined = true,
                                  .boolean = right.value < 0,
                                  .lower_two = right.value > 0};
    if (op == OP_DIV && left.lower_two && right.lower_two &&
        truth_nonzero(right))
      return (arithmetic_value_t){.defined = true, .upper_two = true};
    if (op == OP_DIV && truth_nonzero(right) &&
        ((left.lower_two && right.upper_two) ||
         (left.upper_two && right.lower_two)))
      return (arithmetic_value_t){.defined = true, .lower_two = true};
    if (op == OP_DIV && left.boolean && right.lower_two && truth_nonzero(right))
      return (arithmetic_value_t){.defined = true, .lower_two = true};
    if (op == OP_DIV && right.upper_two && truth_nonzero(right) &&
        (left.boolean || left.upper_two))
      return (arithmetic_value_t){.defined = true,
                                  .boolean = left.boolean,
                                  .upper_two = left.upper_two};
    /* This small dividend cannot hit the native minimum boundary. */
    if (op == OP_DIV && left.upper_two && right.known && right.value == -1) {
      bool nonzero = truth_nonzero(left);
      return (arithmetic_value_t){.defined = !nonzero,
                                  .nonzero = nonzero,
                                  .lower_two = true,
                                  .parity = parity(left)};
    }
    /* A nonzero even integer has magnitude at least two. */
    if (op == OP_DIV &&
        (left.boolean ||
         (left.known && (left.value == 1 || left.value == -1))) &&
        truth_nonzero(right) && parity(right) == PARITY_EVEN)
      return known(0);
    /* A nonzero small divisor has magnitude one or two. Both divide
     * an even value, regardless of either operand's sign. */
    if (op == OP_MOD && (right.lower_two || right.upper_two) &&
        truth_nonzero(right) && parity(left) == PARITY_EVEN)
      return known(0);
    /* Either admissible divisor magnitude (one or two) truncates an
     * exact unit dividend to zero or one in magnitude. */
    if (op == OP_DIV && left.known && (left.value == 1 || left.value == -1) &&
        (right.upper_two || right.lower_two) && truth_nonzero(right)) {
      bool nonnegative = (left.value == 1) == right.upper_two;
      return (arithmetic_value_t){
          .defined = true, .boolean = nonnegative, .lower_two = !nonnegative};
    }
    /* Divisors of magnitude one or two give quotients of magnitude
     * two or one, respectively, and their sign is known here. */
    if (op == OP_DIV && left.known && (left.value == 2 || left.value == -2) &&
        (right.upper_two || right.lower_two) && truth_nonzero(right)) {
      bool positive = (left.value == 2) == right.upper_two;
      return (arithmetic_value_t){
          .nonzero = true, .upper_two = positive, .lower_two = !positive};
    }
    /* A divisor of magnitude one or two cannot truncate a safe dividend
     * of magnitude at least two to zero; its sign need not be known. */
    if (op == OP_DIV && (right.upper_two || right.lower_two) &&
        truth_nonzero(right) && left.magnitude_known && left.value >= 2)
      return (arithmetic_value_t){.nonzero = true};
    /* A sign-ambiguous unit divisor preserves both zero/nonzero
     * and parity for small inputs, none of which is a signed minimum. */
    if (op == OP_DIV && right.magnitude_known && right.value == 1 &&
        (left.boolean || left.upper_two || left.lower_two)) {
      bool nonzero = truth_nonzero(left);
      return (arithmetic_value_t){
          .defined = !nonzero, .nonzero = nonzero, .parity = parity(left)};
    }
    /* Either sign of a unit divisor gives zero, including Bash's
     * defined native signed-minimum remainder modulo -1. */
    if (op == OP_MOD && right.magnitude_known && right.value == 1 &&
        evaluation_defined(left))
      return known(0);
    /* The divisor's sign never changes the signed remainder of an
     * exact dividend. The earlier unit rule guards the native minimum. */
    if (op == OP_MOD && left.known && right.magnitude_known && right.value > 1)
      return known(left.value % right.value);
    /* Bounded dividend magnitudes avoid the native minimum/-1 case.
     * Signs can change a nonzero result, but not its magnitude. */
    if ((op == OP_DIV || op == OP_MOD) && magnitude_known(left) &&
        magnitude_known(right)) {
      uint64_t a = defined_magnitude(left), b = defined_magnitude(right);
      if (a <= INT64_MAX && b != 0) {
        uint64_t result = op == OP_DIV ? a / b : a % b;
        return result ? signed_magnitude(result) : known(0);
      }
    }
    /* A proved nonzero divisor makes zero division and remainder exact. */
    if ((op == OP_DIV || op == OP_MOD) && left.known && left.value == 0 &&
        truth_nonzero(right))
      return known(0);
    /* Remainder modulo two depends on the dividend's low bit and
     * sign, not on the sign of a divisor with fixed magnitude two. */
    bool modulo_two =
        op == OP_MOD && magnitude_known(right) && defined_magnitude(right) == 2;
    if (modulo_two && left.lower_two) {
      if (parity(left) == PARITY_EVEN)
        return known(0);
      if (parity(left) == PARITY_ODD)
        return known(-1);
      return (arithmetic_value_t){.defined = true, .lower_two = true};
    }
    /* An even dividend has remainder zero modulo two. For odd
     * dividends only the remainder's sign depends on the dividend. */
    if (modulo_two) {
      if (parity(left) == PARITY_EVEN)
        return known(0);
      if (left.upper_two) {
        if (parity(left) == PARITY_ODD)
          return known(1);
        return (arithmetic_value_t){.defined = true, .boolean = true};
      }
      if (parity(left) == PARITY_ODD)
        return nonzero_magnitude(1);
    }
    /* Bash defines the signed-minimum remainder modulo -1. Thus
     * both unit divisors give zero for any defined dividend. */
    if (op == OP_MOD && evaluation_defined(left) && right.known &&
        (right.value == 1 || right.value == -1))
      return known(0);
    /* The exponent in [0,2] can trigger two squarings. A base of
     * magnitude at most two keeps even the unused final square in range. */
    if (op == OP_POWER && right.upper_two &&
        (left.boolean || left.upper_two || left.lower_two)) {
      bool nonzero = truth_nonzero(left);
      int bit = parity(left);
      /* Exponent zero instead contributes the odd result one. */
      if (!truth_nonzero(right) && bit == PARITY_EVEN)
        bit = PARITY_UNKNOWN;
      return (arithmetic_value_t){.defined = !nonzero,
                                  .nonzero = nonzero,
                                  .boolean = left.boolean,
                                  .parity = bit};
    }
    /* Check both possible squarings of an inexact signed base.
     * With exponent zero its power is one; a nonzero base therefore
     * remains nonzero in all three cases. */
    if (op == OP_POWER && left.magnitude_known && right.upper_two) {
      if (left.value == 1)
        return left;
      int64_t square, fourth;
      if (multiply(left.value, left.value, &square) &&
          multiply(square, square, &fourth))
        return (arithmetic_value_t){
            .nonzero = true,
            .parity = truth_nonzero(right)         ? parity(left)
                      : parity(left) == PARITY_ODD ? PARITY_ODD
                                                   : PARITY_UNKNOWN};
    }
    /* An exponent in [0,2] can trigger two squarings. Prove the
     * fourth power fits even when Bash does not use that square. */
    if (op == OP_POWER && left.known && right.upper_two) {
      if (left.value == 0)
        /* A possible zero exponent still contributes one. */
        return truth_nonzero(right)
                   ? known(0)
                   : (arithmetic_value_t){.defined = true, .boolean = true};
      if (left.value == 1)
        return known(1);
      /* Only exponent parity can change the sign. */
      if (left.value == -1) {
        int bit = parity(right);
        if (bit != PARITY_UNKNOWN)
          return known(bit == PARITY_ODD ? -1 : 1);
        return signed_magnitude(1);
      }
      int64_t square, fourth;
      if (multiply(left.value, left.value, &square) &&
          multiply(square, square, &fourth))
        return (arithmetic_value_t){
            .nonzero = true,
            .parity = parity(left) == PARITY_ODD ? PARITY_ODD
                      : truth_nonzero(right)     ? PARITY_EVEN
                                                 : PARITY_UNKNOWN};
    }
    if (op == OP_POWER && left.boolean && right.boolean)
      return (arithmetic_value_t){.defined = true, .boolean = true};
    /* The other possible exponent is one, with a final square at most four. */
    if (op == OP_POWER && left.upper_two && right.boolean) {
      bool nonzero = truth_nonzero(left);
      return (arithmetic_value_t){
          .defined = !nonzero, .nonzero = nonzero, .upper_two = true};
    }
    if (op == OP_POWER && left.lower_two && right.boolean) {
      bool nonzero = truth_nonzero(left);
      return (arithmetic_value_t){
          .defined = !nonzero,
          .nonzero = nonzero,
          .parity = parity(left) == PARITY_ODD ? PARITY_ODD : PARITY_UNKNOWN};
    }
    /* A Boolean exponent chooses one or a base of fixed nonzero
     * magnitude. Bash squares the base once for exponent one. */
    if (op == OP_POWER && left.magnitude_known && right.boolean) {
      int64_t square;
      if (multiply(left.value, left.value, &square))
        return (arithmetic_value_t){
            .nonzero = true,
            .parity = parity(left) == PARITY_ODD ? PARITY_ODD : PARITY_UNKNOWN};
    }
    /* Exponent zero gives one. Exponent one gives the base, but
     * Bash still squares it once within ipow. */
    if (op == OP_POWER && left.known && right.boolean) {
      int64_t square;
      if (left.value == 1)
        return known(1);
      if (left.value == 0)
        return (arithmetic_value_t){.defined = true, .boolean = true};
      if (multiply(left.value, left.value, &square))
        return left.value == -1
                   ? signed_magnitude(1)
                   : (arithmetic_value_t){.nonzero = true,
                                          .parity = parity(left) == PARITY_ODD
                                                        ? PARITY_ODD
                                                        : PARITY_UNKNOWN};
    }
    /* Zero and one are unchanged by every positive power. All
     * multiplications, including the executor's squarings, stay in range. */
    if (op == OP_POWER && left.boolean && right.known && right.value > 0)
      return left;
    /* The largest square for a base in [0,2] and an exponent at most
     * 31 is 2^32, including the final square Bash does not use. */
    if (op == OP_POWER && left.upper_two && right.known && right.value > 0 &&
        right.value <= 31) {
      if (right.value == 1)
        return left;
      bool nonzero = truth_nonzero(left);
      return (arithmetic_value_t){
          .defined = !nonzero, .nonzero = nonzero, .parity = parity(left)};
    }
    if (op == OP_POWER && left.lower_two && right.known && right.value > 0 &&
        right.value <= 31) {
      if (right.value == 1)
        return left;
      bool nonzero = truth_nonzero(left);
      return (arithmetic_value_t){
          .defined = !nonzero, .nonzero = nonzero, .parity = parity(left)};
    }
    /* A base of either sign with magnitude one can be squared
     * safely. A positive odd power preserves that same base. */
    if (op == OP_POWER && left.magnitude_known && left.value == 1 &&
        right.known && right.value > 0)
      return ((uint64_t)right.value & 1) ? left : known(1);
    /* Check every multiplication Bash performs, including the final
     * squaring in ipow. Only a positive even power fixes the sign. */
    if (op == OP_POWER && left.magnitude_known && right.known &&
        right.value > 0) {
      int64_t base = left.value, result = 1, exponent = right.value;
      do {
        if (((exponent & 1) && !multiply(result, base, &result)) ||
            !multiply(base, base, &base))
          return (arithmetic_value_t){0};
        exponent >>= 1;
      } while (exponent);
      return (right.value & 1) ? signed_magnitude((uint64_t)result)
                               : known(result);
    }
    /* Bash evaluates the base first, then returns one for exponent
     * zero without multiplying. An unresolved base may still fail. */
    if (op == OP_POWER && evaluation_defined(left) && right.known &&
        right.value == 0)
      return known(1);
    /* One executor width fixes both quotient values. */
    if (left.boundary_quotient && right.boundary_quotient) {
      switch (op) {
      case OP_EQ:
      case OP_LE:
      case OP_GE:
        return known(1);
      case OP_NE:
      case OP_LT:
      case OP_GT:
        return known(0);
      default:
        break;
      }
    }
    if ((op == OP_EQ || op == OP_NE) && magnitude_known(left) &&
        magnitude_known(right) &&
        defined_magnitude(left) != defined_magnitude(right))
      return known(op == OP_NE);
    /* Inexact magnitudes bound the value on both sides of zero.
     * An exact operand beyond that interval fixes the ordering. */
    if (op == OP_LT || op == OP_LE || op == OP_GT || op == OP_GE) {
      bool reverse = right.lower_two && (left.boolean || left.upper_two);
      if (reverse || (left.lower_two && (right.boolean || right.upper_two))) {
        bool forward = (op == OP_LT || op == OP_LE) != reverse;
        bool inclusive = op == OP_LE || op == OP_GE;
        /* Opposite signs meet only at zero. */
        if (truth_nonzero(left) || truth_nonzero(right) || forward == inclusive)
          return known(forward);
      }
      if ((left.boolean || left.upper_two) && right.known) {
        int hi = left.boolean ? 1 : 2;
        int lo = truth_nonzero(left) ? 1 : 0;
        if (op == OP_LT && (right.value <= lo || right.value > hi))
          return known(right.value > hi);
        if (op == OP_LE && (right.value < lo || right.value >= hi))
          return known(right.value >= hi);
        if (op == OP_GT && (right.value < lo || right.value >= hi))
          return known(right.value < lo);
        if (op == OP_GE && (right.value <= lo || right.value > hi))
          return known(right.value <= lo);
      }
      if ((right.boolean || right.upper_two) && left.known) {
        int hi = right.boolean ? 1 : 2;
        int lo = truth_nonzero(right) ? 1 : 0;
        if (op == OP_LT && (left.value < lo || left.value >= hi))
          return known(left.value < lo);
        if (op == OP_LE && (left.value <= lo || left.value > hi))
          return known(left.value <= lo);
        if (op == OP_GT && (left.value <= lo || left.value > hi))
          return known(left.value > hi);
        if (op == OP_GE && (left.value < lo || left.value >= hi))
          return known(left.value >= hi);
      }
      if ((left.lower_two && right.known) || (right.lower_two && left.known)) {
        bool reverse = right.lower_two;
        int64_t n = reverse ? left.value : right.value;
        int hi = truth_nonzero(reverse ? right : left) ? -1 : 0;
        bool less = (op == OP_LT || op == OP_LE) != reverse;
        bool closed = op == OP_LE || op == OP_GE;
        if (less) {
          if (hi < n || (closed && hi == n))
            return known(1);
          if (-2 > n || (!closed && -2 == n))
            return known(0);
        } else {
          if (-2 > n || (closed && -2 == n))
            return known(1);
          if (hi < n || (!closed && hi == n))
            return known(0);
        }
      }
      if (left.magnitude_known && right.known) {
        if (right.value > left.value || right.value < -left.value)
          return known((right.value > 0) == (op == OP_LT || op == OP_LE));
        if (right.value == left.value && (op == OP_LE || op == OP_GT))
          return known(op == OP_LE);
        if (right.value == -left.value && (op == OP_GE || op == OP_LT))
          return known(op == OP_GE);
      }
      if (right.magnitude_known && left.known) {
        if (left.value > right.value || left.value < -right.value)
          return known((left.value < 0) == (op == OP_LT || op == OP_LE));
        if (left.value == right.value && (op == OP_GE || op == OP_LT))
          return known(op == OP_GE);
        if (left.value == -right.value && (op == OP_LE || op == OP_GT))
          return known(op == OP_LE);
      }
    }
    /* Intervals of opposite sign can coincide only at zero. */
    if ((op == OP_EQ || op == OP_NE) &&
        ((left.lower_two && (right.boolean || right.upper_two)) ||
         (right.lower_two && (left.boolean || left.upper_two))) &&
        (truth_nonzero(left) || truth_nonzero(right)))
      return known(op == OP_NE);
    /* The largest magnitude in either small interval is two. */
    if ((op == OP_EQ || op == OP_NE) &&
        (((left.lower_two || left.upper_two) && magnitude_known(right) &&
          defined_magnitude(right) > 2) ||
         ((right.lower_two || right.upper_two) && magnitude_known(left) &&
          defined_magnitude(left) > 2)))
      return known(op == OP_NE);
    /* Values with different low bits cannot be equal. Equal low
     * bits alone do not prove equality. */
    if (op == OP_EQ || op == OP_NE) {
      if ((left.lower_two && right.known &&
           (right.value < -2 || right.value > 0)) ||
          (right.lower_two && left.known &&
           (left.value < -2 || left.value > 0)))
        return known(op == OP_NE);
      if ((left.upper_two && right.known &&
           (right.value < 0 || right.value > 2)) ||
          (right.upper_two && left.known && (left.value < 0 || left.value > 2)))
        return known(op == OP_NE);
      if ((left.boolean && magnitude_known(right) &&
           defined_magnitude(right) > 1) ||
          (right.boolean && magnitude_known(left) &&
           defined_magnitude(left) > 1) ||
          (left.boolean && right.known && right.value == -1) ||
          (right.boolean && left.known && left.value == -1))
        return known(op == OP_NE);
      int a = parity(left), b = parity(right);
      if (a != PARITY_UNKNOWN && b != PARITY_UNKNOWN && a != b)
        return known(op == OP_NE);
    }
    /* A status-only nonzero value is unequal to zero, regardless of
     * integer width. No comparison follows from an error-valued unknown. */
    if ((op == OP_EQ || op == OP_NE) && truth_known(left) &&
        truth_known(right) && truth_nonzero(left) != truth_nonzero(right))
      return known(op == OP_NE);
    /* XOR by three exchanges the two members of [1,2]. */
    if (op == OP_XOR && ((left.upper_two && truth_nonzero(left) &&
                          right.known && right.value == 3) ||
                         (right.upper_two && truth_nonzero(right) &&
                          left.known && left.value == 3))) {
      int bit = parity(left.upper_two ? left : right);
      if (bit != PARITY_UNKNOWN)
        return known(bit == PARITY_EVEN ? 1 : 2);
      return (arithmetic_value_t){.nonzero = true, .upper_two = true};
    }
    /* XOR can be zero only when both inputs are equal. */
    if (op == OP_XOR &&
        ((left.upper_two && right.known &&
          (right.value < 0 || right.value > 2)) ||
         (right.upper_two && left.known && (left.value < 0 || left.value > 2))))
      return (arithmetic_value_t){.nonzero = true};
    if (op == OP_XOR &&
        ((left.boolean && right.known && !boolean_range(right)) ||
         (right.boolean && left.known && !boolean_range(left))))
      return (arithmetic_value_t){.nonzero = true};
    if (op == OP_XOR && ((left.boolean && magnitude_known(right) &&
                          defined_magnitude(right) > 1) ||
                         (right.boolean && magnitude_known(left) &&
                          defined_magnitude(left) > 1)))
      return (arithmetic_value_t){.nonzero = true};
    if (op == OP_XOR &&
        ((left.lower_two && parity(left) == PARITY_EVEN && right.known &&
          (right.value == 1 || right.value == -1)) ||
         (right.lower_two && parity(right) == PARITY_EVEN && left.known &&
          (left.value == 1 || left.value == -1))))
      return signed_magnitude(1);
    /* In the strictly negative small range, XOR with one exchanges
     * -1 and -2. An even input was handled by the stronger unit rule. */
    if (op == OP_XOR && ((left.lower_two && truth_nonzero(left) &&
                          right.known && right.value == 1) ||
                         (right.lower_two && truth_nonzero(right) &&
                          left.known && left.value == 1)))
      return (arithmetic_value_t){.nonzero = true, .lower_two = true};
    /* XOR with -1 is complement, mapping -2 and -1 to one and zero. */
    if (op == OP_XOR && ((left.lower_two && truth_nonzero(left) &&
                          right.known && right.value == -1) ||
                         (right.lower_two && truth_nonzero(right) &&
                          left.known && left.value == -1)))
      return (arithmetic_value_t){.defined = true, .boolean = true};
    /* A Boolean can only toggle the low bit, exchanging -2 and -1
     * without leaving that interval. */
    if (op == OP_XOR &&
        ((left.lower_two && truth_nonzero(left) && right.boolean) ||
         (right.lower_two && truth_nonzero(right) && left.boolean))) {
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .nonzero = true,
          .lower_two = true,
          .parity = a == PARITY_UNKNOWN || b == PARITY_UNKNOWN ? PARITY_UNKNOWN
                    : a == b                                   ? PARITY_EVEN
                                                               : PARITY_ODD};
    }
    /* Opposite small intervals share only zero. XOR cannot cancel
     * the operands if at least one of them is known to be nonzero. */
    if (op == OP_XOR &&
        ((left.lower_two && (right.boolean || right.upper_two)) ||
         (right.lower_two && (left.boolean || left.upper_two))) &&
        (truth_nonzero(left) || truth_nonzero(right))) {
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .nonzero = true,
          .parity = a == PARITY_UNKNOWN || b == PARITY_UNKNOWN ? PARITY_UNKNOWN
                    : a == b                                   ? PARITY_EVEN
                                                               : PARITY_ODD};
    }
    /* -1 and -2 differ only in bit zero, so their XOR is Boolean. */
    if (op == OP_XOR && left.lower_two && right.lower_two &&
        truth_nonzero(left) && truth_nonzero(right)) {
      int a = parity(left), b = parity(right);
      if (a != PARITY_UNKNOWN && b != PARITY_UNKNOWN)
        return known(a != b);
      return (arithmetic_value_t){.defined = true, .boolean = true};
    }
    /* Distinct known magnitudes imply unequal bit patterns independently
     * of either sign. Keep a proved low bit for downstream expressions. */
    if (op == OP_XOR && magnitude_known(left) && magnitude_known(right) &&
        defined_magnitude(left) != defined_magnitude(right)) {
      int a = parity(left), b = parity(right);
      return (arithmetic_value_t){
          .nonzero = true,
          .parity = a == PARITY_UNKNOWN || b == PARITY_UNKNOWN ? PARITY_UNKNOWN
                    : a == b                                   ? PARITY_EVEN
                                                               : PARITY_ODD};
    }
    /* Opposite low bits make the XOR result odd and nonzero. */
    if (op == OP_XOR &&
        ((parity(left) == PARITY_ODD && parity(right) == PARITY_EVEN) ||
         (parity(left) == PARITY_EVEN && parity(right) == PARITY_ODD)))
      return nonzero_magnitude(1);
    if (op == OP_XOR && ((left.lower_two && right.known &&
                          (right.value < -2 || right.value > 0)) ||
                         (right.lower_two && left.known &&
                          (left.value < -2 || left.value > 0))))
      return (arithmetic_value_t){.nonzero = true};
    /* XOR is zero only when its input bit patterns coincide. */
    if (op == OP_XOR &&
        ((left.boundary_quotient && right.known && right.value != INT64_MIN) ||
         (right.boundary_quotient && left.known && left.value != INT64_MIN)))
      return (arithmetic_value_t){.nonzero = true, .parity = PARITY_EVEN};
    /* The boundary quotient is either INT64_MIN or +2^63.
     * Only the former equals an exactly represented signed integer. */
    if ((op == OP_EQ || op == OP_NE) &&
        ((left.boundary_quotient && right.known && right.value != INT64_MIN) ||
         (right.boundary_quotient && left.known && left.value != INT64_MIN)))
      return known(op == OP_NE);
    if (left.boundary_quotient && right.known && right.value == INT64_MIN) {
      if (op == OP_LT || op == OP_GE)
        return known(op == OP_GE);
    } else if (right.boundary_quotient && left.known &&
               left.value == INT64_MIN) {
      if (op == OP_GT || op == OP_LE)
        return known(op == OP_LE);
    }
    if ((op == OP_EQ || op == OP_NE || op == OP_LT || op == OP_LE ||
         op == OP_GT || op == OP_GE) &&
        evaluation_defined(left) && evaluation_defined(right))
      return (arithmetic_value_t){.defined = true, .boolean = true};
    /* The executor defines signed-minimum division and remainder
     * modulo -1. A proved nonzero divisor therefore rules out failure. */
    /* A nonzero even divisor has magnitude at least two, so the
     * remainder of either signed unit equals the original dividend. */
    if (op == OP_MOD && left.known && (left.value == -1 || left.value == 1) &&
        truth_nonzero(right) && parity(right) == PARITY_EVEN)
      return left;
    /* Subtracting a multiple of an even divisor preserves the low bit. */
    if (op == OP_MOD && truth_nonzero(right) && parity(right) == PARITY_EVEN &&
        parity(left) != PARITY_UNKNOWN) {
      if (parity(left) == PARITY_ODD) {
        if (left.lower_two || left.upper_two)
          return known(left.lower_two ? -1 : 1);
        return nonzero_magnitude(1);
      }
      return (arithmetic_value_t){.defined = true,
                                  .parity = PARITY_EVEN,
                                  .lower_two = left.lower_two,
                                  .upper_two = left.upper_two};
    }
    /* A divisor of magnitude at most two leaves a remainder of
     * magnitude at most one. Nonnegative dividends fix its sign. */
    if (op == OP_MOD && left.upper_two && truth_nonzero(right) &&
        (right.upper_two || right.lower_two))
      return (arithmetic_value_t){.defined = true, .boolean = true};
    if (op == OP_MOD && left.boolean && truth_nonzero(right))
      return (arithmetic_value_t){.defined = true, .boolean = true};
    /* A remainder has the dividend's sign and no greater magnitude. */
    if (op == OP_MOD && truth_nonzero(right) &&
        (left.lower_two || left.upper_two))
      return (arithmetic_value_t){.defined = true,
                                  .lower_two = left.lower_two,
                                  .upper_two = left.upper_two};
    /* Division by -1 negates a value except for Bash's native minimum
     * boundary. Either behavior preserves the input's low bit. */
    if (op == OP_DIV && right.known && right.value == -1 &&
        evaluation_defined(left))
      return (arithmetic_value_t){.defined = !truth_nonzero(left),
                                  .nonzero = truth_nonzero(left),
                                  .parity = parity(left)};
    if ((op == OP_DIV || op == OP_MOD) && evaluation_defined(left) &&
        truth_nonzero(right))
      return (arithmetic_value_t){.defined = true};
    if ((op == OP_BITAND || op == OP_XOR || op == OP_BITOR) &&
        evaluation_defined(left) && evaluation_defined(right)) {
      if (op == OP_BITAND && ((left.boolean && parity(right) == PARITY_EVEN) ||
                              (right.boolean && parity(left) == PARITY_EVEN)))
        return known(0);
      if (op == OP_BITAND && left.boolean && right.known)
        return ((uint64_t)right.value & 1) ? left : known(0);
      if (op == OP_BITAND && right.boolean && left.known)
        return ((uint64_t)left.value & 1) ? right : known(0);
      if (op == OP_BITAND && ((left.upper_two && right.known) ||
                              (right.upper_two && left.known))) {
        arithmetic_value_t bound = left.upper_two ? left : right;
        uint64_t mask = (uint64_t)(left.upper_two ? right.value : left.value);
        /* The low bit is the only bit such a mask could keep. An
         * even bounded input has no such bit, including for large masks. */
        if ((mask & 3u) == 1u && parity(bound) == PARITY_EVEN)
          return known(0);
        /* No input in [0,2] carries a bit above bit one. */
        switch (mask & 3u) {
        case 0:
          return known(0);
        case 1:
          return (arithmetic_value_t){.defined = true, .boolean = true};
        case 2:
          return (arithmetic_value_t){
              .defined = true, .upper_two = true, .parity = PARITY_EVEN};
        default:
          return bound;
        }
      }
      /* A Boolean operand has no set bit above bit zero, regardless
       * of the other defined operand's width or sign. */
      if (op == OP_BITAND && (left.boolean || right.boolean))
        return (arithmetic_value_t){.defined = true, .boolean = true};
      if (op == OP_BITAND && (left.upper_two || right.upper_two))
        return (arithmetic_value_t){.defined = true,
                                    .upper_two = true,
                                    .parity =
                                        parity(left) == PARITY_EVEN ||
                                                parity(right) == PARITY_EVEN
                                            ? PARITY_EVEN
                                            : PARITY_UNKNOWN};
      if (OP_BITAND == op &&
          (parity(left) == PARITY_EVEN || parity(right) == PARITY_EVEN))
        return (arithmetic_value_t){.defined = true, .parity = PARITY_EVEN};
      if (op == OP_XOR && ((left.lower_two && parity(left) == PARITY_EVEN &&
                            right.known && right.value == -2) ||
                           (right.lower_two && parity(right) == PARITY_EVEN &&
                            left.known && left.value == -2)))
        return (arithmetic_value_t){
            .defined = true, .lower_two = true, .parity = PARITY_EVEN};
      if (op == OP_XOR && left.lower_two && right.lower_two &&
          parity(left) == PARITY_EVEN && parity(right) == PARITY_EVEN)
        return (arithmetic_value_t){
            .defined = true, .lower_two = true, .parity = PARITY_EVEN};
      if (OP_XOR == op &&
          (parity(left) == PARITY_EVEN && parity(right) == PARITY_EVEN)) {
        bool small_left = left.upper_two || (left.known && left.value == 2);
        bool small_right = right.upper_two || (right.known && right.value == 2);
        return (arithmetic_value_t){.defined = true,
                                    .parity = PARITY_EVEN,
                                    .upper_two = small_left && small_right};
      }
      if (OP_BITOR == op &&
          (parity(left) == PARITY_EVEN && parity(right) == PARITY_EVEN))
        return (arithmetic_value_t){.defined = true,
                                    .parity = PARITY_EVEN,
                                    .upper_two =
                                        left.upper_two && right.upper_two};
      return (arithmetic_value_t){.defined = true,
                                  .boolean = boolean_range(left) &&
                                             boolean_range(right)};
    }
    return (arithmetic_value_t){0};
  }
  int64_t a = left.value, b = right.value, result;
  switch (op) {
  case OP_OR:
  case OP_AND:
    break; /* Handled above using Boolean, rather than integer, facts. */
  case OP_BITOR:
    return known(signed_bits((uint64_t)a | (uint64_t)b));
  case OP_XOR:
    return known(signed_bits((uint64_t)a ^ (uint64_t)b));
  case OP_BITAND:
    return known(signed_bits((uint64_t)a & (uint64_t)b));
  case OP_EQ:
    return known(a == b);
  case OP_NE:
    return known(a != b);
  case OP_LE:
    return known(a <= b);
  case OP_GE:
    return known(a >= b);
  case OP_LT:
    return known(a < b);
  case OP_GT:
    return known(a > b);
  case OP_ADD:
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b))
      break;
    return known(a + b);
  case OP_SUB:
    if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b))
      break;
    return known(a - b);
  case OP_MUL:
    if (multiply(a, b, &result))
      return known(result);
    break;
  case OP_DIV:
  case OP_MOD:
    if (!b)
      break;
    /* Bash guards INTMAX_MIN / -1 by replacing the divisor with 1,
     * and returns zero for the analogous remainder. Wider intmax_t
     * evaluates this division normally. Both quotients are nonzero. */
    if (a == INT64_MIN && b == -1)
      return op == OP_MOD ? known(0)
                          : (arithmetic_value_t){.boundary_quotient = true};
    return known(op == OP_DIV ? a / b : a % b);
  case OP_LEFT:
  case OP_RIGHT:
    if (a < 0 || b < 0 || b >= 64)
      break;
    if (op == OP_RIGHT)
      return known(a >> (unsigned)b);
    /* At the highest admitted shift count, only zero has a
     * representable nonnegative left-shift result. */
    if (b == 63)
      return a == 0 ? known(0) : (arithmetic_value_t){0};
    if (a > (INT64_MAX >> (unsigned)b))
      break;
    return known(a << (unsigned)b);
  case OP_POWER:
    if (b < 0)
      break;
    if (!b)
      return known(1);
    if (a == 0 || a == 1)
      return known(a);
    if (a == -1)
      return known((b & 1) ? -1 : 1);
    result = 1;
    while (b) {
      if ((b & 1) && !multiply(result, a, &result))
        return (arithmetic_value_t){0};
      b >>= 1;
      if (b && !multiply(a, a, &a))
        return (arithmetic_value_t){0};
    }
    return known(result);
  }
  return (arithmetic_value_t){0};
}

typedef enum { PRIMARY_VALUE, PRIMARY_GROUP, PRIMARY_EXPANSION } primary_kind_t;

static SHELL_NONNULL(1, 2) primary_kind_t
    primary(arithmetic_parser_t *p, arithmetic_value_t *out) {
  *out = (arithmetic_value_t){0};
  skip_space(p);
  if (!p->valid || p->position == p->length) {
    p->valid = false;
    return PRIMARY_VALUE;
  }
  if (shell_ascii_digit((unsigned char)p->source[p->position])) {
    *out = number(p);
    return PRIMARY_VALUE;
  }
  if (p->scalar_names &&
      (shell_ascii_alpha((unsigned char)p->source[p->position]) ||
       p->source[p->position] == '_')) {
    size_t first = p->position;
    do {
      SHELL_SOURCE_WORD_SCAN(1);
      if (shell_source_resource_error() != SHELL_OK) {
        p->valid = false;
        return PRIMARY_VALUE;
      }
      ++p->position;
    } while (p->position < p->length &&
             (shell_ascii_alnum((unsigned char)p->source[p->position]) ||
              p->source[p->position] == '_'));
    size_t after = p->position;
    skip_space(p);
    if (!p->valid)
      return PRIMARY_VALUE;
    /* Bash recognizes adjacent signs after a scalar token as postfix
     * mutation, even when more expression bytes follow (count++1). */
    if (match(p, "++") || match(p, "--")) {
      p->mutation = true;
      p->valid = false;
      return PRIMARY_VALUE;
    }
    if (!p->valid)
      return PRIMARY_VALUE;
    p->position = after;
    p->references |= p->evaluating;
    if (p->lookup && p->evaluating) {
      int64_t resolved;
      if (p->lookup(p->source + first, after - first, &resolved, p->context))
        *out = known(resolved);
      else
        p->uncertain_expansion = true;
    }
    if (p->visitor && p->evaluating)
      p->visitor(p->source + first, p->position - first, p->context);
    return PRIMARY_VALUE;
  }
  bool nested = match(p, "$((");
  if (!nested && !match(p, "(")) {
    p->valid = false;
    return PRIMARY_VALUE;
  }
  skip_space(p);
  if (nested && match(p, ")")) {
    if (!match(p, ")"))
      p->valid = false;
    *out = known(0);
    return PRIMARY_VALUE;
  }
  return nested ? PRIMARY_EXPANSION : PRIMARY_GROUP;
}

/* Consume unary chains forward and apply their operators backwards once,
 * without a recursive call or auxiliary stack for every source byte. Bash
 * treats adjacent signs on literals as unary operators (for example 1--2).
 * In scalar mode, adjacent signs followed by optional whitespace and a name
 * are prefix mutation tokens. Reject them independently of branch execution;
 * separated signs and pairs before numeric literals remain pure operators. */
static SHELL_NONNULL(1) void unary_prefix(arithmetic_parser_t *p) {
  for (;;) {
    skip_space(p);
    if (!p->valid)
      return;
    if (p->scalar_names && p->position < p->length &&
        (p->source[p->position] == '+' || p->source[p->position] == '-')) {
      size_t saved = p->position;
      if (match(p, "++") || match(p, "--")) {
        skip_space(p);
        if (p->position < p->length &&
            (shell_ascii_alpha((unsigned char)p->source[p->position]) ||
             p->source[p->position] == '_')) {
          p->mutation = true;
          p->valid = false;
          return;
        }
      }
      p->position = saved;
    }
    if (!match(p, "+") && !match(p, "-") && !match(p, "!") && !match(p, "~"))
      break;
  }
}

static SHELL_NONNULL(1) arithmetic_value_t
    unary_value(arithmetic_parser_t *p, size_t start, size_t end,
                arithmetic_value_t value) {
  /* Visit unary source backwards once; physical continuations contain no
   * operator bytes. This preserves exact operator order without a stack. */
  for (size_t i = end; evaluation_defined(value) && i > start;) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_resource_error() != SHELL_OK) {
      p->valid = false;
      return (arithmetic_value_t){0};
    }
    char c = p->source[--i];
    if (!value.known) {
      if (c == '!' && truth_nonzero(value))
        value = known(0);
      else if (c == '~' && (value.boolean || value.upper_two)) {
        int low = parity(value);
        /* Only the Boolean's complement is confined to {-2,-1}. */
        value = (arithmetic_value_t){.nonzero = true,
                                     .lower_two = value.boolean,
                                     .parity = low == PARITY_EVEN ? PARITY_ODD
                                               : low == PARITY_ODD
                                                   ? PARITY_EVEN
                                                   : PARITY_UNKNOWN};
      } else if (c == '-' && value.boolean) {
        /* Negating a defined Boolean yields either -1 or zero. */
        value = (arithmetic_value_t){.defined = true, .lower_two = true};
      } else if (c == '-' && (value.upper_two || value.lower_two)) {
        bool nonzero = truth_nonzero(value);
        value = (arithmetic_value_t){.defined = !nonzero,
                                     .nonzero = nonzero,
                                     .parity = parity(value),
                                     .upper_two = value.lower_two,
                                     .lower_two = value.upper_two};
      } else if (c == '~' && value.lower_two && truth_nonzero(value)) {
        /* The complement maps -2 to one and -1 to zero. */
        int bit = parity(value);
        value = bit == PARITY_UNKNOWN
                    ? (arithmetic_value_t){.defined = true, .boolean = true}
                    : known(bit == PARITY_EVEN);
      } else if (c == '~' && value.lower_two && parity(value) == PARITY_EVEN) {
        /* The two possible inputs are -2 and zero, giving one and -1. */
        value = signed_magnitude(1);
      } else if (value.defined && c == '-')
        value = (arithmetic_value_t){.defined = value.boolean};
      else if (c == '~' && value.defined && parity(value) == PARITY_EVEN)
        value = nonzero_magnitude(1);
      else if (c == '~' && parity(value) == PARITY_ODD)
        value = (arithmetic_value_t){.defined = true, .parity = PARITY_EVEN};
      else if (value.defined) {
        if (c == '!' || c == '~') {
          value.boolean = c == '!';
          value.upper_two = false;
          value.lower_two = false;
          value.parity = PARITY_UNKNOWN;
        }
      } else if (c == '~' && parity(value) == PARITY_EVEN)
        value = nonzero_magnitude(1);
      else if (c == '~' || (c == '-' && !value.magnitude_known))
        value = (arithmetic_value_t){0};
      continue;
    }
    if (c == '-') {
      if (value.value == INT64_MIN)
        value.known = false;
      else
        value.value = -value.value;
    } else if (c == '!')
      value.value = !value.value;
    else if (c == '~')
      value.value = signed_bits(~(uint64_t)value.value);
    else if (i > start && p->source[i - 1] != '-' && p->source[i - 1] != '!' &&
             p->source[i - 1] != '~') {
      /* Charge the same bytes, through the first refused byte if the work
       * budget ends inside a run. No arithmetic operator is skipped. */
      size_t stop = i - shell_source_work_probe_limit(i - start);
      size_t next = i;
      do {
        --next;
      } while (next > stop && p->source[next - 1] != '-' &&
               p->source[next - 1] != '!' && p->source[next - 1] != '~');
      SHELL_SOURCE_WORD_SCAN(i - next);
      if (shell_source_resource_error() != SHELL_OK) {
        p->valid = false;
        return (arithmetic_value_t){0};
      }
      i = next;
    }
  }
  return value;
}

typedef enum {
  ARITHMETIC_COMMA,
  ARITHMETIC_CONDITIONAL,
  ARITHMETIC_BINARY,
} arithmetic_parse_kind_t;

typedef enum {
  ARITHMETIC_START,
  ARITHMETIC_COMMA_LEFT,
  ARITHMETIC_COMMA_RIGHT,
  ARITHMETIC_CONDITION,
  ARITHMETIC_YES,
  ARITHMETIC_NO,
  ARITHMETIC_GROUP,
  ARITHMETIC_EXPANSION,
  ARITHMETIC_BINARY_NEXT,
  ARITHMETIC_BINARY_RIGHT,
} arithmetic_parse_step_t;

typedef struct arithmetic_frame {
  struct arithmetic_frame *parent;
  shell_source_stack_mark_t mark;
  arithmetic_value_t left, yes;
  size_t depth, unary_start, unary_end;
  unsigned minimum;
  arithmetic_operator_t op;
  arithmetic_parse_kind_t kind;
  arithmetic_parse_step_t step;
  bool evaluating;
} arithmetic_frame_t;

/* Failure keeps *top unchanged and invalidates the parser; every caller
 * continues from p->valid. */
static SHELL_NONNULL(1, 2) void arithmetic_push(arithmetic_parser_t *p,
                                                arithmetic_frame_t **top,
                                                arithmetic_parse_kind_t kind,
                                                size_t depth,
                                                unsigned minimum) {
  if (!p->valid || shell_source_resource_error() != SHELL_OK) {
    p->valid = false;
    return;
  }
  if (depth > SHELL_MAX_SUBCOMMANDS) {
    shell_source_structural_fail();
    p->valid = false;
    return;
  }
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  arithmetic_frame_t *frame =
      shell_source_stack_push(sizeof(*frame), _Alignof(arithmetic_frame_t));
  if (!frame) {
    p->valid = false;
    return;
  }
  *frame = (arithmetic_frame_t){.parent = *top,
                                .mark = mark,
                                .depth = depth,
                                .kind = kind,
                                .minimum = minimum};
  *top = frame;
}

static bool short_circuit(arithmetic_operator_t op, arithmetic_value_t left) {
  return truth_known(left) && ((op == OP_AND && !truth_nonzero(left)) ||
                               (op == OP_OR && truth_nonzero(left)));
}

static SHELL_NONNULL(1, 2) bool next_operator(arithmetic_parser_t *p,
                                              size_t *selected,
                                              unsigned minimum) {
  skip_space(p);
  size_t saved = p->position;
  if (!p->valid)
    return false;
  size_t misses = 0;
  for (size_t i = 0; i < sizeof(operators) / sizeof(operators[0]); ++i) {
    if (saved == p->length || p->source[saved] != operators[i].text[0]) {
      ++misses;
      continue;
    }
    if (misses) {
      SHELL_SOURCE_WORD_SCAN(shell_source_work_probe_limit(misses));
      misses = 0;
      if (shell_source_resource_error() != SHELL_OK) {
        p->valid = false;
        break;
      }
    }
    if (match(p, operators[i].text)) {
      if (operators[i].precedence >= minimum) {
        *selected = i;
        return true;
      }
      break;
    }
    if (!p->valid)
      break;
  }
  if (misses) {
    SHELL_SOURCE_WORD_SCAN(shell_source_work_probe_limit(misses));
    if (shell_source_resource_error() != SHELL_OK)
      p->valid = false;
  }
  p->position = saved;
  return false;
}

/* Each grammar step runs until it returns a value or needs a child. A
 * child writes its result into value and the parent resumes at its step. */
static SHELL_NONNULL(1) arithmetic_value_t parse_comma(arithmetic_parser_t *p) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  arithmetic_frame_t *top = NULL;
  arithmetic_value_t value = {0};
  bool evaluating = p->evaluating;
  arithmetic_push(p, &top, ARITHMETIC_COMMA, 1, 0);
  while (top && p->valid && shell_source_resource_error() == SHELL_OK) {
    arithmetic_frame_t *frame = top;
    size_t depth = frame->depth, selected;
    switch (frame->step) {
    case ARITHMETIC_START: {
      if (frame->kind == ARITHMETIC_COMMA) {
        frame->step = ARITHMETIC_COMMA_LEFT;
        arithmetic_push(p, &top, ARITHMETIC_CONDITIONAL, depth, 0);
        continue;
      }
      if (frame->kind == ARITHMETIC_CONDITIONAL) {
        frame->step = ARITHMETIC_CONDITION;
        arithmetic_push(p, &top, ARITHMETIC_BINARY, depth, 1);
        continue;
      }
      frame->unary_start = p->position;
      unary_prefix(p);
      frame->unary_end = p->position;
      primary_kind_t kind = primary(p, &value);
      if (kind != PRIMARY_VALUE) {
        frame->step =
            kind == PRIMARY_GROUP ? ARITHMETIC_GROUP : ARITHMETIC_EXPANSION;
        arithmetic_push(p, &top, ARITHMETIC_COMMA, depth + 1, 0);
        continue;
      }
      goto finish_unary;
    }
    case ARITHMETIC_GROUP:
    case ARITHMETIC_EXPANSION:
      skip_space(p);
      if (!match(p, ")"))
        p->valid = false;
      if (frame->step == ARITHMETIC_EXPANSION) {
        if (!match(p, ")"))
          p->valid = false;
        /* Arithmetic expansion happens before the enclosing expression,
         * including when a logical or conditional operator would skip this
         * operand, so the expansion can be uncertain even then. */
        p->uncertain_expansion |= !value.known;
      }
    finish_unary:
      frame->left = unary_value(p, frame->unary_start, frame->unary_end, value);
      frame->step = ARITHMETIC_BINARY_NEXT;
      continue;
    case ARITHMETIC_BINARY_NEXT:
      if (!next_operator(p, &selected, frame->minimum)) {
        value = frame->left;
        break;
      }
      frame->op = operators[selected].op;
      frame->evaluating = p->evaluating;
      p->evaluating &= !short_circuit(operators[selected].op, frame->left);
      frame->step = ARITHMETIC_BINARY_RIGHT;
      arithmetic_push(p, &top, ARITHMETIC_BINARY, depth + 1,
                      operators[selected].precedence +
                          !operators[selected].right);
      continue;
    case ARITHMETIC_BINARY_RIGHT: {
      arithmetic_operator_t op = frame->op;
      p->evaluating = frame->evaluating;
      frame->left = short_circuit(op, frame->left)
                        ? known(op == OP_OR)
                        : binary_value(op, frame->left, value);
      frame->step = ARITHMETIC_BINARY_NEXT;
      continue;
    }
    case ARITHMETIC_CONDITION:
      skip_space(p);
      if (!p->valid || !match(p, "?"))
        break;
      frame->left = value;
      frame->evaluating = p->evaluating;
      p->evaluating &= !truth_known(value) || truth_nonzero(value);
      frame->step = ARITHMETIC_YES;
      arithmetic_push(p, &top, ARITHMETIC_COMMA, depth + 1, 0);
      continue;
    case ARITHMETIC_YES:
      skip_space(p);
      if (!match(p, ":")) {
        p->valid = false;
        break;
      }
      frame->yes = value;
      p->evaluating = frame->evaluating && (!truth_known(frame->left) ||
                                            !truth_nonzero(frame->left));
      frame->step = ARITHMETIC_NO;
      arithmetic_push(p, &top, ARITHMETIC_CONDITIONAL, depth + 1, 0);
      continue;
    case ARITHMETIC_NO:
      p->evaluating = frame->evaluating;
      if (truth_known(frame->left)) {
        if (truth_nonzero(frame->left))
          value = frame->yes;
      } else if (frame->left.defined && evaluation_defined(frame->yes) &&
                 evaluation_defined(value)) {
        /* Either arm can run; retain only facts shared by both. */
        bool upper_two = (frame->yes.upper_two || boolean_range(frame->yes) ||
                          (frame->yes.known && frame->yes.value == 2)) &&
                         (value.upper_two || boolean_range(value) ||
                          (value.known && value.value == 2));
        bool lower_two =
            (frame->yes.lower_two ||
             (frame->yes.known && frame->yes.value >= -2 &&
              frame->yes.value <= 0)) &&
            (value.lower_two ||
             (value.known && value.value >= -2 && value.value <= 0));
        if (frame->yes.boundary_quotient && value.boundary_quotient)
          value = frame->yes;
        else if (frame->yes.known && value.known &&
                 frame->yes.value == value.value)
          value = frame->yes;
        else if (truth_nonzero(frame->yes) && truth_nonzero(value)) {
          if (magnitude_known(frame->yes) && magnitude_known(value) &&
              defined_magnitude(value) <= INT64_MAX &&
              defined_magnitude(frame->yes) == defined_magnitude(value))
            value = signed_magnitude(defined_magnitude(value));
          else
            value = (arithmetic_value_t){
                .nonzero = true,
                .upper_two = upper_two,
                .lower_two = lower_two,
                .parity = parity(frame->yes) == parity(value) ? parity(value)
                                                              : PARITY_UNKNOWN};
        } else
          value = (arithmetic_value_t){
              .defined = true,
              .boolean = boolean_range(frame->yes) && boolean_range(value),
              .upper_two = upper_two,
              .lower_two = lower_two,
              .parity = parity(frame->yes) == parity(value) ? parity(value)
                                                            : PARITY_UNKNOWN};
      } else {
        value = (arithmetic_value_t){0};
      }
      break;
    case ARITHMETIC_COMMA_RIGHT:
      /* The left expression must evaluate successfully, but comma does
       * not need its exact value. Unknowns which may fail still block
       * a proof of the right-hand result. */
      if (!evaluation_defined(frame->left))
        value = (arithmetic_value_t){0};
      /* Fall through to the next comma. */
      /* fall through */
    case ARITHMETIC_COMMA_LEFT:
      skip_space(p);
      if (!p->valid || !match(p, ","))
        break;
      frame->left = value;
      frame->step = ARITHMETIC_COMMA_RIGHT;
      arithmetic_push(p, &top, ARITHMETIC_CONDITIONAL, depth, 0);
      continue;
    }
    top = frame->parent;
    shell_source_stack_rewind(frame->mark);
  }
  p->evaluating = evaluating;
  if (shell_source_resource_error() != SHELL_OK)
    p->valid = false;
  shell_source_stack_rewind(mark);
  return value;
}

shell_arithmetic_result_t shell_arithmetic_analyze(const char *source,
                                                   size_t length) {
  arithmetic_parser_t p = {.source = source, .length = length, .valid = true};
  skip_space(&p);
  arithmetic_value_t value = !p.valid               ? (arithmetic_value_t){0}
                             : p.position == length ? known(0)
                                                    : parse_comma(&p);
  skip_space(&p);
  bool supported = p.valid && p.position == length &&
                   shell_source_resource_error() == SHELL_OK;
  bool exact = supported && !p.uncertain_expansion && value.known;
  return (shell_arithmetic_result_t){
      .supported = supported,
      .known = exact,
      .nonzero_without_value = supported && !p.uncertain_expansion &&
                               !value.known && truth_nonzero(value),
      .value = exact ? value.value : 0,
  };
}

static SHELL_NONNULL(1, 3) void length_comparison_space(const char *source,
                                                        size_t length,
                                                        size_t *at) {
  while (*at < length &&
         (source[*at] == ' ' || source[*at] == '\t' || source[*at] == '\n'))
    ++*at;
}

bool shell_arithmetic_scalar_update(const char *source, size_t length,
                                    shell_arithmetic_scalar_update_t *out) {
  if (!shell_source_work_charge(length))
    return false;
  size_t at = 0;
  length_comparison_space(source, length, &at);
  int64_t operand = 1;
  const char *rhs_source = NULL;
  size_t rhs_length = 0;
  bool known = true;
  bool prefix = false, postfix = false;
  shell_arithmetic_update_operator_t operation = SHELL_ARITH_UPDATE_ADD;
  if (length - at >= 2u && (source[at] == '+' || source[at] == '-') &&
      source[at + 1u] == source[at]) {
    operation = source[at] == '-' ? SHELL_ARITH_UPDATE_SUBTRACT
                                  : SHELL_ARITH_UPDATE_ADD;
    prefix = true;
    at += 2u;
    length_comparison_space(source, length, &at);
  }
  size_t name = at;
  if (at == length ||
      (!shell_ascii_alpha((unsigned char)source[at]) && source[at] != '_'))
    return false;
  ++at;
  while (at < length &&
         (shell_ascii_alpha((unsigned char)source[at]) ||
          shell_ascii_digit((unsigned char)source[at]) || source[at] == '_'))
    ++at;
  size_t width = at - name;
  length_comparison_space(source, length, &at);
  if (!prefix && at < length && source[at] == '=' &&
      (at + 1u == length || source[at + 1u] != '=')) {
    ++at;
    rhs_source = source + at;
    rhs_length = length - at;
    shell_arithmetic_scalar_result_t rhs =
        shell_arithmetic_analyze_scalar(rhs_source, rhs_length, NULL, NULL);
    if (!rhs.result.supported || (!rhs.result.known && !rhs.references) ||
        rhs.mutation)
      return false;
    known = rhs.result.known && !rhs.references;
    operand = rhs.result.value;
    operation = SHELL_ARITH_UPDATE_ASSIGN;
    at = length;
  } else if (!prefix) {
    if (length - at < 2u)
      return false;
    switch (source[at]) {
    case '+':
      operation = SHELL_ARITH_UPDATE_ADD;
      break;
    case '-':
      operation = SHELL_ARITH_UPDATE_SUBTRACT;
      break;
    case '*':
      operation = SHELL_ARITH_UPDATE_MULTIPLY;
      break;
    case '/':
      operation = SHELL_ARITH_UPDATE_DIVIDE;
      break;
    case '%':
      operation = SHELL_ARITH_UPDATE_REMAINDER;
      break;
    case '&':
      operation = SHELL_ARITH_UPDATE_BIT_AND;
      break;
    case '^':
      operation = SHELL_ARITH_UPDATE_BIT_XOR;
      break;
    case '|':
      operation = SHELL_ARITH_UPDATE_BIT_OR;
      break;
    case '<':
    case '>':
      if (length - at < 3u || source[at + 1u] != source[at] ||
          source[at + 2u] != '=')
        return false;
      operation = source[at] == '<' ? SHELL_ARITH_UPDATE_SHIFT_LEFT
                                    : SHELL_ARITH_UPDATE_SHIFT_RIGHT;
      ++at; /* existing compound-assignment delimiter check consumes the second
               byte */
      break;
    default:
      return false;
    }
    if ((source[at] == '+' || source[at] == '-') &&
        source[at + 1u] == source[at]) {
      postfix = true;
      at += 2u;
      length_comparison_space(source, length, &at);
    } else if (source[at + 1u] == '=') {
      at += 2u;
      rhs_source = source + at;
      rhs_length = length - at;
      shell_arithmetic_scalar_result_t rhs =
          shell_arithmetic_analyze_scalar(rhs_source, rhs_length, NULL, NULL);
      if (!rhs.result.supported || (!rhs.result.known && !rhs.references) ||
          rhs.mutation)
        return false;
      known = rhs.result.known && !rhs.references;
      operand = rhs.result.value;
      at = length;
    } else
      return false;
  }
  if (at != length)
    return false;
  *out = (shell_arithmetic_scalar_update_t){.name = source + name,
                                            .name_length = width,
                                            .operand = operand,
                                            .rhs = rhs_source,
                                            .rhs_length = rhs_length,
                                            .operand_known = known,
                                            .operation = operation,
                                            .postfix = postfix};
  return true;
}

bool shell_arithmetic_resolve_update(
    const shell_arithmetic_scalar_update_t *plan,
    shell_arithmetic_lookup_fn lookup, void *context, int64_t *written,
    int64_t *result) {
  shell_arithmetic_scalar_update_t update = *plan;
  int64_t previous = 0;
  if (update.operation != SHELL_ARITH_UPDATE_ASSIGN &&
      !lookup(update.name, update.name_length, &previous, context))
    return false;
  if (!update.operand_known) {
    if (!update.rhs)
      return false;
    shell_arithmetic_result_t rhs = shell_arithmetic_resolve_scalar(
        update.rhs, update.rhs_length, lookup, context);
    if (!rhs.supported || !rhs.known)
      return false;
    update.operand = rhs.value;
    update.operand_known = true;
  }
  return shell_arithmetic_apply_scalar_update(&update, previous, written,
                                              result);
}

bool shell_arithmetic_for_evaluate(const char *source, size_t length,
                                   shell_arithmetic_for_phase_t phase,
                                   shell_arithmetic_lookup_fn lookup,
                                   void *context,
                                   shell_arithmetic_for_result_t *out) {
  if (phase > SHELL_ARITH_FOR_ADVANCE || !shell_source_work_charge(length))
    return false;
  size_t at = 0;
  length_comparison_space(source, length, &at);
  shell_arithmetic_for_result_t result = {0};
  if (at == length) {
    result.empty = true;
    result.value = phase == SHELL_ARITH_FOR_CONDITION;
  } else if (shell_arithmetic_scalar_update(source, length, &result.update)) {
    if (!shell_arithmetic_resolve_update(&result.update, lookup, context,
                                         &result.written, &result.value))
      return false;
    result.store = true;
  } else {
    shell_arithmetic_result_t pure = shell_arithmetic_analyze(source, length);
    if (!pure.supported || !pure.known)
      pure = shell_arithmetic_resolve_scalar(source, length, lookup, context);
    if (!pure.supported || !pure.known)
      return false;
    result.value = pure.value;
  }
  *out = result;
  return true;
}

bool shell_arithmetic_for_control_begin(uint16_t incoming,
                                        shell_arithmetic_for_control_t *out) {
  if (incoming > 256u)
    return false;
  *out = (shell_arithmetic_for_control_t){
      .phase = SHELL_ARITH_FOR_CONTROL_INITIALIZE,
      .observed_status = incoming,
      .last_body_status = 1u};
  return true;
}
bool shell_arithmetic_for_control_expression(
    shell_arithmetic_for_control_t *control, shell_arithmetic_for_phase_t phase,
    const shell_arithmetic_for_result_t *result) {
  if (result->empty &&
      (result->store || result->value != (phase == SHELL_ARITH_FOR_CONDITION)))
    return false;
  if (phase == SHELL_ARITH_FOR_INITIALIZE &&
      control->phase == SHELL_ARITH_FOR_CONTROL_INITIALIZE)
    control->phase = SHELL_ARITH_FOR_CONTROL_CONDITION;
  else if (phase == SHELL_ARITH_FOR_CONDITION &&
           control->phase == SHELL_ARITH_FOR_CONTROL_CONDITION)
    control->phase = result->value ? SHELL_ARITH_FOR_CONTROL_BODY
                                   : SHELL_ARITH_FOR_CONTROL_DONE;
  else if (phase == SHELL_ARITH_FOR_ADVANCE &&
           control->phase == SHELL_ARITH_FOR_CONTROL_ADVANCE)
    control->phase = SHELL_ARITH_FOR_CONTROL_CONDITION;
  else
    return false;
  if (control->phase == SHELL_ARITH_FOR_CONTROL_DONE)
    control->observed_status = control->last_body_status;
  return true;
}
bool shell_arithmetic_for_control_body(
    shell_arithmetic_for_control_t *control,
    shell_arithmetic_for_body_transfer_t transfer, uint16_t raw) {
  if (control->phase != SHELL_ARITH_FOR_CONTROL_BODY || raw > 256u ||
      transfer > SHELL_ARITH_FOR_BODY_OUTER_CONTINUE ||
      ((transfer == SHELL_ARITH_FOR_BODY_BREAK ||
        transfer == SHELL_ARITH_FOR_BODY_OUTER_BREAK ||
        transfer == SHELL_ARITH_FOR_BODY_CONTINUE ||
        transfer == SHELL_ARITH_FOR_BODY_OUTER_CONTINUE) &&
       raw != 1u))
    return false;
  control->observed_status = raw;
  control->last_body_status = raw;
  control->phase = transfer == SHELL_ARITH_FOR_BODY_OUTER_BREAK ||
                           transfer == SHELL_ARITH_FOR_BODY_OUTER_CONTINUE
                       ? SHELL_ARITH_FOR_CONTROL_TRANSFERRED
                   : transfer == SHELL_ARITH_FOR_BODY_RETURN
                       ? SHELL_ARITH_FOR_CONTROL_RETURNED
                   : transfer == SHELL_ARITH_FOR_BODY_BREAK
                       ? SHELL_ARITH_FOR_CONTROL_DONE
                       : SHELL_ARITH_FOR_CONTROL_ADVANCE;
  return true;
}
bool shell_arithmetic_for_control_result(
    const shell_arithmetic_for_control_t *control, uint16_t *raw) {
  if (control->phase != SHELL_ARITH_FOR_CONTROL_DONE)
    return false;
  *raw = control->last_body_status;
  return true;
}

static int64_t arithmetic_signed_bits(uint64_t bits) {
  return bits <= (uint64_t)INT64_MAX
             ? (int64_t)bits
             : INT64_MIN + (int64_t)(bits - ((uint64_t)INT64_MAX + 1u));
}

bool shell_arithmetic_apply_scalar_update(
    const shell_arithmetic_scalar_update_t *update, int64_t previous,
    int64_t *written, int64_t *result) {
  if (!update->operand_known)
    return false;
  int64_t operand = update->operand;
  if (update->operation == SHELL_ARITH_UPDATE_ASSIGN) {
    *written = operand;
    *result = operand;
    return true;
  }
  if (update->operation == SHELL_ARITH_UPDATE_MULTIPLY) {
    int64_t updated;
    if (!multiply(previous, operand, &updated))
      return false;
    *written = updated;
    *result = updated;
    return true;
  }
  if (update->operation == SHELL_ARITH_UPDATE_DIVIDE ||
      update->operation == SHELL_ARITH_UPDATE_REMAINDER) {
    if (!operand || (previous == INT64_MIN && operand == -1))
      return false;
    int64_t updated = update->operation == SHELL_ARITH_UPDATE_DIVIDE
                          ? previous / operand
                          : previous % operand;
    *written = updated;
    *result = updated;
    return true;
  }
  if (update->operation == SHELL_ARITH_UPDATE_BIT_AND ||
      update->operation == SHELL_ARITH_UPDATE_BIT_XOR ||
      update->operation == SHELL_ARITH_UPDATE_BIT_OR) {
    uint64_t a = (uint64_t)previous, b = (uint64_t)operand;
    uint64_t bits = update->operation == SHELL_ARITH_UPDATE_BIT_AND   ? a & b
                    : update->operation == SHELL_ARITH_UPDATE_BIT_XOR ? a ^ b
                                                                      : a | b;
    /* Interpret the signed Bash arithmetic bit pattern without relying
     * on an implementation-defined unsigned-to-signed conversion. */
    int64_t updated = arithmetic_signed_bits(bits);
    *written = updated;
    *result = updated;
    return true;
  }
  if (update->operation == SHELL_ARITH_UPDATE_SHIFT_LEFT ||
      update->operation == SHELL_ARITH_UPDATE_SHIFT_RIGHT) {
    if (operand < 0 || operand >= 64)
      return false;
    unsigned count = (unsigned)operand;
    int64_t updated;
    if (update->operation == SHELL_ARITH_UPDATE_SHIFT_LEFT) {
      /* Only a checked nonnegative left shift is a portable exact byte
       * proof. Overflow or implementation-dependent behavior stays open. */
      if (previous < 0 || (uint64_t)previous > ((uint64_t)INT64_MAX >> count))
        return false;
      updated = (int64_t)((uint64_t)previous << count);
    } else {
      uint64_t bits = (uint64_t)previous >> count;
      if (count && previous < 0)
        bits |= UINT64_MAX << (64u - count);
      updated = arithmetic_signed_bits(bits);
    }
    *written = updated;
    *result = updated;
    return true;
  }
  if (update->operation != SHELL_ARITH_UPDATE_ADD &&
      update->operation != SHELL_ARITH_UPDATE_SUBTRACT)
    return false;
  bool subtract = update->operation == SHELL_ARITH_UPDATE_SUBTRACT;
  bool overflow = subtract
                      ? (operand > 0 && previous < INT64_MIN + operand) ||
                            (operand < 0 && previous > INT64_MAX + operand)
                      : (operand > 0 && previous > INT64_MAX - operand) ||
                            (operand < 0 && previous < INT64_MIN - operand);
  if (overflow)
    return false;
  int64_t updated = subtract ? previous - operand : previous + operand;
  *written = updated;
  *result = update->postfix ? previous : updated;
  return true;
}

static SHELL_NONNULL(1, 3, 4) bool length_comparison_scalar(
    const char *source, size_t length, size_t *at,
    shell_arithmetic_length_comparison_t *test, bool positional) {
  if (positional) {
    size_t remaining = length - *at;
    if (remaining >= 2u && !memcmp(source + *at, "$#", 2u)) {
      *at += 2u;
      test->positional_index = 0u;
      return true;
    }
    if (remaining >= 4u && !memcmp(source + *at, "${#}", 4u)) {
      *at += 4u;
      test->positional_index = 0u;
      return true;
    }
  }
  if (length - *at < 5u || memcmp(source + *at, "${#", 3u))
    return false;
  size_t from = *at + 3u, end = from;
  if (positional) {
    while (end < length && shell_ascii_digit((unsigned char)source[end]))
      ++end;
    if (end == length || source[end] != '}' ||
        !shell_word_positional_length_reference(source + *at, end + 1u - *at,
                                                &test->positional_index))
      return false;
    *at = end + 1u;
    return true;
  }
  if (!shell_ascii_alpha((unsigned char)source[end]) && source[end] != '_')
    return false;
  while (end < length &&
         (shell_ascii_alnum((unsigned char)source[end]) || source[end] == '_'))
    ++end;
  if (end == length || source[end] != '}' ||
      !shell_builtin_plain_scalar_name(source + from, end - from))
    return false;
  test->name = source + from;
  test->name_length = end - from;
  *at = end + 1u;
  return true;
}

static SHELL_NONNULL(1, 3, 4) bool length_comparison_bound(
    const char *source, size_t length, size_t *at,
    shell_arithmetic_length_comparison_t *test) {
  size_t from = *at;
  while (*at < length && shell_ascii_digit((unsigned char)source[*at]))
    ++*at;
  if (from == *at || *at - from > 20u)
    return false;
  shell_arithmetic_result_t value =
      shell_arithmetic_analyze(source + from, *at - from);
  if (!value.supported || !value.known || value.value < 0)
    return false;
  test->limit = (uint64_t)value.value;
  return true;
}

typedef enum {
  ARITH_COMPARE_NAMED_LENGTH,
  ARITH_COMPARE_POSITIONAL_LENGTH,
  ARITH_COMPARE_POSITIONAL_LENGTH_PAIR,
  ARITH_COMPARE_INCOMING_STATUS,
  ARITH_COMPARE_POSITIONAL_COUNT
} arithmetic_comparison_source_t;

static SHELL_NONNULL(1, 3, 4) bool comparison_source_operand(
    const char *source, size_t length, size_t *at,
    shell_arithmetic_length_comparison_t *test,
    arithmetic_comparison_source_t kind) {
  if (kind != ARITH_COMPARE_INCOMING_STATUS &&
      kind != ARITH_COMPARE_POSITIONAL_COUNT)
    return length_comparison_scalar(
        source, length, at, test,
        kind == ARITH_COMPARE_POSITIONAL_LENGTH ||
            kind == ARITH_COMPARE_POSITIONAL_LENGTH_PAIR);
  size_t remaining = length - *at;
  char special = kind == ARITH_COMPARE_POSITIONAL_COUNT ? '#' : '?';
  if (remaining >= 2u && source[*at] == '$' && source[*at + 1u] == special) {
    *at += 2u;
    return true;
  }
  if (remaining >= 4u && source[*at] == '$' && source[*at + 1u] == '{' &&
      source[*at + 2u] == special && source[*at + 3u] == '}') {
    *at += 4u;
    return true;
  }
  return false;
}

static SHELL_NONNULL(1, 3) unsigned comparison_open_groups(const char *source,
                                                           size_t length,
                                                           size_t *at) {
  unsigned groups = 0;
  while (*at < length && source[*at] == '(') {
    ++*at;
    length_comparison_space(source, length, at);
    ++groups;
  }
  return groups;
}

static SHELL_NONNULL(1, 3) bool comparison_close_groups(const char *source,
                                                        size_t length,
                                                        size_t *at,
                                                        unsigned groups) {
  length_comparison_space(source, length, at);
  for (unsigned j = 0; j < groups; ++j) {
    if (*at == length || source[(*at)++] != ')')
      return false;
    length_comparison_space(source, length, at);
  }
  return true;
}

/* Parse one complete comparison surrounded by exactly outer_groups
 * parentheses. Operand group parsing cannot consume an operator outside
 * its matching parentheses or reinterpret an arithmetic side effect. */
static SHELL_NONNULL(1, 7) bool arithmetic_bounded_comparison_body(
    const char *source, size_t length, arithmetic_comparison_source_t kind,
    size_t at, unsigned outer_groups, bool negated,
    shell_arithmetic_length_comparison_t *out) {
  unsigned left_groups = comparison_open_groups(source, length, &at);
  if (at == length)
    return false;
  shell_arithmetic_length_comparison_t test = {
      .length_on_left = source[at] == '$', .negated = negated};
  bool pair = kind == ARITH_COMPARE_POSITIONAL_LENGTH_PAIR;
  if (pair && !test.length_on_left)
    return false;
  if (!(test.length_on_left
            ? comparison_source_operand(source, length, &at, &test, kind)
            : length_comparison_bound(source, length, &at, &test)) ||
      !comparison_close_groups(source, length, &at, left_groups) ||
      at == length)
    return false;
  char op = source[at++];
  bool equal = at < length && source[at] == '=';
  at += equal;
  switch (op) {
  case '=':
    test.comparison = equal ? SHELL_NUMERIC_EQUAL : SHELL_NUMERIC_NONE;
    break;
  case '!':
    test.comparison = equal ? SHELL_NUMERIC_NOT_EQUAL : SHELL_NUMERIC_NONE;
    break;
  case '<':
    test.comparison = equal ? SHELL_NUMERIC_LESS_EQUAL : SHELL_NUMERIC_LESS;
    break;
  case '>':
    test.comparison =
        equal ? SHELL_NUMERIC_GREATER_EQUAL : SHELL_NUMERIC_GREATER;
    break;
  default:
    return false;
  }
  if (test.comparison == SHELL_NUMERIC_NONE)
    return false;
  length_comparison_space(source, length, &at);
  unsigned right_groups = comparison_open_groups(source, length, &at);
  bool right;
  if (pair) {
    shell_arithmetic_length_comparison_t peer = {0};
    right = comparison_source_operand(source, length, &at, &peer, kind) &&
            test.positional_index && peer.positional_index;
    test.peer_positional_index = peer.positional_index;
  } else
    right = test.length_on_left
                ? length_comparison_bound(source, length, &at, &test)
                : comparison_source_operand(source, length, &at, &test, kind);
  if (!right || !comparison_close_groups(source, length, &at, right_groups) ||
      !comparison_close_groups(source, length, &at, outer_groups) ||
      at != length)
    return false;
  *out = test;
  return true;
}

static SHELL_NONNULL(1, 4) bool arithmetic_bounded_comparison(
    const char *source, size_t length, arithmetic_comparison_source_t kind,
    shell_arithmetic_length_comparison_t *out) {
  if (!length || length > 256u || !shell_source_work_charge(length))
    return false;
  size_t at = 0;
  length_comparison_space(source, length, &at);
  if (at == length)
    return false;
  /* A leading '(' can enclose the comparison or only its left operand.
   * Keep the bounded checkpoints and try full-consumption parses, never
   * strip syntax globally. The whole input is capped at 256 bytes. */
  enum { GROUPS = 12 };
  size_t position[GROUPS + 1u];
  bool negative[GROUPS + 1u] = {false};
  unsigned depth = 0;
  position[0] = at;
  while (at < length && depth < GROUPS) {
    size_t open = at;
    bool invert = source[open] == '!';
    if (invert) {
      ++open;
      length_comparison_space(source, length, &open);
    }
    if (open == length || source[open] != '(')
      break;
    at = open + 1u;
    length_comparison_space(source, length, &at);
    ++depth;
    position[depth] = at;
    negative[depth] = negative[depth - 1u] != invert;
  }
  do {
    if (!shell_source_work_charge(length))
      return false;
    if (arithmetic_bounded_comparison_body(
            source, length, kind, position[depth], depth, negative[depth], out))
      return true;
  } while (depth--);
  return false;
}

bool shell_arithmetic_length_comparison(
    const char *source, size_t length,
    shell_arithmetic_length_comparison_t *out) {
  return arithmetic_bounded_comparison(source, length,
                                       ARITH_COMPARE_NAMED_LENGTH, out);
}

bool shell_arithmetic_positional_length_comparison(
    const char *source, size_t length,
    shell_arithmetic_length_comparison_t *out) {
  return arithmetic_bounded_comparison(source, length,
                                       ARITH_COMPARE_POSITIONAL_LENGTH, out);
}

bool shell_arithmetic_positional_count_value(const char *source, size_t length,
                                             bool *negated) {
  if (!length || length > 256u || !shell_source_work_charge(length))
    return false;
  size_t at = 0;
  length_comparison_space(source, length, &at);
  unsigned outer = comparison_open_groups(source, length, &at);
  bool inverse = at < length && source[at] == '!';
  unsigned inner = 0u;
  if (inverse) {
    ++at;
    length_comparison_space(source, length, &at);
    inner = comparison_open_groups(source, length, &at);
  }
  shell_arithmetic_length_comparison_t ignored;
  if (!comparison_source_operand(source, length, &at, &ignored,
                                 ARITH_COMPARE_POSITIONAL_COUNT) ||
      !comparison_close_groups(source, length, &at, inner) ||
      !comparison_close_groups(source, length, &at, outer) || at != length)
    return false;
  *negated = inverse;
  return true;
}

bool shell_arithmetic_positional_count_comparison(
    const char *source, size_t length,
    shell_arithmetic_length_comparison_t *out) {
  return arithmetic_bounded_comparison(source, length,
                                       ARITH_COMPARE_POSITIONAL_COUNT, out);
}

bool shell_arithmetic_positional_length_pair_comparison(
    const char *source, size_t length,
    shell_arithmetic_length_comparison_t *out) {
  return arithmetic_bounded_comparison(
      source, length, ARITH_COMPARE_POSITIONAL_LENGTH_PAIR, out);
}

bool shell_arithmetic_status_comparison(const char *source, size_t length,
                                        uint8_t *status, bool *unequal) {
  shell_arithmetic_length_comparison_t test;
  bool equal_on_true;
  if (!arithmetic_bounded_comparison(source, length,
                                     ARITH_COMPARE_INCOMING_STATUS, &test) ||
      !shell_status_byte_singleton(test.comparison, test.length_on_left,
                                   test.limit, status, &equal_on_true))
    return false;
  *unequal = equal_on_true == test.negated;
  return true;
}

shell_arithmetic_result_t shell_arithmetic_analyze_command(const char *source,
                                                           size_t length) {
  shell_arithmetic_length_comparison_t test;
  uint8_t status;
  bool unequal;
  if (memchr(source, '$', length) &&
      (shell_arithmetic_length_comparison(source, length, &test) ||
       shell_arithmetic_positional_length_comparison(source, length, &test) ||
       shell_arithmetic_positional_length_pair_comparison(source, length,
                                                          &test) ||
       shell_arithmetic_status_comparison(source, length, &status, &unequal) ||
       shell_arithmetic_positional_count_comparison(source, length, &test) ||
       shell_arithmetic_positional_count_value(source, length, &unequal)))
    return (shell_arithmetic_result_t){.supported = true};
  return shell_arithmetic_analyze(source, length);
}

static SHELL_NONNULL(1) shell_arithmetic_scalar_result_t
    analyze_scalar(const char *source, size_t length,
                   shell_arithmetic_reference_fn visitor,
                   shell_arithmetic_lookup_fn lookup, void *context) {
  /* Expanded values contain no shell lexical operations. In particular, a
   * protected dollar or backslash cannot acquire source semantics here. */
  if (shell_source_resource_error() != SHELL_OK)
    return (shell_arithmetic_scalar_result_t){0};
  for (size_t i = 0; i < length; ++i) {
    if (length - i >= sizeof(uint64_t) &&
        shell_source_work_probe_limit(sizeof(uint64_t)) == sizeof(uint64_t)) {
      uint64_t word;
      memcpy(&word, source + i, sizeof(word));
      const uint64_t ones = UINT64_C(0x0101010101010101);
      const uint64_t high = UINT64_C(0x8080808080808080);
      uint64_t dollar = word ^ UINT64_C(0x2424242424242424);
      uint64_t slash = word ^ UINT64_C(0x5c5c5c5c5c5c5c5c);
      if (!((((dollar - ones) & ~dollar) | ((slash - ones) & ~slash)) & high)) {
        SHELL_SOURCE_WORD_SCAN(sizeof(word));
        if (shell_source_work_exhausted())
          return (shell_arithmetic_scalar_result_t){0};
        i += sizeof(word) - 1;
        continue;
      }
    }
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted() || source[i] == '$' || source[i] == '\\')
      return (shell_arithmetic_scalar_result_t){0};
  }
  arithmetic_parser_t p = {.source = source,
                           .length = length,
                           .valid = true,
                           .scalar_names = true,
                           .evaluating = true,
                           .visitor = visitor,
                           .lookup = lookup,
                           .context = context};
  skip_space(&p);
  arithmetic_value_t value = !p.valid               ? (arithmetic_value_t){0}
                             : p.position == length ? known(0)
                                                    : parse_comma(&p);
  skip_space(&p);
  bool supported = p.valid && p.position == length &&
                   shell_source_resource_error() == SHELL_OK;
  bool proved = supported && value.known && !p.uncertain_expansion &&
                (!p.references || lookup);
  bool pure = supported && !proved && !p.uncertain_expansion && !p.references;
  shell_arithmetic_small_interval_t interval = SHELL_ARITHMETIC_NO_INTERVAL;
  if (pure && evaluation_defined(value)) {
    if (value.boolean)
      interval = SHELL_ARITHMETIC_BOOLEAN_INTERVAL;
    else if (value.upper_two)
      interval = SHELL_ARITHMETIC_NONNEGATIVE_INTERVAL;
    else if (value.lower_two)
      interval = SHELL_ARITHMETIC_NONPOSITIVE_INTERVAL;
  }
  return (shell_arithmetic_scalar_result_t){
      .small_interval = interval,
      .fixed_magnitude = pure && value.magnitude_known ? value.value : 0,
      .result = {.supported = supported,
                 .known = proved,
                 .nonzero_without_value = pure && truth_nonzero(value),
                 .value = proved ? value.value : 0},
      .references = p.references,
      .mutation = p.mutation};
}

shell_arithmetic_scalar_result_t
shell_arithmetic_analyze_scalar(const char *source, size_t length,
                                shell_arithmetic_reference_fn visitor,
                                void *context) {
  return analyze_scalar(source, length, visitor, NULL, context);
}

shell_arithmetic_result_t
shell_arithmetic_resolve_scalar(const char *source, size_t length,
                                shell_arithmetic_lookup_fn lookup,
                                void *context) {
  return analyze_scalar(source, length, NULL, lookup, context).result;
}

bool shell_arithmetic_substring_supported(const char *source, size_t length) {
  arithmetic_parser_t p = {.source = source, .length = length, .valid = true};
  skip_space(&p);
  if (p.valid && p.position < length && source[p.position] != ':')
    (void)parse_comma(&p);
  skip_space(&p);
  if (p.valid && p.position < length) {
    if (!match(&p, ":"))
      return false;
    skip_space(&p);
    if (p.valid && p.position < length)
      (void)parse_comma(&p);
    skip_space(&p);
  }
  return p.valid && p.position == length &&
         shell_source_resource_error() == SHELL_OK;
}
