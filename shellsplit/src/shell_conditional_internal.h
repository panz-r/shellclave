#ifndef SHELL_CONDITIONAL_INTERNAL_H
#define SHELL_CONDITIONAL_INTERNAL_H

#include "shell_arithmetic_internal.h"
#include "shell_bash_options_internal.h"
#include "shell_contract.h"
#include "shell_file_predicate_internal.h"
#include "shell_numeric_predicate_internal.h"
#include "shell_tokenizer.h"
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

typedef enum {
  SHELL_CONDITIONAL_NONE,
  SHELL_CONDITIONAL_COMPLETE,
  SHELL_CONDITIONAL_INCOMPLETE,
  SHELL_CONDITIONAL_INVALID,
  SHELL_CONDITIONAL_UNSUPPORTED,
  SHELL_CONDITIONAL_LIMIT,
} shell_conditional_frame_t;

/* Private recognition boundary for a possible command-position [[. Source is
 * immutable and readable through length; start <= length. Offsets borrow that
 * source. Wider predicates are unsupported without a Bash-validity claim.
 * after advances over every recognized construct, including received EOF.
 * For UNSUPPORTED, end < length proves a lexically framed closing ]]. An
 * unframed unsupported expression consumes the received tail for diagnostics
 * but must not be published as a successful complete lexical command list.
 * Grammar-token prefixes at EOF remain INCOMPLETE only when appending can
 * complete them in their enclosing grammar. A received `]` after a completed
 * primary cannot precede a missing group `)`. The source layer owns whether
 * this received boundary is still appendable or already closed. Operands
 * exclude those partial grammar tokens. Resource exhaustion takes precedence
 * over framing judgments, including NONE. LIMIT retains only diagnostic
 * operand spans and consumes the received tail; it establishes no closer. */
typedef struct {
  shell_conditional_frame_t frame;
  size_t content, end, after;
  size_t operands[2], operand_lengths[2];
  uint8_t operand_count;
  shell_conditional_predicate_t predicate;
  bool negated;
  /* The primary has lexical operands but no supported semantic predicate. */
  bool unsupported;
  uint32_t pattern_features;
} shell_conditional_primary_t;

#define SHELL_CONDITIONAL_MAX_NODES 96
typedef enum {
  SHELL_CONDITION_PRIMARY,
  SHELL_CONDITION_NOT,
  SHELL_CONDITION_AND,
  SHELL_CONDITION_OR,
} shell_condition_operation_t;
typedef struct {
  shell_condition_operation_t operation;
  uint16_t left, right;
  shell_conditional_primary_t primary;
} shell_condition_node_t;
typedef struct {
  shell_conditional_frame_t frame;
  size_t content, end, after;
  size_t operands[2], operand_lengths[2];
  uint8_t operand_count;
  shell_conditional_predicate_t predicate;
  bool negated;
  uint16_t count, root;
  uint32_t features;
  /* A received unfinished primary is separate from the public single-primary
   * summary, so compound drafts can expose NONE without losing child spans. */
  shell_conditional_primary_t pending;
  shell_condition_node_t nodes[SHELL_CONDITIONAL_MAX_NODES];
} shell_conditional_t;

static inline bool
shell_conditional_pattern(shell_conditional_predicate_t predicate) {
  return predicate == SHELL_CONDITIONAL_PATTERN_MATCH ||
         predicate == SHELL_CONDITIONAL_PATTERN_NOT_MATCH;
}

static inline bool
shell_conditional_order(shell_conditional_predicate_t predicate) {
  return predicate == SHELL_CONDITIONAL_STRING_LESS ||
         predicate == SHELL_CONDITIONAL_STRING_GREATER;
}

/* Both queries take a decoded static scalar name, not a value expansion.
 * Only VARIABLE_SET participates in the scalar-presence transfer model;
 * POSITIONAL_SET is separate from the scalar name and ENV domain. */
static inline bool
shell_conditional_name_query(shell_conditional_predicate_t predicate) {
  return predicate == SHELL_CONDITIONAL_VARIABLE_SET ||
         predicate == SHELL_CONDITIONAL_VARIABLE_NAMEREF;
}

/* Zero denotes an invalid/no predicate. Arity is a semantic property, not an
 * ordering relationship between public enum values. */
static inline unsigned
shell_conditional_arity(shell_conditional_predicate_t predicate) {
  switch (predicate) {
  case SHELL_CONDITIONAL_STRING_NONEMPTY:
  case SHELL_CONDITIONAL_STRING_EMPTY:
  case SHELL_CONDITIONAL_VARIABLE_SET:
  case SHELL_CONDITIONAL_VARIABLE_NAMEREF:
  case SHELL_CONDITIONAL_POSITIONAL_SET:
  case SHELL_CONDITIONAL_TERMINAL:
  case SHELL_CONDITIONAL_OPTION_SET:
#define FILE_ARITY(kind, name, ordinal, spelling, alias)                       \
  case SHELL_CONDITIONAL_FILE_##kind:
    SHELL_FILE_PREDICATES(FILE_ARITY)
#undef FILE_ARITY
    return 1;
  case SHELL_CONDITIONAL_STRING_EQUAL:
  case SHELL_CONDITIONAL_STRING_NOT_EQUAL:
  case SHELL_CONDITIONAL_STRING_LESS:
  case SHELL_CONDITIONAL_STRING_GREATER:
  case SHELL_CONDITIONAL_PATTERN_MATCH:
  case SHELL_CONDITIONAL_DECIMAL_CAPTURE:
  case SHELL_CONDITIONAL_PATTERN_NOT_MATCH:
  case SHELL_CONDITIONAL_FILE_NEWER:
  case SHELL_CONDITIONAL_FILE_OLDER:
  case SHELL_CONDITIONAL_FILE_SAME:
#define NUMERIC_ARITY(kind, spelling) case SHELL_CONDITIONAL_NUMERIC_##kind:
    SHELL_NUMERIC_COMPARISONS(NUMERIC_ARITY)
#undef NUMERIC_ARITY
    return 2;
  default:
    return 0;
  }
}

/* The definition list and compile-time ordinal checks own this range. Keep
 * these existing comparisons inline in unoptimized builds as well. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
static inline bool
shell_conditional_file(shell_conditional_predicate_t predicate) {
  return predicate >= SHELL_CONDITIONAL_FILE_EXISTS &&
         predicate < SHELL_CONDITIONAL_FILE_EXISTS + SHELL_FILE_PREDICATE_COUNT;
}

static inline bool
shell_conditional_numeric(shell_conditional_predicate_t predicate) {
  return predicate >= SHELL_CONDITIONAL_NUMERIC_EQUAL &&
         predicate <= SHELL_CONDITIONAL_NUMERIC_GREATER_EQUAL;
}

/* Static arithmetic facts only. Exact operands are singleton intervals;
 * nonzero proofs remove the zero endpoint from one-sided intervals. */
static inline SHELL_NONNULL(1, 2, 3) bool shell_conditional_arithmetic_bounds(
    const shell_arithmetic_scalar_result_t *operand, int64_t *lower,
    int64_t *upper) {
  if (operand->result.known) {
    *lower = *upper = operand->result.value;
    return true;
  }
  const bool nonzero = operand->result.nonzero_without_value;
  switch (operand->small_interval) {
  case SHELL_ARITHMETIC_BOOLEAN_INTERVAL:
    *lower = nonzero ? 1 : 0;
    *upper = 1;
    return true;
  case SHELL_ARITHMETIC_NONNEGATIVE_INTERVAL:
    *lower = nonzero ? 1 : 0;
    *upper = 2;
    return true;
  case SHELL_ARITHMETIC_NONPOSITIVE_INTERVAL:
    *lower = -2;
    *upper = nonzero ? -1 : 0;
    return true;
  default:
    if (!operand->fixed_magnitude)
      return false;
    *lower = -operand->fixed_magnitude;
    *upper = operand->fixed_magnitude;
    return true;
  }
}

/* One exact value cannot equal a pair of different magnitude. For two
 * sign-ambiguous pairs, differing magnitudes also make equality impossible. */
static inline SHELL_NONNULL(1) bool shell_conditional_distinct_magnitudes(
    const shell_arithmetic_scalar_result_t operands[2]) {
  const int64_t magnitude[2] = {operands[0].fixed_magnitude,
                                operands[1].fixed_magnitude};
  if (magnitude[0] && magnitude[1])
    return magnitude[0] != magnitude[1];
  for (unsigned side = 0; side < 2; ++side)
    if (magnitude[side] && operands[1 - side].result.known) {
      const int64_t exact = operands[1 - side].result.value;
      return exact != magnitude[side] && exact != -magnitude[side];
    }
  return false;
}

typedef enum {
  SHELL_CONDITIONAL_NUMERIC_UNRELATED,
  SHELL_CONDITIONAL_NUMERIC_SAME_EXPRESSION,
  SHELL_CONDITIONAL_NUMERIC_SIGN_NEGATED_SPELLING,
  SHELL_CONDITIONAL_NUMERIC_LEFT_OFFSET,
  SHELL_CONDITIONAL_NUMERIC_RIGHT_OFFSET,
} shell_conditional_numeric_relation_kind_t;

typedef struct {
  shell_conditional_numeric_relation_kind_t kind;
  int64_t delta;
} shell_conditional_numeric_relation_t;

/* A single-quoted operand can be wrapped in literal arithmetic negation
 * without changing any of its inner bytes. Both spans are framed and at most
 * 256 bytes. */
static inline SHELL_NONNULL(1, 3) bool shell_conditional_wrapped_negation(
    const char *plain, size_t plain_length, const char *negated,
    size_t negated_length) {
  return plain_length >= 3u && negated_length == plain_length + 3u &&
         plain[0] == '\'' && plain[plain_length - 1u] == '\'' &&
         negated[0] == '\'' && negated[1] == '-' && negated[2] == '(' &&
         negated[negated_length - 2u] == ')' &&
         negated[negated_length - 1u] == '\'' &&
         !memchr(plain + 1u, '\'', plain_length - 2u) &&
         !memcmp(plain + 1u, negated + 3u, plain_length - 2u);
}

/* Reject leading zeros (Bash interprets them as octal) and magnitudes
 * outside the proof domain. A zero return means no nonzero offset. */
static inline SHELL_NONNULL(1) int64_t
    shell_conditional_offset_decimal(const char *text, size_t length) {
  if (!length || length > 19u || text[0] < '1' || text[0] > '9')
    return 0;
  int64_t value = text[0] - '0';
  for (size_t i = 1u; i < length; ++i) {
    const int digit = text[i] - '0';
    if (digit < 0 || digit > 9 || value > (INT64_MAX - digit) / 10)
      return 0;
    value = value * 10 + digit;
  }
  return value;
}

static inline bool shell_conditional_offset_blank(char byte) {
  return byte == ' ' || byte == '\t';
}

static inline SHELL_NONNULL(1) size_t
    shell_conditional_skip_offset_blanks(const char *text, size_t begin,
                                         size_t end) {
  while (begin < end && shell_conditional_offset_blank(text[begin]))
    ++begin;
  return begin;
}

/* Read an unsigned decimal term or one explicitly signed and parenthesized.
 * Framing the sign prevents treating ++ or -- as two arithmetic operators. */
static inline SHELL_NONNULL(1, 4) int64_t
    shell_conditional_offset_term(const char *text, size_t begin, size_t end,
                                  size_t *after) {
  if (begin == end)
    return 0;
  bool wrapped = text[begin] == '(';
  bool negative = false;
  if (wrapped) {
    begin = shell_conditional_skip_offset_blanks(text, begin + 1u, end);
    if (begin == end || (text[begin] != '+' && text[begin] != '-'))
      return 0;
    negative = text[begin] == '-';
    begin = shell_conditional_skip_offset_blanks(text, begin + 1u, end);
  }
  size_t cursor = begin;
  while (cursor < end && text[cursor] >= '0' && text[cursor] <= '9')
    ++cursor;
  const int64_t value =
      shell_conditional_offset_decimal(text + begin, cursor - begin);
  if (!value)
    return 0;
  if (wrapped) {
    cursor = shell_conditional_skip_offset_blanks(text, cursor, end);
    if (cursor == end || text[cursor++] != ')')
      return 0;
  }
  *after = cursor;
  return negative ? -value : value;
}

/* Match the same single-quoted expression inside a literal offset. Allow
 * horizontal whitespace between outer arithmetic tokens, not inside the
 * copied expression or decimal token. Spelling does not establish fit. */
static inline SHELL_NONNULL(1, 3) int64_t
    shell_conditional_literal_offset(const char *plain, size_t plain_length,
                                     const char *shifted,
                                     size_t shifted_length) {
  if (plain_length < 3u || shifted_length < plain_length + 4u ||
      plain[0] != '\'' || plain[plain_length - 1u] != '\'' ||
      shifted[0] != '\'' || shifted[shifted_length - 1u] != '\'' ||
      memchr(plain + 1u, '\'', plain_length - 2u))
    return 0;
  size_t end = shifted_length - 1u;
  const size_t start = shell_conditional_skip_offset_blanks(shifted, 1u, end);
  while (end > start && shell_conditional_offset_blank(shifted[end - 1u]))
    --end;
  if (end - start < plain_length + 2u)
    return 0;
  const size_t body = plain_length - 2u;
  const size_t close = start + 1u + body;
  if (shifted[start] == '(' && shifted[close] == ')' &&
      !memcmp(plain + 1u, shifted + start + 1u, body)) {
    const size_t op =
        shell_conditional_skip_offset_blanks(shifted, close + 1u, end);
    if (op < end && (shifted[op] == '+' || shifted[op] == '-')) {
      const size_t digits =
          shell_conditional_skip_offset_blanks(shifted, op + 1u, end);
      size_t after;
      const int64_t amount =
          shell_conditional_offset_term(shifted, digits, end, &after);
      if (amount && after == end)
        return shifted[op] == '+' ? amount : -amount;
    }
  }
  size_t after;
  const int64_t amount =
      shell_conditional_offset_term(shifted, start, end, &after);
  if (!amount)
    return 0;
  const size_t op = shell_conditional_skip_offset_blanks(shifted, after, end);
  if (op == end || shifted[op] != '+')
    return 0;
  const size_t open =
      shell_conditional_skip_offset_blanks(shifted, op + 1u, end);
  if (end - open != plain_length || shifted[open] != '(' ||
      shifted[end - 1u] != ')' || memcmp(plain + 1u, shifted + open + 1u, body))
    return 0;
  return amount;
}

/* Redundant arithmetic grouping preserves a defined pure operand. Compare
 * raw text only inside a single quote pair, never across word boundaries. */
static inline SHELL_NONNULL(1, 3) bool shell_conditional_same_grouped(
    const char *plain, size_t plain_length, const char *grouped,
    size_t grouped_length) {
  if (plain_length < 3u || grouped_length <= plain_length || plain[0] != '\'' ||
      plain[plain_length - 1u] != '\'' || grouped[0] != '\'' ||
      grouped[grouped_length - 1u] != '\'' ||
      memchr(plain + 1u, '\'', plain_length - 2u))
    return false;
  const size_t extra = grouped_length - plain_length;
  if (extra % 2u)
    return false;
  const size_t wraps = extra / 2u;
  for (size_t i = 0; i < wraps; ++i)
    if (grouped[i + 1u] != '(' || grouped[grouped_length - 2u - i] != ')')
      return false;
  return !memcmp(plain + 1u, grouped + 1u + wraps, plain_length - 2u);
}

/* Both operand spans were framed by the conditional boundary. Keep this
 * optional correlation check constant-bounded on long input. */
static inline SHELL_NONNULL(1, 3) shell_conditional_numeric_relation_t
    shell_conditional_numeric_spelling(const char *left, size_t left_length,
                                       const char *right, size_t right_length) {
  const shell_conditional_numeric_relation_t unrelated = {
      SHELL_CONDITIONAL_NUMERIC_UNRELATED, 0};
  if (left_length > 256u || right_length > 256u)
    return unrelated;
  if ((left_length == right_length && !memcmp(left, right, left_length)) ||
      shell_conditional_same_grouped(left, left_length, right, right_length) ||
      shell_conditional_same_grouped(right, right_length, left, left_length))
    return (shell_conditional_numeric_relation_t){
        SHELL_CONDITIONAL_NUMERIC_SAME_EXPRESSION, 0};
  if (shell_conditional_wrapped_negation(left, left_length, right,
                                         right_length) ||
      shell_conditional_wrapped_negation(right, right_length, left,
                                         left_length))
    return (shell_conditional_numeric_relation_t){
        SHELL_CONDITIONAL_NUMERIC_SIGN_NEGATED_SPELLING, 0};
  int64_t delta =
      shell_conditional_literal_offset(right, right_length, left, left_length);
  if (delta)
    return (shell_conditional_numeric_relation_t){
        SHELL_CONDITIONAL_NUMERIC_LEFT_OFFSET, delta};
  delta =
      shell_conditional_literal_offset(left, left_length, right, right_length);
  if (delta)
    return (shell_conditional_numeric_relation_t){
        SHELL_CONDITIONAL_NUMERIC_RIGHT_OFFSET, delta};
  return unrelated;
}

/* Used only for static operands reproducible from source. For ordering,
 * the two opposite corners bound the comparison over both intervals.
 * Equality uses correlation, disjoint intervals, or an exact exclusion. */
static inline SHELL_NONNULL(2, 5) bool shell_conditional_partial_comparison(
    shell_conditional_predicate_t predicate,
    const shell_arithmetic_scalar_result_t operands[2],
    shell_conditional_numeric_relation_t relation, bool negated, bool *truth) {
  for (unsigned side = 0; side < 2; ++side)
    if (operands[side].references || operands[side].unresolved ||
        !operands[side].result.supported)
      return false;
  const shell_numeric_comparison_t comparison =
      (shell_numeric_comparison_t)(SHELL_NUMERIC_EQUAL + predicate -
                                   SHELL_CONDITIONAL_NUMERIC_EQUAL);
  /* Identical pure, defined evaluations yield the same result even
   * when its value is unknown. A potential error is not such a value. */
  if (relation.kind == SHELL_CONDITIONAL_NUMERIC_SAME_EXPRESSION &&
      (operands[0].result.known || operands[0].result.nonzero_without_value ||
       operands[0].small_interval != SHELL_ARITHMETIC_NO_INTERVAL) &&
      (operands[1].result.known || operands[1].result.nonzero_without_value ||
       operands[1].small_interval != SHELL_ARITHMETIC_NO_INTERVAL)) {
    *truth = shell_numeric_compare(comparison, 0, 0) != negated;
    return true;
  }
  if (relation.kind == SHELL_CONDITIONAL_NUMERIC_LEFT_OFFSET ||
      relation.kind == SHELL_CONDITIONAL_NUMERIC_RIGHT_OFFSET) {
    const bool left = relation.kind == SHELL_CONDITIONAL_NUMERIC_LEFT_OFFSET;
    const bool positive = relation.delta > 0;
    int64_t lower, upper;
    /* The offset preserves strict ordering only if the corresponding
     * boundary of the proof domain cannot be crossed. */
    if (shell_conditional_arithmetic_bounds(&operands[left ? 1 : 0], &lower,
                                            &upper) &&
        (positive ? upper <= INT64_MAX - relation.delta
                  : lower >= INT64_MIN - relation.delta)) {
      const bool left_greater = left == positive;
      *truth = shell_numeric_compare(comparison, left_greater ? 1 : 0,
                                     left_greater ? 0 : 1) != negated;
      return true;
    }
  }
  const bool equality = predicate == SHELL_CONDITIONAL_NUMERIC_EQUAL ||
                        predicate == SHELL_CONDITIONAL_NUMERIC_NOT_EQUAL;
  if (equality) {
    /* A proved positive magnitude is representable with either sign.
     * The exact negation is therefore unequal even if its sign is unknown. */
    const bool opposite =
        relation.kind == SHELL_CONDITIONAL_NUMERIC_SIGN_NEGATED_SPELLING &&
        operands[0].fixed_magnitude > 0 &&
        operands[0].fixed_magnitude == operands[1].fixed_magnitude;
    if (opposite || shell_conditional_distinct_magnitudes(operands)) {
      *truth = (predicate == SHELL_CONDITIONAL_NUMERIC_NOT_EQUAL) != negated;
      return true;
    }
    for (unsigned side = 0; side < 2; ++side)
      if (operands[side].result.known && operands[side].result.value == 0 &&
          operands[1 - side].result.nonzero_without_value) {
        *truth = (predicate == SHELL_CONDITIONAL_NUMERIC_NOT_EQUAL) != negated;
        return true;
      }
  }

  int64_t lo[2], hi[2];
  if (!shell_conditional_arithmetic_bounds(&operands[0], &lo[0], &hi[0]) ||
      !shell_conditional_arithmetic_bounds(&operands[1], &lo[1], &hi[1]))
    return false;
  if (equality) {
    if (hi[0] >= lo[1] && hi[1] >= lo[0])
      return false;
    *truth = (predicate == SHELL_CONDITIONAL_NUMERIC_NOT_EQUAL) != negated;
    return true;
  }

  const bool a = shell_numeric_compare(comparison, lo[0], hi[1]);
  const bool b = shell_numeric_compare(comparison, hi[0], lo[1]);
  if (a != b)
    return false;
  *truth = a != negated;
  return true;
}

/* Obtain one static decoded arithmetic operand or use an already captured
 * value. Active tilde prefixes require a whole-operand capture; literal
 * complement remains arithmetic. Other opaque expansions also lack a numeric
 * proof without a capture. Observer
 * names borrow decoded operation storage when an observer is provided; that
 * storage is retained for the output graph's workspace lifetime. */
shell_arithmetic_scalar_result_t shell_conditional_arithmetic_operand(
    const char *word, size_t length, const char *value, size_t value_length,
    bool resolved, shell_arithmetic_reference_fn visitor, void *context)
    SHELL_NONNULL(1);

/* source is immutable and condition is its complete conditional parse.
 * Admission visits every numeric operand, including skipped primaries; graph
 * execution qualification is separate. Scratch exhaustion remains observable
 * through the source operation. No framing or source correspondence recheck. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
static inline SHELL_NONNULL(1, 2) bool shell_conditional_operands_unsupported(
    const char *source, const shell_conditional_t *condition) {
  for (unsigned i = 0; i < condition->count; ++i) {
    const shell_condition_node_t *node = &condition->nodes[i];
    if (node->operation != SHELL_CONDITION_PRIMARY ||
        !shell_conditional_numeric(node->primary.predicate))
      continue;
    for (unsigned operand = 0; operand < 2; ++operand) {
      shell_arithmetic_scalar_result_t facts =
          shell_conditional_arithmetic_operand(
              source + node->primary.operands[operand],
              node->primary.operand_lengths[operand], NULL, 0, false, NULL,
              NULL);
      if (!facts.result.supported)
        return true;
    }
  }
  return false;
}

static inline uint32_t
shell_conditional_features(shell_conditional_predicate_t predicate) {
  return SHELL_FEAT_CONDITIONALS |
         (shell_conditional_pattern(predicate) ? SHELL_FEAT_GLOBS : 0);
}

/* Also expose the prefix classified as grammar, trivia or operand regions.
 * An unframed conditional may own the entire received tail for diagnostics,
 * without having classified every byte domain in that tail. */
shell_conditional_t shell_conditional_parse_prefix(const char *source,
                                                   size_t length, size_t start,
                                                   size_t *classified_end)
    SHELL_NONNULL(1);
shell_conditional_t shell_conditional_parse(const char *source, size_t length,
                                            size_t start) SHELL_NONNULL(1);
/* For consumers implementing per-primary writes only; never use
 * this tree to infer capture ownership from aggregate truth. */
void shell_conditional_effect_tree(const char *, size_t, size_t,
                                   shell_conditional_t *) SHELL_NONNULL(1, 4);
void shell_conditional_parse_into(const char *source, size_t length,
                                  size_t start, shell_conditional_t *result)
    SHELL_NONNULL(1, 4);

/* Complete conditional operand, without splitting/globbing/brace expansion.
 * Static values use the shared effective fragment decoder. Dynamic values
 * include leading and assignment-shaped tilde expansion and remain unknown;
 * quoted expansions remain dynamic. The source scanner's unquoted-only view
 * is used solely for RHS admission. Neither operation executes expansion.
 * static_empty returns whether emptiness is known; its output is meaningful
 * only on success. A false return establishes neither empty nor nonempty. */
bool shell_conditional_static_empty(const char *word, size_t length,
                                    bool *empty) SHELL_NONNULL(1, 3);
typedef enum {
  SHELL_DECIMAL_CAPTURE_UNCOVERED,
  SHELL_DECIMAL_CAPTURE_MISS,
  SHELL_DECIMAL_CAPTURE_MATCH,
} shell_decimal_capture_result_t;

typedef struct {
  size_t whole_start, whole_end;
  size_t group_start, group_end;
} shell_decimal_capture_t;

/* Bounded unquoted single-capture recipe, with literal ASCII affixes and
 * optional start/end anchors. The caller establishes case-sensitive matching.
 * A range requires certified C/POSIX collation. Without that contract,
 * admit only explicit digit lists, and only on an ASCII subject. Offsets
 * into the NUL-free subject are half-open and written only on MATCH. */
/* Per-primary matcher. Literal subjects retain raw source offsets;
 * resolved ones are already dequoted. Includes overlapping digit affixes. */
shell_decimal_capture_result_t
shell_conditional_effect_capture(const char *, size_t, const char *, size_t,
                                 bool, bool, shell_decimal_capture_t *)
    SHELL_NONNULL(1, 3, 7);
shell_decimal_capture_result_t shell_conditional_decimal_capture(
    const char *pattern, size_t pattern_length, const char *text,
    size_t text_length, bool c_locale, shell_decimal_capture_t *capture)
    SHELL_NONNULL(1, 3, 6);

/* Recover contiguous literal subject bytes after one admitted quote pair.
 * The capture adapter returns offsets into the original raw subject. */
static inline unsigned
shell_conditional_decimal_subject_quote_width(const char *text, size_t length) {
  return length >= 2u && (text[0] == '\'' || text[0] == '"') &&
         text[0] == text[length - 1u];
}
shell_decimal_capture_result_t shell_conditional_source_decimal_capture(
    const char *pattern, size_t pattern_length, const char *subject,
    size_t subject_length, bool c_locale, shell_decimal_capture_t *capture)
    SHELL_NONNULL(1, 3, 6);

bool shell_conditional_word_dynamic(const char *word, size_t length)
    SHELL_NONNULL(1);

/* Record conservative direct scalar reads in an admitted conditional word.
 * Selector traversal includes positional/special heads so their operator words
 * are visited too; only scalar value reads become ENV names. These are may-read
 * facts, not proof that each parameter operand executes on every path.
 * Executable children own their own dependencies. Names borrow source or
 * retained operation storage. The shared expansion scanner owns quote and
 * re-expansion context. False reports bounded traversal or retained-name
 * storage exhaustion. */
bool shell_conditional_visit_parameters(const char *word, size_t length,
                                        shell_arithmetic_reference_fn visitor,
                                        void *context) SHELL_NONNULL(1, 3);

/* Resolved values borrow validated NUL-free payloads. data may be NULL only
 * when length is zero; unknown values are obtained from static source or
 * remain unknown. condition is a complete supported parse of source. */
typedef struct {
  const char *data;
  size_t length;
  bool known;
} shell_conditional_value_t;

/* Return whether truth is known; only success writes truth. Resource exhaustion
 * cannot establish truth and remains observable through the enclosing source
 * operation. Uses operation scratch for one static value,
 * releasing it before return. Static star patterns use projected units and a
 * KMP prefix table with linear matching work. Patterns containing questions
 * compare anchored runs and search for the earliest interior runs in byte
 * and UTF-8 character modes. Zero/one-star work is linear; interior searches
 * may be quadratic and are charged to the source work allowance. Bounded
 * bracket patterns use the shared scalar matcher, comparing
 * full matches in both character modes, with complete strict UTF-8 outer
 * literals compared exactly. Simple trailing unmatched opening brackets,
 * including [] and [!] / [^] without a later active closing bracket,
 * project to literal atoms; following active stars/questions remain wildcards.
 * ASCII-only patterns retain the bitset fast
 * path; high literal bytes use the bounded row matcher with work charged
 * per subject unit and pattern atom. Standalone collating symbols with
 * unprotected single ASCII alphanumeric or shell-word-safe punctuation
 * content, or supported portable names, project to literal set members
 * except when used as range endpoints. Locale-dependent sets
 * (ranges, character classes and single-symbol or named equivalence classes)
 * and sets containing literal UTF-8 members use unconstrained character
 * atoms as an upper bound and establish only impossible matches.
 * The option domain establishes only its explicit shell-option premises.
 * Never executes expansion or allocates a heap. */
bool shell_conditional_evaluate(const char *source,
                                const shell_conditional_primary_t *condition,
                                const shell_conditional_value_t values[2],
                                bool *truth,
                                shell_bash_option_domain_t option_domain)
    SHELL_NONNULL(1, 2, 3, 4);

/* Exact intrinsic result of a prechecked numeric comparison whose operand
 * source words have no word expansion. Use the same scalar arithmetic as
 * ordinary conditions, but reject names, mutation, and every partial
 * comparison proof. Unavailable truth does not update the output. */
bool shell_conditional_evaluate_intrinsic_numeric(
    const char *source, const shell_conditional_primary_t *condition,
    bool *truth) SHELL_NONNULL(1, 2, 3);

/* Domain of the last Bash status is exactly 0..255. Only one of the
 * Boolean lanes of these comparisons determines a unique byte. */
static inline SHELL_NONNULL(4, 5) bool shell_status_byte_singleton(
    shell_numeric_comparison_t comparison, bool status_left, uint64_t bound,
    uint8_t *byte, bool *equal_on_true) {
  if (!status_left) {
    switch (comparison) {
    case SHELL_NUMERIC_LESS:
      comparison = SHELL_NUMERIC_GREATER;
      break;
    case SHELL_NUMERIC_LESS_EQUAL:
      comparison = SHELL_NUMERIC_GREATER_EQUAL;
      break;
    case SHELL_NUMERIC_GREATER:
      comparison = SHELL_NUMERIC_LESS;
      break;
    case SHELL_NUMERIC_GREATER_EQUAL:
      comparison = SHELL_NUMERIC_LESS_EQUAL;
      break;
    default:
      break;
    }
  }
  if (bound > UINT8_MAX)
    return false;
  switch (comparison) {
  case SHELL_NUMERIC_EQUAL:
  case SHELL_NUMERIC_NOT_EQUAL:
    *byte = (uint8_t)bound;
    *equal_on_true = comparison == SHELL_NUMERIC_EQUAL;
    return true;
  case SHELL_NUMERIC_LESS:
  case SHELL_NUMERIC_GREATER_EQUAL:
    if (bound != 1u && bound != UINT8_MAX)
      return false;
    *byte = bound == 1u ? 0u : UINT8_MAX;
    *equal_on_true = (comparison == SHELL_NUMERIC_LESS) == (bound == 1u);
    return true;
  case SHELL_NUMERIC_LESS_EQUAL:
  case SHELL_NUMERIC_GREATER:
    if (bound != 0u && bound != UINT8_MAX - 1u)
      return false;
    *byte = bound == 0u ? 0u : UINT8_MAX;
    *equal_on_true = (comparison == SHELL_NUMERIC_LESS_EQUAL) == (bound == 0u);
    return true;
  default:
    return false;
  }
}

#endif
