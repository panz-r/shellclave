#ifndef SHELL_ARITHMETIC_INTERNAL_H
#define SHELL_ARITHMETIC_INTERNAL_H

#include "shell_contract.h"
#include "shell_numeric_predicate_internal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Private analysis of immutable arithmetic source. Supported expressions use
 * only numeric literals, pure operators, parentheses and nested $((...)).
 * Recognition is independent of proof: arithmetic outside the checked signed
 * 64-bit proof domain remains supported with known == false. No runtime error
 * execution or variable lookup is performed. Outputs never borrow storage.
 * Required source is readable for length bytes, including length zero. */
typedef struct {
  bool supported;
  bool known;
  /* A defined nonzero outcome without a portable exact integer. Scalar
   * analysis publishes this fact only for expressions without name reads. */
  bool nonzero_without_value;
  int64_t value;
} shell_arithmetic_result_t;

shell_arithmetic_result_t shell_arithmetic_analyze(const char *source,
                                                   size_t length)
    SHELL_NONNULL(1);
typedef struct {
  const char *name;
  size_t name_length;
  uint64_t limit;
  unsigned positional_index, peer_positional_index;
  shell_numeric_comparison_t comparison;
  bool length_on_left;
  bool negated;
} shell_arithmetic_length_comparison_t;

/* A single bounded comparison between a plain scalar's length expansion
 * and a nonnegative literal integer. This cannot interpret the scalar's
 * contents as arithmetic text. Not admission for arithmetic word expansion. */
bool shell_arithmetic_length_comparison(
    const char *source, size_t length,
    shell_arithmetic_length_comparison_t *out) SHELL_NONNULL(1, 3);

bool shell_arithmetic_positional_length_comparison(
    const char *source, size_t length,
    shell_arithmetic_length_comparison_t *out) SHELL_NONNULL(1, 3);

/* One whole comparison of the actual positional field count, not a
 * character count or a lexical source-word count. */
/* One whole actual count value, optionally logically inverted. A bare
 * value retains the count rather than replacing it with a Boolean. */
bool shell_arithmetic_positional_count_value(const char *source, size_t length,
                                             bool *negated) SHELL_NONNULL(1, 3);

bool shell_arithmetic_positional_count_comparison(
    const char *source, size_t length,
    shell_arithmetic_length_comparison_t *out) SHELL_NONNULL(1, 3);

bool shell_arithmetic_positional_length_pair_comparison(
    const char *source, size_t length,
    shell_arithmetic_length_comparison_t *out) SHELL_NONNULL(1, 3);

/* Whole pure arithmetic command comparing one incoming status expansion
 * with a fixed in-range literal. Out is unchanged when unsupported. */
bool shell_arithmetic_status_comparison(const char *source, size_t length,
                                        uint8_t *status, bool *unequal)
    SHELL_NONNULL(1, 3, 4);

shell_arithmetic_result_t shell_arithmetic_analyze_command(const char *source,
                                                           size_t length)
    SHELL_NONNULL(1);

/* Expanded arithmetic values may read scalar names. Shell expansion syntax
 * and backslash escapes are not interpreted at this boundary. Their recursively
 * interpreted values remain unresolved; the observer records direct reads, not
 * a complete transitive dependency graph. Scalar mode retains pure operators;
 * prefix and postfix mutations are unsupported, including in skipped branches.
 * visitor may be NULL to classify only.
 */
typedef void (*shell_arithmetic_reference_fn)(const char *name, size_t length,
                                              void *context);
typedef enum {
  SHELL_ARITHMETIC_NO_INTERVAL,
  SHELL_ARITHMETIC_BOOLEAN_INTERVAL,     /* [0, 1] */
  SHELL_ARITHMETIC_NONNEGATIVE_INTERVAL, /* [0, 2] */
  SHELL_ARITHMETIC_NONPOSITIVE_INTERVAL, /* [-2, 0] */
} shell_arithmetic_small_interval_t;

typedef struct {
  shell_arithmetic_result_t result;
  bool references;
  bool mutation; /* Proven unsupported mutation; survives source projection. */
  /* Source expansion could not be reduced to pure arithmetic. Set only by
   * shell_conditional_arithmetic_operand(), which sees the undecoded operand;
   * shell_arithmetic_analyze_scalar() analyzes decoded text and leaves it
   * false. */
  bool unresolved;
  /* Pure, defined scalar arithmetic with no exact value or name reads. */
  shell_arithmetic_small_interval_t small_interval;
  /* Positive fixed magnitude of a pure sign-ambiguous value, or zero when
   * no such proof exists. The value is either m or -m for this magnitude m. */
  int64_t fixed_magnitude;
} shell_arithmetic_scalar_result_t;
shell_arithmetic_scalar_result_t
shell_arithmetic_analyze_scalar(const char *source, size_t length,
                                shell_arithmetic_reference_fn visitor,
                                void *context) SHELL_NONNULL(1);

/* As above, with an exact value lookup for reached names. The lookup
 * writes a checked integer on success. A failed lookup prevents a proof.
 * context is passed through to the lookup and may be NULL. */
typedef bool (*shell_arithmetic_lookup_fn)(const char *name, size_t length,
                                           int64_t *value, void *context);
shell_arithmetic_result_t
shell_arithmetic_resolve_scalar(const char *source, size_t length,
                                shell_arithmetic_lookup_fn lookup,
                                void *context) SHELL_NONNULL(1, 3);

typedef enum {
  SHELL_ARITH_UPDATE_ADD,
  SHELL_ARITH_UPDATE_SUBTRACT,
  SHELL_ARITH_UPDATE_ASSIGN,
  SHELL_ARITH_UPDATE_MULTIPLY,
  SHELL_ARITH_UPDATE_DIVIDE,
  SHELL_ARITH_UPDATE_REMAINDER,
  SHELL_ARITH_UPDATE_BIT_AND,
  SHELL_ARITH_UPDATE_BIT_XOR,
  SHELL_ARITH_UPDATE_BIT_OR,
  SHELL_ARITH_UPDATE_SHIFT_LEFT,
  SHELL_ARITH_UPDATE_SHIFT_RIGHT,
} shell_arithmetic_update_operator_t;

/* One direct update to an ordinary scalar, without recursive arithmetic
 * evaluation or additional writes. The plan borrows the name and any
 * right-hand side from the source. */
typedef struct {
  const char *name;
  size_t name_length;
  int64_t operand;
  const char *rhs;
  size_t rhs_length;
  shell_arithmetic_update_operator_t operation;
  bool postfix, operand_known;
} shell_arithmetic_scalar_update_t;

bool shell_arithmetic_scalar_update(const char *source, size_t length,
                                    shell_arithmetic_scalar_update_t *out)
    SHELL_NONNULL(1, 3);
/* Resolve a previously parsed write plan against an exact incoming
 * numeric lookup. A plain assignment never looks up its old destination.
 * Return the actual written value and expression value without changing
 * the caller's binding or partially publishing a failed result. */
bool shell_arithmetic_resolve_update(
    const shell_arithmetic_scalar_update_t *plan,
    shell_arithmetic_lookup_fn lookup, void *context, int64_t *written,
    int64_t *result) SHELL_NONNULL(1, 2, 4, 5);

/* Arithmetic-for expressions are not arithmetic commands. The
 * condition's nonzero value controls entry without publishing a shell
 * command return; empty condition is true, empty init/update is a no-op.
 * Evaluation describes any single direct write separately from that
 * value; the caller owns application and loop transfer. */
typedef enum {
  SHELL_ARITH_FOR_INITIALIZE,
  SHELL_ARITH_FOR_CONDITION,
  SHELL_ARITH_FOR_ADVANCE
} shell_arithmetic_for_phase_t;
typedef struct {
  bool empty, store;
  int64_t value, written;
  shell_arithmetic_scalar_update_t update;
} shell_arithmetic_for_result_t;
bool shell_arithmetic_for_evaluate(const char *source, size_t length,
                                   shell_arithmetic_for_phase_t phase,
                                   shell_arithmetic_lookup_fn lookup,
                                   void *context,
                                   shell_arithmetic_for_result_t *out)
    SHELL_NONNULL(1, 4, 6);

/* Control transfer of a bounded ordinary arithmetic-for activation.
 * Status bytes use the SAIR compact convention: zero unknown, otherwise
 * one plus the actual byte. Header phases never publish a command status.
 * The body supplies its independently completed status, including a
 * successful direct break or continue. A return abandons this activation. */
typedef enum {
  SHELL_ARITH_FOR_CONTROL_INITIALIZE,
  SHELL_ARITH_FOR_CONTROL_CONDITION,
  SHELL_ARITH_FOR_CONTROL_BODY,
  SHELL_ARITH_FOR_CONTROL_ADVANCE,
  SHELL_ARITH_FOR_CONTROL_DONE,
  SHELL_ARITH_FOR_CONTROL_RETURNED,
  SHELL_ARITH_FOR_CONTROL_TRANSFERRED
} shell_arithmetic_for_control_phase_t;
typedef enum {
  SHELL_ARITH_FOR_BODY_NORMAL,
  SHELL_ARITH_FOR_BODY_CONTINUE,
  SHELL_ARITH_FOR_BODY_BREAK,
  SHELL_ARITH_FOR_BODY_RETURN,
  /* A source-owned transfer to an enclosing loop. This loop cannot
   * publish a normal compound completion or run its advance phase. */
  SHELL_ARITH_FOR_BODY_OUTER_BREAK,
  SHELL_ARITH_FOR_BODY_OUTER_CONTINUE
} shell_arithmetic_for_body_transfer_t;
typedef struct {
  shell_arithmetic_for_control_phase_t phase;
  uint16_t observed_status, last_body_status;
} shell_arithmetic_for_control_t;
bool shell_arithmetic_for_control_begin(uint16_t incoming,
                                        shell_arithmetic_for_control_t *out)
    SHELL_NONNULL(2);
bool shell_arithmetic_for_control_expression(
    shell_arithmetic_for_control_t *control, shell_arithmetic_for_phase_t phase,
    const shell_arithmetic_for_result_t *result) SHELL_NONNULL(1, 3);
bool shell_arithmetic_for_control_body(
    shell_arithmetic_for_control_t *control,
    shell_arithmetic_for_body_transfer_t transfer, uint16_t raw)
    SHELL_NONNULL(1);
bool shell_arithmetic_for_control_result(
    const shell_arithmetic_for_control_t *control, uint16_t *raw)
    SHELL_NONNULL(1, 2);

bool shell_arithmetic_apply_scalar_update(
    const shell_arithmetic_scalar_update_t *update, int64_t previous,
    int64_t *written, int64_t *result) SHELL_NONNULL(1, 3, 4);

bool shell_arithmetic_substring_supported(const char *source, size_t length)
    SHELL_NONNULL(1);

#endif
