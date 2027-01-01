#ifndef SHELL_ACTIVATION_INTERNAL_H
#define SHELL_ACTIVATION_INTERNAL_H
#include "shell_activation.h"

/* Typed operand roles. Expansion is deliberately independent of the
 * source admission grammar. An indexed scalar requires actual presence;
 * a vector beyond the frame can instead have zero fields. */
typedef enum { ACT_LITERAL, ACT_INDEX, ACT_VECTOR, ACT_ITERATOR } act_role_t;
typedef struct {
  act_role_t role;
  shell_source_span_t bytes;
  int index;
  bool limited;
  unsigned length;
} act_word_t;
typedef struct {
  unsigned count;
  shell_source_span_t fields[SHELL_ACT_ARGS];
} act_values_t;
shell_dep_error_t act_expand(const act_word_t *words, unsigned count,
                             shell_act_args_t args,
                             const shell_source_span_t *iterator,
                             act_values_t *out) SHELL_NONNULL(1, 5);
#endif
