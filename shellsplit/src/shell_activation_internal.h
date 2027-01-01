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

typedef struct {
  unsigned definition;
  act_values_t values;
  bool tested;
} act_frame_t;
typedef struct {
  unsigned depth;
  act_frame_t frames[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS];
} act_stack_t;
/* Calls are bounded both structurally and by descent against the nearest
 * matching live definition (including mutual recursion). Sibling calls
 * after unwind do not share a descent obligation. */
shell_dep_error_t act_enter(act_stack_t *stack, unsigned definition,
                            const act_values_t *values, bool tested)
    SHELL_NONNULL(1, 3);
void act_leave(act_stack_t *stack) SHELL_NONNULL(1);

typedef enum { ACT_ALWAYS, ACT_AND, ACT_OR } act_link_t;
typedef struct {
  bool run, tested;
} act_context_t;
/* Left-associative links inspect the previous reached status. Prefix
 * positions are tested regardless of which suffix later executes. */
act_context_t act_context(act_link_t incoming, act_link_t following,
                          bool inherited, unsigned char previous);
typedef enum { ACT_FALLTHROUGH, ACT_RETURN, ACT_ABORT } act_exit_t;
typedef struct {
  unsigned char byte;
  act_exit_t reason;
} act_completion_t;
act_completion_t act_complete(unsigned char raw, bool errexit, bool tested,
                              bool returning);
#endif
