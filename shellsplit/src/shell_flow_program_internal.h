#ifndef SHELL_FLOW_PROGRAM_INTERNAL_H
#define SHELL_FLOW_PROGRAM_INTERNAL_H

#include "shell_flow.h"

/* Keep the normalization boundary separate from point layout and linking.
 * Both consume the same status recipe, not separate readings of the node. */
typedef enum {
  CONTROL_NONE,
  CONTROL_RETURN,
  CONTROL_MAY_EXIT,
  CONTROL_MUST_EXIT,
  CONTROL_PREDICATE,
  CONTROL_LIST,
  CONTROL_IF,
  CONTROL_CASE,
  CONTROL_ORDERED_CASE,
} control_stage_kind_t;

enum {
  CONTROL_SETUP = 1u << 0,
  CONTROL_NEGATED = 1u << 1,
  CONTROL_EMPTY_CASE = 1u << 2,
  CONTROL_TRAILING_EMPTY = 1u << 3,
  CONTROL_PREDICATE_TRUE = 1u << 4,
  CONTROL_PREDICATE_FALSE = 1u << 5,
};

typedef struct {
  uint8_t kind, flags, case_bodies;
} control_stage_t;

/* The emitter consumes control semantics, not depgraph edge encodings.
 * A zero connector is a list head; sequence enters regardless of status. */
typedef enum {
  CONTROL_HEAD,
  CONTROL_SEQUENCE,
  CONTROL_ON_SUCCESS,
  CONTROL_ON_FAILURE,
} control_connector_t;

/* IDs are biased by one so zero means no stage. A group is one root-list
 * stage; its status lists are not successive commands in that list. */
_Static_assert(SHELL_DEP_MAX_NODES < UINT8_MAX, "control shape node IDs");
typedef struct {
  uint8_t head, stage_count, owner_count;
  control_stage_t stages[SHELL_DEP_MAX_NODES];
  uint8_t next[SHELL_DEP_MAX_NODES];
  uint8_t connector[SHELL_DEP_MAX_NODES];
  uint8_t body[SHELL_DEP_MAX_NODES], case_next_body[SHELL_DEP_MAX_NODES];
  uint8_t yes[SHELL_DEP_MAX_NODES], no[SHELL_DEP_MAX_NODES];
  uint8_t tail[SHELL_DEP_MAX_NODES];
} control_shape_t;

/* Adapter for the unchanged effect graph. model is zero initialized and
 * disjoint from graph. No partially admitted program is published. */
bool shell_flow_program_from_depgraph(const shell_dep_graph_t *graph,
                                      control_shape_t *model)
    SHELL_NONNULL(1, 2);

/* The program is the unchanged result of a successful admission adapter.
 * Output does not overlap program. Only a complete graph publishes points. */
bool shell_flow_program_emit(const control_shape_t *program,
                             shell_flow_graph_t *out) SHELL_NONNULL(1, 2);

/* Normalize a producer's truth: unknown contributes both routes. A
 * pipeline inversion is applied only once, while linking continuations. */
static inline uint8_t
shell_flow_predicate_flags(shell_conditional_truth_t truth, bool negated) {
  return (truth != SHELL_CONDITIONAL_FALSE ? CONTROL_PREDICATE_TRUE : 0) |
         (truth != SHELL_CONDITIONAL_TRUE ? CONTROL_PREDICATE_FALSE : 0) |
         (negated ? CONTROL_NEGATED : 0);
}

/* A known arithmetic outcome alone is not a purity certificate. For the
 * first slice admit a decimal literal with horizontal padding and no reads
 * or assignments. The depgraph's arithmetic proof supplies its truth. */
static inline SHELL_NONNULL(1) bool shell_flow_is_literal_arithmetic(
    const shell_dep_cmd_t *cmd) {
  if (!cmd->arithmetic_expression ||
      cmd->arithmetic_truth == SHELL_ARITHMETIC_UNKNOWN)
    return false;
  const char *text = cmd->arithmetic_expression;
  uint32_t i = 0, n = cmd->arithmetic_expression_length;
  while (i < n && (text[i] == ' ' || text[i] == '\t'))
    ++i;
  if (i < n && (text[i] == '+' || text[i] == '-')) {
    ++i;
    while (i < n && (text[i] == ' ' || text[i] == '\t'))
      ++i;
  }
  uint32_t start = i;
  while (i < n && text[i] >= '0' && text[i] <= '9')
    ++i;
  if (i == start)
    return false;
  while (i < n && (text[i] == ' ' || text[i] == '\t'))
    ++i;
  return i == n;
}

/* Shared producer/adapter certificate. The producer's conditional truth
 * already includes internal !; the emitter applies pipeline ! separately. */
static inline SHELL_NONNULL(1) bool shell_flow_is_local_predicate(
    const shell_dep_cmd_t *cmd) {
  if (cmd->backgrounded || cmd->pipeline_time_mode != SHELL_PIPE_TIME_NONE ||
      cmd->has_redirections)
    return false;
  if (cmd->kind == SHELL_COMMAND_ARITHMETIC)
    return shell_flow_is_literal_arithmetic(cmd);
  if (cmd->kind != SHELL_COMMAND_CONDITIONAL || cmd->conditional_unresolved ||
      cmd->conditional_arithmetic_unresolved)
    return false;
  switch (cmd->conditional_predicate) {
  case SHELL_CONDITIONAL_STRING_NONEMPTY:
  case SHELL_CONDITIONAL_STRING_EMPTY:
  case SHELL_CONDITIONAL_STRING_EQUAL:
  case SHELL_CONDITIONAL_STRING_NOT_EQUAL:
  case SHELL_CONDITIONAL_PATTERN_MATCH:
  case SHELL_CONDITIONAL_PATTERN_NOT_MATCH:
  case SHELL_CONDITIONAL_NUMERIC_EQUAL:
  case SHELL_CONDITIONAL_NUMERIC_NOT_EQUAL:
  case SHELL_CONDITIONAL_NUMERIC_LESS:
  case SHELL_CONDITIONAL_NUMERIC_LESS_EQUAL:
  case SHELL_CONDITIONAL_NUMERIC_GREATER:
  case SHELL_CONDITIONAL_NUMERIC_GREATER_EQUAL:
    return cmd->conditional_truth != SHELL_CONDITIONAL_UNKNOWN;
  case SHELL_CONDITIONAL_OPTION_SET:
  case SHELL_CONDITIONAL_VARIABLE_SET:
  case SHELL_CONDITIONAL_VARIABLE_NAMEREF:
  case SHELL_CONDITIONAL_POSITIONAL_SET:
  case SHELL_CONDITIONAL_STRING_LESS:
  case SHELL_CONDITIONAL_STRING_GREATER:
  case SHELL_CONDITIONAL_TERMINAL:
  case SHELL_CONDITIONAL_FILE_EXISTS:
  case SHELL_CONDITIONAL_FILE_REGULAR:
  case SHELL_CONDITIONAL_FILE_DIRECTORY:
  case SHELL_CONDITIONAL_FILE_SYMLINK:
  case SHELL_CONDITIONAL_FILE_NONEMPTY:
  case SHELL_CONDITIONAL_FILE_BLOCK:
  case SHELL_CONDITIONAL_FILE_CHARACTER:
  case SHELL_CONDITIONAL_FILE_FIFO:
  case SHELL_CONDITIONAL_FILE_SOCKET:
  case SHELL_CONDITIONAL_FILE_READABLE:
  case SHELL_CONDITIONAL_FILE_WRITABLE:
  case SHELL_CONDITIONAL_FILE_EXECUTABLE:
  case SHELL_CONDITIONAL_FILE_SETUID:
  case SHELL_CONDITIONAL_FILE_SETGID:
  case SHELL_CONDITIONAL_FILE_STICKY:
  case SHELL_CONDITIONAL_FILE_OWNED_BY_USER:
  case SHELL_CONDITIONAL_FILE_OWNED_BY_GROUP:
  case SHELL_CONDITIONAL_FILE_MODIFIED_SINCE_READ:
  case SHELL_CONDITIONAL_FILE_NEWER:
  case SHELL_CONDITIONAL_FILE_OLDER:
  case SHELL_CONDITIONAL_FILE_SAME:
    return true;
  default:
    return false;
  }
}

#endif
