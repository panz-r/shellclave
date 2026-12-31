#ifndef SHELL_FLOW_PROGRAM_INTERNAL_H
#define SHELL_FLOW_PROGRAM_INTERNAL_H

#include "shell_dep_metadata_internal.h"
#include "shell_depgraph_internal.h"
#include "shell_flow.h"
#include "shell_status_internal.h"

/* Keep the normalization boundary separate from point layout and linking.
 * Both consume the same status recipe, not separate readings of the node. */
typedef enum {
  CONTROL_NONE,
  CONTROL_RETURN,
  CONTROL_MAY_EXIT,
  CONTROL_REPLACE,
  CONTROL_MUST_EXIT,
  CONTROL_SCOPED_EXIT,
  CONTROL_REDIRECT_ONLY,
  CONTROL_PREDICATE,
  CONTROL_PIPELINE,
  CONTROL_ASYNC_LAUNCH,
  CONTROL_JOB_CAPTURE,
  CONTROL_OPTIND_RESET,
  CONTROL_DECIMAL_CAPTURE_SAVE,
  CONTROL_ENTRY_SCALAR_STORE,
  CONTROL_CAPTURE_ASSIGNMENT,
  CONTROL_LIST,
  CONTROL_SUBSHELL,
  CONTROL_IF,
  CONTROL_CASE,
  CONTROL_ORDERED_CASE,
} control_stage_kind_t;

typedef struct {
  uint32_t owner, document, fd;
} shell_flow_path_open_witness_t;

/* The caller has already checked source graph and capture coverage. */
bool shell_flow_path_open_witness(const shell_dep_graph_t *graph,
                                  const shell_dep_edge_t *edge,
                                  shell_flow_path_open_witness_t *out)
    SHELL_NONNULL(1, 2, 3);

/* Source-level literal pathname observations are the admitted ordinary
 * slice. Dynamic and callback-resolved paths do not certify new control
 * topology, even when the particular captured pathname is known. */
static inline SHELL_NONNULL(1) bool shell_flow_literal_test_document(
    const shell_dep_node_t *node) {
  return node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_FILE &&
         !(node->doc.flags &
           (SHELL_DEP_DOC_FLAG_DYNAMIC_NAME | SHELL_DEP_DOC_FLAG_RESOLVED_PATH |
            SHELL_DEP_DOC_FLAG_EXPANSION_FAILED));
}

static inline bool shell_flow_is_scalar_store(uint8_t kind) {
  return kind == CONTROL_JOB_CAPTURE || kind == CONTROL_OPTIND_RESET ||
         kind == CONTROL_DECIMAL_CAPTURE_SAVE ||
         kind == CONTROL_ENTRY_SCALAR_STORE ||
         kind == CONTROL_CAPTURE_ASSIGNMENT;
}

static inline bool shell_flow_is_status_recipe(uint8_t kind) {
  return kind == CONTROL_PREDICATE || kind == CONTROL_PIPELINE;
}

enum {
  CONTROL_SETUP = 1u << 0,
  CONTROL_NEGATED = 1u << 1,
  CONTROL_EMPTY_CASE = 1u << 2,
  CONTROL_TRAILING_EMPTY = 1u << 3,
  CONTROL_RETURNS_SUCCESS = 1u << 4,
  CONTROL_RETURNS_FAILURE = 1u << 5,
  CONTROL_SCALAR_READ = 1u << 6,
  CONTROL_AGGREGATE = 1u << 7,
  CONTROL_CASE_OPTIONAL_FALLTHROUGH = CONTROL_RETURNS_SUCCESS,
  /* Separate fallible tail setup from normal body completion when their
   * masks differ or an invoked tail retains distinct phase provenance. */
  CONTROL_PIPE_SPLIT_TAIL_SETUP = CONTROL_EMPTY_CASE,
  CONTROL_PIPE_INVERTED_TAIL_SETUP = CONTROL_TRAILING_EMPTY,
  /* Ordinary return recipe only: fallible temporary Bash cursor binding,
   * distinct from a file setup or a persistent scalar store. */
  CONTROL_TEMP_OPTIND_SETUP = CONTROL_AGGREGATE,
  /* A RETURN has two ordered setup phases: literal file setup, then
   * the separate temporary cursor binding. Reuse an unused return bit. */
  CONTROL_TEMP_OPTIND_WITH_FILE = CONTROL_SCALAR_READ,
  /* Subshell recipe only: a transfer in its body needs restore ports. */
  CONTROL_SCOPE_RESTORE = CONTROL_EMPTY_CASE,
};

typedef enum {
  CONTROL_PIPE_PASSIVE,
  CONTROL_PIPE_FIXED_SUCCESS,
  CONTROL_PIPE_FIXED_FAILURE,
  CONTROL_PIPE_INDEPENDENT_RETURN,
  CONTROL_PIPE_TAIL_RETURN,
  CONTROL_PIPE_TAIL_INVERTED,
} control_pipeline_kind_t;

typedef struct {
  uint8_t kind, flags;
  union {
    uint8_t case_bodies;
    uint8_t pipeline_kind;
    uint8_t job_capture_document;
  };
  union {
    uint8_t case_optional_prefix;
    uint8_t capture_producer; /* Substitution producer owner plus one. */
    uint8_t
        entry_value_document; /* Literal origin of a prefix store, plus one. */
  };
  uint16_t case_status_literal; /* Nonzero byte plus one. */
  uint16_t case_status_secondary;
  uint8_t case_status_empty_exact;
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
  /* Effective leading inversion suppresses the failure role. */
  shell_flow_owner_set_t tested_negation;
  /* Original owner for a run's separately observable phases, biased by one. */
  uint8_t pipeline_phase_owner[SHELL_DEP_MAX_NODES];
  /* Source owners of admitted pipeline stages, including passive ones. */
  uint8_t pipeline_head[SHELL_DEP_MAX_NODES];
  shell_flow_owner_set_t pipeline_tail;
  /* Immediate lexical scope, from the same census used for control links. */
  uint8_t owner_parent[SHELL_DEP_MAX_NODES];
  uint8_t read_process_framing[(SHELL_DEP_MAX_NODES + 3u) / 4u];
  uint8_t next[SHELL_DEP_MAX_NODES];
  uint8_t connector[SHELL_DEP_MAX_NODES];
  uint8_t body[SHELL_DEP_MAX_NODES], case_next_body[SHELL_DEP_MAX_NODES];
  uint8_t yes[SHELL_DEP_MAX_NODES], no[SHELL_DEP_MAX_NODES];
  uint8_t tail[SHELL_DEP_MAX_NODES];
} control_shape_t;

/* Adapter for the unchanged effect graph. model is zero initialized and
 * disjoint from graph. When requested in parent mode, enclosing_setup
 * is a separate writable owner set, defined only on success. No
 * partially admitted program is published. */
bool shell_flow_program_from_depgraph(
    const shell_dep_graph_t *graph, control_shape_t *model, bool parent_only,
    bool allow_launch_cohorts, shell_flow_owner_set_t *enclosing_setup,
    const shell_dep_capture_assignment_index_t *captures) SHELL_NONNULL(1, 2);

/* The program is the unchanged result of a successful admission adapter.
 * Output does not overlap program. Only a complete graph publishes points. */
bool shell_flow_program_emit(const control_shape_t *program,
                             shell_flow_graph_t *out) SHELL_NONNULL(1, 2);
bool shell_flow_program_emit_fixed_errexit(const control_shape_t *program,
                                           shell_flow_graph_t *out)
    SHELL_NONNULL(1, 2);

/* Rising into a continuation consumes the returned possibilities, not
 * an invocation or a raw-success anchor. */
static inline uint8_t shell_flow_returning_flags(uint8_t status) {
  return ((status & SHELL_STATUS_SUCCESS) ? CONTROL_RETURNS_SUCCESS : 0) |
         ((status & SHELL_STATUS_FAILURE) ? CONTROL_RETURNS_FAILURE : 0);
}

/* Return the semantic vocabulary rather than exposing the encoding of
 * control recipe flags to clients or the outgoing-edge scan. */
static inline uint8_t shell_flow_returning_mask(uint8_t flags) {
  return ((flags & CONTROL_RETURNS_SUCCESS) ? SHELL_STATUS_SUCCESS : 0) |
         ((flags & CONTROL_RETURNS_FAILURE) ? SHELL_STATUS_FAILURE : 0);
}

/* Normalize a producer’s truth: unknown contributes both routes. A
 * pipeline inversion is applied only once, while linking continuations. */
static inline uint8_t
shell_flow_predicate_flags(shell_conditional_truth_t truth, bool negated) {
  uint8_t status =
      (truth != SHELL_CONDITIONAL_FALSE ? SHELL_STATUS_SUCCESS : 0) |
      (truth != SHELL_CONDITIONAL_TRUE ? SHELL_STATUS_FAILURE : 0);
  return shell_flow_returning_flags(status) | (negated ? CONTROL_NEGATED : 0);
}

/* A known arithmetic outcome alone is not a purity certificate. Keep
 * this slice to numeric expressions without names, substitutions,
 * assignment or mutation. The parser supplies the checked result. */
static inline SHELL_NONNULL(1) bool shell_flow_is_pure_arithmetic(
    const shell_dep_cmd_t *cmd) {
  if (!cmd->arithmetic_expression ||
      cmd->arithmetic_truth == SHELL_ARITHMETIC_UNKNOWN)
    return false;
  const char *text = cmd->arithmetic_expression;
  bool digit = false;
  for (uint32_t i = 0; i < cmd->arithmetic_expression_length; ++i) {
    char c = text[i];
    if (c >= '0' && c <= '9')
      digit = true;
    else if (c != ' ' && c != '\t' && c != '(' && c != ')' && c != '+' &&
             c != '-' && c != '*' && c != '/' && c != '%')
      return false;
  }
  return digit;
}

static inline uint8_t
shell_flow_scalar_read_flag(shell_conditional_predicate_t predicate) {
  return predicate == SHELL_CONDITIONAL_VARIABLE_SET ||
                 predicate == SHELL_CONDITIONAL_VARIABLE_NAMEREF
             ? CONTROL_SCALAR_READ
             : 0;
}

/* Recover observation roles after either producer or adapter admission.
 * A compound conditional's individual passive observations belong to the
 * dependency graph, not to the scalar aggregate truth. */
static inline SHELL_NONNULL(1) uint8_t
    shell_flow_observation_flags(const shell_dep_cmd_t *cmd) {
  if (cmd->kind == SHELL_COMMAND_CONDITIONAL &&
      cmd->conditional_predicate == SHELL_CONDITIONAL_PREDICATE_NONE)
    return CONTROL_AGGREGATE | CONTROL_SCALAR_READ;
  return shell_flow_scalar_read_flag(cmd->conditional_predicate);
}

/* Read the modeled raw truth of an admitted arithmetic or conditional
 * body without rechecking expression spelling or effect coverage. A
 * scalar state test remains unknown in the initial graph. */
static inline SHELL_NONNULL(1) shell_conditional_truth_t
    shell_flow_certified_local_truth(const shell_dep_cmd_t *cmd) {
  if (cmd->kind == SHELL_COMMAND_ARITHMETIC)
    return cmd->arithmetic_truth == SHELL_ARITHMETIC_NONZERO
               ? SHELL_CONDITIONAL_TRUE
               : SHELL_CONDITIONAL_FALSE;
  return shell_flow_scalar_read_flag(cmd->conditional_predicate)
             ? SHELL_CONDITIONAL_UNKNOWN
             : cmd->conditional_truth;
}

/* A zero mask is unsupported. Return a single typed status fact that both
 * certifies the body and describes its accepted dependency observation.
 * Internal conditional negation is already part of truth. */
static inline SHELL_NONNULL(1) uint8_t
    shell_flow_local_status(const shell_dep_cmd_t *cmd) {
  if (cmd->backgrounded || cmd->pipeline_time_mode != SHELL_PIPE_TIME_NONE ||
      (cmd->has_redirections && !cmd->status_file_redirections))
    return 0;
  bool negated = cmd->pipeline_negated;
  if (cmd->kind == SHELL_COMMAND_ARITHMETIC) {
    shell_dep_scalar_length_test_t test;
    unsigned positional_index, positional_indices[2];
    uint8_t status;
    bool equal_on_success;
    if (shell_dep_scalar_length_test(cmd, &test) ||
        shell_dep_positional_length_test(cmd, &test, &positional_index) ||
        shell_dep_positional_length_pair(cmd, &test, positional_indices) ||
        shell_dep_exact_status_guard(cmd, &status, &equal_on_success))
      return CONTROL_SCALAR_READ |
             shell_flow_predicate_flags(SHELL_CONDITIONAL_UNKNOWN, negated);
    if (!shell_flow_is_pure_arithmetic(cmd))
      return 0;
    return shell_flow_predicate_flags(shell_flow_certified_local_truth(cmd),
                                      negated);
  }
  if (cmd->kind != SHELL_COMMAND_CONDITIONAL)
    return 0;
  if (cmd->conditional_unresolved || cmd->conditional_arithmetic_unresolved)
    return shell_dep_flow_passive_scalar_predicate(cmd)
               ? CONTROL_SCALAR_READ | shell_flow_predicate_flags(
                                           SHELL_CONDITIONAL_UNKNOWN, negated)
               : 0;
  const shell_conditional_predicate_t predicate = cmd->conditional_predicate;
  const shell_conditional_truth_t truth = shell_flow_certified_local_truth(cmd);
  if (shell_conditional_numeric(predicate))
    return truth == SHELL_CONDITIONAL_UNKNOWN
               ? 0
               : shell_flow_predicate_flags(truth, negated);
  if (shell_dep_conditional_file_test(predicate) ||
      shell_dep_conditional_file_comparison(predicate))
    return shell_flow_predicate_flags(truth, negated);
  switch (predicate) {
  case SHELL_CONDITIONAL_PREDICATE_NONE:
    /* A compound expression has no single predicate tag. Reuse its
     * aggregate truth only; the graph adapter still requires coverage
     * for every retained dependency edge. */
    if (!cmd->conditional_expression || cmd->conditional_operand_count ||
        (truth == SHELL_CONDITIONAL_UNKNOWN &&
         !cmd->conditional_status_covered))
      return 0;
    return shell_flow_observation_flags(cmd) |
           shell_flow_predicate_flags(truth, negated);
  case SHELL_CONDITIONAL_STRING_NONEMPTY:
  case SHELL_CONDITIONAL_STRING_EMPTY:
  case SHELL_CONDITIONAL_STRING_EQUAL:
  case SHELL_CONDITIONAL_STRING_NOT_EQUAL:
  case SHELL_CONDITIONAL_PATTERN_MATCH:
  case SHELL_CONDITIONAL_PATTERN_NOT_MATCH:
    return truth == SHELL_CONDITIONAL_UNKNOWN
               ? 0
               : shell_flow_predicate_flags(truth, negated);
  case SHELL_CONDITIONAL_DECIMAL_CAPTURE:
    return shell_flow_predicate_flags(truth, negated);
  case SHELL_CONDITIONAL_VARIABLE_SET:
  case SHELL_CONDITIONAL_VARIABLE_NAMEREF:
    return shell_flow_scalar_read_flag(predicate) |
           shell_flow_predicate_flags(truth, negated);
  case SHELL_CONDITIONAL_OPTION_SET:
  case SHELL_CONDITIONAL_POSITIONAL_SET:
  case SHELL_CONDITIONAL_STRING_LESS:
  case SHELL_CONDITIONAL_STRING_GREATER:
  case SHELL_CONDITIONAL_TERMINAL:
    return shell_flow_predicate_flags(truth, negated);
  default:
    return 0;
  }
}

#endif
