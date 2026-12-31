#ifndef SHELL_DEP_METADATA_INTERNAL_H
#define SHELL_DEP_METADATA_INTERNAL_H

#include "shell_conditional_internal.h"
#include "shell_depgraph.h"
#include "shell_status_internal.h"

#include <string.h>

/* Extract the metadata kind and optional raw-result restriction from
 * one signed, validated file-test certificate. Zero means no observation. */
static inline unsigned shell_dep_test_file_kind(int polarity) {
  unsigned magnitude = polarity < 0 ? (unsigned)-polarity : (unsigned)polarity;
  return magnitude && magnitude < SHELL_DEP_TEST_FILE_ALL_TRUE
             ? ((magnitude - 1u) % 2u) + 1u
             : 0;
}

static inline unsigned shell_dep_test_file_lane(int polarity) {
  unsigned magnitude = polarity < 0 ? (unsigned)-polarity : (unsigned)polarity;
  return magnitude - shell_dep_test_file_kind(polarity);
}

static inline unsigned shell_dep_test_file_group(int polarity) {
  unsigned magnitude = polarity < 0 ? (unsigned)-polarity : (unsigned)polarity;
  return magnitude >= SHELL_DEP_TEST_FILE_ALL_TRUE ? magnitude : 0;
}

/* A joint Boolean lane conveys a shared metadata truth only when each
 * subtree containing observations proves it on that same lane. The
 * caller owns the evaluation semantics that select a non-shortcut lane. */
static inline uint8_t shell_dep_metadata_joint_lane(bool left_observed,
                                                    uint8_t left,
                                                    bool right_observed,
                                                    uint8_t right,
                                                    uint8_t lane) {
  return (!left_observed || (left & lane)) &&
                 (!right_observed || (right & lane))
             ? lane
             : 0;
}

enum { SHELL_METADATA_ABSENT = 4u };

/* Project the child outcomes compatible with a parent lane. When the left
 * result already determines the parent, Bash [[ ]] skips the right body,
 * whereas the admitted test/[ Boolean grammar evaluates that right primary.
 * Callers supply the statuses already obtained from their semantic pass. */
static inline SHELL_NONNULL(6, 7) void shell_metadata_child_lanes(
    uint8_t allowed, uint8_t enter, uint8_t left_status, uint8_t right_status,
    bool eager, uint8_t *left, uint8_t *right) {
  uint8_t skip = shell_status_invert(enter);
  *left = *right = allowed & SHELL_METADATA_ABSENT;
  if ((allowed & skip) && (left_status & skip)) {
    *left |= skip;
    *right |= eager ? right_status : SHELL_METADATA_ABSENT;
  }
  uint8_t following = allowed & right_status & SHELL_STATUS_EITHER;
  if ((left_status & enter) && following) {
    *left |= enter;
    *right |= following;
  }
}

/* Project the value-domain category without losing the separate exclusion. */
static inline shell_dep_scalar_fact_kind_t
shell_dep_scalar_fact_category(shell_dep_scalar_fact_kind_t kind) {
  if (kind == SHELL_DEP_SCALAR_EXCLUDES)
    return SHELL_DEP_SCALAR_PRESENT;
  if (kind == SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES)
    return SHELL_DEP_SCALAR_NONEMPTY;
  return kind;
}

/* Ordinary scalar selection opcodes are normalized once by the lowerer.
 * Both the value evaluator and the history consumer use this relation. */
static inline uint32_t shell_sair_scalar_copy_condition(char op) {
  switch (op) {
  case 0:
    return SHELL_SAIR_READ_COPY;
  case '-':
  case '?':
    return SHELL_SAIR_READ_COPY_IF_SET;
  case 'D':
  case 'E':
    return SHELL_SAIR_READ_COPY_IF_NONEMPTY;
  default:
    return 0;
  }
}

static inline bool shell_sair_scalar_read_copies(uint32_t condition, bool set,
                                                 bool nonempty) {
  return condition == SHELL_SAIR_READ_COPY ||
         (condition == SHELL_SAIR_READ_COPY_IF_SET && set) ||
         (condition == SHELL_SAIR_READ_COPY_IF_NONEMPTY && nonempty);
}

/* The observations preceding an operation are stored contiguously. */
static inline SHELL_NONNULL(1) uint32_t
    shell_sair_observation_begin(const shell_dep_graph_t *g, uint32_t i) {
  while (i && (g->sair_operations[i - 1].kind == SHELL_SAIR_SCALAR_READ ||
               g->sair_operations[i - 1].kind == SHELL_SAIR_VALUE_COMPOSITION ||
               g->sair_operations[i - 1].kind == SHELL_SAIR_ARGUMENT_VECTOR ||
               g->sair_operations[i - 1].kind ==
                   SHELL_SAIR_SPARSE_ARRAY_ELEMENT_READ))
    --i;
  return i;
}

/* Certified exit of the nearest child shell is not a submission termination
 * or a state transfer into its parent. */
static inline bool shell_dep_child_exit(uint8_t kind) {
  return kind == SHELL_DEP_SHELL_EXIT_CHILD_SUCCESS ||
         kind == SHELL_DEP_SHELL_EXIT_CHILD_FAILURE ||
         kind == SHELL_DEP_SHELL_EXIT_CHILD_INCOMING;
}

/* Static setup can track local numeric bindings in two packed access
 * masks. Larger and named descriptors stay outside this certificate. */
enum { DEP_SETUP_FD_MAX = 9 };

static inline bool shell_dep_setup_fd(uint32_t fd) {
  return fd <= DEP_SETUP_FD_MAX;
}

static inline bool shell_dep_inline_input(shell_dep_doc_kind_t kind) {
  return kind == SHELL_DOC_HERESTRING || kind == SHELL_DOC_HEREDOC;
}

/* The reserved endpoint representation belongs to Shellsplit. */
enum {
  DEP_ENDPOINT_TERMINAL_PIPE = 1,
  /* A pipe resource, distinct from a producer-to-consumer collector. It may
   * have only readers, only writers, or both, including a bidirectional open.
   * No direct child-to-parent transfer is implied by sharing this resource. */
  DEP_ENDPOINT_PROCESS_PIPE = 2,
};

static inline SHELL_NONNULL(1) bool shell_dep_is_terminal_pipe(
    const shell_dep_node_t *node) {
  return node->type == SHELL_NODE_ENDPOINT &&
         node->endpoint.reserved == DEP_ENDPOINT_TERMINAL_PIPE;
}

/* Convert conditional vocabulary to the retained metadata representation.
 * Nonmatching predicate families have no metadata flag or comparison kind. */
static inline uint32_t
shell_dep_conditional_file_test(shell_conditional_predicate_t predicate) {
  return shell_conditional_file(predicate)
             ? (uint32_t)SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS
                   << (predicate - SHELL_CONDITIONAL_FILE_EXISTS)
             : 0;
}

static inline uint8_t
shell_dep_conditional_file_comparison(shell_conditional_predicate_t predicate) {
  switch (predicate) {
#define SHELL_DEP_COMPARISON(kind, name, ordinal, spelling)                    \
  case SHELL_CONDITIONAL_FILE_##kind:                                          \
    return SHELL_FILE_COMPARE_##kind;
    SHELL_FILE_COMPARISONS(SHELL_DEP_COMPARISON)
#undef SHELL_DEP_COMPARISON
  default:
    return 0;
  }
}

static inline bool shell_dep_env_is_indexed(uint16_t form) {
  return (form & (~SHELL_DEP_ENV_NAME_BITS | SHELL_DEP_ENV_INDEXED)) ==
         SHELL_DEP_ENV_INDEXED;
}

static inline uint16_t shell_dep_env_operation(uint16_t form) {
  if (shell_dep_env_is_indexed(form))
    return form & SHELL_DEP_ENV_INDEXED_REMOVE ? SHELL_DEP_ENV_REMOVE_EXPORT
                                               : SHELL_DEP_ENV_EXPORT;
  return form & ~SHELL_DEP_ENV_NAME_BITS;
}

/* A certified scalar export operation names its operands relative to the
 * resolved builtin, not the outer argv head. form carries the operation
 * and optional argv framing bits; cached length bits are ignored. */
static inline SHELL_NONNULL(1) uint32_t
    shell_dep_env_operand_index(const shell_dep_cmd_t *cmd, uint16_t form) {
  if (shell_dep_env_is_indexed(form))
    return cmd->effective_command_token + (form & SHELL_DEP_ENV_LENGTH_BITS);
  bool bare = (form & ~SHELL_DEP_ENV_NAME_BITS) == SHELL_DEP_ENV_EXPORT
                  ? !(form & SHELL_DEP_ENV_EXPORT_MODE)
                  : (form & SHELL_DEP_ENV_BARE) != 0;
  return cmd->effective_command_token + (bare ? 1u : 2u) +
         ((form & SHELL_DEP_ENV_END_OPTIONS) != 0);
}

/* Keep membership scans bounded independently of argv size. */
enum { SHELL_DEP_ENV_MAX_OPERANDS = 4 };

/* Look up only the requested name. Lists have already been validated
 * by lowering; match the identifier boundary without parsing any RHS.
 * An export of a bare name changes only its attribute and does not undo
 * an earlier assignment in the same list. Prefer the last assignment. */
static inline SHELL_NONNULL(1, 3) uint32_t
    shell_dep_env_matching_operand(const shell_dep_cmd_t *cmd,
                                   uint16_t operation, const char *name,
                                   size_t length) {
  uint32_t first = shell_dep_env_operand_index(cmd, cmd->status_env);
  uint16_t cached = shell_dep_env_is_indexed(cmd->status_env)
                        ? 0u
                        : cmd->status_env & SHELL_DEP_ENV_LENGTH_BITS;
  if (cached)
    return cached == length && !memcmp(cmd->tokens[first], name, length)
               ? first
               : cmd->token_count;
  uint32_t bare = cmd->token_count;
  for (uint32_t i = cmd->token_count; i-- > first;) {
    uint32_t size = cmd->token_lens[i];
    const char *word = cmd->tokens[i];
    if (length < size && operation != SHELL_DEP_ENV_UNSET &&
        word[length] == '=' && !memcmp(word, name, length))
      return i;
    if (length == size && !memcmp(word, name, length)) {
      if (operation == SHELL_DEP_ENV_UNSET)
        return i;
      bare = i;
    }
  }
  return bare;
}

/* Assignment edges retain the exact source position of an operand's name.
 * A replay of the builtin parser is unnecessary at the flow boundary. */
static inline SHELL_NONNULL(1, 2) bool shell_dep_env_owns_assignment(
    const shell_dep_cmd_t *cmd, const char *name, size_t length) {
  uint16_t operation = shell_dep_env_operation(cmd->status_env);
  if (operation != SHELL_DEP_ENV_EXPORT &&
      operation != SHELL_DEP_ENV_REMOVE_EXPORT)
    return false;
  uint32_t first = shell_dep_env_operand_index(cmd, cmd->status_env);
  for (uint32_t i = first; i < cmd->token_count; ++i)
    if (cmd->tokens[i] == name && cmd->token_lens[i] > length &&
        name[length] == '=')
      return true;
  return false;
}

static inline bool
shell_dep_soft_limit_exact(shell_dep_soft_limit_transfer_t limit) {
  return limit.resource < SHELL_FLOW_SOFT_LIMIT_COUNT && !limit.caps_soft &&
         (limit.unlimited || (limit.value != SHELL_DEP_SOFT_LIMIT_NONE &&
                              limit.value != SHELL_DEP_SOFT_LIMIT_UNKNOWN));
}

#define SHELL_DEP_RESOURCE_PAIR_MASK UINT32_C(0x00ffffff)
#define SHELL_DEP_RESOURCE_PAIR_AMOUNT_MAX UINT32_C(0x00fffffc)
#define SHELL_DEP_RESOURCE_PAIR_SOFT UINT32_C(0x00fffffd)
#define SHELL_DEP_RESOURCE_PAIR_HARD UINT32_C(0x00fffffe)
#define SHELL_DEP_RESOURCE_PAIR_UNLIMITED UINT32_C(0x00ffffff)

/* Both the standalone modern setter and a lane of a packed pair use
 * this transfer. A symbolic amount is evaluated against incoming state,
 * not against the adjacent operation's unrelated resource. */
static inline shell_dep_soft_limit_transfer_t
shell_dep_modern_symbolic_limit(unsigned resource, uint32_t code,
                                bool writes_hard, bool caps_soft) {
  shell_dep_soft_limit_transfer_t result = {
      .value = SHELL_DEP_SOFT_LIMIT_UNKNOWN, .resource = (uint8_t)resource};
  if (code == SHELL_DEP_RESOURCE_PAIR_SOFT) {
    if (!writes_hard)
      return (shell_dep_soft_limit_transfer_t){0};
    result.caps_soft = result.writes_hard = result.hard_from_soft = true;
  } else if (code == SHELL_DEP_RESOURCE_PAIR_HARD || !writes_hard) {
    if (caps_soft)
      return (shell_dep_soft_limit_transfer_t){0};
    result.raises_soft = true;
  } else {
    result.caps_soft = caps_soft;
    result.writes_hard = result.unlimited = true;
  }
  return result;
}

/* Canonical order frees the former resource IDs for larger amounts without
 * growing the per-command transfer. There is only one operation per resource
 * and failure already joins its possible before/after states independently. */
static inline shell_dep_soft_limit_transfer_t
shell_dep_soft_limit_pair(uint32_t cpu, uint32_t nofile, bool writes_hard,
                          bool caps_soft) {
  return (shell_dep_soft_limit_transfer_t){
      .value = cpu | (nofile << 24),
      .resource = SHELL_DEP_SOFT_LIMIT_PAIR,
      .caps_soft = caps_soft,
      .writes_hard = writes_hard,
      .may_write_on_failure = true,
      .cpu_queue_extreme = (uint16_t)(nofile >> 8),
  };
}

/* Decode a compact two-resource transfer into the same representation as
 * a single setter in the shared queue mode. Other resource queries get no
 * write. Exact amounts apply on raw success; failure joins incoming state. */
static inline shell_dep_soft_limit_transfer_t
shell_dep_soft_limit_for_resource(shell_dep_soft_limit_transfer_t effect,
                                  shell_flow_soft_limit_resource_t resource) {
  if (effect.resource != SHELL_DEP_SOFT_LIMIT_PAIR)
    return effect;
  uint32_t amount =
      resource == SHELL_FLOW_SOFT_LIMIT_CPU
          ? effect.value & SHELL_DEP_RESOURCE_PAIR_MASK
      : resource == SHELL_FLOW_SOFT_LIMIT_NOFILE
          ? (effect.value >> 24) | ((uint32_t)effect.cpu_queue_extreme << 8)
          : 0u;
  if (amount > SHELL_DEP_RESOURCE_PAIR_AMOUNT_MAX) {
    shell_dep_soft_limit_transfer_t symbolic = shell_dep_modern_symbolic_limit(
        resource, amount, effect.writes_hard, effect.caps_soft);
    symbolic.may_write_on_failure = symbolic.value != 0;
    return symbolic;
  }
  if (amount == SHELL_DEP_RESOURCE_PAIR_AMOUNT_MAX)
    amount = SHELL_DEP_SOFT_LIMIT_UNKNOWN;
  return (shell_dep_soft_limit_transfer_t){.value = amount,
                                           .resource = (uint8_t)resource,
                                           .caps_soft = effect.caps_soft,
                                           .writes_hard = effect.writes_hard,
                                           .may_write_on_failure = true};
}

/* A selected lane can carry an unknown amount without losing the scope of
 * the write. A complete multi-operation footprint is similarly local,
 * but an entirely opaque resource invocation remains outside this model. */
static inline bool
shell_dep_soft_limit_scoped(shell_dep_soft_limit_transfer_t limit) {
  return limit.value && (limit.resource < SHELL_FLOW_SOFT_LIMIT_COUNT ||
                         limit.resource == SHELL_DEP_SOFT_LIMIT_PAIR ||
                         limit.value != SHELL_DEP_SOFT_LIMIT_UNKNOWN);
}

/* Model state only in the child that owns the setter. The analysis
 * domains share the same scope ports. */
static inline SHELL_NONNULL(1) bool shell_dep_child_state_transfer(
    const shell_dep_cmd_t *cmd) {
  return (cmd->group_kinds & SHELL_GROUP_SUBSHELL) &&
         (cmd->status_umask >= SHELL_DEP_UMASK_TRANSFER ||
          cmd->status_editor_options ||
          shell_dep_soft_limit_scoped(cmd->status_soft_limit) ||
          cmd->status_env == SHELL_DEP_ENV_CWD ||
          shell_dep_env_operation(cmd->status_env));
}

/* A certified head participates in a status list; the remaining members
 * are retained observations of that same continuation step. */
static inline bool shell_dep_pipeline_nonhead(uint8_t mark) {
  return mark >= SHELL_DEP_PIPE_STATUS_MIDDLE;
}

static inline bool shell_dep_pipeline_tail(uint8_t mark) {
  return mark >= SHELL_DEP_PIPE_STATUS_SUCCESS;
}

/* Only a certified simple member with an executable command is an
 * invocation. Tests, arithmetic and redirect-only setup are not. */
static inline SHELL_NONNULL(1) bool shell_dep_pipeline_invocation(
    const shell_dep_cmd_t *cmd) {
  return cmd->kind == SHELL_COMMAND_SIMPLE && !cmd->status_redirect_only &&
         !cmd->status_pipeline_launch_cohort &&
         cmd->status_pipeline >= SHELL_DEP_PIPE_STATUS_HEAD &&
         cmd->status_pipeline <= SHELL_DEP_PIPE_STATUS_EITHER;
}

/* Only a completed run can establish an external invocation. A certified
 * builtin return, exact or either, retains its distinct invocation kind. */
static inline SHELL_NONNULL(1) bool shell_dep_pipeline_external_return(
    const shell_dep_cmd_t *cmd) {
  return !cmd->status_builtin_return && shell_dep_pipeline_invocation(cmd);
}

/* Compare only a certified exact scalar's bytes. This returns the
 * conditional's result including internal !, before list/pipeline negation. */
uint8_t shell_dep_bound_scalar_string_return(const shell_dep_cmd_t *cmd,
                                             const char *name,
                                             size_t name_length,
                                             const char *value, size_t length)
    SHELL_NONNULL(1, 2, 4);

/* Exact equality on one incoming status byte; reports which Boolean
 * continuation witnesses equality after both Bash inversions. */
bool shell_dep_exact_status_guard(const shell_dep_cmd_t *cmd, uint8_t *value,
                                  bool *equal_on_success)
    SHELL_NONNULL(1, 2, 3);

bool shell_dep_job_copy_document(const shell_dep_doc_t *doc, const char **name,
                                 size_t *length) SHELL_NONNULL(1, 2, 3);

/* Shared exact RHS and neutral scalar check for a captured last handle. */
bool shell_dep_job_capture_document(const shell_dep_doc_t *doc)
    SHELL_NONNULL(1);

/* Static exact-count read ignores splitting irrespective of the incoming
 * IFS binding. This is a request proof, not successful delivery. */
bool shell_dep_read_exact_count_ignores_ifs(const shell_dep_graph_t *graph,
                                            uint32_t owner) SHELL_NONNULL(1);

/* Internal bound-value projection. Only a verified value of the unique
 * passive temporary IFS assignment at this invocation may be supplied. */
const shell_dep_doc_t *
shell_dep_read_temporary_ifs_document(const shell_dep_graph_t *graph,
                                      uint32_t owner) SHELL_NONNULL(1);
bool shell_dep_read_local_literal_fields_bound_ifs(
    const shell_dep_graph_t *graph, uint32_t owner, const char *bytes,
    size_t length, shell_dep_read_literal_fields_t *out) SHELL_NONNULL(1, 5);

/* A passive temporary IFS affects read setup only. */
bool shell_dep_read_passive_ifs_prefix(const shell_dep_node_t *from,
                                       const shell_dep_node_t *to,
                                       const shell_dep_edge_t *edge)
    SHELL_NONNULL(1, 2, 3);

bool shell_dep_read_empty_ifs_prefix(const shell_dep_node_t *from,
                                     const shell_dep_node_t *to,
                                     const shell_dep_edge_t *edge)
    SHELL_NONNULL(1, 2, 3);

bool shell_dep_read_empty_ifs_value(const char *text, size_t length)
    SHELL_NONNULL(1);

/* Extract the selected slot from an ordinary assignment document without
 * expanding anything or claiming that the destination was written. */
bool shell_dep_decimal_capture_save_document(const shell_dep_doc_t *doc,
                                             unsigned *slot)
    SHELL_NONNULL(1, 2);

/* Exact literal option-cursor reset assignment retained by the producer. */
bool shell_dep_optind_reset_document(const shell_dep_doc_t *doc)
    SHELL_NONNULL(1);
/* Raw success of exact unset -v on this one parser cursor restarts it. */
bool shell_dep_optind_unset_reset(const shell_dep_cmd_t *cmd) SHELL_NONNULL(1);

/* Whether this reached invocation is outside the parent shell or has
 * a bounded command certificate that excludes a hidden async launch. */
/* True only where a certified nonzero raw Bash return has the byte 1,
 * not merely a failure-class status. */
bool shell_dep_raw_one_return(const shell_dep_cmd_t *cmd) SHELL_NONNULL(1);

bool shell_dep_job_analysis_preserves_parent(const shell_dep_cmd_t *cmd)
    SHELL_NONNULL(1);

/* Conservative barrier for the selected parent scalar. */
bool shell_dep_job_analysis_preserves_scalar(const shell_dep_cmd_t *cmd,
                                             const char *name, size_t length)
    SHELL_NONNULL(1, 2);
/* Scalar preservation plus static retained operands: the argument expansion
 * itself cannot write. The caller still owns prefix, setup and scope. */
bool shell_dep_literal_command_preserves_scalar(const shell_dep_cmd_t *cmd,
                                                const char *name, size_t length)
    SHELL_NONNULL(1, 2);

#endif
