#ifndef SHELL_DEP_METADATA_INTERNAL_H
#define SHELL_DEP_METADATA_INTERNAL_H

#include "shell_conditional_internal.h"
#include "shell_depgraph.h"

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

/* A certified scalar export operation names its operand relative to the
 * resolved builtin, not the outer argv head. operation has no name bits. */
static inline SHELL_NONNULL(1) uint32_t
    shell_dep_env_operand_index(const shell_dep_cmd_t *cmd,
                                uint16_t operation) {
  return cmd->effective_command_token +
         (operation == SHELL_DEP_ENV_EXPORT ? 1u : 2u);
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
         cmd->status_pipeline >= SHELL_DEP_PIPE_STATUS_HEAD &&
         cmd->status_pipeline <= SHELL_DEP_PIPE_STATUS_EITHER;
}

/* Only a completed run can establish an external invocation. An exact
 * builtin return identifies the other admitted kind of invoked stage. */
static inline SHELL_NONNULL(1) bool shell_dep_pipeline_external_return(
    const shell_dep_cmd_t *cmd) {
  return !cmd->status_builtin_return && shell_dep_pipeline_invocation(cmd);
}

#endif
