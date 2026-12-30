#ifndef SHELL_REACHED_POSITIONAL_INTERNAL_H
#define SHELL_REACHED_POSITIONAL_INTERNAL_H

#include "shell_depgraph_internal.h"
#include "shell_flow.h"

/* A bounded operation-owned cache of actual remaining positional vectors.
 * Rows are immutable and may be borrowed by both command and effect policy
 * consumers. No graph owner or application expansion record is modified. */
typedef struct shell_reached_vector_row shell_reached_vector_row_t;
typedef struct {
  shell_reached_vector_row_t *rows;
  size_t bytes;
} shell_reached_vector_cache_t;

const shell_dep_word_value_t *shell_reached_vector_materialize(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t frame,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited)
    SHELL_NONNULL(1, 3, 4, 5);
void shell_reached_vector_destroy(shell_reached_vector_cache_t *cache)
    SHELL_NONNULL(1);

typedef struct shell_reached_scalar_argument shell_reached_scalar_argument_t;
typedef struct {
  const shell_dep_graph_t *dep;
  bool ready;
  shell_flow_positional_frame_t frames[SHELL_DEP_MAX_NODES];
  const shell_dep_word_value_t *values[SHELL_DEP_MAX_NODES];
  shell_reached_scalar_argument_t *scalars[SHELL_DEP_MAX_NODES];
  shell_reached_vector_cache_t cache;
} shell_reached_positional_arguments_t;

/* Prepare ordinary CFG facts only when an unresolved whole quoted vector
 * occurs. Caller-supplied concrete/lowered records always win. On resource
 * exhaustion return false without claiming a completed projection. */
bool shell_reached_positional_prepare(
    const shell_dep_graph_t *dep, const shell_command_arguments_t *arguments,
    shell_reached_positional_arguments_t *out, uint32_t *remaining)
    SHELL_NONNULL(1, 3, 4);
/* Join a certified frame with independently known actual separator bytes.
 * Caller owns capacity and the budget; separator may be NULL only if empty. */
bool shell_reached_positional_join(const shell_dep_graph_t *dep,
                                   shell_flow_positional_frame_t frame,
                                   const char *separator,
                                   size_t separator_width, char *out,
                                   size_t capacity, size_t *written,
                                   uint32_t *remaining, bool *limited)
    SHELL_NONNULL(1, 5, 7, 8, 9);
void shell_reached_positional_destroy(
    shell_reached_positional_arguments_t *view) SHELL_NONNULL(1);
const shell_dep_word_value_t *
shell_reached_positional_lookup(const shell_dep_node_t *node, uint32_t token,
                                void *context) SHELL_NONNULL(1, 3);

#endif
