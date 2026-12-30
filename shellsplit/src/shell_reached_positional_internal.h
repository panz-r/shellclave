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

#endif
