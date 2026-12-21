#ifndef SHELL_DEPGRAPH_PIPE_INTERNAL_H
#define SHELL_DEPGRAPH_PIPE_INTERNAL_H

#include "shell_depgraph.h"

/* Classify retained standard output-to-stdin routes between named simple
 * command occurrences. A collector or group is not an invocation endpoint. */
static inline SHELL_NONNULL(1, 2) unsigned shell_dep_pipe_stream(
    const shell_dep_graph_t *graph, const shell_dep_edge_t *edge) {
  if (edge->type != SHELL_EDGE_PIPE || edge->target_fd != 0 ||
      (edge->source_fd != 1 && edge->source_fd != 2))
    return 0;
  const shell_dep_node_t *from = &graph->nodes[edge->from],
                         *to = &graph->nodes[edge->to];
  return from->type == SHELL_NODE_CMD && to->type == SHELL_NODE_CMD &&
                 from->cmd.kind == SHELL_COMMAND_SIMPLE &&
                 to->cmd.kind == SHELL_COMMAND_SIMPLE &&
                 from->cmd.token_count && to->cmd.token_count
             ? edge->source_fd
             : 0;
}

/* Compact edge IDs ordered by the original graph. Slot zero is stdout,
 * slot one stderr. Initialization only writes counters, not unused IDs. */
typedef struct {
  uint16_t ids[2][SHELL_DEP_MAX_EDGES];
  uint16_t count[2];
} shell_dep_pipe_streams_t;

_Static_assert(SHELL_DEP_MAX_EDGES < UINT16_MAX, "pipe edge index width");

static inline SHELL_NONNULL(1, 2) void shell_dep_pipe_streams_build(
    const shell_dep_graph_t *graph, shell_dep_pipe_streams_t *out) {
  out->count[0] = out->count[1] = 0;
  for (uint32_t i = 0; i < graph->edge_count; ++i) {
    unsigned stream = shell_dep_pipe_stream(graph, &graph->edges[i]);
    if (stream) {
      --stream;
      out->ids[stream][out->count[stream]++] = (uint16_t)i;
    }
  }
}

#endif
