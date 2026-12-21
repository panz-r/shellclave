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

#endif
