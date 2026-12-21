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
 * slot one stderr. The two ordered spans grow from opposite ends of the
 * same array: an edge belongs to at most one stream. */
typedef struct {
  uint16_t ids[SHELL_DEP_MAX_EDGES];
  uint16_t count[2];
} shell_dep_pipe_streams_t;

_Static_assert(SHELL_DEP_MAX_EDGES < UINT16_MAX, "pipe edge index width");

static inline uint16_t shell_dep_pipe_stream_slot(unsigned stream,
                                                  unsigned index) {
  return (uint16_t)(stream ? SHELL_DEP_MAX_EDGES - 1u - index : index);
}

/* stream is 0 or 1 and index is less than count[stream]. */
static inline SHELL_NONNULL(1) uint16_t
    shell_dep_pipe_stream_edge(const shell_dep_pipe_streams_t *streams,
                               unsigned stream, unsigned index) {
  return streams->ids[shell_dep_pipe_stream_slot(stream, index)];
}

static inline SHELL_NONNULL(1, 2) void shell_dep_pipe_streams_build(
    const shell_dep_graph_t *graph, shell_dep_pipe_streams_t *out) {
  out->count[0] = out->count[1] = 0;
  for (uint32_t i = 0; i < graph->edge_count; ++i) {
    unsigned stream = shell_dep_pipe_stream(graph, &graph->edges[i]);
    if (stream) {
      --stream;
      out->ids[shell_dep_pipe_stream_slot(stream, out->count[stream]++)] =
          (uint16_t)i;
    }
  }
}

/* For each indexed edge, find the earliest opposite stream edge with
 * identical directed endpoints. Zero denotes no opposite edge; a nonzero
 * slot is a graph edge ID plus one. Other slots are not initialized.
 * A source-owner census and reused target row keep this O(V + E). */
static inline SHELL_NONNULL(1, 2, 3) void shell_dep_pipe_stream_mates(
    const shell_dep_graph_t *graph, const shell_dep_pipe_streams_t *streams,
    uint16_t *mate) {
  uint16_t head[SHELL_DEP_MAX_NODES] = {0};
  uint16_t link[SHELL_DEP_MAX_EDGES];
  for (unsigned stream = 0; stream < 2; ++stream) {
    for (uint16_t i = 0; i < streams->count[stream]; ++i) {
      uint16_t id = shell_dep_pipe_stream_edge(streams, stream, i);
      uint32_t from = graph->edges[id].from;
      link[id] = head[from];
      head[from] = (uint16_t)(id + 1u);
    }
  }

  uint16_t targets[2][SHELL_DEP_MAX_NODES] = {{0}};
  for (uint32_t from = 0; from < graph->node_count; ++from) {
    for (uint16_t key = head[from]; key; key = link[key - 1u]) {
      const shell_dep_edge_t *edge = &graph->edges[key - 1u];
      targets[edge->source_fd - 1u][edge->to] = key;
    }
    for (uint16_t key = head[from]; key; key = link[key - 1u]) {
      const shell_dep_edge_t *edge = &graph->edges[key - 1u];
      uint16_t other = targets[2u - edge->source_fd][edge->to];
      mate[key - 1u] =
          other && graph->edges[other - 1u].from == from ? other : 0;
    }
  }
}

#endif
