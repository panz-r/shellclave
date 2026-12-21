#ifndef SHELL_FLOW_ADJACENCY_INTERNAL_H
#define SHELL_FLOW_ADJACENCY_INTERNAL_H

#include "shell_flow.h"

typedef struct {
  const uint16_t *points;
  uint16_t count;
} shell_flow_adjacency_t;

/* A point ID belongs to this graph or to the exact supplied reverse index.
 * A reversed point can have more than 255 adjacent points. */
static inline SHELL_NONNULL(1) shell_flow_adjacency_t
    shell_flow_outgoing(const shell_flow_graph_t *graph, uint16_t point) {
  return (shell_flow_adjacency_t){graph->points[point].successor,
                                  graph->points[point].successor_count};
}

static inline SHELL_NONNULL(1) shell_flow_adjacency_t
    shell_flow_incoming(const shell_flow_reverse_t *reverse, uint16_t point) {
  uint16_t first = reverse->offsets[point];
  return (shell_flow_adjacency_t){
      reverse->predecessors + first,
      (uint16_t)(reverse->offsets[point + 1u] - first)};
}

#endif
