#ifndef SHELL_FLOW_ADJACENCY_INTERNAL_H
#define SHELL_FLOW_ADJACENCY_INTERNAL_H

#include "shell_flow.h"
#include "shell_status_internal.h"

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

/* For a certified pipeline FILE_SETUP with two successors, the first is
 * the successful setup path (invocation or passive body observation);
 * the second is pipeline completion after failed setup. A passive setup
 * with a common completion mask can have a single shared successor.
 * Neither edge is evidence about any particular open. */
enum {
  SHELL_FLOW_PIPE_SETUP_SUCCESS_EDGE,
  SHELL_FLOW_PIPE_SETUP_FAILURE_EDGE,
  SHELL_FLOW_PIPE_SETUP_EDGE_COUNT,
};

/* Scoped state entry and restore ports use one consecutive triplet. */
enum {
  SHELL_FLOW_SCOPE_SUCCESS_OFFSET = 1u,
  SHELL_FLOW_SCOPE_FAILURE_OFFSET = 2u,
};

static inline uint16_t shell_flow_scope_entry_id(uint16_t restore,
                                                 uint8_t status) {
  return restore - (status == SHELL_STATUS_SUCCESS
                        ? SHELL_FLOW_SCOPE_SUCCESS_OFFSET
                        : SHELL_FLOW_SCOPE_FAILURE_OFFSET);
}

#endif
