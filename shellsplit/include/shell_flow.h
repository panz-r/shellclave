#ifndef SHELL_FLOW_H
#define SHELL_FLOW_H

#include "shell_depgraph.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SHELL_FLOW_MAX_POINTS (3u + 6u * SHELL_DEP_MAX_NODES)
#define SHELL_FLOW_ENTRY_ID UINT16_C(0)
#define SHELL_FLOW_NO_OWNER UINT8_MAX

typedef enum {
  SHELL_FLOW_ROUTE,
  SHELL_FLOW_ENTRY,
  SHELL_FLOW_EXIT_SUCCESS,
  SHELL_FLOW_EXIT_FAILURE,
  SHELL_FLOW_INVOKE,
  /* Raw command returns, before any status inversion. */
  SHELL_FLOW_RETURN_SUCCESS,
  SHELL_FLOW_RETURN_FAILURE,
} shell_flow_point_kind_t;

typedef struct {
  uint16_t successor[2];
  uint8_t successor_count;
  uint8_t kind;  /* shell_flow_point_kind_t */
  uint8_t owner; /* Source depgraph node, or SHELL_FLOW_NO_OWNER. */
} shell_flow_point_t;

typedef struct {
  uint16_t point_count;
  shell_flow_point_t points[SHELL_FLOW_MAX_POINTS];
} shell_flow_graph_t;

/* Build a policy-independent, conservative flow graph from an unchanged
 * Shellsplit dependency graph. This tier owns no source data; owner IDs
 * refer to that graph's node indices. Storage must not overlap graph.
 *
 * The initial domain is foreground direct simple commands and certified
 * top-level if/elif lists over sequence, && and ||. Both ordinary command
 * results are possible; termination is not needed to overapproximate paths
 * to later points. An ordinary file-open failure can skip invocation.
 * A path in the flow graph need not be feasible. Unsupported input returns
 * false with point_count zero, never a partial graph for proof. */
bool shell_flow_graph_build(const shell_dep_graph_t *graph,
                            shell_flow_graph_t *out) SHELL_NONNULL(1, 2);

typedef enum {
  SHELL_FLOW_FOLLOW, /* Continue from this point. */
  SHELL_FLOW_CUT,    /* Visit this point but do not traverse its successors. */
  SHELL_FLOW_STOP,   /* Stop the traversal. */
} shell_flow_visit_t;

typedef shell_flow_visit_t (*shell_flow_visit_fn)(
    uint16_t id, const shell_flow_point_t *point, void *context);

/* Visit each reached point at most once in O(points + edges) time. start
 * must name a point in a successfully built, unchanged graph. The callback
 * borrows point during the call, must not modify graph, and receives context
 * unchanged (including NULL if the callback accepts it). Return false only
 * when the callback requests STOP; the walk may end early in that case. */
bool shell_flow_walk(const shell_flow_graph_t *graph, uint16_t start,
                     shell_flow_visit_fn visit, void *context)
    SHELL_NONNULL(1, 3);

#ifdef __cplusplus
}
#endif

#endif
