#include "shell_flow.h"

#include <string.h>

/* DFS numbers are one-based; zero is the absent ancestor or list entry. */
enum { N = SHELL_FLOW_MAX_POINTS + 2u }; /* Includes 0 and a virtual root. */
_Static_assert(N + 1u <= UINT16_MAX, "DFS numbering and interval clocks");

typedef struct {
  uint16_t vertex[N], parent[N];
  uint16_t ancestor[N], label[N], semi[N], idom[N];
  uint16_t head[N], link[N], work[N];
} dominator_work_t;

/* Simple Lengauer–Tarjan eval. Compress iteratively from the top of the
 * ancestor chain, so a deep CFG does not consume C call frames. */
static SHELL_NONNULL(1) uint16_t eval(dominator_work_t *w, uint16_t v) {
  uint16_t count = 0, u = v;
  while (w->ancestor[w->ancestor[u]]) {
    w->work[count++] = u;
    u = w->ancestor[u];
  }
  while (count) {
    u = w->work[--count];
    uint16_t a = w->ancestor[u];
    if (w->semi[w->label[a]] < w->semi[w->label[u]])
      w->label[u] = w->label[a];
    w->ancestor[u] = w->ancestor[a];
  }
  return w->label[v];
}

typedef struct {
  const uint16_t *points;
  uint16_t count;
} point_span_t;

/* Direction changes the view, not the underlying graph's two-successor
 * representation. A reversed vertex can have more than 255 successors. */
static inline SHELL_NONNULL(1, 2) point_span_t
    edge_span(const shell_flow_graph_t *graph,
              const shell_flow_reverse_t *reverse, uint16_t point,
              bool backward) {
  if (backward) {
    uint16_t first = reverse->offsets[point];
    return (point_span_t){reverse->predecessors + first,
                          (uint16_t)(reverse->offsets[point + 1] - first)};
  }
  return (point_span_t){graph->points[point].successor,
                        graph->points[point].successor_count};
}

/* A supplied nonempty root span adds a virtual start to the reversed view.
 * This root has no point ID and cannot be reached from any real point. */
static inline SHELL_NONNULL(1, 2, 4, 5) uint16_t
    number_reachable(const shell_flow_graph_t *graph,
                     const shell_flow_reverse_t *reverse, uint16_t start,
                     uint16_t *number, dominator_work_t *w,
                     point_span_t roots) {
  uint16_t next[N];
  bool backward = roots.count != 0;
  uint16_t depth = 1, count = 1;
  w->work[0] = 1;
  w->vertex[1] = backward ? SHELL_FLOW_NO_POINT : start;
  if (!backward)
    number[start] = 1;
  next[0] = 0;
  while (depth) {
    uint16_t v = w->work[depth - 1u], point = w->vertex[v];
    point_span_t edges = point == SHELL_FLOW_NO_POINT
                             ? roots
                             : edge_span(graph, reverse, point, backward);
    uint16_t i = next[depth - 1u];
    if (i == edges.count) {
      --depth;
      continue;
    }
    ++next[depth - 1u];
    uint16_t to = edges.points[i];
    if (!number[to]) {
      number[to] = ++count;
      w->vertex[count] = to;
      w->parent[count] = v;
      w->work[depth] = count;
      next[depth++] = 0;
    }
  }
  return count;
}

/* Accumulate a predecessor's semidominator in DFS numbering. Point zero
 * in that numbering means the incoming point was outside the region. */
static inline SHELL_NONNULL(1) void consider_predecessor(dominator_work_t *w,
                                                         uint16_t v,
                                                         uint16_t predecessor) {
  if (!predecessor)
    return;
  uint16_t u = eval(w, predecessor);
  if (w->semi[u] < w->semi[v])
    w->semi[v] = w->semi[u];
}

static inline SHELL_NONNULL(1) void finish_vertex(dominator_work_t *w,
                                                  uint16_t v) {
  /* The semidominator is the immediate dominator unless bucket
   * evaluation finds a vertex with a smaller semidominator. */
  w->idom[v] = w->semi[v];
  w->link[v] = w->head[w->semi[v]];
  w->head[w->semi[v]] = v;
  uint16_t p = w->parent[v];
  w->ancestor[v] = p;
  for (uint16_t x = w->head[p]; x; x = w->link[x]) {
    uint16_t u = eval(w, x);
    if (w->semi[u] < w->semi[x])
      w->idom[x] = u;
  }
  w->head[p] = 0;
}

/* Publish point IDs and intervals only after the recurrence has finished
 * reading the DFS numbering in out->preorder. */
static SHELL_NONNULL(1, 2) void publish_dominator_tree(
    shell_flow_dominators_t *out, dominator_work_t *w, uint16_t count) {
  /* Every bucket was drained after linking the corresponding DFS child.
   * Build child lists in the same arrays for the iterative tree walk. */
  for (uint16_t v = 2; v <= count; ++v) {
    if (w->idom[v] != w->semi[v])
      w->idom[v] = w->idom[w->idom[v]];
    uint16_t p = w->idom[v];
    out->immediate[w->vertex[v]] = w->vertex[p];
    w->link[v] = w->head[p];
    w->head[p] = v;
  }

  uint16_t depth = 1, clock = 1;
  w->work[0] = 1;
  uint16_t root = w->vertex[1];
  if (root != SHELL_FLOW_NO_POINT)
    out->preorder[root] = clock++;

  while (depth) {
    uint16_t v = w->work[depth - 1u], child = w->head[v];
    if (child) {
      w->head[v] = w->link[child];
      out->preorder[w->vertex[child]] = clock++;
      w->work[depth++] = child;
    } else {
      if (w->vertex[v] != SHELL_FLOW_NO_POINT)
        out->subtree_end[w->vertex[v]] = clock;
      --depth;
    }
  }
}

/* Keep the direction known in the hot input and predecessor scans in
 * optimized builds; both entry points still use a single recurrence. */
#if defined(__OPTIMIZE__) && (defined(__GNUC__) || defined(__clang__))
__attribute__((always_inline))
#endif
static inline SHELL_NONNULL(1, 2, 4) void build_dominator_view(
    const shell_flow_graph_t *graph, const shell_flow_reverse_t *reverse,
    uint16_t start, shell_flow_dominators_t *out, point_span_t roots) {
  dominator_work_t w;
  /* During construction, preorder carries the DFS numbering by point ID. */
  uint16_t *number = out->preorder;
  memset(number, 0, graph->point_count * sizeof *number);
  memset(out->immediate, 0xff, graph->point_count * sizeof *out->immediate);
  uint16_t count = number_reachable(graph, reverse, start, number, &w, roots);
  bool backward = roots.count != 0;
  /* The reversed DFS starts at the virtual point; account for its edge
   * into every completion seed, even when DFS first reached it elsewhere. */
  shell_flow_point_set_t completion = {0};
  for (uint16_t r = 0; r < roots.count; ++r)
    shell_flow_point_insert(&completion, roots.points[r]);
  memset(w.head, 0, (count + 1u) * sizeof *w.head);
  memset(w.ancestor, 0, (count + 1u) * sizeof *w.ancestor);
  for (uint16_t v = 1; v <= count; ++v)
    w.label[v] = w.semi[v] = v;
  for (uint16_t v = count; v > 1; --v) {
    uint16_t point = w.vertex[v];
    if (backward && shell_flow_point_contains(&completion, point)) {
      /* A direct virtual-root edge already gives the minimum DFS number. */
      w.semi[v] = 1;
    } else {
      point_span_t predecessors = edge_span(graph, reverse, point, !backward);
      for (uint16_t i = 0; i < predecessors.count; ++i)
        consider_predecessor(&w, v, number[predecessors.points[i]]);
    }
    finish_vertex(&w, v);
  }
  publish_dominator_tree(out, &w, count);
}

void shell_flow_dominators_build_indexed(const shell_flow_graph_t *graph,
                                         const shell_flow_reverse_t *reverse,
                                         uint16_t start,
                                         shell_flow_dominators_t *out) {
  build_dominator_view(graph, reverse, start, out, (point_span_t){0});
}

void shell_flow_postdominators_build(const shell_flow_graph_t *graph,
                                     const shell_flow_reverse_t *reverse,
                                     const uint16_t *roots, uint16_t root_count,
                                     shell_flow_dominators_t *out) {
  build_dominator_view(graph, reverse, 0, out,
                       (point_span_t){roots, root_count});
}

void shell_flow_dominators_build(const shell_flow_graph_t *graph,
                                 uint16_t start, shell_flow_dominators_t *out) {
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build(graph, &reverse);
  shell_flow_dominators_build_indexed(graph, &reverse, start, out);
}
