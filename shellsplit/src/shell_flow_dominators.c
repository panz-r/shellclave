#include "shell_flow.h"

#include <string.h>

/* DFS numbers are one-based; zero is the absent ancestor or list entry. */
enum { N = SHELL_FLOW_MAX_POINTS + 1u };
_Static_assert(2u * SHELL_FLOW_MAX_POINTS < UINT16_MAX,
               "flow predecessor offsets must fit uint16_t");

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

static SHELL_NONNULL(1, 3, 4) uint16_t
    number_reachable(const shell_flow_graph_t *graph, uint16_t start,
                     uint16_t *number, dominator_work_t *w) {
  uint8_t next[N];
  uint16_t depth = 1, count = 1;
  w->work[0] = 1;
  w->vertex[1] = start;
  number[start] = 1;
  next[0] = 0;
  while (depth) {
    uint16_t v = w->work[depth - 1u];
    const shell_flow_point_t *point = &graph->points[w->vertex[v]];
    uint8_t i = next[depth - 1u];
    if (i == point->successor_count) {
      --depth;
      continue;
    }
    ++next[depth - 1u];
    uint16_t to = point->successor[i];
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

void shell_flow_dominators_build(const shell_flow_graph_t *graph,
                                 uint16_t start, shell_flow_dominators_t *out) {
  dominator_work_t w;
  /* During construction, preorder carries the DFS numbering by point ID. */
  uint16_t *number = out->preorder;
  memset(number, 0, graph->point_count * sizeof *number);
  memset(out->immediate, 0xff, graph->point_count * sizeof *out->immediate);
  uint16_t count = number_reachable(graph, start, number, &w);
  uint16_t offset[N + 1u];
  uint16_t pred[2u * SHELL_FLOW_MAX_POINTS];
  memset(w.head, 0, (count + 1u) * sizeof *w.head);
  for (uint16_t v = 1; v <= count; ++v) {
    const shell_flow_point_t *p = &graph->points[w.vertex[v]];
    for (uint8_t i = 0; i < p->successor_count; ++i)
      ++w.head[number[p->successor[i]]];
  }
  offset[1] = 0;
  for (uint16_t v = 1; v <= count; ++v) {
    offset[v + 1u] = offset[v] + w.head[v];
    w.head[v] = offset[v];
  }
  for (uint16_t v = 1; v <= count; ++v) {
    const shell_flow_point_t *p = &graph->points[w.vertex[v]];
    for (uint8_t i = 0; i < p->successor_count; ++i)
      pred[w.head[number[p->successor[i]]]++] = v;
  }

  /* Reuse the predecessor fill cursors for the semidominator buckets. */
  memset(w.head, 0, (count + 1u) * sizeof *w.head);
  memset(w.ancestor, 0, (count + 1u) * sizeof *w.ancestor);
  for (uint16_t v = 1; v <= count; ++v)
    w.label[v] = w.semi[v] = v;
  for (uint16_t v = count; v > 1; --v) {
    for (uint16_t i = offset[v]; i < offset[v + 1u]; ++i) {
      uint16_t u = eval(&w, pred[i]);
      if (w.semi[u] < w.semi[v])
        w.semi[v] = w.semi[u];
    }
    /* The semidominator is the immediate dominator unless bucket
     * evaluation finds a vertex with a smaller semidominator. */
    w.idom[v] = w.semi[v];
    w.link[v] = w.head[w.semi[v]];
    w.head[w.semi[v]] = v;
    uint16_t p = w.parent[v];
    w.ancestor[v] = p;
    for (uint16_t x = w.head[p]; x; x = w.link[x]) {
      uint16_t u = eval(&w, x);
      if (w.semi[u] < w.semi[x])
        w.idom[x] = u;
    }
    w.head[p] = 0;
  }
  /* Every bucket was drained after linking the corresponding DFS child.
   * Build child lists in the same arrays for the iterative tree walk. */
  for (uint16_t v = 2; v <= count; ++v) {
    if (w.idom[v] != w.semi[v])
      w.idom[v] = w.idom[w.idom[v]];
    uint16_t p = w.idom[v];
    out->immediate[w.vertex[v]] = w.vertex[p];
    w.link[v] = w.head[p];
    w.head[p] = v;
  }

  uint16_t depth = 1, clock = 1;
  w.work[0] = 1;
  out->preorder[start] = clock++;
  while (depth) {
    uint16_t v = w.work[depth - 1u], child = w.head[v];
    if (child) {
      w.head[v] = w.link[child];
      out->preorder[w.vertex[child]] = clock++;
      w.work[depth++] = child;
    } else {
      out->subtree_end[w.vertex[v]] = clock;
      --depth;
    }
  }
}
