#include "../src/shell_dep_metadata_internal.h"
#include "../src/shell_status_internal.h"
#include "depgraph_test_workspace.h"
#include "shell_flow.h"
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
#include "test_source_scans.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr)                                                            \
  do {                                                                         \
    if (!(expr)) {                                                             \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr);               \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

/* Independent oracle: closure by repeated full scan after deleting one
 * vertex, no traversal state or dominator recurrence shared with the index. */
static void closure(const shell_flow_graph_t *g, uint16_t start, uint16_t cut,
                    bool *reachable) {
  memset(reachable, 0, g->point_count * sizeof *reachable);
  if (start == cut)
    return;
  reachable[start] = true;
  bool changed;
  do {
    changed = false;
    for (uint16_t v = 0; v < g->point_count; ++v) {
      if (!reachable[v])
        continue;
      for (uint8_t i = 0; i < g->points[v].successor_count; ++i) {
        uint16_t t = g->points[v].successor[i];
        if (t != cut && !reachable[t]) {
          reachable[t] = true;
          changed = true;
        }
      }
    }
  } while (changed);
}

static void check_index(const shell_flow_graph_t *g, uint16_t start) {
  shell_flow_dominators_t index;
  bool reachable[SHELL_FLOW_MAX_POINTS], without[SHELL_FLOW_MAX_POINTS];
  closure(g, start, SHELL_FLOW_NO_POINT, reachable);
  shell_flow_point_set_t reached;
  memset(&reached, 0xff, sizeof(reached)); /* An index replaces prior bits. */
  shell_flow_forward_index(g, start, &reached);
  shell_flow_dominators_build(g, start, &index);
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build(g, &reverse);
  shell_flow_dominators_t shared;
  shell_flow_dominators_build_indexed(g, &reverse, start, &shared);
  for (uint16_t a = 0; a < g->point_count; ++a) {
    CHECK(shell_flow_reachable(&index, a) == reachable[a]);
    CHECK(shell_flow_reachable(&shared, a) == reachable[a]);
    CHECK(shell_flow_immediate_dominator(&shared, a) ==
          shell_flow_immediate_dominator(&index, a));
    CHECK(shell_flow_point_contains(&reached, a) == reachable[a]);
    if (reachable[a])
      closure(g, start, a, without);
    for (uint16_t b = 0; b < g->point_count; ++b) {
      bool dominates = reachable[a] && reachable[b] && !without[b];
      CHECK(shell_flow_dominates(&index, a, b) == dominates);
      CHECK(shell_flow_dominates(&shared, a, b) == dominates);
    }
  }
  for (uint16_t b = 0; b < g->point_count; ++b) {
    uint16_t p = shell_flow_immediate_dominator(&index, b);
    if (!reachable[b] || b == start) {
      CHECK(p == SHELL_FLOW_NO_POINT);
      continue;
    }
    CHECK(p < g->point_count && p != b);
    CHECK(shell_flow_dominates(&index, p, b));
    for (uint16_t a = 0; a < g->point_count; ++a)
      if (a != b && shell_flow_dominates(&index, a, b))
        CHECK(shell_flow_dominates(&index, a, p));
  }
}

typedef struct {
  bool cuts[SHELL_FLOW_MAX_POINTS], visited[SHELL_FLOW_MAX_POINTS];
  bool stop;
  unsigned count;
} backward_probe_t;

static SHELL_NONNULL(2, 3) shell_flow_visit_t
    record_backward(uint16_t id, const shell_flow_point_t *point, void *data) {
  (void)point;
  backward_probe_t *probe = data;
  CHECK(!probe->visited[id]);
  probe->visited[id] = true;
  ++probe->count;
  if (probe->stop)
    return SHELL_FLOW_STOP;
  return probe->cuts[id] ? SHELL_FLOW_CUT : SHELL_FLOW_FOLLOW;
}

/* Reference stack uses bool membership and explicit push order, not
 * the cursor bitset or its deferred scheduling. Pausing between any two
 * visits is semantically invisible. */
static void check_forward_cursor(const shell_flow_graph_t *g, uint16_t start,
                                 unsigned cuts) {
  bool entered[4] = {0};
  uint16_t stack[4] = {start};
  unsigned count = 1;
  entered[start] = true;
  shell_flow_cursor_t cursor;
  shell_flow_cursor_init(&cursor, g, start);
  bool follow_previous = false;
  while (count) {
    uint16_t id = stack[--count];
    CHECK(shell_flow_cursor_next(&cursor, follow_previous) == id);
    follow_previous = (cuts & (1u << id)) == 0;
    if (!follow_previous)
      continue;
    const shell_flow_point_t *point = &g->points[id];
    for (unsigned j = point->successor_count; j > 0; --j) {
      uint16_t successor = point->successor[j - 1u];
      if (!entered[successor]) {
        entered[successor] = true;
        stack[count++] = successor;
      }
    }
  }
  CHECK(shell_flow_cursor_next(&cursor, follow_previous) ==
        SHELL_FLOW_NO_POINT);
  CHECK(shell_flow_cursor_next(&cursor, true) == SHELL_FLOW_NO_POINT);
}

/* Reconstruct one reversed adjacency by inspecting original out-edges.
 * Descending source ID is the push order of the compact index. */
static void check_reverse_cursor(const shell_flow_graph_t *g,
                                 const shell_flow_reverse_t *reverse,
                                 const uint16_t *roots, uint16_t root_count,
                                 unsigned cuts) {
  bool entered[4] = {0};
  uint16_t stack[4];
  unsigned count = 0;
  for (uint16_t i = root_count; i; --i) {
    uint16_t id = roots[i - 1u];
    if (!entered[id]) {
      entered[id] = true;
      stack[count++] = id;
    }
  }
  shell_flow_cursor_t cursor;
  shell_flow_cursor_init_reverse(&cursor, g, reverse, roots, root_count);
  bool follow_previous = false;
  while (count) {
    uint16_t id = stack[--count];
    CHECK(shell_flow_cursor_next(&cursor, follow_previous) == id);
    follow_previous = (cuts & (1u << id)) == 0;
    if (!follow_previous)
      continue;
    for (uint16_t i = g->point_count; i; --i) {
      uint16_t from = i - 1u;
      if (entered[from])
        continue;
      const shell_flow_point_t *point = &g->points[from];
      for (uint8_t e = 0; e < point->successor_count; ++e)
        if (point->successor[e] == id) {
          entered[from] = true;
          stack[count++] = from;
          break;
        }
    }
  }
  CHECK(shell_flow_cursor_next(&cursor, follow_previous) ==
        SHELL_FLOW_NO_POINT);
}

/* Compare backward cuts with forward transitive closure on a physically
 * pruned copy: neither the oracle nor its graph uses the reverse index. */
static void check_four_point_cuts(const shell_flow_graph_t *g,
                                  unsigned root_bits) {
  shell_flow_reverse_t index;
  shell_flow_reverse_build(g, &index);
  uint16_t roots[4], count = 0;
  for (uint16_t id = 0; id < 4; ++id)
    if (root_bits & (1u << id))
      roots[count++] = id;
  backward_probe_t probe = {0};
  shell_flow_point_set_t reachable, begins = {0}, forward;
  for (uint16_t r = 0; r < count; ++r)
    shell_flow_point_insert(&begins, roots[r]);
  shell_flow_dominators_t post;
  bool postdominates[4][4];
  shell_flow_postdominators_build(g, &index, roots, count, &post);
  for (unsigned cut_bits = 0; cut_bits < 16; ++cut_bits) {
    shell_flow_point_set_t cuts = {0};
    shell_flow_graph_t pruned = {.point_count = 4};
    memset(probe.visited, 0, 4 * sizeof(*probe.visited));
    probe.count = 0;
    for (uint16_t id = 0; id < 4; ++id)
      probe.cuts[id] = (cut_bits & (1u << id)) != 0;
    for (uint16_t id = 0; id < 4; ++id) {
      if (probe.cuts[id]) {
        shell_flow_point_insert(&cuts, id);
        continue;
      }
      const shell_flow_point_t *in = &g->points[id];
      shell_flow_point_t *out = &pruned.points[id];
      for (uint8_t e = 0; e < in->successor_count; ++e) {
        uint16_t to = in->successor[e];
        if (!probe.cuts[to])
          out->successor[out->successor_count++] = to;
      }
    }
    check_reverse_cursor(g, &index, roots, count, cut_bits);
    CHECK(shell_flow_walk_reverse(g, &index, roots, count, record_backward,
                                  &probe));
    shell_flow_reverse_cut_index(g, &index, roots, count, &cuts, &reachable);
    if (!cut_bits) {
      shell_flow_point_set_t uncut;
      memset(&uncut, 0xff, sizeof(uncut));
      shell_flow_reverse_index(g, &index, roots, count, &uncut);
      for (uint16_t v = 0; v < g->point_count; ++v)
        CHECK(shell_flow_point_contains(&uncut, v) ==
              shell_flow_point_contains(&reachable, v));
    }
    shell_flow_forward_cut_index(g, &begins, &cuts, &forward);
    bool union_reached[4] = {0};
    for (uint16_t r = 0; r < count; ++r) {
      bool from_root[4];
      closure(&pruned, roots[r], SHELL_FLOW_NO_POINT, from_root);
      if (!probe.cuts[roots[r]])
        for (uint16_t to = 0; to < 4; ++to)
          union_reached[to] |= from_root[to];
    }
    for (uint16_t to = 0; to < 4; ++to)
      CHECK(shell_flow_point_contains(&forward, to) == union_reached[to]);
    for (uint16_t start = 0; start < 4; ++start) {
      check_forward_cursor(g, start, cut_bits);
      bool reached[4], can_exit = false;
      closure(&pruned, start, SHELL_FLOW_NO_POINT, reached);
      for (uint16_t i = 0; i < count; ++i)
        if (!probe.cuts[start] && !probe.cuts[roots[i]])
          can_exit |= reached[roots[i]];
      CHECK((probe.visited[start] && !probe.cuts[start]) == can_exit);
      CHECK(shell_flow_point_contains(&reachable, start) == can_exit);
      if (!cut_bits)
        CHECK(shell_flow_reachable(&post, start) == can_exit);
      else if (!(cut_bits & (cut_bits - 1u))) {
        uint16_t cut = 0;
        while (!(cut_bits & (1u << cut)))
          ++cut;
        bool expected = !can_exit && shell_flow_reachable(&post, start);
        CHECK(shell_flow_dominates(&post, cut, start) == expected);
        postdominates[cut][start] = expected;
      }
    }
  }
  for (uint16_t from = 0; from < 4; ++from) {
    uint16_t expected = SHELL_FLOW_NO_POINT;
    for (uint16_t candidate = 0; candidate < 4; ++candidate) {
      if (candidate == from || !postdominates[candidate][from])
        continue;
      bool nearest = true;
      for (uint16_t other = 0; other < 4; ++other)
        if (other != from && postdominates[other][from] &&
            !postdominates[other][candidate])
          nearest = false;
      if (nearest)
        expected = candidate;
    }
    CHECK(shell_flow_immediate_dominator(&post, from) == expected);
  }
}

/* Product-graph oracle retaining each possible prior label separately.
 * Stop extending a path once it has observed two distinct labels. */
static void check_four_point_labels(const shell_flow_graph_t *g,
                                    uint16_t start) {
  shell_flow_point_set_t reached;
  shell_flow_order_t order;
  shell_flow_forward_index(g, start, &reached);
  shell_flow_order_build(g, &reached, &order);
  shell_flow_components_t components;
  shell_flow_components_build(g, &reached, &components);
  for (unsigned sample = 0; sample < 81; ++sample) {
    unsigned code = sample;
    uint8_t label[4];
    for (unsigned i = 0; i < 4; ++i) {
      label[i] = (uint8_t)(code % 3u);
      code /= 3u;
    }
    bool history[4][3] = {0}, conflict[4] = {0};
    history[start][0] = true;
    bool changed;
    do {
      changed = false;
      for (uint16_t v = 0; v < 4; ++v) {
        for (unsigned old = 0; old < 3; ++old) {
          if (!history[v][old])
            continue;
          if (old && label[v] && old != label[v]) {
            conflict[v] = true;
            continue;
          }
          unsigned next = label[v] ? label[v] : old;
          for (uint8_t e = 0; e < g->points[v].successor_count; ++e) {
            uint16_t to = g->points[v].successor[e];
            if (!history[to][next]) {
              history[to][next] = true;
              changed = true;
            }
          }
        }
      }
    } while (changed);
    uint16_t got = shell_flow_label_conflict(g, start, label);
    if (got == SHELL_FLOW_NO_POINT)
      CHECK(!conflict[0] && !conflict[1] && !conflict[2] && !conflict[3]);
    else
      CHECK(got < 4 && conflict[got]);
    uint16_t scheduled =
        shell_flow_label_conflict_components(g, &components, start, label);
    CHECK((scheduled == SHELL_FLOW_NO_POINT) == (got == SHELL_FLOW_NO_POINT));
    if (scheduled != SHELL_FLOW_NO_POINT)
      CHECK(scheduled < 4 && conflict[scheduled]);
    if (order.acyclic) {
      uint16_t ordered = shell_flow_label_conflict_ordered(g, &order, label);
      CHECK((ordered == SHELL_FLOW_NO_POINT) == (got == SHELL_FLOW_NO_POINT));
      if (ordered != SHELL_FLOW_NO_POINT)
        CHECK(ordered < 4 && conflict[ordered]);
    }
  }
}

/* Floyd–Warshall over positive-length paths is independent of both
 * production traversals. Reflexive reachability here requires a cycle. */
static void four_point_paths(const shell_flow_graph_t *g, bool path[4][4]) {
  for (uint16_t from = 0; from < 4; ++from)
    for (uint8_t e = 0; e < g->points[from].successor_count; ++e)
      path[from][g->points[from].successor[e]] = true;
  for (uint16_t via = 0; via < 4; ++via)
    for (uint16_t from = 0; from < 4; ++from)
      for (uint16_t to = 0; to < 4; ++to)
        path[from][to] |= path[from][via] && path[via][to];
}

static void check_four_point_order(const shell_flow_graph_t *g, uint16_t start,
                                   bool path[4][4]) {
  shell_flow_point_set_t reached;
  shell_flow_forward_index(g, start, &reached);
  shell_flow_order_t order;
  shell_flow_order_build(g, &reached, &order);
  bool cyclic = false;
  unsigned count = 0;
  for (uint16_t v = 0; v < 4; ++v) {
    if (v == start || path[start][v]) {
      ++count;
      cyclic |= path[v][v];
    }
  }
  CHECK(order.acyclic == !cyclic);
  CHECK(order.count == (cyclic ? 0u : count));
  if (cyclic)
    return;
  uint8_t rank[4] = {0};
  for (uint16_t i = 0; i < order.count; ++i) {
    uint16_t v = order.points[i];
    CHECK(v < 4 && !rank[v] && (v == start || path[start][v]));
    rank[v] = (uint8_t)(i + 1u);
  }
  for (uint16_t v = 0; v < 4; ++v)
    if (rank[v])
      for (uint16_t to = 0; to < 4; ++to)
        if (path[v][to])
          CHECK(rank[v] < rank[to]);
}

static void check_four_point_components(uint16_t start, bool path[4][4],
                                        const shell_flow_components_t *index) {
  unsigned members = 0;
  CHECK(index->count > 0 && index->count <= 4 && index->offsets[0] == 0);
  for (uint16_t c = 0; c < index->count; ++c) {
    CHECK(index->offsets[c] < index->offsets[c + 1u]);
    CHECK(index->offsets[c + 1u] <= 4);
    for (uint16_t j = index->offsets[c]; j < index->offsets[c + 1u]; ++j) {
      uint16_t v = index->points[j];
      CHECK(v < 4 && !(members & (1u << v)));
      members |= 1u << v;
      CHECK(index->component[v] == c);
      CHECK(shell_flow_component_is_cyclic(index, c) == path[v][v]);
    }
  }
  for (uint16_t v = 0; v < 4; ++v) {
    bool live = v == start || path[start][v];
    CHECK(!!(members & (1u << v)) == live);
    if (!live) {
      CHECK(index->component[v] == SHELL_FLOW_NO_POINT);
      continue;
    }
    for (uint16_t to = 0; to < 4; ++to) {
      if (to == start || path[start][to])
        CHECK((index->component[v] == index->component[to]) ==
              (v == to || (path[v][to] && path[to][v])));
      if (path[v][to])
        CHECK(index->component[v] >= index->component[to]);
    }
  }
}

static void check_four_point_schedules(const shell_flow_graph_t *g,
                                       uint16_t start, bool path[4][4]) {
  shell_flow_point_set_t reached;
  shell_flow_forward_index(g, start, &reached);
  shell_flow_components_t index;
  shell_flow_components_build(g, &reached, &index);
  check_four_point_components(start, path, &index);
  shell_flow_order_t order;
  shell_flow_order_build(g, &reached, &order);
  shell_flow_schedule_t schedule;
  memset(&schedule, 0xa5, sizeof schedule);
  shell_flow_schedule_build(g, &reached, &schedule);
  CHECK(schedule.acyclic == order.acyclic);
  if (!schedule.acyclic) {
    check_four_point_components(start, path, &schedule.components);
  } else {
    CHECK(schedule.order.acyclic);
    CHECK(schedule.order.count == order.count);
    CHECK(!memcmp(schedule.order.points, order.points,
                  order.count * sizeof(order.points[0])));
  }
}

/* An independent all-pairs oracle for same-label, positive-length
 * reachability. Start may reach the first occurrence by a zero-edge path. */
static void check_four_point_repeats(const shell_flow_graph_t *g,
                                     uint16_t start, bool path[4][4]) {
  for (uint16_t to = 0; to < 4; ++to)
    CHECK(shell_flow_reaches_after_edge(g, start, to) == path[start][to]);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(g, start, &reached);
  shell_flow_order_t order;
  shell_flow_order_build(g, &reached, &order);
  shell_flow_components_t index;
  shell_flow_components_build(g, &reached, &index);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(g, &reached, &schedule);
  for (unsigned sample = 0; sample < 81; ++sample) {
    unsigned code = sample;
    uint8_t label[4], witness = 0, third = 0;
    for (unsigned i = 0; i < 4; ++i) {
      label[i] = (uint8_t)(code % 3u);
      code /= 3u;
    }
    for (unsigned from = 0; from < 4; ++from) {
      if (!label[from] || (from != start && !path[start][from]))
        continue;
      for (unsigned to = 0; to < 4; ++to) {
        if (!path[from][to] || label[from] != label[to])
          continue;
        witness |= (uint8_t)(1u << to);
        for (unsigned last = 0; last < 4; ++last)
          if (path[to][last] && label[to] == label[last])
            third |= (uint8_t)(1u << last);
      }
    }
    uint16_t got = shell_flow_label_repeat(g, &reached, &order, label);
    if (got == SHELL_FLOW_NO_POINT)
      CHECK(!witness);
    else
      CHECK(got < 4 && (witness & (1u << got)));
    got = shell_flow_label_repeat_components(g, &index, label);
    if (got == SHELL_FLOW_NO_POINT)
      CHECK(!witness);
    else
      CHECK(got < 4 && (witness & (1u << got)));
    got = schedule.acyclic
              ? shell_flow_label_repeat_ordered(g, &schedule.order, label)
              : shell_flow_label_repeat_components(g, &schedule.components,
                                                   label);
    CHECK(got == SHELL_FLOW_NO_POINT ? !witness
                                     : got < 4 && (witness & (1u << got)));
    got = shell_flow_label_third_occurrence_components(g, &index, label);
    if (got == SHELL_FLOW_NO_POINT)
      CHECK(!third);
    else
      CHECK(got < 4 && (third & (1u << got)));
    got = schedule.acyclic ? shell_flow_label_third_occurrence_ordered(
                                 g, &schedule.order, label)
                           : shell_flow_label_third_occurrence_components(
                                 g, &schedule.components, label);
    CHECK(got == SHELL_FLOW_NO_POINT ? !third
                                     : got < 4 && (third & (1u << got)));
    if (order.acyclic) {
      got = shell_flow_label_third_occurrence_ordered(g, &order, label);
      if (got == SHELL_FLOW_NO_POINT)
        CHECK(!third);
      else
        CHECK(got < 4 && (third & (1u << got)));
    }
  }
}

static void occurrence_planes(void) {
  enum { KEYS = 70, BRANCH = KEYS, JOIN = 3u * KEYS + 1u };
  shell_flow_graph_t graph = {.point_count = JOIN + 1u};
  uint8_t labels[JOIN + 1u] = {0};
  for (uint16_t i = 0; i < JOIN; ++i) {
    graph.points[i].successor_count = 1u;
    graph.points[i].successor[0] = i + 1u;
    if (i < BRANCH)
      labels[i] = (uint8_t)(i + 1u);
    else if (i != BRANCH)
      labels[i] = (uint8_t)(1u + (i - BRANCH - 1u) % KEYS);
  }
  graph.points[BRANCH].successor_count = 2u;
  graph.points[BRANCH].successor[1] = BRANCH + KEYS + 1u;
  graph.points[BRANCH + KEYS].successor[0] = JOIN;
  shell_flow_point_set_t reached;
  shell_flow_order_t order;
  shell_flow_components_t index;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_order_build(&graph, &reached, &order);
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(order.acyclic);
  /* Each key has three static occurrences but no path sees both arms. */
  CHECK(shell_flow_label_third_occurrence_ordered(&graph, &order, labels) ==
        SHELL_FLOW_NO_POINT);
  CHECK(shell_flow_label_third_occurrence_components(&graph, &index, labels) ==
        SHELL_FLOW_NO_POINT);
  for (unsigned key = 1; key <= KEYS; ++key) {
    labels[JOIN] = (uint8_t)key;
    CHECK(shell_flow_label_third_occurrence_ordered(&graph, &order, labels) ==
          JOIN);
    CHECK(shell_flow_label_third_occurrence_components(&graph, &index,
                                                       labels) == JOIN);
  }
  graph.points[JOIN].successor_count = 1;
  graph.points[JOIN].successor[0] = JOIN;
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(shell_flow_label_third_occurrence_components(&graph, &index, labels) ==
        JOIN);
}

static void component_capacity(void) {
  shell_flow_graph_t graph = {.point_count = SHELL_FLOW_MAX_POINTS};
  for (uint16_t v = 1; v < graph.point_count; ++v) {
    graph.points[v].successor_count = 1;
    graph.points[v].successor[0] = v - 1u;
  }
  shell_flow_point_set_t reached;
  shell_flow_components_t index;
  uint16_t last = graph.point_count - 1u;
  shell_flow_forward_index(&graph, last, &reached);
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(index.count == graph.point_count);
  for (uint16_t v = 0; v < graph.point_count; ++v) {
    CHECK(index.component[v] == v && index.points[v] == v);
    CHECK(index.offsets[v] == v);
    CHECK(!shell_flow_component_is_cyclic(&index, v));
  }
  CHECK(index.offsets[index.count] == graph.point_count);
  graph.points[0].successor_count = 1;
  graph.points[0].successor[0] = last;
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(index.count == 1 && index.offsets[1] == graph.point_count);
  CHECK(shell_flow_component_is_cyclic(&index, 0));
  for (uint16_t v = 0; v < graph.point_count; ++v)
    CHECK(index.component[v] == 0);
}

enum { BITMAP_ORACLE_LIMIT = 43 };

/* The positive-length transitive closure is independent of the schedule
 * and edge degree calculation. Dirty bits lie outside the graph. */
static void check_bitmap_schedule(const shell_flow_graph_t *graph,
                                  uint16_t root, bool dirty) {
  uint16_t n = graph->point_count;
  CHECK(n <= BITMAP_ORACLE_LIMIT);
  bool path[BITMAP_ORACLE_LIMIT][BITMAP_ORACLE_LIMIT] = {{0}};
  for (uint16_t v = 0; v < n; ++v)
    for (unsigned e = 0; e < graph->points[v].successor_count; ++e)
      path[v][graph->points[v].successor[e]] = true;
  for (uint16_t k = 0; k < n; ++k)
    for (uint16_t i = 0; i < n; ++i)
      for (uint16_t j = 0; j < n; ++j)
        path[i][j] |= path[i][k] && path[k][j];

  shell_flow_point_set_t reached = {0};
  uint16_t live = 0;
  bool cyclic = false;
  for (uint16_t v = 0; v < n; ++v)
    if (v == root || path[root][v]) {
      shell_flow_point_insert(&reached, v);
      ++live;
      cyclic |= path[v][v];
    }
  if (dirty)
    for (unsigned v = n; v < sizeof reached.bits * 8u; ++v)
      reached.bits[v / 8u] |= (uint8_t)(1u << (v % 8u));

  shell_flow_schedule_t schedule;
  shell_flow_order_t order;
  shell_flow_components_t all;
  shell_flow_order_build(graph, &reached, &order);
  shell_flow_schedule_build(graph, &reached, &schedule);
  shell_flow_components_build(graph, &reached, &all);
  CHECK(order.acyclic == !cyclic && schedule.acyclic == !cyclic);
  CHECK(order.count == (cyclic ? 0u : live));
  if (!cyclic) {
    CHECK(schedule.order.count == live && schedule.order.points[0] == root);
    CHECK(!memcmp(schedule.order.points, order.points,
                  live * sizeof order.points[0]));
    uint16_t rank[BITMAP_ORACLE_LIMIT] = {0};
    for (uint16_t i = 0; i < live; ++i) {
      uint16_t v = order.points[i];
      CHECK(v < n && (v == root || path[root][v]) && !rank[v]);
      rank[v] = i + 1u;
    }
    for (uint16_t v = 0; v < n; ++v)
      if (rank[v])
        for (uint16_t w = 0; w < n; ++w)
          if (path[v][w])
            CHECK(rank[v] < rank[w]);
  }
  for (unsigned pass = 0; pass <= (unsigned)cyclic; ++pass) {
    const shell_flow_components_t *idx = pass ? &schedule.components : &all;
    CHECK(idx->count && idx->count <= live && idx->offsets[0] == 0 &&
          idx->offsets[idx->count] == live);
    bool seen[BITMAP_ORACLE_LIMIT] = {0};
    for (uint16_t c = 0; c < idx->count; ++c) {
      CHECK(idx->offsets[c] < idx->offsets[c + 1u] &&
            idx->offsets[c + 1u] <= live);
      for (uint16_t j = idx->offsets[c]; j < idx->offsets[c + 1u]; ++j) {
        uint16_t v = idx->points[j];
        CHECK(v < n && !seen[v] && (v == root || path[root][v]));
        seen[v] = true;
        CHECK(idx->component[v] == c);
        CHECK(shell_flow_component_is_cyclic(idx, c) == path[v][v]);
      }
    }
    for (uint16_t v = 0; v < n; ++v) {
      if (!seen[v]) {
        CHECK(v != root && !path[root][v] &&
              idx->component[v] == SHELL_FLOW_NO_POINT);
        continue;
      }
      for (uint16_t w = 0; w < n; ++w) {
        if (!seen[w])
          continue;
        CHECK((idx->component[v] == idx->component[w]) ==
              (v == w || (path[v][w] && path[w][v])));
        if (path[v][w])
          CHECK(idx->component[v] >= idx->component[w]);
      }
    }
  }
}

static void schedule_nonzero_singleton(void) {
  shell_flow_graph_t graph = {.point_count = 43};
  graph.points[0] =
      (shell_flow_point_t){.successor = {0}, .successor_count = 1};
  check_bitmap_schedule(&graph, 42, true);
}

static void schedule_sparse_chain(void) {
  shell_flow_graph_t graph = {.point_count = 43};
  const uint16_t live[] = {2, 8, 17, 26, 42};
  for (unsigned i = 0; i + 1 < sizeof live / sizeof *live; ++i)
    graph.points[live[i]] =
        (shell_flow_point_t){.successor = {live[i + 1]}, .successor_count = 1};
  graph.points[4] =
      (shell_flow_point_t){.successor = {17, 42}, .successor_count = 2};
  check_bitmap_schedule(&graph, 2, true);
}

static void schedule_reverse_sparse_chain(void) {
  shell_flow_graph_t graph = {.point_count = 39};
  const uint16_t live[] = {38, 34, 24, 16, 8, 7, 0};
  for (unsigned i = 0; i + 1 < sizeof live / sizeof *live; ++i)
    graph.points[live[i]] =
        (shell_flow_point_t){.successor = {live[i + 1]}, .successor_count = 1};
  graph.points[3] =
      (shell_flow_point_t){.successor = {3, 38}, .successor_count = 2};
  check_bitmap_schedule(&graph, 38, true);
}

static void schedule_sparse_diamond(void) {
  shell_flow_graph_t graph = {.point_count = 43};
  graph.points[40] =
      (shell_flow_point_t){.successor = {8, 7}, .successor_count = 2};
  graph.points[7] = graph.points[8] =
      (shell_flow_point_t){.successor = {24}, .successor_count = 1};
  graph.points[24] =
      (shell_flow_point_t){.successor = {42}, .successor_count = 1};
  check_bitmap_schedule(&graph, 40, true);
}

static void schedule_full_bitmap_bytes(void) {
  shell_flow_graph_t graph = {.point_count = 40};
  for (uint16_t v = 1; v < graph.point_count; ++v)
    graph.points[v] =
        (shell_flow_point_t){.successor = {v - 1u}, .successor_count = 1};
  check_bitmap_schedule(&graph, 39, true);
  graph.points[4].successor[1] = 37;
  graph.points[4].successor_count = 2;
  check_bitmap_schedule(&graph, 39, true);
}

static void schedule_bitmap_padding_widths(void) {
  for (uint16_t n = 9; n <= 16; ++n) {
    shell_flow_graph_t graph = {.point_count = n};
    graph.points[0] =
        (shell_flow_point_t){.successor = {n - 1u}, .successor_count = 1};
    check_bitmap_schedule(&graph, 0, true);
    for (uint16_t v = 1; v < n; ++v)
      graph.points[v] =
          (shell_flow_point_t){.successor = {v - 1u}, .successor_count = 1};
    check_bitmap_schedule(&graph, n - 1u, true);
  }
}

static void schedule_sparse_residual_cycle(void) {
  shell_flow_graph_t graph = {.point_count = 43};
  graph.points[41] =
      (shell_flow_point_t){.successor = {15}, .successor_count = 1};
  graph.points[15] =
      (shell_flow_point_t){.successor = {8, 42}, .successor_count = 2};
  graph.points[8] =
      (shell_flow_point_t){.successor = {15}, .successor_count = 1};
  graph.points[39] =
      (shell_flow_point_t){.successor = {39, 8}, .successor_count = 2};
  check_bitmap_schedule(&graph, 41, true);
}

static void schedule_sparse_root_cycle(void) {
  shell_flow_graph_t graph = {.point_count = 37};
  graph.points[32] =
      (shell_flow_point_t){.successor = {32, 7}, .successor_count = 2};
  graph.points[7] =
      (shell_flow_point_t){.successor = {8}, .successor_count = 1};
  graph.points[8] =
      (shell_flow_point_t){.successor = {16}, .successor_count = 1};
  check_bitmap_schedule(&graph, 32, true);
}

static void schedule_sparse_parallel(void) {
  shell_flow_graph_t graph = {.point_count = 38};
  graph.points[37] =
      (shell_flow_point_t){.successor = {16, 16}, .successor_count = 2};
  graph.points[16] =
      (shell_flow_point_t){.successor = {17, 17}, .successor_count = 2};
  check_bitmap_schedule(&graph, 37, true);
  graph.points[17] =
      (shell_flow_point_t){.successor = {16, 16}, .successor_count = 2};
  check_bitmap_schedule(&graph, 37, true);
}

static uint32_t next_random(uint32_t *state);

static void schedule_bitmap_random_oracle(void) {
  uint32_t rng = 0xe7d97b39u;
  for (unsigned trial = 0; trial < 384; ++trial) {
    shell_flow_graph_t graph = {.point_count = 9u + trial % 35u};
    uint16_t n = graph.point_count;
    for (uint16_t v = 0; v < n; ++v) {
      uint32_t word = next_random(&rng);
      graph.points[v].successor_count = (uint8_t)(word % 3u);
      graph.points[v].successor[0] = (uint16_t)((word >> 8u) % n);
      graph.points[v].successor[1] = (uint16_t)((word >> 16u) % n);
    }
    check_bitmap_schedule(&graph, (uint16_t)(next_random(&rng) % n),
                          (trial % 2u) != 0);
  }
}

static void schedule_sparse_capacity(void) {
  shell_flow_graph_t graph = {.point_count = SHELL_FLOW_MAX_POINTS};
  const uint16_t tail = graph.point_count - 1u;
  graph.points[tail] =
      (shell_flow_point_t){.successor = {256}, .successor_count = 1};
  graph.points[256] =
      (shell_flow_point_t){.successor = {64}, .successor_count = 1};
  graph.points[64] =
      (shell_flow_point_t){.successor = {7}, .successor_count = 1};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, tail, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic && schedule.order.count == 4);
  const uint16_t order[] = {tail, 256, 64, 7};
  CHECK(!memcmp(schedule.order.points, order, sizeof order));
  graph.points[7] =
      (shell_flow_point_t){.successor = {256}, .successor_count = 1};
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic && schedule.components.count == 2);
  CHECK(schedule.components.offsets[1] == 3 &&
        schedule.components.offsets[2] == 4);
  CHECK(shell_flow_component_is_cyclic(&schedule.components, 0));
  CHECK(!shell_flow_component_is_cyclic(&schedule.components, 1));
  CHECK(schedule.components.component[tail] == 1);
}

static void sparse_cut_padding_roots(void) {
  shell_flow_graph_t graph = {.point_count = 31};
  graph.points[30] =
      (shell_flow_point_t){.successor = {7, 16}, .successor_count = 2};
  graph.points[16] =
      (shell_flow_point_t){.successor = {2}, .successor_count = 1};
  shell_flow_point_set_t roots = {0}, cuts = {0}, result;
  memset(&roots.bits[3], 0xff, sizeof roots.bits - 3);
  roots.bits[3] &= 0xc0u; /* Keep 30 and padding, not the other live IDs. */
  shell_flow_point_insert(&cuts, 7);
  shell_flow_forward_cut_index(&graph, &roots, &cuts, &result);
  for (uint16_t v = 0; v < graph.point_count; ++v)
    CHECK(shell_flow_point_contains(&result, v) ==
          (v == 2 || v == 16 || v == 30));
}

static void schedule_sparse_label_repeat(void) {
  shell_flow_graph_t graph = {.point_count = 43};
  graph.points[42] =
      (shell_flow_point_t){.successor = {7, 16}, .successor_count = 2};
  graph.points[7] = graph.points[16] =
      (shell_flow_point_t){.successor = {38}, .successor_count = 1};
  uint8_t labels[SHELL_FLOW_MAX_POINTS] = {0};
  labels[7] = labels[16] = 129;
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 42, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic);
  CHECK(shell_flow_label_repeat_ordered(&graph, &schedule.order, labels) ==
        SHELL_FLOW_NO_POINT);
  labels[38] = 129;
  CHECK(shell_flow_label_repeat_ordered(&graph, &schedule.order, labels) == 38);
}

static void schedule_capacity_tail_cycle(void) {

  shell_flow_graph_t graph = {.point_count = SHELL_FLOW_MAX_POINTS};
  for (uint16_t v = 1; v < graph.point_count; ++v)
    graph.points[v] =
        (shell_flow_point_t){.successor = {v - 1u}, .successor_count = 1};
  graph.points[0] =
      (shell_flow_point_t){.successor = {0}, .successor_count = 1};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, graph.point_count - 1u, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  const shell_flow_components_t *index = &schedule.components;
  CHECK(index->count == graph.point_count);
  for (uint16_t c = 0; c < index->count; ++c) {
    CHECK(index->points[c] == c && index->component[c] == c);
    CHECK(index->offsets[c] == c);
    CHECK(shell_flow_component_is_cyclic(index, c) == (c == 0));
  }
  CHECK(index->offsets[index->count] == graph.point_count);
}

static void schedule_capacity_root_cycle(void) {

  shell_flow_graph_t graph = {.point_count = SHELL_FLOW_MAX_POINTS};
  for (uint16_t v = 0; v < graph.point_count; ++v)
    graph.points[v] = (shell_flow_point_t){
        .successor = {(v + 1u) % graph.point_count}, .successor_count = 1};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t masks = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_EDGE_MASK);
#endif
  shell_flow_schedule_build(&graph, &reached, &schedule);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_EDGE_MASK) -
            masks ==
        graph.point_count);
#endif

  CHECK(!schedule.acyclic);
  const shell_flow_components_t *index = &schedule.components;
  CHECK(index->count == 1 && index->offsets[1] == graph.point_count);
  CHECK(shell_flow_component_is_cyclic(index, 0));
  for (uint16_t v = 0; v < graph.point_count; ++v)
    CHECK(index->component[v] == 0);
}

static void component_frames_keep_original_cut_ordinals(void) {
  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1, 2}, .successor_count = 2},
                 {.successor = {2, 3}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_edge_cuts_t cuts = {0};
  shell_flow_point_insert(&cuts.edge[0], 1);
  shell_flow_point_insert(&cuts.edge[1], 2);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build_between_resets(&graph, &reached, &cuts, &schedule);
  CHECK(!schedule.acyclic && schedule.components.count == 4u);
  const shell_flow_components_t *c = &schedule.components;
  CHECK(c->component[1] > c->component[2]);
  for (uint16_t at = 0; at < graph.point_count; ++at)
    CHECK(shell_flow_component_is_cyclic(c, c->component[at]) == (at >= 2u));
}

static void schedule_residual_join(void) {

  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1, 3}, .successor_count = 2},
                 {.successor = {2}, .successor_count = 1},
                 {.successor = {1, 4}, .successor_count = 2},
                 {.successor = {4}, .successor_count = 1}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  const shell_flow_components_t *index = &schedule.components;
  CHECK(index->count == 4);
  CHECK(index->component[1] == index->component[2]);
  CHECK(index->component[4] < index->component[1]);
  CHECK(index->component[4] < index->component[3]);
  CHECK(index->component[1] < index->component[0]);
  CHECK(index->component[3] < index->component[0]);
  CHECK(!shell_flow_component_is_cyclic(index, index->component[4]));
}

static void schedule_unreachable_incoming(void) {

  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {0, 3}, .successor_count = 2},
                 {.successor = {1, 3}, .successor_count = 2},
                 {.successor = {1}, .successor_count = 1}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 2, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  const shell_flow_components_t *index = &schedule.components;
  CHECK(index->count == 3 && index->component[0] == SHELL_FLOW_NO_POINT);
  CHECK(index->component[3] < index->component[1]);
  CHECK(index->component[1] < index->component[2]);
}

static void schedule_parallel_edges(void) {

  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {1, 1}, .successor_count = 2},
                 {.successor = {2, 2}, .successor_count = 2},
                 {.successor = {2, 3}, .successor_count = 2}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  const shell_flow_components_t *index = &schedule.components;
  CHECK(index->count == 4);
  const uint16_t expected[] = {3, 2, 1, 0};
  CHECK(!memcmp(index->points, expected, sizeof expected));
  CHECK(!shell_flow_component_is_cyclic(index, 0));
  CHECK(shell_flow_component_is_cyclic(index, 1));
  CHECK(!shell_flow_component_is_cyclic(index, 2));
}

static void schedule_storage_reuse(void) {

  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {0, 1}, .successor_count = 2},
                 {.successor = {2}, .successor_count = 1},
                 {.successor = {2, 3}, .successor_count = 2}}};
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic && schedule.components.count == 4);
  shell_flow_forward_index(&graph, 3, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic && schedule.order.count == 1);
  CHECK(schedule.order.points[0] == 3);
  shell_flow_forward_index(&graph, 1, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic && schedule.components.count == 3);
  CHECK(schedule.components.component[0] == SHELL_FLOW_NO_POINT);
  CHECK(schedule.components.component[3] == 0);
  CHECK(!shell_flow_component_is_cyclic(&schedule.components, 0));
  CHECK(shell_flow_component_is_cyclic(&schedule.components, 1));
  CHECK(!shell_flow_component_is_cyclic(&schedule.components, 2));
}

static void schedule_wide_acyclic_prefix(void) {

  enum { FORKS = 90, LAST = 3u * FORKS };
  shell_flow_graph_t graph = {.point_count = LAST + 2u};
  for (uint16_t p = 0; p < LAST; p += 3u) {
    graph.points[p] = (shell_flow_point_t){.successor = {p + 2u, p + 1u},
                                           .successor_count = 2};
    graph.points[p + 1u] = graph.points[p + 2u] =
        (shell_flow_point_t){.successor = {p + 3u}, .successor_count = 1};
  }
  graph.points[LAST + 1u] = (shell_flow_point_t){.successor = {LAST + 1u, LAST},
                                                 .successor_count = 2};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic && schedule.order.count == LAST + 1u);
  for (uint16_t p = 0; p < LAST; p += 3u) {
    CHECK(schedule.order.points[p] == p);
    CHECK(schedule.order.points[p + 1u] == p + 2u);
    CHECK(schedule.order.points[p + 2u] == p + 1u);
  }
  CHECK(schedule.order.points[LAST] == LAST);
}

static void component_cross_edges(void) {
  /* A reachable SCC enters two already-completed SCCs in the DFS's
   * numbering order. Parallel edges must not join distinct components.
   * Another SCC, with a matching label, can enter but is not root-reachable. */
  shell_flow_graph_t graph = {
      .point_count = 8,
      .points = {{.successor = {1, 1}, .successor_count = 2},
                 {.successor = {0, 7}, .successor_count = 2},
                 {.successor = {2, 7}, .successor_count = 2},
                 {.successor = {0, 4}, .successor_count = 2},
                 {.successor = {3, 2}, .successor_count = 2},
                 {.successor = {6, 3}, .successor_count = 2},
                 {.successor = {5}, .successor_count = 1},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_components_t index;
  shell_flow_forward_index(&graph, 4, &reached);
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(index.count == 4);
  CHECK(index.component[5] == SHELL_FLOW_NO_POINT &&
        index.component[6] == SHELL_FLOW_NO_POINT);
  CHECK(index.component[3] == index.component[4]);
  CHECK(index.component[0] == index.component[1]);
  CHECK(index.component[0] < index.component[3]);
  CHECK(index.component[2] < index.component[4]);
  CHECK(index.component[7] < index.component[0] &&
        index.component[7] < index.component[2]);
  CHECK(shell_flow_component_is_cyclic(&index, index.component[2]));
  CHECK(!shell_flow_component_is_cyclic(&index, index.component[7]));
  uint8_t labels[8] = {0, 0, 0, 0, 0, 5, 5, 5};
  CHECK(shell_flow_label_repeat_components(&graph, &index, labels) ==
        SHELL_FLOW_NO_POINT);
  labels[2] = 9;
  CHECK(shell_flow_label_repeat_components(&graph, &index, labels) == 2);
}

static void multi_plane_retries(void) {
  /* Each diamond picks exactly one of two equal labels. No route visits
   * both occurrences until the extra final point repeats the last label. */
  enum { DIAMONDS = (SHELL_FLOW_MAX_POINTS - 4u) / 3u };
  _Static_assert(DIAMONDS > 64 && DIAMONDS <= UINT8_MAX,
                 "exercise at least two label planes");
  shell_flow_graph_t graph = {.point_count = 3u * DIAMONDS + 1u};
  uint8_t labels[SHELL_FLOW_MAX_POINTS] = {0};
  for (uint16_t d = 0; d < DIAMONDS; ++d) {
    uint16_t at = 3u * d;
    graph.points[at] = (shell_flow_point_t){.successor = {at + 1u, at + 2u},
                                            .successor_count = 2};
    graph.points[at + 1u] = graph.points[at + 2u] =
        (shell_flow_point_t){.successor = {at + 3u}, .successor_count = 1};
    labels[at + 1u] = labels[at + 2u] = (uint8_t)(d + 1u);
  }
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_order_t order;
  shell_flow_order_build(&graph, &reached, &order);
  CHECK(order.acyclic && order.count == graph.point_count);
  CHECK(shell_flow_label_repeat(&graph, &reached, &order, labels) ==
        SHELL_FLOW_NO_POINT);
  uint16_t last = graph.point_count - 1u;
  labels[last] = DIAMONDS;
  CHECK(shell_flow_label_repeat(&graph, &reached, &order, labels) == last);
  /* A disconnected endpoint with a matching label is not a witness. */
  shell_flow_forward_index(&graph, last, &reached);
  shell_flow_order_build(&graph, &reached, &order);
  CHECK(shell_flow_label_repeat(&graph, &reached, &order, labels) ==
        SHELL_FLOW_NO_POINT);
}

static void component_repeat_planes(void) {
  /* Branch alternatives at all 255 labels; an unlabeled cycle can feed
   * the diamonds but cannot cause repeated observation on its own. */
  enum { LABELS = UINT8_MAX, LAST = 2 + 3 * LABELS };
  _Static_assert(LAST + 1 <= SHELL_FLOW_MAX_POINTS, "fit full label universe");
  shell_flow_graph_t graph = {.point_count = LAST + 1};
  uint8_t labels[SHELL_FLOW_MAX_POINTS] = {0};
  graph.points[0] =
      (shell_flow_point_t){.successor = {1}, .successor_count = 1};
  graph.points[1] =
      (shell_flow_point_t){.successor = {0, 2}, .successor_count = 2};
  for (uint16_t l = 0; l < LABELS; ++l) {
    uint16_t at = 2u + 3u * l;
    graph.points[at] = (shell_flow_point_t){.successor = {at + 1u, at + 2u},
                                            .successor_count = 2};
    graph.points[at + 1u] = graph.points[at + 2u] =
        (shell_flow_point_t){.successor = {at + 3u}, .successor_count = 1};
    labels[at + 1u] = labels[at + 2u] = (uint8_t)(l + 1u);
  }
  shell_flow_components_t index;
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(shell_flow_label_repeat_components(&graph, &index, labels) ==
        SHELL_FLOW_NO_POINT);
  for (unsigned i = 1; i <= LABELS; ++i) {
    labels[LAST] = (uint8_t)i;
    CHECK(shell_flow_label_repeat_components(&graph, &index, labels) == LAST);
  }
  labels[1] = UINT8_MAX;
  CHECK(shell_flow_label_repeat_components(&graph, &index, labels) == 1);
}

/* Independent product graph over concrete label subsets. Keep every
 * history, including the empty one, instead of using pair intersections. */
static uint8_t distinct_budget_oracle(const shell_flow_graph_t *graph,
                                      uint16_t start, const uint8_t *labels,
                                      unsigned limit) {
  uint16_t histories[8] = {0};
  uint8_t witness = 0;
  histories[start] = 1u;
  bool changed;
  do {
    changed = false;
    for (uint16_t id = 0; id < graph->point_count; ++id) {
      unsigned at = labels[id] ? 1u << (labels[id] - 1u) : 0;
      for (unsigned before = 0; before < 16; ++before) {
        if (!(histories[id] & (1u << before)))
          continue;
        unsigned after = before | at;
        unsigned visits = 0;
        for (unsigned bits = after; bits; bits &= bits - 1u)
          ++visits;
        if (visits > limit) {
          witness |= (uint8_t)(1u << id);
          continue;
        }
        uint16_t budget = (uint16_t)(1u << after);
        const shell_flow_point_t *point = &graph->points[id];
        for (uint8_t e = 0; e < point->successor_count; ++e) {
          uint16_t to = point->successor[e];
          if (!(histories[to] & budget)) {
            histories[to] |= budget;
            changed = true;
          }
        }
      }
    }
  } while (changed);
  return witness;
}

static void check_third_distinct(const shell_flow_graph_t *graph,
                                 uint16_t start, const uint8_t *labels) {
  uint8_t witness = distinct_budget_oracle(graph, start, labels, 2);
  uint16_t got = shell_flow_label_third_distinct(graph, start, labels);
  if (got == SHELL_FLOW_NO_POINT)
    CHECK(!witness);
  else
    CHECK(got < graph->point_count && (witness & (1u << got)));
  shell_flow_point_set_t reached;
  shell_flow_forward_index(graph, start, &reached);
  shell_flow_order_t order;
  shell_flow_order_build(graph, &reached, &order);
  shell_flow_components_t index;
  shell_flow_components_build(graph, &reached, &index);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(graph, &reached, &schedule);
  got =
      shell_flow_label_third_distinct_components(graph, &index, start, labels);
  if (got == SHELL_FLOW_NO_POINT)
    CHECK(!witness);
  else
    CHECK(got < graph->point_count && (witness & (1u << got)));
  got = schedule.acyclic ? shell_flow_label_third_distinct_ordered(
                               graph, &schedule.order, labels)
                         : shell_flow_label_third_distinct_components(
                               graph, &schedule.components, start, labels);
  CHECK(got == SHELL_FLOW_NO_POINT
            ? !witness
            : got < graph->point_count && (witness & (1u << got)));
  if (order.acyclic) {
    got = shell_flow_label_third_distinct_ordered(graph, &order, labels);
    if (got == SHELL_FLOW_NO_POINT)
      CHECK(!witness);
    else
      CHECK(got < graph->point_count && (witness & (1u << got)));
  }
}

static void all_three_point_budgets(void) {
  shell_flow_graph_t graph = {.point_count = 3};
  for (unsigned sample = 0; sample < 343; ++sample) {
    unsigned code = sample;
    for (uint16_t id = 0; id < 3; ++id) {
      unsigned mask = code % 7u;
      code /= 7u;
      graph.points[id].successor_count = 0;
      for (uint16_t to = 0; to < 3; ++to)
        if (mask & (1u << to))
          graph.points[id].successor[graph.points[id].successor_count++] = to;
    }
    for (unsigned labels = 0; labels < 64; ++labels) {
      uint8_t at[3] = {labels & 3u, (labels >> 2u) & 3u, labels >> 4u};
      for (uint16_t root = 0; root < 3; ++root)
        check_third_distinct(&graph, root, at);
    }
  }
}

static void all_four_point_graphs(void) {
  /* Each point can have no successors, one of four, or one of six pairs.
   * Covers disconnected, cyclic, irreducible and reflexive-edge graphs. */
  static const uint8_t masks[] = {0, 1, 2, 4, 8, 3, 5, 9, 6, 10, 12};
  shell_flow_graph_t g = {.point_count = 4};
  for (unsigned sample = 0; sample < 14641; ++sample) {
    unsigned code = sample;
    for (uint16_t v = 0; v < 4; ++v) {
      unsigned mask = masks[code % 11u];
      code /= 11u;
      g.points[v].successor_count = 0;
      for (uint16_t t = 0; t < 4; ++t)
        if (mask & (1u << t))
          g.points[v].successor[g.points[v].successor_count++] = t;
    }
    bool path[4][4] = {0};
    four_point_paths(&g, path);
    for (uint16_t start = 0; start < g.point_count; ++start) {
      check_index(&g, start);
      check_four_point_order(&g, start, path);
      check_four_point_schedules(&g, start, path);
    }
    for (unsigned offset = 0; offset < 16; ++offset) {
      unsigned code = (sample * 37u + offset * 17u) & 255u;
      uint8_t at[4] = {code & 3u, (code >> 2u) & 3u, (code >> 4u) & 3u,
                       code >> 6u};
      check_third_distinct(&g, (uint16_t)((sample + offset) % 4u), at);
    }
    check_four_point_cuts(&g, 1u + sample % 15u);
    check_four_point_labels(&g, (uint16_t)(sample % 4u));
    check_four_point_repeats(&g, (uint16_t)(sample % 4u), path);
  }
}

static void two_target_alternatives(void) {
  /* Branches alternate the first identity. A downstream shared identity
   * makes two-label paths, but no path has spent the other branch's label. */
  shell_flow_graph_t graph = {
      .point_count = 6,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {4}, .successor_count = 1},
                 {.successor = {5}, .successor_count = 1},
                 {.successor = {4}, .successor_count = 1}}};
  uint8_t labels[] = {0, 252, 253, 255, 255, 255};
  CHECK(shell_flow_label_third_distinct(&graph, 0, labels) ==
        SHELL_FLOW_NO_POINT);
  labels[5] = 252;
  CHECK(shell_flow_label_third_distinct(&graph, 0, labels) == 5);
  /* The pairs share 254; the next, different label spends a third. */
  labels[3] = 0;
  labels[4] = 254;
  labels[5] = 255;
  CHECK(shell_flow_label_third_distinct(&graph, 0, labels) == 5);
  /* With no prior labelled root, cycling the last two never spends three. */
  CHECK(shell_flow_label_third_distinct(&graph, 4, labels) ==
        SHELL_FLOW_NO_POINT);
}

static uint32_t next_random(uint32_t *state) {
  uint32_t x = *state;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  return *state = x;
}

static void larger_budget_oracle(void) {
  shell_flow_graph_t graph = {.point_count = 8};
  uint32_t random = 0x7aff6209u;
  for (unsigned trial = 0; trial < 8192; ++trial) {
    uint8_t labels[8];
    for (uint16_t id = 0; id < 8; ++id) {
      graph.points[id].successor_count = (uint8_t)(next_random(&random) % 3u);
      for (uint8_t e = 0; e < graph.points[id].successor_count; ++e)
        graph.points[id].successor[e] = (uint16_t)(next_random(&random) % 8u);
      labels[id] = (uint8_t)(next_random(&random) % 5u);
    }
    check_third_distinct(&graph, (uint16_t)(next_random(&random) % 8u), labels);
  }
}

static void larger_graphs(void) {
  shell_flow_graph_t g = {.point_count = 32};
  uint32_t state = 0x324790fd;
  for (unsigned sample = 0; sample < 2000; ++sample) {
    for (uint16_t v = 0; v < g.point_count; ++v) {
      uint32_t bits = next_random(&state);
      g.points[v].successor_count = (uint8_t)(bits % 3u);
      g.points[v].successor[0] = (uint16_t)((bits >> 8) % g.point_count);
      g.points[v].successor[1] = (uint16_t)((bits >> 16) % g.point_count);
    }
    check_index(&g, (uint16_t)(next_random(&state) % g.point_count));
  }
  /* A graph at the point and edge limits, including backedges to the root. */
  g.point_count = SHELL_FLOW_MAX_POINTS;
  for (uint16_t v = 0; v < g.point_count; ++v) {
    g.points[v].successor_count = 2;
    g.points[v].successor[0] = (uint16_t)((v + 1u) % g.point_count);
    g.points[v].successor[1] = 0;
  }
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build(&g, &reverse);
  CHECK(reverse.offsets[g.point_count] == 2u * g.point_count);
  CHECK(reverse.offsets[1] == g.point_count + 1u);
  uint16_t duplicate_roots[] = {0, 0};
  shell_flow_cursor_t cursor;
  const uint16_t roots[] = {0, 0, 2};
  shell_flow_cursor_init_roots(&cursor, &g, roots, 3);
  CHECK(shell_flow_cursor_next(&cursor, false) == 0);
  CHECK(shell_flow_cursor_next(&cursor, false) == 2);
  CHECK(shell_flow_cursor_next(&cursor, true) == 3);
  CHECK(shell_flow_cursor_next(&cursor, false) == SHELL_FLOW_NO_POINT);
  shell_flow_cursor_init_reverse(&cursor, &g, &reverse, duplicate_roots, 2);
  bool paused_seen[SHELL_FLOW_MAX_POINTS] = {0};
  uint16_t id = shell_flow_cursor_next(&cursor, false);
  CHECK(id == 0);
  uint16_t traversed = 0;
  while (id != SHELL_FLOW_NO_POINT) {
    CHECK(!paused_seen[id]);
    paused_seen[id] = true;
    ++traversed;
    id = shell_flow_cursor_next(&cursor, true);
  }
  CHECK(traversed == g.point_count);
  shell_flow_cursor_init(&cursor, &g, 0);
  for (uint16_t v = 0; v < g.point_count; ++v)
    CHECK(shell_flow_cursor_next(&cursor, true) == v);
  CHECK(shell_flow_cursor_next(&cursor, true) == SHELL_FLOW_NO_POINT);
  backward_probe_t probe = {0};
  CHECK(shell_flow_walk_reverse(&g, &reverse, duplicate_roots, 2,
                                record_backward, &probe));
  CHECK(probe.count == g.point_count);
  memset(&probe, 0, sizeof(probe));
  probe.stop = true;
  CHECK(!shell_flow_walk_reverse(&g, &reverse, duplicate_roots, 2,
                                 record_backward, &probe));
  CHECK(probe.count == 1 && probe.visited[0]);
  shell_flow_point_set_t cuts = {0}, reached;
  uint16_t last = g.point_count - 1u;
  uint8_t labels[SHELL_FLOW_MAX_POINTS] = {0};
  labels[0] = 253;
  labels[last] = 253;
  CHECK(shell_flow_label_conflict(&g, 0, labels) == SHELL_FLOW_NO_POINT);
  labels[last] = 252;
  CHECK(shell_flow_label_conflict(&g, 0, labels) == last);
  shell_flow_point_insert(&cuts, last);
  shell_flow_reverse_cut_index(&g, &reverse, duplicate_roots, 2, &cuts,
                               &reached);
  for (uint16_t v = 0; v < g.point_count; ++v)
    CHECK(shell_flow_point_contains(&reached, v) == (v != last));
  /* Removing both copies of the only root yields an empty result, even
   * when reusing an output previously filled almost to capacity. */
  shell_flow_point_insert(&cuts, 0);
  shell_flow_reverse_cut_index(&g, &reverse, duplicate_roots, 2, &cuts,
                               &reached);
  for (uint16_t v = 0; v < g.point_count; ++v)
    CHECK(!shell_flow_point_contains(&reached, v));
  shell_flow_dominators_t index;
  shell_flow_dominators_build(&g, 0, &index);
  for (uint16_t v = 0; v < g.point_count; ++v) {
    CHECK(shell_flow_reachable(&index, v));
    CHECK(shell_flow_immediate_dominator(&index, v) ==
          (v ? v - 1u : SHELL_FLOW_NO_POINT));
    for (uint16_t a = 0; a < g.point_count; ++a)
      CHECK(shell_flow_dominates(&index, a, v) == (a <= v));
  }
  shell_flow_postdominators_build(&g, &reverse, duplicate_roots, 2, &index);
  for (uint16_t v = 0; v < g.point_count; ++v) {
    CHECK(shell_flow_reachable(&index, v));
    CHECK(shell_flow_immediate_dominator(&index, v) ==
          (v ? 0 : SHELL_FLOW_NO_POINT));
  }

  /* Both the virtual root and a real reversed vertex have wide fan-out. */
  uint16_t all[SHELL_FLOW_MAX_POINTS];
  for (uint16_t v = 0; v < g.point_count; ++v)
    all[v] = v;
  shell_flow_postdominators_build(&g, &reverse, all, g.point_count, &index);
  for (uint16_t v = 0; v < g.point_count; ++v) {
    CHECK(shell_flow_reachable(&index, v));
    CHECK(shell_flow_immediate_dominator(&index, v) == SHELL_FLOW_NO_POINT);
    for (uint16_t a = 0; a < g.point_count; ++a)
      CHECK(shell_flow_dominates(&index, a, v) == (a == v));
  }
}

/* Fixed-point oracle for multi-root cuts across point-set byte
 * boundaries, including a full worklist and an empty replacement. */
static void wide_forward_cuts(void) {
  static const uint16_t sizes[] = {7, 8, 9, 63, 64, 65, SHELL_FLOW_MAX_POINTS};
  for (size_t t = 0; t < sizeof sizes / sizeof *sizes; ++t) {
    shell_flow_graph_t graph = {.point_count = sizes[t]};
    uint16_t n = graph.point_count;
    shell_flow_point_set_t padded = {0}, zero = {0};
    for (unsigned bit = n; bit < sizeof padded.bits * 8u; ++bit)
      padded.bits[bit / 8u] |= (uint8_t)(1u << (bit % 8u));
    CHECK(shell_flow_point_sets_equal(&graph, &padded, &zero));
    shell_flow_point_insert(&padded, n - 1u);
    CHECK(!shell_flow_point_sets_equal(&graph, &padded, &zero));
    shell_flow_point_insert(&zero, n - 1u);
    CHECK(shell_flow_point_sets_equal(&graph, &padded, &zero));
    for (uint16_t v = 0; v < n; ++v) {
      graph.points[v].successor_count = 2;
      graph.points[v].successor[0] = (uint16_t)((v + 1u) % n);
      graph.points[v].successor[1] = (uint16_t)((v + 4u) % n);
    }
    shell_flow_point_set_t reached;
    memset(&reached, 0xff, sizeof reached);
    for (unsigned mode = 0; mode < 4; ++mode) {
      shell_flow_point_set_t roots = {0}, cuts = {0};
      bool expected[SHELL_FLOW_MAX_POINTS] = {0};
      bool removed[SHELL_FLOW_MAX_POINTS] = {0};
      for (uint16_t v = 0; v < n; ++v) {
        bool root = mode == 0 || (mode == 1 && v % 11u == 0) || v == n - 1u;
        removed[v] = mode == 3 || (mode != 0 && v % 7u < 4u);
        if (root)
          shell_flow_point_insert(&roots, v);
        if (removed[v])
          shell_flow_point_insert(&cuts, v);
        expected[v] = root && !removed[v];
      }
      bool changed;
      do {
        changed = false;
        for (uint16_t v = 0; v < n; ++v) {
          if (!expected[v])
            continue;
          for (unsigned e = 0; e < graph.points[v].successor_count; ++e) {
            uint16_t to = graph.points[v].successor[e];
            if (!removed[to] && !expected[to]) {
              expected[to] = true;
              changed = true;
            }
          }
        }
      } while (changed);
      shell_flow_forward_cut_index(&graph, &roots, &cuts, &reached);
      for (uint16_t v = 0; v < n; ++v)
        CHECK(shell_flow_point_contains(&reached, v) == expected[v]);
    }
  }
}

/* Example 14's graph primitive: cut every matching cleanup invocation,
 * then ask if successful creation can still reach either normal exit. The
 * two arms need not share one cleanup point, and setup is not invocation. */
static void cleanup_normal_exit_paths(void) {
  static const struct {
    const char *source;
    bool misses_cleanup;
    bool early_miss;
  } cases[] = {
      {"create scratch && { if probe; then clean scratch; "
       "else clean scratch; fi; }",
       false, false},
      {"create scratch && { if probe; then clean scratch; "
       "else clean other; fi; }",
       true, false},
      {"create scratch && { probe && clean scratch; }", true, false},
      {"clean scratch; create scratch", true, false},
      {"create scratch && clean scratch <config", true, false},
      {"create scratch && ! clean scratch", false, false},
      {"create scratch && { probe || clean scratch; }", true, false},
      {"create scratch && { if probe; then exit 7; else clean scratch; fi; }",
       false, true},
      {"create scratch && { if probe; then clean scratch; exit 0; "
       "else clean scratch; fi; }",
       false, false},
      {"create scratch && exec /app/worker || clean scratch", false, true},
      {"create scratch && { clean scratch; exec /app/worker; }", false, false},
  };
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_reverse_t reverse;
  const uint16_t exits[] = {SHELL_FLOW_EXIT_SUCCESS_ID,
                            SHELL_FLOW_EXIT_FAILURE_ID};
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_reverse_build(&flow, &reverse);
    shell_flow_point_set_t cleanup = {0}, bypass;
    uint16_t created = SHELL_FLOW_NO_POINT;
    for (uint16_t id = 0; id < flow.point_count; ++id) {
      const shell_flow_point_t *p = &flow.points[id];
      if (p->kind != SHELL_FLOW_INVOKE && p->kind != SHELL_FLOW_RETURN_SUCCESS)
        continue;
      const shell_dep_cmd_t *cmd = &graph.nodes[p->owner].cmd;
      if (cmd->token_count != 2 || cmd->token_lens[1] != 7 ||
          memcmp(cmd->tokens[1], "scratch", 7))
        continue;
      if (p->kind == SHELL_FLOW_INVOKE && cmd->token_lens[0] == 5 &&
          !memcmp(cmd->tokens[0], "clean", 5))
        shell_flow_point_insert(&cleanup, id);
      if (p->kind == SHELL_FLOW_RETURN_SUCCESS && cmd->token_lens[0] == 6 &&
          !memcmp(cmd->tokens[0], "create", 6))
        created = id;
    }
    CHECK(created != SHELL_FLOW_NO_POINT);
    shell_flow_reverse_cut_index(&flow, &reverse, exits, 2, &cleanup, &bypass);
    CHECK(shell_flow_point_contains(&bypass, created) ==
          cases[t].misses_cleanup);
    uint16_t early = shell_flow_termination_point(&flow);
    if (early != SHELL_FLOW_NO_POINT) {
      uint16_t all_exits[] = {exits[0], exits[1], early};
      shell_flow_reverse_cut_index(&flow, &reverse, all_exits, 3, &cleanup,
                                   &bypass);
      CHECK(shell_flow_point_contains(&bypass, created) ==
            (cases[t].misses_cleanup || cases[t].early_miss));
    } else {
      CHECK(!cases[t].early_miss);
    }
  }
}

static void explicit_exit_routes(void) {
  static const struct {
    const char *source;
    uint8_t expected_exit;
    bool later_reachable;
    bool normal_exit;
  } cases[] = {
      {"exit; later", SHELL_DEP_SHELL_EXIT_MUST, false, false},
      {"builtin exit -- 7; later", SHELL_DEP_SHELL_EXIT_MUST, false, false},
      {"! command -p builtin exit 6 || later", SHELL_DEP_SHELL_EXIT_MUST, false,
       false},
      {"false; command exit; later", SHELL_DEP_SHELL_EXIT_MUST, false, false},
      {"e'x'it 7; later", SHELL_DEP_SHELL_EXIT_MUST, false, false},
      {"! exit -- 0 || later", SHELL_DEP_SHELL_EXIT_MUST, false, false},
      {"exit --help; later", SHELL_DEP_SHELL_EXIT_NONE, true, true},
      {"exit 1 2; later", SHELL_DEP_SHELL_EXIT_MAY, true, true},
      {"exit 1 2 && later", SHELL_DEP_SHELL_EXIT_MAY, false, true},
      {"exit <config || later", SHELL_DEP_SHELL_EXIT_MUST, true, true},
      {"builtin exit 1 <config || later", SHELL_DEP_SHELL_EXIT_MUST, true,
       true},
      {"command -- exit 7 3<config 0<&3- || later", SHELL_DEP_SHELL_EXIT_MUST,
       true, true},
      {"{ exit; } && later", SHELL_DEP_SHELL_EXIT_MUST, false, false},
      {"if probe; then exit; fi; later", SHELL_DEP_SHELL_EXIT_MUST, true, true},
  };
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_dominators_t index;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_dominators_build(&flow, SHELL_FLOW_ENTRY_ID, &index);
    bool terminal = cases[t].expected_exit != SHELL_DEP_SHELL_EXIT_NONE;
    uint16_t end = shell_flow_termination_point(&flow);
    CHECK((end != SHELL_FLOW_NO_POINT) == terminal);
    if (terminal)
      CHECK(shell_flow_reachable(&index, end));
    CHECK((shell_flow_reachable(&index, SHELL_FLOW_EXIT_SUCCESS_ID) ||
           shell_flow_reachable(&index, SHELL_FLOW_EXIT_FAILURE_ID)) ==
          cases[t].normal_exit);

    unsigned invocations = 0, later_count = 0;
    for (uint16_t v = 0; v < flow.point_count; ++v) {
      const shell_flow_point_t *point = &flow.points[v];
      if (point->kind != SHELL_FLOW_INVOKE)
        continue;
      const shell_dep_cmd_t *cmd = &graph.nodes[point->owner].cmd;
      const char *name = cmd->tokens[0];
      if (cmd->token_lens[0] == 5 && !memcmp(name, "later", 5)) {
        CHECK(shell_flow_reachable(&index, v) == cases[t].later_reachable);
        ++later_count;
      }
      uint32_t target = cmd->effective_command_token;
      const char *resolved = cmd->tokens[target];
      if ((cmd->token_lens[target] == 4 && !memcmp(resolved, "exit", 4)) ||
          (cmd->token_lens[target] == 6 && !memcmp(resolved, "e'x'it", 6))) {
        CHECK(cmd->status_shell_exit == cases[t].expected_exit);
        if (cases[t].expected_exit != SHELL_DEP_SHELL_EXIT_MUST) {
          graph.nodes[point->owner].cmd.status_shell_exit =
              SHELL_DEP_SHELL_EXIT_MUST;
          CHECK(!shell_dep_graph_validate(&graph).valid);
          graph.nodes[point->owner].cmd.status_shell_exit =
              cases[t].expected_exit;
        }
        if (terminal) {
          CHECK(point->successor[0] == end);
          CHECK(point->successor_count ==
                (cases[t].expected_exit == SHELL_DEP_SHELL_EXIT_MUST ? 1 : 2));
          if (point->successor_count == 2)
            CHECK(flow.points[point->successor[1]].kind ==
                  SHELL_FLOW_RETURN_FAILURE);
        }
        ++invocations;
      }
    }
    CHECK(invocations == 1 && later_count == 1);
  }

  static const char *isolated[] = {
      "(exit 1) & later",
      "exit 1 | later",
      "exit 1 & later",
      "command exit 1 | later",
      "builtin exit --help; later",
      "builtin exit 1 2; later",
  };
  for (size_t t = 0; t < sizeof isolated / sizeof *isolated; ++t) {
    const char *source = isolated[t];
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    for (uint32_t i = 0; i < graph.node_count; ++i)
      if (graph.nodes[i].type == SHELL_NODE_CMD)
        CHECK(graph.nodes[i].cmd.status_shell_exit ==
              SHELL_DEP_SHELL_EXIT_NONE);
  }
}

static void replacement_routes(void) {
  static const struct {
    const char *source;
    bool later_reachable;
    bool certified;
  } cases[] = {
      {"exec /app/worker && later", false, true},
      {"exec /app/worker || later", true, true},
      {"! exec /app/worker && later", true, true},
      {"! exec /app/worker || later", false, true},
      {"exec -a display -- /app/worker && later", false, true},
      {"exec /app/worker <config || later", true, true},
      {"{ exec /app/worker; } && later", false, true},
      {"exec; later", true, false},
      {"exec /app/worker & later", false, false},
      {"(exec /app/worker); later", false, false},
      {"command exec /app/worker; later", true, true},
      {"command -p exec -c /app/worker && later", false, true},
      {"TRACK=local exec -c /app/worker && later", false, true},
      {"TRACK=local command exec -c /app/worker || later", true, true},
      {"builtin exec -a name /app/worker || later", true, true},
      {"exec \"$target\"; later", false, false},
  };
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_dominators_t index;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    unsigned certified = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i)
      if (graph.nodes[i].type == SHELL_NODE_CMD &&
          graph.nodes[i].cmd.status_shell_exit != SHELL_DEP_SHELL_EXIT_NONE) {
        CHECK(graph.nodes[i].cmd.status_shell_exit == SHELL_DEP_SHELL_EXIT_MAY);
        ++certified;
      }
    CHECK(certified == cases[t].certified);
    if (!cases[t].certified)
      continue;

    CHECK(shell_flow_graph_build(&graph, &flow));
    uint16_t end = shell_flow_termination_point(&flow);
    CHECK(end != SHELL_FLOW_NO_POINT);
    shell_flow_dominators_build(&flow, SHELL_FLOW_ENTRY_ID, &index);
    CHECK(shell_flow_reachable(&index, end));
    unsigned replacements = 0, later_count = 0;
    for (uint16_t v = 0; v < flow.point_count; ++v) {
      const shell_flow_point_t *point = &flow.points[v];
      if (point->kind != SHELL_FLOW_INVOKE)
        continue;
      const shell_dep_cmd_t *cmd = &graph.nodes[point->owner].cmd;
      if (cmd->effective_command_wrapper == SHELL_DEP_COMMAND_EXEC) {
        CHECK(point->successor_count == 2);
        uint16_t handoff_id = point->successor[0];
        const shell_flow_point_t *handoff = &flow.points[handoff_id];
        CHECK(handoff->kind == SHELL_FLOW_PROCESS_HANDOFF);
        CHECK(handoff->owner == point->owner);
        CHECK(handoff->successor_count == 1 && handoff->successor[0] == end);
        const shell_flow_point_t *failed = &flow.points[point->successor[1]];
        CHECK(failed->kind == SHELL_FLOW_ROUTE &&
              failed->owner == point->owner);
        CHECK(failed->successor_count == 2 && failed->successor[0] == end);
        CHECK(flow.points[failed->successor[1]].kind ==
              SHELL_FLOW_RETURN_FAILURE);
        CHECK(!shell_flow_reaches_after_edge(&flow, point->successor[1],
                                             handoff_id));
        ++replacements;
      } else if (cmd->token_lens[0] == 5 &&
                 !memcmp(cmd->tokens[0], "later", 5)) {
        CHECK(shell_flow_reachable(&index, v) == cases[t].later_reachable);
        ++later_count;
      }
    }
    CHECK(replacements == 1 && later_count == 1);
  }
}

/* Enumerate the concrete Boolean outputs independently. This tests the
 * product abstraction, not source admission or numeric status propagation. */
static void pipeline_status_product(void) {
  unsigned patterns = 3;
  for (unsigned count = 2; count <= 7; ++count) {
    patterns *= 3;
    for (unsigned sample = 0; sample < patterns; ++sample) {
      unsigned code = sample;
      uint8_t choices[7], all = SHELL_STATUS_SUCCESS;
      for (unsigned i = 0; i < count; ++i) {
        choices[i] = (uint8_t)(1u + code % 3u);
        code /= 3u;
        all = shell_status_pipeline_append(all, choices[i]);
      }
      uint8_t expected[4][2] = {{0}};
      for (unsigned vector = 0; vector < (1u << count); ++vector) {
        bool compatible = true;
        for (unsigned i = 0; i < count; ++i)
          compatible &= (choices[i] & (1u << ((vector >> i) & 1u))) != 0;
        if (!compatible)
          continue;
        for (unsigned mode = 1; mode <= 3; ++mode)
          for (unsigned inverted = 0; inverted <= 1; ++inverted) {
            if (mode & 1u)
              expected[mode][inverted] |=
                  1u << (((vector >> (count - 1u)) & 1u) ^ inverted);
            if (mode & 2u)
              expected[mode][inverted] |= 1u << ((vector != 0) ^ inverted);
          }
      }
      for (unsigned mode = 1; mode <= 3; ++mode)
        for (unsigned inverted = 0; inverted <= 1; ++inverted)
          CHECK(shell_status_pipeline_complete(
                    choices[count - 1u], all, (shell_pipefail_t)mode,
                    inverted) == expected[mode][inverted]);
    }
  }
  CHECK(shell_status_pipeline_append(SHELL_STATUS_SUCCESS, 0) == 0);
  CHECK(shell_status_pipeline_append(0, SHELL_STATUS_EITHER) == 0);
  CHECK(shell_status_pipeline_complete(SHELL_STATUS_SUCCESS, 0,
                                       SHELL_PIPEFAIL_OFF, true) == 0);
}

static void status_only_pipelines(void) {
  static const struct {
    const char *source;
    uint8_t expected_tail;
    bool invokes;
  } cases[] = {
      {"[[ yes == yes ]] | [[ yes == no ]] && proceed",
       SHELL_DEP_PIPE_STATUS_FAILURE, false},
      {"[[ yes == no ]] | [[ yes == yes ]] && proceed",
       SHELL_DEP_PIPE_STATUS_SUCCESS, true},
      {"! [[ yes == yes ]] | [[ yes == no ]] && proceed",
       SHELL_DEP_PIPE_STATUS_SUCCESS, true},
      {"! [[ yes == yes ]] | [[ yes == yes ]] && proceed",
       SHELL_DEP_PIPE_STATUS_FAILURE, false},
      {"(( 1 )) | (( 0 )) || proceed", SHELL_DEP_PIPE_STATUS_FAILURE, true},
      {"(( 0 )) | (( 1 )) || proceed", SHELL_DEP_PIPE_STATUS_SUCCESS, false},
      {"[[ yes == yes ]] | [[ no == yes ]] | [[ yes == yes ]] && proceed",
       SHELL_DEP_PIPE_STATUS_SUCCESS, true},
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    unsigned heads = 0, tails = 0;
    for (uint32_t i = 0; i < dep.node_count; ++i) {
      if (dep.nodes[i].type != SHELL_NODE_CMD)
        continue;
      uint8_t status = dep.nodes[i].cmd.status_pipeline;
      heads += status == SHELL_DEP_PIPE_STATUS_HEAD;
      if (status >= SHELL_DEP_PIPE_STATUS_SUCCESS) {
        ++tails;
        CHECK(status == cases[t].expected_tail);
      }
    }
    CHECK(heads == 1 && tails == 1);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_t phases;
    shell_flow_command_index_build(&graph, &reached, &phases);
    CHECK(phases.invocation_count == cases[t].invokes);
    CHECK(phases.success_count == cases[t].invokes);
    unsigned pipelines = 0;
    for (uint16_t i = 0; i < graph.point_count; ++i) {
      if (graph.points[i].kind == SHELL_FLOW_PIPELINE_STATUS) {
        ++pipelines;
        CHECK(dep.nodes[graph.points[i].owner].cmd.status_pipeline ==
              SHELL_DEP_PIPE_STATUS_HEAD);
        CHECK(graph.points[i].returning_status ==
              cases[t].expected_tail - SHELL_DEP_PIPE_STATUS_MIDDLE);
      }
    }
    CHECK(pipelines == 1);
  }
}

static void pipeline_status_keeps_effects_and_unknown_routes(void) {
  static shell_dep_graph_t dep;
  const char source[] = "[[ -v feature ]] |& [[ -f config ]] && proceed";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  bool stat_edge = false, environment_edge = false, byte_pipe = false;
  for (uint32_t i = 0; i < dep.edge_count; ++i) {
    stat_edge |= dep.edges[i].type == SHELL_EDGE_FILE_TEST;
    environment_edge |= dep.edges[i].type == SHELL_EDGE_ENV;
    byte_pipe |= dep.edges[i].type == SHELL_EDGE_PIPE;
  }
  CHECK(stat_edge && environment_edge && !byte_pipe);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 1);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  /* The target is reachable without an earlier successful invocation. */
  shell_flow_point_set_t cut = {0}, root = {0}, without;
  shell_flow_point_insert(&root, SHELL_FLOW_ENTRY_ID);
  shell_flow_point_insert(&cut, phases.success[0]);
  shell_flow_forward_cut_index(&graph, &root, &cut, &without);
  CHECK(shell_flow_point_contains(&without, phases.invocation[0]));
}

/* Budget loss may preserve diagnostic nodes, but must never promote a
 * pending source summary or make the partial graph executable by the CFG. */
static void bounded_pipeline_publication(void) {
  const struct {
    const char *source;
    unsigned certified;
  } cases[] = {
      {"[[ a == a ]] | worker 8<<<first 8<input 0<&8", 1},
      {"[[ a == a ]] | true 8<input 8<<<last; "
       "[[ a == a ]] | worker 8<<<first 8<input 0<&8",
       2},
      {"{ true; :; } | true", 0},
      {"[[ a == a ]] | true", 1},
      {"worker | [[ a == a ]]", 1},
      {"[[ a == a ]] | worker | (( 1 ))", 1},
      {"! [[ a == a ]] | true <fixture", 1},
      {"[[ a == a ]] | false", 1},
      {"[[ a == a ]] <fixture | (( 1 ))", 1},
      {"[[ a == a ]] | (( 0 ))", 1},
      {"true; [[ a == a ]] | worker", 1},
      {"[[ a == a ]] | true; [[ a == a ]] | worker", 2},
      {"{ [[ a == a ]] | worker; }; inspect", 1},
      {"if [[ a == a ]] | true; then inspect; fi", 1},
      {"case build in build) [[ a == a ]] | worker;; esac", 1},
      {"[[ a == a ]] | worker <<<literal", 1},
      {"[[ a == a ]] | true <<'EOF'\nliteral\nEOF\n", 1},
      {"[[ a == a ]] | worker <<<\"$input\"", 0},
      {"command true | [[ a == a ]]", 1},
      {"[[ a == a ]] | builtin false <fixture", 1},
      {"[[ a == a ]] | builtin true 8<<<first 8<input 0<&8", 1},
      {"[[ a == a ]] | command -- true <<'EOF'\ntext\nEOF\n", 1},
      {"command -v true | [[ a == a ]]", 0},
      {"inspect \"$( [[ a == a ]] | worker )\"; [[ a == a ]] | true", 1},
      {"{ echo one; echo two; } 2>&1 | cat <input", 0},
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    size_t length = strlen(source);
    CHECK(shellsplit_test_dep_graph_parse(source, length, "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    uint32_t nodes = graph.node_count, edges = graph.edge_count;
    const uint32_t node_budgets[] = {0, 1, 5, nodes / 2u, nodes - 1u, nodes};
    const uint32_t edge_budgets[] = {0, 1, 2, 3, edges / 2u, edges - 1u, edges};
    shell_parse_result_t fast;
    CHECK(shell_parse_fast(source, length, NULL, &fast) == SHELL_OK);
    bool saw_complete = false, saw_truncated = false,
         saw_complete_prefix = false;
    for (size_t i = 0; i < sizeof node_budgets / sizeof *node_budgets; ++i)
      for (size_t j = 0; j < sizeof edge_budgets / sizeof *edge_budgets; ++j) {
        shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
        limits.max_nodes = node_budgets[i];
        limits.max_edges = edge_budgets[j];
        shell_dep_error_t status = shellsplit_test_dep_graph_parse_with_fast(
            source, length, "/project", &limits, &fast, &graph);
        CHECK(status == SHELL_DEP_OK || status == SHELL_DEP_ETRUNC);
        CHECK(graph.node_count <= limits.max_nodes &&
              graph.edge_count <= limits.max_edges);
        shell_dep_graph_validation_t validation =
            shell_dep_graph_validate(&graph);
        if (!validation.valid) {
          fprintf(stderr, "capacity status on %s at %u/%u: %s\n", source,
                  limits.max_nodes, limits.max_edges, validation.errors[0].msg);
          CHECK(false);
        }
        unsigned heads = 0, tails = 0;
        for (uint32_t k = 0; k < graph.node_count; ++k) {
          const shell_dep_node_t *node = &graph.nodes[k];
          if (node->type != SHELL_NODE_CMD)
            continue;
          uint8_t mark = node->cmd.status_pipeline;
          heads += mark == SHELL_DEP_PIPE_STATUS_HEAD;
          tails += mark >= SHELL_DEP_PIPE_STATUS_SUCCESS;
          if (mark == SHELL_DEP_PIPE_STATUS_UNSUPPORTED)
            CHECK(node->cmd.status_builtin_return == SHELL_DEP_RETURN_UNPROVED);
        }
        CHECK(heads == tails);
        if (status == SHELL_DEP_ETRUNC) {
          saw_truncated = true;
          saw_complete_prefix |= heads == 1;
          shell_flow_graph_t flow;
          CHECK(!shell_flow_graph_build(&graph, &flow) && !flow.point_count);
        } else {
          saw_complete = true;
          CHECK(heads == cases[t].certified);
        }
      }
    CHECK(saw_complete && saw_truncated);
    if (cases[t].certified == 2)
      CHECK(saw_complete_prefix);
  }
}

static void uncertified_pipelines_are_not_ordinary_steps(void) {
  static const char *const source[] = {
      "[[ a == a ]] | 0<<<first 0<<<last",
      "[[ a == a ]] | true 8<<<\"$dynamic\" 8<<<last",
      "[[ a == a ]] | true 8<input 8<<<literal 9>&8",
      "[[ a == a ]] <\"$input\" | [[ b == b ]] && proceed",
      "time [[ a == a ]] | [[ b == b ]] && proceed",
      "[[ a == a ]] | [[ b == b ]] & proceed",
      "{ [[ a == a ]] ; } | [[ b == b ]] && proceed",
      "[[ a == a ]] | exit 0",
      "umask \"$mask\" | [[ a == a ]]",
      "true <\"$input\" | [[ a == a ]]",
      "[[ a == a ]] | false 1>&2",
      "[[ a == a ]] | true <<<\"$payload\"",
      "true <fixture | false | [[ a == a ]]",
      "[[ a == a ]] <fixture | true <another",
      "[[ a == a ]] <fixture | true",
      "worker | [[ a == a ]] <fixture",
      "[[ a == a ]] <fixture | (( 1 )) <another",
      "[[ a == a ]] 1>&2 | [[ b == b ]]",
      "[[ a == a ]] | (( 1 )) <<<\"$payload\"",
      "[[ a == a ]] | >\"$DEST\"",
      "[[ a == a ]] | 10>receipt",
      "[[ a == a ]] | <<<literal",
      "[[ a == a ]] | MODE=set >receipt",
      ">one | >two | [[ a == a ]]",
      "[[ a == a ]] <fixture | >receipt",
      "true | >receipt",
      ">receipt | worker",
      "NAME=value true | [[ a == a ]]",
      "true \"$operand\" | [[ a == a ]]",
      "[[ a == a ]] | true $(printf text)",
      "true a* | [[ a == a ]]",
      "[[ a == a ]] | false {one,two}",
      "[[ a == a ]] | : ~",
      "[[ a == a ]] | command -V true",
      "NAME=value true row | [[ a == a ]]",
      "[[ a == a ]] | true row <$input",
      "[[ a == a ]] | true row 2>&1",
      "[[ a == a ]] <fixture | true row",
      "false row | true row",
      "[[ a == a ]] | true row | worker",
      "command -v true | [[ a == a ]]",
      "MODE=skip command -- true <<<data | [[ a == a ]]",
      "time builtin true <<<data | [[ a == a ]]",
      "[[ a == a ]] <fixture | command true <<<data",
      "command true <<<left | [[ a == a ]] | builtin false <<<right",
      "[[ a == a ]] | builtin umask 077 <<<\"$data\"",
      "[[ a == a ]] | builtin true 10<<<data",
      "[[ a == a ]] | command true 8<<<\"$WORD\" 8<<<known 0<&8",
      "[[ a == a ]] | command true 8<\"$PATHNAME\" 8<<<known 0<&8",
      "[[ a == a ]] | builtin true <<<\"$WORD\"",
      "[[ a == a ]] | command true <<EOF\n$WORD\nEOF\n",
      "MODE=skip command true | [[ a == a ]]",
      "time command -- true | [[ a == a ]]",
      "command -- true | [[ a == a ]] & proceed",
      "[[ a == a ]] | builtin true <\"$input\"",
      "command true | [[ a == a ]] | builtin false",
      "[[ a == a ]] <fixture | command true",
      "command true >first | [[ a == a ]] | command false",
      "command -- true \"$operand\" | [[ a == a ]]",
      "[[ a == a ]] | builtin false a*",
      "[[ a == a ]] | command -p true {one,two}",
      "time true | [[ a == a ]]",
      "true | [[ a == a ]] & proceed",
      "true | false | [[ a == a ]]",
      "[[ a == a ]] | true | [[ b == b ]] | false",
      "command -v worker | [[ a == a ]]",
      "[[ a == a ]] | command -V worker",
      "[[ a == a ]] | command printf \"$format\"",
      "command -- worker \"$operand\" | [[ a == a ]]",
      "[[ a == a ]] | command \"$target\"",
      "[[ a == a ]] | command worker a*",
      "KEY=override command worker | [[ a == a ]]",
      "time command worker | [[ a == a ]]",
      "command worker | [[ a == a ]] & proceed",
      "[[ a == a ]] <fixture | command worker",
      "command worker | [[ a == a ]] | command reader",
      "command worker | [[ a == a ]] | builtin true",
      "[[ a == a ]] | command worker 10<<<data",
      "[[ a == a ]] | command worker <<<\"$payload\"",
      "[[ a == a ]] | command worker <<EOF\n$payload\nEOF\n",
      "worker | reader",
      "worker | [[ a == a ]] | reader",
      "true | [[ a == a ]] | worker",
      "worker | [[ a == a ]] | false",
      "worker $operand | [[ a == a ]]",
      "worker a* | [[ a == a ]]",
      "worker {one,two} | [[ a == a ]]",
      "[[ a == a ]] | worker \"$operand\"",
      "KEY=override worker | [[ a == a ]]",
      "KEY=override worker row <fixture | [[ a == a ]]",
      "worker row >receipt | [[ a == a ]] | other",
      "[[ a == a ]] | worker <$input",
      "worker 1>&2 | [[ a == a ]]",
      "[[ a == a ]] | &>\"$DEST\"",
      "[[ a == a ]] | &>>a*",
      "worker 10<input | [[ a == a ]]",
      "worker 10<>input | [[ a == a ]]",
      "[[ a == a ]] | true <>\"$DEST\"",
      "[[ a == a ]] | true <>a*",
      "[[ a == a ]] <>input | worker",
      "[[ a == a ]] <>input | 1<>other",
      "(( 1 )) | <input",
      "[[ a == a ]] | <>input",
      "0<>input | (( 1 ))",
      "0>receipt | (( 1 ))",
      "[[ a == a ]] | 0>>receipt",
      "[[ a == a ]] | true 1<\"$PATHNAME\"",
      "[[ a == a ]] | true 0>receipt 2>&1",
      "[[ a == a ]] 1<fixture | 2<other",
      "[[ a == a ]] | true >&2",
      "[[ a == a ]] | true 2>&1 >receipt",
      "[[ a == a ]] | true 0<&2 2<input",
      "[[ a == a ]] | true 2<input 2>receipt 0<&2",
      "[[ a == a ]] | 2<input 0<&2",
      "[[ a == a ]] | true 1>&- >receipt",
      "[[ a == a ]] | true >receipt 1>&- 1>&-",
      "[[ a == a ]] | true >receipt 2>&-",
      "[[ a == a ]] | true 2>&1- >receipt",
      "[[ a == a ]] | true >receipt 1>&1-",
      "[[ a == a ]] | true >receipt 1<fixture 2>&1-",
      "[[ a == a ]] | 9<input 0<&9-",
      "9<input 0<&9 | [[ a == a ]]",
      "[[ a == a ]] | 2<input 0<&2-",
      "[[ a == a ]] | <fixture 0<&-",
      "[[ a == a ]] | true >receipt 1<fixture 2>&1",
      "[[ a == a ]] &>first | &>>second",
      "[[ a == a ]] | worker <<<\"$payload\"",
      "time worker | [[ a == a ]]",
      "worker | [[ a == a ]] & proceed",
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof source / sizeof *source; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(source[t], strlen(source[t]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(!shell_flow_graph_build(&dep, &graph) && !graph.point_count);
  }
  const char legacy[] = "[[ a == a ]] | true >&receipt";
  CHECK(shellsplit_test_dep_graph_parse(legacy, sizeof legacy - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t legacy_flow;
  CHECK(shell_flow_graph_build(&dep, &legacy_flow));
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&legacy_flow, SHELL_FLOW_ENTRY_ID, &reached);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  const char empty[] = "[[ a == a ]] | &>''";
  CHECK(shellsplit_test_dep_graph_parse(empty, sizeof empty - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_EUNMODELED);
  const char unavailable[] = "[[ a == a ]] | true >receipt 2>&3";
  const char dynamic_copy[] = "[[ a == a ]] | true >receipt 2>&\"$FD\"";
  CHECK(shellsplit_test_dep_graph_parse(unavailable, sizeof unavailable - 1u,
                                        "/project", NULL,
                                        &dep) == SHELL_DEP_EUNMODELED);
  CHECK(shellsplit_test_dep_graph_parse(dynamic_copy, sizeof dynamic_copy - 1u,
                                        "/project", NULL,
                                        &dep) != SHELL_DEP_OK);
  const char closed_source[] = "[[ a == a ]] | true 2<input 2<&- 0<&2";
  CHECK(shellsplit_test_dep_graph_parse(closed_source,
                                        sizeof closed_source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_EUNMODELED);
  const char setter[] = "set -o pipefail; [[ a == a ]] | [[ b == b ]]";
  CHECK(shellsplit_test_dep_graph_parse(setter, sizeof setter - 1u, "/project",
                                        NULL, &dep) != SHELL_DEP_OK);
  const char delayed_setter[] = "set -ooQ braceexpand pipefail; false | true";
  CHECK(shellsplit_test_dep_graph_parse(delayed_setter,
                                        sizeof delayed_setter - 1u, "/project",
                                        NULL, &dep) != SHELL_DEP_OK);
}

static void status_pipelines_in_compounds(void) {
  static const char *const source[] = {
      "if [[ a == a ]] | [[ b != b ]]; then skipped; else reached; fi",
      "if >receipt | [[ b != b ]]; then skipped; else reached; fi",
      "case a in a) [[ a == a ]] <fixture | [[ b != b ]] && skipped || "
      "reached;; esac",
      "if false | [[ a == a ]] | [[ b != b ]]; then skipped; else reached; fi",
      "case a in a) true | [[ b != b ]] && skipped || reached;; esac",
      "if [[ a != a ]] | [[ b != b ]]; then skipped; "
      "elif [[ a != a ]] | [[ b == b ]]; then reached; fi",
      "{ [[ a == a ]] | [[ b != b ]] && skipped || reached; }",
      "case a in a) [[ a == a ]] | [[ b != b ]] && skipped || reached;; esac",
      "case a in a) [[ a != a ]] | [[ b == b ]];& b) reached;; "
      "*) skipped;; esac",
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof source / sizeof *source; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(source[t], strlen(source[t]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t graph;
    if (!shell_flow_graph_build(&dep, &graph)) {
      fprintf(stderr, "missing compound pipeline graph: %s\n", source[t]);
      CHECK(false);
    }
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_t phases;
    shell_flow_command_index_build(&graph, &reached, &phases);
    bool mixed = t == 3 || t == 4;
    CHECK(phases.invocation_count == (mixed ? 2 : 1));
    const shell_dep_cmd_t *cmd =
        &dep.nodes[graph.points[phases.invocation[mixed ? 1 : 0]].owner].cmd;
    CHECK(cmd->token_lens[0] == 7 && !memcmp(cmd->tokens[0], "reached", 7));
  }
}

static void expect_builtin_pipeline(const char *source, bool raw_success,
                                    uint8_t expected) {
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t graph;
  if (!shell_flow_graph_build(&dep, &graph)) {
    fprintf(stderr, "missing mixed pipeline CFG: %s\n", source);
    CHECK(false);
  }
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 1 && phases.success_count == raw_success);
  uint16_t invocation = phases.invocation[0];
  const shell_flow_point_t *point = &graph.points[invocation];
  CHECK(point->successor_count == 1);
  const shell_flow_point_t *raw = &graph.points[point->successor[0]];
  CHECK(raw->owner == point->owner &&
        raw->kind == (raw_success ? SHELL_FLOW_RETURN_SUCCESS
                                  : SHELL_FLOW_RETURN_FAILURE));
  CHECK(dep.nodes[point->owner].cmd.status_builtin_return ==
        (raw_success ? SHELL_DEP_RETURN_SUCCESS : SHELL_DEP_RETURN_FAILURE));
  CHECK(raw->successor_count == 1);
  const shell_flow_point_t *whole = &graph.points[raw->successor[0]];
  /* Two member points plus one barrier; no pairwise scheduling graph. */
  CHECK(graph.point_count == 6u);
  shell_flow_dominators_t dominators;
  shell_flow_dominators_build(&graph, SHELL_FLOW_ENTRY_ID, &dominators);
  CHECK(shell_flow_dominates(&dominators, invocation, raw->successor[0]));
  CHECK(shell_flow_dominates(&dominators, point->successor[0],
                             raw->successor[0]));
  CHECK(whole->kind == SHELL_FLOW_PIPELINE_STATUS &&
        dep.nodes[whole->owner].cmd.status_pipeline ==
            SHELL_DEP_PIPE_STATUS_HEAD);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
        !!(expected & SHELL_STATUS_SUCCESS));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
        !!(expected & SHELL_STATUS_FAILURE));
}

static void fixed_return_through_source_resume(void) {
  /* Parsing the substitution suspends the outer command. Its certificate
   * must not take the child's unknown result or the next builtin's false. */
  static const char source[] =
      "command -- true signed \"$(worker)\"; builtin false; inspect";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  const uint8_t expected[] = {
      SHELL_DEP_RETURN_SUCCESS, SHELL_DEP_RETURN_UNPROVED,
      SHELL_DEP_RETURN_FAILURE, SHELL_DEP_RETURN_UNPROVED};
  unsigned at = 0;
  bool substitution = false;
  for (uint32_t j = 0; j < graph.node_count; ++j) {
    if (graph.nodes[j].type != SHELL_NODE_CMD)
      continue;
    CHECK(at < sizeof expected);
    CHECK(graph.nodes[j].cmd.status_builtin_return == expected[at++]);
  }
  for (uint32_t j = 0; j < graph.edge_count; ++j)
    substitution |= graph.edges[j].type == SHELL_EDGE_SUBST;
  CHECK(at == sizeof expected && substitution);
}

static void mixed_builtin_pipelines(void) {
  expect_builtin_pipeline("command -p false |& [[ -f config ]]", false,
                          SHELL_STATUS_EITHER);
  expect_builtin_pipeline("builtin : ignored | (( 0 ))", true,
                          SHELL_STATUS_FAILURE);
  expect_builtin_pipeline(
      "[[ a == a ]] | command -- true 'a *' \"\" \\$literal", true,
      SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline(
      "[[ a == a ]] | builtin command -p command -- false | [[ z == z ]]",
      false, SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("! [[ a == a ]] | builtin false", false,
                          SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("[[ a != a ]] | command -p true", true,
                          SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("builtin false | [[ a == a ]]", false,
                          SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("command -- true | [[ a != a ]]", true,
                          SHELL_STATUS_FAILURE);
  static const char source[] = "true | [[ a == a ]]";
  static shell_dep_graph_t dep;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_tokens_per_cmd = 0;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_ETRUNC);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(dep.nodes[0].cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_UNSUPPORTED);
  CHECK(dep.nodes[0].cmd.status_builtin_return == SHELL_DEP_RETURN_UNPROVED);

  expect_builtin_pipeline("true operand | [[ a == a ]]", true,
                          SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("false | [[ a == a ]]", false, SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("[[ a != a ]] | true", true, SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("[[ a == a ]] | true | [[ z != z ]]", true,
                          SHELL_STATUS_FAILURE);
  expect_builtin_pipeline("[[ a == a ]] | false | [[ z == z ]]", false,
                          SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("! false | [[ a == a ]]", false,
                          SHELL_STATUS_FAILURE);
  expect_builtin_pipeline("! [[ a == a ]] | false", false,
                          SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("! true | [[ a != a ]]", true, SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("true | [[ -f config ]]", true, SHELL_STATUS_EITHER);
  expect_builtin_pipeline("false | [[ -v FLAG ]]", false, SHELL_STATUS_EITHER);
  expect_builtin_pipeline("(( 0 )) | :", true, SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline(": | (( 0 ))", true, SHELL_STATUS_FAILURE);
  expect_builtin_pipeline("false | (( 2 + 3 ))", false, SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("false |& [[ a == a ]]", false, SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("[[ a == a ]] |& true", true, SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("false --help | [[ a == a ]]", false,
                          SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("[[ a != a ]] | true 'two words' \"\"", true,
                          SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("! [[ a == a ]] | false 'x*?[]' \\$literal", false,
                          SHELL_STATUS_SUCCESS);
  expect_builtin_pipeline("[[ a == a ]] | : '' | (( 0 ))", true,
                          SHELL_STATUS_FAILURE);
  expect_builtin_pipeline("false note |& (( 1 ))", false, SHELL_STATUS_SUCCESS);
}

static void expect_fixed_pipeline_setup(const char *source, bool raw_success,
                                        uint8_t on_open, uint8_t on_failure) {
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t graph;
  if (!shell_flow_graph_build(&dep, &graph)) {
    fprintf(stderr, "missing fixed pipeline setup CFG: %s\n", source);
    CHECK(false);
  }
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 1 && phases.setup_count == 1 &&
        phases.success_count == raw_success);
  uint16_t setup = phases.setup[0], invocation = phases.invocation[0];
  const shell_flow_point_t *open = &graph.points[setup];
  const shell_flow_point_t *invoke = &graph.points[invocation];
  CHECK(open->owner == invoke->owner && open->successor_count == 2 &&
        open->successor[0] == invocation && invoke->successor_count == 1);
  uint16_t raw = invoke->successor[0], failed_setup = open->successor[1];
  CHECK(graph.points[raw].owner == invoke->owner &&
        graph.points[raw].kind == (raw_success ? SHELL_FLOW_RETURN_SUCCESS
                                               : SHELL_FLOW_RETURN_FAILURE));
  CHECK(dep.nodes[invoke->owner].cmd.status_file_redirections);
  CHECK(graph.points[failed_setup].kind == SHELL_FLOW_PIPELINE_STATUS);
  CHECK(graph.points[failed_setup].returning_status == on_failure);
  CHECK(graph.points[graph.points[raw].successor[0]].returning_status ==
        on_open);
  CHECK(!open->returning_status && !invoke->returning_status &&
        !graph.points[raw].returning_status);
  CHECK(graph.point_count == 8u);
  CHECK(graph.points[raw].successor[0] != failed_setup);
  shell_flow_forward_index(&graph, failed_setup, &reached);
  CHECK(!shell_flow_point_contains(&reached, invocation) &&
        !shell_flow_point_contains(&reached, raw));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
        !!(on_failure & SHELL_STATUS_SUCCESS));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
        !!(on_failure & SHELL_STATUS_FAILURE));
  shell_flow_forward_index(&graph, raw, &reached);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
        !!(on_open & SHELL_STATUS_SUCCESS));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
        !!(on_open & SHELL_STATUS_FAILURE));
}

static void fixed_pipeline_file_setup(void) {
  expect_fixed_pipeline_setup(
      "[[ a == a ]] | command -- true <<<literal &>receipt", true,
      SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | command -- true <<'EOF'\nEOF\n",
                              true, SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | builtin command -- true "
                              "<<-'EOF'\n\t$UNSET $(printf literal)\n\tEOF\n",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(
      "[[ a == a ]] | builtin true 8<<<auxiliary 1<&8- 0<&1-", true,
      SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(
      "! [[ a == a ]] | command -p true 8<<<first 8<input 0<&8", true,
      SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup(
      "[[ a == a ]] | command -p true 8<input 8<<<later 0<&8", true,
      SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(
      "[[ a == a ]] | builtin true 8<<<first 0<&8- 8<<<last", true,
      SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(
      "[[ a == a ]] | command -p false <<<data | (( 1 ))", false,
      SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup(
      "! [[ a == a ]] | builtin command -p true <<<data", true,
      SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("command -- true <<<data | [[ a == a ]]", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | builtin true <<<literal", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(
      "[[ a == a ]] | builtin true <<'EOF'\nliteral\nEOF\n", true,
      SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | command -p true 8<input 0<&8-",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | builtin true >>receipt 2>&1",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("command -- true <fixture | (( 1 ))", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup(
      "! [[ a == a ]] | builtin command -p true 2<fixture", true,
      SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | command -- true note <fixture",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true 8<<<one 0<&8- 8<<<two", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true 8<<<one 0<&8- 9<<<two", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true 8<<<aux 0<&8-", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true 9<<<aux 0<&9 9<&-", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | true 9<<<aux <<<data", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true <<<data 9<<<aux", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | true >receipt <<<literal", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true <<<literal >receipt", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | true <<'EOF'\ntext\nEOF\n", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true <<'EOF'\nEOF\n", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("true <<<input | [[ a == a ]]", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("false <<<input | [[ a != a ]]", false,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true <<<literal", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true <<<''", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | true <fixture operand", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true <fixture", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true <fixture", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | false <fixture", false,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | false <fixture", false,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("true <fixture | [[ a == a ]]", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("false <fixture | [[ a == a ]]", false,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("true <fixture | [[ a != a ]]", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("true <fixture | [[ -f config ]]", true,
                              SHELL_STATUS_EITHER, SHELL_STATUS_EITHER);
  expect_fixed_pipeline_setup("[[ a == a ]] | true <fixture | [[ z != z ]]",
                              true, SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("(( 1 )) | : >receipt", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true <fixture 2>>trace", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true <fixture row", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | false --note <fixture", false,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("true 'data value' <fixture | [[ -f config ]]",
                              true, SHELL_STATUS_EITHER, SHELL_STATUS_EITHER);
  expect_fixed_pipeline_setup("(( 1 )) | : note <fixture >receipt 2>>trace",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true row &>receipt", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | false row &>>receipt", false,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup(": note &>receipt | (( 0 ))", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true row <>receipt", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | false row 2<>receipt", false,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup(": note 1<>receipt | (( 0 ))", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true row 0>receipt", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | false row 1<fixture", false,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup(": note 0>>receipt | (( 0 ))", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! (( 1 )) | true row 2<fixture", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | true >receipt 2>&1", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true row >>receipt 2>&1", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | false row 2>receipt 1>&2", false,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(": note >receipt 2>&1 >elsewhere | (( 0 ))", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true &>receipt 2>&1", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true >receipt 2>&1 1>&2", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true 2<fixture 0<&2", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true row 2<fixture 0<&2", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | false row 1<fixture 0<&1", false,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(": note 2<fixture 0<&2 2<other | (( 0 ))", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true row 2<fixture 1<&2 0<&1",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true row 2<>fixture 1<&2 2>&1",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true 2<fixture 0<& 2", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true >receipt 1>&-", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true row >>receipt 1>&-", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | false row 2>receipt 2>&-", false,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(": note >receipt 2>&1 1>&- | (( 0 ))", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(
      "[[ a == a ]] | true row 2<fixture 2<&- 2<other 0<&2", true,
      SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(
      "[[ a == a ]] | true row 2<fixture 1<&2 2<&- 0<&1", true,
      SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true >receipt 1>& -", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true 2<fixture 0<&2-", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | true row >>receipt 2>&1-", true,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("[[ a == a ]] | false row 2>receipt 1>&2-", false,
                              SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup(
      "[[ a == a ]] | true row 2<fixture 1<&2- 2<other 0<&2", true,
      SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true row 2<fixture 1<&2- 0<&1-",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true row 2<>fixture 1<&2- 2>&1",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true 2<fixture 0<& 2-", true,
                              SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("[[ a == a ]] | true 8<<<literal 8<input 0<&8",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE);
  expect_fixed_pipeline_setup("! [[ a == a ]] | false 8<input 8<<<literal 0<&8",
                              false, SHELL_STATUS_SUCCESS,
                              SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("true 8<<<literal 8<input 0<&8 | [[ a == a ]]",
                              true, SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS);
  expect_fixed_pipeline_setup("! false 8<input 8<<<literal 0<&8 | [[ a == a ]]",
                              false, SHELL_STATUS_FAILURE,
                              SHELL_STATUS_FAILURE);
}

static void expect_passive_pipeline_setup(const char *source,
                                          shell_command_kind_t owner_kind,
                                          bool owner_is_head,
                                          uint8_t expected) {
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t graph;
  if (!shell_flow_graph_build(&dep, &graph)) {
    fprintf(stderr, "missing passive pipeline setup CFG: %s\n", source);
    CHECK(false);
  }
  /* Entry, two possible exits, setup and its two completion ports. */
  CHECK(graph.point_count == 6u);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 0 && phases.success_count == 0 &&
        phases.setup_count == 1);
  uint16_t setup = phases.setup[0];
  const shell_flow_point_t *point = &graph.points[setup];
  CHECK(point->kind == SHELL_FLOW_FILE_SETUP);
  CHECK(point->successor_count == 2);
  const shell_dep_cmd_t *owner = &dep.nodes[point->owner].cmd;
  CHECK(owner->kind == owner_kind && owner->status_file_redirections);
  if (owner_kind == SHELL_COMMAND_SIMPLE)
    CHECK(owner->status_redirect_only && !owner->token_count &&
          !owner->effective_command_known);
  const shell_flow_point_t *aggregate = &graph.points[point->successor[0]];
  CHECK(aggregate->kind == SHELL_FLOW_PIPELINE_STATUS &&
        dep.nodes[aggregate->owner].cmd.status_pipeline ==
            SHELL_DEP_PIPE_STATUS_HEAD &&
        (aggregate->owner == point->owner) == owner_is_head);
  const shell_flow_point_t *failed = &graph.points[point->successor[1]];
  CHECK(failed->kind == SHELL_FLOW_PIPELINE_STATUS &&
        failed->owner == aggregate->owner && failed != aggregate);
  CHECK(failed->returning_status ==
        (owner->status_pipeline >= SHELL_DEP_PIPE_STATUS_SUCCESS
             ? (owner->pipeline_negated ? SHELL_STATUS_SUCCESS
                                        : SHELL_STATUS_FAILURE)
             : aggregate->returning_status));
  uint8_t union_status = aggregate->returning_status | failed->returning_status;
  CHECK(union_status == expected && !point->returning_status);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
        !!(expected & SHELL_STATUS_SUCCESS));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
        !!(expected & SHELL_STATUS_FAILURE));
}

static void passive_tail_setup_status_routes(void) {
  const char *sources[] = {
      "[[ a == a ]] | [[ b == b ]] <input",
      "! [[ a == a ]] | (( 1 )) <input",
      "[[ a == a ]] | >receipt",
      "! [[ a == a ]] | [[ -e probe ]] <input",
  };
  const uint8_t normal[] = {SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE,
                            SHELL_STATUS_SUCCESS, SHELL_STATUS_EITHER};
  const uint8_t failed[] = {SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS,
                            SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS};
  static shell_dep_graph_t dep;
  for (size_t j = 0; j < sizeof sources / sizeof sources[0]; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(sources[j], strlen(sources[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    const shell_flow_point_t *setup =
        &graph.points[graph.points[SHELL_FLOW_ENTRY_ID].successor[0]];
    CHECK(setup->kind == SHELL_FLOW_FILE_SETUP && setup->successor_count == 2);
    const shell_flow_point_t *body = &graph.points[setup->successor[0]];
    const shell_flow_point_t *failure = &graph.points[setup->successor[1]];
    CHECK(body->returning_status == normal[j]);
    CHECK(body->owner != setup->owner);
    CHECK(shell_flow_setup_completion_point(
              &graph, graph.points[SHELL_FLOW_ENTRY_ID].successor[0]) ==
          setup->successor[0]);
    CHECK(failure->returning_status == failed[j]);
    CHECK(failure->successor_count == 1);
    CHECK(failure->successor[0] == (failed[j] == SHELL_STATUS_SUCCESS
                                        ? SHELL_FLOW_EXIT_SUCCESS_ID
                                        : SHELL_FLOW_EXIT_FAILURE_ID));
  }
}

static void passive_pipeline_file_setup(void) {
  expect_passive_pipeline_setup(
      "! [[ a == a ]] | (( 1 )) 8<<<one 0<&8- 8<<<two",
      SHELL_COMMAND_ARITHMETIC, false, SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("! [[ a == a ]] | (( 1 )) 8<<<one 0<&8 9<<<two",
                                SHELL_COMMAND_ARITHMETIC, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | (( 1 )) 8<<<aux 0<&8",
                                SHELL_COMMAND_ARITHMETIC, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | (( 1 )) 9<<<aux <<<data",
                                SHELL_COMMAND_ARITHMETIC, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | (( 1 )) 9<<<literal >receipt",
                                SHELL_COMMAND_ARITHMETIC, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | (( 1 )) <<<literal",
                                SHELL_COMMAND_ARITHMETIC, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] <<<literal | (( 1 ))",
                                SHELL_COMMAND_CONDITIONAL, true,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b == b ]] <fixture",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b != b ]] <fixture",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("! [[ a == a ]] | [[ b != b ]] <fixture",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("! [[ a == a ]] | [[ b == b ]] <fixture",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] <fixture | [[ b == b ]]",
                                SHELL_COMMAND_CONDITIONAL, true,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup(
      "[[ a == a ]] | [[ b == b ]] <fixture | (( 0 ))",
      SHELL_COMMAND_CONDITIONAL, false, SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("[[ a == a ]] | (( 1 )) <fixture",
                                SHELL_COMMAND_ARITHMETIC, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("(( 1 )) <fixture | [[ -f config ]]",
                                SHELL_COMMAND_ARITHMETIC, true,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b == b ]] 2>>trace",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup(
      "[[ a == a ]] <fixture >receipt 2>>trace | [[ b == b ]]",
      SHELL_COMMAND_CONDITIONAL, true, SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b != b ]] &>receipt",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("(( 1 )) &>>trace | [[ -f config ]]",
                                SHELL_COMMAND_ARITHMETIC, true,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("! (( 1 )) | [[ b != b ]] &>>trace",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b != b ]] <>receipt",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("(( 1 )) 2<>trace | [[ -f config ]]",
                                SHELL_COMMAND_ARITHMETIC, true,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("! (( 1 )) | [[ b != b ]] 1<>trace",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b == b ]] 0>>receipt",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("(( 1 )) 2<fixture | [[ -f config ]]",
                                SHELL_COMMAND_ARITHMETIC, true,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b != b ]] >receipt 2>&1",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("(( 1 )) >trace 2>&1 | [[ -f config ]]",
                                SHELL_COMMAND_ARITHMETIC, true,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b != b ]] 2<fixture 0<&2",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("(( 1 )) 1<fixture 2<&1 | [[ -f config ]]",
                                SHELL_COMMAND_ARITHMETIC, true,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b != b ]] >trace 1>&-",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("(( 1 )) 2<fixture 2<&- | [[ -f config ]]",
                                SHELL_COMMAND_ARITHMETIC, true,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | [[ b != b ]] 2<fixture 0<&2-",
                                SHELL_COMMAND_CONDITIONAL, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("(( 1 )) >trace 2>&1- | [[ -f config ]]",
                                SHELL_COMMAND_ARITHMETIC, true,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | (( 1 )) 8<<<first 8<input 0<&8",
                                SHELL_COMMAND_ARITHMETIC, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("(( 1 )) 8<input 8<<<first 0<&8 | [[ a != a ]]",
                                SHELL_COMMAND_ARITHMETIC, true,
                                SHELL_STATUS_FAILURE);
}

static void redirect_only_pipeline_opens(void) {
  expect_passive_pipeline_setup("[[ a == a ]] | >receipt", SHELL_COMMAND_SIMPLE,
                                false, SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup(">receipt | [[ a == a ]]", SHELL_COMMAND_SIMPLE,
                                true, SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup(">receipt | [[ a != a ]]", SHELL_COMMAND_SIMPLE,
                                true, SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("! [[ a == a ]] | >receipt",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("! >receipt | [[ a == a ]]",
                                SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("[[ a == a ]] | >receipt | [[ b != b ]]",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("[[ a == a ]] | 2>>trace", SHELL_COMMAND_SIMPLE,
                                false, SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | >receipt 2>>trace",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup(">>trace | (( 0 ))", SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup(">receipt | [[ -f config ]]",
                                SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | &>receipt",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("&>>'run log' | [[ a == a ]]",
                                SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("(( 1 )) | &>receipt | [[ a != a ]]",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("! (( 1 )) | &>>receipt", SHELL_COMMAND_SIMPLE,
                                false, SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | 1<>receipt",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("2<>'run journal' | (( 1 ))",
                                SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("(( 1 )) | 1<>receipt | [[ a != a ]]",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("! (( 1 )) | 2<>receipt", SHELL_COMMAND_SIMPLE,
                                false, SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("[[ a == a ]] | 1<fixture",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("2<'run journal' | (( 1 ))",
                                SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("(( 1 )) | 1<fixture | [[ a != a ]]",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_FAILURE);
  expect_passive_pipeline_setup("[[ a == a ]] | >receipt 2>&1",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("2>>'run log' 1>&2 | (( 1 ))",
                                SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("[[ a == a ]] | 1<fixture 2<&1",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("2<'config data' 1<&2 | (( 1 ))",
                                SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("[[ a == a ]] | >receipt 1>&-",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("2<'run journal' 2<&- | (( 1 ))",
                                SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_SUCCESS);
  expect_passive_pipeline_setup("[[ a == a ]] | >receipt 2>&1-",
                                SHELL_COMMAND_SIMPLE, false,
                                SHELL_STATUS_EITHER);
  expect_passive_pipeline_setup("2<'config data' 1<&2- | (( 1 ))",
                                SHELL_COMMAND_SIMPLE, true,
                                SHELL_STATUS_SUCCESS);
}

static void pipeline_copy_file_identity(void) {
  const char *const source[] = {
      "[[ a == a ]] | worker &>receipt",
      "[[ a == a ]] | worker >receipt 2>&1",
      "[[ a == a ]] | worker >receipt 2>receipt",
  };
  static shell_dep_graph_t dep;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  for (size_t t = 0; t < sizeof source / sizeof *source; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(source[t], strlen(source[t]),
                                          "/project", &limits,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    unsigned documents = 0;
    for (uint32_t n = 0; n < dep.node_count; ++n) {
      const shell_dep_node_t *node = &dep.nodes[n];
      if (node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_FILE &&
          node->doc.path_len == 7 && !memcmp(node->doc.path, "receipt", 7))
        ++documents;
    }
    CHECK(documents == (t < 2 ? 1u : 2u));
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_t phases;
    shell_flow_command_index_build(&graph, &reached, &phases);
    CHECK(phases.setup_count == 1 && phases.invocation_count == 1);
    CHECK(graph.points[phases.setup[0]].owner ==
          graph.points[phases.invocation[0]].owner);
  }
}

static void pipeline_input_copy_file_identity(void) {
  static const char source[] = "[[ a == a ]] | worker 2<fixture 1<&2- 0<&1-";
  static shell_dep_graph_t dep;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.setup_count == 1 && phases.invocation_count == 1);
  uint32_t owner = graph.points[phases.invocation[0]].owner;
  CHECK(dep.nodes[owner].cmd.launch_stdin_routes ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  uint32_t file = UINT32_MAX;
  for (uint32_t i = 0; i < dep.node_count; ++i) {
    const shell_dep_node_t *node = &dep.nodes[i];
    if (node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_FILE) {
      CHECK(file == UINT32_MAX);
      file = i;
    }
  }
  CHECK(file != UINT32_MAX);
  bool stdin_route = false;
  for (uint32_t i = 0; i < dep.edge_count; ++i) {
    const shell_dep_edge_t *edge = &dep.edges[i];
    stdin_route |= edge->from == file && edge->to == owner &&
                   edge->type == SHELL_EDGE_READ && edge->target_fd == 0;
  }
  CHECK(stdin_route);
}

static void many_passive_pipeline_opens(void) {
  enum { RUNS = 20 };
  static shell_dep_graph_t dep;
  static const char run[] = "[[ x == x ]] <fixture | (( 1 )); ";
  char source[RUNS * (sizeof run - 1u)];
  for (unsigned i = 0; i < RUNS; ++i)
    memcpy(source + i * (sizeof run - 1u), run, sizeof run - 1u);
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source, "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  CHECK(graph.point_count == 3u + 3u * RUNS);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 0 && phases.setup_count == RUNS);
}

static void many_commandless_pipeline_opens(void) {
  enum { RUNS = 20 };
  static shell_dep_graph_t dep;
  static const char run[] = "2<fixture 1<&2- | (( 1 )); ";
  char source[RUNS * (sizeof run - 1u)];
  for (unsigned i = 0; i < RUNS; ++i)
    memcpy(source + i * (sizeof run - 1u), run, sizeof run - 1u);
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source, "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  CHECK(graph.point_count == 3u + 3u * RUNS);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 0 && phases.setup_count == RUNS);
}

static void expect_external_pipeline(const char *source, bool tail,
                                     bool inverted, uint8_t expected) {
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t graph;
  if (!shell_flow_graph_build(&dep, &graph)) {
    fprintf(stderr, "missing external pipeline CFG: %s\n", source);
    CHECK(false);
  }
  CHECK(graph.point_count == 8u);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 1 && phases.success_count == 1);
  uint16_t invocation = phases.invocation[0];
  const shell_flow_point_t *point = &graph.points[invocation];
  CHECK(point->successor_count == 2);
  CHECK(dep.nodes[point->owner].cmd.status_builtin_return ==
        SHELL_DEP_RETURN_UNPROVED);
  CHECK(graph.points[point->successor[0]].kind == SHELL_FLOW_RETURN_SUCCESS);
  CHECK(graph.points[point->successor[1]].kind == SHELL_FLOW_RETURN_FAILURE);
  uint16_t aggregate[2];
  for (unsigned raw = 0; raw < 2; ++raw) {
    uint16_t id = point->successor[raw];
    CHECK(graph.points[id].owner == point->owner &&
          graph.points[id].successor_count == 1);
    aggregate[raw] = graph.points[id].successor[0];
    CHECK(graph.points[aggregate[raw]].kind == SHELL_FLOW_PIPELINE_STATUS);
    shell_flow_forward_index(&graph, id, &reached);
    uint8_t mask = tail ? ((raw != (unsigned)inverted) ? SHELL_STATUS_FAILURE
                                                       : SHELL_STATUS_SUCCESS)
                        : expected;
    CHECK(graph.points[aggregate[raw]].returning_status == mask);
    CHECK(!graph.points[id].returning_status);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
          !!(mask & SHELL_STATUS_SUCCESS));
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
          !!(mask & SHELL_STATUS_FAILURE));
  }
  CHECK(aggregate[0] != aggregate[1]);
}

static void expect_pipeline_file_setup(const char *source, bool tail,
                                       bool inverted, uint8_t expected) {
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t graph;
  if (!shell_flow_graph_build(&dep, &graph)) {
    fprintf(stderr, "missing file setup pipeline CFG: %s\n", source);
    CHECK(false);
  }
  CHECK(graph.point_count == 10u);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 1 && phases.success_count == 1 &&
        phases.setup_count == 1);
  uint16_t setup = phases.setup[0], invocation = phases.invocation[0];
  const shell_flow_point_t *point = &graph.points[setup];
  CHECK(point->owner == graph.points[invocation].owner);
  CHECK(dep.nodes[point->owner].cmd.status_file_redirections);
  CHECK(point->successor_count == 2 && point->successor[0] == invocation);
  uint16_t failed_setup = point->successor[1];
  CHECK(graph.points[failed_setup].kind == SHELL_FLOW_PIPELINE_STATUS);
  uint16_t failed_return = graph.points[phases.failure[0]].successor[0];
  CHECK(failed_return != failed_setup);
  CHECK(graph.points[failed_return].returning_status ==
        graph.points[failed_setup].returning_status);
  shell_flow_forward_index(&graph, failed_setup, &reached);
  CHECK(!shell_flow_point_contains(&reached, invocation) &&
        !shell_flow_point_contains(&reached, phases.success[0]));
  uint8_t mask = tail ? (inverted ? SHELL_STATUS_SUCCESS : SHELL_STATUS_FAILURE)
                      : expected;
  CHECK(graph.points[failed_setup].returning_status == mask);
  CHECK(!point->returning_status);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
        !!(mask & SHELL_STATUS_SUCCESS));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
        !!(mask & SHELL_STATUS_FAILURE));
  shell_flow_forward_index(&graph, phases.success[0], &reached);
  mask = tail ? (inverted ? SHELL_STATUS_FAILURE : SHELL_STATUS_SUCCESS)
              : expected;
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
        !!(mask & SHELL_STATUS_SUCCESS));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
        !!(mask & SHELL_STATUS_FAILURE));
}

static void external_pipeline_file_setup(void) {
  expect_pipeline_file_setup("[[ a == a ]] | command <fixture -- worker row",
                             true, false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("[[ a == a ]] | command 8<<<one worker 0<&8", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup(
      "[[ a == a ]] | command worker 8<<<one 0<&8- 8<<<two", true, false,
      SHELL_STATUS_EITHER);
  expect_pipeline_file_setup(
      "! command worker 8<<<one 0<&8 8<&- 8<<<two | [[ a == a ]]", false, true,
      SHELL_STATUS_FAILURE);
  expect_pipeline_file_setup(
      "[[ a == a ]] | command worker 8<input 8<<<lit 0<&8", true, false,
      SHELL_STATUS_EITHER);
  expect_pipeline_file_setup(
      "command -- worker 8<<<lit 8<input 0<&8 | [[ a == a ]]", false, false,
      SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup(
      "[[ a == a ]] | command worker <<'EOF'\n$literal\nEOF\n", true, false,
      SHELL_STATUS_EITHER);
  expect_pipeline_file_setup(
      "! [[ a == a ]] | builtin command worker <<-'EOF'\n\tvalue\nEOF\n", true,
      true, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("[[ a == a ]] | command worker <<<literal", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("command -p worker <<<literal | (( 1 ))", false,
                             false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | command -- worker >receipt 2>&1",
                             true, false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup(
      "command worker 9<input 8<&9- 0<&8- | [[ a != a ]]", false, false,
      SHELL_STATUS_FAILURE);
  expect_pipeline_file_setup("[[ a == a ]] | command worker <fixture", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("command -p worker row >receipt | [[ a == a ]]",
                             false, false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | command worker &>>receipt", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("[[ a == a ]] | worker 8<<<one 0<&8- 8<<<two",
                             true, false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker 8<<<one 0<&8 8<&- 8<<<two | [[ a == a ]]",
                             false, false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker 8<<<one 0<&8 9<<<two 7<&9",
                             true, false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker 8<<<one 0<&8- 9<<<two | [[ a == a ]]",
                             false, false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker 9<<<aux 0<&9", true, false,
                             SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker 8<<<aux 0<&8- | [[ a == a ]]", false,
                             false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker 9<<<aux <<<data >receipt",
                             true, false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker 8<<<aux <<<data | [[ a == a ]]", false,
                             false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker <<<literal >receipt", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker >receipt <<<literal | [[ a == a ]]", false,
                             false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker <<<literal", true, false,
                             SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker 3<input | [[ a == a ]]", false, false,
                             SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("worker 9<>input | [[ a == a ]]", false, false,
                             SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker 9<input 8<&9- 0<&8-", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("[[ a == a ]] | worker <fixture", true, false,
                             SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("! [[ a == a ]] | worker <fixture", true, true,
                             SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker <fixture | [[ a == a ]]", false, false,
                             SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("worker <fixture | [[ a != a ]]", false, false,
                             SHELL_STATUS_FAILURE);
  expect_pipeline_file_setup("worker <fixture | [[ -f config ]]", false, false,
                             SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("[[ a == a ]] | worker row >receipt", true, false,
                             SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker row 2>>trace | [[ a == a ]]", false, false,
                             SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup(
      "[[ a == a ]] | worker row <fixture >receipt 2>>trace", true, false,
      SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("[[ a == a ]] | worker row &>>receipt", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("! worker row &>receipt | [[ a == a ]]", false,
                             true, SHELL_STATUS_FAILURE);
  expect_pipeline_file_setup("worker <>input | [[ a == a ]]", false, false,
                             SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("! [[ a == a ]] | worker row 2<>receipt", true,
                             true, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("[[ a == a ]] | worker row 0>>receipt", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker row 1<fixture | [[ a == a ]]", false,
                             false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker row >receipt 2>&1", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker row 2>>trace 1>&2 | [[ a == a ]]", false,
                             false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker row 2<fixture 0<&2", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker row 1<fixture 0<&1 | [[ a == a ]]", false,
                             false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker row 2<fixture 0<&2 2<&-",
                             true, false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker row 2>>trace 2>&- | [[ a == a ]]", false,
                             false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker row 2<fixture 0<&2-", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker row 2>>trace 1>&2- | [[ a == a ]]", false,
                             false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("[[ a == a ]] | worker 8<<<lit 8<input 0<&8", true,
                             false, SHELL_STATUS_EITHER);
  expect_pipeline_file_setup("worker 8<input 8<<<lit 0<&8 | [[ a == a ]]",
                             false, false, SHELL_STATUS_SUCCESS);
  expect_pipeline_file_setup("! [[ a == a ]] | worker 8<input 8<<<lit 0<&8",
                             true, true, SHELL_STATUS_EITHER);
}

static void external_predicate_pipelines(void) {
  expect_external_pipeline("! [[ a == a ]] | command worker", true, true,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("! command worker | [[ a == a ]]", false, true,
                           SHELL_STATUS_FAILURE);
  expect_external_pipeline("command worker | [[ -f config ]]", false, false,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("[[ a != a ]] | command worker | [[ z == z ]]",
                           false, false, SHELL_STATUS_SUCCESS);
  expect_external_pipeline("command worker |& (( 0 ))", false, false,
                           SHELL_STATUS_FAILURE);
  expect_external_pipeline("(( 0 )) |& command worker", true, false,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("[[ a == a ]] | command -- worker 'two words' \"\"",
                           true, false, SHELL_STATUS_EITHER);
  expect_external_pipeline(
      "command worker '[abc]*?' --mode fast | [[ a == a ]]", false, false,
      SHELL_STATUS_SUCCESS);
  expect_external_pipeline("builtin command worker | [[ a == a ]]", false,
                           false, SHELL_STATUS_SUCCESS);
  expect_external_pipeline("[[ a == a ]] | command -p command -- worker", true,
                           false, SHELL_STATUS_EITHER);
  expect_external_pipeline("[[ a == a ]] | command -p ./true", true, false,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("command -p worker | [[ a == a ]]", false, false,
                           SHELL_STATUS_SUCCESS);
  expect_external_pipeline("[[ a != a ]] | command -- './helper tool' row",
                           true, false, SHELL_STATUS_EITHER);
  expect_external_pipeline("[[ a == a ]] | command worker", true, false,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("command -- worker | [[ a == a ]]", false, false,
                           SHELL_STATUS_SUCCESS);
  expect_external_pipeline("[[ a == a ]] | worker row", true, false,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("worker --mode fast row | [[ a == a ]]", false,
                           false, SHELL_STATUS_SUCCESS);
  expect_external_pipeline("[[ a == a ]] | worker 'two words' \"välue\"", true,
                           false, SHELL_STATUS_EITHER);
  expect_external_pipeline("[[ a == a ]] | worker '' \"\"", true, false,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("worker '[abc]*?' | [[ a == a ]]", false, false,
                           SHELL_STATUS_SUCCESS);
  expect_external_pipeline("[[ a == a ]] | './helper tool' --literal", true,
                           false, SHELL_STATUS_EITHER);
  expect_external_pipeline("worker | [[ a == a ]]", false, false,
                           SHELL_STATUS_SUCCESS);
  expect_external_pipeline("[[ a == a ]] | worker", true, false,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("./true | [[ a != a ]]", false, false,
                           SHELL_STATUS_FAILURE);
  expect_external_pipeline("[[ a == a ]] | ./false", true, false,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("[[ a != a ]] | worker | [[ z == z ]]", false, false,
                           SHELL_STATUS_SUCCESS);
  expect_external_pipeline("[[ a == a ]] | worker | [[ z != z ]]", false, false,
                           SHELL_STATUS_FAILURE);
  expect_external_pipeline("! [[ a == a ]] | worker", true, true,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("! worker | [[ z == z ]]", false, true,
                           SHELL_STATUS_FAILURE);
  expect_external_pipeline("worker | [[ -f config ]]", false, false,
                           SHELL_STATUS_EITHER);
  expect_external_pipeline("worker |& (( 0 ))", false, false,
                           SHELL_STATUS_FAILURE);
  expect_external_pipeline("(( 0 )) |& worker", true, false,
                           SHELL_STATUS_EITHER);
}

static void external_pipeline_branch_dominance(void) {
  static shell_dep_graph_t dep;
  const char source[] =
      "if [[ a == a ]] | worker; then accepted; else rejected; fi";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_dominators_t dominators;
  shell_flow_dominators_build(&graph, SHELL_FLOW_ENTRY_ID, &dominators);
  uint16_t raw = SHELL_FLOW_NO_POINT, yes = SHELL_FLOW_NO_POINT,
           no = SHELL_FLOW_NO_POINT;
  for (uint16_t i = 0; i < graph.point_count; ++i) {
    const shell_flow_point_t *point = &graph.points[i];
    if (point->kind != SHELL_FLOW_RETURN_SUCCESS &&
        point->kind != SHELL_FLOW_INVOKE)
      continue;
    const shell_dep_cmd_t *cmd = &dep.nodes[point->owner].cmd;
    const char *name = cmd->tokens[0];
    if (point->kind == SHELL_FLOW_RETURN_SUCCESS && cmd->token_lens[0] == 6 &&
        !memcmp(name, "worker", 6))
      raw = i;
    if (point->kind == SHELL_FLOW_INVOKE && cmd->token_lens[0] == 8) {
      if (!memcmp(name, "accepted", 8))
        yes = i;
      else if (!memcmp(name, "rejected", 8))
        no = i;
    }
  }
  CHECK(raw != SHELL_FLOW_NO_POINT && yes != SHELL_FLOW_NO_POINT &&
        no != SHELL_FLOW_NO_POINT);
  CHECK(shell_flow_point_contains(&reached, yes) &&
        shell_flow_point_contains(&reached, no));
  CHECK(shell_flow_dominates(&dominators, raw, yes));
  CHECK(!shell_flow_dominates(&dominators, raw, no));
}

static void many_external_tail_pipelines(void) {
  enum { RUNS = 20 };
  static shell_dep_graph_t dep;
  static const char run[] = "[[ x == x ]] | worker; ";
  char source[RUNS * (sizeof run - 1u)];
  for (unsigned i = 0; i < RUNS; ++i)
    memcpy(source + i * (sizeof run - 1u), run, sizeof run - 1u);
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source, "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  CHECK(graph.point_count == 3u + 5u * RUNS);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == RUNS && phases.success_count == RUNS);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
}

static void many_mixed_pipelines(void) {
  enum { RUNS = 20 };
  static shell_dep_graph_t dep;
  static const char run[] = "[[ x == x ]] | true | [[ y != y ]]; ";
  char source[RUNS * (sizeof run - 1u)];
  for (unsigned i = 0; i < RUNS; ++i)
    memcpy(source + i * (sizeof run - 1u), run, sizeof run - 1u);
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source, "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  CHECK(graph.point_count == 3u + 3u * RUNS);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == RUNS && phases.success_count == RUNS);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  CHECK(!shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
}

static void many_status_pipelines(void) {
  enum { RUNS = 20 };
  static shell_dep_graph_t dep;
  static const char run[] = "[[ x == x ]] | [[ y != y ]] | [[ z == z ]]; ";
  char source[RUNS * (sizeof run - 1u) + sizeof "proceed"];
  size_t used = 0;
  for (unsigned i = 0; i < RUNS; ++i) {
    memcpy(source + used, run, sizeof run - 1u);
    used += sizeof run - 1u;
  }
  memcpy(source + used, "proceed", sizeof "proceed");
  used += sizeof "proceed" - 1u;
  CHECK(shellsplit_test_dep_graph_parse(source, used, "/project", NULL, &dep) ==
        SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  CHECK(graph.point_count == 3u + RUNS + 3u);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 1);
  unsigned pipelines = 0;
  for (uint16_t i = 0; i < graph.point_count; ++i) {
    if (graph.points[i].kind == SHELL_FLOW_PIPELINE_STATUS) {
      CHECK(shell_flow_point_contains(&reached, i));
      ++pipelines;
    }
  }
  CHECK(pipelines == RUNS);
}

static uint8_t launch_stdin(const char *source, bool capture) {
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = capture;
  if (shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                      &limits, &graph) != SHELL_DEP_OK) {
    fprintf(stderr, "stdin fixture did not parse: %s\n", source);
    CHECK(false);
  }
  CHECK(shell_dep_graph_validate(&graph).valid);
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type == SHELL_NODE_CMD && node->cmd.token_count &&
        node->cmd.token_lens[0] == 6 &&
        !memcmp(node->cmd.tokens[0], "worker", 6))
      return node->cmd.launch_stdin_routes;
  }
  CHECK(false);
  return 0;
}

static void wait_last_pid_preserves_options(void) {
  static const struct {
    const char *script;
    bool request;
  } cases[] = {
      {"worker & wait \"$!\"", true},
      {"worker & wait -f -- \"${!}\"", true},
      {"worker & wait -n \"$!\"", true},
      {"worker & wait '-nf' '--' \"$!\"", true},
      {"worker & wait \"$!\" 42", false},
      {"worker & ( wait \"$!\" )", false},
      {"worker & pid=$!; wait -- \"$pid\"", false},
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *script = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    unsigned found = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      const shell_dep_node_t *node = &graph.nodes[i];
      if (node->type != SHELL_NODE_CMD || !node->cmd.token_count ||
          node->cmd.token_lens[0] != 4 ||
          memcmp(node->cmd.tokens[0], "wait", 4))
        continue;
      /* An isolated child does not get a parent job-request certificate,
       * even when its spelling is otherwise admissible. */
      CHECK(node->cmd.status_builtin_return ==
            ((node->cmd.group_kinds & SHELL_GROUP_SUBSHELL)
                 ? SHELL_DEP_RETURN_UNPROVED
                 : SHELL_DEP_RETURN_EITHER));
      CHECK(shell_dep_wait_last_job_request(&node->cmd) == cases[t].request);
      CHECK(!shell_dep_wait_all_termination_request(&node->cmd));
      ++found;
    }
    CHECK(found == 1);
  }
  const char opaque[] = "worker & wait \"$opaque\"";
  CHECK(shellsplit_test_dep_graph_parse(opaque, sizeof opaque - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_EPARSE);
}

static void wait_result_request_borrows_ordered_source_roles(void) {
  static shell_dep_graph_t graph;
  static const struct {
    const char *source;
    bool covered, force, last;
    unsigned named;
  } cases[] = {
      {"wait -np winner -- ''", true, false, false, 0},
      {"command wait -fn -p winner -- \"$!\" <input", true, true, true, 0},
      {"builtin wait -np winner -- \"$first\"", true, false, false, 1},
      {"wait '-fn' -p winner -- \"$first\" \"${second}\"", true, true, false,
       2},
      {"wait -np winner", false, false, false, 0},
      {"wait -p invalid/name -- ''", false, false, false, 0},
      {"( wait -np winner -- '' )", false, false, false, 0},
      {"wait -n", false, false, false, 0},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    shell_dep_error_t parsed = shellsplit_test_dep_graph_parse(
        source, strlen(source), "/project", NULL, &graph);
    if (t == 4u) {
      CHECK(parsed == SHELL_DEP_EPARSE);
      continue;
    }
    CHECK(parsed == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    unsigned count = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      const shell_dep_node_t *node = &graph.nodes[i];
      if (node->type != SHELL_NODE_CMD)
        continue;
      shell_dep_wait_result_request_t request = {.named_count = 99u};
      CHECK(shell_dep_wait_parent_result_request(&node->cmd, &request) ==
            cases[t].covered);
      if (cases[t].covered) {
        CHECK(request.result.length == 6 &&
              !memcmp(request.result.name, "winner", 6));
        CHECK(request.force == cases[t].force);
        CHECK(request.last_pid == cases[t].last);
        CHECK(request.named_count == cases[t].named);
        if (request.named_count)
          CHECK(request.named[0].length == 5 &&
                !memcmp(request.named[0].name, "first", 5));
        if (request.named_count == 2)
          CHECK(request.named[1].length == 6 &&
                !memcmp(request.named[1].name, "second", 6));
      } else {
        CHECK(request.named_count == 99u);
      }
      ++count;
    }
    CHECK(count == 1u);
  }
}

static void parent_last_job_wait_owner(void) {
  static const struct {
    const char *script, *owner;
    unsigned waits;
  } cases[] = {
      {"first & wait \"$!\"", "first", 1},
      {"first & second & wait -f -- \"$!\"", "second", 1},
      {"first & wait \"$!\"; wait \"$!\"", "first", 2},
      {"first & if probe; then second & fi; wait \"$!\"", NULL, 1},
      {"first & if probe; then :; fi; wait \"$!\"", "first", 1},
      {"if probe; then first & fi; wait \"$!\"", NULL, 1},
      {"hash -rt release_tool; first & wait \"$!\"", NULL, 1},
      {"wait \"$!\"; first &", NULL, 1},
      {"wait \"$!\"", NULL, 1},
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_schedule_t schedule;
    shell_flow_last_job_wait_index_t ordered, cold;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    shell_flow_last_job_wait_index_build(&dep, &graph, &commands, &schedule,
                                         &ordered);
    shell_flow_last_job_wait_index_build(&dep, &graph, &commands, NULL, &cold);
    CHECK(!memcmp(&ordered, &cold, sizeof ordered));
    unsigned waits = 0;
    for (uint16_t i = 0; i < commands.invocation_count; ++i) {
      uint8_t wait = graph.points[commands.invocation[i]].owner;
      if (!shell_dep_wait_last_job_request(&dep.nodes[wait].cmd)) {
        CHECK(ordered.owner[wait] == SHELL_FLOW_NO_OWNER);
        continue;
      }
      ++waits;
      if (cases[t].owner) {
        CHECK(ordered.owner[wait] < dep.node_count);
        const shell_dep_cmd_t *job = &dep.nodes[ordered.owner[wait]].cmd;
        size_t length = strlen(cases[t].owner);
        CHECK(job->backgrounded && job->token_count &&
              job->token_lens[0] == length &&
              !memcmp(job->tokens[0], cases[t].owner, length));
      } else {
        CHECK(ordered.owner[wait] == SHELL_FLOW_NO_OWNER);
      }
    }
    CHECK(waits == cases[t].waits);
  }
}

static void parent_last_job_capture_stage(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script;
    bool negated;
  } covered[] = {
      {"worker & pid=$! && wait -- \"$pid\"", false},
      {"worker & ! pid=\"$!\" || wait -- \"$pid\"", true},
      {"if probe; then worker & pid=${!}; fi; wait -- \"$pid\"", false},
  };
  for (size_t t = 0; t < sizeof covered / sizeof *covered; ++t) {
    const char *source = covered[t].script;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    unsigned found = 0;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if (point->kind != SHELL_FLOW_JOB_CAPTURE)
        continue;
      ++found;
      CHECK(shell_flow_point_contains(&reached, at));
      CHECK(point->owner < dep.node_count);
      CHECK(dep.nodes[point->owner].cmd.status_last_job_capture);
      CHECK(
          !(commands.invoked[point->owner / 8u] & (1u << (point->owner % 8u))));
      CHECK(graph.points[at - 1u].kind == SHELL_FLOW_ROUTE);
      CHECK(graph.points[at - 1u].successor_count == 2u);
      CHECK(point->job_capture_document < dep.node_count);
      const shell_dep_node_t *node = &dep.nodes[point->job_capture_document];
      CHECK(node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_ENVVAR);
      CHECK(node->doc.name_len == 3 && !memcmp(node->doc.name, "pid", 3));
      CHECK(dep.nodes[point->owner].cmd.pipeline_negated == covered[t].negated);
    }
    CHECK(found == 1u);
  }
  static const char *const unsupported[] = {
      "worker & pid='$!'; wait -- \"$pid\"",
      "worker & pid+=\"$!\"; wait -- \"$pid\"",
      "worker & pid=$! aux=1; wait -- \"$pid\"",
      "worker & pid=$! another",
      "worker & ( pid=$! ); wait -- \"$pid\"",
      "worker & pid=$! >out; wait -- \"$pid\"",
      "worker & IFS=$!; wait -- \"$IFS\"",
  };
  for (size_t t = 0; t < sizeof unsupported / sizeof *unsupported; ++t) {
    const char *source = unsupported[t];
    shell_dep_error_t parsed = shellsplit_test_dep_graph_parse(
        source, strlen(source), "/project", NULL, &dep);
    if (parsed != SHELL_DEP_OK)
      continue;
    CHECK(shell_dep_graph_validate(&dep).valid);
    for (uint32_t owner = 0; owner < dep.node_count; ++owner)
      CHECK(dep.nodes[owner].type != SHELL_NODE_CMD ||
            !dep.nodes[owner].cmd.status_last_job_capture);
  }
}

static void parent_saved_job_wait_owner(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script, *owner;
  } cases[] = {
      {"first & pid=$! && wait -- \"$pid\"", "first"},
      {"first & if pid=$!; then second & wait -f -- \"$pid\"; fi", "first"},
      {"first & ! pid=\"$!\" || wait -- \"$pid\"", "first"},
      {"first & pid=$!; wait -- \"$pid\"", NULL},
      {"first & if probe; then pid=$!; fi; wait -- \"$pid\"", NULL},
      {"first & pid=$! && wait -- \"$other\"", NULL},
      {"first & if pid=$!; then set -- value; wait -- \"$pid\"; fi", NULL},
      {"first & pid=$! && wait -nf -- \"$pid\"", "first"},
      {"first & pid=$! && wait -nf -- \"$pid\" \"$pid\"", NULL},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_schedule_t schedule;
    shell_flow_last_job_wait_index_t ordered, cold;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    shell_flow_saved_job_wait_index_build(&dep, &graph, &commands, &schedule,
                                          "pid", 3, &ordered);
    shell_flow_saved_job_wait_index_build(&dep, &graph, &commands, NULL, "pid",
                                          3, &cold);
    CHECK(!memcmp(ordered.owner, cold.owner, sizeof ordered.owner));
    unsigned waits = 0;
    for (uint16_t i = 0; i < commands.invocation_count; ++i) {
      uint8_t owner = graph.points[commands.invocation[i]].owner;
      const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
      if (cmd->token_lens[0] != 4 || memcmp(cmd->tokens[0], "wait", 4)) {
        CHECK(ordered.owner[owner] == SHELL_FLOW_NO_OWNER);
        continue;
      }
      ++waits;
      CHECK(!shell_flow_owner_contains(&cold.saved_is_latest, owner));
      CHECK(shell_flow_owner_contains(&ordered.saved_is_latest, owner) ==
            (t == 0u || t == 2u || t == 7u));
      if (!cases[t].owner) {
        CHECK(ordered.owner[owner] == SHELL_FLOW_NO_OWNER);
        continue;
      }
      CHECK(ordered.owner[owner] < dep.node_count);
      const shell_dep_cmd_t *job = &dep.nodes[ordered.owner[owner]].cmd;
      size_t length = strlen(cases[t].owner);
      CHECK(job->backgrounded && job->token_count &&
            job->token_lens[0] == length &&
            !memcmp(job->tokens[0], cases[t].owner, length));
    }
    CHECK(waits == 1u);
  }
}

static void parent_wait_result_only_disturbs_its_own_saved_handle(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    bool shared;
  } cases[] = {
      {"worker & if pid=$!; then wait -np other -- ''; wait -- \"$pid\"; fi",
       false},
      {"worker & if pid=$!; then wait -np pid -- ''; wait -- \"$pid\"; fi",
       true},
      {"worker & if pid=$!; then wait -np other -- \"$!\"; wait -- \"$pid\"; "
       "fi",
       false},
      {"worker & if pid=$!; then wait -np pid -- \"$!\"; wait -- \"$pid\"; fi",
       true},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_schedule_t schedule;
    shell_flow_last_job_wait_index_t waits;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    shell_flow_saved_job_wait_index_build(&dep, &graph, &commands, &schedule,
                                          "pid", 3, &waits);
    unsigned found = 0;
    for (uint16_t i = 0; i < commands.invocation_count; ++i) {
      uint8_t owner = graph.points[commands.invocation[i]].owner;
      const char *name;
      size_t length;
      if (!shell_dep_wait_named_job_request(&dep.nodes[owner].cmd, &name,
                                            &length))
        continue;
      CHECK(length == 3 && !memcmp(name, "pid", 3));
      CHECK((waits.owner[owner] == SHELL_FLOW_NO_OWNER) == cases[t].shared);
      ++found;
    }
    CHECK(found == 1u);
  }
}

static void next_job_candidates_use_pre_invocation_capture_owners(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    const char *expected[2];
  } cases[] = {
      {"first & if a=$!; then second & if b=$!; then "
       "wait -fn -p winner -- \"$a\" \"$b\"; fi; fi",
       {"first", "second"}},
      {"first & if a=$!; then second & if b=$!; then "
       "wait -fn -p b -- \"$b\" \"$a\"; fi; fi",
       {"second", "first"}},
      {"first & if a=$!; then second & b=$!; "
       "wait -fn -p winner -- \"$a\" \"$b\"; fi",
       {"first", NULL}},
      {"first & a=$!; second & b=$!; "
       "wait -fn -p winner -- \"$a\" \"$b\"",
       {NULL, NULL}},
      {"first & second & wait -fn -p winner -- \"$!\"", {"second", NULL}},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_schedule_t schedule;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    unsigned found = 0;
    for (uint16_t i = 0; i < commands.invocation_count; ++i) {
      uint16_t at = commands.invocation[i];
      shell_flow_wait_result_candidates_t candidates;
      if (!shell_flow_wait_result_candidate_owners(&dep, &graph, &commands,
                                                   &schedule, at, &candidates))
        continue;
      for (unsigned e = 0; e < 2; ++e) {
        const char *expected = cases[t].expected[e];
        uint8_t owner = candidates.owners[e];
        if (!expected) {
          CHECK(owner == SHELL_FLOW_NO_OWNER);
          continue;
        }
        CHECK(owner < dep.node_count);
        const shell_dep_cmd_t *job = &dep.nodes[owner].cmd;
        CHECK(job->backgrounded && job->token_count);
        CHECK(job->token_lens[0] == strlen(expected));
        CHECK(!memcmp(job->tokens[0], expected, job->token_lens[0]));
      }
      ++found;
    }
    CHECK(found == 1u);
  }
}

static void next_job_result_is_fresh_only_after_its_own_success(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    bool fresh;
  } cases[] = {
      {"worker & if wait -fn -p id -- \"$!\"; then inspect; fi", true},
      {"worker & if wait -fn -p id -- \"$!\" <input; then inspect; fi", true},
      {"worker & if wait -fn -p id -- \"$!\" <input; then :; else inspect; fi",
       false},
      {"worker & wait -fn -p id -- \"$!\"; inspect", false},
      {"worker & ! wait -fn -p id -- \"$!\" || inspect", true},
      {"worker & if wait -fn -p id -- \"$!\"; then "
       "if id=$!; then inspect; fi; fi",
       false},
      {"worker & if wait -fn -p id -- \"$!\"; then "
       "report other; inspect; fi",
       true},
      {"worker & if wait -fn -p id -- \"$!\"; then :; inspect; fi", true},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached, fresh;
    shell_flow_command_index_t commands;
    shell_flow_schedule_t schedule;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    uint16_t success = SHELL_FLOW_NO_POINT, inspect = SHELL_FLOW_NO_POINT;
    for (uint16_t i = 0; i < commands.success_count; ++i) {
      uint16_t at = commands.success[i];
      shell_dep_wait_result_request_t request;
      if (shell_dep_wait_parent_result_request(
              &dep.nodes[graph.points[at].owner].cmd, &request))
        success = at;
    }
    for (uint16_t i = 0; i < commands.invocation_count; ++i) {
      uint16_t at = commands.invocation[i];
      const shell_dep_cmd_t *cmd = &dep.nodes[graph.points[at].owner].cmd;
      if (cmd->token_lens[0] == 7u && !memcmp(cmd->tokens[0], "inspect", 7))
        inspect = at;
    }
    CHECK(success != SHELL_FLOW_NO_POINT && inspect != SHELL_FLOW_NO_POINT);
    CHECK(shell_flow_wait_fresh_result_region(&dep, &graph, &schedule, success,
                                              &fresh));
    CHECK(!shell_flow_point_contains(&fresh, success));
    CHECK(shell_flow_point_contains(&fresh, inspect) == cases[t].fresh);
  }
}

static void next_job_dispatch_excludes_its_own_unequal_candidate(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *prefix, *guard, *suffix;
    unsigned yes, no;
  } cases[] = {
      {"", "[[ $id == \"$a\" ]]", "", 3, 2},
      {"", "[[ $id != \"$a\" ]]", "", 2, 3},
      {"", "! [[ $a == \"$id\" ]]", "", 2, 3},
      {"", "[[ ! $id == \"$a\" ]]", "", 2, 3},
      {"", "[[ $id == \"$b\" ]]", "", 3, 1},
      {"if [[ $a != \"$b\" ]]; then ", "[[ $id == \"$a\" ]]", "fi; ", 1, 2},
      {"if ! [[ $b == \"$a\" ]]; then ", "[[ $id == \"$b\" ]]", "fi; ", 2, 1},
      {"if [[ $a != \"$b\" ]]; then note; fi; ", "[[ $id == \"$a\" ]]", "", 3,
       2},
      {"if [[ $a == \"$b\" ]]; then ", "[[ $id == \"$a\" ]]", "fi; ", 3, 2},
      {"if [[ $a != \"$b\" ]]; then :; ", "[[ $id == \"$a\" ]]", "fi; ", 1, 2},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    char source[512];
    int length =
        snprintf(source, sizeof source,
                 "first & if a=$!; then second & if b=$!; then %s"
                 "if wait -fn -p id -- \"$a\" \"$b\"; then "
                 "if %s; then yes; else no; fi; else stale; fi; %sfi; fi",
                 cases[t].prefix, cases[t].guard, cases[t].suffix);
    CHECK(length > 0 && (size_t)length < sizeof source);
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_schedule_t schedule;
    CHECK(shellsplit_test_dep_graph_parse(source, (size_t)length, "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    uint16_t invocation = SHELL_FLOW_NO_POINT, success = SHELL_FLOW_NO_POINT;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if ((point->kind != SHELL_FLOW_INVOKE &&
           point->kind != SHELL_FLOW_RETURN_SUCCESS) ||
          !shell_flow_point_contains(&reached, at))
        continue;
      shell_dep_wait_result_request_t request;
      if (!shell_dep_wait_parent_result_request(&dep.nodes[point->owner].cmd,
                                                &request))
        continue;
      if (point->kind == SHELL_FLOW_INVOKE)
        invocation = at;
      else
        success = at;
    }
    CHECK(invocation != SHELL_FLOW_NO_POINT && success != SHELL_FLOW_NO_POINT);
    uint8_t routes[SHELL_FLOW_MAX_POINTS];
    shell_flow_wait_result_candidates_t candidates;
    CHECK(shell_flow_wait_result_routes(&dep, &graph, &commands, &schedule,
                                        invocation, success, &candidates,
                                        routes));
    unsigned matches = 0;
    for (uint16_t k = 0; k < commands.invocation_count; ++k) {
      uint16_t at = commands.invocation[k];
      const shell_dep_cmd_t *cmd = &dep.nodes[graph.points[at].owner].cmd;
      const char *head = cmd->tokens[0];
      size_t width = cmd->token_lens[0];
      if (width == 3 && !memcmp(head, "yes", 3)) {
        CHECK(routes[at] == cases[t].yes);
        ++matches;
      } else if (width == 2 && !memcmp(head, "no", 2)) {
        CHECK(routes[at] == cases[t].no);
        ++matches;
      } else if (width == 5 && !memcmp(head, "stale", 5)) {
        CHECK(routes[at] == SHELL_FLOW_WAIT_UNQUALIFIED);
        ++matches;
      }
    }
    CHECK(matches == 3u);
  }
}

static void path_words_keep_process_capability_origin(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script;
    unsigned arg;
    shell_dep_path_word_origin_t origin;
  } cases[] = {
      {"produce >sample && profile_rows sample", 1,
       SHELL_DEP_PATH_WORD_LITERAL},
      {"profile_rows <(produce)", 1, SHELL_DEP_PATH_WORD_PROCESS_READ},
      {"profile_rows >(consume)", 1, SHELL_DEP_PATH_WORD_PROCESS_WRITE},
      {"profile_rows '/dev/fd/7'", 1, SHELL_DEP_PATH_WORD_LITERAL},
      {"profile_rows '<(produce)'", 1, SHELL_DEP_PATH_WORD_LITERAL},
      {"profile_rows --window \"$len\" <(produce)", 3,
       SHELL_DEP_PATH_WORD_PROCESS_READ},
      {"profile_rows \"$@\" <(produce)", 2, SHELL_DEP_PATH_WORD_UNKNOWN},
      {"profile_rows x<(produce)", 1, SHELL_DEP_PATH_WORD_UNKNOWN},
      {"profile_rows \"$path\"", 1, SHELL_DEP_PATH_WORD_UNKNOWN},
      {"profile_rows ''", 1, SHELL_DEP_PATH_WORD_UNKNOWN},
      {"profile_rows < <(produce)", 1, SHELL_DEP_PATH_WORD_UNKNOWN},
      {"profile_rows <(produce) sample", 2, SHELL_DEP_PATH_WORD_LITERAL},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    unsigned owners = 0;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      const shell_dep_node_t *node = &dep.nodes[owner];
      if (node->type != SHELL_NODE_CMD || !node->cmd.token_count ||
          node->cmd.token_lens[0] != 12 ||
          memcmp(node->cmd.tokens[0], "profile_rows", 12))
        continue;
      shell_dep_path_word_origin_t origin =
          shell_dep_command_path_word_origin(&dep, owner, cases[t].arg);
      if (origin != cases[t].origin)
        fprintf(stderr, "argument origin mismatch: %s (%d)\n", source, origin);
      CHECK(origin == cases[t].origin);
      ++owners;
    }
    CHECK(owners == 1u);
  }
}

typedef struct {
  const char *const *expected;
  size_t seen, count;
  bool stop;
} brace_product_expectation_t;

static bool expect_brace_product_field(const char *field, size_t length,
                                       void *context) {
  brace_product_expectation_t *test = context;
  CHECK(test->seen < test->count);
  const char *wanted = test->expected[test->seen++];
  CHECK(strlen(wanted) == length && !memcmp(field, wanted, length));
  return !test->stop;
}

static void pending_launch_limit_credits_each_eligible_wait_once(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script;
    const char *crossing;
  } cases[] = {
      {"first & second & third & wait", "third"},
      {"first & second & if wait -f \"$!\"; then third & fi; wait", NULL},
      {"first & second & wait -f \"$!\"; third & wait", "third"},
      {"first & second & if wait -f; then third & fourth & fi; wait", NULL},
      {"first & second & if wait \"$!\"; then third & fi; wait", "third"},
      {"first & second & if wait -f \"$!\"; then if wait -f \"$!\"; then "
       "third & fourth & fi; fi",
       "fourth"},
      {"first & if probe; then second & else alternate & fi; "
       "if wait -f \"$!\"; then third & fi",
       NULL},
      {"first & second & if wait -f \"$!\" <input; then third & fi", NULL},
      {"first & second & wait -f \"$!\" <input; third & wait", "third"},
      {"first & second & wait -nzp saved; "
       "if wait -f \"$!\"; then third & fi",
       NULL},
      {"first & second & wait -n -p invalid/name -- 123 <input; "
       "if wait -f \"$!\"; then third & fi",
       NULL},
      {"first & second & wait \"$!\"; "
       "if wait -f \"$!\"; then third & fi",
       "third"},
      {"first & second & if wait -fn -p id -- \"$!\"; then third & fi", NULL},
      {"first & second & if wait -n -p id -- \"$!\"; then third & fi", "third"},
      {"first & second & wait -fn -p id -- \"$!\"; third & wait", "third"},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_schedule_t schedule;
    shell_flow_command_index_t commands;
    shell_flow_wait_termination_index_t waits;
    shell_flow_owner_set_t workers = {0};
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    shell_flow_wait_termination_index_build(&dep, &graph, &commands, &waits);
    for (uint16_t j = 0; j < commands.async_launch_count; ++j)
      shell_flow_owner_insert(&workers,
                              graph.points[commands.async_launch[j]].owner);
    uint16_t found = shell_flow_pending_launch_limit(
        &dep, &graph, &schedule, &workers, &workers, &waits, 2u);
    if (!cases[t].crossing) {
      CHECK(found == SHELL_FLOW_NO_POINT);
      continue;
    }
    CHECK(found != SHELL_FLOW_NO_POINT);
    uint8_t owner = graph.points[found].owner;
    const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
    size_t width = strlen(cases[t].crossing);
    CHECK(cmd->token_lens[0] == width &&
          !memcmp(cmd->tokens[0], cases[t].crossing, width));
  }
  /* The same source owner may launch again on a cycle. Its certified
   * latest-child wait frees one unit per traversal, not one globally. */
  shell_flow_graph_t cycle = {
      .point_count = 5,
      .points = {{.successor_count = 1, .successor = {3}},
                 {.kind = SHELL_FLOW_EXIT_SUCCESS},
                 {.kind = SHELL_FLOW_EXIT_FAILURE},
                 {.kind = SHELL_FLOW_ASYNC_LAUNCH,
                  .owner = 0,
                  .successor_count = 1,
                  .successor = {4}},
                 {.kind = SHELL_FLOW_RETURN_SUCCESS,
                  .successor_count = 2,
                  .successor = {3, 1}}}};
  dep.nodes[0].cmd.group_kinds = 0;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_owner_set_t one = {0};
  shell_flow_wait_termination_index_t waits = {0};
  shell_flow_owner_insert(&one, 0);
  shell_flow_forward_index(&cycle, 0, &reached);
  shell_flow_schedule_build(&cycle, &reached, &schedule);
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_pending_launch_limit(&dep, &cycle, &schedule, &one, &one,
                                        &waits, 1u) == 3);
  shell_flow_point_insert(&waits.last_success, 4);
  CHECK(shell_flow_pending_launch_limit(&dep, &cycle, &schedule, &one, &one,
                                        &waits, 1u) == SHELL_FLOW_NO_POINT);
}

static void wait_termination_index_separates_success_from_failed_setup(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script;
    unsigned all, last, possible_failures;
  } cases[] = {
      {"worker & wait -f", 1, 0, 1},
      {"worker & wait -f -- \"$!\"", 0, 1, 1},
      {"worker & wait \"$!\"", 0, 0, 1},
      {"worker & wait -n", 0, 0, 1},
      {"worker & wait -f -- \"$pid\"", 0, 0, 1},
      {"worker & wait -f <input", 1, 0, 1},
      {"worker & wait -z -p result", 0, 0, 0},
      {"worker & wait -p >/file", 0, 0, 0},
      {"worker & wait -n -- ''", 0, 0, 0},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_wait_termination_index_t waits;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_wait_termination_index_build(&dep, &graph, &commands, &waits);
    unsigned all = 0, last = 0, failures = 0;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      bool a = shell_flow_point_contains(&waits.all_success, at);
      bool b = shell_flow_point_contains(&waits.last_success, at);
      bool opaque = shell_flow_point_contains(&waits.may_have_retired, at);
      if (a || b)
        CHECK(!opaque && graph.points[at].kind == SHELL_FLOW_RETURN_SUCCESS);
      if (graph.points[at].kind == SHELL_FLOW_RETURN_FAILURE && opaque)
        ++failures;
      CHECK(graph.points[at].kind != SHELL_FLOW_FILE_SETUP || !opaque);
      all += a;
      last += b;
    }
    CHECK(all == cases[t].all && last == cases[t].last &&
          failures == cases[t].possible_failures);
  }
}

static void plain_scalar_comparison_keeps_both_boolean_routes(void) {
  static shell_dep_graph_t dep;
  static const char *const covered[] = {
      "if [[ $eligible == yes ]]; then award; else decline; fi",
      "if ! [[ \"$eligible\" != yes ]]; then award; else decline; fi",
      "if [[ -n ${eligible} ]]; then award; else decline; fi",
      "if [[ $eligible == \"$expected\" ]]; then award; else decline; fi",
      ("if [[ \"${eligible}\" != \"${expected}\" ]]; then award; else decline; "
       "fi"),
  };
  for (size_t t = 0; t < sizeof covered / sizeof *covered; ++t) {
    const char *source = covered[t];
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    unsigned observations = 0, invocations = 0;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      CHECK(!shell_flow_point_contains(&reached, at) ||
            point->kind != SHELL_FLOW_EXIT_TERMINATED);
      if (point->kind == SHELL_FLOW_PREDICATE) {
        ++observations;
        CHECK(point->returning_status == SHELL_STATUS_EITHER);
        CHECK(point->successor_count == 2u);
        shell_dep_scalar_comparison_t comparison;
        CHECK(shell_dep_scalar_string_comparison(&dep.nodes[point->owner].cmd,
                                                 &comparison) == (t >= 3u));
        if (t >= 3u) {
          CHECK(comparison.left_length == 8u &&
                !memcmp(comparison.left, "eligible", 8));
          CHECK(comparison.right_length == 8u &&
                !memcmp(comparison.right, "expected", 8));
          CHECK(comparison.unequal == (t == 4u));
        }
      }
      if (point->kind == SHELL_FLOW_INVOKE &&
          shell_flow_point_contains(&reached, at))
        ++invocations;
    }
    CHECK(observations == 1u && invocations == 2u);
  }
  static const char *const opaque[] = {
      "if [[ $eligible == y* ]]; then award; fi",
      "if [[ $eligible == $expected ]]; then award; fi",
      "if [[ $eligible == \"$PATH\" ]]; then award; fi",
  };
  shell_flow_graph_t graph;
  for (size_t t = 0; t < sizeof opaque / sizeof *opaque; ++t) {
    shell_dep_error_t parsed = shellsplit_test_dep_graph_parse(
        opaque[t], strlen(opaque[t]), "/project", NULL, &dep);
    CHECK(parsed == SHELL_DEP_EPARSE ||
          (parsed == SHELL_DEP_OK && !shell_flow_graph_build(&dep, &graph)));
  }
}

static void exit_visit_count_range_handles_branching_and_cycles(void) {
  shell_flow_graph_t graph = {
      .point_count = 6,
      .points = {{.successor_count = 2, .successor = {3, 4}},
                 {.successor_count = 0},
                 {.successor_count = 0},
                 {.successor_count = 1, .successor = {5}},
                 {.successor_count = 1, .successor = {5}},
                 {.successor_count = 1, .successor = {1}}}};
  shell_flow_point_set_t reached, exits = {0}, must = {0}, may = {0};
  shell_flow_schedule_t schedule;
  shell_flow_visit_count_range_t count;
  shell_flow_point_insert(&exits, 1);
  shell_flow_point_insert(&must, 3);
  shell_flow_point_insert(&may, 3);
  shell_flow_point_insert(&may, 5);
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic);
  shell_flow_visit_count_range(&graph, 0, &schedule, &must, &may, &exits,
                               &count);
  CHECK(count.reached && count.minimum == 0 && count.maximum == 2);
  shell_flow_point_insert(&must, 4);
  shell_flow_point_insert(&may, 4);
  shell_flow_visit_count_range(&graph, 0, &schedule, &must, &may, &exits,
                               &count);
  CHECK(count.reached && count.minimum == 1 && count.maximum == 2);
  graph.points[5].successor_count = 2;
  graph.points[5].successor[1] = 3;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  shell_flow_visit_count_range(&graph, 0, &schedule, &must, &may, &exits,
                               &count);
  CHECK(count.reached && count.minimum == 1 && count.maximum == UINT16_MAX);
  must = may = (shell_flow_point_set_t){0};
  shell_flow_point_insert(&must, 1);
  shell_flow_point_insert(&may, 1);
  shell_flow_visit_count_range(&graph, 0, &schedule, &must, &may, &exits,
                               &count);
  CHECK(count.reached && count.minimum == 1 && count.maximum == 1);
  exits = (shell_flow_point_set_t){0};
  shell_flow_point_insert(&exits, 2);
  shell_flow_visit_count_range(&graph, 0, &schedule, &must, &may, &exits,
                               &count);
  CHECK(!count.reached && !count.minimum && !count.maximum);
  /* A reachable positive cycle that cannot reach the requested exit
   * cannot make its event-count range unbounded. */
  graph.points[0].successor[1] = 2;
  graph.points[5].successor[0] = 5;
  shell_flow_point_insert(&may, 3);
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  shell_flow_visit_count_range(&graph, 0, &schedule, &must, &may, &exits,
                               &count);
  CHECK(count.reached && count.minimum == 0 && count.maximum == 0);
}

static void finite_protocol_checks_each_reached_commit(void) {
  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor_count = 2, .successor = {1, 2}},
                 {.successor_count = 1, .successor = {3}},
                 {.successor_count = 1, .successor = {3}},
                 {.successor_count = 0},
                 {.successor_count = 0}}};
  /* State 3 is forbidden. When committed as one update, both entry and
   * final state are valid. Splitting the update exposes state 3 before
   * restoration at the join. */
  const uint64_t one_step[] = {2, 2, 2, 2};
  const uint64_t interim[] = {8, 8, 8, 8};
  const uint64_t *transfer[] = {NULL, one_step, NULL, one_step, interim};
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_state_observation_t observation = {.always = 8};
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic);
  CHECK(shell_flow_state_violation(&graph, &schedule, 0, 1, observation,
                                   transfer) == SHELL_FLOW_NO_POINT);
  transfer[1] = interim;
  CHECK(shell_flow_state_violation(&graph, &schedule, 0, 1, observation,
                                   transfer) == 1);
  shell_flow_point_set_t checkpoints = {0};
  shell_flow_point_insert(&checkpoints, 3);
  shell_flow_state_observation_t at_end = {.at_selected = 8,
                                           .selected = &checkpoints};
  CHECK(shell_flow_state_violation(&graph, &schedule, 0, 1, at_end, transfer) ==
        SHELL_FLOW_NO_POINT);
  transfer[3] = NULL;
  CHECK(shell_flow_state_violation(&graph, &schedule, 0, 1, at_end, transfer) ==
        3);
  transfer[1] = one_step;
  /* Distinct paired histories merge as state IDs, not as componentwise
   * combinations. Only the exact second input can trigger this row. */
  const uint64_t correlated[] = {1, 2, 8, 8};
  transfer[3] = correlated;
  CHECK(shell_flow_state_violation(&graph, &schedule, 0, 1, observation,
                                   transfer) == SHELL_FLOW_NO_POINT);
  const uint64_t uncertain[] = {2 | 4, 2, 4, 8};
  transfer[1] = uncertain;
  CHECK(shell_flow_state_violation(&graph, &schedule, 0, 1, observation,
                                   transfer) == 3);

  /* Re-enter a transition with a state its own previous visit produced.
   * It must apply the mapping again instead of deduplicating the input. */
  graph.points[1].successor_count = 2;
  graph.points[1].successor[1] = 1;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  const uint64_t advance[] = {2, 4, 8, 8};
  transfer[1] = advance;
  transfer[3] = one_step;
  CHECK(shell_flow_state_violation(&graph, &schedule, 0, 1, observation,
                                   transfer) == 1);
  const uint64_t cut[] = {0, 0, 0, 0};
  transfer[1] = cut;
  CHECK(shell_flow_state_violation(&graph, &schedule, 0, 1, observation,
                                   transfer) == SHELL_FLOW_NO_POINT);
}

static void declared_time_uses_max_for_forks_and_sum_for_sequences(void) {
  shell_flow_graph_t graph = {
      .point_count = 6,
      .points = {{.successor_count = 1, .successor = {1}},
                 {.successor_count = 1, .successor = {2}},
                 {.successor_count = 1, .successor = {3}},
                 {.successor_count = 1, .successor = {4}},
                 {.successor_count = 1, .successor = {5}},
                 {.successor_count = 0}}};
  shell_flow_time_event_t events[] = {{0},
                                      {4, SHELL_FLOW_TIME_LAUNCH},
                                      {5, SHELL_FLOW_TIME_LAUNCH},
                                      {0, SHELL_FLOW_TIME_JOIN_ALL},
                                      {2, SHELL_FLOW_TIME_FOREGROUND},
                                      {0}};
  shell_flow_point_set_t reached, exits = {0};
  shell_flow_schedule_t schedule;
  shell_flow_point_insert(&exits, 5);
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic);
  shell_flow_time_bound_t bound =
      shell_flow_time_bound_ordered(&graph, &schedule.order, events, &exits);
  CHECK(bound.point == 5 && bound.units == 7);
  events[1].kind = events[2].kind = SHELL_FLOW_TIME_FOREGROUND;
  bound =
      shell_flow_time_bound_ordered(&graph, &schedule.order, events, &exits);
  CHECK(bound.point == 5 && bound.units == 11);
  events[1].units = events[2].units = UINT32_MAX;
  bound =
      shell_flow_time_bound_ordered(&graph, &schedule.order, events, &exits);
  CHECK(bound.units == 2 * (uint64_t)UINT32_MAX + 2);

  /* Two equal-phase alternatives never pay both costs. */
  graph.points[0].successor_count = 2;
  graph.points[0].successor[1] = 2;
  graph.points[1].successor[0] = 3;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  bound =
      shell_flow_time_bound_ordered(&graph, &schedule.order, events, &exits);
  CHECK(bound.units == (uint64_t)UINT32_MAX + 2);

  /* Without a join the foreground task overlaps both workers, but a
   * declared whole-work observation still includes their completion. */
  events[1] = (shell_flow_time_event_t){4, SHELL_FLOW_TIME_LAUNCH};
  events[2] = (shell_flow_time_event_t){5, SHELL_FLOW_TIME_LAUNCH};
  events[3].kind = SHELL_FLOW_TIME_NONE;
  bound =
      shell_flow_time_bound_ordered(&graph, &schedule.order, events, &exits);
  CHECK(bound.units == 5);
}

static void declared_time_only_charges_cycles_with_a_serial_dependency(void) {
  shell_flow_graph_t graph = {
      .point_count = 6,
      .points = {{.successor_count = 1, .successor = {1}},
                 {.successor_count = 1, .successor = {2}},
                 {.successor_count = 1, .successor = {3}},
                 {.successor_count = 2, .successor = {2, 4}},
                 {.successor_count = 1, .successor = {5}},
                 {.successor_count = 0}}};
  shell_flow_time_event_t events[] = {
      {0}, {8, SHELL_FLOW_TIME_LAUNCH},     {4, SHELL_FLOW_TIME_LAUNCH},
      {0}, {2, SHELL_FLOW_TIME_FOREGROUND}, {0}};
  shell_flow_point_set_t reached, exits = {0};
  shell_flow_schedule_t schedule;
  shell_flow_point_insert(&exits, 5);
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  shell_flow_time_bound_t bound =
      shell_flow_time_bound(&graph, &schedule, events, &exits);
  CHECK(bound.point == 5 && bound.units == 8);
  events[3].kind = SHELL_FLOW_TIME_JOIN_ALL;
  bound = shell_flow_time_bound(&graph, &schedule, events, &exits);
  CHECK(bound.units == UINT64_MAX);

  /* The first iteration may consume the incoming task; repeating a
   * zero-duration fork and join does not multiply that work. */
  events[2].units = 0;
  bound = shell_flow_time_bound(&graph, &schedule, events, &exits);
  CHECK(bound.units == 10);
  events[2] = (shell_flow_time_event_t){1, SHELL_FLOW_TIME_FOREGROUND};
  bound = shell_flow_time_bound(&graph, &schedule, events, &exits);
  CHECK(bound.units == UINT64_MAX);

  /* A positive cycle outside the observed continuation is irrelevant. */
  graph.points[0].successor_count = 2;
  graph.points[0].successor[1] = 4;
  graph.points[3].successor_count = 1;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  bound = shell_flow_time_bound(&graph, &schedule, events, &exits);
  CHECK(bound.point == 5 && bound.units == 2);
}

static void decimal_capture_origin_tracks_overwrite_clear_and_merge(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script, *value;
    shell_dep_capture_state_t state;
  } cases[] = {
      {"[[ inv42 =~ inv([0123456789]+) ]]; :; inspect", "42",
       SHELL_DEP_CAPTURE_SET},
      {"[[ inv42 =~ inv([0123456789]+) ]]; "
       "[[ zone7 =~ zone([0123456789]+) ]]; inspect",
       "7", SHELL_DEP_CAPTURE_SET},
      {"[[ inv42 =~ inv([0123456789]+) ]]; "
       "[[ ! zone7 =~ inv([0123456789]+) ]]; inspect",
       NULL, SHELL_DEP_CAPTURE_CLEARED},
      {"[[ inv42 =~ inv([0123456789]+) ]]; "
       "( [[ zone7 =~ zone([0123456789]+) ]] ); inspect",
       "42", SHELL_DEP_CAPTURE_SET},
      {"[[ inv42 =~ inv([0123456789]+) ]]; "
       "if probe; then [[ zone7 =~ zone([0123456789]+) ]]; fi; inspect",
       NULL, SHELL_DEP_CAPTURE_UNPROVED},
      {"[[ inv42 =~ inv([0123456789]+) ]]; "
       "if [[ '' == \"$flag\" ]]; then :; fi; inspect",
       "42", SHELL_DEP_CAPTURE_SET},
      {"[[ inv42 =~ ^inv([4420]+)$ ]]; inspect", "42", SHELL_DEP_CAPTURE_SET},
      {"[[ inv427 =~ ^inv([024]+)7$ ]]; inspect", "42", SHELL_DEP_CAPTURE_SET},
      {"[[ inv42 =~ inv([024]+) ]]; [[ zone7 =~ ^zone([024]+)$ ]]; inspect",
       NULL, SHELL_DEP_CAPTURE_CLEARED},
      {"[[ 'invoice inv42 US' =~ inv([024]+) ]]; inspect", "42",
       SHELL_DEP_CAPTURE_SET},
      {"[[ \"invoice inv42 US\" =~ inv([024]+) ]]; inspect", "42",
       SHELL_DEP_CAPTURE_SET},
      {"[[ 'none here' =~ inv([024]+) ]]; inspect", NULL,
       SHELL_DEP_CAPTURE_CLEARED},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached;
    shell_flow_schedule_t schedule;
    uint16_t origins[SHELL_FLOW_MAX_POINTS];
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    shell_flow_decimal_capture_origins(&dep, &graph, &schedule, origins);
    unsigned found = 0;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if (point->kind != SHELL_FLOW_INVOKE ||
          !shell_flow_point_contains(&reached, at))
        continue;
      const shell_dep_cmd_t *cmd = &dep.nodes[point->owner].cmd;
      if (cmd->token_lens[0] != 7u || memcmp(cmd->tokens[0], "inspect", 7u))
        continue;
      ++found;
      shell_dep_capture_state_t state = SHELL_DEP_CAPTURE_UNPROVED;
      const char *bytes;
      size_t length;
      uint16_t from = origins[at];
      if (from < graph.point_count &&
          graph.points[from].kind == SHELL_FLOW_PREDICATE)
        state = shell_dep_decimal_capture_slot(
            &dep.nodes[graph.points[from].owner].cmd, 1, &bytes, &length);
      CHECK(state == cases[t].state);
      if (state == SHELL_DEP_CAPTURE_SET)
        CHECK(length == strlen(cases[t].value) &&
              !memcmp(bytes, cases[t].value, length));
    }
    CHECK(found == 1u);
  }
}

static void tested_context_follows_normalized_lists(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source, *tested;
  } cases[] = {
      {"first && second || third; fourth", "1100"},
      {"if first; second; then third; else fourth; fi; fifth", "11000"},
      {"{ first; second; } && third; fourth", "1100"},
      {"( first; second; ) || third; fourth", "1100"},
      {"! ! first; second", "00"},
      {"! first; second", "10"},
      {"! { first; second; }; third", "110"},
      {"if first; then second; else third; fi && fourth", "1110"},
      {"first; if second; then third; elif fourth; then fifth; else sixth; fi",
       "010100"},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    size_t n = strlen(cases[j].source);
    CHECK(shellsplit_test_dep_graph_parse(cases[j].source, n, "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t flow;
    CHECK(shell_flow_graph_build(&dep, &flow));
    size_t k = 0;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      if (dep.nodes[owner].type != SHELL_NODE_CMD)
        continue;
      CHECK(k < strlen(cases[j].tested));
      CHECK(shell_flow_stage_test_context(&flow, owner) ==
            (cases[j].tested[k++] == '1' ? SHELL_FLOW_TEST_CONTEXT_TESTED
                                         : SHELL_FLOW_TEST_CONTEXT_UNTESTED));
    }
    CHECK(k == strlen(cases[j].tested));
    CHECK(shell_flow_stage_test_context(&flow, UINT32_MAX) ==
          SHELL_FLOW_TEST_CONTEXT_UNKNOWN);
  }
}

static void tested_context_keeps_pipeline_members_separate(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    shell_flow_test_context_t aggregate, tail;
  } cases[] = {
      {"[[ z == z ]] | [[ a == b ]]", SHELL_FLOW_TEST_CONTEXT_UNTESTED,
       SHELL_FLOW_TEST_CONTEXT_UNTESTED},
      {"[[ z == z ]] | [[ a == b ]] && next", SHELL_FLOW_TEST_CONTEXT_TESTED,
       SHELL_FLOW_TEST_CONTEXT_TESTED},
      {"! ! [[ z == z ]] | [[ a == b ]]", SHELL_FLOW_TEST_CONTEXT_UNTESTED,
       SHELL_FLOW_TEST_CONTEXT_UNTESTED},
      {"! [[ z == z ]] | [[ a == b ]]", SHELL_FLOW_TEST_CONTEXT_TESTED,
       SHELL_FLOW_TEST_CONTEXT_TESTED},
      {"if [[ z == z ]] | [[ a == b ]]; then next; fi",
       SHELL_FLOW_TEST_CONTEXT_TESTED, SHELL_FLOW_TEST_CONTEXT_TESTED},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    size_t n = strlen(cases[j].source);
    CHECK(shellsplit_test_dep_graph_parse(cases[j].source, n, "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t flow;
    CHECK(shell_flow_graph_build(&dep, &flow));
    bool head = false, tail = false;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      if (dep.nodes[owner].type != SHELL_NODE_CMD ||
          !dep.nodes[owner].cmd.status_pipeline)
        continue;
      if (dep.nodes[owner].cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_HEAD) {
        CHECK(!head && shell_flow_stage_test_context(&flow, owner) ==
                           cases[j].aggregate);
        CHECK(shell_flow_command_test_context(&flow, owner) ==
              SHELL_FLOW_TEST_CONTEXT_TESTED);
        head = true;
      } else {
        CHECK(!tail && shell_flow_stage_test_context(&flow, owner) ==
                           SHELL_FLOW_TEST_CONTEXT_UNKNOWN);
        CHECK(shell_flow_command_test_context(&flow, owner) == cases[j].tail);
        tail = true;
      }
    }
    CHECK(head && tail);
  }
}

static void decimal_capture_agreement_keeps_recipe_not_occurrence(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    bool agreement;
  } cases[] = {
      {"if probe; then [[ inv42 =~ inv([024]+) ]]; "
       "else [[ 'inv42' =~ inv([024]+) ]]; fi; inspect",
       true},
      {"if probe; then [[ inv42 =~ inv([024]+) ]]; "
       "else [[ ! inv42 =~ inv([024]+) ]]; fi; inspect",
       true},
      {"if probe; then [[ inv42 =~ inv([024]+) ]]; "
       "else [[ inv44 =~ inv([024]+) ]]; fi; inspect",
       false},
      {"if probe; then [[ inv42 =~ inv([024]+) ]]; "
       "else [[ inv42 =~ inv([420]+) ]]; fi; inspect",
       false},
      {"if probe; then [[ inv42 =~ inv([024]+) ]]; else :; fi; inspect", false},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(cases[j].source,
                                          strlen(cases[j].source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached;
    shell_flow_schedule_t schedule;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    uint16_t exact[SHELL_FLOW_MAX_POINTS], recipe[SHELL_FLOW_MAX_POINTS];
    shell_flow_decimal_capture_origins(&dep, &graph, &schedule, exact);
    shell_flow_decimal_capture_agreement(&dep, &graph, &schedule, recipe);
    unsigned found = 0;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if (point->kind != SHELL_FLOW_INVOKE ||
          !shell_flow_point_contains(&reached, at))
        continue;
      const shell_dep_cmd_t *cmd = &dep.nodes[point->owner].cmd;
      if (cmd->token_lens[0] != 7u || memcmp(cmd->tokens[0], "inspect", 7u))
        continue;
      ++found;
      CHECK(exact[at] == SHELL_FLOW_MIXED_ORIGIN);
      if (cases[j].agreement) {
        const char *value;
        size_t length;
        CHECK(recipe[at] < graph.point_count);
        CHECK(shell_dep_decimal_capture_slot(
                  &dep.nodes[graph.points[recipe[at]].owner].cmd, 1u, &value,
                  &length) == SHELL_DEP_CAPTURE_SET);
        CHECK(length == 2u && !memcmp(value, "42", 2u));
      } else {
        CHECK(recipe[at] == SHELL_FLOW_MIXED_ORIGIN);
      }
    }
    CHECK(found == 1u);
  }
}

static void barrier_origins_split_only_definite_wait_epochs(void) {
  shell_flow_graph_t graph = {
      .point_count = 8,
      .points = {{.successor_count = 2, .successor = {1, 2}},
                 {.successor_count = 1, .successor = {3}},
                 {.successor_count = 1, .successor = {3}},
                 {.successor_count = 1, .successor = {4}},
                 {.successor_count = 1, .successor = {5}},
                 {.successor_count = 1, .successor = {6}},
                 {.successor_count = 0},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached, barriers = {0};
  shell_flow_schedule_t schedule;
  uint16_t origin[8];
  shell_flow_point_insert(&barriers, 1);
  shell_flow_point_insert(&barriers, 4);
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  shell_flow_barrier_origin_index(&graph, &schedule, 0, &barriers, origin);
  CHECK(origin[1] == 0 && origin[2] == 0);
  CHECK(origin[3] == SHELL_FLOW_MIXED_ORIGIN);
  CHECK(origin[4] == SHELL_FLOW_MIXED_ORIGIN && origin[5] == 4 &&
        origin[6] == 4);
  CHECK(origin[7] == SHELL_FLOW_NO_POINT);

  /* After a loop backedge merges the entry epoch with the later one,
   * the next definite barrier still loses no precision on its outgoing lane. */
  graph.points[6].successor_count = 1;
  graph.points[6].successor[0] = 0;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  shell_flow_barrier_origin_index(&graph, &schedule, 0, &barriers, origin);
  CHECK(origin[0] == SHELL_FLOW_MIXED_ORIGIN &&
        origin[2] == SHELL_FLOW_MIXED_ORIGIN);
  CHECK(origin[4] == SHELL_FLOW_MIXED_ORIGIN && origin[5] == 4 &&
        origin[6] == 4);
  CHECK(origin[7] == SHELL_FLOW_NO_POINT);
}

static void prefix_visit_count_excludes_only_the_final_encounter(void) {
  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor_count = 1, .successor = {1}},
                 {.successor_count = 1, .successor = {2}},
                 {.successor_count = 1, .successor = {3}},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached, exits = {0}, visits = {0};
  shell_flow_point_insert(&exits, 1);
  shell_flow_point_insert(&exits, 3);
  shell_flow_point_insert(&visits, 1);
  shell_flow_point_insert(&visits, 3);
  shell_flow_schedule_t schedule;
  shell_flow_visit_count_range_t count;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  shell_flow_prefix_count_range(&graph, 0, &schedule, &visits, &visits, &exits,
                                &count);
  CHECK(count.reached && count.minimum == 0 && count.maximum == 1);

  /* A cycle without any visits does not change the count, but adding a
   * back edge to the counted checkpoint makes the upper bound unbounded. */
  graph.points[2].successor_count = 2;
  for (uint16_t target = 2; target > 0; --target) {
    graph.points[2].successor[1] = target;
    shell_flow_forward_index(&graph, 0, &reached);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    CHECK(!schedule.acyclic);
    shell_flow_prefix_count_range(&graph, 0, &schedule, &visits, &visits,
                                  &exits, &count);
    CHECK(count.reached && count.minimum == 0 &&
          count.maximum == (target == 2 ? 1 : UINT16_MAX));
  }
}

static void literal_brace_products_keep_each_tuple(void) {
  static shell_dep_graph_t dep;
  static const char *const first[] = {"east-small", "east-large", "west-small",
                                      "west-large"};
  static const char *const duplicate[] = {"pre-a.x", "pre-a.x", "pre-b.x"};
  static const struct {
    const char *script;
    const char *const *expect;
    size_t count;
  } cases[] = {
      {"provision {east,west}-{small,large}", first, 4},
      {"provision pre-{a,a,b}.x", duplicate, 3},
      {"provision '{a,b}-{1,2}'", NULL, 0},
      {"provision {a,{b,c}}-{1,2}", NULL, 0},
      {"provision {1..5}", NULL, 0},
      {"provision {a,}-{1,2}", NULL, 0},
      {"provision {a,b}-$suffix", NULL, 0},
      {"provision {a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}", NULL, 0},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    brace_product_expectation_t product = {.expected = cases[t].expect,
                                           .count = cases[t].count};
    size_t fields = 99;
    CHECK(shell_dep_visit_literal_brace_argument(
              &dep, 0, 1, expect_brace_product_field, &product, &fields) ==
          (cases[t].count != 0u));
    CHECK(product.seen == cases[t].count);
    CHECK(fields == (cases[t].count ? cases[t].count : 99u));
    if (cases[t].count) {
      product.seen = 0;
      product.stop = true;
      CHECK(!shell_dep_visit_literal_brace_argument(
          &dep, 0, 1, expect_brace_product_field, &product, NULL));
      CHECK(product.seen == 1u);
    }
  }
}

static void capture_replay_counts_loss_and_literal_replacement(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script;
    size_t trailing, restored, prefix, captured;
    bool covered;
  } cases[] = {
      {"v=$(printf 'row\\n'); printf '%s' \"$v\" >fixture", 1, 0, 0, 3, true},
      {"v=$(printf 'row\\n\\n'); printf '%s\\n' \"$v\" >fixture", 2, 1, 0, 3,
       true},
      {"printf '%s\\n\\n' \"$(printf 'row\\n\\n')\" >fixture", 2, 2, 0, 3,
       true},
      {"printf '%s' \"$(printf 'row')\"", 0, 0, 0, 3, true},
      {"printf '%s' \"$(printf 'one\\n'; printf 'two\\n')\"", 0, 0, 0, 3,
       false},
      {"printf '%s' \"front$(printf 'row\\n')\"", 0, 0, 0, 3, false},
      {"printf '%s' $(printf 'row\\n')", 0, 0, 0, 3, false},
      {"printf '%s' \"$(printf 'row\\n')\" more", 0, 0, 0, 3, false},
      {"printf '%sX' \"$(printf 'row\\n')\"", 0, 0, 0, 3, false},
      {"v=$(printf 'row\\n'); work; printf '%s' \"$v\"", 0, 0, 0, 3, false},
      {"v=$(printf 'row\\n'); printf '%s' \"$other\"", 0, 0, 0, 3, false},
      {"cat <(printf 'row\\n')", 0, 0, 0, 3, false},
      {"printf 'row\\n' | cat", 0, 0, 0, 3, false},
      {"printf 'hdr\\n%s\\n' \"$(printf 'row\\n\\n')\"", 2, 1, 1, 3, true},
      {"printf 'hdr\\n%s\\n' \"$(printf '\\n\\n')\"", 2, 1, 1, 0, true},
      {"printf 'hdr%s%s' \"$(printf 'row\\n')\"", 0, 0, 0, 3, false},
      {"printf '%s%s\\n' $'hdr\\n' \"$(printf '\\n\\n')\"", 2, 1, 1, 0, true},
      {"printf '%s%s\\n' hdr \"$(printf 'row\\n\\n')\"", 2, 1, 0, 3, true},
      {"printf '%s%s\\n' \"$hdr\" \"$(printf 'row\\n\\n')\"", 0, 0, 0, 0,
       false},
      {"v=$(printf 'row\\n'); :; true; :; printf '%s' \"$v\"", 1, 0, 0, 3,
       true},
      {"v=$(printf 'row\\n'); v=other :; printf '%s' \"$v\"", 0, 0, 0, 0,
       false},
      {"v=$(printf 'row\\n'); : >file; printf '%s' \"$v\"", 0, 0, 0, 0, false},
      {"v=$(printf 'row\\n'); true && printf '%s' \"$v\"", 0, 0, 0, 0, false},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_dep_capture_relay_index_t relays;
    shell_dep_capture_relay_index_build(&dep, &relays);
    unsigned found = 0;
    for (uint32_t e = 0; e < dep.edge_count; ++e) {
      shell_dep_printf_capture_replay_t replay;
      if (!shell_dep_printf_capture_replay(&dep, &relays, e, &replay))
        continue;
      ++found;
      CHECK(replay.appended_newlines == cases[t].restored);
      CHECK(replay.prefix_final_newlines == cases[t].prefix);
      shell_dep_text_extent_t output, captured;
      CHECK(shell_dep_printf_literal_extent(&dep, dep.edges[e].from, &output));
      CHECK(output.trailing_newlines == cases[t].trailing);
      CHECK(shell_dep_capture_trim_text_extent(output, &captured));
      CHECK(captured.bytes == cases[t].captured && !captured.trailing_newlines);
      CHECK(replay.receiver < dep.node_count);
    }
    if (found != (unsigned)cases[t].covered)
      fprintf(stderr, "capture replay coverage mismatch: %s (%u)\n", source,
              found);
    CHECK(found == (unsigned)cases[t].covered);
  }
  shell_dep_text_extent_t extent = {99, 99};
  CHECK(!shell_dep_capture_trim_text_extent((shell_dep_text_extent_t){2, 3},
                                            &extent));
  CHECK(extent.bytes == 99 && extent.trailing_newlines == 99);
}

static void temporary_empty_ifs_read_keeps_literal_inline_setup(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    bool covered;
  } cases[] = {
      {"IFS= read -r item <<< record || ingest \"$item\"", true},
      {"IFS= read -r item <<'END'\n\trow\nEND", true},
      {"IFS= read -r item <<< \"$input\" || ingest \"$item\"", false},
      {"IFS= EXTRA=other read -r item <<< record", false},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    shell_flow_graph_t graph;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &graph) == cases[t].covered);
    if (!cases[t].covered)
      continue;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &phases);
    CHECK(phases.setup_count == 1u);
    uint8_t owner = graph.points[phases.setup[0]].owner;
    CHECK(dep.nodes[owner].cmd.read_input_origin_local);
    bool raw_failure = false;
    for (uint16_t at = 0; at < phases.failure_count; ++at)
      raw_failure |= graph.points[phases.failure[at]].owner == owner;
    CHECK(raw_failure);
  }
}

static void read_literal_process_separates_setup_and_private_writer(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    bool covered;
  } cases[] = {
      {"IFS= read -r item < <(printf record) || ingest \"$item\"", true},
      {"read -r item < <(printf 'row\\n')", true},
      {"read -r item < <(printf a; printf b)", false},
      {"read -r item < <(echo record)", true},
      {"read -r item < <(/bin/echo record)", false},
      {"read -r item < <(printf '%s' record)", true},
      {"read -r item < <(printf '%s' \"$dynamic\")", false},
      {"read -r item < <(printf record) <list", false},
      {"read -r item < <(printf record) 2>log", false},
      {"exec 3< <(printf record); read -r item <&3", false},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    shell_flow_graph_t graph;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    bool covered = shell_flow_graph_build(&dep, &graph);
    if (covered != cases[t].covered)
      fprintf(stderr, "literal process control coverage mismatch: %s\n",
              source);
    CHECK(covered == cases[t].covered);
    if (!covered)
      continue;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &phases);
    CHECK(phases.setup_count == 1u);
    uint8_t reader = graph.points[phases.setup[0]].owner;
    uint8_t writer = dep.nodes[reader].cmd.read_input_local_process_source - 1u;
    CHECK(shell_flow_command_invocation_status(&phases, writer) ==
          SHELL_FLOW_INVOCATION_UNMODELED);
    CHECK(shell_flow_command_invocation_status(&phases, reader) ==
          SHELL_FLOW_INVOCATION_REACHED);
    bool raw_failure = false;
    for (uint16_t at = 0; at < phases.failure_count; ++at)
      raw_failure |= graph.points[phases.failure[at]].owner == reader;
    CHECK(raw_failure);
  }
}

static void literal_printf_extent_keeps_the_final_newline_run(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script;
    size_t bytes, final_lf;
    bool covered;
  } cases[] = {
      {"printf 'row\\n\\n' >fixture", 5, 2, true},
      {"printf 'ro\\nw\\n'", 5, 1, true},
      {"printf -- '-%%\\n'", 3, 1, true},
      {"printf 'row\\012\\12'", 5, 2, true},
      {"printf 'a\\0123\\12'", 4, 1, true},
      {"printf '\\401\\12'", 2, 1, true},
      {"printf '\\400'", 0, 0, false},
      {"printf 'row\\x0a\\xA'", 5, 2, true},
      {"printf 'a\\xAg\\x0a'", 4, 1, true},
      {"printf '\\x25%%\\xA'", 3, 1, true},
      {"printf '\\x00'", 0, 0, false},
      {"printf 'row\\r\\n\\t'", 6, 0, true},
      {"builtin printf 'row\\n'", 4, 1, true},
      {"printf ''", 0, 0, true},
      {"printf 'éé\\n'", 5, 1, true},
      {"printf '%s\\n' row", 4, 1, true},
      {"printf -- '--[%s]\\n' 'a b'", 8, 1, true},
      {"printf '%s' $'row\\n\\n'", 5, 2, true},
      {"printf '%s\\n' \"$dynamic\"", 0, 0, false},
      {"printf '%2s' row", 0, 0, false},
      {"printf '%s' ~", 0, 0, false},
      {"printf ~", 0, 0, false},
      {"printf '%s:%s' row", 4, 0, true},
      {"printf '%s:%s\\n' row value", 10, 1, true},
      {"printf '<%s:%s>' '' 'abc'", 6, 0, true},
      {"printf '%s:%s' row \"$other\"", 0, 0, false},
      {"printf '%s\\n' row other", 10, 1, true},
      {"printf '[%s:%s]\\n' a b c", 11, 1, true},
      {"printf '%s\\n' '' '' ''", 3, 3, true},
      {"printf '%s\\n' 'a' \"$dynamic\"", 0, 0, false},
      {"printf '%s\\n'", 1, 1, true},
      {"printf '%s'", 0, 0, true},
      {"printf '%s=%s\\n' label", 7, 1, true},
      {"printf '%n'", 0, 0, false},
      {"printf '%b' 'row\\n'", 0, 0, false},
      {"printf 'row\\000'", 0, 0, false},
      {"printf \"$format\"", 0, 0, false},
      {"printf -v v 'row\\n'", 0, 0, false},
      {"/usr/bin/printf 'row\\n'", 0, 0, false},
      {"printf '%b\\n' row", 4, 1, true},
      {"printf '%b' $'row\\n\\n'", 5, 2, true},
      {"printf '%b:%s\\n' a b c d", 8, 1, true},
      {"printf '%b:%s\\n' a b 'c\\c' d", 0, 0, false},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_dep_text_extent_t extent = {99, 99};
    if (shell_dep_printf_literal_extent(&dep, 0, &extent) != cases[t].covered) {
      fprintf(stderr, "literal extent coverage mismatch: %s\n", source);
      CHECK(false);
    }
    CHECK(extent.bytes == (cases[t].covered ? cases[t].bytes : 99));
    CHECK(extent.trailing_newlines ==
          (cases[t].covered ? cases[t].final_lf : 99));
  }
}

static void literal_printf_assignment_has_no_stdout_extent(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    size_t bytes, final_lf;
    bool covered;
  } cases[] = {
      {"printf -v target 'red\\n'", 4u, 1u, true},
      {"printf -v target -- '-%s' red", 4u, 0u, true},
      {"builtin printf -v target '%s\\n' a b", 4u, 1u, true},
      {"printf -v target ''", 0u, 0u, true},
      {"printf -v 'target[0]' 'red'", 0u, 0u, false},
      {"printf -v LC_ALL C", 0u, 0u, false},
      {"printf -v \"$name\" red", 0u, 0u, false},
      {"printf -v target \"$format\"", 0u, 0u, false},
      {"printf -v target '%s' \"$data\"", 0u, 0u, false},
      {"printf -v target --", 0u, 0u, false},
      {"/usr/bin/printf -v target red", 0u, 0u, false},
      {"printf -v 'target' red", 3u, 0u, true},
      {"printf -v \"target\" red", 3u, 0u, true},
      {"printf -v $'target' red", 3u, 0u, true},
      {"printf -v \"tar\"'get' red", 0u, 0u, false},
      {"printf -vtarget red", 3u, 0u, true},
      {"printf '-vtarget' red", 3u, 0u, true},
      {"printf -v earlier -v target -- '-%s' red", 4u, 0u, true},
      {"printf -- -vtarget red", 0u, 0u, false},
      {"printf -vtarget --", 0u, 0u, false},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    const char *source = cases[j].source;
    shell_dep_error_t parsed = shellsplit_test_dep_graph_parse(
        source, strlen(source), "/project", NULL, &dep);
    if (!cases[j].covered &&
        (parsed == SHELL_DEP_EPARSE || parsed == SHELL_DEP_EUNMODELED))
      continue; /* A semantic refusal cannot expose an assignment request. */
    CHECK(parsed == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_dep_printf_literal_assignment_t evidence = {
        .name_length = 113u, .rendered = {.bytes = 137u}};
    bool extent_known = !cases[j].covered;
    bool request = cases[j].covered || strstr(source, "target '%s'") != NULL;
    CHECK(shell_dep_printf_assignment_evidence(&dep, 0u, &evidence,
                                               &extent_known) == request);
    if (!request) {
      CHECK(extent_known && evidence.name_length == 113u &&
            evidence.rendered.bytes == 137u);
    } else {
      CHECK(extent_known == cases[j].covered && evidence.name_length == 6u &&
            !memcmp(evidence.name, "target", 6u));
      if (extent_known)
        CHECK(evidence.rendered.bytes == cases[j].bytes &&
              evidence.rendered.trailing_newlines == cases[j].final_lf);
    }
    shell_dep_printf_literal_assignment_t out = {.name_length = 99u};
    CHECK(shell_dep_printf_literal_assignment(&dep, 0u, &out) ==
          cases[j].covered);
    if (!cases[j].covered) {
      CHECK(out.name_length == 99u);
      continue;
    }
    CHECK(out.name_length == 6u && !memcmp(out.name, "target", 6u));
    CHECK(out.rendered.bytes == cases[j].bytes &&
          out.rendered.trailing_newlines == cases[j].final_lf);
    shell_dep_text_extent_t stdout_extent;
    CHECK(!shell_dep_literal_stdout_extent(&dep, 0u, &stdout_extent));
  }
}

static void
printf_assignment_request_is_independent_of_quoted_string_data(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    bool covered;
  } cases[] = {
      {"printf -v scratch '%s' \"$value\"", true},
      {"printf -v scratch '%s:%s' \"$value\" literal", true},
      {"printf -v scratch '%b' \"$value\"", false},
      {"printf -v scratch \"$format\" \"$value\"", false},
      {"printf -v scratch '%s' \"$@\"", false},
      {"printf -v scratch '%s' \"${value:-fallback}\"", false},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    const char *source = cases[j].source;
    shell_dep_error_t parsed = shellsplit_test_dep_graph_parse(
        source, strlen(source), "/project", NULL, &dep);
    if (!cases[j].covered &&
        (parsed == SHELL_DEP_EPARSE || parsed == SHELL_DEP_EUNMODELED))
      continue;
    CHECK(parsed == SHELL_DEP_OK);
    shell_dep_printf_assignment_request_t out = {.name_length = 99u};
    CHECK(shell_dep_printf_assignment_request(&dep, 0u, &out) ==
          cases[j].covered);
    CHECK(out.name_length == (cases[j].covered ? 7u : 99u));
    if (cases[j].covered) {
      CHECK(!memcmp(out.name, "scratch", 7u));
      shell_dep_printf_literal_assignment_t value;
      CHECK(!shell_dep_printf_literal_assignment(&dep, 0u, &value));
    }
  }
}

static void literal_stdout_extent_recognizes_exact_echo_fields(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script;
    size_t bytes, final_lf;
    bool covered;
  } cases[] = {
      {"echo '' ''", 2, 1, true},
      {"command echo row $'tail\\n\\n'", 11, 3, true},
      {"echo", 1, 1, true},
      {"echo -n row", 0, 0, false},
      {"echo 'row\\n'", 0, 0, false},
      {"echo \"$row\"", 0, 0, false},
      {"/bin/echo row", 0, 0, false},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    const char *source = cases[j].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_dep_text_extent_t out = {99u, 99u};
    CHECK(shell_dep_literal_stdout_extent(&dep, 0u, &out) == cases[j].covered);
    CHECK(out.bytes == (cases[j].covered ? cases[j].bytes : 99u));
    CHECK(out.trailing_newlines ==
          (cases[j].covered ? cases[j].final_lf : 99u));
  }
}

static void literal_printf_first_line_uses_the_same_escaped_bytes(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    size_t bytes;
    bool newline, covered;
  } cases[] = {
      {"printf 'row\\x0arest'", 3, true, true},
      {"printf 'row\\xA'", 3, true, true},
      {"printf '\\xA%%tail'", 0, true, true},
      {"printf 'row\\012rest'", 3, true, true},
      {"printf 'row\\12'", 3, true, true},
      {"printf '\\12%%tail'", 0, true, true},
      {"printf 'unterminated'", 12, false, true},
      {"printf 'a%%b\\nrest'", 3, true, true},
      {"command printf -- '-\\n\\n'", 1, true, true},
      {"printf '\\nrow'", 0, true, true},
      {"printf ''", 0, false, true},
      {"printf 'é\\n'", 2, true, true},
      {"printf '%s' value", 5, false, true},
      {"printf 'prefix:%s' $'row\\ntail'", 10, true, true},
      {"printf '%s:%s\\n' '' value", 6, true, true},
      {"printf '%s:%s' $'row\\nlater' other", 3, true, true},
      {"printf '%s\\n' '' later", 0, true, true},
      {"printf '<<%s>>' a b", 10, false, true},
      {"printf '\\000'", 0, false, false},
      {"/usr/bin/printf 'row\\n'", 0, false, false},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_dep_text_first_line_t line = {.bytes = 99u};
    CHECK(shell_dep_printf_literal_first_line(&dep, 0, &line) ==
          cases[t].covered);
    CHECK(line.bytes == (cases[t].covered ? cases[t].bytes : 99u));
    CHECK(line.newline == cases[t].newline);
  }
}

static void printf_string_cycle_counts_supplied_fields(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script;
    unsigned width, supplied, missing;
  } cases[] = {
      {"printf '%s=%s\\n' a 1 b 2 | settings_import", 2, 4, 0},
      {"printf '%s=%s\\n' a 1 b | settings_import", 2, 3, 1},
      {"printf '%s=%s\\n'", 2, 0, 2},
      {"builtin printf -- '-%%:%s=%s' a ''", 2, 2, 0},
      {"printf '%%s:%s\\x25%s' a", 2, 1, 1},
      {"printf '\\%s=%s\\n' a \"$value\"", 2, 2, 0},
      {"printf '%s=%s' a \"$@\"", 0, 0, 0},
      {"printf '%s=%s' a $value", 0, 0, 0},
      {"printf '%s=%s' a *", 0, 0, 0},
      {"printf '%s=%s' a {one,two}", 0, 0, 0},
      {"printf '%s=%s' a ~", 0, 0, 0},
      {"printf '%6s=%s' a b", 0, 0, 0},
      {"printf '%s=%b' a b", 0, 0, 0},
      {"printf '%s=%s%' a b", 0, 0, 0},
      {"printf -v value '%s=%s' a b", 0, 0, 0},
      {"/usr/bin/printf '%s=%s' a b", 0, 0, 0},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(dep.nodes[0].type == SHELL_NODE_CMD);
    shell_dep_printf_string_cycle_t cycle = {999, 999, 999};
    bool known = shell_dep_printf_string_cycle(&dep, 0, &cycle);
    if (known != (cases[t].width > 0))
      fprintf(stderr, "cycle coverage mismatch: %s (%u)\n", source, known);
    CHECK(known == (cases[t].width > 0));
    if (known) {
      CHECK(cycle.fields == cases[t].width);
      CHECK(cycle.supplied == cases[t].supplied);
      CHECK(cycle.missing == cases[t].missing);
    } else {
      CHECK(cycle.fields == 999 && cycle.supplied == 999 &&
            cycle.missing == 999);
    }
  }
}

static void launch_literal_heredoc(void) {
  static const struct {
    const char *script, *logical;
    bool capture;
  } cases[] = {
      {"worker <<'END'\nall:\n\trun\nEND\n", "all:\n\trun\n", true},
      {"worker <<-'END'\nall:\n\trun\nEND\n", "all:\nrun\n", true},
      {"worker 3<<'END' 0<&3\na\nEND\n", "a\n", true},
      {"worker <<'A' <<'B'\nold\nA\nnew\nB\n", "new\n", true},
      {"worker <<'END' <other\na\nEND\n", NULL, true},
      {"worker <<END\n$value\nEND\n", NULL, true},
      {"worker <<<literal", NULL, true},
      {"worker <<'END'\na\nEND\n", NULL, false},
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
    limits.capture_launch_stdin = cases[t].capture;
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          &limits, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    unsigned owners = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      const shell_dep_node_t *node = &graph.nodes[i];
      if (node->type != SHELL_NODE_CMD || !node->cmd.token_count ||
          node->cmd.token_lens[0] != 6 ||
          memcmp(node->cmd.tokens[0], "worker", 6))
        continue;
      ++owners;
      uint8_t document = shell_dep_launch_literal_stdin(&node->cmd);
      CHECK((document != 0) == (cases[t].logical != NULL));
      if (!document)
        continue;
      char buffer[32];
      size_t length;
      CHECK(shell_dep_doc_write_content(&graph.nodes[document - 1u].doc, buffer,
                                        sizeof buffer, &length));
      CHECK(length == strlen(cases[t].logical) &&
            !memcmp(buffer, cases[t].logical, length));
    }
    CHECK(owners == 1);
  }
}

static void launch_stdin_original_file(void) {
  static const struct {
    const char *script;
    bool same;
  } cases[] = {
      {"worker <data; worker <data", false},
      {"exec 3<data || exit; worker <&3; worker <&3", true},
      {"exec 3<data || exit; worker <&3; exec 3<data || exit; worker <&3",
       false},
      {"worker <./data; worker <data", false},
  };
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *script = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                          &limits, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    uint8_t original = 0;
    unsigned subjects = 0;
    for (uint32_t owner = 0; owner < graph.node_count; ++owner) {
      const shell_dep_node_t *node = &graph.nodes[owner];
      if (node->type != SHELL_NODE_CMD || !node->cmd.token_count ||
          node->cmd.token_lens[0] != 6 ||
          memcmp(node->cmd.tokens[0], "worker", 6))
        continue;
      CHECK(node->cmd.launch_stdin_routes == SHELL_DEP_LAUNCH_STDIN_FILE);
      CHECK(node->cmd.launch_stdin_file &&
            node->cmd.launch_stdin_origin_document);
      if (subjects++)
        CHECK((original == node->cmd.launch_stdin_origin_document) ==
              cases[t].same);
      else
        original = node->cmd.launch_stdin_origin_document;
    }
    CHECK(subjects == 2);
  }
}

static void incoming_stdin_copy_is_setup(void) {
  static const struct {
    const char *script;
    bool capture, covered;
  } cases[] = {
      {"exec 3<data || exit; worker <&3; worker 0<& 3", true, true},
      {"exec 3<data || exit; worker <&3; worker 0<& 3", false, false},
      {"exec 3<data || exit; worker <&3-; worker", true, false},
      {"exec 3<data || exit; worker <&3 >report; worker", true, false},
  };
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
    limits.capture_launch_stdin = cases[t].capture;
    const char *script = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                          &limits, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow) == cases[t].covered);
    if (!cases[t].covered)
      continue;
    unsigned copies = 0;
    for (uint16_t at = 0; at < flow.point_count; ++at) {
      const shell_flow_point_t *point = &flow.points[at];
      if (point->kind != SHELL_FLOW_FILE_SETUP)
        continue;
      const shell_dep_cmd_t *cmd = &graph.nodes[point->owner].cmd;
      if (!cmd->status_stdin_copy_fd)
        continue;
      CHECK(cmd->status_stdin_copy_fd == 3 && !cmd->status_file_redirections);
      CHECK(cmd->launch_stdin_origin_document);
      CHECK(point->successor_count == 2);
      CHECK(flow.points[point->successor[0]].kind == SHELL_FLOW_INVOKE);
      CHECK(flow.points[point->successor[0]].owner == point->owner);
      CHECK(flow.points[point->successor[1]].owner != point->owner);
      ++copies;
    }
    CHECK(copies == 2);
  }
}

static void launch_stdin_basic(void) {
  CHECK(launch_stdin("( worker <input )", false) == 0);
  CHECK(launch_stdin("( worker )", true) == SHELL_DEP_LAUNCH_STDIN_INHERITED);
  CHECK(launch_stdin("( worker <input )", true) == SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("( worker ) <input", true) == SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("( worker <right ) <left", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("( { worker; } ) <input", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("( ( worker ) ) <input", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("( worker <input 0<&- )", true) ==
        SHELL_DEP_LAUNCH_STDIN_NO_READ);
  CHECK(launch_stdin("( worker <<<data )", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("( worker ) <<<data", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("( worker ) 3<<<first 0<&3 3<&-", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("( worker </dev/stdin )", true) ==
        SHELL_DEP_LAUNCH_STDIN_UNKNOWN);
  CHECK(launch_stdin("( [[ -n yes ]] | worker )", true) ==
        SHELL_DEP_LAUNCH_STDIN_PIPE);
  CHECK(launch_stdin("probe | ( worker ) <input", true) == 0);
  CHECK(launch_stdin("( worker ) <input &", true) == 0);
  CHECK(launch_stdin("( exec 3<input; worker )", true) ==
        SHELL_DEP_LAUNCH_STDIN_INHERITED);
  CHECK(launch_stdin("( exit 0; worker <input )", true) == 0);
  CHECK(launch_stdin("worker", false) == 0);
  CHECK(launch_stdin("worker <input", false) == 0);
  CHECK(launch_stdin("worker", true) == SHELL_DEP_LAUNCH_STDIN_INHERITED);
  CHECK(launch_stdin("worker <input", true) == SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("worker </dev/null", true) == SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("worker </dev/stdin", true) ==
        SHELL_DEP_LAUNCH_STDIN_UNKNOWN);
  CHECK(launch_stdin("worker </dev/tty", true) ==
        SHELL_DEP_LAUNCH_STDIN_UNKNOWN);
  CHECK(launch_stdin("worker <<<data", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("worker <<END\ndata\nEND\n", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("worker 0<&-", true) == SHELL_DEP_LAUNCH_STDIN_NO_READ);
  CHECK(launch_stdin("worker 0<&0", true) == SHELL_DEP_LAUNCH_STDIN_INHERITED);
  CHECK(launch_stdin("worker 3<input 0<&3", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("exit 0; worker <input", true) == 0);
  CHECK(launch_stdin("worker 8<<<literal 0<&8 8<file", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("worker 8<<<literal 8<file 0<&8", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("worker 8<file 0<&8 8<<<literal", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("worker 8<file 8<<<literal 0<&8", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
}

static void launch_stdin_pipes(void) {
  CHECK(launch_stdin("producer | worker", true) == SHELL_DEP_LAUNCH_STDIN_PIPE);
  CHECK(launch_stdin("producer >sink | worker", true) ==
        SHELL_DEP_LAUNCH_STDIN_PIPE);
  CHECK(launch_stdin("producer | worker <input", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("producer | worker 0<&-", true) ==
        SHELL_DEP_LAUNCH_STDIN_NO_READ);
  CHECK(launch_stdin("producer | { worker; }", true) == 0);
  CHECK(launch_stdin("if probe; then producer | worker; fi", true) ==
        SHELL_DEP_LAUNCH_STDIN_PIPE);
}

static void launch_stdin_alternatives(void) {
  CHECK(launch_stdin("{ worker; } <input", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(
      launch_stdin("if probe; then exec <input || exit 1; fi; worker", true) ==
      (SHELL_DEP_LAUNCH_STDIN_FILE | SHELL_DEP_LAUNCH_STDIN_INHERITED));
  CHECK(launch_stdin("if probe; then exec <left || exit 1; else "
                     "exec <right || exit 1; fi; worker",
                     true) == SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("worker <\"$file\"", true) ==
        SHELL_DEP_LAUNCH_STDIN_UNKNOWN);
  CHECK(launch_stdin("worker <left <right", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("worker <left 0<&-", true) ==
        SHELL_DEP_LAUNCH_STDIN_NO_READ);
  CHECK(launch_stdin("worker 3<&0 <left 0<&3", true) ==
        SHELL_DEP_LAUNCH_STDIN_INHERITED);
  CHECK(launch_stdin("worker 3<left 0<&3 3<&-", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("{ { worker; }; } <params", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("worker &", true) == 0);
  CHECK(launch_stdin("worker <input &", true) == SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("worker <input 0<&- &", true) ==
        SHELL_DEP_LAUNCH_STDIN_NO_READ);
  CHECK(launch_stdin("worker <input <<<last", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("worker <<<first <input", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("worker <<<first <input <<<last", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("worker <<<first <input 0<&-", true) ==
        SHELL_DEP_LAUNCH_STDIN_NO_READ);
  CHECK(launch_stdin("{ worker; } 8<<<literal 0<&8 8<file", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("{ worker; } 8<<<literal 8<file 0<&8", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("{ worker; } 8<file 0<&8 8<<<literal", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("{ worker; } 8<file 8<<<literal 0<&8", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("{ { worker; } <local; } <<<first <<<second", true) ==
        SHELL_DEP_LAUNCH_STDIN_FILE);
  CHECK(launch_stdin("{ { worker; } <<<local; } <<<first <outer", true) ==
        SHELL_DEP_LAUNCH_STDIN_DOCUMENT);
  CHECK(launch_stdin("{ { worker; } 0<&-; } <outer <<<last", true) ==
        SHELL_DEP_LAUNCH_STDIN_NO_READ);
}

static void launch_mixed_file_subsets(void) {
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  limits.capture_launch_output_files = true;
  const char source[] = "if probe; then exec <in >>out || exit 1; "
                        "else exec 0<&- 1>&- || exit 1; fi; worker";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof(source) - 1u, "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  const shell_dep_cmd_t *worker = NULL;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type == SHELL_NODE_CMD && node->cmd.token_count &&
        node->cmd.token_lens[0] == 6u &&
        !memcmp(node->cmd.tokens[0], "worker", 6u))
      worker = &node->cmd;
  }
  CHECK(worker);
  CHECK(worker->launch_stdin_routes ==
        (SHELL_DEP_LAUNCH_STDIN_FILE | SHELL_DEP_LAUNCH_STDIN_NO_READ));
  CHECK(worker->launch_output_modes[0] ==
        (SHELL_DEP_LAUNCH_WRITE_APPEND | SHELL_DEP_LAUNCH_WRITE_CLOSED));
  CHECK(worker->launch_stdin_file == SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  CHECK(worker->launch_output_files[0] == SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  uint16_t input = worker->launch_stdin_alternatives;
  uint16_t output = worker->launch_output_alternatives[0];
  CHECK(input && input <= graph.node_count);
  CHECK(output && output <= graph.node_count);
  CHECK(graph.nodes[input - 1u].doc.path_open_mode == SHELL_DEP_PATH_OPEN_READ);
  CHECK(graph.nodes[output - 1u].doc.path_open_mode ==
        SHELL_DEP_PATH_OPEN_APPEND);
  CHECK(shell_dep_launch_path_modes(worker, 0, 0) ==
        SHELL_DEP_LAUNCH_WRITE_APPEND);
  CHECK(!shell_dep_launch_path_modes(worker, 0, 1));
}

static void mixed_retained_bindings_are_not_control_points(void) {
  static shell_dep_graph_t graph;
  static shell_flow_graph_t flow;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  limits.capture_launch_output_files = true;
  const char *const scripts[] = {
      "if probe; then exec <in || exit 1; fi; worker",
      "if probe; then exec >>out || exit 1; fi; worker",
      "if probe; then exec 2>>out || exit 1; fi; worker",
      "if probe; then exec <in >>out || exit 1; fi; worker",
      "exec </project/in || exit 1; cd /project/build || exit 1; worker",
      ("exec <in || exit 1; command cd /project/build || builtin exit 1; "
       "worker"),
  };
  for (size_t i = 0; i < sizeof scripts / sizeof *scripts; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[i], strlen(scripts[i]),
                                          "/project", &limits,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    unsigned setup_count = 0, worker_count = 0;
    for (uint16_t pos = 0; pos < flow.point_count; ++pos) {
      const shell_flow_point_t *point = &flow.points[pos];
      if (point->kind == SHELL_FLOW_FILE_SETUP) {
        const shell_dep_cmd_t *owner = &graph.nodes[point->owner].cmd;
        CHECK(owner->token_lens[0] == 4 &&
              !memcmp(owner->tokens[0], "exec", 4));
        ++setup_count;
      } else if (point->kind == SHELL_FLOW_INVOKE) {
        const shell_dep_cmd_t *owner = &graph.nodes[point->owner].cmd;
        worker_count +=
            owner->token_lens[0] == 6 && !memcmp(owner->tokens[0], "worker", 6);
      }
    }
    CHECK(setup_count == 1 && worker_count == 1);
  }
}

static void persistent_exec_certifies_setup_local_transfers(void) {
  static shell_dep_graph_t graph;
  static shell_flow_graph_t flow;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  limits.capture_launch_output_files = true;
  const char *const scripts[] = {
      "exec 3>>out 1>&3 3>&- && worker",
      "exec 3<input 0<&3- && worker",
      "exec 3>>out 2>&3- && worker",
      "exec 9>&- 9>&- && worker",
      "exec 0<&- 2>&- && worker",
      "exec -- 3>>out 1>&3 3>&- && worker",
      "exec -cl -a literal 3<input 0<&3- && worker",
      "exec '-a' '' -- 3>>out 2>&3- && worker",
      "command exec -- 3>>out 1>&3 3>&- && worker",
      "command -p command -- exec -c 3<input 0<&3- && worker",
  };
  for (size_t i = 0; i < sizeof scripts / sizeof *scripts; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[i], strlen(scripts[i]),
                                          "/project", &limits,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    const shell_flow_point_t *setup =
        &flow.points[flow.points[SHELL_FLOW_ENTRY_ID].successor[0]];
    CHECK(setup->kind == SHELL_FLOW_FILE_SETUP);
    const shell_flow_point_t *launch = &flow.points[setup->successor[0]];
    CHECK(launch->kind == SHELL_FLOW_INVOKE && launch->owner == setup->owner);
    CHECK(setup->successor_count == 2);
    CHECK(flow.points[launch->successor[0]].kind == SHELL_FLOW_RETURN_SUCCESS);
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&flow, setup->successor[1], &reached);
    CHECK(!shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
    for (uint16_t pos = 0; pos < flow.point_count; ++pos)
      if (flow.points[pos].kind == SHELL_FLOW_INVOKE)
        CHECK(!shell_flow_point_contains(&reached, pos));
  }
  static const char inherited[] = "exec 3>&2 && worker";
  CHECK(shellsplit_test_dep_graph_parse(inherited, sizeof inherited - 1u,
                                        "/project", &limits,
                                        &graph) == SHELL_DEP_OK);
  CHECK(!shell_flow_graph_build(&graph, &flow));
}

static void builtin_exec_restores_setup_after_success(void) {
  static shell_dep_graph_t graph;
  static shell_flow_graph_t flow;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  limits.capture_launch_output_files = true;
  static const char source[] =
      "exec <parent 2>>audit && "
      "builtin command exec -- 3<local 0<&3- 4>temp 2>&4- && worker";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &flow));
  unsigned wraps = 0, workers = 0;
  for (uint16_t pos = 0; pos < flow.point_count; ++pos) {
    const shell_flow_point_t *point = &flow.points[pos];
    if (point->kind != SHELL_FLOW_INVOKE)
      continue;
    const shell_dep_cmd_t *owner = &graph.nodes[point->owner].cmd;
    if (owner->token_lens[0] == 7 && !memcmp(owner->tokens[0], "builtin", 7)) {
      CHECK(flow.points[point->successor[0]].kind == SHELL_FLOW_RETURN_SUCCESS);
      ++wraps;
    }
    if (owner->token_lens[0] == 6 && !memcmp(owner->tokens[0], "worker", 6)) {
      CHECK(owner->launch_stdin_routes == SHELL_DEP_LAUNCH_STDIN_FILE);
      CHECK(owner->launch_stdin_file && owner->launch_output_files[1]);
      const shell_dep_doc_t *in =
          &graph.nodes[owner->launch_stdin_file - 1u].doc;
      const shell_dep_doc_t *out =
          &graph.nodes[owner->launch_output_files[1] - 1u].doc;
      CHECK(in->path_len == 6 && !memcmp(in->path, "parent", 6));
      CHECK(out->path_len == 5 && !memcmp(out->path, "audit", 5));
      ++workers;
    }
  }
  CHECK(wraps == 1 && workers == 1);
}

static void persistent_exec_is_scoped_to_its_subshell(void) {
  static shell_dep_graph_t graph;
  static shell_flow_graph_t flow;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  limits.capture_launch_output_files = true;
  static const char source[] = "(exec 3<input 0<&3- 2>&- && inner); outer";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &flow));
  unsigned covered = 0;
  for (uint16_t pos = 0; pos < flow.point_count; ++pos) {
    const shell_flow_point_t *point = &flow.points[pos];
    if (point->kind != SHELL_FLOW_INVOKE)
      continue;
    const shell_dep_cmd_t *owner = &graph.nodes[point->owner].cmd;
    if (owner->token_lens[0] != 5)
      continue;
    if (!memcmp(owner->tokens[0], "inner", 5)) {
      CHECK(owner->launch_stdin_routes == SHELL_DEP_LAUNCH_STDIN_FILE);
      CHECK(owner->launch_output_modes[1] == SHELL_DEP_LAUNCH_WRITE_CLOSED);
      covered |= 1u;
    } else if (!memcmp(owner->tokens[0], "outer", 5)) {
      CHECK(owner->launch_stdin_routes == SHELL_DEP_LAUNCH_STDIN_INHERITED);
      CHECK(owner->launch_output_modes[1] == SHELL_DEP_LAUNCH_WRITE_INHERITED);
      covered |= 2u;
    }
  }
  CHECK(covered == 3u);
}

static void script_flows(void) {
  static const struct {
    const char *script;
    bool single_guard_dominates;
  } cases[] = {
      {"verify 8<<<first 8<input 0<&8 && deploy", true},
      {"verify 8<input 8<<<last 0<&8 || deploy", false},
      {"{ verify; } <<<first <input && deploy", true},
      {"{ verify; } <input <<<last || deploy", false},
      {"verify && deploy", true},
      {"verify >log || deploy", false},
      {"! verify || deploy", true},
      {"if probe; then verify; else check; fi && deploy", false},
      {"if verify <input; then deploy; fi", true},
      {"if probe; then inspect; elif verify; then deploy; fi", true},
      {"if probe; then if verify; then deploy; fi; else inspect; fi", true},
      {"if if verify; then inspect; fi; then deploy; fi", false},
      {"if probe; then inspect; elif if verify; then inspect; else check; fi; "
       "then deploy; fi",
       false},
      {"{ verify && inspect; } && deploy", true},
      {"{ verify; inspect; } && deploy", false},
      {"if { ! verify; }; then inspect; else { deploy; }; fi", true},
      {"{ { verify; } && inspect; } && deploy", true},
      {"{ verify; } >log && deploy", true},
      {"{ verify; } >log <config || deploy", false},
      {"{ ! verify; } <config || deploy", false},
      {"{ verify; } <config >log && deploy", true},
      {"{ { verify; } <config; } 2>>log && deploy", true},
      {"if { verify; } <config 2>>log; then deploy; fi", true},
      {"if verify; then deploy; fi >log", true},
      {"if probe; then ! verify; fi <config || deploy", false},
      {"if probe; then ! verify; fi || deploy", true},
      {"case build in build) verify;; esac && deploy", true},
      {"case a in a) verify;& b) ;; esac && deploy", false},
      {"case a in a) verify;;& b) ;; esac && deploy", true},
      {"case a in a) verify;;& a) ;; esac && deploy", false},
      {"case a in a) verify;& b) ;; c) inspect;; esac && deploy", false},
      {"case a in a) ;& b) verify;; esac && deploy", true},
      {"case a in a) inspect;& b) verify;; esac && deploy", true},
      {"case a in a) inspect;& b) ;& c) verify;; esac && deploy", true},
      {"case a in a) verify;& b) ;& c) inspect;; esac && deploy", false},
      {"case a in a) inspect;;& a) { verify; };; esac && deploy", true},
      {"case a in a) verify;& b) inspect;; esac && deploy", false},
      {"case a in a) inspect;;& b) { probe; };; c) ;; "
       "a) { verify; };; esac && deploy",
       true},
      {"case a in a) verify;;& b) { probe; };; a) inspect;; esac && deploy",
       false},
      {"case a in a) inspect;;& b) probe;; a) verify;& c) ;; esac && deploy",
       false},
      {"case a in a) inspect;;& b) probe;; a) { inspect; };& "
       "c) { verify; };; esac && deploy",
       true},
      {"case a in a) inspect;;& b) probe;; a) { verify; };& "
       "c) { inspect; };; esac && deploy",
       false},
      {"case \"$mode\" in build) verify;; esac && deploy", false},
      {"case \"$mode\" in *) verify;; esac && deploy", true},
      {"case \"$mode\" in build) verify && deploy;; esac", true},
      {"case \"$mode\" in build) verify;; *) inspect;; esac && deploy", false},
      {"case build in other) ;; bu*) verify;; esac && deploy", true},
      {"case build in build) verify; inspect;; esac && deploy", false},
      {"if probe; then case build in build) verify;; esac && deploy; fi", true},
      {"{ verify; } 0>log <<<data && deploy", true},
      {"{ verify; } <<<data 0>log && deploy", true},
      {"{ verify; } <<<one <<<two && deploy", true},
      {"{ verify; } <<<one <<'EOF' && deploy\ntext\nEOF\n", true},
      {"{ verify; } <<'ONE' <<'TWO' && deploy\nfirst\nONE\nsecond\nTWO\n",
       true},
      {"{ verify; } <<<literal <config && deploy", true},
      {"{ verify; } 1<<<literal &>log && deploy", true},
      {"{ verify; } <<<literal >log <<<again && deploy", true},
      {"{ verify; } 9<<<first 9<<'EOF' && deploy\nsecond\nEOF\n", true},
      {"{ verify; } 9<<<first <<<second 9>path && deploy", true},
      {"{ verify; } 8<<<data 0<&8 8<<<replacement && deploy", true},
      {"{ verify; } 8<<<data 0<&8 8<>path && deploy", true},
      {"{ verify; } 8<<<one 0<&8 9<<<two 9<>path && deploy", true},
      {"{ verify; } 8<<<one 0<&8 8<<<two && deploy", true},
      {"{ verify; } 8<<<one 0<&8 8>log && deploy", true},
  };
  static shell_dep_graph_t dep;
  shell_flow_graph_t g;
  shell_flow_dominators_t index;
  enum { DEPTH = 12 };
  char deep[DEPTH * (sizeof "if probe; then " + sizeof " fi;") +
            sizeof "verify && deploy;"] = "";
  for (unsigned i = 0; i < DEPTH; ++i)
    strcat(deep, "if probe; then ");
  strcat(deep, "verify && deploy;");
  for (unsigned i = 0; i < DEPTH; ++i)
    strcat(deep, " fi;");
  size_t fixed_count = sizeof cases / sizeof *cases;
  for (size_t t = 0; t <= fixed_count; ++t) {
    const char *src = t < fixed_count ? cases[t].script : deep;
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &g));
    check_index(&g, SHELL_FLOW_ENTRY_ID);
    shell_flow_dominators_build(&g, SHELL_FLOW_ENTRY_ID, &index);
    uint16_t guard = SHELL_FLOW_NO_POINT, target = SHELL_FLOW_NO_POINT;
    for (uint16_t v = 0; v < g.point_count; ++v) {
      const shell_flow_point_t *point = &g.points[v];
      if (point->kind != SHELL_FLOW_RETURN_SUCCESS &&
          point->kind != SHELL_FLOW_INVOKE)
        continue;
      const shell_dep_cmd_t *cmd = &dep.nodes[point->owner].cmd;
      if (cmd->token_lens[0] != 6)
        continue;
      if (point->kind == SHELL_FLOW_RETURN_SUCCESS &&
          memcmp(cmd->tokens[0], "verify", 6) == 0)
        guard = v;
      if (point->kind == SHELL_FLOW_INVOKE &&
          memcmp(cmd->tokens[0], "deploy", 6) == 0)
        target = v;
    }
    CHECK(guard != SHELL_FLOW_NO_POINT && target != SHELL_FLOW_NO_POINT);
    CHECK(shell_flow_reachable(&index, target));
    CHECK(shell_flow_dominates(&index, guard, target) ==
          (t == fixed_count || cases[t].single_guard_dominates));
  }
}

/* Count only the graph emitted for a source shape, not its storage bound.
 * Raw command outcomes stay explicit; only status-neutral routing shrinks. */
static void first_point_overlap(void) {
  shell_flow_graph_t flow = {.point_count = 11};
  /* Include tail padding in the backing sets; it is not a point. */
  shell_flow_point_set_t a = {0}, b = {0};
  a.bits[1] = b.bits[1] = 0xf8;
  CHECK(shell_flow_first_intersection(&flow, &a, &b) == SHELL_FLOW_NO_POINT);
  shell_flow_point_insert(&a, 10);
  shell_flow_point_insert(&b, 10);
  CHECK(shell_flow_first_intersection(&flow, &a, &b) == 10);
  shell_flow_point_insert(&a, 7);
  shell_flow_point_insert(&b, 7);
  shell_flow_point_insert(&a, 0);
  CHECK(shell_flow_first_intersection(&flow, &a, &b) == 7);
  shell_flow_point_insert(&b, 0);
  CHECK(shell_flow_first_intersection(&flow, &a, &b) == 0);
  flow.point_count = 515;
  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  a.bits[64] = b.bits[64] = 0xf8;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t before = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_INTERSECTION_WORD);
#endif
  CHECK(shell_flow_first_intersection(&flow, &a, &b) == SHELL_FLOW_NO_POINT);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_INTERSECTION_WORD) -
            before ==
        8);
#endif
  shell_flow_point_insert(&a, 514);
  shell_flow_point_insert(&b, 514);
  CHECK(shell_flow_first_intersection(&flow, &a, &b) == 514);
  for (uint16_t i = 512; i-- > 0;) {
    /* As we insert in descending order the overlap's first point is
     * known, including both sides of every complete-word boundary. */
    shell_flow_point_insert(&a, i);
    shell_flow_point_insert(&b, i);
    CHECK(shell_flow_first_intersection(&flow, &a, &b) == i);
  }
  shell_flow_point_set_t one = {0};
  for (uint16_t i = 0; i < 80; ++i) {
    flow.point_count = i + 1u;
    shell_flow_point_insert(&one, flow.point_count);
    CHECK(shell_flow_first_intersection(&flow, &a, &one) ==
          SHELL_FLOW_NO_POINT);
    one = (shell_flow_point_set_t){0};
  }
}

static void literal_local_predicate(void) {
  static const struct {
    const char *source;
    bool invokes;
  } cases[] = {
      {"[[ -n ready ]] && next_step", true},
      {"[[ -z ready ]] && next_step", false},
      {"[[ ! -z ready ]] || next_step", false},
      {"[[ -z ready ]] || next_step", true},
      {"! [[ -n ready ]] && next_step", false},
      {"! [[ ! -n ready ]] && next_step", true},
      {"! ! [[ -n ready ]] && next_step", true},
      {"[[ build == build ]] && next_step", true},
      {"[[ build != build ]] && next_step", false},
      {"[[ build != release ]] && next_step", true},
      {"[[ -v 0 ]] && next_step", true},
      {"[[ build == bu* ]] && next_step", true},
      {"[[ build != bu* ]] && next_step", false},
      {"[[ build == 'bu*' ]] && next_step", false},
      {"[[ 2 -eq 1+1 ]] && next_step", true},
      {"[[ 2 -ne 1+1 ]] && next_step", false},
      {"[[ 3 -lt 4 ]] && next_step", true},
      {"[[ 3 -gt 4 ]] && next_step", false},
      {"[[ 3 -le 3 ]] && next_step", true},
      {"[[ 3 -ge 4 ]] || next_step", true},
      {"[[ -f '' ]] || next_step", true},
      {"(( 1 )) && next_step", true},
      {"(( 0 )) && next_step", false},
      {"! (( 0 )) && next_step", true},
      {"(( -1 )) && next_step", true},
      {"(( + 0 )) || next_step", true},
      {"(( (2 + 3) * 4 )) && next_step", true},
      {"(( 8 % 4 )) && next_step", false},
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_graph_t flow;
    const char *source = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_point_set_t reached;
    shell_flow_command_index_t index;
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &index);
    CHECK(index.invocation_count == (unsigned)cases[t].invokes);
    CHECK(index.success_count == index.invocation_count);
    const shell_flow_point_t *predicate =
        &flow.points[flow.points[SHELL_FLOW_ENTRY_ID].successor[0]];
    CHECK(predicate->kind == SHELL_FLOW_PREDICATE);
    CHECK(predicate->successor_count == 1);
  }
}

static void unknown_local_predicates(void) {
  static const char *const scripts[] = {
      "[[ -o noclobber ]] && next_step",
      "! [[ -o noclobber ]] || next_step",
      "[[ -v setting ]] && next_step",
      "[[ -R setting ]] && next_step",
      "[[ -v 1 ]] && next_step",
      "[[ a < b ]] && next_step",
      "[[ a > b ]] || next_step",
      "[[ -t 0 ]] && next_step",
      "[[ -e path ]] && next_step",
      "[[ -f path ]] && next_step",
      "[[ -d path ]] && next_step",
      "[[ -L path ]] && next_step",
      "[[ -s path ]] && next_step",
      "[[ -b path ]] && next_step",
      "[[ -c path ]] && next_step",
      "[[ -p path ]] && next_step",
      "[[ -S path ]] && next_step",
      "[[ -r path ]] && next_step",
      "[[ -w path ]] && next_step",
      "[[ -x path ]] && next_step",
      "[[ -u path ]] && next_step",
      "[[ -g path ]] && next_step",
      "[[ -k path ]] && next_step",
      "[[ -O path ]] && next_step",
      "[[ -G path ]] && next_step",
      "[[ -N path ]] && next_step",
      "[[ draft -nt archive ]] && next_step",
      "[[ draft -ot archive ]] || next_step",
      "[[ draft -ef archive ]] && next_step",
      "[[ draft -ef draft ]] && next_step",
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    const char *script = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_flow_graph_build(&dep, &flow));
    const shell_flow_point_t *predicate =
        &flow.points[flow.points[SHELL_FLOW_ENTRY_ID].successor[0]];
    CHECK(predicate->kind == SHELL_FLOW_PREDICATE);
    CHECK(predicate->successor_count == 2);
    shell_flow_point_set_t reached;
    shell_flow_command_index_t index;
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &index);
    CHECK(index.invocation_count == 1 && index.success_count == 1);
  }
}

static void nested_local_predicate(void) {
  static const struct {
    const char *source, *reached, *not_reached;
  } cases[] = {
      {"if [[ -n yes ]]; then selected; else skipped; fi", "selected",
       "skipped"},
      {"if [[ -z yes ]]; then skipped; elif [[ -n yes ]]; then selected; fi",
       "selected", "skipped"},
      {"{ [[ -z yes ]] || selected; } || skipped", "selected", NULL},
      {"case chosen in chosen) [[ -n yes ]] && selected;; other) skipped;; "
       "esac",
       "selected", "skipped"},
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_graph_t flow;
    const char *source = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_point_set_t reached;
    shell_flow_command_index_t index;
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &index);
    bool selected = false;
    for (uint16_t i = 0; i < index.invocation_count; ++i) {
      uint8_t owner = flow.points[index.invocation[i]].owner;
      const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
      size_t n = cmd->token_lens[0];
      selected |= n == strlen(cases[t].reached) &&
                  !memcmp(cmd->tokens[0], cases[t].reached, n);
      if (cases[t].not_reached)
        CHECK(n != strlen(cases[t].not_reached) ||
              memcmp(cmd->tokens[0], cases[t].not_reached, n));
    }
    CHECK(selected);
  }
}

static void lowered_scalar_history(void) {
  static const char source[] =
      "for run in once; do PRIVATE_LABEL=fixture; FIRST=\"$PRIVATE_LABEL\"; "
      "SECOND=\"${FIRST}\"; observe \"$SECOND\"; "
      "SECOND=fixture; observe \"$SECOND\"; done";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(graph.sair_source && graph.scalar_assignment_count);
  shell_flow_scalar_origin_event_t *events =
      malloc(graph.scalar_assignment_count * sizeof(*events));
  CHECK(events);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t secret = shell_flow_scalar_origin_bit(&index, "PRIVATE_LABEL", 13u);
  uint64_t first = shell_flow_scalar_origin_bit(&index, "FIRST", 5u);
  uint64_t second = shell_flow_scalar_origin_bit(&index, "SECOND", 6u);
  CHECK(secret && first && second && !(first & second) && !(first & secret) &&
        !(second & secret));
  CHECK(!shell_flow_scalar_origin_bit(&index, "FIRST_", 6u));
  CHECK(!shell_flow_scalar_origin_before(&index, second, 0));
  unsigned count = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD)
      continue;
    uint64_t inherited = shell_flow_scalar_origin_before(
        &index, second, node->execution_ordinal);
    CHECK(inherited == (count ? 0u : (first | secret)));
    ++count;
  }
  CHECK(count == 2);
  free(events);
}

static void lowered_scalar_history_entry(void) {
  static const char source[] =
      "for run in first second; do FIRST=\"$ROOT_BYTES\"; "
      "if [[ \"$run\" == second ]]; then FIRST=fixture; fi; "
      "SECOND=\"[$FIRST]\"; observe \"$SECOND\"; done";
  static const shell_dep_entry_scalar_t entry = {
      .name = "ROOT_BYTES",
      .value = "fixture",
      .name_len = sizeof("ROOT_BYTES") - 1u,
      .value_len = sizeof("fixture") - 1u,
  };
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits;
  CHECK(shellsplit_test_dep_limits(NULL, &limits));
  CHECK(shell_dep_graph_parse_with_entry_scalars(source, sizeof source - 1u,
                                                 "/project", &limits, &entry, 1,
                                                 &graph) == SHELL_DEP_OK);
  CHECK(graph.sair_source && graph.scalar_assignment_count);
  shell_flow_scalar_origin_event_t *events =
      malloc(graph.scalar_assignment_count * sizeof(*events));
  CHECK(events);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t root =
      shell_flow_scalar_origin_bit(&index, entry.name, entry.name_len);
  uint64_t first = shell_flow_scalar_origin_bit(&index, "FIRST", 5u);
  uint64_t second = shell_flow_scalar_origin_bit(&index, "SECOND", 6u);
  CHECK(root && first && second);
  CHECK(!shell_flow_scalar_origin_before(&index, root, UINT32_MAX));
  unsigned count = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD || !node->cmd.token_count ||
        node->cmd.token_lens[0] != 7 ||
        memcmp(node->cmd.tokens[0], "observe", 7))
      continue;
    uint64_t observed = shell_flow_scalar_origin_before(
        &index, second, node->execution_ordinal);
    CHECK(observed == (count ? first : first | root));
    ++count;
  }
  CHECK(count == 2);
  free(events);
}

static void lowered_for_list_snapshot_origin(void) {
  static const char source[] =
      "for outer in once; do PRIVATE_LABEL=same; COPY=\"$PRIVATE_LABEL\"; "
      "for ITEM in \"$COPY\" \"$COPY\" same; do "
      "observe \"$ITEM\"; COPY=same; done; done";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  shell_flow_scalar_origin_event_t *events =
      malloc(graph.scalar_assignment_count * sizeof(*events));
  CHECK(events);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t item = shell_flow_scalar_origin_bit(&index, "ITEM", 4u);
  uint64_t copy = shell_flow_scalar_origin_bit(&index, "COPY", 4u);
  uint64_t name = shell_flow_scalar_origin_bit(&index, "PRIVATE_LABEL", 13u);
  CHECK(item && copy && name);
  unsigned seen = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD)
      continue;
    CHECK(node->cmd.token_lens[0] == 7u &&
          !memcmp(node->cmd.tokens[0], "observe", 7u));
    CHECK(shell_flow_scalar_origin_before(&index, item,
                                          node->execution_ordinal) ==
          (seen < 2u ? copy | name : 0));
    ++seen;
  }
  CHECK(seen == 3);
  free(events);
}

static void nested_for_list_snapshot_origin(void) {
  static const char source[] =
      "for run in once; do PRIVATE_LABEL=same; COPY=\"$PRIVATE_LABEL\"; "
      "for OUTER in \"$COPY\" \"$COPY\"; do COPY=same; "
      "for INNER in \"$COPY\" \"$OUTER\"; do observe \"$INNER\"; done; done; "
      "done";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  shell_flow_scalar_origin_event_t *events =
      malloc(graph.scalar_assignment_count * sizeof(*events));
  CHECK(events);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t inner = shell_flow_scalar_origin_bit(&index, "INNER", 5u);
  uint64_t outer = shell_flow_scalar_origin_bit(&index, "OUTER", 5u);
  uint64_t copy = shell_flow_scalar_origin_bit(&index, "COPY", 4u);
  uint64_t name = shell_flow_scalar_origin_bit(&index, "PRIVATE_LABEL", 13u);
  CHECK(inner && outer && copy && name);
  unsigned seen = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD)
      continue;
    uint64_t expected = seen & 1u ? outer | copy | name : copy;
    CHECK(shell_flow_scalar_origin_before(&index, inner,
                                          node->execution_ordinal) == expected);
    ++seen;
  }
  CHECK(seen == 4);
  free(events);
}

/* Equal retained bytes intentionally make source-name provenance observable
 * without comparing values. Each visited command must have its own result. */
static void lowered_argument_origins(const char *script, const char *names,
                                     unsigned expected) {
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(graph.sair_source && graph.scalar_assignment_count);
  CHECK(shell_dep_graph_validate(&graph).valid);
  shell_flow_scalar_origin_event_t *events =
      malloc(graph.scalar_assignment_count * sizeof(*events));
  CHECK(events);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t secret = shell_flow_scalar_origin_bit(&index, names, strlen(names));
  CHECK(secret);
  unsigned seen = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD || node->cmd.token_lens[0] != 7u ||
        memcmp(node->cmd.tokens[0], "observe", 7u))
      continue;
    uint64_t actual = UINT64_MAX;
    CHECK(node->cmd.token_count >= 2u);
    CHECK(shell_flow_scalar_origin_argument(&index, i, 1, &actual));
    CHECK(!!(actual & secret) == !!(expected & (1u << seen)));
    ++seen;
  }
  CHECK(seen && !(expected >> seen));
  free(events);
}

static void lowered_scalar_argument_origin(void) {
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; observe $PRIVATE_LABEL; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; "
      "observe \"$COPY\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=pre:\"$PRIVATE_LABEL\"; "
      "observe \"$COPY\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=\"${PRIVATE_\\\nLABEL}\"; "
      "observe \"$COPY\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "COPY=\"${PRIVATE_LABEL:+same}\"; "
                           "observe \"$COPY\"; done",
                           "PRIVATE_LABEL", 0u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; SIDE=s; "
      "COPY=\"$PRIVATE_LABEL:${#SIDE}\"; observe \"$COPY\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=12; COPY=\"$((PRIVATE_LABEL + 1))\"; "
      "observe \"$COPY\"; done",
      "PRIVATE_LABEL", 0u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; "
      "for ITEM in pre:\"$COPY\" later:\"$COPY\"; do COPY=same; "
      "observe \"$ITEM\"; done; done",
      "PRIVATE_LABEL", 3u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; CLEAN=same; "
      "observe $PRIVATE_LABEL | observe $CLEAN; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; "
      "observe $COPY; COPY=same; observe $COPY; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "COPY=\"${PRIVATE_LABEL:-same}\"; "
                           "NEXT=\"${COPY-same}\"; observe \"$NEXT\"; done",
                           "PRIVATE_LABEL", 1u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=; "
                           "observe \"prefix:${PRIVATE_LABEL-same}\"; "
                           "observe \"prefix:${PRIVATE_LABEL:-same}\"; done",
                           "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; ABSENTISH=; "
      "observe \"pre:${ABSENTISH:-f}:${PRIVATE_LABEL-same}\"; "
      "observe \"pre:${PRIVATE_LABEL:-same}:${ABSENTISH-f}\"; done",
      "PRIVATE_LABEL", 3u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; "
      "for COPY in same \"${COPY:-same}\"; do "
      "observe \"$COPY\"; COPY=; done; done",
      "PRIVATE_LABEL", 2u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; COPY=; "
                           "for ITEM in same \"${COPY:-same}\"; do "
                           "COPY=$PRIVATE_LABEL; observe \"$ITEM\"; done; done",
                           "PRIVATE_LABEL", 0u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=; COPY=$PRIVATE_LABEL; "
      "observe \"${COPY:-same}\"; PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; "
      "observe \"${COPY:-same}\"; COPY=; observe \"${COPY:-same}\"; done",
      "PRIVATE_LABEL", 2u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=; "
      "observe \"p:${PRIVATE_LABEL:-same}:${PRIVATE_LABEL-same}\"; "
      "observe \"p:${PRIVATE_LABEL:-same}:$PRIVATE_LABEL\"; done",
      "PRIVATE_LABEL", 3u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "COPY=\"${PRIVATE_LABEL:?required}\"; "
                           "observe \"$COPY\"; done",
                           "PRIVATE_LABEL", 1u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=; "
                           "observe \"pre:${PRIVATE_LABEL?required}\"; done",
                           "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; "
      "for ITEM in same \"${COPY:?required}\"; do "
      "COPY=; observe \"$ITEM\"; done; done",
      "PRIVATE_LABEL", 2u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=\"${PRIVATE_LABEL:0}\"; "
      "observe \"pre:${COPY:0}\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; "
      "observe \"${PRIVATE_LABEL:0:2}\"; observe \"${PRIVATE_LABEL:1}\"; done",
      "PRIVATE_LABEL", 3u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=\"${PRIVATE_LABEL#}\"; "
      "observe \"${COPY%%}\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; "
      "observe \"${PRIVATE_LABEL#*}\"; observe \"${PRIVATE_LABEL%%*}\"; "
      "observe \"${PRIVATE_LABEL%**}\"; observe \"${PRIVATE_LABEL##**}\"; done",
      "PRIVATE_LABEL", 5u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; "
      "COPY=\"${PRIVATE_LABEL/a/a}\"; observe \"${COPY//m/m}\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; "
      "observe \"${PRIVATE_LABEL/a/b}\"; observe \"${PRIVATE_LABEL#q}\"; done",
      "PRIVATE_LABEL", 3u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "observe \"literal:${PRIVATE_LABEL#\\*}\"; observe "
                           "\"${PRIVATE_LABEL#*}\"; done",
                           "PRIVATE_LABEL", 3u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; TAG=local; "
      "observe \"${#PRIVATE_LABEL}:${TAG?required}:${TAG:0}\"; "
      "observe \"${#TAG}:${PRIVATE_LABEL?required}:$TAG\"; done",
      "PRIVATE_LABEL", 2u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; CLEAN=same; "
      "observe \"${CLEAN:0:1}\" | observe \"${PRIVATE_LABEL:0:1}\"; done",
      "PRIVATE_LABEL", 2u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "COPY=\"${PRIVATE_LABEL: -1}\"; observe \"$COPY\"; "
                           "observe \"${PRIVATE_LABEL: -1:2}\"; done",
                           "PRIVATE_LABEL", 3u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=; "
                           "observe \"prefix:${PRIVATE_LABEL:0:2}\"; "
                           "observe \"suffix:${PRIVATE_LABEL: -1}\"; done",
                           "PRIVATE_LABEL", 0u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "observe \"zero:${PRIVATE_LABEL:0:0}\"; "
                           "observe \"last:${PRIVATE_LABEL: -1:0}\"; done",
                           "PRIVATE_LABEL", 0u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "observe \"${PRIVATE_LABEL: -2:1}\"; "
                           "observe \"${PRIVATE_LABEL:0: -1}\"; done",
                           "PRIVATE_LABEL", 3u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=$PRIVATE_LABEL; "
      "for ITEM in same \"${COPY:0:2}\"; do "
      "COPY=; observe \"$ITEM\"; done; done",
      "PRIVATE_LABEL", 2u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; COPY=; "
                           "for ITEM in same \"fixed:${COPY:0:2}\"; do "
                           "COPY=$PRIVATE_LABEL; observe \"$ITEM\"; done; done",
                           "PRIVATE_LABEL", 0u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; TAG=local; "
                           "observe \"${#PRIVATE_LABEL}:${TAG:0:1}\"; "
                           "observe \"${#TAG}:${PRIVATE_LABEL:0:1}\"; done",
                           "PRIVATE_LABEL", 2u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL='oké'; "
                           "observe \"${PRIVATE_LABEL:0:2}\"; done",
                           "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; COPY=\"${PRIVATE_LABEL:2}\"; "
      "observe \"$COPY\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "observe \"${PRIVATE_LABEL: -3:1}\"; observe "
                           "\"${PRIVATE_LABEL: -8:1}\"; done",
                           "PRIVATE_LABEL", 1u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "observe \"${PRIVATE_LABEL:1: -1}\"; observe "
                           "\"${PRIVATE_LABEL:1: -3}\"; done",
                           "PRIVATE_LABEL", 1u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=pre:same; "
                           "COPY=\"${PRIVATE_LABEL#pre:}\"; observe \"$COPY\"; "
                           "observe \"${PRIVATE_LABEL##*}\"; done",
                           "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same:tail:end; "
      "observe \"${PRIVATE_LABEL%%:*}\"; observe \"${PRIVATE_LABEL%%*}\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=aaaa; "
      "observe \"${PRIVATE_LABEL/a/}\"; observe \"${PRIVATE_LABEL//a/}\"; "
      "observe \"${PRIVATE_LABEL//a/x}\"; done",
      "PRIVATE_LABEL", 1u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=aba; "
      "observe ${PRIVATE_LABEL//a/}; observe ${PRIVATE_LABEL:1:1}; done",
      "PRIVATE_LABEL", 3u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=same; "
                           "observe \"literal:${PRIVATE_LABEL##*}\"; "
                           "observe \"literal:${PRIVATE_LABEL:8}\"; "
                           "observe \"${PRIVATE_LABEL%%*}:literal\"; done",
                           "PRIVATE_LABEL", 0u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=same; LABEL=public; "
      "observe \"${PRIVATE_LABEL##*}$LABEL\"; "
      "observe \"${PRIVATE_LABEL%%*}${LABEL:?required}\"; done",
      "PRIVATE_LABEL", 0u);
  lowered_argument_origins(
      "for run in same aaaa aab; do "
      "PRIVATE_LABEL=$run; observe \"${PRIVATE_LABEL//a/}\"; done",
      "PRIVATE_LABEL", 5u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=pre; COPY=$PRIVATE_LABEL; "
      "for ITEM in first \"${COPY#pre}\"; do "
      "COPY=\"$PRIVATE_LABEL:same\"; observe \"$ITEM\"; done; done",
      "PRIVATE_LABEL", 0u);
  lowered_argument_origins(
      "for run in once; do PRIVATE_LABEL=pre:same:tail; COPY=$PRIVATE_LABEL; "
      "for ITEM in first \"${COPY#pre:}\"; do COPY=literal; "
      "observe \"${ITEM%:tail}\"; done; done",
      "PRIVATE_LABEL", 2u);
  /* Byte mode gets the second byte from B; UTF-8 gets the entire character
   * from A. The final field agrees, but B is not a must-copy origin. */
  lowered_argument_origins("for run in once; do A='é'; B='é'; "
                           "observe \"${A:0:1}${B:1:1}\"; done",
                           "B", 0u);
  lowered_argument_origins("for run in once; do A='é'; B='é'; "
                           "observe \"${A:0:1}${B:1:1}\"; done",
                           "A", 1u);
  lowered_argument_origins("for run in once; do PRIVATE_LABEL=aba; "
                           "observe $'tag:'\"${PRIVATE_LABEL//a/x}\"; "
                           "observe $'tag:'\"${PRIVATE_LABEL##*}\"; done",
                           "PRIVATE_LABEL", 1u);
}

static void lowered_default_entry_origins(void) {
  static const char source[] =
      "for run in once; do observe \"a:${KEY-same}\"; "
      "observe \"b:${KEY:-same}\"; KEY=same; observe \"c:${KEY:-same}\"; done";
  static shell_dep_graph_t graph;
  static const char *const values[] = {NULL, "", "same"};
  for (unsigned k = 0; k < sizeof values / sizeof *values; ++k) {
    shell_dep_limits_t limits;
    CHECK(shellsplit_test_dep_limits(NULL, &limits));
    shell_dep_entry_scalar_t entry = {
        .name = "KEY",
        .name_len = 3u,
        .value = values[k],
        .value_len = (uint32_t)(values[k] ? strlen(values[k]) : 0u)};
    CHECK(shell_dep_graph_parse_with_entry_scalars(source, sizeof source - 1u,
                                                   "/project", &limits, &entry,
                                                   1, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    shell_flow_scalar_origin_event_t events[2];
    CHECK(graph.scalar_assignment_count == 2u);
    shell_flow_scalar_origin_index_t index;
    shell_flow_scalar_origin_build(&graph, events, &index);
    uint64_t bit = shell_flow_scalar_origin_bit(&index, "KEY", 3u);
    CHECK(bit);
    unsigned seen = 0;
    for (uint32_t j = 0; j < graph.node_count; ++j) {
      if (graph.nodes[j].type != SHELL_NODE_CMD)
        continue;
      uint64_t origins;
      CHECK(seen < 3u);
      CHECK(shell_flow_scalar_origin_argument(&index, j, 1, &origins));
      CHECK(origins == ((seen == 2u || k > seen) ? bit : 0u));
      ++seen;
    }
    CHECK(seen == 3u);
  }
}

static void lowered_required_entry_only_origin(void) {
  static const char source[] =
      "case one in one) observe \"x:${KEY?required}\";; esac";
  static const shell_dep_entry_scalar_t entry = {
      .name = "KEY",
      .name_len = 3u,
      .value = "",
      .value_len = 0u,
  };
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits;
  CHECK(shellsplit_test_dep_limits(NULL, &limits));
  CHECK(shell_dep_graph_parse_with_entry_scalars(source, sizeof source - 1u,
                                                 "/project", &limits, &entry, 1,
                                                 &graph) == SHELL_DEP_OK);
  CHECK(graph.sair_source && graph.scalar_assignment_count == 0);
  CHECK(shell_dep_graph_validate(&graph).valid);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, NULL, &index);
  uint64_t bit = shell_flow_scalar_origin_bit(&index, "KEY", 3u);
  CHECK(bit && !shell_flow_scalar_origin_before(&index, bit, UINT32_MAX));
  unsigned count = 0;
  for (uint32_t j = 0; j < graph.node_count; ++j) {
    if (graph.nodes[j].type != SHELL_NODE_CMD)
      continue;
    uint64_t origins;
    CHECK(shell_flow_scalar_origin_argument(&index, j, 1, &origins));
    CHECK(origins == bit);
    ++count;
  }
  CHECK(count == 1u);
}

static void scalar_origin_view_order(void) {
  static const char source[] = "for run in once; do FIRST=one; LAST=two; "
                               "observe \"$FIRST\" literal \"$LAST\"; done";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  uint32_t owner = 0;
  while (owner < graph.node_count && graph.nodes[owner].type != SHELL_NODE_CMD)
    ++owner;
  CHECK(owner < graph.node_count && graph.nodes[owner].cmd.token_count == 4u);
  shell_flow_scalar_origin_event_t events[3];
  CHECK(graph.scalar_assignment_count == 3u);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t first = shell_flow_scalar_origin_bit(&index, "FIRST", 5u);
  uint64_t last = shell_flow_scalar_origin_bit(&index, "LAST", 4u);
  CHECK(first && last && first != last);
  shell_flow_scalar_origin_view_t view;
  shell_flow_scalar_origin_open(&index, owner, &view);
  uint64_t mask = UINT64_MAX;
  CHECK(shell_flow_scalar_origin_view_argument(&index, &view, 3, &mask));
  CHECK(mask == last);
  CHECK(!shell_flow_scalar_origin_view_argument(&index, &view, 2, &mask));
  CHECK(mask == last);
  CHECK(shell_flow_scalar_origin_view_argument(&index, &view, 1, &mask));
  CHECK(mask == first);
  CHECK(!shell_flow_scalar_origin_view_argument(&index, &view, 2, &mask));
  CHECK(mask == first);
  CHECK(shell_flow_scalar_origin_view_argument(&index, &view, 3, &mask));
  CHECK(mask == last);
  CHECK(shell_flow_scalar_origin_view_argument(&index, &view, 3, &mask));
  CHECK(mask == last);
}

static void scalar_origin_view_scan_budget(void) {
  static const char source[] =
      "for run in once; do KEY=same; observe "
      "\"${KEY:-same}\" \"${KEY:-same}\" \"${KEY:-same}\" \"${KEY:-same}\" "
      "\"${KEY:-same}\" \"${KEY:-same}\" \"${KEY:-same}\" \"${KEY:-same}\"; "
      "done";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  uint32_t owner = 0;
  while (owner < graph.node_count && graph.nodes[owner].type != SHELL_NODE_CMD)
    ++owner;
  CHECK(owner < graph.node_count && graph.nodes[owner].cmd.token_count == 9u);
  shell_flow_scalar_origin_event_t events[2];
  CHECK(graph.scalar_assignment_count == 2u);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t expected = shell_flow_scalar_origin_bit(&index, "KEY", 3u);
  CHECK(expected);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  for (uint32_t t = 1u; t <= 8u; ++t) {
    uint64_t actual;
    CHECK(shell_flow_scalar_origin_argument(&index, owner, t, &actual));
    CHECK(actual == expected);
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_ORIGIN_COMMAND_OPEN) == 8u);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_ORIGIN_HISTORY_SEARCH) == 8u);
  size_t repeated =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_ORIGIN_WORD_SCAN);
  shellsplit_test_source_scan_reset();
#endif
  shell_flow_scalar_origin_view_t view;
  shell_flow_scalar_origin_open(&index, owner, &view);
  for (uint32_t t = 1u; t <= 8u; ++t) {
    uint64_t actual;
    CHECK(shell_flow_scalar_origin_view_argument(&index, &view, t, &actual));
    CHECK(actual == expected);
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_ORIGIN_COMMAND_OPEN) == 1u);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_ORIGIN_HISTORY_SEARCH) == 1u);
  size_t borrowed =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_ORIGIN_WORD_SCAN);
  CHECK(repeated == 72u && borrowed == 16u);
#endif
}

static void origin_view_no_history_for_direct_name(void) {
  static const char source[] =
      "for run in once; do KEY=same; observe \"$KEY\" \"$KEY\"; done";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  uint32_t owner = 0;
  while (owner < graph.node_count && graph.nodes[owner].type != SHELL_NODE_CMD)
    ++owner;
  CHECK(owner < graph.node_count);
  shell_flow_scalar_origin_event_t events[2];
  CHECK(graph.scalar_assignment_count == 2u);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  shell_flow_scalar_origin_view_t view;
  shell_flow_scalar_origin_open(&index, owner, &view);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  for (uint32_t t = 1u; t <= 2u; ++t) {
    uint64_t bits;
    CHECK(shell_flow_scalar_origin_view_argument(&index, &view, t, &bits));
    CHECK(bits == shell_flow_scalar_origin_bit(&index, "KEY", 3u));
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_ORIGIN_HISTORY_SEARCH) == 0u);
#endif
}

static void origin_view_owner_reset(void) {
  static const char source[] =
      "for run in once; do KEY=; observe \"${KEY:-same}\" \"${KEY:-same}\"; "
      "KEY=same; observe \"${KEY:-same}\" \"${KEY:-same}\"; done";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  shell_flow_scalar_origin_event_t events[3];
  CHECK(graph.scalar_assignment_count == 3u);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t bit = shell_flow_scalar_origin_bit(&index, "KEY", 3u);
  unsigned seen = 0;
  shell_flow_scalar_origin_view_t view;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  for (uint32_t owner = 0; owner < graph.node_count; ++owner) {
    if (graph.nodes[owner].type != SHELL_NODE_CMD)
      continue;
    shell_flow_scalar_origin_open(&index, owner, &view);
    for (uint32_t t = 1; t <= 2; ++t) {
      uint64_t bits;
      CHECK(shell_flow_scalar_origin_view_argument(&index, &view, t, &bits));
      CHECK(bits == (seen ? bit : 0));
    }
    ++seen;
  }
  CHECK(seen == 2);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_ORIGIN_HISTORY_SEARCH) == 2u);
#endif
}

static void origin_view_collision(void) {
  static const char source[] =
      "for run in once; do A=a; B=b; C=c; D=d; E=; "
      "observe \"${A:-x}\" \"${E:-x}\" \"${A:-x}\"; done";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  uint32_t owner = 0;
  while (owner < graph.node_count && graph.nodes[owner].type != SHELL_NODE_CMD)
    ++owner;
  CHECK(owner < graph.node_count);
  shell_flow_scalar_origin_event_t events[6];
  CHECK(graph.scalar_assignment_count == 6u);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t a = shell_flow_scalar_origin_bit(&index, "A", 1u);
  uint64_t e = shell_flow_scalar_origin_bit(&index, "E", 1u);
  CHECK(e == a << SHELL_FLOW_SCALAR_ORIGIN_HISTORY_CELLS);
  shell_flow_scalar_origin_view_t view;
  shell_flow_scalar_origin_open(&index, owner, &view);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  for (uint32_t t = 1; t <= 3; ++t) {
    uint64_t bits;
    CHECK(shell_flow_scalar_origin_view_argument(&index, &view, t, &bits));
    CHECK(bits == (t == 2 ? 0u : a));
  }
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_ORIGIN_HISTORY_SEARCH) == 3u);
#endif
}

static void origin_view_stops_before_later_arguments(void) {
  static const char source[] = "for run in once; do KEY=same; observe static "
                               "\"$KEY\" \"$KEY\" \"$KEY\" \"$KEY\"; done";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  uint32_t owner = 0;
  while (owner < graph.node_count && graph.nodes[owner].type != SHELL_NODE_CMD)
    ++owner;
  CHECK(owner < graph.node_count);
  shell_flow_scalar_origin_event_t events[2];
  CHECK(graph.scalar_assignment_count == 2u);
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  shell_flow_scalar_origin_view_t view;
  shell_flow_scalar_origin_open(&index, owner, &view);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  uint64_t bits = UINT64_MAX;
  CHECK(!shell_flow_scalar_origin_view_argument(&index, &view, 1, &bits));
  CHECK(bits == UINT64_MAX);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_ORIGIN_WORD_SCAN) ==
        2u);
#endif
  CHECK(shell_flow_scalar_origin_view_argument(&index, &view, 5, &bits));
  CHECK(bits == shell_flow_scalar_origin_bit(&index, "KEY", 3u));
}

/* Entry facts give selected lowering several feasible states, despite a
 * single exact word in the final graph. Only common origins are certified. */
static void category_origin_check(const char *source, const char *name,
                                  bool expected) {
  static const shell_dep_entry_scalar_t entries[] = {
      {.name = "U", .name_len = 1, .kind = SHELL_DEP_SCALAR_NULLISH},
      {.name = "V", .name_len = 1, .kind = SHELL_DEP_SCALAR_NULLISH}};
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits;
  CHECK(shellsplit_test_dep_limits(NULL, &limits));
  CHECK(shell_dep_graph_parse_with_abstract_predicates(
            source, strlen(source), "/project", &limits, entries, 2, &graph) ==
        SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  static shell_flow_scalar_origin_event_t events[SHELL_SAIR_MAX_OPERATIONS];
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_build(&graph, events, &index);
  uint64_t binding = shell_flow_scalar_origin_bit(&index, name, strlen(name));
  CHECK(binding);
  unsigned seen = 0;
  for (uint32_t owner = 0; owner < graph.node_count; ++owner) {
    const shell_dep_node_t *node = &graph.nodes[owner];
    if (node->type != SHELL_NODE_CMD || node->cmd.token_lens[0] != 7u ||
        memcmp(node->cmd.tokens[0], "observe", 7u))
      continue;
    uint64_t bits = 0;
    CHECK(shell_flow_scalar_origin_argument(&index, owner, 1, &bits));
    CHECK(!!(bits & binding) == expected);
    ++seen;
  }
  CHECK(seen);
}

static void category_origin_certificates(void) {
  category_origin_check("for run in once; do KEY=prefix:value; "
                        "observe \"${U+x}${U-x}:${KEY#prefix:}\"; done",
                        "KEY", true);
  category_origin_check("for run in once; do KEY=prefix:value; "
                        "observe \"${U+x}${U-x}:${KEY##*}\"; done",
                        "KEY", false);
  category_origin_check(
      "for run in once; do KEY=prefix:value; "
      "observe \"${U+x}${U-x}${V+y}${V-y}:${KEY#prefix:}\"; done",
      "KEY", true);
  category_origin_check("for run in once; do KEY=prefix:value; "
                        "observe \"${U+x}${U-x}:${KEY#prefix:}\"; done",
                        "U", false);
  category_origin_check("for run in once; do KEY=prefix:value; "
                        "COPY=\"${U+x}${U-x}:${KEY#prefix:}\"; KEY=none; "
                        "observe \"$COPY\"; done",
                        "KEY", true);
  category_origin_check("for run in once; do KEY=prefix:value; "
                        "for ITEM in \"${U+x}${U-x}:${KEY#prefix:}\"; do KEY=; "
                        "observe \"$ITEM\"; done; done",
                        "KEY", true);
  category_origin_check("for run in once; do KEY='é'; OTHER='é'; "
                        "observe \"${U+x}${U-x}:${KEY:0:1}${OTHER:1:1}\"; done",
                        "OTHER", false);
}

static void cwd_command_route(void) {
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  const char source[] = "cd '/project/work' && next_step";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.invocation_count == 2 && phases.success_count == 2 &&
        phases.failure_count == 2);
  uint8_t owner = flow.points[phases.invocation[0]].owner;
  uint8_t next = flow.points[phases.invocation[1]].owner;
  CHECK(dep.nodes[owner].cmd.status_builtin_return == SHELL_DEP_RETURN_EITHER);
  CHECK(dep.nodes[next].cmd.cwd_known);
  CHECK(!strcmp(dep.cwd_buf.data + dep.nodes[next].cmd.cwd_offset,
                "/project/work"));
  uint16_t target = phases.invocation[1];
  shell_flow_forward_index(&flow, phases.success[0], &reached);
  CHECK(shell_flow_point_contains(&reached, target));
  shell_flow_forward_index(&flow, phases.failure[0], &reached);
  CHECK(!shell_flow_point_contains(&reached, target));

  static const char *const relative[] = {"cd './work' && next_step",
                                         "cd \".\" && next_step",
                                         "cd .. && next_step"};
  static const char *const paths[] = {"/project/work", "/project", "/"};
  for (size_t j = 0; j < sizeof relative / sizeof *relative; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(relative[j], strlen(relative[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == 2);
    owner = flow.points[phases.invocation[1]].owner;
    CHECK(dep.nodes[owner].cmd.cwd_known);
    CHECK(
        !strcmp(dep.cwd_buf.data + dep.nodes[owner].cmd.cwd_offset, paths[j]));
  }

  const char *const fixed_cdpath[] = {
      "CDPATH= cd workspace && next_step",
      "CDPATH=search CDPATH='' builtin cd workspace && next_step",
      "CDPATH= command -- cd workspace && next_step",
      "CDPATH= cd workspace || next_step",
      "CDPATH=:: builtin cd workspace && next_step",
  };
  for (size_t j = 0; j < sizeof fixed_cdpath / sizeof *fixed_cdpath; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(fixed_cdpath[j],
                                          strlen(fixed_cdpath[j]), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == 2);
    owner = flow.points[phases.invocation[1]].owner;
    CHECK(dep.nodes[owner].cmd.cwd_known);
    CHECK(!strcmp(dep.cwd_buf.data + dep.nodes[owner].cmd.cwd_offset,
                  j == 3 ? "/project" : "/project/workspace"));
  }

  const char *const finite_cdpath[] = {
      "CDPATH=:/search:: cd work && next_step",
      "CDPATH=/search:/search builtin cd work && next_step",
      "CDPATH=/search command -- cd work || next_step",
      "CDPATH=/project cd work && next_step",
      "CDPATH=search cd work && next_step",
      "CDPATH=.:/search cd work && next_step",
      "CDPATH=/search:/search/. cd work && next_step",
      "CDPATH=./. cd work && next_step",
      "CDPATH=../search cd work && next_step",
  };
  for (size_t j = 0; j < sizeof finite_cdpath / sizeof *finite_cdpath; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(finite_cdpath[j],
                                          strlen(finite_cdpath[j]), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == 2);
    owner = flow.points[phases.invocation[1]].owner;
    const shell_dep_cmd_t *next_cmd = &dep.nodes[owner].cmd;
    bool finite_pair = j < 2 || (j >= 4 && j <= 6);
    CHECK(next_cmd->cwd_known == (j == 3 || j == 7));
    CHECK((next_cmd->cwd_alternate != 0u) == finite_pair);
    if (finite_pair || next_cmd->cwd_known)
      CHECK(!strcmp(dep.cwd_buf.data + next_cmd->cwd_offset, "/project/work"));
    if (finite_pair)
      CHECK(!strcmp(dep.cwd_buf.data + next_cmd->cwd_alternate - 1u,
                    j == 4 ? "/project/search/work" : "/search/work"));
  }

  const char *const logical_defaults[] = {
      "HOME=/project/home cd && next_step",
      "OLDPWD=/project/home builtin cd -- - && next_step",
      "HOME=./home cd && next_step",
      "OLDPWD=./home command -- cd - && next_step",
      "HOME=work cd && next_step",
      "HOME=work CDPATH=/search cd && next_step",
      "OLDPWD=work CDPATH=/search cd - && next_step",
      "HOME=./home HOME= cd && next_step",
      "cd - && next_step",
      "cd && next_step",
  };
  for (size_t j = 0; j < sizeof logical_defaults / sizeof *logical_defaults;
       ++j) {
    CHECK(shellsplit_test_dep_graph_parse(
              logical_defaults[j], strlen(logical_defaults[j]), "/project",
              NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == 2);
    owner = flow.points[phases.invocation[0]].owner;
    next = flow.points[phases.invocation[1]].owner;
    CHECK(dep.nodes[owner].cmd.status_builtin_return ==
          SHELL_DEP_RETURN_EITHER);
    const shell_dep_cmd_t *next_cmd = &dep.nodes[next].cmd;
    CHECK(next_cmd->cwd_known == (j < 4));
    CHECK((next_cmd->cwd_alternate != 0u) == (j == 5 || j == 6));
    if (j < 4)
      CHECK(!strcmp(dep.cwd_buf.data + next_cmd->cwd_offset, "/project/home"));
    if (next_cmd->cwd_alternate) {
      CHECK(!strcmp(dep.cwd_buf.data + next_cmd->cwd_offset, "/project/work"));
      CHECK(!strcmp(dep.cwd_buf.data + next_cmd->cwd_alternate - 1u,
                    "/search/work"));
    }
  }

  const char *const root[] = {"cd -P / && next_step",
                              "cd -P '/./../.' && next_step",
                              "builtin cd -Pe /.././ && next_step"};
  for (size_t j = 0; j < sizeof root / sizeof *root; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(root[j], strlen(root[j]), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == 2);
    owner = flow.points[phases.invocation[0]].owner;
    next = flow.points[phases.invocation[1]].owner;
    CHECK(dep.nodes[owner].cmd.status_builtin_return ==
          SHELL_DEP_RETURN_EITHER);
    CHECK(dep.nodes[next].cmd.cwd_known);
    CHECK(!strcmp(dep.cwd_buf.data + dep.nodes[next].cmd.cwd_offset, "/"));
    shell_flow_forward_index(&flow, phases.failure[0], &reached);
    CHECK(!shell_flow_point_contains(&reached, phases.invocation[1]));
  }

  const char physical_relative[] = "cd -P ./../. && next_step";
  for (unsigned j = 0; j < 2; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(
              physical_relative, sizeof physical_relative - 1u,
              j ? "/" : "/project", NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == 2);
    owner = flow.points[phases.invocation[0]].owner;
    next = flow.points[phases.invocation[1]].owner;
    CHECK(dep.nodes[owner].cmd.status_builtin_return ==
          SHELL_DEP_RETURN_EITHER);
    CHECK(dep.nodes[next].cmd.cwd_known == (j != 0));
    if (j)
      CHECK(!strcmp(dep.cwd_buf.data + dep.nodes[next].cmd.cwd_offset, "/"));
  }

  const char *rejected[] = {
      "cd --help && next_step",
      "cd '' && next_step",
      "cd /one /two && next_step",
      "cd -Q / && next_step",
      "builtin cd -- /one /two && next_step",
  };
  for (size_t j = 0; j < sizeof rejected / sizeof *rejected; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(rejected[j], strlen(rejected[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == 1 && phases.failure_count == 1 &&
          !phases.success_count);
    owner = flow.points[phases.invocation[0]].owner;
    CHECK(dep.nodes[owner].cmd.status_builtin_return ==
          SHELL_DEP_RETURN_FAILURE);
  }
  static const char recovery[] = "cd /one /two || next_step";
  CHECK(shellsplit_test_dep_graph_parse(recovery, sizeof recovery - 1,
                                        "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_flow_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.invocation_count == 2);
  owner = flow.points[phases.invocation[1]].owner;
  CHECK(dep.nodes[owner].cmd.cwd_known);
  CHECK(
      !strcmp(dep.cwd_buf.data + dep.nodes[owner].cmd.cwd_offset, "/project"));

  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  const char child[] = "( [[ -n x ]]; cd /project/child ) && next_step";
  CHECK(shellsplit_test_dep_graph_parse(child, sizeof child - 1, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.invocation_count == 2);
  owner = flow.points[phases.invocation[0]].owner;
  next = flow.points[phases.invocation[1]].owner;
  CHECK(dep.nodes[owner].cmd.status_env == SHELL_DEP_ENV_CWD);
  CHECK(!strcmp(dep.cwd_buf.data + dep.nodes[next].cmd.cwd_offset, "/project"));
  unsigned restores = 0;
  for (uint16_t at = 0; at < flow.point_count; ++at)
    if (flow.points[at].kind == SHELL_FLOW_SCOPE_RESTORE)
      ++restores;
  CHECK(restores == 2);

  const char *const cdpath[] = {
      "cd workspace && next_step",
      "cd .hidden && next_step",
      "cd .../work && next_step",
      "CDPATH= CDPATH=search cd workspace && next_step",
  };
  for (size_t j = 0; j < sizeof cdpath / sizeof *cdpath; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(cdpath[j], strlen(cdpath[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == 2);
    owner = flow.points[phases.invocation[0]].owner;
    next = flow.points[phases.invocation[1]].owner;
    CHECK(dep.nodes[owner].cmd.status_builtin_return ==
          SHELL_DEP_RETURN_EITHER);
    CHECK(!dep.nodes[next].cmd.cwd_known);
    shell_flow_forward_index(&flow, phases.failure[0], &reached);
    CHECK(!shell_flow_point_contains(&reached, phases.invocation[1]));
  }

  const char *const unproved[] = {
      "CDPATH=$value cd workspace && next_step",
      "cd \"$directory\" && next_step",
      "cd -P /project/work && next_step",
      "cd -P // && next_step",

      "cd -P /work/.. && next_step",
  };
  for (size_t j = 0; j < sizeof unproved / sizeof *unproved; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(unproved[j], strlen(unproved[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(!shell_flow_graph_build(&dep, &flow));
  }
}

static void command_phase_index(void) {
  static const char *const scripts[] = {
      "prepare <config && verify",
      "{ prepare; } > log && verify",
      "probe && exit 0 || fallback",
      "case a in b) skipped;; a) selected;; esac; finish",
      "if probe; then { verify && inspect; }; else fallback; fi",
      "step_a; step_b; step_c; step_d; step_e; step_f; step_g; "
      "step_h; step_i; step_j; step_k; step_l; step_m; step_n; "
      "step_o; step_p; step_q; step_r; step_s",
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    const char *script = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_flow_graph_build(&dep, &flow));
    uint16_t roots[3];
    uint16_t roots_count = shell_flow_completion_roots(&flow, roots);
    CHECK(roots_count == (t == 2 ? 3 : 2));
    CHECK(roots[0] == SHELL_FLOW_EXIT_SUCCESS_ID);
    CHECK(roots[1] == SHELL_FLOW_EXIT_FAILURE_ID);
    if (roots_count == 3)
      CHECK(flow.points[roots[2]].kind == SHELL_FLOW_EXIT_TERMINATED);
    for (uint16_t start = 0; start < flow.point_count; ++start) {
      bool reachable[SHELL_FLOW_MAX_POINTS];
      closure(&flow, start, SHELL_FLOW_NO_POINT, reachable);
      shell_flow_point_set_t reached;
      shell_flow_forward_index(&flow, start, &reached);
      shell_flow_command_index_t result;
      shell_flow_command_index_build(&flow, &reached, &result);
      uint16_t invocations = 0, successes = 0, setups = 0;
      bool anchored[SHELL_DEP_MAX_NODES] = {0};
      bool invocation_anchor[SHELL_DEP_MAX_NODES] = {0};
      bool invoked[SHELL_DEP_MAX_NODES] = {0};
      for (uint16_t i = 0; i < flow.point_count; ++i) {
        if (flow.points[i].kind == SHELL_FLOW_INVOKE ||
            flow.points[i].kind == SHELL_FLOW_FILE_SETUP)
          anchored[flow.points[i].owner] = true;
        if (flow.points[i].kind == SHELL_FLOW_INVOKE)
          invocation_anchor[flow.points[i].owner] = true;
        if (!reachable[i])
          continue;
        if (flow.points[i].kind == SHELL_FLOW_INVOKE) {
          invoked[flow.points[i].owner] = true;
          CHECK(invocations < result.invocation_count);
          CHECK(result.invocation[invocations++] == i);
        } else if (flow.points[i].kind == SHELL_FLOW_RETURN_SUCCESS) {
          CHECK(successes < result.success_count);
          CHECK(result.success[successes++] == i);
        } else if (flow.points[i].kind == SHELL_FLOW_FILE_SETUP) {
          CHECK(setups < result.setup_count);
          CHECK(result.setup[setups++] == i);
        }
      }
      CHECK(invocations == result.invocation_count);
      CHECK(successes == result.success_count);
      CHECK(setups == result.setup_count);
      for (uint32_t i = 0; i < dep.node_count; ++i) {
        CHECK(shell_flow_command_has_anchor(&result, (uint8_t)i) ==
              anchored[i]);
        CHECK(shell_flow_command_is_invoked(&result, (uint8_t)i) == invoked[i]);
        CHECK(shell_flow_command_invocation_status(&result, (uint8_t)i) ==
              (invoked[i]             ? SHELL_FLOW_INVOCATION_REACHED
               : invocation_anchor[i] ? SHELL_FLOW_INVOCATION_UNREACHED
                                      : SHELL_FLOW_INVOCATION_UNMODELED));
      }
      /* Read the expected candidates from the independent point scan.
       * Include endpoints without invocation points and every clipped limit. */
      for (uint8_t limit = 0; limit <= dep.node_count; ++limit) {
        uint8_t expected = SHELL_FLOW_NO_OWNER;
        CHECK(shell_flow_command_next_possible(&result, limit, limit) ==
              expected);
        for (uint8_t before = limit; before; --before) {
          uint8_t owner = before - 1u;
          if (!invocation_anchor[owner] || invoked[owner])
            expected = owner;
          CHECK(shell_flow_command_next_possible(&result, owner, limit) ==
                expected);
        }
      }
      uint8_t next = SHELL_FLOW_NO_OWNER;
      for (uint16_t limit = dep.node_count; limit <= SHELL_DEP_MAX_NODES;
           ++limit)
        CHECK(shell_flow_command_next_invoked(&result, (uint8_t)limit) == next);
      for (uint16_t i = dep.node_count; i; --i) {
        if (invoked[i - 1u])
          next = (uint8_t)(i - 1u);
        CHECK(shell_flow_command_next_invoked(&result, (uint8_t)(i - 1u)) ==
              next);
      }
    }
  }
}

static void compact_routes(void) {
  static const struct {
    const char *script;
    unsigned points, edges;
  } cases[] = {
      {"verify; deploy", 9, 9},
      {"verify && deploy", 10, 10},
      {"verify || inspect && deploy", 14, 15},
      {"! verify <config || deploy", 11, 12},
      {"{ verify; } && deploy", 11, 11},
      {"{ verify; } >log && deploy", 12, 13},
      {"if verify <<<input; then deploy; fi", 11, 12},
      {"{ verify <<<input; } && deploy", 12, 13},
      {"if verify; then deploy; fi", 10, 10},
      {"if verify; then deploy; fi >log", 11, 12},
      {"case build in build) verify;; esac && deploy", 11, 11},
      {"case a in a) verify;& b) ;; esac && deploy", 11, 11},
      {"case a in a) verify;;& b) ;; esac && deploy", 11, 11},
      {"case a in a) inspect;& b) verify;; esac && deploy", 14, 15},
      {"case a in a) inspect;;& b) probe;; c) ;; a) verify;; esac && deploy",
       14, 15},
      {"case a in a) inspect;;& b) probe;; a) inspect;& c) verify;; esac && "
       "deploy",
       17, 19},
      {"case build in build) verify;; esac >log && deploy", 12, 13},
      {"case release in build) verify;; esac <<<data", 5, 4},
      {"case release in build) verify;; esac <<'EOF'\nEOF\n", 5, 4},
      {"{ { verify; } <<<data; inspect; }", 12, 13},
      {"{ { verify; } <<'EOF'\ntext\nEOF\ninspect; }", 12, 13},
      {"case release in build) verify;; esac <<<data 9<<<side", 5, 4},
      {"case release in build) ;; esac >log", 5, 4},
      {"case \"$mode\" in build) verify;; release) inspect;; esac >log && "
       "deploy",
       16, 20},
      {"case release in build) ;; esac", 4, 2},
      {"case build in build) ;; esac", 4, 2},
      {"case build in other) other; inspect;; build) verify;; esac && deploy",
       11, 11},
      {"case release in build) verify; inspect;; esac", 4, 2},
      {"case \"$mode\" in build) verify;; esac && deploy", 11, 12},
      {"case \"$mode\" in *) verify;; esac && deploy", 11, 11},
      {"case \"$mode\" in build) verify;; *) inspect;; esac && deploy", 14, 16},
      {"case \"$mode\" in build) verify;; release) inspect;; esac && deploy",
       15, 18},
      {"case \"$mode\" in skip) ;; build) verify;; *) inspect;; esac && deploy",
       15, 18},
      {"case \"$mode\" in build) verify;; release) probe;; *) inspect;; esac "
       "&& deploy",
       18, 22},
      {"case \"$mode\" in build) verify;; release) probe;; debug) inspect;; "
       "esac && deploy",
       19, 24},
      {"case build in build) verify;; other) { inspect; };; esac && deploy", 11,
       11},
      {"case release in build) if probe; then { deploy; }; fi;; esac", 4, 2},
  };
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *src = cases[i].script;
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_flow_graph_build(&dep, &flow));
    CHECK(flow.point_count == cases[i].points);
    unsigned edges = 0;
    for (uint16_t v = 0; v < flow.point_count; ++v)
      edges += flow.points[v].successor_count;
    CHECK(edges == cases[i].edges);
  }

  /* A long sequence needs no dispatch tree. Even though each invocation
   * can return either status, every later invocation follows every earlier one.
   */
  enum { BODIES = 24 };
  char source[sizeof "case a in " + BODIES * sizeof "a) probe;& " +
              sizeof "a) verify;; esac"] = "case a in ";
  for (unsigned i = 1; i < BODIES; ++i)
    strcat(source, "a) probe;& ");
  strcat(source, "a) verify;; esac");
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_graph_build(&dep, &flow));
  CHECK(flow.point_count == 4 + 3 * BODIES);
  shell_flow_dominators_t index;
  shell_flow_dominators_build(&flow, SHELL_FLOW_ENTRY_ID, &index);
  unsigned invokes = 0, edges = 0;
  uint16_t last = SHELL_FLOW_NO_POINT;
  for (uint16_t v = 0; v < flow.point_count; ++v) {
    edges += flow.points[v].successor_count;
    if (flow.points[v].kind != SHELL_FLOW_INVOKE)
      continue;
    ++invokes;
    CHECK(shell_flow_reachable(&index, v));
    CHECK(last == SHELL_FLOW_NO_POINT || shell_flow_dominates(&index, last, v));
    last = v;
  }
  CHECK(invokes == BODIES && edges == 2 + 4 * BODIES);
}

/* Preserve the order of the actual open occurrences even with identical
 * final descriptor routing. This is setup evidence, not converter behavior. */
static void ordered_path_setup(void) {
  static const struct {
    const char *script;
    shell_flow_path_setup_order_t expected;
  } cases[] = {
      {"convert_rows <input >report", SHELL_FLOW_PATH_SETUP_BEFORE},
      {"convert_rows >report <input", SHELL_FLOW_PATH_SETUP_AFTER},
      {"convert_rows <input; convert_rows >report",
       SHELL_FLOW_PATH_SETUP_UNKNOWN},
      {"convert_rows <input &>report", SHELL_FLOW_PATH_SETUP_BEFORE},
      {"convert_rows <>input >report", SHELL_FLOW_PATH_SETUP_BEFORE},
      {"convert_rows <input >report \">not a redirect\"",
       SHELL_FLOW_PATH_SETUP_BEFORE},
  };
  static shell_dep_graph_t dep;
  for (unsigned i = 0; i < sizeof cases / sizeof *cases; ++i) {
    shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
    limits.capture_input_opens = limits.capture_output_opens = true;
    CHECK(shellsplit_test_dep_graph_parse(cases[i].script,
                                          strlen(cases[i].script), "/project",
                                          &limits, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    uint32_t input = UINT32_MAX, report = UINT32_MAX;
    for (uint32_t node = 0; node < dep.node_count; ++node) {
      const shell_dep_node_t *item = &dep.nodes[node];
      if (item->type != SHELL_NODE_DOC || item->doc.kind != SHELL_DOC_FILE)
        continue;
      if (item->doc.path_len == 5 && !memcmp(item->doc.path, "input", 5))
        input = node;
      if (item->doc.path_len == 6 && !memcmp(item->doc.path, "report", 6))
        report = node;
    }
    CHECK(input != UINT32_MAX && report != UINT32_MAX);
    shell_flow_path_setup_index_t index;
    shell_flow_path_setup_index_build(&dep, &index);
    CHECK(shell_flow_path_setup_order(&dep, &index, input, report) ==
          cases[i].expected);
    if (cases[i].expected != SHELL_FLOW_PATH_SETUP_UNKNOWN)
      CHECK(shell_flow_path_setup_order(&dep, &index, report, report) ==
            SHELL_FLOW_PATH_SETUP_SAME);
  }
}

/* A later substitution suspends the outer parse between setup admission
 * and publication of its compound census. The evidence must survive it. */
static void resumed_literal_group_setup(void) {
  const char source[] = "{ verify; } <<'EOF'\ntext\nEOF\ninspect \"$(probe)\"";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  unsigned groups = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type == SHELL_NODE_GROUP) {
      CHECK(node->group.status_stage_count == 1);
      CHECK(node->group.status_file_redirections);
      ++groups;
    }
  }
  CHECK(groups == 1);
}

static void resumed_ordered_group_setup(void) {
  const char source[] = "{ verify; } 8<<'EOF' 0<&8- 8<<<late "
                        "7<&8\ntext\nEOF\ninspect \"$(probe)\"";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  unsigned groups = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type == SHELL_NODE_GROUP) {
      CHECK(node->group.status_stage_count == 1);
      CHECK(node->group.status_file_redirections);
      ++groups;
    }
  }
  CHECK(groups == 1);
}

static void resumed_compound_setup(void) {
  static const char *scripts[] = {
      "if verify; then inspect; fi >log 2>&1; inspect \"$(probe)\"",
      "if verify; then inspect; fi; inspect \"$(probe)\"",
      "case build in build) verify;; esac >log 1>&-; inspect \"$(probe)\"",
      "case build in build) verify;; esac; inspect \"$(probe)\"",
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[t], strlen(scripts[t]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    unsigned found = 0;
    for (uint32_t i = 0; i < dep.node_count; ++i) {
      const shell_dep_node_t *node = &dep.nodes[i];
      if (node->type != SHELL_NODE_GROUP)
        continue;
      CHECK(node->group.kind == (t < 2 ? SHELL_GROUP_IF : SHELL_GROUP_CASE));
      CHECK(node->group.status_stage_count == (t < 2 ? 2 : 1));
      CHECK(node->group.status_file_redirections == (t % 2 == 0));
      ++found;
    }
    CHECK(found == 1);
  }
}

typedef struct {
  bool raw_success;
  bool invoked;
  bool exit_success, exit_failure;
} setup_flow_probe_t;

static SHELL_NONNULL(2, 3) shell_flow_visit_t
    probe_normal_compound(uint16_t id, const shell_flow_point_t *point,
                          void *data) {
  (void)id;
  setup_flow_probe_t *probe = data;
  if (point->kind == SHELL_FLOW_INVOKE)
    probe->invoked = true;
  if (point->kind == SHELL_FLOW_EXIT_SUCCESS)
    probe->exit_success = true;
  if (point->kind == SHELL_FLOW_EXIT_FAILURE)
    probe->exit_failure = true;
  if (point->kind == (probe->raw_success ? SHELL_FLOW_RETURN_FAILURE
                                         : SHELL_FLOW_RETURN_SUCCESS))
    return SHELL_FLOW_CUT;
  return SHELL_FLOW_FOLLOW;
}

/* Probe each outcome separately, not just whether either exit is reachable.
 * All raw failures select the else arm in the conditional fixture. */
static void negated_file_setup(void) {
  static const struct {
    const char *script;
    bool negated;
    bool trailing_empty;
  } cases[] = {
      {"! { verify; } 8<<<first 8<input 0<&8", true, false},
      {"! if probe; then verify; else inspect; fi 8<input 8<<<last 0<&8", true,
       false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac <<<first <<<last", true,
       true},
      {"{ verify; } 8<<<data 0<&8 9>trace 2>&9", false, false},
      {"! { verify; } 9>trace 8<<<data 0<&8- 2>&9", true, false},
      {"{ verify; } 8<<<data 9<input 0<&8 6<&9-", false, false},
      {"{ verify; } 8<<'EOF' 0<&8-\nbody\nEOF\n", false, false},
      {"! { verify; } 9<<-'EOF' 0<&9\n\tEOF\n", true, false},
      {"{ verify; } 9<<<side 8<<'EOF' 0<&8 7<&9-\nbody\nEOF\n", false, false},
      {"! { verify; } 8<<'EOF' 9<<<side 7<&8- 0<&9\nbody\nEOF\n", true, false},
      {"if probe; then verify; else inspect; fi 8<<<aux 0<&8-", false, false},
      {"! if probe; then verify; else inspect; fi 8<<<aux 0<&8 8<&-", true,
       false},
      {"case a in a) verify;; b) probe;; esac 8<<<aux 0<&8", false, false},
      {"! case a in a) inspect;;& b) probe;; a) verify;; esac 8<<<aux 0<&8-",
       true, false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac 8<<<aux 0<&8-", true,
       true},
      {"{ verify; } 8<<<word 0<& 8", false, false},
      {"{ verify; } 8<<<word 0<&8 \\\n9>trace", false, false},
      {"{ verify; } 8<<<word 0<&8 8<& -", false, false},
      {"{ verify; } <<<data 9<&0", false, false},
      {"{ verify; } 8<<<first 9<<<second 0<&8-", false, false},
      {"{ verify; } 8<<<one 0<&8- 9<<'EOF' 7<&9-\ntwo\nEOF\n", false, false},
      {"! { verify; } 8<<'EOF' 0<&8- 9<<<two 7<&9\none\nEOF\n", true, false},
      {"{ verify; } 8<<<one 0<&8 9<<-'EOF' 7<&9\n\tEOF\n", false, false},
      {"if probe; then verify; else inspect; fi 8<<<one 0<&8 9<<<two 7<&9",
       false, false},
      {"! if probe; then verify; else inspect; fi 8<<<one 0<&8- 9<<<two", true,
       false},
      {"case a in a) verify;; b) probe;; esac 8<<<one 0<&8 9<<<two", false,
       false},
      {"! case a in a) inspect;;& b) probe;; a) verify;; esac 8<<<one 0<&8- "
       "9<<<two",
       true, false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac 8<<<one 0<&8 9<<<two",
       true, true},
      {"{ verify; } 8<<<data 0<&8 9<<<late", false, false},
      {"{ verify; } 8<<<data 0<&8 9<<'EOF'\nlate\nEOF\n", false, false},
      {"{ verify; } >log 2>&1 <<<data", false, false},
      {"{ verify; } >log 2>&1 <<'END'\ntext\nEND\n", false, false},
      {"{ verify; } 8<<<one 0<&8- 8>log 2>&8", false, false},
      {"! { verify; } 8<<<one 0<&8 8<&- 8>log 2>&8", true, false},
      {"{ verify; } 8<<<one 0<&8- 8<>path 7<&8 2>&8", false, false},
      {"{ verify; } 8>log 9>&8- 8<<<two 0<&8", false, false},
      {"{ verify; } 1<<<one 1<&- &>log", false, false},
      {"! { verify; } 2<<<one 2<&- &>>log", true, false},
      {"{ verify; } 8<<'ONE' 0<&8- 8<<'TWO' 7<&8\none\nONE\ntwo\nTWO\n", false,
       false},
      {"if probe; then verify; else inspect; fi 8<<<one 0<&8- 8<<<two", false,
       false},
      {"! if probe; then verify; else inspect; fi 8<<<one 0<&8 8<&- 8<<<two",
       true, false},
      {"case a in a) verify;; b) probe;; esac 8<<<one 0<&8- 8<<<two", false,
       false},
      {"! case a in a) inspect;;& b) probe;; a) verify;; esac 8<<<one 0<&8- "
       "8<<<two",
       true, false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac 8<<<one 0<&8- 8<<<two",
       true, true},
      {"{ verify; } 8<<<one 0<&8- 8<<<new", false, false},
      {"{ verify; } 8<input 0<&8- 8<<<two", false, false},
      {"{ verify; } 8<<<one 8<&- 8<<<two", false, false},
      {"! { verify; } >log <config", true, false},
      {"! if probe; then verify; else inspect; fi <config >log", true, false},
      {"! case build in build) verify;; esac >log <config", true, false},
      {"! case \"$mode\" in build) verify;; *) inspect;; esac <config", true,
       false},
      {"! case a in a) inspect;& b) ;& c) verify;; esac >log", true, false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac >log", true, true},
      {"! ! { verify; } >log", false, false},
      {"! ! if probe; then verify; else inspect; fi <config", false, false},
      {"! ! case build in build) verify;; esac <config", false, false},
      {"! ! case a in a) inspect;& b) verify;& c) ;; esac >log", false, true},
      {"! if probe; then verify; else inspect; fi 9<config 0<&9-", true, false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac 9>>log 8>&9-", true,
       true},
      {"{ verify; } <<<data", false, false},
      {"{ verify; } <<'EOF'\ntext\nEOF\n", false, false},
      {"if probe; then verify; else inspect; fi <<<data", false, false},
      {"if probe; then verify; else inspect; fi <<'EOF'\ntext\nEOF\n", false,
       false},
      {"! { verify; } 9<<<data", true, false},
      {"! if probe; then verify; else inspect; fi <<'EOF'\ntext\nEOF\n", true,
       false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac <<<data", true, true},
      {"case a in a) inspect;;& b) probe;; a) verify;; esac "
       "<<'EOF'\ntext\nEOF\n",
       false, false},
      {"case build in build) verify;; esac <<-'EOF'\n\t$literal\n\tEOF\n",
       false, false},
      {"! case build in build) verify;; esac <<'EOF'\nEOF\n", true, false},
      {"{ verify; } <<<data >log", false, false},
      {"{ verify; } >log <<<data", false, false},
      {"! if probe; then verify; else inspect; fi <<<literal &>receipt", true,
       false},
      {"if probe; then verify; else inspect; fi 9<>session 8<<<literal", false,
       false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac >receipt "
       "<<'EOF'\ntext\nEOF\n",
       true, true},
      {"case a in a) inspect;;& b) probe;; a) verify;; esac <<-'EOF' "
       ">receipt\n\ttext\n\tEOF\n",
       false, false},
      {"{ verify; } <<<data 9<<<aux", false, false},
      {"! { verify; } >receipt 9<<<aux <<<data", true, false},
      {"{ verify; } 9<<<aux <<'EOF' >receipt\nbody\nEOF\n", false, false},
      {"{ verify; } <<'ONE' 9<<-'TWO'\nfirst\nONE\n\tsecond\n\tTWO\n", false,
       false},
      {"if probe; then verify; else inspect; fi <<<data 9<<<side", false,
       false},
      {"! if probe; then verify; else inspect; fi 8<<<side 9<<<aux", true,
       false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac <<<data 9<<<side", true,
       true},
      {"! { verify; } >log 2>&1", true, false},
      {"! if probe; then verify; else inspect; fi 2<config 0<&2-", true, false},
      {"! case build in build) verify;; esac >log 1>&-", true, false},
      {"! case a in a) inspect;& b) verify;& c) ;; esac >>log 2>&1", true,
       true},
      {"! ! { verify; } >log 2>&1-", false, false},
      {"! ! if probe; then verify; else inspect; fi 2<config 2<&-", false,
       false},
      {"! case a in a) inspect;& b) ;& c) verify;; esac >log 2>&1-", true,
       false},
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_graph_t flow;
    const char *script = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    const shell_flow_point_t *setup =
        &flow.points[flow.points[SHELL_FLOW_ENTRY_ID].successor[0]];
    CHECK(setup->kind == SHELL_FLOW_FILE_SETUP && setup->successor_count == 2);
    setup_flow_probe_t failed = {0};
    CHECK(shell_flow_walk(&flow, setup->successor[1], probe_normal_compound,
                          &failed));
    CHECK(!failed.invoked && !failed.exit_success && failed.exit_failure);

    for (unsigned raw = 0; raw < 2; ++raw) {
      setup_flow_probe_t normal = {.raw_success = raw != 0};
      CHECK(shell_flow_walk(&flow, setup->successor[0], probe_normal_compound,
                            &normal));
      CHECK(normal.invoked);
      bool body_success = raw != 0 || cases[t].trailing_empty;
      CHECK(normal.exit_success == (body_success != cases[t].negated));
      CHECK(normal.exit_failure != normal.exit_success);
    }
  }
}

/* All numbered slots can be occupied without growing the control graph.
 * The dependency graph still retains one input document per slot. */
static void compact_document_setup_footprint(void) {
  const char source[] =
      "worker 0<<<a 1<<<b 2<<<c 3<<<d 4<<<e 5<<<f 6<<<g 7<<<h 8<<<i 9<<<j";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  shell_flow_graph_t cfg;
  CHECK(shell_flow_graph_build(&graph, &cfg) && cfg.point_count == 7);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&cfg, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&cfg, &reached, &phases);
  CHECK(phases.invocation_count == 1 && phases.setup_count == 1);
  unsigned owner = cfg.points[phases.setup[0]].owner;
  CHECK(cfg.points[phases.invocation[0]].owner == owner);
  uint32_t slots = 0;
  unsigned documents = 0;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (edge->to != owner || graph.nodes[edge->from].type != SHELL_NODE_DOC ||
        graph.nodes[edge->from].doc.kind != SHELL_DOC_HERESTRING)
      continue;
    CHECK(edge->type == SHELL_EDGE_READ || edge->type == SHELL_EDGE_FD_OPEN);
    CHECK(edge->target_fd < 10);
    slots |= UINT32_C(1) << edge->target_fd;
    ++documents;
  }
  CHECK(documents == 10 && slots == ((UINT32_C(1) << 10) - 1u));
}

/* Ordered local operations change bindings, not the number of setup phases. */
static void compact_document_transfer_footprint(void) {
  static const char *const scripts[] = {
      "8<<<before worker 8<input 0<&8",
      "8<<<before worker 0<&8 8<input",
      "8<<'FIRST' worker 0<&8 8<<<after\nbefore\nFIRST\n",
      "worker 8<fixture 0<&8 8<<<value 7<&8",
      "worker 8<<<value 0<&8 8<fixture 7<&8",
      "worker 8<<<first 0<&8 8<<<second 7<&8",
      "worker 8<<<first 8<<<second 8<<<third 0<&8",
      "worker 8<>fixture 7>&8 8<<<data 0<&8 2>&7",
      "worker 8<<<data 0<&8 8<>fixture 7<&8 2>&8",
      "worker 8<<<data 0<&8 8>>log 2>&8",
      "worker 8<<'A' 0<&8 8<<-'B' 7<&8\nfirst\nA\n\tsecond\n\tB\n",
      "worker 8<<<first 0<&8 8<<'SECOND' 7<&8\nSECOND\n",
      "worker 8<<'FIRST' 0<&8 8<<<last 7<&8\nfirst\nFIRST\n",
      "worker 8<<<one 0<&8 9<<<two 7<&9-",
      "worker 8<<<one 0<&8 9<<<two 7<&9 6<<<three 5<&6",
      "worker 8<<<one 0<&8- 8<<<two",
      "worker 8<<<one 0<&8 8<&- 8<<<two",
      "worker 8<<<one 8<&- 8<<<two 0<&8",
      "worker 8<<<one 0<&8- 8<<<two 7<&8- 8<<<three 6<&8",
      "worker 8<<<data 0<&8",
      "worker 8<<<data 0<&8-",
      "worker 8<<<data 0<&8 8<&-",
      "worker 8<<<data 9<&8 0<&9 9<&- 8<&-",
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t cfg;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &cfg) && cfg.point_count == 7);
    shell_flow_forward_index(&cfg, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&cfg, &reached, &phases);
    CHECK(phases.invocation_count == 1 && phases.setup_count == 1);
    const shell_flow_point_t *setup = &cfg.points[phases.setup[0]];
    CHECK(setup->successor[0] == phases.invocation[0]);
    CHECK(setup->successor[1] == SHELL_FLOW_EXIT_FAILURE_ID);
    CHECK(setup->owner == cfg.points[phases.invocation[0]].owner);
  }
}

static void ordered_elif_setup_dominance(void) {
  static const char source[] =
      "if probe; then verify; elif inspect; then other; else fallback; fi "
      "8<<<aux 0<&8- 8<<<late 7<&8";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  shell_flow_graph_t cfg;
  CHECK(shell_flow_graph_build(&graph, &cfg));
  shell_flow_point_set_t reached, failure;
  shell_flow_forward_index(&cfg, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&cfg, &reached, &phases);
  CHECK(phases.setup_count == 1 && phases.invocation_count == 5);
  shell_flow_dominators_t dominators;
  shell_flow_dominators_build(&cfg, SHELL_FLOW_ENTRY_ID, &dominators);
  uint16_t setup = phases.setup[0];
  shell_flow_forward_index(&cfg, cfg.points[setup].successor[1], &failure);
  for (uint16_t i = 0; i < phases.invocation_count; ++i) {
    CHECK(shell_flow_dominates(&dominators, setup, phases.invocation[i]));
    CHECK(!shell_flow_point_contains(&failure, phases.invocation[i]));
  }
  CHECK(shell_flow_point_contains(&failure, SHELL_FLOW_EXIT_FAILURE_ID));
}

/* Ordered operations add no routing inside the same nested scopes. */
static void nested_ordered_group_setup(void) {
  static const char *const scripts[] = {
      "{ { worker; } <<<data; } 9<<<outer",
      "{ { worker; } 8<<<data 0<&8-; } 9<<<outer",
  };
  static shell_dep_graph_t graph;
  uint16_t points = 0;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t cfg;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &cfg));
    if (!t)
      points = cfg.point_count;
    else
      CHECK(points == cfg.point_count);
    shell_flow_forward_index(&cfg, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&cfg, &reached, &phases);
    CHECK(phases.setup_count == 2 && phases.invocation_count == 1);
    shell_flow_dominators_t dominators;
    shell_flow_dominators_build(&cfg, SHELL_FLOW_ENTRY_ID, &dominators);
    CHECK(shell_flow_dominates(&dominators, phases.setup[0], phases.setup[1]));
    CHECK(shell_flow_dominates(&dominators, phases.setup[1],
                               phases.invocation[0]));
  }
}

static void compact_group_descriptor_setups(void) {
  const char *const scripts[] = {
      "{ true; } 8<<<first 0<&8; { true; } 8<<<second 0<&8-; { true; } "
      "9<<<third 9<&-",
      "{ true; } 8<<<first 9<&8 0<&9 8<&- 9<&-; { true; } 9<<<second 8<&9- "
      "0<&8-; { true; } <<<third 0<&-",
      "{ true; } 8<<<one 0<&8 9<<<two 7<&9-; { true; } 9<trace 8<&9- <<<word; "
      "{ true; } 8<<<one 0<&8- 9<<<late",
      "{ true; } 8<<<one 0<&8- 8<<<two; { true; } 8<<<one 8<&- 8<<<two 0<&8; { "
      "true; } 8<<<one 0<&8- 8<<<two 7<&8- 8<<<three",
      "{ true; } <<<first; { true; } 8<<<second; { true; } 9<<<third",
      "{ true; } >log; { true; } 2<config; { true; } >>log",
      "{ true; } 9>log 8>&9- 2>&8; { true; } 6<in 0<&6-; { true; } 7>>log 7>&-",
      "{ true; } >log 2>&1-; { true; } 2<config 0<&2-; { true; } >>log 1>&-",
  };
  static shell_dep_graph_t dep;
  uint16_t points = 0;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[t], strlen(scripts[t]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    if (!t)
      points = graph.point_count;
    else
      CHECK(points == graph.point_count);
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_t phases;
    shell_flow_command_index_build(&graph, &reached, &phases);
    CHECK(phases.setup_count == 3 && phases.invocation_count == 3);
    for (unsigned i = 0; i < phases.setup_count; ++i)
      CHECK(dep.nodes[graph.points[phases.setup[i]].owner].type ==
            SHELL_NODE_GROUP);
  }
}

/* Bare and quoted singular status expansions are one case subject. Do not
 * conflate a status read with a literal, a named scalar, or an affine word,
 * and do not infer which numeric branch the prior external command takes. */
static void case_incoming_status_dispatch(void) {
  static const struct {
    const char *selector;
    bool incoming, graph;
    unsigned bodies;
  } cases[] = {
      {"$?", true, true, 3},        {"\"$?\"", true, true, 3},
      {"${?}", true, true, 3},      {"\"${?}\"", true, true, 3},
      {"'$?'", false, true, 0},     {"\"$status\"", false, true, 3},
      {"\"x$?\"", false, false, 0},
  };
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    char source[128];
    int length =
        snprintf(source, sizeof source,
                 "lookup; case %s in 0) first;; 1) second;; 2) third;; esac",
                 cases[t].selector);
    CHECK(length > 0 && (size_t)length < sizeof source);
    CHECK(shellsplit_test_dep_graph_parse(source, (size_t)length, "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    unsigned selectors = 0;
    for (uint32_t n = 0; n < dep.node_count; ++n) {
      if (dep.nodes[n].type != SHELL_NODE_GROUP)
        continue;
      CHECK(dep.nodes[n].group.case_reads_incoming_status == cases[t].incoming);
      ++selectors;
    }
    CHECK(selectors == 1);
    CHECK(shell_flow_graph_build(&dep, &flow) == cases[t].graph);
    if (!cases[t].graph)
      continue;
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_t index;
    shell_flow_command_index_build(&flow, &reached, &index);
    CHECK(index.invocation_count == cases[t].bodies + 1u);
  }
}

static void exact_incoming_status_edge(void) {
  static const struct {
    const char *script;
    int status;
  } cases[] = {
      {"lookup; case $? in 1) create;; esac", 1},
      {"lookup; case \"${?}\" in (0 ) create;; esac", 0},
      {"lookup; case $? in 255) create;; esac > trace", 255},
      {"lookup; case $? in 001) create;; esac", -1},
      {"lookup; case $? in 256) create;; esac", -1},
      {"lookup; case $? in 1|2) create;; esac", -1},
      {"lookup; case $? in 1) :;; 2) create;; esac", -1},
      {"lookup; case $? in 1) ;; esac", -1},
  };
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    unsigned seen = 0;
    for (uint16_t id = 0; id < flow.point_count; ++id) {
      const shell_flow_point_t *point = &flow.points[id];
      if (point->kind != SHELL_FLOW_STATUS_CASE)
        continue;
      ++seen;
      CHECK(point->case_status_value == cases[t].status);
      CHECK(point->successor_count == 2);
      CHECK(point->successor[0] == SHELL_FLOW_EXIT_SUCCESS_ID);
      const shell_flow_point_t *body = &flow.points[point->successor[1]];
      CHECK(body->kind == SHELL_FLOW_INVOKE);
      CHECK(dep.nodes[body->owner].cmd.token_lens[0] == 6);
      CHECK(!memcmp(dep.nodes[body->owner].cmd.tokens[0], "create", 6));
    }
    CHECK(seen == (cases[t].status >= 0));
  }
}

static void direct_status_case_producer(void) {
  static const struct {
    const char *script;
    const char *producer;
  } cases[] = {
      {"lookup; case $? in 1) create;; esac", "lookup"},
      {"true; case $? in 0) create;; esac", "true"},
      {"lookup >trace; case $? in 1) create;; esac", NULL},
      {"! lookup; case $? in 1) create;; esac", NULL},
      {"! { lookup; }; case $? in 1) create;; esac", NULL},
      {"lookup || check; case $? in 1) create;; esac", NULL},
      {"lookup; { case $? in 1) create;; esac; }", NULL},
      {"lookup; case $? in 1) create;; esac >trace", "lookup"},
      {"lookup; case $? in 1) create;; esac <in >trace", "lookup"},
      {"lookup >first; case $? in 1) create;; esac >trace", NULL},
      {"case $? in 1) create;; esac", NULL},
      {"lookup; check; case $? in 1) create;; esac", "check"},
  };
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  shell_flow_reverse_t reverse;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_reverse_build(&flow, &reverse);
    unsigned guards = 0;
    for (uint16_t id = 0; id < flow.point_count; ++id) {
      if (flow.points[id].kind != SHELL_FLOW_STATUS_CASE)
        continue;
      ++guards;
      uint8_t owner =
          shell_flow_status_case_producer(&dep, &flow, &reverse, id);
      if (!cases[t].producer)
        CHECK(owner == SHELL_FLOW_NO_OWNER);
      else {
        CHECK(owner != SHELL_FLOW_NO_OWNER);
        size_t length = strlen(cases[t].producer);
        CHECK(dep.nodes[owner].cmd.token_lens[0] == length);
        CHECK(
            !memcmp(dep.nodes[owner].cmd.tokens[0], cases[t].producer, length));
      }
    }
    CHECK(guards == 1);
  }
}

static void entry_positional_suffix(void) {
  static const struct {
    const char *script;
    shell_positional_word_t suffix;
    bool entry, modeled;
  } cases[] = {
      {"forward \"$@\"", SHELL_POSITIONAL_WORD_VECTOR, true, true},
      {"command -- forward \"${@}\"", SHELL_POSITIONAL_WORD_VECTOR, true, true},
      {"command -p forward \"$*\"", SHELL_POSITIONAL_WORD_JOINED, true, true},
      {"command -- forward before \"$@\"", SHELL_POSITIONAL_WORD_OTHER, false,
       false},
      {"forward \"$*\"", SHELL_POSITIONAL_WORD_JOINED, true, true},
      {"forward \"$@\" >report", SHELL_POSITIONAL_WORD_VECTOR, true, true},
      {"forward before \"$@\"", SHELL_POSITIONAL_WORD_OTHER, true, true},
      {"forward \"$@\" after", SHELL_POSITIONAL_WORD_OTHER, true, true},
      {"shift; forward \"$@\"", SHELL_POSITIONAL_WORD_VECTOR, false, true},
      {"set -- forced; forward \"$@\"", SHELL_POSITIONAL_WORD_VECTOR, false,
       true},
      {"{ forward \"$@\"; }", SHELL_POSITIONAL_WORD_VECTOR, false, true},
  };
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow) == cases[t].modeled);
    uint16_t entry = cases[t].modeled
                         ? shell_flow_entry_positional_invocation(&flow)
                         : SHELL_FLOW_NO_POINT;
    unsigned found = 0;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      const shell_dep_node_t *node = &dep.nodes[owner];
      if (node->type != SHELL_NODE_CMD || !node->cmd.effective_command_known)
        continue;
      uint32_t head = node->cmd.effective_command_token;
      if (node->cmd.token_lens[head] != 7 ||
          memcmp(node->cmd.tokens[head], "forward", 7))
        continue;
      CHECK(shell_dep_positional_tail(node) == cases[t].suffix);
      CHECK((entry != SHELL_FLOW_NO_POINT &&
             flow.points[entry].owner == owner) == cases[t].entry);
      ++found;
    }
    CHECK(found == 1);
  }
}

static void excluded_case_commands(void) {
  static const char *source =
      "case build in other) if probe; then (skipped); else also_skipped; "
      "fi;; build) verify;; esac";
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_graph_build(&dep, &flow));
  unsigned commands = 0, groups = 0;
  for (uint32_t i = 0; i < dep.node_count; ++i) {
    const shell_dep_node_t *node = &dep.nodes[i];
    if (node->type == SHELL_NODE_CMD &&
        node->cmd.if_status_entry == SHELL_DEP_STATUS_CASE_EXCLUDED)
      ++commands;
    else if (node->type == SHELL_NODE_GROUP &&
             node->group.if_status_entry == SHELL_DEP_STATUS_CASE_EXCLUDED)
      ++groups;
    else
      continue;
    for (uint16_t p = 0; p < flow.point_count; ++p)
      CHECK(flow.points[p].owner != i);
  }
  CHECK(commands == 3 && groups == 2);
}

/* Route depth grows logarithmically while each arm still gets one leaf. */
static void wide_case_routes(void) {
  enum { ARMS = 16, OUTCOMES = ARMS + 1 };
  char source[512] = "case \"$mode\" in ";
  size_t used = strlen(source);
  for (unsigned i = 0; i < ARMS; ++i) {
    int length =
        snprintf(source + used, sizeof source - used, "arm%u) probe;; ", i);
    CHECK(length > 0 && (size_t)length < sizeof source - used);
    used += (size_t)length;
  }
  memcpy(source + used, "esac", sizeof "esac");
  used += sizeof "esac" - 1;
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  shell_flow_dominators_t index;
  CHECK(shellsplit_test_dep_graph_parse(source, used, "/project", NULL, &dep) ==
        SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_graph_build(&dep, &flow));
  CHECK(flow.point_count == 3 + ARMS * 3 + OUTCOMES - 1);
  check_index(&flow, SHELL_FLOW_ENTRY_ID);
  shell_flow_dominators_build(&flow, SHELL_FLOW_ENTRY_ID, &index);
  unsigned depth[SHELL_FLOW_MAX_POINTS] = {0};
  uint16_t root = flow.points[SHELL_FLOW_ENTRY_ID].successor[0];
  unsigned operands = 0, shortest = 6, longest = 0;
  for (uint16_t i = root; i < root + OUTCOMES - 1; ++i) {
    const shell_flow_point_t *point = &flow.points[i];
    CHECK(point->kind == SHELL_FLOW_ROUTE && point->successor_count == 2);
    for (unsigned slot = 0; slot < 2; ++slot) {
      uint16_t to = point->successor[slot];
      if (to >= root && to < root + OUTCOMES - 1) {
        CHECK(to > i);
        depth[to] = depth[i] + 1;
      } else {
        CHECK(flow.points[to].kind == SHELL_FLOW_INVOKE ||
              flow.points[to].kind == SHELL_FLOW_EXIT_SUCCESS);
        CHECK(shell_flow_reachable(&index, to));
        ++operands;
        if (depth[i] + 1 < shortest)
          shortest = depth[i] + 1;
        if (depth[i] + 1 > longest)
          longest = depth[i] + 1;
      }
    }
  }
  CHECK(operands == OUTCOMES && shortest == 4 && longest == 5);
}

static void uncertified_compounds(void) {
  static const char *scripts[] = {
      "{ verify; } | inspect && deploy",
      "{ verify; } & deploy",
      "time { verify; } && deploy",
      "( [[ -n x ]] ) & deploy",
      "( [[ -n x ]] ) | true",
      "( exit 0 1 )",
      "( exit \"$code\" )",
      "( exit invalid )",
      "( exit 0 <\"$path\" )",
      "( exit 0 10>fixture )",
      "( TRACK=demo builtin exit 0 )",
      "( exit 0 | [[ -n yes ]] )",
      "( builtin exit 0; true ) & next",
      "( command -v exit )",
      "( [[ -n x ]]; cd \"$target\" )",
      "( export KEY=x; command -- verify a )",
      "( exec /bin/true; false )",
      "( command -- verify \"$arg\" )",
      "( FLAG=value command -- verify a )",
      "( true | false )",
      "( command -- verify a | command -- inspect )",
      "(verify *); deploy",
      "(FLAG=value verify); deploy",
      "(verify | inspect); deploy",
      "(verify) | inspect",
      "(verify \"$arg\") && deploy",
      "command true 8<<<\"$value\" 8<<<known 0<&8 && deploy",
      "builtin true <<EOF && deploy\n$variable\nEOF\n",
      "command true 10<<<data && deploy",
      "command true 8<input 0<&8- 8<\"$path\" && deploy",
      "command -v true 8<<<data 0<&8 && deploy",
      "{ verify; } 2>&1 && deploy",
      "{ verify; } 2>&1 >log && deploy",
      "{ verify; } >log 1<input 2>&1 && deploy",
      "{ verify; } >log 2>&- && deploy",
      "{ { verify; } 2>&1; } >log && deploy",
      "{ verify; } >log 1>&1- && deploy",
      "exec >receipt 2>&1; deploy",
      ">receipt 2>&1 && deploy",
      "{ verify; } >\"$DEST\" && deploy",
      "{ { verify; } 0<&9; } 9<config && deploy",
      "{ verify; } 9<input 9<&9- && deploy",
      "{ verify; } 9<input {holder}<&9 && deploy",
      "{ verify; } <<EOF && deploy\ntext\nEOF\n",
      "{ verify <<<\"$payload\"; } && deploy",
      "{ verify <<<data 0>receipt; } && deploy",
      "{ verify; } 9<&0 <<<data && deploy",
      "{ verify; } 10<<<data && deploy",
      "{ verify; } {input}<<<data && deploy",
      "{ verify; } <<<data | inspect && deploy",
      "{ verify; } <<<data & deploy",
      "{ verify; } 8<<<\"$input\" >log && deploy",
      "{ verify; } <<<literal >\"$path\" && deploy",
      "{ verify; } 8<<<\"$dynamic\" <<<valid && deploy",
      "{ verify; } 8<<<valid <<OPEN && deploy\n$dynamic\nOPEN\n",
      "{ verify; } 8<<<data 9>&8 && deploy",
      "{ verify; } 8<<<data 8<&8- && deploy",
      "{ verify; } 8<<<data 10<&8 && deploy",
      "{ verify; } 8<<<valid 9<<<\"$dynamic\" 0<&8 && deploy",
      "{ verify; } 8<<<data 0<&8 >\"$DEST\" && deploy",
      "{ verify; } 8<<<one 0<&8 9<<<\"$value\" 7<&9 && deploy",
      "{ verify; } 8<<<one 0<&8 9<<<two >\"$DEST\" && deploy",
      "{ verify; } 8<<<one 8<&- 8<<<\"$new\" && deploy",
      "{ verify; } 8<<<one 0<&8- 8>\"$dest\" && deploy",
      "{ verify; } 10>log && deploy",
      "{ verify; } <<<\"$input\" && deploy",
      "! if verify; then inspect; fi >\"$DEST\" && deploy",
      "if verify; then inspect; fi 2>&1 && deploy",
      "case \"${mode:-build}\" in build) verify;; esac && deploy",
      "case build in build) verify;; esac <\"$INPUT\" && deploy",
      "case build in build) verify;; esac 10<config && deploy",
  };
  static shell_dep_graph_t dep;
  const char *invalid_document_order[] = {
      "{ verify; } 8<<<one 0<&8 7<&9 9<<<two && deploy",
      "{ verify; } 8<<<one 0<&8- 7<&8 8<<<two && deploy",
      "{ verify; } 0<&8 8<<<later && deploy",
      "{ verify; } 8<<<data 0<&8- 0<&8 && deploy",
      "{ verify; } 8<<<data 8<&- 0<&8 && deploy",
  };
  for (size_t t = 0;
       t < sizeof invalid_document_order / sizeof *invalid_document_order;
       ++t) {
    const char *src = invalid_document_order[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &dep) == SHELL_DEP_EUNMODELED);
  }
  const char before_open[] = "{ verify; } 9>&8 8>log && deploy";
  CHECK(shellsplit_test_dep_graph_parse(before_open, sizeof before_open - 1,
                                        "/project", NULL,
                                        &dep) == SHELL_DEP_EUNMODELED);
  shell_flow_graph_t flow;
  for (size_t i = 0; i < sizeof scripts / sizeof *scripts; ++i) {
    const char *src = scripts[i];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(!shell_flow_graph_build(&dep, &flow));
    CHECK(flow.point_count == 0);
  }
}

/* Compare phase projection to a point scan instead of the phase lists
 * it consumes. Include an absent invocation, a compound setup, and a
 * successful return with abrupt exits on other modeled paths. */
static void owner_phase_projection(void) {
  static const char *const scripts[] = {
      "exit 0; next_step",
      "setup_step >output && use_step",
      "if probe; then build_step; else other_step; fi && use_step",
      "{ probe; } >output <input || fallback_step",
      "probe && exit 1; next_step",
  };
  static shell_dep_graph_t dep;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    const char *script = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_point_set_t reached;
    shell_flow_command_index_t index;
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &index);
    const uint16_t *span[] = {index.invocation, index.success, index.setup};
    const uint16_t count[] = {index.invocation_count, index.success_count,
                              index.setup_count};
    const uint8_t kind[] = {SHELL_FLOW_INVOKE, SHELL_FLOW_RETURN_SUCCESS,
                            SHELL_FLOW_FILE_SETUP};
    CHECK(dep.node_count < 16);
    for (unsigned mask = 0; mask < (1u << dep.node_count); ++mask) {
      shell_flow_owner_set_t owners = {0};
      shell_flow_point_set_t combined = {0};
      shell_flow_point_insert(&combined, SHELL_FLOW_ENTRY_ID);
      for (uint8_t owner = 0; owner < dep.node_count; ++owner)
        if (mask & (1u << owner))
          shell_flow_owner_insert(&owners, owner);
      for (unsigned phase = 0; phase < 3; ++phase) {
        shell_flow_point_set_t projected = {0};
        bool found = shell_flow_project_owners(&flow, span[phase], count[phase],
                                               &owners, &projected);
        bool any = false;
        for (uint16_t p = 0; p < flow.point_count; ++p) {
          const shell_flow_point_t *point = &flow.points[p];
          bool expected = point->kind == kind[phase] &&
                          shell_flow_point_contains(&reached, p) &&
                          (mask & (1u << point->owner));
          CHECK(shell_flow_point_contains(&projected, p) == expected);
          any |= expected;
        }
        CHECK(found == any);
        shell_flow_point_union(&flow, &combined, &projected);
      }
      shell_flow_point_union(&flow, &combined, &combined);
      for (uint16_t p = 0; p < flow.point_count; ++p) {
        const shell_flow_point_t *point = &flow.points[p];
        bool phase = point->kind == kind[0] || point->kind == kind[1] ||
                     point->kind == kind[2];
        bool expected = p == SHELL_FLOW_ENTRY_ID ||
                        (phase && shell_flow_point_contains(&reached, p) &&
                         (mask & (1u << point->owner)));
        CHECK(shell_flow_point_contains(&combined, p) == expected);
      }
    }
  }
}

/* Independent reachability for each observation after removing all points
 * stopping its label. Neither packed lanes nor predecessor indexes are used. */
static bool oracle_exit_bypass(const shell_flow_graph_t *graph, uint16_t start,
                               const shell_flow_point_set_t *exits,
                               const uint8_t *stop, uint8_t label) {
  if (!label || stop[start] == label)
    return false;
  bool seen[SHELL_FLOW_MAX_POINTS] = {0};
  seen[start] = true;
  bool changed;
  do {
    changed = false;
    for (uint16_t p = 0; p < graph->point_count; ++p) {
      if (!seen[p])
        continue;
      if (shell_flow_point_contains(exits, p))
        return true;
      for (uint8_t e = 0; e < graph->points[p].successor_count; ++e) {
        uint16_t q = graph->points[p].successor[e];
        if (!seen[q] && stop[q] != label) {
          seen[q] = true;
          changed = true;
        }
      }
    }
  } while (changed);
  return false;
}

static void check_exit_modes(const shell_flow_graph_t *graph,
                             const shell_flow_point_set_t *exits,
                             const uint8_t *observe, const uint8_t *stop,
                             uint8_t labels, uint16_t expected) {
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_reverse_t reverse;
  shell_flow_forward_index(graph, 0, &reached);
  shell_flow_schedule_build(graph, &reached, &schedule);
  shell_flow_reverse_build(graph, &reverse);
  CHECK(shell_flow_label_exit_bypass(graph, &reverse, exits, observe, stop,
                                     labels) == expected);
  uint16_t got =
      schedule.acyclic
          ? shell_flow_label_exit_bypass_ordered(graph, &schedule.order, exits,
                                                 observe, stop, labels)
          : shell_flow_label_exit_bypass_components(graph, &reverse,
                                                    &schedule.components, exits,
                                                    observe, stop, labels);
  CHECK(got == expected);
}

static void exit_bitmap_boundary(void) {
  shell_flow_graph_t graph = {.point_count = 35};
  graph.points[0] =
      (shell_flow_point_t){.successor = {8}, .successor_count = 1};
  graph.points[8] =
      (shell_flow_point_t){.successor = {8, 34}, .successor_count = 2};
  uint8_t observe[SHELL_FLOW_MAX_POINTS] = {0},
          stop[SHELL_FLOW_MAX_POINTS] = {0};
  observe[0] = 193;
  shell_flow_point_set_t exits = {0};
  memset(&exits.bits[4], 0xff, sizeof exits.bits - 4);
  exits.bits[4] &= 0xf8u;
  check_exit_modes(&graph, &exits, observe, stop, 193, SHELL_FLOW_NO_POINT);
  shell_flow_point_insert(&exits, 34);
  check_exit_modes(&graph, &exits, observe, stop, 193, 0);
  stop[8] = 193;
  check_exit_modes(&graph, &exits, observe, stop, 193, SHELL_FLOW_NO_POINT);
}

static void sparse_exit_no_seed(void) {

  shell_flow_graph_t graph = {
      .point_count = 3,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1, 2}, .successor_count = 2}}};
  shell_flow_point_set_t exits = {0};
  const uint8_t observe[] = {193, 0, 0}, stop[3] = {0};
  check_exit_modes(&graph, &exits, observe, stop, 255, SHELL_FLOW_NO_POINT);
  exits.bits[0] = 0xf8u; /* The initialized padding is not a completion. */
  check_exit_modes(&graph, &exits, observe, stop, 255, SHELL_FLOW_NO_POINT);
}

static void sparse_exit_last_byte(void) {

  shell_flow_graph_t graph = {
      .point_count = 10,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1, 9}, .successor_count = 2}}};
  shell_flow_point_set_t exits = {0};
  const uint8_t observe[10] = {255}, stop[10] = {0};
  exits.bits[1] = 0xfeu; /* Point 9 and all trailing padding. */
  check_exit_modes(&graph, &exits, observe, stop, 255, 0);
}

static void sparse_exit_many_planes(void) {

  shell_flow_graph_t graph = {
      .point_count = 3,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {2}, .successor_count = 1}}};
  shell_flow_point_set_t exits = {0};
  shell_flow_point_insert(&exits, 2);
  const uint8_t lanes[] = {1, 64, 65, 128, 129, 192, 193, 255};
  for (size_t j = 0; j < sizeof lanes; ++j) {
    uint8_t observe[3] = {lanes[j]}, stop[3] = {0, lanes[j], 0};
    check_exit_modes(&graph, &exits, observe, stop, 255, SHELL_FLOW_NO_POINT);
    stop[1] = 0;
    check_exit_modes(&graph, &exits, observe, stop, 255, 0);
  }
}

static void sparse_exit_no_observations(void) {

  shell_flow_graph_t graph = {
      .point_count = 2,
      .points = {{.successor = {0, 1}, .successor_count = 2}}};
  shell_flow_point_set_t exits = {0};
  shell_flow_point_insert(&exits, 1);
  const uint8_t observe[2] = {0}, stop[2] = {0, 255};
  check_exit_modes(&graph, &exits, observe, stop, 255, SHELL_FLOW_NO_POINT);
}

static void sparse_exit_same_point(void) {

  shell_flow_graph_t graph = {
      .point_count = 2,
      .points = {{.successor = {0, 1}, .successor_count = 2}}};
  shell_flow_point_set_t exits = {0};
  shell_flow_point_insert(&exits, 1);
  const uint8_t observe[] = {0, 192};
  uint8_t stop[] = {0, 192};
  check_exit_modes(&graph, &exits, observe, stop, 255, SHELL_FLOW_NO_POINT);
  stop[1] = 191;
  check_exit_modes(&graph, &exits, observe, stop, 255, 1);
}

static void sparse_exit_nested_bound(void) {

  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {1, 3}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {4}, .successor_count = 1}}};
  shell_flow_point_set_t exits = {0};
  shell_flow_point_insert(&exits, 4);
  const uint8_t observe[] = {65, 0, 0, 0, 0};
  uint8_t stop[] = {0, 65, 0, 0, 0};
  check_exit_modes(&graph, &exits, observe, stop, 193, 0);
  stop[2] = 65;
  check_exit_modes(&graph, &exits, observe, stop, 193, SHELL_FLOW_NO_POINT);
}

static void sparse_exit_high_predecessor_census(void) {

  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1, 4}, .successor_count = 2},
                 {.successor = {4}, .successor_count = 1}}};
  shell_flow_point_set_t exits = {0}, reached;
  shell_flow_point_insert(&exits, 4);
  uint8_t observe[] = {0, 0, 193, 0, 0}, stop[5] = {0};
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build(&graph, &reverse);
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_exit_bypass(&graph, &reverse, &exits, observe, stop,
                                     255) == 2);
  CHECK(shell_flow_label_exit_bypass_components(
            &graph, &reverse, &schedule.components, &exits, observe, stop,
            255) == SHELL_FLOW_NO_POINT);
  observe[0] = 193;
  CHECK(shell_flow_label_exit_bypass_components(&graph, &reverse,
                                                &schedule.components, &exits,
                                                observe, stop, 255) == 0);
}

static void sparse_exit_disjoint_root_lanes(void) {

  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {1, 3}, .successor_count = 2},
                 {.successor = {2, 4}, .successor_count = 2}}};
  shell_flow_point_set_t exits = {0};
  shell_flow_point_insert(&exits, 3);
  shell_flow_point_insert(&exits, 4);
  const uint8_t observe[] = {0, 129, 193, 0, 0};
  uint8_t stop[] = {0, 0, 0, 129, 0};
  check_exit_modes(&graph, &exits, observe, stop, 255, 2);
  stop[3] = 0;
  stop[4] = 193;
  check_exit_modes(&graph, &exits, observe, stop, 255, 1);
}

static void sparse_exit_flat_seed_order(void) {

  shell_flow_graph_t graph = {.point_count = 11};
  shell_flow_point_set_t exits = {0};
  shell_flow_point_insert(&exits, 1);
  shell_flow_point_insert(&exits, 9);
  uint8_t observe[11] = {[1] = 193, [9] = 193}, stop[11] = {0};
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build(&graph, &reverse);
  CHECK(shell_flow_label_exit_bypass(&graph, &reverse, &exits, observe, stop,
                                     255) == 9);
  stop[9] = 193;
  CHECK(shell_flow_label_exit_bypass(&graph, &reverse, &exits, observe, stop,
                                     255) == 1);
}

static void check_forward_modes(const shell_flow_graph_t *graph,
                                const uint64_t *seeds, const uint8_t *observe,
                                const uint8_t *barrier, uint8_t base,
                                uint16_t expected) {
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(graph, 0, &reached);
  shell_flow_schedule_build(graph, &reached, &schedule);
  CHECK(shell_flow_label_barrier(graph, &reached, seeds, observe, barrier,
                                 base) == expected);
  uint16_t got =
      schedule.acyclic
          ? shell_flow_label_barrier_ordered(graph, &schedule.order, seeds,
                                             observe, barrier, base)
          : shell_flow_label_barrier_components(graph, &schedule.components,
                                                seeds, observe, barrier, base);
  CHECK(got == expected);
}

static void forward_dormant_seed(void) {

  shell_flow_graph_t graph = {
      .point_count = 3,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1, 2}, .successor_count = 2}}};
  uint64_t seeds[3] = {UINT64_C(1) << 62};
  const uint8_t observe[] = {0, 0, 193}, barrier[] = {255, 0, 0};
  check_forward_modes(&graph, seeds, observe, barrier, 193,
                      SHELL_FLOW_NO_POINT);
  seeds[0] |= 1u;
  check_forward_modes(&graph, seeds, observe, barrier, 193, 2);
}

static void forward_sibling_seeds(void) {

  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {1, 3}, .successor_count = 2},
                 {.successor = {2, 4}, .successor_count = 2}}};
  const uint64_t seeds[] = {0, 1, 2, 0, 0};
  const uint8_t observe[] = {0, 0, 0, 65, 66};
  uint8_t barrier[] = {0, 0, 0, 65, 0};
  check_forward_modes(&graph, seeds, observe, barrier, 65, 4);
  barrier[3] = 0;
  barrier[4] = 66;
  check_forward_modes(&graph, seeds, observe, barrier, 65, 3);
}

static void forward_stretched_bound(void) {

  shell_flow_graph_t graph = {
      .point_count = 6,
      .points = {{.successor = {1, 5}, .successor_count = 2},
                 {.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3, 3}, .successor_count = 2},
                 {.successor = {4}, .successor_count = 1}}};
  const uint64_t seeds[] = {0, 1, 0, 0, 0, 0};
  const uint8_t observe[] = {0, 0, 0, 0, 129, 129}, barrier[6] = {0};
  check_forward_modes(&graph, seeds, observe, barrier, 129, 4);
}

static void forward_disconnected_seed(void) {

  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1, 2}, .successor_count = 2},
                 {.successor_count = 0},
                 {.successor = {2}, .successor_count = 1}}};
  const uint64_t seeds[] = {0, 0, 0, 1};
  const uint8_t observe[] = {0, 0, 193, 0}, barrier[4] = {0};
  check_forward_modes(&graph, seeds, observe, barrier, 193,
                      SHELL_FLOW_NO_POINT);
}

static void forward_component_revisit(void) {

  shell_flow_graph_t graph = {
      .point_count = 3,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {2}, .successor_count = 1},
                 {.successor = {1}, .successor_count = 1}}};
  const uint64_t seeds[] = {0, 1, 2};
  const uint8_t observe[] = {0, 66, 0};
  uint8_t barrier[] = {0, 0, 0};
  check_forward_modes(&graph, seeds, observe, barrier, 65, 1);
  barrier[1] = 66;
  check_forward_modes(&graph, seeds, observe, barrier, 65, SHELL_FLOW_NO_POINT);
}

static void cold_cleanup_unreachable_predecessor(void) {
  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {2}, .successor_count = 1},
                 {.successor_count = 0},
                 {.successor = {2, 4}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1}}};
  shell_flow_point_set_t exits = {0};
  uint8_t observe[] = {1, 2, 0, 0, 0};
  uint8_t stop[] = {0, 1, 0, 2, 2};
  shell_flow_point_insert(&exits, 2);
  check_exit_modes(&graph, &exits, observe, stop, 2, 1);
  stop[2] = 2;
  check_exit_modes(&graph, &exits, observe, stop, 2, SHELL_FLOW_NO_POINT);
}

static void completion_index_singleton_labels(void) {
  /* Independent vertex-deletion oracle. Include an uncompletable loop,
   * alternate exits, and observations at the cut itself. */
  static const uint8_t masks[] = {0, 1, 2, 4, 8, 3, 5, 9, 6, 10, 12};
  shell_flow_graph_t graph = {.point_count = 4};
  for (unsigned sample = 0; sample < 14641; ++sample) {
    unsigned code = sample;
    for (uint16_t at = 0; at < 4; ++at) {
      unsigned mask = masks[code % 11u];
      code /= 11u;
      graph.points[at].successor_count = 0;
      for (uint16_t to = 0; to < 4; ++to)
        if (mask & (1u << to))
          graph.points[at].successor[graph.points[at].successor_count++] = to;
    }
    shell_flow_reverse_t reverse;
    shell_flow_reverse_build(&graph, &reverse);
    const uint16_t roots[] = {1, 3};
    shell_flow_point_set_t exits = {0};
    shell_flow_point_insert(&exits, roots[0]);
    shell_flow_point_insert(&exits, roots[1]);
    shell_flow_dominators_t completion;
    shell_flow_postdominators_build(&graph, &reverse, roots, 2, &completion);
    for (uint16_t at = 0; at < 4; ++at) {
      uint8_t stop[4] = {0};
      bool any = oracle_exit_bypass(&graph, at, &exits, stop, 1);
      CHECK(any == shell_flow_reachable(&completion, at));
      for (uint16_t cut = 0; cut < 4; ++cut) {
        stop[cut] = 1;
        CHECK(oracle_exit_bypass(&graph, at, &exits, stop, 1) ==
              (any && !shell_flow_dominates(&completion, cut, at)));
        stop[cut] = 0;
      }
    }
  }
}

static void all_small_exit_obligations(void) {
  shell_flow_graph_t graph = {.point_count = 3};
  for (unsigned sample = 0; sample < 343; ++sample) {
    unsigned code = sample;
    for (uint16_t p = 0; p < 3; ++p) {
      unsigned mask = code % 7u;
      code /= 7u;
      graph.points[p].successor_count = 0;
      for (uint16_t q = 0; q < 3; ++q)
        if (mask & (1u << q))
          graph.points[p].successor[graph.points[p].successor_count++] = q;
    }
    shell_flow_reverse_t reverse;
    shell_flow_reverse_build(&graph, &reverse);
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, 0, &reached);
    shell_flow_order_t order;
    shell_flow_order_build(&graph, &reached, &order);
    shell_flow_components_t index;
    shell_flow_components_build(&graph, &reached, &index);
    shell_flow_schedule_t schedule;
    shell_flow_schedule_build(&graph, &reached, &schedule);
    uint8_t observe[3] = {1, 2, 1};
    for (uint16_t p = 0; p < 3; ++p)
      if (!shell_flow_point_contains(&reached, p))
        observe[p] = 0;
    for (unsigned mask = 0; mask < 8; ++mask) {
      shell_flow_point_set_t exits = {0};
      for (uint16_t p = 0; p < 3; ++p)
        if (mask & (1u << p))
          shell_flow_point_insert(&exits, p);
      for (unsigned labels = 0; labels < 27; ++labels) {
        uint8_t stop[3] = {labels % 3u, labels / 3u % 3u, labels / 9u};
        unsigned expected = 0;
        for (uint16_t p = 0; p < 3; ++p)
          if (oracle_exit_bypass(&graph, p, &exits, stop, observe[p]))
            expected |= 1u << p;
        uint16_t got = shell_flow_label_exit_bypass(&graph, &reverse, &exits,
                                                    observe, stop, 2);
        CHECK(got == SHELL_FLOW_NO_POINT ? !expected
                                         : got < 3 && (expected & (1u << got)));
        got = shell_flow_label_exit_bypass_components(&graph, &reverse, &index,
                                                      &exits, observe, stop, 2);
        CHECK(got == SHELL_FLOW_NO_POINT ? !expected
                                         : got < 3 && (expected & (1u << got)));
        got = schedule.acyclic
                  ? shell_flow_label_exit_bypass_ordered(
                        &graph, &schedule.order, &exits, observe, stop, 2)
                  : shell_flow_label_exit_bypass_components(
                        &graph, &reverse, &schedule.components, &exits, observe,
                        stop, 2);
        CHECK(got == SHELL_FLOW_NO_POINT ? !expected
                                         : got < 3 && (expected & (1u << got)));
        unsigned after = 0;
        for (uint16_t p = 0; p < 3; ++p) {
          if (!observe[p])
            continue;
          bool found = shell_flow_point_contains(&exits, p);
          for (uint16_t j = 0; j < graph.points[p].successor_count; ++j)
            found |= oracle_exit_bypass(&graph, graph.points[p].successor[j],
                                        &exits, stop, observe[p]);
          if (found)
            after |= 1u << p;
        }
        got = shell_flow_label_exit_after_stop(&graph, NULL, &reverse, &exits,
                                               observe, stop, 2);
        CHECK(got == SHELL_FLOW_NO_POINT ? !after
                                         : got < 3 && (after & (1u << got)));
        got = shell_flow_label_exit_after_stop(&graph, &schedule, &reverse,
                                               &exits, observe, stop, 2);
        CHECK(got == SHELL_FLOW_NO_POINT ? !after
                                         : got < 3 && (after & (1u << got)));
        if (order.acyclic) {
          got = shell_flow_label_exit_bypass_ordered(&graph, &order, &exits,
                                                     observe, stop, 2);
          CHECK(got == SHELL_FLOW_NO_POINT
                    ? !expected
                    : got < 3 && (expected & (1u << got)));
        }
      }
    }
  }
}

/* Every active plane has matching stops, then remove exactly one at a
 * lane boundary. The last label is 255, not a reserved worklist sentinel. */
static void wide_exit_obligations(void) {
  enum { LABELS = UINT8_MAX };
  shell_flow_graph_t graph = {.point_count = 2 * LABELS + 1};
  uint8_t observe[SHELL_FLOW_MAX_POINTS] = {0},
          stop[SHELL_FLOW_MAX_POINTS] = {0};
  for (uint16_t p = 0; p + 1 < graph.point_count; ++p) {
    graph.points[p].successor_count = 1;
    graph.points[p].successor[0] = p + 1u;
    if (p < LABELS)
      observe[p] = (uint8_t)(p + 1u);
    else
      stop[p] = (uint8_t)(p - LABELS + 1u);
  }
  shell_flow_point_set_t exits = {0}, reached;
  shell_flow_point_insert(&exits, graph.point_count - 1u);
  uint8_t missing[] = {0, 1, 64, 65, 128, 129, 192, 193, LABELS};
  for (unsigned cyclic = 0; cyclic < 2; ++cyclic) {
    if (cyclic) {
      graph.points[32].successor_count = 2;
      graph.points[32].successor[1] = 16;
    }
    shell_flow_reverse_t reverse;
    shell_flow_reverse_build(&graph, &reverse);
    shell_flow_order_t order;
    shell_flow_forward_index(&graph, 0, &reached);
    shell_flow_order_build(&graph, &reached, &order);
    CHECK(order.acyclic == !cyclic);
    shell_flow_components_t index;
    shell_flow_components_build(&graph, &reached, &index);
    for (size_t j = 0; j < sizeof missing / sizeof *missing; ++j) {
      uint8_t label = missing[j];
      if (label)
        stop[LABELS + label - 1u] = 0;
      uint16_t expected = label ? label - 1u : SHELL_FLOW_NO_POINT;
      CHECK(shell_flow_label_exit_bypass(&graph, &reverse, &exits, observe,
                                         stop, LABELS) == expected);
      CHECK(shell_flow_label_exit_bypass_components(&graph, &reverse, &index,
                                                    &exits, observe, stop,
                                                    LABELS) == expected);
      if (order.acyclic)
        CHECK(shell_flow_label_exit_bypass_ordered(
                  &graph, &order, &exits, observe, stop, LABELS) == expected);
      if (label)
        stop[LABELS + label - 1u] = label;
    }
  }
  /* The reverse index includes all predecessors, but a root in the suffix
   * excludes earlier observations even when an exit is reachable from them. */
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build(&graph, &reverse);
  shell_flow_components_t index;
  shell_flow_forward_index(&graph, LABELS, &reached);
  shell_flow_components_build(&graph, &reached, &index);
  stop[LABELS] = 0;
  CHECK(shell_flow_label_exit_bypass(&graph, &reverse, &exits, observe, stop,
                                     LABELS) == 0);
  CHECK(shell_flow_label_exit_bypass_components(&graph, &reverse, &index,
                                                &exits, observe, stop,
                                                LABELS) == SHELL_FLOW_NO_POINT);
}

/* Independent scalar fixed point: one label at a time, scanning all
 * original edges until no previously valid observation can turn stale. */
static unsigned oracle_forward_planes(const shell_flow_graph_t *graph,
                                      const shell_flow_point_set_t *reached,
                                      const uint64_t *seeds,
                                      const uint8_t *observe,
                                      const uint8_t *barrier) {
  unsigned witness = 0;
  for (uint8_t label = 1; label <= 2; ++label) {
    bool stale[3] = {0};
    for (uint16_t p = 0; p < 3; ++p)
      stale[p] = shell_flow_point_contains(reached, p) && barrier[p] != label &&
                 (seeds[p] & (1u << (label - 1u)));
    bool changed;
    do {
      changed = false;
      for (uint16_t p = 0; p < 3; ++p) {
        if (!stale[p])
          continue;
        for (unsigned e = 0; e < graph->points[p].successor_count; ++e) {
          uint16_t q = graph->points[p].successor[e];
          if (barrier[q] != label && !stale[q]) {
            stale[q] = true;
            changed = true;
          }
        }
      }
    } while (changed);
    for (uint16_t p = 0; p < 3; ++p)
      if (stale[p] && observe[p] == label)
        witness |= 1u << p;
  }
  return witness;
}

static void all_small_forward_planes(void) {
  shell_flow_graph_t graph = {.point_count = 3};
  for (unsigned t = 0; t < 343; ++t) {
    unsigned code = t;
    for (uint16_t p = 0; p < 3; ++p) {
      unsigned mask = code % 7u;
      code /= 7u;
      graph.points[p].successor_count = 0;
      for (uint16_t q = 0; q < 3; ++q)
        if (mask & (1u << q))
          graph.points[p].successor[graph.points[p].successor_count++] = q;
    }
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, 0, &reached);
    shell_flow_order_t order;
    shell_flow_order_build(&graph, &reached, &order);
    shell_flow_components_t index;
    shell_flow_components_build(&graph, &reached, &index);
    shell_flow_schedule_t schedule;
    shell_flow_schedule_build(&graph, &reached, &schedule);
    const uint8_t observe[3] = {1, 2, 1};
    for (unsigned m = 0; m < 64; ++m) {
      const uint64_t seeds[3] = {m & 3u, m >> 2u & 3u, m >> 4u};
      for (unsigned b = 0; b < 27; ++b) {
        const uint8_t barrier[3] = {b % 3u, b / 3u % 3u, b / 9u};
        unsigned expected =
            oracle_forward_planes(&graph, &reached, seeds, observe, barrier);
        uint16_t found = shell_flow_label_barrier(&graph, &reached, seeds,
                                                  observe, barrier, 1);
        CHECK(found == SHELL_FLOW_NO_POINT
                  ? !expected
                  : found < 3 && (expected & (1u << found)));
        found = shell_flow_label_barrier_components(&graph, &index, seeds,
                                                    observe, barrier, 1);
        CHECK(found == SHELL_FLOW_NO_POINT
                  ? !expected
                  : found < 3 && (expected & (1u << found)));
        found =
            schedule.acyclic
                ? shell_flow_label_barrier_ordered(&graph, &schedule.order,
                                                   seeds, observe, barrier, 1)
                : shell_flow_label_barrier_components(
                      &graph, &schedule.components, seeds, observe, barrier, 1);
        CHECK(found == SHELL_FLOW_NO_POINT
                  ? !expected
                  : found < 3 && (expected & (1u << found)));
        if (order.acyclic) {
          found = shell_flow_label_barrier_ordered(&graph, &order, seeds,
                                                   observe, barrier, 1);
          CHECK(found == SHELL_FLOW_NO_POINT
                    ? !expected
                    : found < 3 && (expected & (1u << found)));
        }
      }
    }
  }
}

/* Check generation after a repair and a barrier on the generating point,
 * including planes whose labels do not start at one. */
static void wide_forward_planes(void) {
  const uint8_t bases[] = {1, 65, 129, 193};
  for (unsigned i = 0; i < sizeof bases / sizeof *bases; ++i) {
    uint8_t base = bases[i];
    uint8_t last = (uint8_t)(base + (i == 3 ? 62u : 63u));
    shell_flow_graph_t graph = {.point_count = 6};
    for (uint16_t p = 0; p < 5; ++p) {
      graph.points[p].successor_count = 1;
      graph.points[p].successor[0] = p + 1u;
    }
    uint64_t seeds[] = {UINT64_MAX, 0, 0, UINT64_MAX, 0, 0};
    const uint8_t observe[] = {0, 0, base, 0, last, 0};
    uint8_t barrier[] = {0, base, 0, last, 0, 0};
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, 0, &reached);
    shell_flow_order_t order;
    shell_flow_order_build(&graph, &reached, &order);
    CHECK(shell_flow_label_barrier_ordered(&graph, &order, seeds, observe,
                                           barrier,
                                           base) == SHELL_FLOW_NO_POINT);
    barrier[3] = base;
    CHECK(shell_flow_label_barrier_ordered(&graph, &order, seeds, observe,
                                           barrier, base) == 4);
    graph.points[5].successor_count = 1;
    graph.points[5].successor[0] = 2;
    shell_flow_components_t index;
    shell_flow_components_build(&graph, &reached, &index);
    CHECK(shell_flow_label_barrier(&graph, &reached, seeds, observe, barrier,
                                   base) == 4);
    CHECK(shell_flow_label_barrier_components(&graph, &index, seeds, observe,
                                              barrier, base) == 4);
    barrier[3] = last;
    CHECK(shell_flow_label_barrier(&graph, &reached, seeds, observe, barrier,
                                   base) == 2);
    CHECK(shell_flow_label_barrier_components(&graph, &index, seeds, observe,
                                              barrier, base) == 2);
    /* A seed before the selected root cannot leak into this closure. */
    seeds[3] = 0;
    shell_flow_forward_index(&graph, 2, &reached);
    shell_flow_components_build(&graph, &reached, &index);
    CHECK(shell_flow_label_barrier_components(&graph, &index, seeds, observe,
                                              barrier,
                                              base) == SHELL_FLOW_NO_POINT);
  }
}

static void fixed_builtin_points(void) {
  static const struct {
    const char *source;
    uint8_t raw;
    bool success;
  } cases[] = {
      {"true", SHELL_DEP_RETURN_SUCCESS, true},
      {"false", SHELL_DEP_RETURN_FAILURE, false},
      {": ignored", SHELL_DEP_RETURN_SUCCESS, true},
      {"'false' --help", SHELL_DEP_RETURN_FAILURE, false},
      {"! true", SHELL_DEP_RETURN_SUCCESS, false},
      {"! false", SHELL_DEP_RETURN_FAILURE, true},
      {"! ! false", SHELL_DEP_RETURN_FAILURE, false},
      {"builtin false", SHELL_DEP_RETURN_FAILURE, false},
      {"command -- true", SHELL_DEP_RETURN_SUCCESS, true},
      {"builtin command -p false", SHELL_DEP_RETURN_FAILURE, false},
      {"command builtin : text", SHELL_DEP_RETURN_SUCCESS, true},
  };
  static shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    CHECK(shellsplit_test_dep_graph_parse(cases[i].source,
                                          strlen(cases[i].source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    CHECK(flow.point_count == 5);
    CHECK(flow.points[3].kind == SHELL_FLOW_INVOKE);
    CHECK(graph.nodes[flow.points[3].owner].cmd.status_builtin_return ==
          cases[i].raw);
    CHECK(flow.points[4].kind == (cases[i].raw == SHELL_DEP_RETURN_SUCCESS
                                      ? SHELL_FLOW_RETURN_SUCCESS
                                      : SHELL_FLOW_RETURN_FAILURE));
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
          cases[i].success);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) !=
          cases[i].success);
  }
}

static void retained_history_editor_writes(void) {
  static const struct {
    const char *source;
    uint8_t effects[2];
    unsigned count;
  } cases[] = {
      {"shopt -s histverify histreedit; shopt -u histverify",
       {SHELL_EDITOR_OPTION_ALL,
        SHELL_EDITOR_HISTORY_VERIFY << SHELL_EDITOR_DISABLE_SHIFT},
       2},
      {"command -- shopt -s nonexistent histverify <input",
       {SHELL_EDITOR_HISTORY_VERIFY},
       1},
      {"(shopt -s histreedit); shopt -q histverify",
       {SHELL_EDITOR_HISTORY_REEDIT,
        SHELL_EDITOR_HISTORY_VERIFY << SHELL_EDITOR_QUERY_SHIFT},
       2},
      {"shopt -su histverify; shopt -u -- histreedit",
       {0, SHELL_EDITOR_HISTORY_REEDIT << SHELL_EDITOR_DISABLE_SHIFT},
       2},
      {"shopt -s histverify | [[ a == a ]]", {SHELL_EDITOR_HISTORY_VERIFY}, 1},
      {"[[ a == a ]] | shopt -u histverify histreedit",
       {SHELL_EDITOR_OPTION_ALL << SHELL_EDITOR_DISABLE_SHIFT},
       1},
      {"shopt -s histverify | true", {0, 0}, 2},
      {"shopt -q -- histreedit",
       {SHELL_EDITOR_HISTORY_REEDIT << SHELL_EDITOR_QUERY_SHIFT},
       1},
      {"shopt -qp histverify; shopt -q histverify histreedit",
       {0, SHELL_EDITOR_OPTION_ALL << SHELL_EDITOR_QUERY_SHIFT},
       2},
      {"shopt -q histverify nonexistent; shopt -q nonexistent histreedit",
       {0, 0},
       2},
      {"shopt -q histverify histreedit | [[ a == a ]]",
       {SHELL_EDITOR_OPTION_ALL << SHELL_EDITOR_QUERY_SHIFT},
       1},
      {"shopt -q histverify | [[ a == a ]]",
       {SHELL_EDITOR_HISTORY_VERIFY << SHELL_EDITOR_QUERY_SHIFT},
       1},
  };
  static shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(cases[i].source,
                                          strlen(cases[i].source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    unsigned seen = 0;
    for (uint32_t j = 0; j < graph.node_count; ++j) {
      const shell_dep_node_t *node = &graph.nodes[j];
      if (node->type != SHELL_NODE_CMD ||
          node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
        continue;
      CHECK(seen < cases[i].count);
      CHECK(node->cmd.status_editor_options == cases[i].effects[seen++]);
    }
    CHECK(seen == cases[i].count);
  }
}

static void editor_write_phases_are_separate_from_setup(void) {
  const char source[] =
      "shopt -s histverify <input; shopt -s missing_flag histreedit; "
      "false && shopt -u histverify; shopt -q histverify";
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t commands;
  shell_flow_editor_write_index_t result;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &commands);
  shell_flow_editor_write_index_build(&dep, &flow, &commands, &result);
  uint8_t success = shell_flow_owner_next(&result.success, 0);
  uint8_t failure = shell_flow_owner_next(&result.failure, 0);
  CHECK(success != SHELL_FLOW_NO_OWNER && failure != SHELL_FLOW_NO_OWNER);
  CHECK(success != failure);
  CHECK(dep.nodes[success].cmd.status_editor_options ==
        SHELL_EDITOR_HISTORY_VERIFY);
  CHECK(dep.nodes[failure].cmd.status_editor_options ==
        SHELL_EDITOR_HISTORY_REEDIT);
  CHECK(shell_flow_owner_next(&result.success, success + 1u) ==
        SHELL_FLOW_NO_OWNER);
  CHECK(shell_flow_owner_next(&result.failure, failure + 1u) ==
        SHELL_FLOW_NO_OWNER);
  CHECK(commands.setup_status[success] == SHELL_FLOW_SETUP_REACHED);
}

static void editor_option_flow_joins_and_restores(void) {
  enum {
    ON = (1u << SHELL_EDITOR_HISTORY_VERIFY) | (1u << SHELL_EDITOR_OPTION_ALL),
    OFF = (1u << 0) | (1u << SHELL_EDITOR_HISTORY_REEDIT),
    BOTH = SHELL_EDITOR_CONFIG_ALL,
    EXCLUSIVE = (1u << SHELL_EDITOR_HISTORY_VERIFY) |
                (1u << SHELL_EDITOR_HISTORY_REEDIT),
  };
  static const struct {
    const char *source;
    uint8_t inner, outer;
  } cases[] = {
      {"shopt -s histverify; : after", 0, ON},
      {"shopt -u histverify; shopt -s histverify <input; : after", 0, BOTH},
      {"shopt -s missing_flag histverify || : after", 0, ON},
      {"shopt -u histverify; ( shopt -s histverify; : inner ); : after", ON,
       OFF},
      {"shopt -u histverify; shopt -s histverify | [[ a == a ]]; : after", 0,
       OFF},
      {"if probe; then shopt -s histverify; else shopt -u histverify; fi; : "
       "after",
       0, BOTH},
      {"shopt -s histverify; outside; : after", 0, BOTH},
      {"if probe; then shopt -s histverify; shopt -u histreedit; else "
       "shopt -u histverify; shopt -s histreedit; fi; : after",
       0, EXCLUSIVE},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_schedule_t schedule;
    shell_flow_editor_state_index_t cold, ordered;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &commands);
    shell_flow_schedule_build(&flow, &reached, &schedule);
    shell_flow_editor_state_index_build(&dep, &flow, &commands, NULL, &cold);
    shell_flow_editor_state_index_build(&dep, &flow, &commands, &schedule,
                                        &ordered);
    uint8_t inner = 0, outer = 0;
    for (uint16_t j = 0; j < commands.invocation_count; ++j) {
      uint8_t owner = flow.points[commands.invocation[j]].owner;
      const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
      CHECK(cold.launch[owner] == ordered.launch[owner]);
      if (cmd->token_count != 2 || cmd->token_lens[0] != 1 ||
          cmd->tokens[0][0] != ':' || cmd->token_lens[1] != 5)
        continue;
      if (!memcmp(cmd->tokens[1], "after", 5))
        outer = cold.launch[owner];
      else if (!memcmp(cmd->tokens[1], "inner", 5))
        inner = cold.launch[owner];
    }
    CHECK(outer == cases[i].outer && inner == cases[i].inner);
  }
}

static void literal_builtin_route(const char *builtin, const char *source,
                                  uint8_t raw, unsigned invoked,
                                  unsigned setups, bool success, bool failure) {
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  shell_dep_error_t parsed = shellsplit_test_dep_graph_parse(
      source, strlen(source), "/project", NULL, &dep);
  if (parsed != SHELL_DEP_OK)
    fprintf(stderr, "Literal builtin route refused (%d): %s\n", parsed, source);
  CHECK(parsed == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  bool modeled = shell_flow_graph_build(&dep, &flow);
  if (!modeled)
    fprintf(stderr, "Unmodeled literal builtin route: %s\n", source);
  CHECK(modeled);
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  if (shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) !=
          success ||
      shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) !=
          failure)
    fprintf(stderr, "Unexpected literal builtin exit coverage: %s\n", source);
  CHECK(phases.invocation_count == invoked);
  CHECK(phases.setup_count == setups);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
        success);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
        failure);
  unsigned matches = 0;
  for (uint16_t i = 0; i < phases.invocation_count; ++i) {
    uint8_t owner = flow.points[phases.invocation[i]].owner;
    const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
    uint32_t t = cmd->effective_command_token;
    size_t width = strlen(builtin);
    if (cmd->token_lens[t] != width || memcmp(cmd->tokens[t], builtin, width))
      continue;
    CHECK(cmd->status_builtin_return == raw);
    ++matches;
  }
  CHECK(matches == 1u);
}

/* An excluded report form can retain other dependency facts, but not a
 * phase certificate from this grammar. */
static void unproved_builtin_report(const char *source) {
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  unsigned commands = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    if (graph.nodes[i].type != SHELL_NODE_CMD)
      continue;
    ++commands;
    CHECK(graph.nodes[i].cmd.status_builtin_return ==
          SHELL_DEP_RETURN_UNPROVED);
  }
  CHECK(commands == 1u);
}

static void saved_capture_source_survives_later_register_replacement(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script, *name;
    bool expected;
  } cases[] = {
      {"[[ inv42 =~ inv([0123456789]+) ]]; if saved=${BASH_REMATCH[1]}; "
       "then [[ zone7 =~ zone([0123456789]+) ]]; bill \"$saved\"; fi",
       "saved", true},
      {"[[ inv42 =~ inv([0123456789]+) ]]; if saved=${BASH_REMATCH[1]}; "
       "then [[ zone7 =~ zone([0123456789]+) ]]; bill \"$saved\"; fi",
       "other", false},
      {"[[ inv42 =~ inv([0123456789]+) ]]; saved=${BASH_REMATCH[1]}; "
       "[[ zone7 =~ zone([0123456789]+) ]]; bill \"$saved\"",
       "saved", false},
      {"[[ inv42 =~ inv([0123456789]+) ]]; if probe; "
       "then saved=${BASH_REMATCH[1]}; else saved=${BASH_REMATCH[1]}; "
       "fi && bill \"$saved\"",
       "saved", true},
      {"[[ inv42 =~ inv([0123456789]+) ]]; if probe; "
       "then saved=${BASH_REMATCH[1]}; else saved=${BASH_REMATCH[0]}; "
       "fi && bill \"$saved\"",
       "saved", false},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t flow;
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_point_set_t reached;
    shell_flow_schedule_t schedule;
    uint16_t register_origins[SHELL_FLOW_MAX_POINTS];
    shell_flow_capture_source_t sources[SHELL_FLOW_MAX_POINTS];
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_schedule_build(&flow, &reached, &schedule);
    shell_flow_decimal_capture_origins(&dep, &flow, &schedule,
                                       register_origins);
    shell_flow_saved_decimal_capture_sources(&dep, &flow, &schedule,
                                             register_origins, cases[t].name,
                                             strlen(cases[t].name), sources);
    unsigned found = 0;
    for (uint16_t at = 0; at < flow.point_count; ++at) {
      if (flow.points[at].kind != SHELL_FLOW_INVOKE)
        continue;
      const shell_dep_cmd_t *cmd = &dep.nodes[flow.points[at].owner].cmd;
      if (cmd->token_lens[0] != 4u || memcmp(cmd->tokens[0], "bill", 4u))
        continue;
      ++found;
      CHECK((sources[at].owner != SHELL_FLOW_NO_OWNER) == cases[t].expected);
      if (cases[t].expected) {
        const char *bytes;
        size_t length;
        CHECK(sources[at].slot == 1u);
        CHECK(shell_dep_decimal_capture_slot(&dep.nodes[sources[at].owner].cmd,
                                             sources[at].slot, &bytes,
                                             &length) == SHELL_DEP_CAPTURE_SET);
        CHECK(length == 2u && memcmp(bytes, "42", 2) == 0);
      }
    }
    CHECK(found == 1u);
  }
}

static void
single_persistent_aux_copy_has_fallible_setup_before_raw_return(void) {
  static shell_dep_graph_t dep;
  const char source[] =
      "exec 3>writer; exec 4>&3; exec 3>&-; exec 4>&-; wait -f";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  uint8_t owner = SHELL_FLOW_NO_OWNER;
  for (uint32_t j = 0; j < dep.edge_count; ++j) {
    const shell_dep_edge_t *edge = &dep.edges[j];
    if (edge->type == SHELL_EDGE_FD_OPEN &&
        edge->flags == SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP &&
        edge->source_fd == 3 && edge->target_fd == 4) {
      CHECK(edge->from == edge->to && owner == SHELL_FLOW_NO_OWNER);
      owner = (uint8_t)edge->from;
    }
  }
  CHECK(owner != SHELL_FLOW_NO_OWNER);
  CHECK(dep.nodes[owner].cmd.status_file_redirections);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  unsigned setup = 0, success = 0;
  for (uint16_t at = 0; at < graph.point_count; ++at) {
    const shell_flow_point_t *point = &graph.points[at];
    if (point->owner != owner)
      continue;
    if (point->kind == SHELL_FLOW_FILE_SETUP) {
      ++setup;
      CHECK(point->successor_count == 2u);
      CHECK(graph.points[point->successor[0]].kind == SHELL_FLOW_INVOKE);
    }
    success += point->kind == SHELL_FLOW_RETURN_SUCCESS;
  }
  CHECK(setup == 1u && success == 1u);
}

static void single_persistent_aux_move_retains_its_paired_source_close(void) {
  static shell_dep_graph_t dep;
  const char source[] = "exec 3>writer; exec 4>&3-; exec 4>&-; wait -f";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  uint8_t owner = SHELL_FLOW_NO_OWNER;
  for (uint32_t j = 0; j < dep.edge_count; ++j) {
    const shell_dep_edge_t *edge = &dep.edges[j];
    if (edge->type == SHELL_EDGE_FD_OPEN &&
        edge->flags == SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP &&
        edge->source_fd == 3 && edge->target_fd == 4) {
      CHECK(edge->from == edge->to && owner == SHELL_FLOW_NO_OWNER);
      owner = (uint8_t)edge->from;
    }
  }
  CHECK(owner != SHELL_FLOW_NO_OWNER);
  CHECK(dep.nodes[owner].cmd.status_file_redirections);
  unsigned source_closes = 0;
  for (uint32_t j = 0; j < dep.edge_count; ++j)
    if (dep.edges[j].type == SHELL_EDGE_FD_CLOSE &&
        dep.edges[j].from == owner) {
      CHECK(dep.edges[j].to == owner && dep.edges[j].source_fd == 3);
      ++source_closes;
    }
  CHECK(source_closes == 1u);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  unsigned setup = 0;
  for (uint16_t at = 0; at < graph.point_count; ++at)
    if (graph.points[at].owner == owner &&
        graph.points[at].kind == SHELL_FLOW_FILE_SETUP) {
      CHECK(graph.points[at].successor_count == 2u);
      ++setup;
    }
  CHECK(setup == 1u);
}

static void persistent_aux_edit_certifies_only_a_sole_parent_operation(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *script;
    shell_dep_aux_edit_kind_t edit;
  } cases[] = {
      {"exec 3>&-", SHELL_DEP_AUX_EDIT_CLOSE},
      {"exec 3>writer; exec 4>&3", SHELL_DEP_AUX_EDIT_COPY},
      {"exec 3<reader; exec 4<&3-", SHELL_DEP_AUX_EDIT_MOVE},
      {"exec 3>writer", SHELL_DEP_AUX_EDIT_REBIND},
      {"exec 3>writer 4>&3", 0},
      {"exec 3>&- 4>&-", 0},
      {"exec 3>writer; exec 2>&3", 0},
      {"exec 4>writer; exec 4>&4", SHELL_DEP_AUX_EDIT_PRESERVE},
      {"exec 4>writer; exec 4>&4-", SHELL_DEP_AUX_EDIT_PRESERVE},
      {"exec 3>writer; (exec 4>&3)", 0},
      {"exec 3>writer; exec 4>&3 &", 0},
      {"exec 3>writer; : 4>&3", 0},
      {"exec 3>writer; exec bad 4>&3", 0},
      {"exec 3>writer; exec -a 4>&3", 0},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].script;
    shell_dep_error_t code = shellsplit_test_dep_graph_parse(
        source, strlen(source), "/project", NULL, &dep);
    if (code != SHELL_DEP_OK)
      fprintf(stderr, "cannot build auxiliary edit fixture %s: %d\n", source,
              (int)code);
    CHECK(code == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    unsigned edits = 0;
    for (uint32_t j = 0; j < dep.node_count; ++j)
      if (dep.nodes[j].type == SHELL_NODE_CMD &&
          dep.nodes[j].cmd.status_persistent_single_aux_edit &&
          (dep.nodes[j].cmd.status_persistent_single_aux_edit !=
               SHELL_DEP_AUX_EDIT_REBIND ||
           cases[i].edit == SHELL_DEP_AUX_EDIT_REBIND)) {
        ++edits;
        CHECK(dep.nodes[j].cmd.status_persistent_single_aux_edit ==
              cases[i].edit);
      }
    CHECK(edits == (unsigned)(cases[i].edit != SHELL_DEP_AUX_EDIT_NONE));
  }
}

static void persistent_edits_require_their_original_descriptor_edges(void) {
  static shell_dep_graph_t dep;
  const char source[] = "exec 3>w; exec 5>&3; exec 7>&5-; exec 7>&-";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  shell_flow_aux_edit_index_t edits;
  shell_flow_aux_edit_index_build(&dep, &edits);
  unsigned seen = 0;
  for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
    shell_flow_aux_edit_t edit = shell_flow_aux_edit(&edits, (uint8_t)owner);
    switch (edit.kind) {
    case SHELL_DEP_AUX_EDIT_COPY:
      CHECK(edit.source_fd == 3 && edit.target_fd == 5);
      seen |= 1u;
      break;
    case SHELL_DEP_AUX_EDIT_MOVE:
      CHECK(edit.source_fd == 5 && edit.target_fd == 7);
      seen |= 2u;
      break;
    case SHELL_DEP_AUX_EDIT_CLOSE:
      CHECK(edit.source_fd == 7 && edit.target_fd == SHELL_DEP_FD_NONE);
      seen |= 4u;
      break;
    default:
      CHECK(edit.source_fd == SHELL_DEP_FD_NONE);
      CHECK(edit.target_fd == SHELL_DEP_FD_NONE);
    }
  }
  CHECK(seen == 7u);
  /* A copy and a separate close in one exec are not a sole move. */
  const char compound[] = "exec 5>w; exec 7>&5 5>&-";
  CHECK(shellsplit_test_dep_graph_parse(compound, sizeof compound - 1u,
                                        "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_aux_edit_index_build(&dep, &edits);
  for (uint32_t j = 0; j < dep.edge_count; ++j) {
    const shell_dep_edge_t *edge = &dep.edges[j];
    if (edge->type == SHELL_EDGE_FD_OPEN &&
        edge->flags == SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP &&
        edge->source_fd == 5 && edge->target_fd == 7) {
      CHECK(shell_flow_aux_edit(&edits, edge->from).kind ==
            SHELL_DEP_AUX_EDIT_NONE);
      return;
    }
  }
  CHECK(false);
}

static void parent_aliases_distinguish_successful_copy_move_and_close(void) {
  static shell_dep_graph_t dep;
  static shell_flow_graph_t flow;
  shell_flow_aux_edit_index_t edits;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  uint16_t state[SHELL_FLOW_MAX_POINTS];
  const char source[] = "exec 3>w && exec 4>&3 && exec 6>&4- && "
                        "exec 3>&- && exec 6>&- && wait -f";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_flow_parent_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_schedule_build(&flow, &reached, &schedule);
  shell_flow_aux_edit_index_build(&dep, &edits);
  shell_flow_command_index_t commands;
  shell_flow_command_index_build(&flow, &reached, &commands);
  CHECK(commands.success_count == 6u && commands.invocation_count == 6u);
  uint16_t start = commands.success[0];
  shell_flow_parent_aux_aliases(&flow, &schedule, &edits, start, 3u, state);
  unsigned before[] = {1u, 1u, 3u, 9u, 8u};
  for (unsigned j = 0; j < 5u; ++j)
    CHECK(state[commands.success[j]] ==
          (SHELL_FLOW_AUX_ALIAS_REACHED | before[j]));
  CHECK(state[commands.invocation[5]] == SHELL_FLOW_AUX_ALIAS_REACHED);
}

static void temporary_and_isolated_setup_do_not_poison_parent_aliases(void) {
  static shell_dep_graph_t dep;
  static shell_flow_graph_t flow;
  shell_flow_aux_edit_index_t edits;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  uint16_t state[SHELL_FLOW_MAX_POINTS];
  static const struct {
    const char *script;
    unsigned expected;
  } cases[] = {
      {"exec 3>w && { : 4>temp; } && exec 3>&- && wait -f", 0},
      {"exec 3>w && (exec 4>temp) && exec 3>&- && wait -f", 0},
      {"exec 3>w && exec 4>v 5>u && exec 3>&- && wait -f",
       SHELL_FLOW_AUX_ALIASES_UNKNOWN},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    const char *source = cases[j].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    bool built = shell_flow_parent_graph_build(&dep, &flow);
    if (!built)
      fprintf(stderr, "cannot build alias scope fixture: %s\n", source);
    CHECK(built);
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_schedule_build(&flow, &reached, &schedule);
    shell_flow_aux_edit_index_build(&dep, &edits);
    shell_flow_command_index_t commands;
    shell_flow_command_index_build(&flow, &reached, &commands);
    CHECK(commands.success_count >= 2u && commands.invocation_count >= 3u);
    shell_flow_parent_aux_aliases(&flow, &schedule, &edits, commands.success[0],
                                  3u, state);
    CHECK(state[commands.invocation[commands.invocation_count - 1u]] ==
          (SHELL_FLOW_AUX_ALIAS_REACHED | cases[j].expected));
  }
}

static void parent_aliases_join_same_shell_arms_without_child_mutations(void) {
  static shell_dep_graph_t dep;
  static shell_flow_graph_t flow;
  shell_flow_aux_edit_index_t edits;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  uint16_t state[SHELL_FLOW_MAX_POINTS];
  static const struct {
    const char *script;
    unsigned aliases;
  } cases[] = {
      {"exec 3>w && if verify; then exec 4>&3 && exec 3>&-; "
       "else exec 3>&-; fi && wait -f",
       2},
      {"exec 3>w && if verify; then exec 4>&3 && exec 3>&- && exec 4>&-; "
       "else { exec 3>&-; }; fi && wait -f",
       0},
      {"exec 3>w && (exec 3>&-) && wait -f", 1},
  };
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    const char *source = cases[j].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_schedule_build(&flow, &reached, &schedule);
    shell_flow_aux_edit_index_build(&dep, &edits);
    shell_flow_command_index_t commands;
    shell_flow_command_index_build(&flow, &reached, &commands);
    CHECK(commands.success_count >= 2u && commands.invocation_count >= 3u);
    shell_flow_parent_aux_aliases(&flow, &schedule, &edits, commands.success[0],
                                  3u, state);
    CHECK(state[commands.invocation[commands.invocation_count - 1u]] ==
          (SHELL_FLOW_AUX_ALIAS_REACHED | cases[j].aliases));
  }
}

static void successful_parent_rebind_releases_only_the_overwritten_alias(void) {
  static shell_dep_graph_t dep;
  static shell_flow_graph_t flow;
  shell_flow_aux_edit_index_t edits;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  uint16_t state[SHELL_FLOW_MAX_POINTS];
  static const struct {
    const char *script;
    unsigned aliases;
  } cases[] = {
      {"exec 3>w && exec 3>replacement && wait -f", 0u},
      {"exec 3>w && exec 4>&3 && exec 3<>replacement && wait -f", 2u},
      {"exec 3>w && { exec 3>replacement || :; } && wait -f", 1u},
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = limits.capture_output_opens = true;
  for (size_t j = 0; j < sizeof cases / sizeof *cases; ++j) {
    const char *source = cases[j].script;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          &limits, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_schedule_build(&flow, &reached, &schedule);
    shell_flow_aux_edit_index_build(&dep, &edits);
    shell_flow_command_index_t commands;
    shell_flow_command_index_build(&flow, &reached, &commands);
    CHECK(commands.success_count >= 2u && commands.invocation_count >= 3u);
    /* Seed after the successful open's rebind transfer, not before it. */
    uint16_t initial = flow.points[commands.success[0]].successor[0];
    shell_flow_parent_aux_aliases(&flow, &schedule, &edits, initial, 3u, state);
    CHECK(state[commands.invocation[commands.invocation_count - 1u]] ==
          (SHELL_FLOW_AUX_ALIAS_REACHED | cases[j].aliases));
  }
}

static void parent_writer_seeds_only_successful_selected_pathname_opens(void) {
  static shell_dep_graph_t dep;
  static shell_flow_graph_t flow;
  shell_flow_aux_edit_index_t edits;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  uint16_t state[SHELL_FLOW_MAX_POINTS];
  const char source[] = "if verify; then exec 4>w && inspect; "
                        "else exec 7>w && inspect; fi; wait -f";
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = limits.capture_output_opens = true;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_flow_parent_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_schedule_build(&flow, &reached, &schedule);
  shell_flow_aux_edit_index_build(&dep, &edits);
  shell_flow_command_index_t commands;
  shell_flow_command_index_build(&flow, &reached, &commands);
  shell_flow_aux_writer_origins_t origins = {0};
  unsigned count = 0;
  for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
    if (shell_flow_aux_edit(&edits, owner).kind != SHELL_DEP_AUX_EDIT_REBIND)
      continue;
    shell_flow_owner_insert(&origins.writers, owner);
    ++count;
  }
  CHECK(count == 2u);
  shell_flow_parent_aux_writers(&flow, &schedule, &edits, &origins, state);
  unsigned inspected = 0;
  for (uint16_t j = 0; j < commands.invocation_count; ++j) {
    uint16_t at = commands.invocation[j];
    const shell_dep_cmd_t *cmd = &dep.nodes[flow.points[at].owner].cmd;
    if (cmd->token_lens[0] == 7u && !memcmp(cmd->tokens[0], "inspect", 7u)) {
      unsigned mask = state[at] & SHELL_FLOW_AUX_ALIAS_MASK;
      CHECK(mask == 2u || mask == 16u);
      inspected |= mask;
    }
  }
  CHECK(inspected == (2u | 16u));
  CHECK(state[commands.invocation[commands.invocation_count - 1u]] ==
        (SHELL_FLOW_AUX_ALIAS_REACHED | 2u | 16u));
}

static void parent_self_move_preserves_open_and_closed_descriptor_tables(void) {
  static shell_dep_graph_t dep;
  static shell_flow_graph_t flow;
  shell_flow_aux_edit_index_t edits;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  uint16_t state[SHELL_FLOW_MAX_POINTS];
  const char source[] = "exec 3>w && exec 3>&3- && exec 6>&- && "
                        "exec 6<&6- && wait -f";
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = limits.capture_output_opens = true;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_parent_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_schedule_build(&flow, &reached, &schedule);
  shell_flow_aux_edit_index_build(&dep, &edits);
  shell_flow_command_index_t commands;
  shell_flow_command_index_build(&flow, &reached, &commands);
  shell_flow_aux_writer_origins_t origins = {0};
  uint8_t writer = flow.points[commands.success[0]].owner;
  shell_flow_owner_insert(&origins.writers, writer);
  shell_flow_parent_aux_writers(&flow, &schedule, &edits, &origins, state);
  unsigned self = 0;
  for (uint16_t j = 0; j < commands.invocation_count; ++j) {
    uint16_t at = commands.invocation[j];
    uint8_t owner = flow.points[at].owner;
    if (shell_flow_aux_edit(&edits, owner).kind != SHELL_DEP_AUX_EDIT_PRESERVE)
      continue;
    ++self;
    CHECK(commands.setup_status[owner] == SHELL_FLOW_SETUP_UNMODELED);
    CHECK(state[at] == (SHELL_FLOW_AUX_ALIAS_REACHED | 1u));
  }
  CHECK(self == 2u);
  CHECK(state[commands.invocation[commands.invocation_count - 1u]] ==
        (SHELL_FLOW_AUX_ALIAS_REACHED | 1u));
}

static void saved_decimal_capture_is_a_successful_store_not_a_command(void) {
  const char source[] = "[[ inv42 =~ inv([0123456789]+) ]]; "
                        "if saved=${BASH_REMATCH[1]}; then bill \"$saved\"; fi";
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  shell_flow_point_set_t reached, from_save;
  shell_flow_command_index_t phases;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.invocation_count == 1u);
  unsigned stores = 0;
  for (uint16_t at = 0; at < graph.point_count; ++at) {
    const shell_flow_point_t *point = &graph.points[at];
    if (point->kind != SHELL_FLOW_DECIMAL_CAPTURE_SAVE)
      continue;
    ++stores;
    CHECK(dep.nodes[point->owner].cmd.status_decimal_capture_save);
    const shell_dep_doc_t *doc =
        &dep.nodes[point->decimal_capture_document].doc;
    CHECK(doc->name_len == 5u && !memcmp(doc->name, "saved", 5u));
    shell_flow_forward_index(&graph, at, &from_save);
    CHECK(shell_flow_point_contains(&from_save, phases.invocation[0]));
  }
  CHECK(stores == 1u);
}

static void optind_restart_has_its_own_successful_store_point(void) {
  static shell_dep_graph_t dep;
  static const char *const scripts[] = {
      "if OPTIND=1; then getopts q choice -q; fi",
      "OPTIND='1' && getopts q choice -q",
      "OPTIND=$'\\x31' && getopts q choice -q",
      "! OPTIND=1 || getopts q choice -q",
      "OPTIND=1; getopts q choice -q",
  };
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached, from_reset;
    shell_flow_command_index_t phases;
    const char *source = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &phases);
    uint16_t reset = SHELL_FLOW_NO_POINT;
    CHECK(phases.invocation_count == 1u);
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if (point->kind != SHELL_FLOW_OPTIND_RESET)
        continue;
      CHECK(reset == SHELL_FLOW_NO_POINT);
      reset = at;
      CHECK(dep.nodes[point->owner].cmd.status_optind_reset);
      const shell_dep_doc_t *doc = &dep.nodes[point->optind_reset_document].doc;
      CHECK(doc->name_len == 6u && !memcmp(doc->name, "OPTIND", 6));
    }
    CHECK(reset != SHELL_FLOW_NO_POINT);
    shell_flow_forward_index(&graph, reset, &from_reset);
    CHECK(shell_flow_point_contains(&from_reset, phases.invocation[0]));
  }
}

static void temporary_getopts_setup_is_not_a_persistent_cursor_store(void) {
  static shell_dep_graph_t dep;
  const char source[] = "OPTIND=1 getopts q choice -q; getopts q choice -q";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  shell_flow_point_set_t reached;
  shell_flow_owner_set_t fresh;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_getopts_fresh_batches(&dep, &graph, &reached, &fresh);
  unsigned setup = 0, batches = 0;
  for (uint16_t at = 0; at < graph.point_count; ++at) {
    const shell_flow_point_t *point = &graph.points[at];
    if (point->kind == SHELL_FLOW_TEMP_OPTIND_SETUP) {
      ++setup;
      CHECK(point->successor_count == 2u);
    }
    CHECK(point->kind != SHELL_FLOW_OPTIND_RESET);
    if (point->kind == SHELL_FLOW_INVOKE)
      CHECK(shell_flow_owner_contains(&fresh, point->owner) ==
            (++batches == 1u));
  }
  CHECK(setup == 1u && batches == 2u);
}

static void getopts_usage_routes(void) {
  literal_builtin_route("getopts", "getopts && no_launch",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("getopts", "( builtin getopts -- a; exit )",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, false, true);
  literal_builtin_route("getopts", "[[ -n ready ]] | command getopts -Z a dest",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("getopts", "! getopts -- a >report",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, true, false);
  literal_builtin_route("getopts", "getopts -- a dest -a",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("getopts",
                        "builtin getopts -- a dest >report || fallback",
                        SHELL_DEP_RETURN_EITHER, 2, 1, true, true);
  literal_builtin_route("getopts", "command getopts a dest -a && follow",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  unproved_builtin_report("getopts a bad/name -a");
  unproved_builtin_report("getopts \"$spec\" dest");
}

static void numeric_shift_routes(void) {
  literal_builtin_route("shift", "shift 0 || fallback",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shift", "builtin shift -- '-1' && unreachable",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shift", "( command shift -- 0 ) || fallback",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shift", "[[ -n ready ]] | shift 0 || fallback",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shift", "[[ -n ready ]] | shift -1 && unreachable",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shift", "shift 0 >/tmp/sink && launch",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  unproved_builtin_report("shift 1");
  unproved_builtin_report("shift 0 extra");
  unproved_builtin_report("shift -- 9223372036854775808");
  unproved_builtin_report("shift \"$count\"");
}

static void printed_option_routes(void) {
  literal_builtin_route("umask", "umask 09", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("umask", "builtin umask -Q", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("umask", "( command -- umask 09; exit )",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, false, true);
  literal_builtin_route("umask", "[[ -n ready ]] | umask 09",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("umask", "! umask -Q", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        true, false);
  literal_builtin_route("ulimit", "ulimit -Z", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("ulimit", "builtin ulimit -S -Z",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("ulimit", "( command -- ulimit -Q; exit )",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, false, true);
  literal_builtin_route("ulimit", "[[ -n ready ]] | ulimit -Q",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("ulimit", "! ulimit -Z", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        true, false);
  literal_builtin_route("hash", "hash -p", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("hash", "hash -p /toolchain/bin/worker",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("hash", "builtin hash -Q worker",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("hash", "( command -- hash -p; exit )",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, false, true);
  literal_builtin_route("hash", "! hash -Q", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        true, false);
  literal_builtin_route("dirs", "dirs topic", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("dirs", "dirs -c +nope", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("dirs", "builtin dirs --help", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("dirs", "( command -- dirs +nope; exit )",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, false, true);
  literal_builtin_route("dirs", "! dirs +nope", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        true, false);
  literal_builtin_route("times", "times -Q", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("times", "builtin times --help",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("times", "( command -- times -Q; exit )",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, false, true);
  literal_builtin_route("times", "[[ -n ready ]] | times -Q",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("times", "! times -Q >receipt",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, true, false);
  literal_builtin_route("pwd", "pwd -Z", SHELL_DEP_RETURN_FAILURE, 1, 0, false,
                        true);
  literal_builtin_route("pwd", "pwd -P -Z", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("pwd", "builtin pwd --help", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("pwd", "( command -- pwd -Z; exit )",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, false, true);
  literal_builtin_route("pwd", "! pwd -Z >receipt", SHELL_DEP_RETURN_FAILURE, 1,
                        1, true, false);
  literal_builtin_route("caller", "caller '+'", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("caller", "caller -- bogus", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("caller", "builtin caller -Q", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("caller", "( command -- caller bogus; exit )",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, false, true);
  literal_builtin_route("caller", "! caller -Q", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        true, false);
  literal_builtin_route("type", "type -Q verifier", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("type", "builtin type --help", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("type", "( command -- type -Z verify; exit )",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, false, true);
  literal_builtin_route("type", "[[ -n ready ]] | type -Z verify",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("type", "! type -Z", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        true, false);
  literal_builtin_route("help", "help -Q true", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("help", "help --help", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("help", "builtin help /not-a-topic",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("help", "command -- help 2345 && no_launch",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("help", "! help -Z", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        true, false);
  literal_builtin_route("printf", "printf '' || no_launch",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("printf", "( builtin printf -- '' '%n'; exit )",
                        SHELL_DEP_RETURN_SUCCESS, 2, 0, true, false);
  literal_builtin_route("printf", "[[ -n ready ]] | command printf -- '' row",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("printf", "printf '' >receipt",
                        SHELL_DEP_RETURN_SUCCESS, 1, 1, true, true);
  literal_builtin_route("printf", "! printf ''", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        false, true);
  literal_builtin_route("printf", "printf -- -- ''", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  unproved_builtin_report("printf -v value ''");
  literal_builtin_route("printf", "printf", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("printf", "builtin printf --", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("printf", "command -- printf -v target",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("printf", "printf -Q row && no_launch",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("printf", "( printf; exit )", SHELL_DEP_RETURN_FAILURE,
                        2, 0, false, true);
  literal_builtin_route("printf", "[[ -n ready ]] | printf",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("printf", "! printf", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        true, false);
  literal_builtin_route("echo", "echo", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("echo", "echo row", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("echo", "echo -n row", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("echo", "echo -e 'row\\n'", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("echo", "echo -E 'row\\n'", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("echo", "echo '-ne' row", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("echo", "echo -- row", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("echo", "echo ''", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("echo", "echo '%n'", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("echo", "echo 'row one' two", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("echo", "builtin echo -n row", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("echo", "command -p echo row", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("echo", "echo row >receipt", SHELL_DEP_RETURN_EITHER, 1,
                        1, true, true);
  literal_builtin_route("echo", "( echo row; exit )", SHELL_DEP_RETURN_EITHER,
                        2, 0, true, true);
  literal_builtin_route("echo", "echo row | [[ -z ready ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
  literal_builtin_route("echo", "[[ -z ready ]] | echo row",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("echo", "( ! echo row; exit )", SHELL_DEP_RETURN_EITHER,
                        2, 0, true, true);
  unproved_builtin_report("echo \"$value\"");
  unproved_builtin_report("echo *");
  unproved_builtin_report("echo ~");
  unproved_builtin_report("printf \"$format\" row");
  unproved_builtin_report("printf -v value '%s' row");
  unproved_builtin_report("printf '%n' count");
  literal_builtin_route("printf", "[[ -n ready ]] | printf '%s' row",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("printf", "printf '%s' row | [[ -z ready ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
  literal_builtin_route("printf", "( printf '%s' row; exit )",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("printf", "command -- printf '%s' row >receipt",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("printf", "builtin printf '%s' row",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("printf", "printf -- -- row", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("printf", "printf -- '-%s' row",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("printf", "printf -- '%s' row", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("printf", "printf '%c' x", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("printf", "printf '%4.2s' row", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("printf", "printf '%q' 'a b'", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("printf", "printf '%s' '%n'", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("printf", "printf '%%n'", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("printf", "printf 'message\\n'",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("printf", "printf '%s:%d' ready 2",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("printf", "printf '%s' message",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("printf", "printf 'message'", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("caller", "caller 0 1", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  unproved_builtin_report("caller \"$frame\"");
  literal_builtin_route("caller", "( ! caller 0; exit )",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("caller", "[[ -n ready ]] | caller 0",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("caller", "caller 0 | [[ -z ready ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
  literal_builtin_route("caller", "( caller 0; exit )", SHELL_DEP_RETURN_EITHER,
                        2, 0, true, true);
  literal_builtin_route("caller", "caller 0 >receipt", SHELL_DEP_RETURN_EITHER,
                        1, 1, true, true);
  literal_builtin_route("caller", "command -- caller 1",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("caller", "builtin caller 0", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("caller", "caller -- -1", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("caller", "caller -- -0000", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("caller", "caller -- -0001 ignored && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("caller", "builtin caller 0 extra >report",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  unproved_builtin_report("caller 0 \"$extra\"");
  literal_builtin_route("caller", "caller -- 2", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("caller", "caller '  +1  '", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("caller", "caller '01'", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("caller", "caller 000", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("caller", "caller +1", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("caller", "caller 1", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("caller", "caller 0", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("caller", "caller --", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("caller", "caller", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("help", "help --type true", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("help", "help -all", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("help", "help -- --type", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("help", "help -- -all", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  unproved_builtin_report("help \"$topic\"");
  literal_builtin_route("help", "[[ -n ready ]] | help -d true",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("help", "help true | [[ -z ready ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
  literal_builtin_route("help", "( help -s true; exit )",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("help", "command -- help -s true >receipt",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("help", "builtin help -d true", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("help", "help true -s", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("help", "help -- -s", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("help", "help --", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("help", "help ''", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("help", "help shellclave_missing_topic",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("help", "help true false", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("help", "help '-dms' true", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("help", "help -s true", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("help", "help -m true", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("help", "help -d true", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("help", "help true", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("help", "help", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  unproved_builtin_report("dirs \"$index\"");
  unproved_builtin_report("dirs -v -c +0");
  unproved_builtin_report("dirs -c");
  literal_builtin_route("dirs", "dirs +0 | [[ -z ready ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
  literal_builtin_route("dirs", "command -- dirs -l", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("dirs", "builtin dirs -v >receipt",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("dirs", "( dirs -p; exit )", SHELL_DEP_RETURN_EITHER, 2,
                        0, true, true);
  literal_builtin_route("dirs", "dirs ++0", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("dirs", "dirs -v +0", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("dirs", "dirs '+0002'", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("dirs", "dirs -2", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("dirs", "dirs +2", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("dirs", "dirs -0", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("dirs", "dirs +0", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("dirs", "dirs --", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("dirs", "dirs -v -p -l", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("dirs", "dirs -v", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("dirs", "dirs -p", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("dirs", "dirs -l", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("dirs", "dirs", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  unproved_builtin_report("type \"$which\"");
  literal_builtin_route("type", "( type -P verify; exit )",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("type", "command -- type -P verify >receipt",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("type", "builtin type -- verify",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("type", "type -t verify another",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("type", "type ''", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("type", "type first -P", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("type", "type -- -t", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("type", "type -all verify", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("type", "type --path verify", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("type", "type --type verify", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("type", "type '-at' verify", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("type", "type -f release", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("type", "type -a tool", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("type", "type -P tool", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("type", "type -p ./release-tool",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("type", "type -t verify", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("type", "type verifier", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  unproved_builtin_report("hash -p /approved/tool tool");
  unproved_builtin_report("hash -rt release_tool");
  unproved_builtin_report("hash release_tool");
  literal_builtin_route("hash", "hash -l >receipt", SHELL_DEP_RETURN_EITHER, 1,
                        1, true, true);
  literal_builtin_route("hash", "( hash -t tool; exit )",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("hash", "builtin hash '-tl' tool",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("hash", "hash -t release_tool secondary",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("hash", "hash -lt -- release_tool",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("hash", "hash -t release_tool", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("hash", "hash --", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("hash", "hash -l", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("hash", "hash", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("type", "[[ -z ready ]] | type -f",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("type", "( type -a; exit )", SHELL_DEP_RETURN_SUCCESS,
                        2, 0, true, false);
  literal_builtin_route("type", "type -p <fixture", SHELL_DEP_RETURN_SUCCESS, 1,
                        1, true, true);
  literal_builtin_route("type", "type --", SHELL_DEP_RETURN_SUCCESS, 1, 0, true,
                        false);
  literal_builtin_route("type", "builtin type --type", SHELL_DEP_RETURN_SUCCESS,
                        1, 0, true, false);
  literal_builtin_route("type", "type -P", SHELL_DEP_RETURN_SUCCESS, 1, 0, true,
                        false);
  literal_builtin_route("type", "type -t", SHELL_DEP_RETURN_SUCCESS, 1, 0, true,
                        false);
  literal_builtin_route("type", "type", SHELL_DEP_RETURN_SUCCESS, 1, 0, true,
                        false);
  literal_builtin_route("times", "times ignored -Q", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("times", "times -- -Q", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("pwd", "pwd -L ignored -P", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("pwd", "pwd -- -P", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("pwd", "pwd -L -Q ignored", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  unproved_builtin_report("pwd ignored \"$mode\"");
  unproved_builtin_report("times -- \"$option\"");
  unproved_builtin_report("times \"$option\"");
  unproved_builtin_report("pwd \"$mode\"");
  unproved_builtin_report("pwd -P");
  literal_builtin_route("times", "! times | [[ -n ready ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
  literal_builtin_route("times", "( times; exit )", SHELL_DEP_RETURN_EITHER, 2,
                        0, true, true);
  literal_builtin_route("times", "times >receipt || next",
                        SHELL_DEP_RETURN_EITHER, 2, 1, true, true);
  literal_builtin_route("times", "command -p times", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("times", "builtin times", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("times", "times --", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("times", "times", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("pwd", "[[ -n ready ]] | pwd -L",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("pwd", "pwd -L | [[ -z ready ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
  literal_builtin_route("pwd", "( if true; then pwd -L; else false; fi; exit )",
                        SHELL_DEP_RETURN_EITHER, 3, 0, true, true);
  literal_builtin_route("pwd", "( pwd -L; exit )", SHELL_DEP_RETURN_EITHER, 2,
                        0, true, true);
  literal_builtin_route("pwd", "command -- pwd -L >receipt",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("pwd", "builtin pwd -L", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("pwd", "pwd --", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("pwd", "pwd '-LL'", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("pwd", "pwd -L", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("pwd", "pwd", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("shopt", "( shopt -s -- >enabled )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("shopt", "builtin shopt '-ou' | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("shopt", "shopt '-qos' && next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 0, true, true);
  literal_builtin_route("shopt", "shopt -su && next", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("shopt", "shopt -po unsup_shell_option && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -p braceexpand",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("shopt", "shopt -p -- nullglob >receipt || next",
                        SHELL_DEP_RETURN_FAILURE, 2, 1, true, true);
  literal_builtin_route("shopt", "builtin shopt '-po' braceexpand",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("shopt", "( command -- shopt -p -o pipefail ) && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "( shopt nullglob extquote )",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -po pipefail nounset && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "[[ x == x ]] | shopt -p nullglob",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "! shopt -p nullglob && next",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, true);
  literal_builtin_route("shopt", "shopt -p | [[ a == a ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("shopt",
                        "shopt -u failglob nullglob nocasematch && next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 0, true, true);
  literal_builtin_route("shopt",
                        "command -- shopt -uq nullglob <config || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("shopt", "( shopt -u -o pipefail ) && next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 0, true, true);
  literal_builtin_route("shopt", "shopt -uo -- -junk pipefail || next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt", "builtin shopt -pou -- -junk <cfg || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("shopt", "! shopt -oqs -- -junk braceexpand",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -qo -- -junk braceexpand && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "( shopt -up nullglob failglob ) || next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt", "shopt -u nullglob bad/name failglob && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "command -- shopt -uo -- '' pipefail || next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt",
                        "shopt -u aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/b || next",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, true);
  literal_builtin_route("shopt", "shopt -s histverify histreedit && next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 0, true, true);
  literal_builtin_route("shopt", "builtin shopt -u histverify <present || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("shopt", "( shopt -s missing_flag histverify ) || next",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, true);
  literal_builtin_route("shopt", "shopt -q histverify && next",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("shopt", "shopt -u missing_opt nullglob && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt",
                        "command -- shopt -uo nullglob pipefail || next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt", "builtin shopt -s pipefail && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt",
                        "shopt -s login_shell restricted_shell || next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt",
                        "command -- shopt -uq login_shell <present || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("shopt",
                        "builtin shopt -q login_shell restricted_shell && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -u nullglob -junk && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "! [[ a == a ]] | shopt -p",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("set", "set -o", SHELL_DEP_RETURN_EITHER, 1, 0, true,
                        true);
  literal_builtin_route("set", "command -- set '+o' <config || next",
                        SHELL_DEP_RETURN_EITHER, 2, 1, true, true);
  literal_builtin_route("set", "( builtin set +o ) || next",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("set", "set +ff -BB -o | [[ a == a ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route(
      "set", "command -- set -Bo interactive-comments '+of' >report && next",
      SHELL_DEP_RETURN_EITHER, 2, 1, true, true);
  literal_builtin_route("set", "( builtin set +o pipefail -Bo ) || next",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("set", "set +ff -Bo missing-option && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("set", "command -- set +o missing-option <cfg || next",
                        SHELL_DEP_RETURN_FAILURE, 2, 1, true, true);
  literal_builtin_route("set", "! builtin set +of pipefail -Bo missing-option",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, false);
  literal_builtin_route("set", "command -- set '+oo' noglob pipefail || next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("set", "builtin set +oo noglob >report || next",
                        SHELL_DEP_RETURN_EITHER, 2, 1, true, true);
  literal_builtin_route("set", "set +oo -BB +o noglob || next",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("set", "set -Boo braceexpand interactive-comments",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("set", "set +oo noglob missing-option && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("set", "set '+fQ' ignored || next",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, true);
  literal_builtin_route("set",
                        "command -- set -BoQ interactive-comments +B && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("set", "builtin set +oQ -B && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("set", "set +o missing-option +B && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("set", "set +ooQ noglob pipefail || next",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, true);
  unproved_builtin_report("set '--' literal");
  literal_builtin_route("set", "set + '-B' + +f || next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("set", "command -- set '+' >receipt || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("set", "set +o + -B || next", SHELL_DEP_RETURN_EITHER,
                        2, 0, true, true);
  unproved_builtin_report("set + -- literal");
  literal_builtin_route("set", "set +o pipefail && next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 0, true, true);
  literal_builtin_route("set", "command -- set '+f' <config || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("set", "( builtin set -B ) || next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("set", "set +ff -BB +o pipefail && next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 0, true, true);
  literal_builtin_route(
      "set",
      "command -- set '+fo' pipefail -Bo interactive-comments <cfg || next",
      SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("set", "( builtin set +of pipefail -B ) || next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("set", "set -o interactive-comments | [[ a == a ]]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
}

static void quiet_option_routes(void) {
  literal_builtin_route("test", "test ready '<' ready",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("[", "[ 'work tree' '>' 'work tree' ]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("test", "test a '<' B", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("test", "test same \\< same", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("[", "[ '' '>' '' ]", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("test", "test 'räv' '<' 'räv'",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("test", "test $'\\xff' '<' $'\\xff'",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "test ! ready '>' ready",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "! command -- test ready '>' ready",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, false);
  literal_builtin_route("test", "test '(' x '<' x ')'",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("[", "[ a '>' B -a -z nonempty ]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("test", "test a '<' B -o -n fallback",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "builtin test ready '<' ready <input || next",
                        SHELL_DEP_RETURN_FAILURE, 2, 1, true, true);
  literal_builtin_route("test", "test ready '<' ready | [[ x == x ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, false);
  literal_builtin_route("[", "[[ x == x ]] | [ a '>' B ]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "test -v 0", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("[", "[ -v 000 ]", SHELL_DEP_RETURN_SUCCESS, 1, 0, true,
                        false);
  literal_builtin_route("test", "command -- test -v +0",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("[", "builtin [ -v -0 ]", SHELL_DEP_RETURN_SUCCESS, 1,
                        0, true, false);
  literal_builtin_route("test", "test -v ' 0 '", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("test", "test -v -1", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("[", "[ -v -9223372036854775808 ]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("test", "test -v 2147483648", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("[", "[ ! -v 9223372036854775807 ]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test -v 1", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("test", "command -- test -v 2 || next",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("test", "test ! -v -2", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("[", "[ -v 0 -a -v -1 ]", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("test", "test -v -1 -o -v 1", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("test", "command -- test -v 0 <input || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("test", "test -v -1 | [[ x == x ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, false);
  literal_builtin_route("[", "! [[ x == x ]] | builtin [ -v 1 ]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("true", "[[ -e receipt && -f artifact ]] | true",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("false", "false | [[ -e receipt && -f artifact ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, true);
  literal_builtin_route(
      "test", "[[ -e receipt && -f artifact ]] | command -- test -e present",
      SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("true",
                        "true <fixture | [[ -e receipt && -f artifact ]]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 1, true, true);
  literal_builtin_route("shopt", "shopt -q", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("shopt", "shopt -qo --", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("shopt", "shopt '-q' -p -o --",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt", "shopt -q nullglob && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -q failglob || next",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, true);
  literal_builtin_route("shopt", "shopt -qo noglob && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -q -o nullglob",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -q pipefail", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("shopt", "shopt -q -- -o", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("shopt", "shopt -q -o braceexpand",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt", "shopt -q globasciiranges",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("shopt", "shopt -q nocasematch globasciiranges",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -q globasciiranges nocasematch",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt",
                        "shopt -q fixture_not_an_option globasciiranges",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "command -- shopt -qo pipefail && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "builtin shopt -q -- nocasematch && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "! shopt -q nullglob && next",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, true);
  literal_builtin_route("shopt",
                        "if shopt -q nullglob; then first; else next; fi",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, true);
  literal_builtin_route("shopt", "shopt -q <fixture || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("shopt", "shopt -q <fixture && next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("shopt", "shopt -q failglob <fixture && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, false, true);
  literal_builtin_route("shopt", "shopt -q nullglob | [[ a == a ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, false);
  literal_builtin_route("shopt", "[[ a == a ]] | shopt -q failglob",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -q -o -- interactive-comments",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt", "shopt -q braceexpand",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -q -o braceexpand interactive-comments",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt", "shopt -q -o braceexpand pipefail",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("shopt", "shopt -q -p -o braceexpand",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("shopt", "shopt -q -o braceexpand nounset",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "test -o braceexpand", SHELL_DEP_RETURN_SUCCESS,
                        1, 0, true, false);
  literal_builtin_route("test", "test -o pipefail", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("[", "[ -o interactive-comments ]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test -o nounset", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("test", "test -o ''", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("test", "test -o nullglob", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("test", "command -- test -o braceexpand",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("[", "builtin [ -o noglob ]", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("test", "! test -o braceexpand",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, false, true);
  literal_builtin_route("test", "test -o braceexpand -a -o pipefail",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("test", "test -o braceexpand -o -o pipefail",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test '(' -o braceexpand ')'",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test '!' '(' -o pipefail ')'",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("[", "[ -o braceexpand -a -o interactive-comments ]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test -o braceexpand <fixture || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("test", "test -o pipefail | [[ a == a ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, false);
  literal_builtin_route("[", "[[ a == a ]] | [ -o noglob ]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("test", "test ! -o braceexpand",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("[", "[ ! -o braceexpand ]", SHELL_DEP_RETURN_SUCCESS,
                        1, 0, true, false);
  literal_builtin_route("test", "test -n '-o'", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("test", "test -o braceexpand -a -n label",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test", SHELL_DEP_RETURN_FAILURE, 1, 0, false,
                        true);
  literal_builtin_route("[", "[ ]", SHELL_DEP_RETURN_FAILURE, 1, 0, false,
                        true);
  literal_builtin_route("test", "test ''", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("[", "[ -n '' ]", SHELL_DEP_RETURN_FAILURE, 1, 0, false,
                        true);
  literal_builtin_route("test", "test -z ''", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("test", "test 'release ready' = 'release ready'",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test 'a*' == 'ab'", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("test", "test 'release:a' != 'release:b'",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test ! -a ''", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("[", "[ ! -a fallback ]", SHELL_DEP_RETURN_SUCCESS, 1,
                        0, true, false);
  literal_builtin_route("test", "test -n '['", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("test", "test -o braceexpand -a -z ''",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test '(' x = x ')'", SHELL_DEP_RETURN_SUCCESS,
                        1, 0, true, false);
  literal_builtin_route("[", "command -- [ 'work tree' = 'work tree' ]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "builtin test ready <fixture || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("test", "test 01 -eq +1", SHELL_DEP_RETURN_SUCCESS, 1,
                        0, true, false);
  literal_builtin_route("[", "[ -10 -lt -2 ]", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("test", "test 0 -ne -0", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("test", "test 9 -ge 9", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("test", "test 2 -gt 3", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("test", "test -o braceexpand -o -o nounset",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("[", "[ -o pipefail -a -o nounset ]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("test", "test -o pipefail -o -o nounset",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "test -o nounset -o -o braceexpand",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test -e ''", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("[", "[ -e present ]", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("[", "[ -e present ] && next", SHELL_DEP_RETURN_EITHER,
                        2, 0, true, true);
  literal_builtin_route("[", "[ -f present ] || next", SHELL_DEP_RETURN_EITHER,
                        2, 0, true, true);
  literal_builtin_route("test", "test -e 'two words'", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("test", "test -e ./present", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("test", "test -L dangling && next",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("test",
                        "command -- test -e present -a -z nonempty && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("[",
                        "builtin [ -e present -o -n fallback ] <input || next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  literal_builtin_route("test", "! test -e present -o -n fallback && next",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, false, true);
  literal_builtin_route("test", "test a -ef b", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("test", "test a -nt b", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("test", "test a -ot b", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("test", "test a -nt b -o -n fallback",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "! test present -ef '' && next",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, true);
  literal_builtin_route("test", "if test -e present; then next; else other; fi",
                        SHELL_DEP_RETURN_EITHER, 3, 0, true, true);
  literal_builtin_route("test", "{ test -e present -o -n fallback; } && next",
                        SHELL_DEP_RETURN_SUCCESS, 2, 0, true, true);
  literal_builtin_route("test", "test -e present -o -n fallback | [[ x == x ]]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "test -e present -a -z fallback | [[ x == x ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, false);
  literal_builtin_route("test", "[[ x == x ]] | test -e present -o -n fallback",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test", "[[ x == x ]] | test -e present -a -z fallback",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route(
      "test", "[[ x == x && y == y ]] | test -e present -o -n fallback",
      SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route(
      "test", "command -- test -e present -o -n fallback | [[ x == x ]]",
      SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route(
      "[", "[[ x == x ]] | builtin [ -e present -o -n fallback ] <input",
      SHELL_DEP_RETURN_SUCCESS, 1, 1, true, true);
  literal_builtin_route("test",
                        "! [[ x == x ]] | test -e present -o -n fallback",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, false, true);
  literal_builtin_route("test", "test present -ef '' | [[ x == x ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, false);
  literal_builtin_route("test",
                        "[[ x == x ]] | test present -ot absent -o -n fallback",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("[", "[[ x == x ]] | [ '' -nt present ]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("test",
                        "test -e present -o -n fallback |& [[ x == x ]]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("test",
                        "test -e present -o -n fallback | [[ -e probe ]]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, true);
  literal_builtin_route("[",
                        "[[ x == x ]] | [ -e present -o -n fallback ] >output",
                        SHELL_DEP_RETURN_SUCCESS, 1, 1, true, true);
  literal_builtin_route("test", "test -o braceexpand -a -o nounset",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "command -- test a -ef b",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "command -- test -e present",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("[", "builtin [ -e present ]", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("test", "command builtin test -e present",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "! command -- test -e present",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "builtin test present -ef absent",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("[", "command -- [ present -nt absent ]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "command -- test -e present && next",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("test", "command -- test -e present || next",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("test", "builtin test -e present <input || next",
                        SHELL_DEP_RETURN_EITHER, 2, 1, true, true);
  literal_builtin_route("[", "command -- [ -e present ] >receipt",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("test", "builtin test -e present <<<word",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route(
      "test", "if command -- test -e present; then next; else other; fi",
      SHELL_DEP_RETURN_EITHER, 3, 0, true, true);
  literal_builtin_route("test", "{ builtin test -e present; } && next",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("[", "builtin [ -t 0 ]", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("test", "command -- test -o nounset",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "test -e present | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("test", "command -- test -e present | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("test", "test -e present | [[ x != x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
  literal_builtin_route("test", "test -e present | [[ -e probe ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("[", "[[ x == x ]] | [ -e present ]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "! [[ x == x ]] | test -e present",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("[", "[[ x == x ]] | builtin [ -e present ] <input",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("test", "[[ x == x ]] | test -e present <<<word",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("test", "[[ x == x ]] | test -e present >output",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("test", "test present -ef absent | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("test", "[[ x == x ]] | test -o nounset",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "[[ x == x ]] | test -t 0",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("test", "test -e present |& [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
}

static void paired_test_tail_returns(void) {
  static const char *const scripts[] = {
      "[[ x == x ]] | test -e present",
      "! [[ x == x ]] | test -e present",
  };
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  for (size_t t = 0; t < sizeof scripts / sizeof scripts[0]; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[t], strlen(scripts[t]),
                                          "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    unsigned returns = 0;
    for (uint16_t i = 0; i < flow.point_count; ++i) {
      const shell_flow_point_t *point = &flow.points[i];
      if (point->kind != SHELL_FLOW_RETURN_SUCCESS &&
          point->kind != SHELL_FLOW_RETURN_FAILURE)
        continue;
      CHECK(graph.nodes[point->owner].cmd.status_builtin_return ==
            SHELL_DEP_RETURN_EITHER);
      shell_flow_point_set_t reached;
      shell_flow_forward_index(&flow, i, &reached);
      bool success = (point->kind == SHELL_FLOW_RETURN_SUCCESS) != (t != 0u);
      CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
            success);
      CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) !=
            success);
      ++returns;
    }
    CHECK(returns == 2u);
  }
}

static void literal_return_preserves_file_observation(void) {
  const char source[] = "test -e present -o -n fallback";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  bool retained = false;
  for (uint32_t i = 0; i < graph.edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph.edges[i];
    if (edge->type == SHELL_EDGE_FILE_TEST &&
        graph.nodes[edge->to].type == SHELL_NODE_DOC) {
      const shell_dep_doc_t *doc = &graph.nodes[edge->to].doc;
      if (doc->path_len == 7u && !memcmp(doc->path, "present", 7)) {
        CHECK(graph.nodes[edge->from].type == SHELL_NODE_CMD);
        CHECK(graph.nodes[edge->from].cmd.status_builtin_return ==
              SHELL_DEP_RETURN_SUCCESS);
        retained = true;
      }
    }
  }
  CHECK(retained);
  literal_builtin_route("test", "test present -ef ''", SHELL_DEP_RETURN_FAILURE,
                        1, 0, false, true);
  literal_builtin_route("[", "[ '' -nt present ]", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("test", "test -t -1", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("[", "[ -t 2147483648 ]", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("test", "test -t 0", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
}

static void literal_metadata_unmodeled(void) {
  static const char *const scripts[] = {
      "C=stage test -e present | [[ x == x ]]",
      "[[ -e receipt && -f artifact ]] | test first | test second",
      "true | [[ -e receipt && -f artifact ]] <fixture",
      "test -e present | test ready",
      "test malformed -eq 1 | [[ x == x ]]",
      "test -e \"$path\" | [[ x == x ]]",
      "C=stage test -e present -o -n fallback | [[ x == x ]]",
      "test -e \"$name\" -o -n fallback | [[ x == x ]]",
      "test -e present -o -n fallback | test label",
      "test \"$a\" -ef \"$b\"",
      "test -f \"$name\"",
  };
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  for (size_t i = 0; i < sizeof scripts / sizeof scripts[0]; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[i], strlen(scripts[i]),
                                          "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(!shell_flow_graph_build(&graph, &flow));
    CHECK(!flow.point_count);
  }
}

static void quiet_option_admission(void) {
  static shell_dep_graph_t dep;
  static const struct {
    const char *source;
    shell_dep_error_t status;
  } blocked[] = {
      {"shopt -s nullglob", SHELL_DEP_EUNMODELED},
      {"command -- shopt -s failglob", SHELL_DEP_EUNMODELED},
      {"shopt -q \"$OPTION\"", SHELL_DEP_EPARSE},
      {"shopt -q n*", SHELL_DEP_EPARSE},
  };
  for (size_t i = 0; i < sizeof blocked / sizeof *blocked; ++i)
    CHECK(shellsplit_test_dep_graph_parse(blocked[i].source,
                                          strlen(blocked[i].source), "/project",
                                          NULL, &dep) == blocked[i].status);

  const char source[] = "shopt -q -o pipefail; shopt -q";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  unsigned seen = 0;
  for (uint32_t j = 0; j < dep.node_count; ++j) {
    if (dep.nodes[j].type != SHELL_NODE_CMD)
      continue;
    shell_dep_cmd_t *cmd = &dep.nodes[j].cmd;
    uint8_t raw = cmd->status_builtin_return;
    CHECK(raw == (seen ? SHELL_DEP_RETURN_SUCCESS : SHELL_DEP_RETURN_FAILURE));
    cmd->status_builtin_return =
        seen ? SHELL_DEP_RETURN_FAILURE : SHELL_DEP_RETURN_SUCCESS;
    CHECK(!shell_dep_graph_validate(&dep).valid);
    cmd->status_builtin_return = raw;
    ++seen;
  }
  CHECK(seen == 2 && shell_dep_graph_validate(&dep).valid);
}

static void fixed_builtin_skips(void) {
  static const struct {
    const char *source;
    unsigned invoked;
    bool success, failure;
  } cases[] = {
      {"false && next", 1, false, true},
      {"true || next", 1, true, false},
      {"false && first || next", 2, true, true},
      {"true || first && next", 2, true, true},
      {"false && first && next", 1, false, true},
      {"! false || next", 1, true, false},
      {"false; next", 2, true, true},
      {"probe && next", 2, true, true},
  };
  static shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    CHECK(shellsplit_test_dep_graph_parse(cases[i].source,
                                          strlen(cases[i].source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == cases[i].invoked);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
          cases[i].success);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
          cases[i].failure);
  }
}

/* A second arrival through a common suffix cannot improve a disjoint
 * role query. The charged frontier is independent of that duplicate
 * provenance, but must still distinguish a cut from a valid reverse hit. */
static void parent_disjoint_cohorts_prune_origin_work(void) {
  shell_flow_graph_t graph = {
      .point_count = 7,
      .points = {
          {.kind = SHELL_FLOW_ENTRY, .successor_count = 2, .successor = {1, 2}},
          {.kind = SHELL_FLOW_ROUTE, .successor_count = 2, .successor = {3, 4}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH, .owner = 4},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 2,
           .successor_count = 1,
           .successor = {5}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 3,
           .successor_count = 1,
           .successor = {5}},
          {.kind = SHELL_FLOW_ROUTE, .successor_count = 1, .successor = {6}},
          {.kind = SHELL_FLOW_EXIT_SUCCESS},
      }};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_owner_set_t from = {0}, to = {0};
  uint16_t launches[SHELL_DEP_MAX_NODES];
  launches[2] = 3;
  launches[3] = 4;
  launches[4] = 2;
  shell_flow_owner_insert(&from, 2);
  shell_flow_owner_insert(&from, 3);
  shell_flow_owner_insert(&to, 4);
  uint8_t witness[2] = {135, 136};
  uint32_t allowance = 8;
  CHECK(shell_flow_parent_distinct_route_search_indexed(
            &graph, &reached, &from, &to, launches, NULL, &allowance,
            witness) == SHELL_FLOW_PAIR_ABSENT);
  CHECK(!allowance && witness[0] == 135 && witness[1] == 136);
  graph.points[2].successor_count = 1;
  graph.points[2].successor[0] = 3;
  shell_flow_forward_index(&graph, 0, &reached);
  allowance = 9;
  CHECK(shell_flow_parent_distinct_route_search_indexed(
            &graph, &reached, &from, &to, launches, NULL, &allowance,
            witness) == SHELL_FLOW_PAIR_FOUND);
  CHECK(!allowance && witness[0] == 4 && witness[1] == 2);
  shell_flow_edge_cuts_t cuts = {0};
  shell_flow_point_insert(&cuts.edge[0], 2);
  allowance = 8;
  CHECK(shell_flow_parent_distinct_route_search_indexed(
            &graph, &reached, &from, &to, launches, &cuts, &allowance,
            witness) == SHELL_FLOW_PAIR_ABSENT);
  CHECK(!allowance && witness[0] == 4 && witness[1] == 2);
}

/* Validate the distinct-owner query against simple all-pairs closures.
 * The entry forks across owners 2 and 3. One arm can repeat owner 2;
 * they join at owner 4, then can traverse owner 5 or a common exit.
 * Disconnected owner 6 must never establish a witness. */
static void parent_distinct_owner_routes(void) {
  const shell_flow_graph_t graph = {
      .point_count = 8,
      .points = {
          {.kind = SHELL_FLOW_ENTRY, .successor_count = 2, .successor = {1, 2}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 2,
           .successor_count = 2,
           .successor = {1, 3}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 3,
           .successor_count = 1,
           .successor = {3}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 4,
           .successor_count = 2,
           .successor = {4, 5}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 5,
           .successor_count = 1,
           .successor = {3}},
          {.kind = SHELL_FLOW_EXIT_SUCCESS},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 6,
           .successor_count = 1,
           .successor = {3}},
          {.kind = SHELL_FLOW_EXIT_FAILURE},
      }};
  static const uint16_t point_of[] = {1, 2, 3, 4, 6};
  uint16_t launch_points[SHELL_DEP_MAX_NODES];
  for (unsigned owner = 0; owner < SHELL_DEP_MAX_NODES; ++owner)
    launch_points[owner] = SHELL_FLOW_NO_POINT;
  for (unsigned at = 0; at < sizeof point_of / sizeof *point_of; ++at)
    launch_points[at + 2u] = point_of[at];
  bool reach[5][SHELL_FLOW_MAX_POINTS];
  shell_flow_point_set_t entry;
  shell_flow_forward_index(&graph, 0, &entry);
  shell_flow_reverse_t incoming;
  shell_flow_reverse_build(&graph, &incoming);
  shell_flow_owner_set_t from = {0}, to = {0};
  uint8_t bounded_witness[2] = {135, 136};
  shell_flow_owner_insert(&from, 2);
  shell_flow_owner_insert(&to, 4);
  uint32_t allowance = 2;
  CHECK(shell_flow_parent_distinct_route_search_indexed(
            &graph, &entry, &from, &to, launch_points, NULL, &allowance,
            bounded_witness) == SHELL_FLOW_PAIR_BUDGET_EXHAUSTED);
  CHECK(!allowance && bounded_witness[0] == 135 && bounded_witness[1] == 136);
  allowance = 3;
  CHECK(shell_flow_parent_distinct_route_search_indexed(
            &graph, &entry, &from, &to, launch_points, NULL, &allowance,
            bounded_witness) == SHELL_FLOW_PAIR_FOUND);
  CHECK(!allowance && bounded_witness[0] == 2 && bounded_witness[1] == 4);
  /* A shared allowance covers either chronological order; cutting the
   * only forward edge cannot turn exhaustion into an absence proof. */
  shell_flow_edge_cuts_t bounded_cuts = {0};
  shell_flow_point_insert(&bounded_cuts.edge[1], 1);
  allowance = 2;
  CHECK(shell_flow_parent_distinct_route_search_indexed(
            &graph, &entry, &from, &to, launch_points, &bounded_cuts,
            &allowance, bounded_witness) == SHELL_FLOW_PAIR_BUDGET_EXHAUSTED);
  allowance = 16;
  CHECK(shell_flow_parent_distinct_route_search_indexed(
            &graph, &entry, &from, &to, launch_points, &bounded_cuts,
            &allowance, bounded_witness) == SHELL_FLOW_PAIR_ABSENT);
  CHECK(allowance && bounded_witness[0] == 2 && bounded_witness[1] == 4);
  /* Exhaust combinations of disjoint and overlapping cuts, including
   * an unreachable edge and a cut between entry and a new pair seed. */
  static const struct {
    uint16_t at;
    uint8_t edge;
  } choices[] = {
      {0, 0}, {1, 1}, {2, 0}, {3, 0}, {4, 0}, {6, 0},
  };
  for (unsigned cut = 0; cut < (1u << (sizeof choices / sizeof *choices));
       ++cut) {
    shell_flow_edge_cuts_t cuts = {0};
    for (unsigned j = 0; j < sizeof choices / sizeof *choices; ++j)
      if (cut & (1u << j))
        shell_flow_point_insert(&cuts.edge[choices[j].edge], choices[j].at);
    shell_flow_graph_t pruned = graph;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      pruned.points[at].successor_count = 0;
      for (unsigned lane = 0; lane < graph.points[at].successor_count; ++lane)
        if (!shell_flow_point_contains(&cuts.edge[lane], at))
          pruned.points[at].successor[pruned.points[at].successor_count++] =
              graph.points[at].successor[lane];
    }
    for (unsigned a = 0; a < 5; ++a)
      closure(&pruned, point_of[a], SHELL_FLOW_NO_POINT, reach[a]);
    for (unsigned a = 0; a < 5; ++a) {
      shell_flow_point_set_t ancestors;
      shell_flow_reverse_edge_cut_index(&graph, &incoming, &point_of[a], 1,
                                        &cuts, &ancestors);
      for (unsigned b = 0; b < 5; ++b)
        CHECK(shell_flow_point_contains(&ancestors, point_of[b]) ==
              reach[b][point_of[a]]);
    }
    for (unsigned a = 0; a < 32; ++a) {
      for (unsigned b = 0; b < 32; ++b) {
        shell_flow_owner_set_t first = {0}, second = {0};
        bool expected = false;
        for (unsigned x = 0; x < 5; ++x) {
          if (a & (1u << x))
            shell_flow_owner_insert(&first, (uint8_t)(x + 2u));
          if (b & (1u << x))
            shell_flow_owner_insert(&second, (uint8_t)(x + 2u));
          for (unsigned y = 0; x < 4 && y < 4; ++y)
            if (x != y && (a & (1u << x)) && (b & (1u << y)))
              expected |= reach[x][point_of[y]] || reach[y][point_of[x]];
        }
        uint8_t witness[2] = {135, 136};
        bool got = cut ? shell_flow_parent_distinct_route_witness_cut(
                             &graph, &entry, &first, a == b ? &first : &second,
                             &cuts, witness)
                       : shell_flow_parent_distinct_route_witness(
                             &graph, &entry, &first, a == b ? &first : &second,
                             witness);
        CHECK(got == expected);
        uint8_t sparse[2] = {135, 136};
        CHECK(shell_flow_parent_distinct_route_witness_indexed(
                  &graph, &entry, &first, a == b ? &first : &second,
                  launch_points, cut ? &cuts : NULL, sparse) == expected);
        if (got) {
          CHECK(sparse[0] >= 2 && sparse[0] <= 5 && sparse[1] >= 2 &&
                sparse[1] <= 5 && sparse[0] != sparse[1]);
          unsigned x = sparse[0] - 2u, y = sparse[1] - 2u;
          CHECK(reach[x][point_of[y]]);
          CHECK(((a & (1u << x)) && (b & (1u << y))) ||
                ((b & (1u << x)) && (a & (1u << y))));
        } else {
          CHECK(sparse[0] == 135 && sparse[1] == 136);
        }
        if (!got) {
          CHECK(witness[0] == 135 && witness[1] == 136);
          continue;
        }
        CHECK(witness[0] >= 2 && witness[0] <= 5 && witness[1] >= 2 &&
              witness[1] <= 5 && witness[0] != witness[1]);
        unsigned x = witness[0] - 2u, y = witness[1] - 2u;
        CHECK(reach[x][point_of[y]]);
        CHECK(((a & (1u << x)) && (b & (1u << y))) ||
              ((b & (1u << x)) && (a & (1u << y))));
      }
    }
  }
}

static void parent_queued_origins_share_successor_scan(void) {
  const shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {
          {.kind = SHELL_FLOW_ENTRY, .successor_count = 2, .successor = {1, 2}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 4,
           .successor_count = 1,
           .successor = {3}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 5,
           .successor_count = 1,
           .successor = {1}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH, .owner = 6}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_owner_set_t starts = {0}, targets = {0};
  shell_flow_owner_insert(&starts, 4);
  shell_flow_owner_insert(&starts, 5);
  shell_flow_owner_insert(&targets, 7); /* no such launch */
  uint8_t witness[2] = {135, 136};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  CHECK(!shell_flow_parent_distinct_route_witness(&graph, &reached, &starts,
                                                  &targets, witness));
  CHECK(witness[0] == 135 && witness[1] == 136);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_PARENT_ORIGIN_STEP) == 3);
#endif
  shell_flow_owner_insert(&targets, 6);
  CHECK(shell_flow_parent_distinct_route_witness(&graph, &reached, &starts,
                                                 &targets, witness));
  CHECK((witness[0] == 4 || witness[0] == 5) && witness[1] == 6);
}

static void parent_overlap_stops_before_unrelated_tail(void) {
  shell_flow_graph_t graph = {
      .point_count = 132,
      .points = {
          {.kind = SHELL_FLOW_ENTRY, .successor_count = 1, .successor = {1}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 4,
           .successor_count = 1,
           .successor = {2}},
          {.kind = SHELL_FLOW_ASYNC_LAUNCH,
           .owner = 5,
           .successor_count = 1,
           .successor = {3}}}};
  for (uint16_t at = 3; at + 1u < graph.point_count; ++at)
    graph.points[at] =
        (shell_flow_point_t){.successor_count = 1, .successor = {at + 1u}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_owner_set_t writers = {0}, readers = {0};
  shell_flow_owner_insert(&writers, 4);
  shell_flow_owner_insert(&readers, 5);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  CHECK(shell_flow_parent_may_share_access_route(&graph, &reached, &writers,
                                                 &readers));
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FORWARD_VISIT) == 0);
#endif
  uint8_t witness[2] = {0};
  CHECK(shell_flow_parent_cross_role_witness(&graph, &reached, &writers,
                                             &readers, witness));
  CHECK(witness[0] == 4 && witness[1] == 5);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FORWARD_VISIT) == 0);
#endif

  /* Only the reader-to-writer direction of the query can witness this pair. */
  shell_flow_owner_set_t other = writers;
  writers = readers;
  readers = other;
  CHECK(shell_flow_parent_may_share_access_route(&graph, &reached, &writers,
                                                 &readers));
  CHECK(shell_flow_parent_access_witness(&graph, &reached, &writers, &readers,
                                         witness));
  CHECK(witness[0] == 4 && witness[1] == 5);

  /* From writer 4, reach reader 5 through one non-launch point.
   * Neither the target nor its unrelated tail should expand. */
  graph.points[1].successor[0] = 131;
  graph.points[130].successor_count = 0;
  graph.points[131] =
      (shell_flow_point_t){.successor_count = 1, .successor = {2}};
  shell_flow_forward_index(&graph, 0, &reached);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  CHECK(shell_flow_parent_may_share_access_route(&graph, &reached, &readers,
                                                 &writers));
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FORWARD_VISIT) == 2);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_INTERSECTION_WORD) == 0);
#endif
}

static void parent_access_witness_excludes_zero_edge_sources(void) {
  shell_flow_graph_t graph = {
      .point_count = 132,
      .points = {{.successor = {129}, .successor_count = 1u},
                 {.kind = SHELL_FLOW_ASYNC_LAUNCH, .owner = 4}}};
  graph.points[129] = (shell_flow_point_t){.kind = SHELL_FLOW_ASYNC_LAUNCH,
                                           .owner = 7,
                                           .successor = {1},
                                           .successor_count = 1u};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_owner_set_t writers = {0}, readers = {0};
  shell_flow_owner_insert(&writers, 4);
  shell_flow_owner_insert(&writers, 7);
  uint8_t witness[2] = {0};
  CHECK(shell_flow_parent_access_witness(&graph, &reached, &writers, &readers,
                                         witness));
  CHECK(witness[0] == 7 && witness[1] == 4);
  graph.points[1].successor_count = 1u;
  graph.points[1].successor[0] = 128u;
  graph.points[128] =
      (shell_flow_point_t){.successor = {1}, .successor_count = 1u};
  shell_flow_forward_index(&graph, 0, &reached);
  CHECK(shell_flow_parent_access_witness(&graph, &reached, &writers, &readers,
                                         witness));
  CHECK(witness[0] == 4 && witness[1] == 4);
}

static void parent_indexed_access_accepts_only_reached_pairs(void) {
  shell_flow_graph_t graph = {
      .point_count = 132,
      .points = {
          {.kind = SHELL_FLOW_ENTRY, .successor_count = 1, .successor = {64}},
          [64] = {.kind = SHELL_FLOW_ASYNC_LAUNCH,
                  .owner = 4,
                  .successor_count = 1,
                  .successor = {129}},
          [129] = {.kind = SHELL_FLOW_ASYNC_LAUNCH, .owner = 1},
          [131] = {.kind = SHELL_FLOW_ASYNC_LAUNCH, .owner = 5}}};
  uint16_t launches[7];
  memset(launches, 0xff, sizeof launches);
  launches[4] = 64;
  launches[1] = 129;
  launches[5] = 131;
  for (unsigned trial = 0; trial < 2; ++trial) {
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, 0, &reached);
    const uint8_t owners[] = {1, 4, 5, 6}; /* unreachable and absent too */
    for (unsigned w = 0; w < 16; ++w)
      for (unsigned r = 0; r < 16; ++r) {
        shell_flow_owner_set_t writers = {0}, readers = {0};
        for (unsigned i = 0; i < 4; ++i) {
          if (w & (1u << i))
            shell_flow_owner_insert(&writers, owners[i]);
          if (r & (1u << i))
            shell_flow_owner_insert(&readers, owners[i]);
        }
        CHECK(shell_flow_parent_may_share_access_route_indexed(
                  &graph, &reached, &writers, &readers, launches) ==
              shell_flow_parent_may_share_access_route(&graph, &reached,
                                                       &writers, &readers));
      }
    /* A repeated writer requires a nonempty walk to the same point. */
    graph.points[129].successor_count = 1;
    graph.points[129].successor[0] = 64;
  }
}

static void concurrent_pipeline_launch_inherits_one_export_snapshot(void) {
  static shell_dep_graph_t dep;
  shell_flow_graph_t graph;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t commands;
  shell_flow_env_value_index_t environment;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  const char source[] =
      "export TRACK=first || exit 1; producer | peer | consumer; "
      "export TRACK=second || exit 1; other | sink";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_graph_build(&dep, &graph) && !graph.point_count);
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                   &environment);
  unsigned cohort_members = 0;
  for (uint8_t j = 0; j < dep.node_count; ++j) {
    if (dep.nodes[j].type != SHELL_NODE_CMD ||
        !dep.nodes[j].cmd.status_pipeline_launch_cohort)
      continue;
    CHECK(shell_flow_command_invocation_status(&commands, j) ==
          SHELL_FLOW_INVOCATION_UNMODELED);
    const char *value;
    size_t width;
    CHECK(shell_flow_env_known_value(&environment, j, &value, &width));
    const char *expected = cohort_members++ < 3u ? "first" : "second";
    CHECK(width == strlen(expected) && !memcmp(value, expected, width));
  }
  CHECK(cohort_members == 5u);
  const char local[] = "export TRACK=first && TRACK=left producer | "
                       "TRACK='' peer | TRACK=right consumer";
  CHECK(shellsplit_test_dep_graph_parse(local, sizeof local - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                   &environment);
  cohort_members = 0;
  for (uint8_t j = 0; j < dep.node_count; ++j) {
    if (dep.nodes[j].type != SHELL_NODE_CMD ||
        !dep.nodes[j].cmd.status_pipeline_launch_cohort)
      continue;
    const char *value;
    size_t width;
    CHECK(shell_flow_env_known_value(&environment, j, &value, &width));
    CHECK(width == 5 && !memcmp(value, "first", width));
    ++cohort_members;
  }
  CHECK(cohort_members == 3u);
  const char append[] = "export TRACK=first && producer | TRACK+=x consumer";
  CHECK(shellsplit_test_dep_graph_parse(append, sizeof append - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_launch_environment_graph_build(&dep, &graph));
  const char passive[] =
      "export TRACK=first || exit 1; "
      "producer | peer | (( 0 )) || export TRACK=after || exit 1; later | sink";
  CHECK(shellsplit_test_dep_graph_parse(passive, sizeof passive - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                   &environment);
  unsigned passive_count = 0u, external_count = 0u;
  for (uint8_t j = 0; j < dep.node_count; ++j) {
    if (dep.nodes[j].type != SHELL_NODE_CMD ||
        !dep.nodes[j].cmd.status_pipeline_launch_cohort)
      continue;
    const char *value;
    size_t width;
    bool known = shell_flow_env_known_value(&environment, j, &value, &width);
    if (dep.nodes[j].cmd.kind != SHELL_COMMAND_SIMPLE) {
      CHECK(!known);
      ++passive_count;
    } else {
      const char *expected = external_count++ < 2u ? "first" : "after";
      CHECK(known && width == 5 && !memcmp(value, expected, width));
    }
  }
  CHECK(passive_count == 1u && external_count == 4u);
  const char builtin_tail[] =
      "export TRACK=first || exit 1; "
      "producer | peer | command false || export TRACK=after || exit 1; "
      "later | sink";
  CHECK(shellsplit_test_dep_graph_parse(builtin_tail, sizeof builtin_tail - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(!shell_flow_graph_build(&dep, &graph));
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                   &environment);
  unsigned builtin_count = 0u;
  external_count = 0u;
  for (uint8_t j = 0; j < dep.node_count; ++j) {
    if (dep.nodes[j].type != SHELL_NODE_CMD ||
        !dep.nodes[j].cmd.status_pipeline_launch_cohort)
      continue;
    CHECK(shell_flow_command_invocation_status(&commands, j) ==
          SHELL_FLOW_INVOCATION_UNMODELED);
    const char *value;
    size_t width;
    bool known = shell_flow_env_known_value(&environment, j, &value, &width);
    if (dep.nodes[j].cmd.status_builtin_return) {
      CHECK(dep.nodes[j].cmd.status_builtin_return == SHELL_DEP_RETURN_FAILURE);
      CHECK(!known);
      ++builtin_count;
    } else {
      const char *expected = external_count++ < 2u ? "first" : "after";
      CHECK(known && width == 5 && !memcmp(value, expected, width));
    }
  }
  CHECK(builtin_count == 1u && external_count == 4u);
  const char *const fixed_child_cases[] = {
      "export TRACK=first && command false | producer | consumer",
      "export TRACK=first && producer | command false | consumer",
      ("export TRACK=first && command false | producer | command false | "
       "consumer"),
  };
  for (size_t i = 0; i < sizeof fixed_child_cases / sizeof *fixed_child_cases;
       ++i) {
    const char *script = fixed_child_cases[i];
    CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                          &limits, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(!shell_flow_graph_build(&dep, &graph));
    CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                     &environment);
    builtin_count = external_count = 0;
    for (uint8_t j = 0; j < dep.node_count; ++j) {
      const shell_dep_node_t *node = &dep.nodes[j];
      if (node->type != SHELL_NODE_CMD ||
          !node->cmd.status_pipeline_launch_cohort)
        continue;
      const char *value;
      size_t width;
      bool known = shell_flow_env_known_value(&environment, j, &value, &width);
      CHECK(shell_flow_command_invocation_status(&commands, j) ==
            SHELL_FLOW_INVOCATION_UNMODELED);
      if (node->cmd.status_builtin_return) {
        CHECK(node->cmd.status_builtin_return == SHELL_DEP_RETURN_FAILURE);
        CHECK(!known);
        ++builtin_count;
      } else {
        CHECK(known && width == 5 && !memcmp(value, "first", width));
        ++external_count;
      }
    }
    CHECK(builtin_count == (i == 2 ? 2u : 1u) && external_count == 2u);
  }
  const char partial_reach[] =
      "false && producer | peer; command false | later | sink";
  CHECK(shellsplit_test_dep_graph_parse(partial_reach,
                                        sizeof partial_reach - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_pipeline_launch_index_t launches;
  shell_flow_pipeline_launch_index_build(&dep, &graph, &reached, &launches);
  unsigned anchored = 0, possible = 0;
  for (uint8_t owner = 0;
       (owner = shell_flow_owner_next(&launches.anchored, owner)) !=
       SHELL_FLOW_NO_OWNER;
       ++owner) {
    CHECK(dep.nodes[owner].cmd.status_pipeline_launch_cohort &&
          !dep.nodes[owner].cmd.status_builtin_return);
    bool reached_owner = shell_flow_owner_contains(&launches.possible, owner);
    CHECK(reached_owner == (anchored >= 2u));
    ++anchored;
    possible += reached_owner;
  }
  CHECK(anchored == 4u && possible == 2u);
  const char quoted_argument[] =
      "export TRACK=first && producer --arg=\"$PAYLOAD\" | "
      "consumer \"${OTHER}\".tmp \"$SECOND\"";
  CHECK(shellsplit_test_dep_graph_parse(quoted_argument,
                                        sizeof quoted_argument - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(!shell_flow_graph_build(&dep, &graph));
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                   &environment);
  external_count = 0u;
  for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
    const shell_dep_node_t *node = &dep.nodes[owner];
    if (node->type != SHELL_NODE_CMD ||
        !shell_dep_pipeline_cohort_external(&node->cmd))
      continue;
    const char *value;
    size_t width;
    CHECK(shell_flow_env_known_value(&environment, owner, &value, &width));
    CHECK(width == 5 && !memcmp(value, "first", width));
    CHECK(shell_flow_command_invocation_status(&commands, owner) ==
          SHELL_FLOW_INVOCATION_UNMODELED);
    ++external_count;
  }
  CHECK(external_count == 2u);
  const char *const opaque_arguments[] = {
      "producer $PAYLOAD | consumer",
      "producer \"${PAYLOAD:=fallback}\" | consumer",
      "producer \"$1\" | consumer",
  };
  for (size_t i = 0; i < sizeof opaque_arguments / sizeof *opaque_arguments;
       ++i) {
    const char *script = opaque_arguments[i];
    shell_dep_error_t parsed = shellsplit_test_dep_graph_parse(
        script, strlen(script), "/project", &limits, &dep);
    CHECK(parsed == SHELL_DEP_OK || parsed == SHELL_DEP_EPARSE);
    if (parsed == SHELL_DEP_OK)
      CHECK(!shell_flow_launch_environment_graph_build(&dep, &graph));
  }
  const char not_cohort[] = "command true | producer";
  CHECK(shellsplit_test_dep_graph_parse(not_cohort, sizeof not_cohort - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_launch_environment_graph_build(&dep, &graph));
  const char setup[] =
      "export TRACK=first && producer <in | peer 2>diagnostics | consumer >out";
  CHECK(shellsplit_test_dep_graph_parse(setup, sizeof setup - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(!shell_flow_graph_build(&dep, &graph));
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                   &environment);
  CHECK(commands.setup_count == 0u);
  unsigned setup_members = 0u;
  for (uint8_t j = 0; j < dep.node_count; ++j) {
    if (dep.nodes[j].type != SHELL_NODE_CMD ||
        !dep.nodes[j].cmd.status_pipeline_launch_cohort)
      continue;
    CHECK(dep.nodes[j].cmd.status_file_redirections);
    CHECK(shell_flow_command_invocation_status(&commands, j) ==
          SHELL_FLOW_INVOCATION_UNMODELED);
    const char *value;
    size_t width;
    CHECK(shell_flow_env_known_value(&environment, j, &value, &width));
    CHECK(width == 5 && !memcmp(value, "first", width));
    ++setup_members;
  }
  CHECK(setup_members == 3u);
  const char fixed_setup[] = "export TRACK=first || exit 1; "
                             "producer | peer | command true <fixture || "
                             "export TRACK=after || exit 1; "
                             "later | sink";
  CHECK(shellsplit_test_dep_graph_parse(fixed_setup, sizeof fixed_setup - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(!shell_flow_graph_build(&dep, &graph));
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                   &environment);
  CHECK(commands.setup_count == 0u);
  builtin_count = external_count = 0u;
  for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
    const shell_dep_node_t *node = &dep.nodes[owner];
    if (node->type != SHELL_NODE_CMD ||
        !node->cmd.status_pipeline_launch_cohort)
      continue;
    CHECK(shell_flow_command_invocation_status(&commands, owner) ==
          SHELL_FLOW_INVOCATION_UNMODELED);
    const char *value;
    size_t width;
    bool known =
        shell_flow_env_known_value(&environment, owner, &value, &width);
    if (node->cmd.status_builtin_return) {
      CHECK(node->cmd.status_builtin_return == SHELL_DEP_RETURN_SUCCESS);
      CHECK(node->cmd.status_file_redirections);
      CHECK(node->cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_EITHER);
      CHECK(!known);
      ++builtin_count;
    } else if (external_count++ < 2u) {
      CHECK(known && width == 5 && !memcmp(value, "first", width));
    } else {
      shell_flow_env_alternatives_t alternatives =
          shell_flow_env_value_alternatives(&environment, owner);
      CHECK(!known && alternatives.count == 2u && !alternatives.may_be_absent &&
            !alternatives.opaque_value);
    }
  }
  CHECK(builtin_count == 1u && external_count == 4u);
  const char unproved_fixed_setup[] =
      "producer | peer | command true <$fixture";
  CHECK(shellsplit_test_dep_graph_parse(
            unproved_fixed_setup, sizeof unproved_fixed_setup - 1u, "/project",
            &limits, &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_launch_environment_graph_build(&dep, &graph));
  const char *const passive_setup[] = {
      "export TRACK=first && [[ a == a ]] <fixture | producer | peer",
      "export TRACK=first && producer | (( 1 )) <fixture | peer",
      "export TRACK=first && producer | peer | [[ a == a ]] 2>diagnostics",
  };
  for (size_t i = 0; i < sizeof passive_setup / sizeof *passive_setup; ++i) {
    const char *script = passive_setup[i];
    CHECK(shellsplit_test_dep_graph_parse(script, strlen(script), "/project",
                                          &limits, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(!shell_flow_graph_build(&dep, &graph));
    CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                     &environment);
    CHECK(commands.setup_count == 0u);
    passive_count = external_count = 0u;
    for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
      const shell_dep_node_t *node = &dep.nodes[owner];
      if (node->type != SHELL_NODE_CMD ||
          !node->cmd.status_pipeline_launch_cohort)
        continue;
      const char *value;
      size_t width;
      bool known =
          shell_flow_env_known_value(&environment, owner, &value, &width);
      CHECK(shell_flow_command_invocation_status(&commands, owner) ==
            SHELL_FLOW_INVOCATION_UNMODELED);
      if (node->cmd.kind != SHELL_COMMAND_SIMPLE) {
        CHECK(node->cmd.status_file_redirections && !known);
        if (i == 2u)
          CHECK(node->cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_EITHER);
        ++passive_count;
      } else {
        CHECK(known && width == 5 && !memcmp(value, "first", width));
        ++external_count;
      }
    }
    CHECK(passive_count == 1u && external_count == 2u);
  }
  const char unproved_passive_setup[] =
      "[[ a == a ]] <$fixture | producer | peer";
  CHECK(shellsplit_test_dep_graph_parse(
            unproved_passive_setup, sizeof unproved_passive_setup - 1u,
            "/project", &limits, &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_launch_environment_graph_build(&dep, &graph));
  const char descriptor_only[] =
      "export TRACK=first && producer | peer | >marker";
  CHECK(shellsplit_test_dep_graph_parse(descriptor_only,
                                        sizeof descriptor_only - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(!shell_flow_graph_build(&dep, &graph));
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  shell_flow_pipeline_launch_index_build(&dep, &graph, &reached, &launches);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                   &environment);
  CHECK(commands.setup_count == 0u);
  unsigned null_count = 0u;
  for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
    const shell_dep_node_t *node = &dep.nodes[owner];
    if (node->type != SHELL_NODE_CMD || !node->cmd.status_redirect_only)
      continue;
    CHECK(node->cmd.status_pipeline_launch_cohort &&
          node->cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_EITHER);
    CHECK(!shell_flow_owner_contains(&launches.anchored, owner) &&
          !shell_flow_owner_contains(&launches.possible, owner));
    const char *value;
    size_t width;
    CHECK(!shell_flow_env_known_value(&environment, owner, &value, &width));
    ++null_count;
  }
  CHECK(null_count == 1u);
  const char detached_setup[] = "producer | peer | <fixture";
  CHECK(shellsplit_test_dep_graph_parse(detached_setup,
                                        sizeof detached_setup - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_launch_environment_graph_build(&dep, &graph));
  const char captured[] =
      "export TRACK=first && producer 2>&1 >log | consumer 3<&0 <input";
  CHECK(shellsplit_test_dep_graph_parse(captured, sizeof captured - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(!shell_flow_graph_build(&dep, &graph));
  CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                   &environment);
  unsigned captured_members = 0u;
  for (uint8_t j = 0; j < dep.node_count; ++j) {
    if (dep.nodes[j].type != SHELL_NODE_CMD ||
        !dep.nodes[j].cmd.status_pipeline_launch_cohort)
      continue;
    const char *value;
    size_t width;
    CHECK(shell_flow_env_known_value(&environment, j, &value, &width));
    CHECK(width == 5 && !memcmp(value, "first", width));
    CHECK(dep.nodes[j].cmd.status_file_redirections);
    CHECK(shell_flow_command_invocation_status(&commands, j) ==
          SHELL_FLOW_INVOCATION_UNMODELED);
    ++captured_members;
  }
  CHECK(captured_members == 2u);
  const char incoming[] = "export TRACK=first && producer 3<&0 | consumer";
  CHECK(shellsplit_test_dep_graph_parse(incoming, sizeof incoming - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_launch_environment_graph_build(&dep, &graph));
  const char unsupported[] =
      "export TRACK=first && producer | consumer >\"$out\"";
  CHECK(shellsplit_test_dep_graph_parse(unsupported, sizeof unsupported - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_launch_environment_graph_build(&dep, &graph) &&
        !graph.point_count);
}

static void pipeline_launch_shape_does_not_require_export_capture(void) {
  static shell_dep_graph_t dep;
  shell_flow_graph_t graph;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t commands;
  shell_flow_pipeline_launch_index_t launches;
  shell_flow_env_value_index_t environment;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  const char source[] = "producer --value=\"$TARGET\" | consumer | true";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_launch_environment_graph_build(&dep, &graph));
  limits.capture_launch_pipeline = true;
  for (unsigned env = 0; env <= 1u; ++env) {
    limits.capture_launch_env = env != 0u;
    CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u,
                                          "/project", &limits,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(!shell_flow_graph_build(&dep, &graph));
    CHECK(shell_flow_launch_environment_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_pipeline_launch_index_build(&dep, &graph, &reached, &launches);
    shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "TRACK", 5,
                                     &environment);
    unsigned count = 0;
    for (uint8_t owner = shell_flow_owner_next(&launches.possible, 0);
         owner != SHELL_FLOW_NO_OWNER;
         owner =
             shell_flow_owner_next(&launches.possible, (uint8_t)(owner + 1))) {
      const char *bytes;
      size_t length;
      bool known =
          shell_flow_env_known_value(&environment, owner, &bytes, &length);
      CHECK(!known);
      CHECK(shell_flow_command_invocation_status(&commands, owner) ==
            SHELL_FLOW_INVOCATION_UNMODELED);
      ++count;
    }
    CHECK(count == 2u);
  }
  /* Opting into shape alone does not publish an export mutation. Full
   * environment capture still enables the original transfer certificate. */
  const char exported[] = "export TRACK=first";
  limits.capture_launch_env = false;
  CHECK(shellsplit_test_dep_graph_parse(exported, sizeof exported - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(!dep.nodes[0].cmd.status_env);
  limits.capture_launch_env = true;
  CHECK(shellsplit_test_dep_graph_parse(exported, sizeof exported - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(dep.nodes[0].cmd.status_env);
}

static void parent_async_launch_inherits_export_snapshot(void) {
  static shell_dep_graph_t dep;
  shell_flow_graph_t graph;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t commands;
  shell_flow_env_value_index_t environment;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  const char source[] = "export ROOT=/first || exit 1; worker & "
                        "export ROOT=/second || exit 1; other &";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_flow_parent_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  CHECK(commands.async_launch_count == 2);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "ROOT", 4,
                                   &environment);
  for (unsigned j = 0; j < commands.async_launch_count; ++j) {
    uint8_t owner = graph.points[commands.async_launch[j]].owner;
    const char *bytes;
    size_t width;
    CHECK(shell_flow_env_known_value(&environment, owner, &bytes, &width));
    const char *expected = j ? "/second" : "/first";
    CHECK(width == strlen(expected) && !memcmp(bytes, expected, width));
  }
  const char mixed[] = "export ROOT=/first; worker &";
  CHECK(shellsplit_test_dep_graph_parse(mixed, sizeof mixed - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_flow_parent_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &commands);
  CHECK(commands.async_launch_count == 1);
  shell_flow_env_value_index_build(&dep, &graph, &commands, NULL, "ROOT", 4,
                                   &environment);
  uint8_t owner = graph.points[commands.async_launch[0]].owner;
  const char *bytes;
  size_t width;
  CHECK(!shell_flow_env_known_value(&environment, owner, &bytes, &width));
}

static void parent_async_launch_continuation(void) {
  static shell_dep_graph_t dep;
  shell_flow_graph_t graph;
  shell_flow_point_set_t reached;
  const char source[] = "worker & proceed";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_graph_build(&dep, &graph) && !graph.point_count);
  CHECK(shell_flow_parent_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  unsigned launches = 0, invocations = 0, returns = 0;
  for (uint16_t i = 0; i < graph.point_count; ++i) {
    const shell_flow_point_t *point = &graph.points[i];
    if (point->kind == SHELL_FLOW_ASYNC_LAUNCH) {
      ++launches;
      CHECK(dep.nodes[point->owner].cmd.backgrounded);
      CHECK(shell_flow_point_contains(&reached, i));
      CHECK(point->successor_count == 1u);
      CHECK(graph.points[point->successor[0]].kind == SHELL_FLOW_INVOKE);
    } else if (point->kind == SHELL_FLOW_INVOKE ||
               point->kind == SHELL_FLOW_RETURN_SUCCESS ||
               point->kind == SHELL_FLOW_RETURN_FAILURE) {
      invocations += point->kind == SHELL_FLOW_INVOKE;
      returns += point->kind != SHELL_FLOW_INVOKE;
      CHECK(!dep.nodes[point->owner].cmd.backgrounded);
    }
  }
  CHECK(launches == 1 && invocations == 1 && returns == 2);
  CHECK(!shell_flow_parent_may_launch_pair(&graph, &reached));
  const char ordered[] = "worker & another &";
  CHECK(shellsplit_test_dep_graph_parse(ordered, sizeof ordered - 1u,
                                        "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_flow_parent_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  CHECK(shell_flow_parent_may_launch_pair(&graph, &reached));
  const char final[] = "false &";
  CHECK(shellsplit_test_dep_graph_parse(final, sizeof final - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_flow_parent_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
  CHECK(!shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  const char arms[] = "if probe; then first & else second & fi; proceed";
  CHECK(shellsplit_test_dep_graph_parse(arms, sizeof arms - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_parent_graph_build(&dep, &graph));
  uint16_t launches_by_arm[2];
  unsigned found = 0;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  for (uint16_t i = 0; i < graph.point_count; ++i) {
    const shell_flow_point_t *point = &graph.points[i];
    if (point->kind == SHELL_FLOW_ASYNC_LAUNCH) {
      CHECK(found < 2 && dep.nodes[point->owner].cmd.status_async_atom);
      CHECK(shell_flow_point_contains(&reached, i));
      launches_by_arm[found++] = i;
    }
  }
  CHECK(found == 2);
  CHECK(!shell_flow_parent_may_launch_pair(&graph, &reached));
  shell_flow_forward_index(&graph, launches_by_arm[0], &reached);
  CHECK(!shell_flow_point_contains(&reached, launches_by_arm[1]));
  shell_flow_forward_index(&graph, launches_by_arm[1], &reached);
  CHECK(!shell_flow_point_contains(&reached, launches_by_arm[0]));

  const char redirected[] =
      "if probe; then first <input >target & else second >>target & fi";
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_input_opens = limits.capture_output_opens = true;
  CHECK(shellsplit_test_dep_graph_parse(redirected, sizeof redirected - 1u,
                                        "/project", &limits,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  CHECK(shell_flow_parent_graph_build(&dep, &graph));
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  CHECK(!shell_flow_parent_may_launch_pair(&graph, &reached));
  found = 0;
  for (uint16_t i = 0; i < graph.point_count; ++i) {
    const shell_flow_point_t *point = &graph.points[i];
    CHECK(point->kind != SHELL_FLOW_FILE_SETUP);
    if (point->kind == SHELL_FLOW_ASYNC_LAUNCH) {
      ++found;
      CHECK(dep.nodes[point->owner].cmd.status_background_path_opens == 2);
    }
  }
  CHECK(found == 2);

  /* Bash returns the parent's launch status even when a wrapped or negated
   * child would return failure. Do not publish that child return. */
  const char *atoms[] = {"! true &", "! false &", "command false &",
                         "builtin false &", "! command -- false &"};
  for (size_t j = 0; j < sizeof atoms / sizeof *atoms; ++j) {
    const char *text = atoms[j];
    CHECK(shellsplit_test_dep_graph_parse(text, strlen(text), "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    CHECK(graph.point_count == 4 &&
          graph.points[3].kind == SHELL_FLOW_ASYNC_LAUNCH);
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
    CHECK(!shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  }
  const char *replacements[] = {"exec /bin/false & proceed",
                                "exec -c /bin/false & proceed",
                                "command exec -a alias /bin/false & proceed",
                                "! exec /bin/false & proceed"};
  for (size_t j = 0; j < sizeof replacements / sizeof *replacements; ++j) {
    const char *text = replacements[j];
    CHECK(shellsplit_test_dep_graph_parse(text, strlen(text), "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(!shell_flow_graph_build(&dep, &graph));
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    unsigned active = 0;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if (!shell_flow_point_contains(&reached, at))
        continue;
      CHECK(point->kind != SHELL_FLOW_EXIT_TERMINATED);
      if (point->kind == SHELL_FLOW_ASYNC_LAUNCH) {
        CHECK(dep.nodes[point->owner].cmd.effective_command_wrapper ==
              SHELL_DEP_COMMAND_EXEC);
        CHECK(point->successor_count == 1u);
        CHECK(graph.points[point->successor[0]].kind == SHELL_FLOW_INVOKE);
        ++active;
      } else if (point->kind == SHELL_FLOW_INVOKE) {
        CHECK(!dep.nodes[point->owner].cmd.backgrounded);
      }
    }
    CHECK(active == 1u);
  }
  const char *opaque_heads[] = {"\"$runner\" & proceed",
                                "exec \"$runner\" & proceed"};
  for (size_t j = 0; j < sizeof opaque_heads / sizeof *opaque_heads; ++j) {
    const char *text = opaque_heads[j];
    CHECK(shellsplit_test_dep_graph_parse(text, strlen(text), "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_parent_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    unsigned active = 0;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if (point->kind != SHELL_FLOW_ASYNC_LAUNCH)
        continue;
      CHECK(shell_flow_point_contains(&reached, at));
      CHECK(!dep.nodes[point->owner].cmd.effective_command_known);
      CHECK(graph.points[point->successor[0]].kind == SHELL_FLOW_INVOKE);
      ++active;
    }
    CHECK(active == 1u);
  }
  /* A nested expansion can suspend the construction before the command
   * role is finalized. Its parent async unit is still the original one. */
  static const struct {
    const char *source;
    bool atom;
  } resumed[] = {
      {"worker \"$(printf x)\" & proceed", true},
      {"prefix=\"$(printf x)\" worker & proceed", true},
      {"worker \"$(printf x)\" | another & proceed", false},
  };
  for (size_t j = 0; j < sizeof resumed / sizeof *resumed; ++j) {
    const char *text = resumed[j].source;
    CHECK(shellsplit_test_dep_graph_parse(text, strlen(text), "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    unsigned named = 0;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      const shell_dep_node_t *node = &dep.nodes[owner];
      if (node->type != SHELL_NODE_CMD || !node->cmd.token_count ||
          node->cmd.token_lens[0] != 6 ||
          memcmp(node->cmd.tokens[0], "worker", 6))
        continue;
      CHECK(node->cmd.status_async_atom == resumed[j].atom);
      ++named;
    }
    CHECK(named == 1);
  }
  const char *unsupported[] = {"first && second & next", "first || second &",
                               "first | second &",       "{ first; } &",
                               "{ first & } &",          "first >output &",
                               "exec first >output &"};
  for (size_t j = 0; j < sizeof unsupported / sizeof *unsupported; ++j) {
    const char *text = unsupported[j];
    CHECK(shellsplit_test_dep_graph_parse(text, strlen(text), "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(!shell_flow_parent_graph_build(&dep, &graph) && !graph.point_count);
  }
}

static void fixed_return_omissions(void) {
  static const char *const scripts[] = {
      "builtin test -v NAME",
      "test -v 9223372036854775808",
      "command -- test -e \"$target\"",
      "test -e present -a malformed -eq 1",
      "builtin [ -o \"$OPTION\" ]",
      "command -- test malformed -eq 1",
      "test '3x' -eq 3",
      ("test -o braceexpand -a -o braceexpand -a -o braceexpand -a -o "
       "braceexpand -a -o braceexpand -a -o braceexpand"),
      "test -o \"$OPTION\"",
      "./true",
      "command -v true",
      "builtin nonexistent",
      "exec true",
      "time true",
      "false | true",
      "C=stage umask -S | [[ x == x ]]",
      "( umask \"$mode\" )",
      "( ulimit -S -n 64 )",
      "( ulimit -Hn64 )",
      "( ulimit \"$query\" )",
      "( command -v umask )",
      "( command -v ulimit )",
      "true &",
      "echo \"$(false)\"",
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[t], strlen(scripts[t]),
                                          "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    for (uint32_t i = 0; i < graph.node_count; ++i)
      if (graph.nodes[i].type == SHELL_NODE_CMD)
        CHECK(!graph.nodes[i].cmd.status_builtin_return);
  }
  const char dynamic_position[] = "command -- test -v \"$index\"";
  /* An expanded name can be a subscript lookup, not just an index. */
  CHECK(shellsplit_test_dep_graph_parse(
            dynamic_position, sizeof dynamic_position - 1u, "/project", NULL,
            &graph) == SHELL_DEP_EPARSE);
  const char resumed[] = "true \"$(false)\"";
  CHECK(shellsplit_test_dep_graph_parse(resumed, sizeof resumed - 1u,
                                        "/project", NULL,
                                        &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  bool parent = false, child = false;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD)
      continue;
    if (node->cmd.token_lens[0] == 4 &&
        memcmp(node->cmd.tokens[0], "true", 4) == 0) {
      CHECK(node->cmd.status_builtin_return == SHELL_DEP_RETURN_SUCCESS);
      parent = true;
    } else if (node->cmd.token_lens[0] == 5 &&
               memcmp(node->cmd.tokens[0], "false", 5) == 0) {
      CHECK(node->cmd.status_builtin_return == SHELL_DEP_RETURN_UNPROVED);
      child = true;
    }
  }
  CHECK(parent && child);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_tokens_per_cmd = 1;
  const char truncated[] = "true more";
  CHECK(shellsplit_test_dep_graph_parse(truncated, sizeof truncated - 1u,
                                        "/project", &limits,
                                        &graph) == SHELL_DEP_ETRUNC);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(!graph.nodes[0].cmd.status_builtin_return);
}

static void fixed_return_boundary(void) {
  static shell_dep_graph_t graph;
  static const char script[] = "command -- true; ./false";
  CHECK(shellsplit_test_dep_graph_parse(script, sizeof script - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  unsigned checked = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD)
      continue;
    uint8_t prior = node->cmd.status_builtin_return;
    node->cmd.status_builtin_return = SHELL_DEP_RETURN_FAILURE;
    CHECK(!shell_dep_graph_validate(&graph).valid);
    node->cmd.status_builtin_return = UINT8_MAX;
    CHECK(!shell_dep_graph_validate(&graph).valid);
    node->cmd.status_builtin_return = prior;
    ++checked;
  }
  CHECK(checked == 2 && shell_dep_graph_validate(&graph).valid);

  static const char copy_source[] = "umask g=u; create";
  CHECK(shellsplit_test_dep_graph_parse(copy_source, sizeof copy_source - 1u,
                                        "/project", NULL,
                                        &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  checked = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        !(node->cmd.status_umask & SHELL_DEP_UMASK_COPY))
      continue;
    uint32_t old = node->cmd.status_umask;
    node->cmd.status_umask ^= 1u << 9; /* Change one claimed output source. */
    CHECK(!shell_dep_graph_validate(&graph).valid);
    node->cmd.status_umask = old;
    ++checked;
  }
  CHECK(checked == 1 && shell_dep_graph_validate(&graph).valid);
}

static void expect_standalone_fixed_setup(const char *source, bool success,
                                          bool inverted) {
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  if (!shell_flow_graph_build(&graph, &flow)) {
    fprintf(stderr, "missing standalone setup CFG: %s\n", source);
    CHECK(false);
  }
  CHECK(flow.point_count == 6);
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.setup_count == 1 && phases.invocation_count == 1);
  CHECK(phases.success_count == (unsigned)success);
  const shell_flow_point_t *setup = &flow.points[phases.setup[0]];
  const shell_flow_point_t *invoke = &flow.points[phases.invocation[0]];
  CHECK(setup->owner == invoke->owner && invoke->successor_count == 1);
  CHECK(setup->successor_count == 2 &&
        setup->successor[0] == phases.invocation[0] &&
        setup->successor[1] == (inverted ? SHELL_FLOW_EXIT_SUCCESS_ID
                                         : SHELL_FLOW_EXIT_FAILURE_ID));
  const shell_flow_point_t *raw = &flow.points[invoke->successor[0]];
  CHECK(raw->owner == invoke->owner && raw->successor_count == 1);
  CHECK(raw->kind ==
        (success ? SHELL_FLOW_RETURN_SUCCESS : SHELL_FLOW_RETURN_FAILURE));
  CHECK(raw->successor[0] == (success != inverted
                                  ? SHELL_FLOW_EXIT_SUCCESS_ID
                                  : SHELL_FLOW_EXIT_FAILURE_ID));
}

static void fixed_return_preserves_setup(void) {
  const char *const scripts[] = {
      "true <config",           "false <config",
      "! true >receipt",        "! false >receipt",
      "! true >receipt 2>&1",   "! false >receipt 2>&1",
      "! true 2<fixture 0<&2",  "! false 2<fixture 0<&2",
      "! true >receipt 1>&-",   "! false 2>receipt 2>&-",
      "! true 2<fixture 0<&2-", "! false >>receipt 2>&1-",
  };
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t)
    expect_standalone_fixed_setup(scripts[t], t % 2 == 0, t >= 2);
  expect_standalone_fixed_setup("command true >receipt 2>&1", true, false);
  expect_standalone_fixed_setup("builtin false 2>>trace 1>&2", false, false);
  expect_standalone_fixed_setup("! command -- true <fixture", true, true);
  expect_standalone_fixed_setup("! builtin false >receipt 2>&1", false, true);
  expect_standalone_fixed_setup(
      "builtin command -p command -- true signed >receipt 2>&1", true, false);
  expect_standalone_fixed_setup("! command -- builtin false row >>trace 2>&1-",
                                false, true);
  expect_standalone_fixed_setup("command -- true 2<fixture 0<&2", true, false);
  expect_standalone_fixed_setup("! builtin false 9<input 8<&9- 0<&8-", false,
                                true);
  expect_standalone_fixed_setup("builtin true 8<input 0<&8 8<&- 8<other", true,
                                false);
  expect_standalone_fixed_setup("command -p false >receipt 2>&1- 1>new 2>&-",
                                false, false);
  expect_standalone_fixed_setup("command true &>>receipt", true, false);
  expect_standalone_fixed_setup("! builtin false 2<>payload 0<&2", false, true);
  expect_standalone_fixed_setup("command -- true <<<literal", true, false);
  expect_standalone_fixed_setup("builtin false <<<literal", false, false);
  expect_standalone_fixed_setup("! builtin command -- true 9<<<auxiliary 0<&9-",
                                true, true);
  expect_standalone_fixed_setup("command -p true <<'DOC'\n$literal\nDOC\n",
                                true, false);
  expect_standalone_fixed_setup("! builtin false <<-'DOC'\n\tvalue\nDOC\n",
                                false, true);
  expect_standalone_fixed_setup("command -- : <<'DOC'\nDOC\n", true, false);
  expect_standalone_fixed_setup("command -- true 8<<<one 9<<<two 0<&8 7<&9",
                                true, false);
  expect_standalone_fixed_setup("! builtin false 8<<<one 0<&8- 8<<<two", false,
                                true);
  expect_standalone_fixed_setup("command -- true 8<input 8<<<literal 0<&8",
                                true, false);
  expect_standalone_fixed_setup("! builtin false 8<<<literal 8<input 0<&8",
                                false, true);
  expect_standalone_fixed_setup("command -- true <<<literal &>receipt", true,
                                false);
  expect_standalone_fixed_setup("command 8<input -- true 0<&8", true, false);
  expect_standalone_fixed_setup("! builtin 8<<<literal false 0<&8-", false,
                                true);
}

static void many_standalone_descriptor_setups(void) {
  enum { STAGES = 8 };
  static shell_dep_graph_t dep;
  static const char *const scripts[] = {": >receipt; ",
                                        ": >receipt 2>&1- 2>&-; ",
                                        "command -- : 8<<<one 0<&8-; "};
  uint16_t points = 0;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    char source[STAGES * 32];
    size_t width = strlen(scripts[t]);
    CHECK(width <= sizeof source / STAGES);
    for (unsigned i = 0; i < STAGES; ++i)
      memcpy(source + i * width, scripts[t], width);
    CHECK(shellsplit_test_dep_graph_parse(source, STAGES * width, "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    if (t == 0)
      points = graph.point_count;
    else
      CHECK(points == graph.point_count);
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_t phases;
    shell_flow_command_index_build(&graph, &reached, &phases);
    CHECK(phases.setup_count == STAGES && phases.invocation_count == STAGES);
  }
}

static void unreachable_standalone_descriptor_setup(void) {
  static const char source[] = "false && true >receipt 2>&1-; next";
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_t phases;
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.setup_count == 0 && phases.invocation_count == 2);
}

static void fixed_builtin_compound_routes(void) {
  static const struct {
    const char *source;
    unsigned invocations;
  } cases[] = {
      {"if false; then fallback; else true; fi || retry", 2},
      {"if true; then false; else fallback; fi && retry", 2},
      {"if false; then fallback; fi && next", 2},
      {"if false; then fallback; elif ! false; then next; else other; fi", 3},
      {"{ true; false; } && next", 2},
      {"! { true; false; } && next", 3},
      {"case selected in selected) false;; other) next;; esac && retry", 1},
  };
  static shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    CHECK(shellsplit_test_dep_graph_parse(cases[i].source,
                                          strlen(cases[i].source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == cases[i].invocations);
  }
}

static void fixed_return_chain_size(void) {
  enum { STAGES = 48 };
  char source[STAGES * 6u];
  for (unsigned i = 0; i < STAGES; ++i)
    memcpy(source + 6u * i, "true; ", 6u);
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source, "/project", NULL,
                                        &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &flow));
  CHECK(flow.point_count == 3u + 2u * STAGES);
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.invocation_count == STAGES && phases.success_count == STAGES);
  CHECK(!shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  shell_flow_dominators_t dominators;
  shell_flow_dominators_build(&flow, SHELL_FLOW_ENTRY_ID, &dominators);
  for (unsigned i = 0; i < STAGES; ++i)
    CHECK(shell_flow_dominates(&dominators, phases.success[i],
                               SHELL_FLOW_EXIT_SUCCESS_ID));
}

static void expect_standalone_search(const char *source, bool setup,
                                     bool inverted) {
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  if (!shell_flow_graph_build(&dep, &flow)) {
    fprintf(stderr, "missing standalone command search: %s\n", source);
    CHECK(false);
  }
  CHECK(flow.point_count == (setup ? 7u : 6u));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.invocation_count == 1 && phases.success_count == 1);
  CHECK(phases.setup_count == (unsigned)setup);
  const shell_flow_point_t *invoke = &flow.points[phases.invocation[0]];
  const shell_dep_cmd_t *owner = &dep.nodes[invoke->owner].cmd;
  CHECK(owner->status_search_return &&
        owner->effective_command_wrapper == SHELL_DEP_COMMAND_SEARCH &&
        owner->status_builtin_return == SHELL_DEP_RETURN_UNPROVED &&
        owner->status_pipeline == SHELL_DEP_PIPE_STATUS_NONE);
  CHECK(invoke->successor_count == 2);
  uint16_t yes =
      inverted ? SHELL_FLOW_EXIT_FAILURE_ID : SHELL_FLOW_EXIT_SUCCESS_ID;
  uint16_t no =
      inverted ? SHELL_FLOW_EXIT_SUCCESS_ID : SHELL_FLOW_EXIT_FAILURE_ID;
  const shell_flow_point_t *success = &flow.points[invoke->successor[0]];
  const shell_flow_point_t *failure = &flow.points[invoke->successor[1]];
  CHECK(success->owner == invoke->owner && failure->owner == invoke->owner);
  CHECK(success->kind == SHELL_FLOW_RETURN_SUCCESS &&
        failure->kind == SHELL_FLOW_RETURN_FAILURE);
  CHECK(success->successor_count == 1 && success->successor[0] == yes);
  CHECK(failure->successor_count == 1 && failure->successor[0] == no);
  if (setup) {
    const shell_flow_point_t *first = &flow.points[phases.setup[0]];
    CHECK(first->owner == invoke->owner && first->successor_count == 2 &&
          first->successor[0] == phases.invocation[0] &&
          first->successor[1] == no);
  }
}

static void standalone_search_routes(void) {
  expect_standalone_search("command worker", false, false);
  expect_standalone_search("! command -- ./false", false, true);
  expect_standalone_search("command -p worker", false, false);
  expect_standalone_search("command -- ./true", false, false);
  expect_standalone_search("! builtin command -p command -- worker", false,
                           true);
  expect_standalone_search("command -- builtin command ./false", false, false);
  expect_standalone_search("command -- './helper tool' 'two words' \"\"", false,
                           false);
  expect_standalone_search("! command worker '[set]*?' --mode fast", false,
                           true);
  expect_standalone_search("command -- worker <fixture >receipt", true, false);
  expect_standalone_search("! command -p worker row &>>receipt", true, true);
  expect_standalone_search("command -- worker >receipt 2>&1-", true, false);
  expect_standalone_search("! builtin command worker 9<input 8<&9- 0<&8-", true,
                           true);
  expect_standalone_search("command worker 8<input 0<&8 8<&- 8<other", true,
                           false);
  expect_standalone_search("command worker 2<>payload 0<&2 &>receipt", true,
                           false);
  expect_standalone_search("command -- worker row <<<literal", true, false);
  expect_standalone_search("! builtin command worker 8<<<source 0<&8-", true,
                           true);
  expect_standalone_search("command -p worker <<'EOF'\n$literal\nEOF\n", true,
                           false);
  expect_standalone_search("! command worker <<-'EOF'\n\tvalue\nEOF\n", true,
                           true);
  expect_standalone_search("command worker 8<input 8<<<later 0<&8", true,
                           false);
  expect_standalone_search("! command worker 8<<<earlier 8<input 0<&8", true,
                           true);
  expect_standalone_search("command 8<input -- worker row 0<&8", true, false);
  expect_standalone_search("! command 8<<<first -- worker 0<&8- 8<<<last", true,
                           true);
}

static void search_return_publication_boundary(void) {
  static const char source[] = "command -- worker row";
  static shell_dep_graph_t dep;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_tokens_per_cmd = 3;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_ETRUNC);
  CHECK(shell_dep_graph_validate(&dep).valid);
  for (uint32_t i = 0; i < dep.node_count; ++i)
    if (dep.nodes[i].type == SHELL_NODE_CMD)
      CHECK(!dep.nodes[i].cmd.status_search_return);
  const char imported[] = "inspect \"$(command worker)\"";
  CHECK(shellsplit_test_dep_graph_parse(imported, sizeof imported - 1u,
                                        "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  unsigned commands = 0;
  for (uint32_t i = 0; i < dep.node_count; ++i)
    if (dep.nodes[i].type == SHELL_NODE_CMD) {
      CHECK(!dep.nodes[i].cmd.status_search_return);
      ++commands;
    }
  CHECK(commands == 2);
}

static const shell_dep_cmd_t *searched_worker(const shell_dep_graph_t *dep) {
  for (uint32_t i = 0; i < dep->node_count; ++i) {
    const shell_dep_node_t *node = &dep->nodes[i];
    if (node->type != SHELL_NODE_CMD || !node->cmd.effective_command_known)
      continue;
    const shell_dep_cmd_t *cmd = &node->cmd;
    unsigned head = cmd->effective_command_token;
    if (cmd->effective_command_wrapper == SHELL_DEP_COMMAND_SEARCH &&
        cmd->token_lens[head] == 6 && !memcmp(cmd->tokens[head], "worker", 6))
      return cmd;
  }
  CHECK(false);
  return NULL;
}

static void expect_search_launch(const char *source, uint8_t stdin_routes,
                                 unsigned fd, const char *path) {
  static shell_dep_graph_t dep;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = limits.capture_launch_fds = true;
  if (shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                      &limits, &dep) != SHELL_DEP_OK) {
    fprintf(stderr, "search launch parse: %s\n", source);
    CHECK(false);
  }
  shell_dep_graph_validation_t validation = shell_dep_graph_validate(&dep);
  if (!validation.valid) {
    fprintf(stderr, "search launch graph: %s: %s\n", source,
            validation.errors[0].msg);
    CHECK(false);
  }
  const shell_dep_cmd_t *cmd = searched_worker(&dep);
  if (cmd->launch_stdin_routes != stdin_routes)
    fprintf(stderr, "search stdin: %s: actual=%u expected=%u\n", source,
            cmd->launch_stdin_routes, stdin_routes);
  CHECK(cmd->launch_stdin_routes == stdin_routes);
  if (!fd)
    return;
  uint16_t file = cmd->launch_files[fd - SHELL_DEP_LAUNCH_FD_FIRST];
  if (!path) {
    CHECK(file == SHELL_DEP_LAUNCH_FILE_NONE);
    return;
  }
  if (file == SHELL_DEP_LAUNCH_FILE_NONE ||
      file == SHELL_DEP_LAUNCH_FILE_UNKNOWN)
    fprintf(stderr, "missing search launch file: %s: fd %u, %u\n", source, fd,
            file);
  CHECK(file > 0 && file <= dep.node_count);
  const shell_dep_node_t *node = &dep.nodes[file - 1u];
  CHECK(node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_FILE);
  CHECK(node->doc.path_len == strlen(path) &&
        !memcmp(node->doc.path, path, node->doc.path_len));
}

static void expect_isolated_aux_state(const char *source, bool capture,
                                      uint16_t expected) {
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_fds = capture;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  const shell_dep_cmd_t *owner = searched_worker(&graph);
  CHECK(!owner->launch_stdin_routes);
  if (expected == SHELL_DEP_LAUNCH_FILE_UNKNOWN ||
      expected == SHELL_DEP_LAUNCH_FILE_NONE) {
    CHECK(owner->launch_files[0] == expected);
    return;
  }
  uint16_t file = owner->launch_files[0];
  CHECK(file > 0 && file <= graph.node_count);
  const shell_dep_node_t *node = &graph.nodes[file - 1u];
  CHECK(node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_FILE);
  CHECK(node->doc.path_len == 5 && !memcmp(node->doc.path, "input", 5));
}

static void expect_isolated_output_relation(const char *source, bool capture,
                                            uint8_t expected) {
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_output_relation = capture;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  const shell_dep_cmd_t *owner = searched_worker(&graph);
  CHECK(owner->launch_output_relation == expected);
  CHECK(!owner->launch_stdin_routes);
  for (unsigned i = 0; i < SHELL_DEP_LAUNCH_FD_COUNT; ++i)
    CHECK(owner->launch_files[i] == SHELL_DEP_LAUNCH_FILE_UNKNOWN);
}

static void wrapped_builtin_outputs(void) {
  static const struct {
    const char *source;
    uint8_t relation;
  } cases[] = {
      {"( builtin printf '%s' row ) >data 2>&1",
       SHELL_DEP_LAUNCH_OUTPUT_SHARED},
      {"( command -- echo row ) >data 2>diag",
       SHELL_DEP_LAUNCH_OUTPUT_SEPARATE},
      {"( builtin jobs -lp ) >data 2>&1", SHELL_DEP_LAUNCH_OUTPUT_SHARED},
      {"( command printf -v target '%s' row ) >data 2>&1", 0},
  };
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_fds = limits.capture_launch_stdin =
      limits.capture_launch_output_relation = true;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    const char *source = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          &limits, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    unsigned commands = 0;
    for (uint32_t i = 0; i < graph.node_count; ++i) {
      if (graph.nodes[i].type != SHELL_NODE_CMD)
        continue;
      const shell_dep_cmd_t *cmd = &graph.nodes[i].cmd;
      CHECK(cmd->launch_output_relation == cases[t].relation);
      CHECK(!cmd->launch_stdin_routes);
      for (unsigned j = 0; j < SHELL_DEP_LAUNCH_FD_COUNT; ++j)
        CHECK(cmd->launch_files[j] == SHELL_DEP_LAUNCH_FILE_UNKNOWN);
      ++commands;
    }
    CHECK(commands == 1);
  }
}

static void expect_search_launch_open_origins(const char *source, bool capture,
                                              uint8_t own, uint8_t other) {
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_fds = capture;
  limits.capture_input_opens = limits.capture_output_opens = capture;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  const shell_dep_cmd_t *cmd = searched_worker(&graph);
  if (cmd->launch_file_open_local != own ||
      cmd->launch_file_open_elsewhere != other)
    fprintf(stderr, "search launch origins: %s: actual=%u/%u expected=%u/%u\n",
            source, cmd->launch_file_open_local,
            cmd->launch_file_open_elsewhere, own, other);
  CHECK(cmd->launch_file_open_local == own);
  CHECK(cmd->launch_file_open_elsewhere == other);
  CHECK(shell_dep_graph_validate(&graph).valid);
}

static void expect_search_launch_stdio_origins(const char *source, bool capture,
                                               unsigned own, unsigned other) {
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = limits.capture_launch_output_files = capture;
  limits.capture_input_opens = limits.capture_output_opens = capture;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  const shell_dep_cmd_t *cmd = searched_worker(&graph);
  if (cmd->launch_stdio_file_open_local != own ||
      cmd->launch_stdio_file_open_elsewhere != other)
    fprintf(stderr, "stdio launch origins: %s: actual=%u/%u expected=%u/%u\n",
            source, cmd->launch_stdio_file_open_local,
            cmd->launch_stdio_file_open_elsewhere, own, other);
  CHECK(cmd->launch_stdio_file_open_local == own);
  CHECK(cmd->launch_stdio_file_open_elsewhere == other);
  CHECK(shell_dep_graph_validate(&graph).valid);
}

static void searched_launch_bindings(void) {
  wrapped_builtin_outputs();
  expect_search_launch_stdio_origins("command worker <input >out 2>&1", true, 7,
                                     0);
  expect_search_launch_stdio_origins("command worker <input >out 2>&1", false,
                                     0, 0);
  expect_search_launch_stdio_origins("( command worker ) <input >out 2>&1",
                                     true, 0, 7);
  expect_search_launch_stdio_origins(
      "( command worker <other >another ) <input >out 2>&1", true, 3, 4);
  expect_search_launch_stdio_origins("command worker <input", true, 1, 0);

  expect_search_launch_open_origins("command worker 3<input 4<&3", true, 3, 0);
  expect_search_launch_open_origins("command worker 3<input 4<&3", false, 0, 0);
  expect_search_launch_open_origins("( command worker ) 3<input 4<&3", true, 0,
                                    3);
  expect_search_launch_open_origins("( command worker 4<./input ) 3<input",
                                    true, 2, 1);
  expect_search_launch_open_origins(
      "exec 3<input && ( [[ -n yes ]] | command worker 4<./input 5<&3 )", true,
      0, 0);
  expect_search_launch_open_origins(
      "( command worker 4<input 3<./input 4<&- ) 3<input", true, 1, 0);
  expect_search_launch_open_origins("command worker 8<>input 9>&8-", true, 64,
                                    0);

  expect_isolated_output_relation("( command -- worker ) >data 2>diag", false,
                                  0);
  expect_isolated_output_relation("( command -- worker ) >data 2>&1", true,
                                  SHELL_DEP_LAUNCH_OUTPUT_SHARED);
  expect_isolated_output_relation("( exit 0; command -- worker ) >data 2>diag",
                                  true, 0);
  expect_isolated_output_relation("( command -- worker ) >data 2>./data", true,
                                  SHELL_DEP_LAUNCH_OUTPUT_SHARED);
  expect_isolated_output_relation("( command -- worker ) >data 2>diag", true,
                                  SHELL_DEP_LAUNCH_OUTPUT_SEPARATE);

  expect_isolated_aux_state("( feed | command worker 3<input )", true,
                            SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("( [[ -n yes ]] 2>log | command worker 3<input )",
                            true, SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("( [[ -n yes ]] | command worker 3<input ) &", true,
                            SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("probe | ( [[ -n yes ]] | command worker 3<input )",
                            true, SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("{ feed | command worker 3<input; }", true,
                            SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("{ [[ -n yes ]] 2>log | command worker 3<input; }",
                            true, SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("time { [[ -n yes ]] | command worker 3<input; }",
                            true, SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("{ [[ -n yes ]] | command worker 3<input; } &",
                            true, SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state(
      "probe | { [[ -n yes ]] | command worker 3<input; }", true,
      SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("( exec 3<input; command worker )", true,
                            SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("probe | ( command worker 3<input )", true,
                            SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("( command worker 3<input ) &", true,
                            SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("( exit 0; command worker 3<input )", true,
                            SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("( [[ -n yes ]] | command worker 3<input )", true,
                            1);
  expect_isolated_aux_state("( command worker ) 3<input", false,
                            SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  expect_isolated_aux_state("( command worker ) 3<input", true, 1);

  expect_search_launch("( command worker ) 3<input",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 3, "input");
  expect_search_launch("( command worker 3<input )",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 3, "input");
  expect_search_launch("( command worker ) <params 9<input",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 9, "input");
  expect_search_launch("( command worker 9<inner ) <params 9<outer",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 9, "inner");
  expect_search_launch("( command worker <inner ) <params 3<outer",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 3, "outer");
  expect_search_launch("( ( command -p worker ) ) 5<input",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 5, "input");
  expect_search_launch("( { builtin command -- worker; } ) 7>trace",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 7, "trace");
  expect_search_launch("( command worker ) 8<>input",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 8, "input");
  expect_search_launch("( command worker ) 8>trace 9>&8-",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 9, "trace");
  expect_search_launch("( command worker ) 8>trace 9>&8-",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 8, NULL);
  expect_search_launch("( command worker 3<input 3<&- ) <params",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 3, NULL);
  expect_search_launch("( if [[ -n yes ]]; then command worker; fi ) 3<input",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 3, "input");
  expect_search_launch("( case x in x) command worker;; esac ) 3<input",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 3, "input");
  expect_search_launch("( [[ -n yes ]] | command worker 3<input )",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch("( command worker 3<input | [[ -n yes ]] )",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 3, "input");
  expect_search_launch("( [[ -n yes ]] | command worker <params 9<input )",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 9, "input");
  expect_search_launch("( [[ -n yes ]] | command worker ) 3<input",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch("( command worker | [[ -n yes ]] ) 3<input",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 3, "input");
  expect_search_launch("( [[ -n yes ]] | command worker 8>trace 9>&8- )",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 9, "trace");
  expect_search_launch("( [[ -n yes ]] | command worker 8>trace 9>&8- )",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 8, NULL);
  expect_search_launch("( [[ -n yes ]] | command worker 3<input 3<&- )",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, NULL);
  expect_search_launch("( ( [[ -n yes ]] | command worker ) ) 3<input",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch("( { [[ -n yes ]] | command worker; } ) 3<input",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch(
      "( if [[ -n yes ]]; then [[ -n yes ]] | command worker; fi ) 3<input",
      SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch(
      "( case x in x) [[ -n yes ]] | command worker;; esac ) 3<input",
      SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch("( ! [[ -n yes ]] |& command -p worker 9>trace )",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 9, "trace");
  expect_search_launch("exec 3<input && ( [[ -n yes ]] | command worker )",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch("{ [[ -n yes ]] | command worker 3<input; }",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch("{ command worker 3<input | [[ -n yes ]]; }",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 3, "input");
  expect_search_launch("{ [[ -n yes ]] | command worker; } 3<input",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch("{ command worker | [[ -n yes ]]; } 3<input",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 3, "input");
  expect_search_launch("{ [[ -n yes ]] | command worker <params 9<input; }",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 9, "input");
  expect_search_launch("{ [[ -n yes ]] | command worker 8>trace 9>&8-; }",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 9, "trace");
  expect_search_launch("{ [[ -n yes ]] | command worker 3<input 3<&-; }",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, NULL);
  expect_search_launch("{ { [[ -n yes ]] | command worker; }; } 3<input",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch(
      "if [[ -n yes ]]; then [[ -n yes ]] | command worker; fi 3<input",
      SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch(
      "case x in x) [[ -n yes ]] | command worker;; esac 3<input",
      SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch("{ ! [[ -n yes ]] |& command -p worker 9>trace; }",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 9, "trace");
  expect_search_launch("exec 3<input && { [[ -n yes ]] | command worker; }",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "input");
  expect_search_launch("{ [[ -n yes ]] | command worker 3<inner; } 3<outer",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 3, "inner");
  expect_search_launch("command -- worker <params 9<input",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 9, "input");
  expect_search_launch("command worker", SHELL_DEP_LAUNCH_STDIN_INHERITED, 0,
                       NULL);
  expect_search_launch("command -p worker <params 5<input",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 5, "input");
  expect_search_launch("builtin command -- worker <params 9<input",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 9, "input");
  expect_search_launch("command worker </dev/null", SHELL_DEP_LAUNCH_STDIN_FILE,
                       0, NULL);
  expect_search_launch("command worker 0>receipt",
                       SHELL_DEP_LAUNCH_STDIN_NO_READ, 0, NULL);
  expect_search_launch("command worker <<<literal",
                       SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 0, NULL);
  expect_search_launch("builtin command worker <<'EOF'\n$literal\nEOF\n",
                       SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 0, NULL);
  expect_search_launch("command -- worker 8<input 0<&8 8<&-",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 8, NULL);
  expect_search_launch("command -- worker 8<<<data 0<&8- 8<other",
                       SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 8, "other");
  expect_search_launch("command worker 8<input 0<&8- 8<<<later",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 8, NULL);
  expect_search_launch("command worker 8<<<first 8<input 0<&8",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 8, "input");
  expect_search_launch("command worker 8<>input 0<&8",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 8, "input");
  expect_search_launch("command worker 9>trace 8>&9- <params",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 8, "trace");
  expect_search_launch("{ command worker; } <params 3<input",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 3, "input");
  expect_search_launch("if probe; then command worker; fi <params 9<input",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 9, "input");
  expect_search_launch("{ command worker 9<inner; } <<<data 9<outer",
                       SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 9, "inner");
  expect_search_launch("{ command worker <inner; } <<<data 3<outer",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 3, "outer");
  expect_search_launch("command worker 3<input 3<&- <params",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 3, NULL);
  expect_search_launch("command worker 0<<<data 0<&- 8<input",
                       SHELL_DEP_LAUNCH_STDIN_NO_READ, 8, "input");
  expect_search_launch("exec 3<input && command -- worker <params",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 3, "input");
  expect_search_launch("exec 3<input && exec 3<&- && command worker <params",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 3, NULL);
  expect_search_launch("command worker \"$arg\" <params 3<input", 0, 0, NULL);
  expect_search_launch("command worker <\"$path\" 3<input", 0, 0, NULL);
  expect_search_launch("[[ a == a ]] | command worker <params",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 0, NULL);
  expect_search_launch("MODE=next command worker <params", 0, 0, NULL);
  expect_search_launch("time command worker <params", 0, 0, NULL);
  expect_search_launch("command worker <params & next", 0, 0, NULL);
}

static void searched_pipeline_launch_bindings(void) {
  expect_search_launch("[[ a == a ]] | command worker",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("command -- worker | [[ a == a ]]",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 0, NULL);
  expect_search_launch("! [[ a == a ]] |& command -p worker",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("! command worker |& (( 1 ))",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 0, NULL);
  expect_search_launch("[[ a != a ]] | builtin command -- worker | (( 1 ))",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("(( 0 )) | command -p command -- worker",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("[[ a == a ]] | command -- worker <params",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 0, NULL);
  expect_search_launch("[[ a == a ]] | builtin command worker </dev/null",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 0, NULL);
  expect_search_launch("[[ a == a ]] | command worker <<<params",
                       SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 0, NULL);
  expect_search_launch("(( 1 )) | command worker <<-'EOF'\n\tvalue\nEOF\n",
                       SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 0, NULL);
  expect_search_launch("[[ a == a ]] | command worker 8<input 7<&8- 0<&7-",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 8, NULL);
  expect_search_launch(
      "[[ a == a ]] | command -- worker 8<<<source 0<&8- 8<other",
      SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 8, "other");
  expect_search_launch("[[ a == a ]] | command worker 0>receipt",
                       SHELL_DEP_LAUNCH_STDIN_NO_READ, 0, NULL);
  expect_search_launch("[[ a == a ]] | command worker <<<ignored 0<&-",
                       SHELL_DEP_LAUNCH_STDIN_NO_READ, 0, NULL);
  expect_search_launch("[[ a == a ]] | command -p worker 9>trace",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 9, "trace");
  expect_search_launch("command -- worker 3<input | (( 1 ))",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 3, "input");
  expect_search_launch("[[ a == a ]] | command worker 8>trace 9>&8-",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 9, "trace");
  expect_search_launch("[[ a == a ]] | command worker 8<input 8<&-",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 8, NULL);
  expect_search_launch(
      "! [[ a == a ]] | command worker 8<input 0<&8- 8<<<later",
      SHELL_DEP_LAUNCH_STDIN_FILE, 8, NULL);
  expect_search_launch("[[ a == a ]] | command worker 8<<<earlier 8<input 0<&8",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 8, "input");
  expect_search_launch("{ [[ a == a ]] | command worker; }",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("if [[ a == a ]] | command worker; then inspect; fi",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("producer | command worker", SHELL_DEP_LAUNCH_STDIN_PIPE,
                       0, NULL);
  expect_search_launch("true | [[ a == a ]] | command worker",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("[[ a == a ]] <fixture | command worker",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("[[ a == a ]] | command worker \"$args\"", 0, 0, NULL);
  expect_search_launch("feed | builtin command -p worker",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("command -- feed | command -- worker",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("feed | command -- worker | sink",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("feed | relay | command -- worker",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("! feed |& command -p worker",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("! command -- worker |& sink",
                       SHELL_DEP_LAUNCH_STDIN_INHERITED, 0, NULL);
  expect_search_launch("feed | relay | command -- worker <params",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 0, NULL);
  expect_search_launch("feed <other | command worker </dev/null",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 0, NULL);
  expect_search_launch("feed | command worker <<<params",
                       SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 0, NULL);
  expect_search_launch("feed | command -- worker <<-'EOF'\n\tvalue\nEOF\n",
                       SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 0, NULL);
  expect_search_launch("feed | command worker 0>receipt",
                       SHELL_DEP_LAUNCH_STDIN_NO_READ, 0, NULL);
  expect_search_launch("feed | command -- worker <<<ignored 0<&-",
                       SHELL_DEP_LAUNCH_STDIN_NO_READ, 0, NULL);
  expect_search_launch("feed | command worker 9>trace",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 9, "trace");
  expect_search_launch("feed | command worker 8<input 8<&-",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 8, NULL);
  expect_search_launch("feed | command worker 8<input 0<&8- 8<<<later",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 8, NULL);
  expect_search_launch("feed | command worker 8<<<first 0<&8- 8<input",
                       SHELL_DEP_LAUNCH_STDIN_DOCUMENT, 8, "input");
  expect_search_launch("{ feed | command worker; }",
                       SHELL_DEP_LAUNCH_STDIN_PIPE, 0, NULL);
  expect_search_launch("if feed | command worker <params; then inspect; fi",
                       SHELL_DEP_LAUNCH_STDIN_FILE, 0, NULL);
  expect_search_launch("feed | command worker \"$args\"", 0, 0, NULL);
  expect_search_launch("feed | command worker <\"$input\"", 0, 0, NULL);
  expect_search_launch("feed | MODE=x command worker", 0, 0, NULL);
  expect_search_launch("time feed | command worker", 0, 0, NULL);
  expect_search_launch("feed | command worker & next", 0, 0, NULL);
}

static void searched_launch_does_not_certify_aggregate(void) {
  static shell_dep_graph_t dep;
  static const char *const source[] = {
      "feed | command -- worker",
      "feed | command worker 9<input",
      "command feed | command worker | sink",
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = true;
  for (size_t i = 0; i < sizeof source / sizeof *source; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(source[i], strlen(source[i]),
                                          "/project", &limits,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    const shell_dep_cmd_t *owner = searched_worker(&dep);
    CHECK(owner->status_search_return &&
          owner->status_pipeline == SHELL_DEP_PIPE_STATUS_UNSUPPORTED &&
          owner->launch_stdin_routes == SHELL_DEP_LAUNCH_STDIN_PIPE);
    shell_flow_graph_t graph;
    CHECK(!shell_flow_graph_build(&dep, &graph) && !graph.point_count);
  }
}

static void searched_pipeline_launch_cap(void) {
  static const char source[] = "[[ a == a ]] | command -- worker row 9<params";
  static shell_dep_graph_t dep;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_stdin = limits.capture_launch_fds = true;
  limits.max_tokens_per_cmd = 3;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_ETRUNC);
  CHECK(shell_dep_graph_validate(&dep).valid);
  const shell_dep_cmd_t *cmd = searched_worker(&dep);
  CHECK(cmd->status_pipeline == SHELL_DEP_PIPE_STATUS_UNSUPPORTED &&
        !cmd->launch_stdin_routes);
  for (unsigned i = 0; i < SHELL_DEP_LAUNCH_FD_COUNT; ++i)
    CHECK(cmd->launch_files[i] == SHELL_DEP_LAUNCH_FILE_UNKNOWN);
}

static void searched_launch_capture_boundary(void) {
  static const char source[] = "command -- worker row <params 8<input";
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  const shell_dep_cmd_t *cmd = searched_worker(&dep);
  CHECK(cmd->status_search_return && !cmd->launch_stdin_routes);
  CHECK(cmd->launch_files[8 - SHELL_DEP_LAUNCH_FD_FIRST] ==
        SHELL_DEP_LAUNCH_FILE_UNKNOWN);
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.max_tokens_per_cmd = 3;
  limits.capture_launch_stdin = limits.capture_launch_fds = true;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &dep) == SHELL_DEP_ETRUNC);
  CHECK(shell_dep_graph_validate(&dep).valid);
  cmd = searched_worker(&dep);
  CHECK(!cmd->status_search_return && !cmd->launch_stdin_routes);
  for (unsigned i = 0; i < SHELL_DEP_LAUNCH_FD_COUNT; ++i)
    CHECK(cmd->launch_files[i] == SHELL_DEP_LAUNCH_FILE_UNKNOWN);
}

static void unknown_return_controls(void) {
  /* No external argv spelling is promoted into a Bash builtin. Query
   * wrappers and genuine pipelines still lack an invocation recipe here. */
  static const struct {
    const char *source;
    bool supported;
  } cases[] = {
      {"MODE=set command true <<<data && later", false},
      {"time command true <<<data && later", false},
      {"command true <<<data & later", false},
      {"(builtin true <<<data) && later", true},
      {"builtin umask 077 8<<<data 0<&8 && later", true},
      {"command \"$name\" && later", false},
      {"command worker \"$argument\" && later", false},
      {"command worker a* && later", false},
      {"command printf literal && later", true},
      {"command printf \"$format\" && later", false},
      {"command worker <<<\"$input\" && later", false},
      {"command worker 10<<<data && later", false},
      {"MODE=set command worker && later", false},
      {"time command worker && later", false},
      {"command worker & later", false},
      {"(command worker) && later", true},
      {"command -V worker && later", false},
      {"command worker 8<<<first 8<input 0<&8 && later", true},
      {"MODE=set worker 8<<<first 8<input 0<&8", false},
      {"8<input worker 0<&8 8<<<last", false},
      {"./true && later", true},
      {"command ./false && later", true},
      {"command -v false && later", false},
      {"true | false && later", false},
      {"true 1>&2 || later", false},
      {"true >\"$DEST\" || later", false},
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    CHECK(shellsplit_test_dep_graph_parse(cases[t].source,
                                          strlen(cases[t].source), "/project",
                                          NULL, &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    bool supported = shell_flow_graph_build(&graph, &flow);
    if (supported != cases[t].supported)
      fprintf(stderr, "unexpected return coverage for %s\n", cases[t].source);
    CHECK(supported == cases[t].supported);
    if (!cases[t].supported) {
      CHECK(!flow.point_count);
      continue;
    }
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == 2);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
  }
}

static void fixed_builtin_list_oracle(void) {
  const char *const head[] = {"true", "false", "first"};
  const char *const middle[] = {"true", "false", "second"};
  const char *const connector[] = {";", "&&", "||"};
  static shell_dep_graph_t graph;
  for (unsigned a = 0; a < 3; ++a)
    for (unsigned b = 0; b < 3; ++b)
      for (unsigned x = 0; x < 3; ++x)
        for (unsigned y = 0; y < 3; ++y)
          for (unsigned flip = 0; flip < 4; ++flip) {
            char source[96];
            int len = snprintf(source, sizeof source, "%s%s %s %s%s %s last",
                               flip & 1u ? "! " : "", head[a], connector[x],
                               flip & 2u ? "! " : "", middle[b], connector[y]);
            CHECK(len > 0 && (size_t)len < sizeof source);
            CHECK(shellsplit_test_dep_graph_parse(source, (size_t)len,
                                                  "/project", NULL,
                                                  &graph) == SHELL_DEP_OK);
            shell_flow_graph_t flow;
            shell_flow_point_set_t reached;
            shell_flow_command_index_t phases;
            CHECK(shell_flow_graph_build(&graph, &flow));
            shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
            shell_flow_command_index_build(&flow, &reached, &phases);
            bool second = false, third = false, normal[2] = {false, false};
            for (unsigned input = 0; input < 4; ++input) {
              bool status =
                  (a == 0 || (a == 2 && (input & 1u))) ^ ((flip & 1u) != 0);
              if (!x || (x == 1) == status) {
                second = true;
                status =
                    (b == 0 || (b == 2 && (input & 2u))) ^ ((flip & 2u) != 0);
              }
              if (!y || (y == 1) == status) {
                third = true;
                normal[0] = normal[1] = true; /* last is an external command. */
              } else {
                normal[status] = true;
              }
            }
            CHECK(phases.invocation_count == 1u + second + third);
            CHECK(shell_flow_point_contains(
                      &reached, SHELL_FLOW_EXIT_SUCCESS_ID) == normal[1]);
            CHECK(shell_flow_point_contains(
                      &reached, SHELL_FLOW_EXIT_FAILURE_ID) == normal[0]);
          }
}

/* An admitted predicate enters its successor only after setup and truth. */
static void ordered_document_predicate_routes(void) {
  static const char *const scripts[] = {
      "[[ -n x ]] 8<<<one 0<&8- 9<<'EOF' 7<&9- && next\ntwo\nEOF\n",
      "(( 1 )) 8<<'EOF' 0<&8- 9<<<two 7<&9 && next\none\nEOF\n",
      "[[ -n x ]] 9>trace 2>&9 8<<<word 0<&8 && next",
      "(( 1 )) 9<trace 8<&9- <<<word && next",
      "[[ -n x ]] 9<>state 8<&9- 0<<<word 7>&8 && next",
      "[[ -n x ]] 8<<<data 0<&8 9<<<later && next",
      "[[ -n x ]] 8<<<data 0<&8 9<<'EOF' && next\nlate\nEOF\n",
      "[[ -n x ]] 8<<<one 0<&8- 8<<'EOF' 7<&8 && next\ntwo\nEOF\n",
      "(( 1 )) 8<<'EOF' 0<&8- 8<<<two 7<&8 && next\none\nEOF\n",
      "(( 1 )) 8<<'ONE' 0<&8- 8<<-'TWO' 7<&8 && next\none\nONE\n\tTWO\n",
      "[[ -n x ]] 8<<<one 0<&8- 8<<<two 7<&8- 8<<<three 6<&8 && next",
      "[[ -n x ]] 8>log 9>&8- 8<<<two 0<&8 && next",
      "(( 1 )) 8<>state 9<&8- 8<<<two 0<&8 2>&9 && next",
      "[[ -n x ]] 8<<<one 0<&8- 8<<<new && next",
      "[[ -n x ]] 8<input 0<&8- 8<<<two && next",
      "[[ -n x ]] 8<<<one 8<&- 8<<<two && next",
      "[[ -n x ]] 8<<<word 9<&8 0<&9 9<&- && next",
      "(( 1 )) 9<<<word 8<&9- 0<&8 && next",
      "[[ -n x ]] <<<word 0<&- && next",
      "[[ -n x ]] 8<<'EOF' 0<&8- && next\nbody\nEOF\n",
      "(( 1 )) 9<<-'EOF' 0<&9 && next\n\tEOF\n",
      "[[ -n x ]] 9<<<side 8<<'EOF' 0<&8 7<&9- && next\nliteral\nEOF\n",
      "(( 1 )) 8<<'EOF' 9<<<side 7<&8- 0<&9 && next\nliteral\nEOF\n",
      "[[ -n x ]] 9>trace 8<<<word 0<&8 2>&9 && next",
      "(( 1 )) 8<<<word 9<input 0<&9 9<&8- && next",
      "[[ -n x ]] 8<<<word 0<&8 9>trace 2>&9 && next",
      "(( 1 )) 8<<<word 0<&8 8<>path 9>&8 && next",
      "[[ -n x ]] <<<literal >receipt 2>&1 && next",
      "[[ -n x ]] <<<literal >receipt 2>&1- && next",
      "[[ -n x ]] <<<literal >receipt 1>&- && next",
      "[[ -n x ]] 8<<<first 9<<<second 0<&8 && next",
      "[[ -n x ]] <<<first 9<<<second 9<&- && next",
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t cfg;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &cfg));
    shell_flow_forward_index(&cfg, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&cfg, &reached, &phases);
    CHECK(phases.setup_count == 1 && phases.invocation_count == 1);
    const shell_flow_point_t *setup = &cfg.points[phases.setup[0]];
    shell_flow_point_set_t failed;
    shell_flow_forward_index(&cfg, setup->successor[1], &failed);
    CHECK(!shell_flow_point_contains(&failed, phases.invocation[0]));
    CHECK(shell_flow_point_contains(&failed, SHELL_FLOW_EXIT_FAILURE_ID));
    uint16_t complete =
        shell_flow_setup_completion_point(&cfg, phases.setup[0]);
    CHECK(complete == setup->successor[0] &&
          cfg.points[complete].kind == SHELL_FLOW_PREDICATE);
    CHECK(!shell_flow_point_contains(&failed, complete));
  }
}

static void single_literal_builtin_file_polarity(void) {
  static const struct {
    const char *source;
    int8_t polarity;
  } cases[] = {
      {"test -f artifact", 1},
      {"command -- [ ! -e artifact ] && deploy", -1},
      {"builtin test '(' ! ! -e artifact ')'", 1},
      {"! test ! -f artifact <receipt", -1},
      {"test draft -nt archive", SHELL_DEP_TEST_FILE_COMPARISON},
      {"command -- [ ! draft -ot archive ]", -SHELL_DEP_TEST_FILE_COMPARISON},
      {"builtin test draft -ef archive <receipt",
       SHELL_DEP_TEST_FILE_COMPARISON},
      {"test draft -nt archive -o -n fallback", 0},
      {"test draft -ef ''", 0},
      {"test -e ''", 0},
      {"test -e artifact -a -n yes", 1},
      {"test -e artifact -o -z no", 1},
      {"test -n no -a ! -e artifact", -1},
      {"test -e artifact -a -n ''", 0},
      {"test -e artifact -a -t 0", 0},
      {"test draft -nt archive -a -n yes", SHELL_DEP_TEST_FILE_COMPARISON},
      {"test -e artifact -o -n fallback", 0},
      {"test -e artifact -a -f artifact", SHELL_DEP_TEST_FILE_ALL_TRUE},
      {"test -e artifact -o -f artifact", -SHELL_DEP_TEST_FILE_ALL_FALSE},
      {"[[ yes ]] | [ -f marker -o -f artifact ]",
       -SHELL_DEP_TEST_FILE_ALL_FALSE},
      {"test \"$op\" artifact", 0},
      {"test -f artifact | [[ yes ]]", 1},
      {"[[ yes ]] | [ ! draft -nt archive ]", -SHELL_DEP_TEST_FILE_COMPARISON},
      {"test -f artifact | worker", 0},
      {"[[ -f artifact ]]", 0},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(cases[i].source,
                                          strlen(cases[i].source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    unsigned found = 0;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      shell_dep_node_t *node = &dep.nodes[owner];
      if (node->type != SHELL_NODE_CMD || !node->cmd.status_file_test_polarity)
        continue;
      ++found;
      CHECK(node->cmd.status_file_test_polarity == cases[i].polarity);
      CHECK(node->cmd.status_builtin_return == SHELL_DEP_RETURN_EITHER);
      node->cmd.status_file_test_polarity = -cases[i].polarity;
      CHECK(!shell_dep_graph_validate(&dep).valid);
      node->cmd.status_file_test_polarity = cases[i].polarity;
    }
    CHECK(found == !!cases[i].polarity);
  }
}

static void compound_unary_metadata_polarity(void) {
  static const struct {
    const char *source;
    int8_t polarity;
  } cases[] = {
      {"[[ -f artifact && -n yes ]]", 1},
      {"[[ -z no || -f artifact ]]", 1},
      {"[[ ! -f artifact && -n yes ]]", -1},
      {"[[ ! ( -f artifact && -n yes ) ]] <receipt", -1},
      {"! [[ -f artifact && -n yes ]]", 1},
      {"[[ -f artifact && ( -n yes || -e hidden ) ]]", 1},
      {"[[ -f artifact || -e alternate ]]", -SHELL_DEP_TEST_FILE_ALL_FALSE},
      {"[[ -f artifact && -f artifact ]]", SHELL_DEP_TEST_FILE_ALL_TRUE},
      {"[[ -f artifact && ( -e alternate || -n yes ) ]]", 0},
      {"[[ -f artifact && -t 0 ]]",
       SHELL_DEP_TEST_FILE_UNARY + SHELL_DEP_TEST_FILE_SUCCESS_ONLY},
      {"[[ -t 0 || -f artifact ]]",
       SHELL_DEP_TEST_FILE_UNARY + SHELL_DEP_TEST_FILE_FAILURE_ONLY},
      {"[[ -f artifact || -n yes ]]", 0},
      {"[[ -n yes || -f hidden ]]", 0},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(cases[i].source,
                                          strlen(cases[i].source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    unsigned conditions = 0;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      shell_dep_node_t *node = &dep.nodes[owner];
      if (node->type != SHELL_NODE_CMD ||
          node->cmd.kind != SHELL_COMMAND_CONDITIONAL)
        continue;
      ++conditions;
      CHECK(node->cmd.status_file_test_polarity == cases[i].polarity);
      if (cases[i].polarity) {
        node->cmd.status_file_test_polarity = -cases[i].polarity;
        CHECK(!shell_dep_graph_validate(&dep).valid);
        node->cmd.status_file_test_polarity = cases[i].polarity;
      }
    }
    CHECK(conditions == 1);
  }
}

static void signed_positional_predicate_routes(void) {
  static const struct {
    const char *source;
    uint8_t result;
  } cases[] = {
      {"[[ -v +0 ]]", SHELL_STATUS_SUCCESS},
      {"[[ -v ' -0 ' ]]", SHELL_STATUS_SUCCESS},
      {"[[ ! -v '-1' ]]", SHELL_STATUS_SUCCESS},
      {"! [[ -v -2 ]]", SHELL_STATUS_SUCCESS},
      {"[[ -v '-9223372036854775808' ]]", SHELL_STATUS_FAILURE},
      {"[[ -v ' +1 ' ]]", SHELL_STATUS_EITHER},
      {"[[ -v -2 || -v '+0' ]]", SHELL_STATUS_SUCCESS},
      {"[[ -v -2 ]] <input", SHELL_STATUS_FAILURE},
      {"[[ -v 2147483648 ]]", SHELL_STATUS_FAILURE},
      {"[[ ! -v 9223372036854775807 ]]", SHELL_STATUS_SUCCESS},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(cases[i].source,
                                          strlen(cases[i].source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t flow;
    CHECK(shell_flow_graph_build(&dep, &flow));
    unsigned predicates = 0;
    for (uint16_t at = 0; at < flow.point_count; ++at) {
      const shell_flow_point_t *point = &flow.points[at];
      if (point->kind != SHELL_FLOW_PREDICATE)
        continue;
      ++predicates;
      CHECK(point->returning_status == cases[i].result);
      CHECK(dep.nodes[point->owner].cmd.conditional_predicate ==
            (i == 6 ? SHELL_CONDITIONAL_PREDICATE_NONE
                    : SHELL_CONDITIONAL_POSITIONAL_SET));
    }
    CHECK(predicates == 1);
    for (uint16_t e = 0; e < dep.edge_count; ++e)
      CHECK(dep.edges[e].type != SHELL_EDGE_ENV);
  }
}

static void predicate_edge_result_masks(void) {
  static const struct {
    const char *source;
    uint8_t statuses[2];
    uint8_t count;
  } cases[] = {
      {"[[ -e path ]] && next",
       {SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE},
       2},
      {"! [[ -e path ]] && next",
       {SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE},
       2},
      {"[[ -e path ]]; next", {SHELL_STATUS_EITHER}, 1},
      {"[[ -n ready ]] <input && next", {SHELL_STATUS_SUCCESS}, 1},
      {"! [[ -n ready ]] <input && next", {SHELL_STATUS_FAILURE}, 1},
      {"(( 0 )) || next", {SHELL_STATUS_FAILURE}, 1},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    unsigned matched = 0;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if (point->kind != SHELL_FLOW_PREDICATE)
        continue;
      ++matched;
      CHECK(point->successor_count == cases[i].count);
      for (uint8_t e = 0; e < point->successor_count; ++e)
        CHECK(shell_flow_predicate_edge_status(point, e) ==
              cases[i].statuses[e]);
      if (point->successor_count == 2) {
        shell_flow_point_set_t on_success, on_failure;
        shell_flow_forward_index(&graph, point->successor[0], &on_success);
        shell_flow_forward_index(&graph, point->successor[1], &on_failure);
        unsigned invokes = 0;
        for (uint16_t q = 0; q < graph.point_count; ++q) {
          if (graph.points[q].kind != SHELL_FLOW_INVOKE)
            continue;
          CHECK(shell_flow_point_contains(&on_success, q));
          CHECK(!shell_flow_point_contains(&on_failure, q));
          ++invokes;
        }
        CHECK(invokes == 1);
      }
    }
    CHECK(matched == 1);
  }
}

static void indexed_file_predicate_paths_and_polarity(void) {
  static const struct {
    const char *source, *path;
    uint32_t role;
    uint8_t first_result;
  } cases[] = {
      {"[[ -f asset ]] && next", "/project/asset",
       SHELL_DEP_EDGE_FLAG_FILE_TEST_REGULAR, SHELL_STATUS_SUCCESS},
      {"[[ ! -e './artifact' ]] && next", "/project/artifact",
       SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS, SHELL_STATUS_FAILURE},
      {"! [[ -e artifact ]] && next", "/project/artifact",
       SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS, SHELL_STATUS_FAILURE},
      {"! [[ ! -e artifact ]] && next", "/project/artifact",
       SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS, SHELL_STATUS_SUCCESS},
      {"[[ -e artifact ]] <input && next", "/project/artifact",
       SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS, SHELL_STATUS_SUCCESS},
      {"[[ -e artifact ]]; next", "/project/artifact",
       SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS, SHELL_STATUS_EITHER},
      {"[[ -e '' ]] && next", NULL, 0, 0},
      {"false && [[ -e asset ]]", NULL, 0, 0},
      {"[[ -e a && -f b ]] && next", NULL, 0, 0},
      {"[[ -e asset ]] | [[ a == a ]]", NULL, 0, 0},
      {"test -e asset && next", NULL, 0, 0},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t flow;
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_file_predicate_index_t index;
    shell_flow_file_predicate_index_build(&dep, &flow, &reached, &index);
    unsigned matched = 0;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      if (index.point[owner] == SHELL_FLOW_NO_POINT) {
        CHECK(index.edge[owner] == UINT16_MAX);
        continue;
      }
      ++matched;
      CHECK(cases[i].path && index.edge[owner] < dep.edge_count);
      const shell_dep_edge_t *edge = &dep.edges[index.edge[owner]];
      CHECK(edge->from == owner && edge->type == SHELL_EDGE_FILE_TEST &&
            (edge->flags & cases[i].role));
      char path[64];
      shell_dep_file_identity_t identity;
      CHECK(shell_dep_doc_file_identity_write(&dep, &dep.nodes[edge->to].doc,
                                              path, sizeof path, &identity));
      CHECK(!strcmp(path, cases[i].path));
      const shell_flow_point_t *point = &flow.points[index.point[owner]];
      CHECK(point->owner == owner);
      CHECK(shell_flow_file_predicate_edge_status(&dep.nodes[owner].cmd, point,
                                                  0) == cases[i].first_result);
      if (point->successor_count == 2)
        CHECK(shell_flow_file_predicate_edge_status(
                  &dep.nodes[owner].cmd, point, 1) != cases[i].first_result);
    }
    CHECK(matched == (cases[i].path ? 1u : 0u));
  }
}

static void predicate_success_edge_cuts(void) {
  static const struct {
    const char *source;
    bool bypass, builtin;
  } scripts[] = {
      {"[[ -f artifact ]] <input && deploy", false, false},
      {"[[ ! -f artifact ]] || deploy", false, false},
      {"! [[ -e artifact ]] || deploy", false, false},
      {"[[ -e artifact ]] || deploy", true, false},
      {"[[ -e artifact ]]; deploy", true, false},
      {"[[ -n yes && -f artifact ]] <input && deploy", false, false},
      {"[[ -z no || -f artifact ]] || deploy", true, false},
      {"[[ ! ( -f artifact && -n yes ) ]] || deploy", false, false},
      {"! [[ ! ( -f artifact && -n yes ) ]] && deploy", false, false},
      {"[[ -t 0 && -f artifact ]] && deploy", false, false},
      {"[[ -t 0 && -f artifact ]] || deploy", true, false},
      {"[[ -f artifact || -t 0 ]] && deploy", true, false},
      {"[[ ! -f artifact || -t 0 ]] || deploy", false, false},
      {"[[ -t 0 || ! -f artifact ]] || deploy", false, false},
      {"! [[ -t 0 && -f artifact ]] || deploy", false, false},
      {"test -f artifact <input && deploy", false, true},
      {"test ! -f artifact || deploy", false, true},
      {"! test -f artifact && deploy", true, true},
      {"! builtin [ ! -f artifact ] && deploy", false, true},
      {"command -- test -e artifact; deploy", true, true},
      {"test -e artifact <input || deploy", true, true},
      {"[[ yes ]] | test -f artifact && deploy", false, true},
      {"[[ yes ]] | test -f artifact <input || deploy", true, true},
      {"test -f artifact | [[ yes ]] && deploy", true, true},
      {"! [[ yes ]] | test ! -f artifact && deploy", false, true},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof scripts / sizeof *scripts; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[i].source,
                                          strlen(scripts[i].source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t flow;
    CHECK(shell_flow_graph_build(&dep, &flow));
    CHECK(flow.point_count <= SHELL_FLOW_MAX_POINTS);
    shell_flow_point_set_t reached, roots = {0};
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_point_insert(&roots, SHELL_FLOW_ENTRY_ID);
    shell_flow_file_predicate_index_t predicate;
    shell_flow_file_test_index_build(&dep, &flow, &reached, &predicate);
    shell_flow_edge_cuts_t cuts = {0};
    uint16_t test = SHELL_FLOW_NO_POINT, launch = SHELL_FLOW_NO_POINT;
    for (uint16_t at = 0; at < flow.point_count; ++at) {
      const shell_flow_point_t *point = &flow.points[at];
      if (!shell_flow_point_contains(&reached, at))
        continue;
      if (point->kind == SHELL_FLOW_INVOKE &&
          predicate.point[point->owner] != at)
        launch = at;
      if (point->kind != SHELL_FLOW_PREDICATE &&
          point->kind != SHELL_FLOW_INVOKE)
        continue;
      if (predicate.point[point->owner] != at)
        continue;
      CHECK((point->kind == SHELL_FLOW_INVOKE) == scripts[i].builtin);
      CHECK(dep.edges[predicate.edge[point->owner]].type ==
            SHELL_EDGE_FILE_TEST);
      test = at;
      CHECK(point->successor_count <= 2u);
      if (point->successor_count &&
          shell_flow_file_test_edge_status(&dep.nodes[point->owner].cmd, &flow,
                                           at, 0) == SHELL_STATUS_SUCCESS)
        shell_flow_point_insert(&cuts.edge[0], at);
      if (point->successor_count == 2u &&
          shell_flow_file_test_edge_status(&dep.nodes[point->owner].cmd, &flow,
                                           at, 1) == SHELL_STATUS_SUCCESS)
        shell_flow_point_insert(&cuts.edge[1], at);
    }
    CHECK(test != SHELL_FLOW_NO_POINT && launch != SHELL_FLOW_NO_POINT);
    shell_flow_point_set_t unproved;
    shell_flow_forward_edge_cut_index(&flow, &roots, &cuts, &unproved);
    CHECK(shell_flow_point_contains(&unproved, test));
    CHECK(shell_flow_point_contains(&unproved, launch) == scripts[i].bypass);
    /* Explicit roots survive even when their incoming edges are cut. */
    shell_flow_point_insert(&roots, launch);
    shell_flow_forward_edge_cut_index(&flow, &roots, &cuts, &unproved);
    CHECK(shell_flow_point_contains(&unproved, launch));
  }
}

static void indexed_file_comparison_order_and_polarity(void) {
  static const struct {
    const char *source;
    uint8_t predicate, first_result;
    bool builtin;
  } cases[] = {
      {"[[ draft -nt archive ]] && next", SHELL_FILE_COMPARE_NEWER,
       SHELL_STATUS_SUCCESS, false},
      {"[[ ! draft -ot archive ]] && next", SHELL_FILE_COMPARE_OLDER,
       SHELL_STATUS_FAILURE, false},
      {"! [[ draft -ef archive ]] <guard && next", SHELL_FILE_COMPARE_SAME,
       SHELL_STATUS_FAILURE, false},
      {"[[ draft -nt archive ]]; next", SHELL_FILE_COMPARE_NEWER,
       SHELL_STATUS_EITHER, false},
      {"[[ draft -ef '' ]] && next", 0, 0, false},
      {"[[ -e draft ]] && next", 0, 0, false},
      {"[[ draft -nt archive || -f draft ]] && next", 0, 0, false},
      {"[[ -n yes && draft -nt archive ]] && next", SHELL_FILE_COMPARE_NEWER,
       SHELL_STATUS_SUCCESS, false},
      {"[[ ! ( draft -ot archive || -z no ) ]] && next",
       SHELL_FILE_COMPARE_OLDER, SHELL_STATUS_FAILURE, false},
      {"! [[ -z no || draft -ef archive ]] <guard && next",
       SHELL_FILE_COMPARE_SAME, SHELL_STATUS_FAILURE, false},
      {"[[ -n yes && draft -nt '' ]] && next", 0, 0, false},
      {"[[ draft -ef archive && draft -nt archive ]] && next", 0, 0, false},
      {"test draft -nt archive && next", SHELL_FILE_COMPARE_NEWER,
       SHELL_STATUS_SUCCESS, true},
      {"command -- [ ! draft -ot archive ] || next", SHELL_FILE_COMPARE_OLDER,
       SHELL_STATUS_FAILURE, true},
      {"! builtin test draft -ef archive <guard && next",
       SHELL_FILE_COMPARE_SAME, SHELL_STATUS_SUCCESS, true},
      {"test draft -ef '' && next", 0, 0, false},
      {"test draft -nt archive -a -n yes && next", SHELL_FILE_COMPARE_NEWER,
       SHELL_STATUS_SUCCESS, true},
      {"test draft -nt archive | [[ yes ]]", SHELL_FILE_COMPARE_NEWER,
       SHELL_STATUS_SUCCESS, true},
      {"! [[ yes ]] | [ ! draft -ot archive ] <guard", SHELL_FILE_COMPARE_OLDER,
       SHELL_STATUS_FAILURE, true},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    CHECK(shellsplit_test_dep_graph_parse(cases[i].source,
                                          strlen(cases[i].source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_file_predicate_index_t index;
    shell_flow_file_comparison_operands_t operands;
    shell_flow_file_test_comparison_index_build(&dep, &flow, &reached, &index,
                                                &operands);
    shell_flow_file_predicate_index_t conditional;
    shell_flow_file_comparison_operands_t conditional_operands;
    shell_flow_file_comparison_index_build(&dep, &flow, &reached, &conditional,
                                           &conditional_operands);
    CHECK(!memcmp(&operands, &conditional_operands, sizeof operands));
    unsigned matched = 0;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      if (cases[i].builtin)
        CHECK(conditional.point[owner] == SHELL_FLOW_NO_POINT);
      else if (dep.nodes[owner].type == SHELL_NODE_CMD &&
               dep.nodes[owner].cmd.conditional_operand_count == 2)
        CHECK(conditional.point[owner] == index.point[owner]);
      if (index.point[owner] == SHELL_FLOW_NO_POINT)
        continue;
      ++matched;
      CHECK(index.edge[owner] < dep.edge_count);
      const shell_dep_edge_t *comparison = &dep.edges[index.edge[owner]];
      CHECK(comparison->from == owner &&
            comparison->type == SHELL_EDGE_FILE_COMPARE);
      CHECK(dep.nodes[comparison->to].file_comparison.predicates ==
            cases[i].predicate);
      unsigned sides = 0;
      for (uint16_t e = 0; e < dep.edge_count; ++e) {
        const shell_dep_edge_t *edge = &dep.edges[e];
        if (edge->from != comparison->to)
          continue;
        CHECK(edge->type == SHELL_EDGE_FILE_LEFT ||
              edge->type == SHELL_EDGE_FILE_RIGHT);
        const bool right = edge->type == SHELL_EDGE_FILE_RIGHT;
        CHECK(operands.doc[right][comparison->to] == edge->to);
        char path[64];
        shell_dep_file_identity_t identity;
        CHECK(shell_dep_doc_file_identity_write(&dep, &dep.nodes[edge->to].doc,
                                                path, sizeof path, &identity));
        CHECK(!strcmp(path, right ? "/project/archive" : "/project/draft"));
        sides |= 1u << right;
      }
      CHECK(sides == 3);
      CHECK((flow.points[index.point[owner]].kind == SHELL_FLOW_INVOKE) ==
            cases[i].builtin);
      CHECK(shell_flow_file_test_edge_status(&dep.nodes[owner].cmd, &flow,
                                             index.point[owner],
                                             0) == cases[i].first_result);
    }
    CHECK(matched == !!cases[i].predicate);
  }
}

static void combined_metadata_index_census(void) {
  const char source[] = "[[ -f artifact ]] || true; "
                        "test draft -nt archive || true; "
                        "[[ -t 0 && -e credential ]] || true; "
                        "test -f not_standalone | [[ yes ]] || true; "
                        "[[ ! ( source -ot staging && -n yes ) ]] || true";
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  CHECK(shell_flow_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_file_predicate_index_t mixed, unary, binary;
  shell_flow_file_comparison_operands_t operands, binary_operands;
  shell_flow_file_metadata_index_build(&dep, &flow, &reached, &mixed,
                                       &operands);
  shell_flow_file_test_index_build(&dep, &flow, &reached, &unary);
  shell_flow_file_test_comparison_index_build(&dep, &flow, &reached, &binary,
                                              &binary_operands);
  CHECK(!memcmp(&operands, &binary_operands, sizeof operands));
  unsigned count = 0, expected = 4;
  for (uint32_t i = 0; i < dep.node_count; ++i) {
    bool is_test = unary.point[i] != SHELL_FLOW_NO_POINT;
    bool is_compare = binary.point[i] != SHELL_FLOW_NO_POINT;
    if (dep.nodes[i].type == SHELL_NODE_CMD &&
        dep.nodes[i].cmd.status_pipeline != SHELL_DEP_PIPE_STATUS_NONE &&
        dep.nodes[i].cmd.status_file_test_polarity)
      ++expected;
    CHECK(!(is_test && is_compare));
    CHECK(mixed.point[i] == (is_test ? unary.point[i] : binary.point[i]));
    CHECK(mixed.edge[i] == (is_test ? unary.edge[i] : binary.edge[i]));
    if (mixed.edge[i] == UINT16_MAX)
      continue;
    CHECK(dep.edges[mixed.edge[i]].type ==
          (is_test ? SHELL_EDGE_FILE_TEST : SHELL_EDGE_FILE_COMPARE));
    const shell_dep_edge_t *edge = &dep.edges[mixed.edge[i]];
    uint16_t at = mixed.point[i];
    if (at != SHELL_FLOW_NO_POINT)
      for (uint8_t mask = 0; mask <= SHELL_STATUS_EITHER; ++mask) {
        shell_flow_edge_cuts_t cuts = {0};
        shell_flow_file_observation_cuts(&dep.nodes[i].cmd, edge, &flow, at,
                                         mask, &cuts);
        for (uint8_t lane = 0; lane < 2u; ++lane) {
          uint8_t result = lane < flow.points[at].successor_count
                               ? shell_flow_file_observation_edge_status(
                                     &dep.nodes[i].cmd, edge, &flow, at, lane)
                               : 0u;
          CHECK(shell_flow_point_contains(&cuts.edge[lane], at) ==
                (bool)(result && !(result & ~mask)));
        }
      }
    ++count;
  }
  CHECK(count == expected);
}

static void demanded_metadata_body_results(void) {
  static const struct {
    const char *source;
    uint8_t when_true, when_false;
  } cases[] = {
      {"[[ -f artifact ]] && next", SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE},
      {"! [[ ! -f artifact ]] && next", SHELL_STATUS_FAILURE,
       SHELL_STATUS_SUCCESS},
      {"[[ -t 0 && -f artifact ]] && next", SHELL_STATUS_SUCCESS, 0},
      {"[[ -t 0 || -f artifact ]] && next", 0, SHELL_STATUS_FAILURE},
      {"! [[ -t 0 || ! -f artifact ]] && next", SHELL_STATUS_FAILURE, 0},
      {"[[ -t 0 || draft -ot archive ]] || next", 0, SHELL_STATUS_FAILURE},
      {"[[ ! ( -t 0 && draft -nt archive ) ]] <guard || next",
       SHELL_STATUS_FAILURE, 0},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_file_predicate_index_t index;
    shell_flow_file_comparison_operands_t operands;
    CHECK(shell_flow_graph_build(&dep, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_file_metadata_index_build(&dep, &flow, &reached, &index,
                                         &operands);
    unsigned found = 0;
    for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
      if (index.point[owner] == SHELL_FLOW_NO_POINT)
        continue;
      const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
      CHECK(shell_flow_file_metadata_body_results(cmd, SHELL_STATUS_SUCCESS) ==
            cases[i].when_true);
      CHECK(shell_flow_file_metadata_body_results(cmd, SHELL_STATUS_FAILURE) ==
            cases[i].when_false);
      CHECK(shell_flow_file_metadata_body_results(cmd, SHELL_STATUS_EITHER) ==
            (cases[i].when_true | cases[i].when_false));
      ++found;
    }
    CHECK(found == 1);
  }
}

static void passive_tail_metadata_census(void) {
  const char source[] = "first | [[ -f artifact ]] || true; "
                        "[[ -e upstream ]] | second || true; "
                        "third | [[ -t 0 && draft -nt archive ]] || true; "
                        "[[ -e standalone ]] || true; "
                        "fourth | [[ -f a || -f b ]] || true";
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  CHECK(shell_flow_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_pipeline_status_index_t index;
  shell_flow_pipeline_status_index_build(&dep, &flow, &reached, &index);
  uint16_t edges[SHELL_DEP_MAX_NODES];
  shell_flow_file_comparison_operands_t operands;
  shell_flow_file_predicate_index_t standalone;
  shell_flow_file_metadata_index_build(&dep, &flow, &reached, &standalone,
                                       &operands);
  shell_flow_pipeline_file_metadata_index_build(&dep, &index, edges, &operands);
  shell_flow_metadata_group_index_t groups;
  shell_flow_metadata_group_index_build(&dep, &standalone, &index, &operands,
                                        &groups);
  CHECK(groups.unary_count == 2 && !groups.comparison_count);
  for (uint16_t i = 0; i < groups.unary_count; ++i) {
    const shell_dep_edge_t *edge = &dep.edges[groups.edge[i]];
    CHECK(edge->type == SHELL_EDGE_FILE_TEST);
    CHECK(!shell_flow_pipeline_file_metadata_group_body_results(
        &dep, &index, (uint8_t)edge->from, SHELL_STATUS_SUCCESS));
    CHECK(shell_flow_pipeline_file_metadata_group_body_results(
              &dep, &index, (uint8_t)edge->from, SHELL_STATUS_FAILURE) ==
          SHELL_STATUS_FAILURE);
  }
  unsigned count = 0;
  for (uint32_t owner = 0; owner < dep.node_count; ++owner) {
    if (edges[owner] == UINT16_MAX)
      continue;
    const shell_dep_edge_t *edge = &dep.edges[edges[owner]];
    const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
    CHECK(edge->from == owner);
    CHECK(index.head[owner] != SHELL_FLOW_NO_OWNER);
    if (++count == 1) {
      CHECK(edge->type == SHELL_EDGE_FILE_TEST);
      CHECK(shell_flow_file_metadata_body_results(cmd, SHELL_STATUS_EITHER) ==
            SHELL_STATUS_EITHER);
    } else {
      CHECK(edge->type == SHELL_EDGE_FILE_COMPARE);
      CHECK(operands.doc[0][edge->to] != SHELL_FLOW_NO_OWNER);
      CHECK(operands.doc[1][edge->to] != SHELL_FLOW_NO_OWNER);
      CHECK(shell_flow_file_metadata_body_results(cmd, SHELL_STATUS_EITHER) ==
            SHELL_STATUS_SUCCESS);
    }
  }
  CHECK(count == 2);
  shell_flow_point_set_t no_completion = {0};
  shell_flow_pipeline_status_index_build(&dep, &flow, &no_completion, &index);
  shell_flow_pipeline_file_metadata_index_build(&dep, &index, edges, &operands);
  for (uint32_t owner = 0; owner < dep.node_count; ++owner)
    CHECK(edges[owner] == UINT16_MAX);
}

static void predicate_file_setup_points(void) {
  static const struct {
    const char *source;
    bool predicate_success;
  } cases[] = {
      {"[[ -n ready ]] 3>receipt", true},
      {"(( 0 )) 8<input", false},
      {"[[ -n ready ]] 9<>state", true},
      {"(( 0 )) 9>>trace", false},
      {"[[ -n ready ]] 9<input 0<&9", true},
      {"(( 0 )) 9<input 3<& 9", false},
      {"[[ -n ready ]] 9<>state 8<&9 7>&8", true},
      {"(( 0 )) 9<>state 8>&9 7<&8", false},
      {"[[ -n ready ]] 9<input 8<&9 9<&-", true},
      {"(( 0 )) 9>trace 8>&9 9>&-", false},
      {"[[ -n ready ]] 9<input 8<&9- 0<&8-", true},
      {"(( 0 )) 9>>trace 8>& 9- 2>&8-", false},
      {"[[ -n ready ]] 9<input 9<&- 9>receipt 8>&9", true},
      {"(( 0 )) 9>trace 9>&- 9<input 0<&9", false},
      {"[[ -n ready ]] <<<\"one two\"", true},
      {"(( 0 )) 8<<<literal", false},
      {"[[ -n ready ]] <<'EOF'\n$raw\nEOF\n", true},
      {"(( 0 )) 9<<-'EOF'\n\tliteral\n\tEOF\n", false},
      {"[[ -n ready ]] <<<literal >receipt", true},
      {"(( 0 )) >receipt <<<literal", false},
      {"[[ -n ready ]] &>receipt <<<literal", true},
      {"(( 0 )) 8<<<literal 9>>log 7<>config", false},
      {"[[ -n ready ]] <<'EOF' >receipt\ntext\nEOF\n", true},
      {"(( 0 )) 9>>trace 8<<-'EOF'\n\t$literal\n\tEOF\n", false},
      {"[[ -n ready ]] <<<one 8<<<two", true},
      {"(( 0 )) 8<<<one 9<<<two >receipt", false},
      {"[[ -n ready ]] <<'ONE' 9<<'TWO'\nfirst\nONE\nsecond\nTWO\n", true},
      {"(( 0 )) 8<<'ONE' 9<<-'TWO'\nONE\n\tsecond\n\tTWO\n", false},
      {"[[ -n ready ]] 9<<<side <<'EOF'\nbody\nEOF\n", true},
      {"(( 0 )) <<'EOF' 9<<<side\nbody\nEOF\n", false},
      {"[[ -n ready ]] >receipt", true},
      {"[[ -z ready ]] <config", false},
      {"(( 1 )) 2>>trace", true},
      {"(( 0 )) <config >receipt", false},
      {"[[ -n ready ]] &>receipt", true},
      {"(( 0 )) &>>trace", false},
      {"[[ -n ready ]] <>receipt", true},
      {"(( 0 )) 2<>trace", false},
      {"[[ -n ready ]] 2<fixture", true},
      {"(( 0 )) 0>receipt", false},
      {"[[ -n ready ]] >receipt 2>&1", true},
      {"(( 0 )) 2<config 0<&2", false},
      {"(( 1 )) >receipt 1>&-", true},
      {"[[ -z ready ]] 2<config 2<&-", false},
      {"[[ -n ready ]] 2<config 0<&2-", true},
      {"(( 0 )) >>trace 2>&1-", false},
      {"[[ -n x ]] <<<first <<<second", true},
      {"[[ -n x ]] <<<first 0>receipt", true},
      {"[[ -n x ]] 1<<<literal &>receipt", true},
      {"[[ -n x ]] 2<<<literal &>>receipt", true},
      {"[[ -n x ]] 8<<<literal 8<>config", true},
      {"[[ -n x ]] 8<<<first 8<<<second", true},
      {"[[ -n x ]] 9<<<first 9<<'EOF'\nsecond\nEOF\n", true},
      {"[[ -n x ]] 8<<<first <<<second 8<>path", true},
      {"[[ -n x ]] 8<<<data 0<&8 8<<<replacement", true},
      {"[[ -n x ]] 8<<<word 8<input 0<&8", true},
      {"[[ -n x ]] 8<<<one 0<&8 8<<<two", true},
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(flow.point_count == 5 && phases.setup_count == 1);
    CHECK(phases.invocation_count == 0 && phases.success_count == 0);
    uint16_t at = phases.setup[0];
    const shell_flow_point_t *setup = &flow.points[at];
    CHECK(setup->successor_count == 2);
    CHECK(setup->successor[0] == at + 1u &&
          setup->successor[1] == SHELL_FLOW_EXIT_FAILURE_ID);
    CHECK(flow.points[at + 1u].kind == SHELL_FLOW_PREDICATE);
    CHECK(flow.points[at + 1u].owner == setup->owner);
    CHECK(graph.nodes[setup->owner].cmd.status_file_redirections);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
          cases[t].predicate_success);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  }
}

static void negated_predicate_file_setup(void) {
  const char *const scripts[] = {"! [[ -z ready ]] 8<<<first 8<input 0<&8",
                                 "! (( 0 )) 8<input 8<<<last 0<&8",
                                 "! [[ -z ready ]] 8<<<old 0<&8- 8<<<new",
                                 "! [[ -z ready ]] 8<<<data 0<&8- 9<<<late",
                                 "! [[ -z ready ]] <config",
                                 "! (( 0 )) >receipt",
                                 "! ! [[ -n ready ]] 2>>trace",
                                 "! [[ -z ready ]] >receipt 2>&1",
                                 "! (( 0 )) 2<config 0<&2-",
                                 "! [[ -z ready ]] 8<<<word 0<&8",
                                 "! (( 0 )) 8<<<word 0<&8-"};
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    uint16_t at = flow.points[SHELL_FLOW_ENTRY_ID].successor[0];
    CHECK(flow.points[at].kind == SHELL_FLOW_FILE_SETUP);
    CHECK(flow.points[at].successor[1] == SHELL_FLOW_EXIT_FAILURE_ID);
    const shell_flow_point_t *test = &flow.points[flow.points[at].successor[0]];
    CHECK(test->kind == SHELL_FLOW_PREDICATE && test->successor_count == 1);
    CHECK(test->returning_status == SHELL_STATUS_SUCCESS);
    CHECK(!flow.points[at].returning_status);
    CHECK(test->successor[0] == SHELL_FLOW_EXIT_SUCCESS_ID);
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  }
}

static void compound_predicate_outcomes(void) {
  static const struct {
    const char *source;
    bool invokes;
  } cases[] = {
      {"[[ (-n x && -z x) || -z y ]] && next", false},
      {"[[ -n x && (-z x || -n y) ]] && next", true},
      {"[[( -n x && -z x )]] || next", true},
      {"[[ ! (-z x || -z y) ]] || next", false},
      {"! [[ -z x || -z y ]] && next", true},
      {"[[ -z x && -n y ]] <config && next", false},
      {"! [[ -z x && -n y ]] <config && next", true},
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == (unsigned)cases[t].invokes);
  }
}

static void expect_compound_runtime_routes(const char *source,
                                           unsigned invocations,
                                           unsigned setups, unsigned files,
                                           unsigned comparisons) {
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  unsigned covered = 0, observed_files = 0, observed_compares = 0;
  for (uint32_t i = 0; i < graph.node_count; i++) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type == SHELL_NODE_CMD &&
        node->cmd.kind == SHELL_COMMAND_CONDITIONAL &&
        node->cmd.conditional_status_covered) {
      CHECK(node->cmd.conditional_truth == SHELL_CONDITIONAL_UNKNOWN);
      ++covered;
    }
  }
  for (uint32_t i = 0; i < graph.edge_count; i++) {
    observed_files += graph.edges[i].type == SHELL_EDGE_FILE_TEST;
    observed_compares += graph.edges[i].type == SHELL_EDGE_FILE_COMPARE;
  }
  CHECK(covered > 0 && observed_files == files &&
        observed_compares == comparisons);
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  CHECK(shell_flow_graph_build(&graph, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.invocation_count == invocations && phases.setup_count == setups);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
}

static void compound_runtime_outcomes(void) {
  expect_compound_runtime_routes("[[ a -nt b || -f receipt ]]", 0, 0, 1, 1);
  expect_compound_runtime_routes("[[ -t 0 && -n ready ]]", 0, 0, 0, 0);
  expect_compound_runtime_routes("[[ a < B || -e receipt ]]", 0, 0, 1, 0);
  expect_compound_runtime_routes("[[ -v 1 && -e receipt ]]", 0, 0, 1, 0);
  expect_compound_runtime_routes("[[ -o nounset || -e receipt ]]", 0, 0, 1, 0);
  expect_compound_runtime_routes("[[ ! (-e receipt && -e artifact) ]]", 0, 0, 2,
                                 0);
  expect_compound_runtime_routes("! [[ -e receipt || -f artifact ]] <fixture",
                                 0, 1, 2, 0);
  expect_compound_runtime_routes("[[ -e receipt && -f artifact ]] && next", 1,
                                 0, 2, 0);
  expect_compound_runtime_routes("[[ -e receipt || -f artifact ]] || next", 1,
                                 0, 2, 0);
  expect_compound_runtime_routes(
      "if [[ -e receipt && -f artifact ]]; then yes; else no; fi", 2, 0, 2, 0);
  expect_compound_runtime_routes(
      "{ [[ -e receipt && -f artifact ]] ; } && next", 1, 0, 2, 0);
  expect_compound_runtime_routes("[[ (-n yes || -e \"$path\") && -e receipt ]]",
                                 0, 0, 1, 0);
  expect_compound_runtime_routes("[[ -f receipt && 2 -gt 1 ]]", 0, 0, 1, 0);
  expect_compound_runtime_routes("[[ -R setting && -e receipt ]]", 0, 0, 1, 0);
  expect_compound_runtime_routes("[[ ! (-R setting || -e receipt) ]]", 0, 0, 1,
                                 0);
  expect_compound_runtime_routes(
      "[[ -d workspace ]] | [[ -R setting && -f receipt ]]", 0, 0, 2, 0);
  expect_compound_runtime_routes(
      "[[ -d workspace ]] | [[ -e receipt && -f artifact ]]", 0, 0, 3, 0);
  expect_compound_runtime_routes(
      "[[ -e input || -e backup ]] | [[ -e receipt && -f artifact ]]", 0, 0, 4,
      0);
  expect_compound_runtime_routes(
      "! [[ -d workspace ]] | [[ -e receipt && -f artifact ]]", 0, 0, 3, 0);
  expect_compound_runtime_routes("[[ -e receipt && -f artifact ]]", 0, 0, 2, 0);
}

static void expect_uncovered_compound(const char *source) {
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  uint32_t owner = 0;
  while (owner < graph.node_count && graph.nodes[owner].type != SHELL_NODE_CMD)
    ++owner;
  CHECK(owner < graph.node_count);
  shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
  CHECK(cmd->kind == SHELL_COMMAND_CONDITIONAL &&
        !cmd->conditional_status_covered);
  shell_flow_graph_t flow;
  CHECK(!shell_flow_graph_build(&graph, &flow));
  /* The public graph validator must reject inconsistent positive coverage. */
  cmd->conditional_status_covered = true;
  CHECK(!shell_dep_graph_validate(&graph).valid);
}

static void compound_runtime_coverage_limits(void) {
  expect_uncovered_compound("[[ -v setting && -e receipt ]]");
  expect_uncovered_compound("[[ -e receipt && 1/0 -eq 1 ]]");
  expect_uncovered_compound("[[ -e \"$path\" && -e receipt ]]");
}

static void exact_umask_pipeline_return(void) {
  literal_builtin_route("umask",
                        "[[ yes == yes ]] | command umask -p 077 || proceed",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("umask", "[[ a == a ]] | builtin umask 077 <<<data",
                        SHELL_DEP_RETURN_SUCCESS, 1, 1, true, true);
}

static void read_only_umask_routes(void) {
  literal_builtin_route("umask", "( umask )", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("umask", "( umask -S )", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("umask", "( umask -p )", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("umask", "( umask '-S' \"-p\" )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("umask", "( umask -pS )", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("umask", "( umask -- )", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("umask", "( umask -SSp -- )", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("umask", "( builtin umask -p )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("umask", "( command -- umask -S )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("umask", "( command builtin umask -p )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("umask", "( umask -S <fixture )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("umask", "( umask -p >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("umask", "( umask -p >report -S )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("umask", "( ! umask -S )", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("umask", "( ( umask -p ) )", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("umask", "[[ x == x ]] | umask -S",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("umask", "umask -S | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("umask", "umask -p | [[ x != x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
  literal_builtin_route("umask", "! umask -p | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, false, true);
}

static void preserving_wait_routes(void) {
  literal_builtin_route("wait", "( builtin wait -fn -- '%1' )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("wait", "command -- wait -- 21 >receipt",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("wait", "wait /not-a-child && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("wait", "wait -n -- ''", SHELL_DEP_RETURN_FAILURE, 1, 0,
                        false, true);
  literal_builtin_route("wait", "wait -- \"$child\"", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("wait", "wait -nzp target && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("wait", "builtin wait --pack && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("wait", "wait -p && next", SHELL_DEP_RETURN_FAILURE, 1,
                        0, false, true);
  literal_builtin_route("wait", "! command wait -np >report",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, true, false);
  literal_builtin_route("wait", "wait -n -p bad/name -- \"$!\" && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("wait", "command wait -p '' && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("wait", "wait -np winner -- '' && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("wait", "wait -n -p winner -- '' '' <input",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, false, true);
  literal_builtin_route("wait", "wait -fn -p winner -- \"$!\" <input",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("wait", "wait -fn -p winner -- \"$a\" \"$b\" <input",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  static shell_dep_graph_t graph;
  const char mutating[] = "wait -n -p destination";
  CHECK(shellsplit_test_dep_graph_parse(mutating, sizeof(mutating) - 1u,
                                        "/project", NULL,
                                        &graph) == SHELL_DEP_EPARSE);
}

static void read_only_job_and_history_routes(void) {
  literal_builtin_route("jobs", "( builtin jobs -lp >report )",
                        SHELL_DEP_RETURN_SUCCESS, 1, 1, true, true);
  literal_builtin_route("jobs", "( command -- jobs -rs )",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("jobs", "( jobs -- )", SHELL_DEP_RETURN_SUCCESS, 1, 0,
                        true, false);
  literal_builtin_route("jobs", "! jobs -p && fallback",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, false, true);
  literal_builtin_route("jobs", "[[ x == x ]] | jobs -rl",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("jobs", "( jobs -p '%%' || fallback )",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("jobs",
                        "( builtin jobs '-l' -- '%2' '%prefix' >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("jobs", "jobs -p '%1' | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  unproved_builtin_report("jobs -p \"$job\"");
  unproved_builtin_report("jobs -x printf '%1'");
  literal_builtin_route("history", "( history )", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("history", "( command -- history -- 3 >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("history", "( ! history 3 )", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  literal_builtin_route("history", "( builtin history -- '-0025' >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("history", "history '+100' | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  unproved_builtin_report("history -25");
  unproved_builtin_report("history -- 999999999999999999");
}

static void read_only_directory_terminator_routes(void) {
  literal_builtin_route("dirs", "( builtin dirs -l -- -c >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("dirs", "dirs -- +2 | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  unproved_builtin_report("dirs -- \"$index\"");
}

static void expect_declaration_environment_role(const char *source,
                                                uint16_t role) {
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  uint32_t commands = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    if (graph.nodes[i].type != SHELL_NODE_CMD)
      continue;
    ++commands;
    CHECK(graph.nodes[i].cmd.status_env == role);
  }
  CHECK(commands == 1u);
}

static void read_only_named_declaration_routes(void) {
  literal_builtin_route("declare", "( declare -p X | [[ x == x ]] )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("typeset",
                        "( command -- typeset '-x' -p -- 'VALUE' SECOND >out )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("declare", "builtin declare -px NAME || fallback",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("declare", "( declare -F >functions )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("typeset", "builtin typeset '-fF' -- deploy fallback",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("declare", "command -- declare -f worker || fallback",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  expect_declaration_environment_role("declare -x",
                                      SHELL_DEP_ENV_EXPORT_REPORT);
  expect_declaration_environment_role("export -p", SHELL_DEP_ENV_EXPORT_REPORT);
  expect_declaration_environment_role("declare -px NAME",
                                      SHELL_DEP_ENV_PRESERVE);
  expect_declaration_environment_role("declare -F", SHELL_DEP_ENV_PRESERVE);
  expect_declaration_environment_role("typeset -f worker",
                                      SHELL_DEP_ENV_PRESERVE);
  unproved_builtin_report("declare -fx NAME");
  unproved_builtin_report("declare -F \"$name\"");
  unproved_builtin_report("declare -x NAME");
  unproved_builtin_report("export -p NAME");
  unproved_builtin_report("declare -p \"$name\"");
}

static void read_only_registry_routes(void) {
  literal_builtin_route("exit", "builtin exit --help && unreachable",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("exit", "( command exit '--help' >report )",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, false, true);
  literal_builtin_route("exit", "[[ x == x ]] | command -- exit --help",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("exit", "exit --help 2>audit | [[ x == x ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, true, false);

  literal_builtin_route("alias", "( builtin alias -p >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("alias", "( alias -- known missing )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("trap",
                        "( command -- trap -p -- EXIT SIGTERM >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("trap", "( ! trap )", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("trap", "( trap '-l' -- >signals )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("trap", "builtin trap -l SIGTERM | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("trap", "( command -- trap '-P' -- USR1 >action )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("trap", "builtin trap -lP SIGTERM | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("enable", "( command -- enable -anps -- >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("enable", "( ! enable -n )", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("complete", "( complete )", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("complete",
                        "( builtin complete -p -- missing >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("compopt", "( compopt )", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("compopt", "( builtin compopt -DEI -- demo >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("compopt", "command compopt -- true || fallback",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("fc", "( fc -lnr -2 -1 >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("fc", "command -- fc -l -- prefix || fallback",
                        SHELL_DEP_RETURN_EITHER, 2, 0, true, true);
  literal_builtin_route("exec", "exec -- || fallback", SHELL_DEP_RETURN_SUCCESS,
                        1, 0, true, false);
  literal_builtin_route("exec", "( command exec -a chosen )",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("exec", "builtin exec -c | [[ x == x ]]",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("exec", "[[ x == x ]] | exec -l",
                        SHELL_DEP_RETURN_SUCCESS, 1, 0, true, false);
  literal_builtin_route("exec", "exec -x && unreachable",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("exec", "command exec -a || true",
                        SHELL_DEP_RETURN_FAILURE, 2, 0, true, false);
  literal_builtin_route("exec", "exec --help || true", SHELL_DEP_RETURN_FAILURE,
                        2, 0, true, false);
  literal_builtin_route("exec", "builtin exec -x | [[ x == x ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, true, false);
  literal_builtin_route("exec", "[[ x == x ]] | exec -x 2>audit",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, false, true);
  literal_builtin_route("exec", "[[ x == x ]] | exec -- 3>>audit 2>&3-",
                        SHELL_DEP_RETURN_SUCCESS, 1, 1, true, true);
  literal_builtin_route("exec", "exec -x 2>audit | [[ x == x ]]",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, true, false);
  literal_builtin_route("exec", "exec -x 3>>audit 2>&3- || true",
                        SHELL_DEP_RETURN_FAILURE, 2, 1, true, false);
  unproved_builtin_report("exec -x \"$operand\"");
  literal_builtin_route("exec", "exec <input", SHELL_DEP_RETURN_SUCCESS, 1, 1,
                        true, true);
  literal_builtin_route("exec", "exec <input || fallback",
                        SHELL_DEP_RETURN_SUCCESS, 2, 1, true, true);
  const char *rejected[] = {
      "enable -n printf",
      "enable -f ./extension demo",
      "enable -d demo",
      "enable -p -- demo",
      "enable \"$mode\"",
      "compopt -o filenames demo",
      "compopt +o filenames demo",
      "compopt -Do filenames",
      "compopt -p",
      "compopt \"$mode\"",
      "fc",
      "fc -n",
      "fc -s -1",
      "fc -l -s -1",
      "fc -l -e editor",
      "fc \"$mode\"",
      "fc | consumer",
      "( fc )",
      "if probe; then fc; fi",
      "case x in x) fc;; esac",
      "complete -c demo",
      "complete -r demo",
      "complete -p -r demo",
      "complete demo",
      "complete -p \"$name\"",
      "alias -p x=true",
      "alias \"$entry\"",
      "alias x'='true",
      "trap true EXIT",
      "trap - EXIT",
      "trap -P",
      "trap -pP USR1",
      "trap -P \"$signal\"",
      "trap -l \"$signal\"",
      "trap -l -z SIGTERM",
      "trap -p \"$signal\"",
      "command builtin alias -p x=true",
      "builtin trap -- - EXIT",
      "trap -p EXIT; trap : SIGTERM",
  };
  static shell_dep_graph_t graph;
  for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i)
    CHECK(shellsplit_test_dep_graph_parse(rejected[i], strlen(rejected[i]),
                                          "/project", NULL,
                                          &graph) == SHELL_DEP_EPARSE);
}

static void invalid_limit_amount_has_no_transfer(void) {
  literal_builtin_route("ulimit", "builtin ulimit -St3bad && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("ulimit", "( ulimit -S -t '3bad' >report )",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, false, true);
  literal_builtin_route("ulimit", "ulimit nonsense && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("ulimit", "builtin ulimit -Semaybe && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("ulimit", "ulimit -R -S 22oops && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("ulimit", "( ulimit -l -- 'un bounded' >report )",
                        SHELL_DEP_RETURN_FAILURE, 1, 1, false, true);
  literal_builtin_route("ulimit", "ulimit -Sq '' && next",
                        SHELL_DEP_RETURN_FAILURE, 1, 0, false, true);
  literal_builtin_route("ulimit", "ulimit -a -Semaybe", SHELL_DEP_RETURN_EITHER,
                        1, 0, true, true);
  unproved_builtin_report("ulimit -l \"$limit\"");
}

static void read_only_limit_routes(void) {
  literal_builtin_route("ulimit", "( ulimit )", SHELL_DEP_RETURN_EITHER, 1, 0,
                        true, true);
  literal_builtin_route("ulimit", "( ulimit -a )", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("ulimit", "( command -- ulimit '-aH' >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("ulimit", "builtin ulimit -S -a -n --",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("ulimit", "ulimit '-HaS' | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("ulimit", "ulimit -Sa -n1 >report",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("ulimit", "builtin ulimit -n 33 -a -- -n2",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("ulimit", "( ulimit -aHn9 -t )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  unproved_builtin_report("ulimit -a -- \"$dynamic\"");
  unproved_builtin_report("ulimit 33 -a");
  literal_builtin_route("ulimit", "( ulimit -S )", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("ulimit", "( ulimit -H )", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("ulimit", "( ulimit '-S' \"-t\" )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("ulimit", "( ulimit -Hn )", SHELL_DEP_RETURN_EITHER, 1,
                        0, true, true);
  literal_builtin_route("ulimit", "( command -- ulimit -Sc <input )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("ulimit", "( builtin ulimit -H >report -n )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("ulimit", "ulimit -Sn | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("ulimit", "! [[ x == x ]] | ulimit -Hn",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("ulimit", "( ulimit -S -t -n -q -i -R )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  literal_builtin_route("ulimit", "( command ulimit -H -q -i >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("ulimit", "ulimit -S -t -n | [[ x == x ]]",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, false);
  literal_builtin_route("ulimit", "( ulimit -Sp -m -x >report )",
                        SHELL_DEP_RETURN_EITHER, 1, 1, true, true);
  literal_builtin_route("ulimit", "( builtin ulimit -a -p512 -mw )",
                        SHELL_DEP_RETURN_EITHER, 1, 0, true, true);
  unproved_builtin_report("ulimit -Sp512");
}

static void isolated_status_route(const char *source, unsigned mask,
                                  unsigned invocations, unsigned setups) {
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  bool covered = false;
  for (uint32_t i = 0; i < graph.node_count; i++)
    covered |= graph.nodes[i].type == SHELL_NODE_GROUP &&
               graph.nodes[i].group.kind == SHELL_GROUP_SUBSHELL &&
               graph.nodes[i].group.status_stage_count > 0;
  CHECK(covered);
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  CHECK(shell_flow_graph_build(&graph, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  if (phases.invocation_count != invocations || phases.setup_count != setups ||
      shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) !=
          ((mask & SHELL_STATUS_SUCCESS) != 0) ||
      shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) !=
          ((mask & SHELL_STATUS_FAILURE) != 0))
    fprintf(
        stderr,
        "child route mismatch: %s (%u invocations, %u setups, exits %u/%u)\n",
        source, phases.invocation_count, phases.setup_count,
        shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID),
        shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  CHECK(phases.invocation_count == invocations && phases.setup_count == setups);
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID) ==
        ((mask & SHELL_STATUS_SUCCESS) != 0));
  CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID) ==
        ((mask & SHELL_STATUS_FAILURE) != 0));
}

static void isolated_exit_phase(void) {
  const char source[] = "( exit 0 ) && true";
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_flow_graph_build(&graph, &flow));
  CHECK(shell_flow_termination_point(&flow) == SHELL_FLOW_NO_POINT);
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  unsigned found = 0;
  for (uint16_t p = 0; p < flow.point_count; ++p) {
    const shell_flow_point_t *point = &flow.points[p];
    if (point->owner == SHELL_FLOW_NO_OWNER)
      continue;
    const shell_dep_node_t *node = &graph.nodes[point->owner];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.status_shell_exit != SHELL_DEP_SHELL_EXIT_CHILD_SUCCESS)
      continue;
    CHECK(point->kind != SHELL_FLOW_RETURN_SUCCESS &&
          point->kind != SHELL_FLOW_RETURN_FAILURE);
    shell_dep_cmd_t *cmd = &graph.nodes[point->owner].cmd;
    cmd->status_shell_exit = SHELL_DEP_SHELL_EXIT_CHILD_FAILURE;
    CHECK(!shell_dep_graph_validate(&graph).valid);
    cmd->status_shell_exit = SHELL_DEP_SHELL_EXIT_MUST;
    CHECK(!shell_dep_graph_validate(&graph).valid);
    cmd->status_shell_exit = SHELL_DEP_SHELL_EXIT_CHILD_SUCCESS;
    found += point->kind == SHELL_FLOW_INVOKE &&
             shell_flow_point_contains(&reached, p);
  }
  CHECK(found == 1);
}

static void isolated_and_submission_exit(void) {
  const char source[] = "( exit 0 ) && exit 1";
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &flow));
  uint16_t terminal = shell_flow_termination_point(&flow);
  CHECK(terminal != SHELL_FLOW_NO_POINT);
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  CHECK(shell_flow_point_contains(&reached, terminal));
  CHECK(!shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
  CHECK(!shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
  unsigned child = 0, submission = 0;
  for (uint16_t p = 0; p < flow.point_count; ++p) {
    const shell_flow_point_t *point = &flow.points[p];
    if (point->kind != SHELL_FLOW_INVOKE)
      continue;
    CHECK(shell_flow_point_contains(&reached, p) &&
          point->successor_count == 1);
    uint8_t kind = graph.nodes[point->owner].cmd.status_shell_exit;
    if (kind == SHELL_DEP_SHELL_EXIT_CHILD_SUCCESS) {
      CHECK(point->successor[0] != terminal);
      ++child;
    } else {
      CHECK(kind == SHELL_DEP_SHELL_EXIT_MUST &&
            point->successor[0] == terminal);
      ++submission;
    }
  }
  CHECK(child == 1 && submission == 1);
}

static void isolated_predicate_routes(void) {
  isolated_and_submission_exit();
  isolated_exit_phase();
  isolated_status_route("( verify ) && next", SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( verify ) || false", SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( verify; true )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("! ( verify )", SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route("( verify <fixture )", SHELL_STATUS_EITHER, 1, 1);
  isolated_status_route("( verify ) <fixture", SHELL_STATUS_EITHER, 1, 1);
  isolated_status_route("( verify >receipt )", SHELL_STATUS_EITHER, 1, 1);
  isolated_status_route("( verify && exit 0 )", SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( verify | [[ -n yes ]] )", SHELL_STATUS_SUCCESS, 1,
                        0);
  isolated_status_route("( [[ -n yes ]] | verify )", SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route("( if verify; then true; else false; fi )",
                        SHELL_STATUS_EITHER, 3, 0);
  isolated_status_route("( case x in x) verify;; esac )", SHELL_STATUS_EITHER,
                        1, 0);
  isolated_status_route("( ( verify x ) )", SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route("( verify )", SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route("( [[ -n x ]]; exit )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("( true && exit )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( false || exit )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( verify && exit )", SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( verify || exit )", SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( false || exit -- )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( false || command -- exit )", SHELL_STATUS_FAILURE, 2,
                        0);
  isolated_status_route("! ( false || builtin exit )", SHELL_STATUS_SUCCESS, 2,
                        0);
  isolated_status_route("( false || ! exit )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( false || exit ) || true", SHELL_STATUS_SUCCESS, 3,
                        0);
  isolated_status_route("( false || exit ) && true", SHELL_STATUS_FAILURE, 2,
                        0);
  isolated_status_route("( true && exit; false )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( true && exit <fixture || false )",
                        SHELL_STATUS_EITHER, 3, 1);
  isolated_status_route("( false || command exit <fixture )",
                        SHELL_STATUS_FAILURE, 2, 1);
  isolated_status_route("( ( false || exit ); true )", SHELL_STATUS_SUCCESS, 3,
                        0);
  isolated_status_route("( { false || exit; }; true )", SHELL_STATUS_FAILURE, 2,
                        0);
  isolated_status_route("( true && exit <<<'text' )", SHELL_STATUS_EITHER, 2,
                        1);
  isolated_status_route("( true; exit )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( false; exit )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( ! true; exit )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( false && true; exit )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( true || false; exit )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( verify; exit )", SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( [[ -z ready ]]; exit )", SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("( true <fixture; exit )", SHELL_STATUS_EITHER, 2, 1);
  isolated_status_route("( [[ -f ready ]]; exit )", SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route("( false | [[ -n ready ]]; exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( ! true | [[ -n ready ]]; exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( [[ -n ready ]] | true <fixture; exit )",
                        SHELL_STATUS_EITHER, 2, 1);
  isolated_status_route("( false; { exit; } )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( false; ( exit ) )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( if true; then exit; else false; fi )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( if false; then true; else exit; fi )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( false; case x in x) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( true; case x in x) exit;; esac )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( false; case x in y) true;; x) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( true; case x in y|x) exit;; esac )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( false; case x in ?) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( true; case x in 'x') exit;; esac )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( false && true; case x in x) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( verify; case x in x) exit;; esac )",
                        SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( true; case x in x) exit; false;; esac; false )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( false; case \"$mode\" in x) exit;; *) exit;; esac )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( false; case \"$mode\" in x) exit;; esac )",
                        SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( ( false; case x in x) exit;; esac ); true )",
                        SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( false; case x in y) true;; esac; exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( false; case x in x) ;; esac; exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( true; ! case x in y) false;; esac; exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( ! case x in x) ;; esac; exit )",
                        SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("( case x in y) true;; esac >receipt; exit )",
                        SHELL_STATUS_EITHER, 1, 1);
  isolated_status_route("( ! case x in y) true;; esac >receipt; exit )",
                        SHELL_STATUS_FAILURE, 1, 1);
  isolated_status_route("( true; case x in x) exit;; esac <fixture )",
                        SHELL_STATUS_EITHER, 2, 1);
  isolated_status_route("( case x in x) true;& y) exit;; esac )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( case x in x) false;& y) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( case x in x) false;& y) ;& z) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( case x in x) true;;& y) false;; x) exit;; esac )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( case x in x) false;;& x) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( case x in x) false;;& x) ;;& x) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( false; case x in x) exit;& y) true;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( case x in x) verify;& y) exit;; esac )",
                        SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( case x in x) false <fixture;& y) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 1);
  isolated_status_route("( case x in x) true <fixture;& y) exit;; esac )",
                        SHELL_STATUS_EITHER, 2, 1);
  isolated_status_route(
      "( case x in x) false | [[ -n ready ]];& y) exit;; esac )",
      SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( ( case x in x) false;& y) exit;; esac ); true )",
                        SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( case x in x) true && exit;& y) false;; esac )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( case x in x) false && true;& y) exit;; esac )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( case x in x) true || false;& y) exit;; esac )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("! ( case x in x) false;& y) exit;; esac )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( { true; }; exit )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( { false; }; exit )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( { true; false; }; exit )", SHELL_STATUS_FAILURE, 3,
                        0);
  isolated_status_route("( { { false; }; }; exit )", SHELL_STATUS_FAILURE, 2,
                        0);
  isolated_status_route("( ! { false; }; exit )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( { ! true; }; exit )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( { false || true; }; exit )", SHELL_STATUS_SUCCESS, 3,
                        0);
  isolated_status_route("( { false && true; }; exit )", SHELL_STATUS_FAILURE, 2,
                        0);
  isolated_status_route("( { true || false; }; exit )", SHELL_STATUS_SUCCESS, 2,
                        0);
  isolated_status_route("( { true || false && false; }; exit )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( { [[ -n ready ]]; }; exit )", SHELL_STATUS_SUCCESS,
                        1, 0);
  isolated_status_route("( { verify; }; exit )", SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( { [[ -n ready ]] | false; }; exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( { false; } <fixture; exit )", SHELL_STATUS_FAILURE,
                        2, 1);
  isolated_status_route("( ! { false; } <fixture; exit )", SHELL_STATUS_EITHER,
                        2, 1);
  isolated_status_route("( { true; exit; }; false; exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( { false; exit; }; true; exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( { { true; } || false; }; exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( ! { false; exit; }; true; exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( ( true ); exit )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( ( false ); exit )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( ( exit 0; false ); exit )", SHELL_STATUS_SUCCESS, 2,
                        0);
  isolated_status_route("( ( exit 7; true ); exit )", SHELL_STATUS_FAILURE, 2,
                        0);
  isolated_status_route("( false; ( exit ); exit )", SHELL_STATUS_FAILURE, 3,
                        0);
  isolated_status_route("( ! ( exit 7 ); exit )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("! ( ! ( exit 0 ); exit )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( ( exit 7 ); true || false; exit )",
                        SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( ( verify && exit 0 ); exit )", SHELL_STATUS_EITHER,
                        3, 0);
  isolated_status_route("( ( exit 0 ) <fixture; exit )", SHELL_STATUS_EITHER, 2,
                        1);
  isolated_status_route("( ( exit 7 <fixture ); exit )", SHELL_STATUS_FAILURE,
                        2, 1);
  isolated_status_route("( ( exit 1 ) || { true; }; exit )",
                        SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( ( ( exit 1 ) ); exit )", SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( ( { false; exit; }; true ); exit )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( ( umask 077; exit 0 ); exit )", SHELL_STATUS_SUCCESS,
                        3, 0);
  isolated_status_route("( ( umask 077; exit 7 ); exit )", SHELL_STATUS_FAILURE,
                        3, 0);
  isolated_status_route("( ( case x in x) false;& y) exit;; esac ); exit )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( case x in x) false;; esac; exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( case x in x) true;; esac; exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( case x in y) true;; x) false;; esac; exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( case x in x) false || true;; esac; exit )",
                        SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( case x in x) false && true;; esac; exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( case x in x) false;& y) true;; esac; exit )",
                        SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( case x in x) true;;& x) false;; esac; exit )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( case x in x) true;& y) ;& z) false;; esac; exit )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( case x in x) false;& y) ;; esac; exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( case x in x) exit 7;& y) ;; esac; exit )",
                        SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("( ! case x in x) false;; esac; exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( { case x in x) false;; esac; }; exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( ( umask 077; case x in x) false;; esac ); exit )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( case x in x) true;; esac <fixture; exit )",
                        SHELL_STATUS_EITHER, 2, 1);
  isolated_status_route("( ! case x in x) true;; esac <fixture; exit )",
                        SHELL_STATUS_FAILURE, 2, 1);
  isolated_status_route("( case x in x) false;; esac; builtin exit )",
                        SHELL_STATUS_FAILURE, 2, 0);
  isolated_status_route("( case x in x) true;; esac; command -- exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( case \"$mode\" in x) true;; y) true;; esac; exit )",
                        SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( case \"$mode\" in x) false;; esac; exit )",
                        SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route(
      "( case \"$mode\" in x) false;; *) false;; esac; exit )",
      SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( if true; then false; else true; fi; exit )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( if false; then false; else true; fi; exit )",
                        SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( if false; then false; fi; exit )",
                        SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( if true; then false; fi; exit )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route(
      "( if false; then true; elif true; then false; else true; fi; exit )",
      SHELL_STATUS_FAILURE, 4, 0);
  isolated_status_route(
      "( if false; then false; elif false; then false; fi; exit )",
      SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( if false; then true; elif false; then true; elif "
                        "false; then true; else false; fi; exit )",
                        SHELL_STATUS_FAILURE, 5, 0);
  isolated_status_route(
      "( if true; then true; elif true; then false; else false; fi; exit )",
      SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( if true; then false; true; else false; fi; exit )",
                        SHELL_STATUS_SUCCESS, 4, 0);
  isolated_status_route("( if true; then false && true; else true; fi; exit )",
                        SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route("( ! if true; then false; else true; fi; exit )",
                        SHELL_STATUS_SUCCESS, 3, 0);
  isolated_status_route("( ! if true; then true; fi <fixture; exit )",
                        SHELL_STATUS_FAILURE, 3, 1);
  isolated_status_route("( if true; then true; fi <fixture; exit )",
                        SHELL_STATUS_EITHER, 3, 1);
  isolated_status_route(
      "( if true <fixture; then false; else false; fi; exit )",
      SHELL_STATUS_FAILURE, 4, 1);
  isolated_status_route("( if verify; then false; else true; fi; exit )",
                        SHELL_STATUS_EITHER, 4, 0);
  isolated_status_route("( if verify; then true; else true; fi; exit )",
                        SHELL_STATUS_SUCCESS, 4, 0);
  isolated_status_route("( if exit 7; then true; else true; fi; exit )",
                        SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("( if if true; then false; else true; fi; then true; "
                        "else false; fi; exit )",
                        SHELL_STATUS_FAILURE, 4, 0);
  isolated_status_route(
      "( if true; then case x in x) false;; esac; else true; fi; exit )",
      SHELL_STATUS_FAILURE, 3, 0);
  isolated_status_route(
      "( ( umask 077; if true; then true; else false; fi ); exit )",
      SHELL_STATUS_SUCCESS, 4, 0);
  isolated_status_route("( exit 0 )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("( exit 1 )", SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("( exit 0; false )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("( exit 1 || true )", SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("( exit 0 ) && true", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( exit 1 ) || true", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( ! exit 0 )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("! ( exit 1 )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("( ( exit 1 ); true )", SHELL_STATUS_SUCCESS, 2, 0);
  isolated_status_route("( { exit 1; }; true )", SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route(
      "( if [[ -e ready ]]; then exit 0; else exit 1; fi; false )",
      SHELL_STATUS_EITHER, 2, 0);
  isolated_status_route("( if exit 1; then true; else false; fi; true )",
                        SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("( case x in x) exit 1;; *) true;; esac; true )",
                        SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("( exit 0 ) <fixture", SHELL_STATUS_EITHER, 1, 1);
  isolated_status_route("( e'x'it -- -256 )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("( builtin exit 0 )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("( command -- exit 7 )", SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("( command -p exit 0 )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("( builtin command -- exit 1 )", SHELL_STATUS_FAILURE,
                        1, 0);
  isolated_status_route("( exit 0 <fixture || true )", SHELL_STATUS_SUCCESS, 2,
                        1);
  isolated_status_route("( exit 7 <fixture || true )", SHELL_STATUS_EITHER, 2,
                        1);
  isolated_status_route("( exit 7 <fixture && true )", SHELL_STATUS_FAILURE, 1,
                        1);
  isolated_status_route("( ! command -- exit 7 <fixture )", SHELL_STATUS_EITHER,
                        1, 1);
  isolated_status_route("! ( exit 7 <fixture )", SHELL_STATUS_SUCCESS, 1, 1);
  isolated_status_route("! ( exit 7 ) <fixture", SHELL_STATUS_EITHER, 1, 1);
  isolated_status_route("( exit 0 <<<'text' )", SHELL_STATUS_EITHER, 1, 1);
  isolated_status_route("( exit 1 4>fixture 1>&4 )", SHELL_STATUS_FAILURE, 1,
                        1);
  isolated_status_route("( [[ -z x ]] )", SHELL_STATUS_FAILURE, 0, 0);
  isolated_status_route("! ( [[ -n x ]] )", SHELL_STATUS_FAILURE, 0, 0);
  isolated_status_route("( [[ -e ready && -f artifact ]] )",
                        SHELL_STATUS_EITHER, 0, 0);
  isolated_status_route("( [[ -z x ]] || [[ -n y ]] )", SHELL_STATUS_SUCCESS, 0,
                        0);
  isolated_status_route("( [[ -n x ]] ; [[ -z y ]] )", SHELL_STATUS_FAILURE, 0,
                        0);
  isolated_status_route("( [[ -e ready ]] ) <fixture", SHELL_STATUS_EITHER, 0,
                        1);
  isolated_status_route("! ( [[ -z x ]] ) <fixture", SHELL_STATUS_EITHER, 0, 1);
  isolated_status_route("( [[ -e ready ]] >receipt )", SHELL_STATUS_EITHER, 0,
                        1);
  isolated_status_route("{ ( [[ -n x ]] ); } && next", SHELL_STATUS_EITHER, 1,
                        0);
  isolated_status_route("( { [[ -n x ]]; [[ -n y ]]; } ) && next",
                        SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route(
      "( if [[ -e ready ]]; then [[ -z x ]]; else [[ -n x ]]; fi )",
      SHELL_STATUS_EITHER, 0, 0);
  isolated_status_route("( [[ -n x ]] | [[ -e ready ]] )", SHELL_STATUS_EITHER,
                        0, 0);
  isolated_status_route("( ( [[ -e ready ]] ) )", SHELL_STATUS_EITHER, 0, 0);
  isolated_status_route("( [[ -z x ]] ) && next", SHELL_STATUS_FAILURE, 0, 0);
  isolated_status_route("( true )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("( false )", SHELL_STATUS_FAILURE, 1, 0);
  isolated_status_route("! ( command -- false )", SHELL_STATUS_SUCCESS, 1, 0);
  isolated_status_route("( builtin test -e ready )", SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route("( command -- test -v 1 ) && next", SHELL_STATUS_EITHER,
                        2, 0);
  isolated_status_route("( command -- verify a ) && next", SHELL_STATUS_EITHER,
                        2, 0);
  isolated_status_route("( command -p verify a )", SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route("( command -- verify a <fixture )", SHELL_STATUS_EITHER,
                        1, 1);
  isolated_status_route("( [[ -n x ]] | builtin test -e ready )",
                        SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route("( true | [[ -e ready && -e other ]] )",
                        SHELL_STATUS_EITHER, 1, 0);
  isolated_status_route("( ( command -- verify a ) <fixture )",
                        SHELL_STATUS_EITHER, 1, 1);
  isolated_status_route("( [[ -n x ]] )", SHELL_STATUS_SUCCESS, 0, 0);
}

static void redirected_metadata_predicates(void) {
  const char *const scripts[] = {"[[ -f config ]] >receipt",
                                 "[[ a -nt b ]] 2>>trace",
                                 "[[ -v setting ]] <config"};
  const uint8_t expected[] = {SHELL_EDGE_FILE_TEST, SHELL_EDGE_FILE_COMPARE,
                              SHELL_EDGE_ENV};
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.setup_count == 1 && phases.invocation_count == 0);
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_SUCCESS_ID));
    CHECK(shell_flow_point_contains(&reached, SHELL_FLOW_EXIT_FAILURE_ID));
    bool observation = false, open = false;
    for (uint32_t j = 0; j < graph.edge_count; ++j) {
      observation |= graph.edges[j].type == expected[t];
      open |= graph.edges[j].type == SHELL_EDGE_FD_OPEN;
    }
    CHECK(observation && open);
  }
}

static void predicate_setup_dominance(void) {
  static const char script[] = "[[ -n ready ]] >receipt || fallback";
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  shell_flow_dominators_t dominators;
  CHECK(shellsplit_test_dep_graph_parse(script, sizeof script - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_flow_graph_build(&graph, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.setup_count == 1 && phases.invocation_count == 1);
  uint16_t setup = phases.setup[0], predicate = flow.points[setup].successor[0],
           fallback = phases.invocation[0];
  shell_flow_dominators_build(&flow, SHELL_FLOW_ENTRY_ID, &dominators);
  CHECK(shell_flow_dominates(&dominators, setup, predicate));
  CHECK(shell_flow_dominates(&dominators, setup, fallback));
  CHECK(!shell_flow_dominates(&dominators, predicate, fallback));
  CHECK(shell_flow_immediate_dominator(&dominators, predicate) == setup);
}

static void nested_predicate_setup(void) {
  static const struct {
    const char *source;
    unsigned invocations, setups;
  } cases[] = {
      {"if [[ -n ready ]] >receipt; then success; else fallback; fi", 2, 1},
      {"if ! (( 1 )) >receipt; then dead; else fallback; fi", 1, 1},
      {"{ [[ -z ready ]] >receipt; } >log || fallback", 1, 2},
      {"case selected in selected) [[ -n ready ]] >receipt && next;; esac", 1,
       1},
      {"true || [[ -f config ]] >receipt", 1, 0},
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == cases[t].invocations);
    CHECK(phases.setup_count == cases[t].setups);
  }
}

static void unsupported_predicate_setup(void) {
  const char *const scripts[] = {
      "[[ -n x ]] 8<<<\"$dynamic\" 8<<<known 0<&8 && next",
      "[[ -n x ]] 8<<<known 8<\"$unknown\" 8<<<last && next",
      "[[ -n x ]] 8<>state 8<<<read_only 9>&8 && next",
      "[[ -n x ]] 8<<<lit 8>log 0<&8 && next",
      "[[ -n x ]] 9<>state 9>&- 9<&- && next",
      "[[ -n x ]] 9<input 9>output 0<&9 && next",
      "[[ -n x ]] 9>output 9<input 8>&9 && next",
      "[[ -n x ]] 10<<<value && next",
      "[[ -n x ]] <<<~user && next",
      "[[ -n x ]] <<<\"${payload:-literal}\" && next",
      "[[ -n x ]] <<EOF && next\n$payload\nEOF\n",
      "[[ -n x ]] 8<<<\"$dynamic\" <<<valid && next",
      "[[ -n x ]] <<<valid 8<<<\"$dynamic\" 9<<<later && next",
      "[[ -n x ]] 8<<<data 9>&8 && next",
      "[[ -n x ]] 8<<<data 8<&8- && next",
      "[[ -n x ]] 8<<<data 10<&8 && next",
      "[[ -n x ]] 8<<<valid 9<<<\"$dynamic\" 0<&8 && next",
      "[[ -n x ]] 8<<<word 0<&8 >\"$DEST\" && next",
      "[[ -n x ]] 8<<<one 0<&8 9<<<\"$value\" 7<&9 && next",
      "[[ -n x ]] 8<<<one 0<&8 9<<<two >\"$DEST\" && next",
      "[[ -n x ]] 8<<<one 8<&- 8<<<\"$new\" && next",
      "[[ -n x ]] 10>receipt && next",
      "[[ -n x ]] 2>&1 >receipt && next",
      "[[ -n x ]] >receipt 1>&1- && next",
      "[[ -n x ]] >receipt 1<config 2>&1 && next",
      "[[ -n x ]] <<<\"$payload\" && next",
      "[[ -n x ]] >\"$DEST\" && next",
      "time (( 1 )) >receipt && next",
      "[[ -z x ]] >receipt | [[ -n x ]] >other && next",
      "[[ -f config && -n \"$mode\" ]] && next",
  };
  const char *const moved_source[] = {
      "[[ -n x ]] 0<&8 8<<<later && next",
      "[[ -n x ]] 8<<<word 0<&8- 0<&8 && next",
      "[[ -n x ]] 8<<<word 8<&- 0<&8 && next",
      "[[ -n x ]] 8<<<one 0<&8 7<&9 9<<<two && next",
      "[[ -n x ]] 8<<<one 0<&8- 7<&8 8<<<two && next",
      "[[ -n x ]] 9<input 8<&9- 0<&9 && next",
      "[[ -n x ]] 9>trace 8>&9- 2>&9 && next",
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof moved_source / sizeof *moved_source; ++t)
    CHECK(shellsplit_test_dep_graph_parse(
              moved_source[t], strlen(moved_source[t]), "/project", NULL,
              &graph) == SHELL_DEP_EUNMODELED);
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(!shell_flow_graph_build(&graph, &flow));
    CHECK(!flow.point_count);
  }
}

static void aggregate_passive_observations(void) {
  static const char *const scripts[] = {
      "[[ -f config && -z y ]] >receipt && next",
      "[[ a -nt b && -z y ]] >receipt && next",
      "[[ -v setting && -z y ]] >receipt && next",
  };
  const uint8_t kinds[] = {SHELL_EDGE_FILE_TEST, SHELL_EDGE_FILE_COMPARE,
                           SHELL_EDGE_ENV};
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.setup_count == 1 && phases.invocation_count == 0);
    uint8_t owner = flow.points[phases.setup[0]].owner;
    CHECK(graph.nodes[owner].cmd.conditional_predicate ==
          SHELL_CONDITIONAL_PREDICATE_NONE);
    CHECK(graph.nodes[owner].cmd.conditional_truth == SHELL_CONDITIONAL_FALSE);
    bool observed = false;
    for (uint32_t j = 0; j < graph.edge_count; ++j) {
      const shell_dep_edge_t *edge = &graph.edges[j];
      if (edge->type == kinds[t])
        observed |= t == 2 ? edge->to == owner : edge->from == owner;
    }
    CHECK(observed);
  }
}

static void aggregate_pipeline_boundary(void) {
  static const struct {
    const char *source;
    bool setup, invokes;
  } cases[] = {
      {"[[ -n x && -n y ]] | [[ -f config && -z y ]] && next", false, false},
      {"[[ -n x && -n y ]] | [[ -f config && -z y ]] || next", false, true},
      {"[[ -n x && -n y ]] >receipt | [[ -f config && -z y ]] || next", true,
       true},
      {"[[ -n x && -n y ]] | [[ -f config && -z y ]] >receipt || next", true,
       true},
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = cases[t].source;
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.invocation_count == (unsigned)cases[t].invokes);
    CHECK(phases.setup_count == (unsigned)cases[t].setup);
    unsigned file_tests = 0, pipelines = 0;
    for (uint32_t j = 0; j < graph.edge_count; ++j)
      file_tests += graph.edges[j].type == SHELL_EDGE_FILE_TEST;
    for (uint16_t j = 0; j < flow.point_count; ++j)
      pipelines += flow.points[j].kind == SHELL_FLOW_PIPELINE_STATUS;
    CHECK(file_tests == 1 && pipelines == 1u + cases[t].setup);
  }
}

/* Extract the fact for the last simple invocation, which is the fixture
 * consumer. The preceding return and setup phases remain available. */
static shell_flow_umask_bits_t last_umask(const char *source) {
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t commands;
  shell_flow_umask_index_t umask;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &commands);
  CHECK(commands.invocation_count);
  uint16_t at = commands.invocation[commands.invocation_count - 1u];
  uint8_t owner = flow.points[at].owner;
  CHECK(graph.nodes[owner].cmd.token_lens[0] == 6 &&
        !memcmp(graph.nodes[owner].cmd.tokens[0], "create", 6));
  shell_flow_umask_index_build(&graph, &flow, &commands, NULL, &umask, NULL);
  shell_flow_umask_index_t ordered;
  shell_flow_order_t order;
  shell_flow_order_build(&flow, &reached, &order);
  CHECK(order.acyclic);
  shell_flow_umask_index_build(&graph, &flow, &commands, &order, &ordered,
                               NULL);
  for (uint16_t j = 0; j < commands.invocation_count; ++j) {
    uint8_t other = flow.points[commands.invocation[j]].owner;
    CHECK(umask.launch[other].set == ordered.launch[other].set &&
          umask.launch[other].clear == ordered.launch[other].clear);
  }
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&flow, &reached, &schedule);
  shell_flow_umask_index_t scheduled;
  shell_flow_umask_index_build_scheduled(&graph, &flow, &commands, &schedule,
                                         &scheduled, NULL);
  for (uint16_t j = 0; j < commands.invocation_count; ++j) {
    uint8_t other = flow.points[commands.invocation[j]].owner;
    CHECK(umask.launch[other].set == scheduled.launch[other].set);
    CHECK(umask.launch[other].clear == scheduled.launch[other].clear);
  }
  return umask.launch[owner];
}

static void umask_queries_preserve_child_state(void) {
  shell_flow_umask_bits_t got = last_umask("( umask 077; umask -p; create )");
  CHECK(got.set == 077 && got.clear == 0700);
  got = last_umask("( umask 077; umask -S || create )");
  CHECK(got.set == 077 && got.clear == 0700);
  got = last_umask("umask 022; ( umask 077; umask -S ); create");
  CHECK(got.set == 022 && got.clear == 0755);
}

static void scoped_umask_places_restore_ports_only_for_mutations(void) {
  const char source[] = "( true ); ( ( umask 077; create ) ); ( true )";
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &flow));
  unsigned entries = 0, restores = 0;
  bool success = false, failure = false;
  for (uint16_t p = 0; p < flow.point_count; ++p) {
    const shell_flow_point_t *point = &flow.points[p];
    if (point->kind == SHELL_FLOW_SCOPE_ENTRY)
      ++entries;
    if (point->kind == SHELL_FLOW_SCOPE_RESTORE) {
      ++restores;
      success |= point->returning_status == SHELL_STATUS_SUCCESS;
      failure |= point->returning_status == SHELL_STATUS_FAILURE;
    }
  }
  CHECK(entries == 1 && restores == 2 && success && failure);
}

static void expect_resource_limits(const char *source,
                                   shell_flow_soft_limit_resource_t resource,
                                   uint32_t lower, uint32_t upper,
                                   uint32_t hard_lower, uint32_t hard_upper) {
  static shell_dep_graph_t graph;
  shell_flow_graph_t cfg;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  shell_flow_schedule_t schedule;
  shell_flow_soft_limit_index_t facts, hard;
  bool want_hard = hard_upper != 0;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &cfg));
  shell_flow_forward_index(&cfg, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&cfg, &reached, &phases);
  shell_flow_schedule_build(&cfg, &reached, &schedule);
  uint32_t seeds = shell_flow_soft_limit_seed_mask(&graph, &cfg, &phases);
  if (want_hard)
    shell_flow_resource_limit_index_build(&graph, &cfg, &phases, &schedule,
                                          seeds, resource, facts.launch,
                                          hard.launch, NULL);
  else
    shell_flow_soft_limit_index_build(&graph, &cfg, &phases, &schedule, seeds,
                                      resource, &facts);
  unsigned found = 0;
  for (uint16_t i = 0; i < phases.invocation_count; ++i) {
    uint8_t owner = cfg.points[phases.invocation[i]].owner;
    const shell_dep_cmd_t *cmd = &graph.nodes[owner].cmd;
    if (cmd->token_lens[0] != 6 || memcmp(cmd->tokens[0], "worker", 6))
      continue;
    if (facts.launch[owner].lower != lower ||
        facts.launch[owner].upper != upper)
      fprintf(stderr, "%s: actual=%u/%u expected=%u/%u\n", source,
              facts.launch[owner].lower, facts.launch[owner].upper, lower,
              upper);
    CHECK(facts.launch[owner].lower == lower);
    CHECK(facts.launch[owner].upper == upper);
    if (want_hard) {
      CHECK(hard.launch[owner].lower == hard_lower);
      CHECK(hard.launch[owner].upper == hard_upper);
    }
    ++found;
  }
  CHECK(found == 1);
}

static void expect_scoped_limit(const char *source,
                                shell_flow_soft_limit_resource_t resource,
                                uint32_t lower, uint32_t upper) {
  expect_resource_limits(source, resource, lower, upper, 0, 0);
}

static void parent_launches_inherit_limits_and_mask_without_child_phases(void) {
  static shell_dep_graph_t dep;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t commands;
  shell_flow_schedule_t schedule;
  shell_flow_soft_limit_index_t soft, hard, setup, gap;
  uint8_t relation[SHELL_DEP_MAX_NODES];
  shell_flow_umask_index_t masks;
  shell_flow_umask_cover_index_t covers;
  const char source[] = "ulimit -t9 && ulimit -St4 || exit 1; "
                        "umask 077; first & "
                        "ulimit -St7 || exit 1; umask 022; second &";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(!shell_flow_graph_build(&dep, &flow));
  CHECK(shell_flow_parent_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &commands);
  shell_flow_schedule_build(&flow, &reached, &schedule);
  CHECK(commands.async_launch_count == 2u);
  uint32_t seeds = shell_flow_soft_limit_seed_mask(&dep, &flow, &commands);
  shell_flow_resource_limit_outputs_t outputs = {.soft_launch = soft.launch,
                                                 .hard_launch = hard.launch,
                                                 .soft_setup = setup.launch,
                                                 .headroom_launch = gap.launch,
                                                 .relation_launch = relation};
  shell_flow_resource_limit_index_build_outputs(
      &dep, &flow, &commands, &schedule, seeds, SHELL_FLOW_SOFT_LIMIT_CPU,
      &outputs);
  for (uint16_t j = 0; j < commands.async_launch_count; ++j)
    CHECK(!soft.launch[flow.points[commands.async_launch[j]].owner].upper);
  outputs.include_async_launch = true;
  shell_flow_resource_limit_index_build_outputs(
      &dep, &flow, &commands, &schedule, seeds, SHELL_FLOW_SOFT_LIMIT_CPU,
      &outputs);
  shell_flow_umask_index_build_launches(&dep, &flow, &commands, &schedule,
                                        &reached, &masks, &covers);
  for (uint16_t j = 0; j < commands.async_launch_count; ++j) {
    uint8_t owner = flow.points[commands.async_launch[j]].owner;
    const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
    bool first = cmd->token_lens[0] == 5 && !memcmp(cmd->tokens[0], "first", 5);
    unsigned value = first ? 5u : 8u, mask = first ? 077u : 022u;
    CHECK(soft.launch[owner].lower == value &&
          soft.launch[owner].upper == value);
    CHECK(hard.launch[owner].lower == 10u && hard.launch[owner].upper == 10u);
    CHECK(gap.launch[owner].lower == 11u - value &&
          gap.launch[owner].upper == 11u - value);
    CHECK(relation[owner] == SHELL_FLOW_RESOURCE_BELOW_HARD);
    CHECK(!setup.launch[owner].upper);
    CHECK(masks.launch[owner].set == mask);
    CHECK(covers.launch[owner].first == mask + 1u &&
          !covers.launch[owner].second);
    CHECK(shell_flow_command_invocation_status(&commands, owner) !=
          SHELL_FLOW_INVOCATION_REACHED);
  }
}

static void pipeline_cohorts_share_parent_resource_limits(void) {
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t commands;
  shell_flow_schedule_t schedule;
  shell_flow_soft_limit_index_t soft, hard, setup, gap;
  uint8_t relation[SHELL_DEP_MAX_NODES];
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  const char source[] = "ulimit -t9 && ulimit -St4 && "
                        "producer | worker | true; false && other | sink";
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(!shell_flow_graph_build(&graph, &flow));
  CHECK(shell_flow_launch_environment_graph_build(&graph, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &commands);
  shell_flow_schedule_build(&flow, &reached, &schedule);
  uint32_t seeds = shell_flow_soft_limit_seed_mask(&graph, &flow, &commands);
  shell_flow_resource_limit_outputs_t outputs = {.soft_launch = soft.launch,
                                                 .hard_launch = hard.launch,
                                                 .soft_setup = setup.launch,
                                                 .headroom_launch = gap.launch,
                                                 .relation_launch = relation};
  shell_flow_resource_limit_index_build_outputs(
      &graph, &flow, &commands, &schedule, seeds, SHELL_FLOW_SOFT_LIMIT_CPU,
      &outputs);
  for (uint8_t i = 0; i < graph.node_count; ++i)
    if (graph.nodes[i].type == SHELL_NODE_CMD &&
        shell_dep_pipeline_cohort_external(&graph.nodes[i].cmd))
      CHECK(!soft.launch[i].upper);
  outputs.launch_cohort_reached = &reached;
  shell_flow_resource_limit_index_build_outputs(
      &graph, &flow, &commands, &schedule, seeds, SHELL_FLOW_SOFT_LIMIT_CPU,
      &outputs);
  unsigned covered = 0, dead = 0;
  for (uint8_t i = 0; i < graph.node_count; ++i) {
    const shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        !node->cmd.status_pipeline_launch_cohort)
      continue;
    CHECK(!setup.launch[i].upper);
    if (!shell_dep_pipeline_cohort_external(&node->cmd)) {
      CHECK(!soft.launch[i].upper);
      continue;
    }
    if (!soft.launch[i].upper) {
      ++dead;
      continue;
    }
    CHECK(soft.launch[i].lower == 5 && soft.launch[i].upper == 5 &&
          hard.launch[i].lower == 10 && hard.launch[i].upper == 10 &&
          relation[i] == SHELL_FLOW_RESOURCE_BELOW_HARD &&
          gap.launch[i].lower == 6 && gap.launch[i].upper == 6);
    ++covered;
  }
  CHECK(covered == 2u && dead == 2u);
  shell_flow_resource_limit_index_build_outputs(
      &graph, &flow, &commands, &schedule, seeds, SHELL_FLOW_SOFT_LIMIT_NOFILE,
      &outputs);
  covered = 0;
  for (uint8_t i = 0; i < graph.node_count; ++i) {
    if (graph.nodes[i].type != SHELL_NODE_CMD ||
        !shell_dep_pipeline_cohort_external(&graph.nodes[i].cmd) ||
        !soft.launch[i].upper)
      continue;
    CHECK(soft.launch[i].lower == 1 && soft.launch[i].upper == UINT32_MAX);
    ++covered;
  }
  CHECK(covered == 2u);
}

static void hard_resource_limits_share_soft_flow(void) {
  expect_resource_limits("ulimit -t9 && ulimit -St4 && worker",
                         SHELL_FLOW_SOFT_LIMIT_CPU, 5, 5, 10, 10);
  expect_resource_limits("ulimit -St7 && ulimit -St3 && worker",
                         SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4, 8, UINT32_MAX);
  expect_resource_limits("ulimit -St3 && ulimit -Ht7 && worker",
                         SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4, 8, 8);
  expect_resource_limits("ulimit -t9 && { ( ulimit -t6 ); worker; }",
                         SHELL_FLOW_SOFT_LIMIT_CPU, 10, 10, 10, 10);
  expect_resource_limits(
      "if probe; then ulimit -t7; else ulimit -t9; fi && worker",
      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 10, 8, 10);
  expect_resource_limits("ulimit -Sn32 && worker", SHELL_FLOW_SOFT_LIMIT_NOFILE,
                         33, 33, 33, UINT32_MAX);
  expect_resource_limits("ulimit -Sn24 && ulimit -Hn32 && worker",
                         SHELL_FLOW_SOFT_LIMIT_NOFILE, 25, 25, 33, 33);
  expect_resource_limits(
      "ulimit -n32 && ulimit -Sn24 && { ulimit -Hn16 || worker; }",
      SHELL_FLOW_SOFT_LIMIT_NOFILE, 25, 25, 33, 33);
  expect_resource_limits("ulimit -n32 && (ulimit -Sn24 && ulimit -Hn soft "
                         "&& worker)",
                         SHELL_FLOW_SOFT_LIMIT_NOFILE, 25, 25, 25, 25);
  expect_resource_limits(
      "ulimit -n32 && { (ulimit -Sn24 && ulimit -Hn soft); worker; }",
      SHELL_FLOW_SOFT_LIMIT_NOFILE, 33, 33, 33, 33);
  expect_resource_limits("worker", SHELL_FLOW_SOFT_LIMIT_CPU, 1, UINT32_MAX, 1,
                         UINT32_MAX);
}

static void limit_queries_preserve_launch_state(void) {
  expect_scoped_limit("ulimit -St7 && { ulimit -m -p -x; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("ulimit -St7 && { ulimit -St3bad || worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);

  expect_scoped_limit("ulimit -Se0 && { ulimit -He >report; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_NICE, 1, 1);
  expect_scoped_limit("ulimit -Se1 && { ulimit -Sr0; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_NICE, 2, 2);

  expect_scoped_limit("ulimit -Sn32 && { ulimit -n1 -a -- 3; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_NOFILE, 33, 33);
  expect_scoped_limit("ulimit -Sn32 && { ulimit -aH >report; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_NOFILE, 33, 33);

  expect_scoped_limit("ulimit -Sn32 && { trap -p EXIT >report; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_NOFILE, 33, 33);
  expect_scoped_limit("ulimit -St7 && { alias release_tool || worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("ulimit -Sn32 && { jobs -lp >report; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_NOFILE, 33, 33);
  expect_scoped_limit("ulimit -St7 && { history -- 3 || worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);

  expect_scoped_limit("ulimit -S -t 7 && { ulimit -St; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("( ulimit -S -n 32 && { ulimit -Hn <input || worker; } )",
                      SHELL_FLOW_SOFT_LIMIT_NOFILE, 33, 33);
  expect_scoped_limit("ulimit -St7 && { ulimit -S -t -n -q -i -R; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("ulimit -Sn32 && { ulimit -t -n >report || worker; }",
                      SHELL_FLOW_SOFT_LIMIT_NOFILE, 33, 33);
  expect_scoped_limit("ulimit -SR1000 && { ulimit -H -i -R; worker; }",
                      SHELL_FLOW_SOFT_LIMIT_RTTIME, 1001, 1001);
}

static void hard_copy_preserves_soft_limit_minimum(void) {
  expect_scoped_limit("ulimit -St3 && ulimit -St hard && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, UINT32_MAX);
  expect_scoped_limit("ulimit -St3 && { ulimit -St hard || worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4);
  expect_scoped_limit("ulimit -St3 && ( ulimit -St hard && worker )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, UINT32_MAX);
  expect_scoped_limit("ulimit -St3 && { ( ulimit -St hard ); worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4);
  expect_scoped_limit("ulimit -St3 && ulimit -s hard && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4);
}

static void soft_infinity_preserves_inherited_minimum(void) {
  expect_scoped_limit("ulimit -St3 && ulimit -St unlimited && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, UINT32_MAX);
  expect_scoped_limit(
      "ulimit -St3 && { ulimit -St unlimited <fixture || worker; }",
      SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4);
  expect_scoped_limit("ulimit -St3 && ( ulimit -St unlimited && worker )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, UINT32_MAX);
  expect_scoped_limit("ulimit -St3 && { ( ulimit -St unlimited ); worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4);
  expect_scoped_limit("ulimit -Sn32 && ulimit -Sn unlimited && worker",
                      SHELL_FLOW_SOFT_LIMIT_NOFILE, 33, UINT32_MAX);
}

static void hard_bounds_follow_soft_copy_and_child_restore(void) {
  expect_scoped_limit("ulimit -t 7 && ulimit -St3 && ulimit -St hard && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit(
      "ulimit -Ht7 && ulimit -St3 && ulimit -St unlimited && worker",
      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit(
      "ulimit -t 7 && { ( ulimit -St3 ); ulimit -St hard && worker; }",
      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("ulimit -t 7 && ulimit -St3 && ulimit -Ht unlimited && "
                      "ulimit -St hard && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, UINT32_MAX, UINT32_MAX);
  expect_scoped_limit("if probe; then ulimit -t 7; else ulimit -t 9; fi && "
                      "ulimit -St3 && ulimit -St hard && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 10);
}

static void explicit_soft_to_hard_copy_replaces_stale_cap(void) {
  expect_scoped_limit("ulimit -t 7 && ulimit -St3 && ulimit -Ht soft && ulimit "
                      "-St hard && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4);
  expect_scoped_limit("ulimit -t 7 && ulimit -St3 && ulimit -t soft && ulimit "
                      "-St hard && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4);
  expect_scoped_limit("ulimit -t 7 && ulimit -St3 && { ( ulimit -Ht soft ); "
                      "ulimit -St hard && worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
}

static void hard_resource_updates_belong_to_their_child(void) {
  expect_scoped_limit("( command -- ulimit -Ht7 && ulimit -St hard && worker )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit(
      "( builtin ulimit -t 7 && ulimit -St3 && ulimit -St hard && worker )",
      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit(
      "ulimit -t 11 && { ( ulimit -t 7 ); ulimit -St hard && worker; }",
      SHELL_FLOW_SOFT_LIMIT_CPU, 12, 12);
  expect_scoped_limit("ulimit -t 11 && { ( ulimit -Ht7 <fixture ); ulimit -St "
                      "hard && worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 12, 12);
}

static void finite_soft_write_raises_proved_hard_minimum(void) {
  expect_scoped_limit("ulimit -St7 && ulimit -St3 && ulimit -St hard && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, UINT32_MAX);
  expect_scoped_limit(
      "ulimit -St3 && { ulimit -St7 || :; } && ulimit -St hard && worker",
      SHELL_FLOW_SOFT_LIMIT_CPU, 4, UINT32_MAX);
  expect_scoped_limit(
      "ulimit -St3 && ( ulimit -St7 ) && ulimit -St hard && worker",
      SHELL_FLOW_SOFT_LIMIT_CPU, 4, UINT32_MAX);
  expect_scoped_limit(
      "ulimit -Ht9 && ulimit -St7 && ulimit -St3 && ulimit -St hard && worker",
      SHELL_FLOW_SOFT_LIMIT_CPU, 10, 10);
}

static void hard_cap_narrows_soft_limit_interval(void) {
  expect_scoped_limit("ulimit -Ht7 && worker", SHELL_FLOW_SOFT_LIMIT_CPU, 1, 8);
  expect_scoped_limit("ulimit -St3 && ulimit -Ht7 && worker",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 4, 4);
  expect_scoped_limit("ulimit -St9 && { ulimit -Ht7 || worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 10, 10);
}

static void scoped_limit_uses_shared_scope_ports(void) {
  const char source[] = "( true ); ( ulimit -S -c 0 && worker ); ( true )";
  static shell_dep_graph_t graph;
  shell_flow_graph_t cfg;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &cfg));
  unsigned enters = 0, restores = 0;
  for (uint16_t i = 0; i < cfg.point_count; ++i) {
    enters += cfg.points[i].kind == SHELL_FLOW_SCOPE_ENTRY;
    restores += cfg.points[i].kind == SHELL_FLOW_SCOPE_RESTORE;
  }
  CHECK(enters == 1 && restores == 2);
}

static void scoped_umask_and_limit_share_restore_ports(void) {
  const char source[] = "umask 022; ulimit -S -t 19 && { "
                        "( umask 077; ulimit -S -t 7 && worker ); inspect; }";
  static shell_dep_graph_t graph;
  shell_flow_graph_t cfg;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  shell_flow_schedule_t schedule;
  shell_flow_cpu_limit_index_t cpu;
  shell_flow_umask_index_t mask;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &cfg));
  unsigned enters = 0, restores = 0;
  for (uint16_t p = 0; p < cfg.point_count; ++p) {
    enters += cfg.points[p].kind == SHELL_FLOW_SCOPE_ENTRY;
    restores += cfg.points[p].kind == SHELL_FLOW_SCOPE_RESTORE;
  }
  CHECK(enters == 1 && restores == 2);
  shell_flow_forward_index(&cfg, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&cfg, &reached, &phases);
  shell_flow_schedule_build(&cfg, &reached, &schedule);
  shell_flow_cpu_limit_index_build(&graph, &cfg, &phases, &schedule, &cpu);
  shell_flow_umask_index_build_scheduled(&graph, &cfg, &phases, &schedule,
                                         &mask, NULL);
  unsigned checked = 0;
  for (uint16_t i = 0; i < phases.invocation_count; ++i) {
    uint8_t o = cfg.points[phases.invocation[i]].owner;
    const shell_dep_cmd_t *cmd = &graph.nodes[o].cmd;
    bool child =
        cmd->token_lens[0] == 6 && !memcmp(cmd->tokens[0], "worker", 6);
    bool parent =
        cmd->token_lens[0] == 7 && !memcmp(cmd->tokens[0], "inspect", 7);
    if (!child && !parent)
      continue;
    uint32_t bound = child ? 8u : 20u;
    CHECK(cpu.launch[o].lower == bound && cpu.launch[o].upper == bound);
    CHECK(mask.launch[o].set == (child ? 0077 : 0022));
    ++checked;
  }
  CHECK(checked == 2);
}

static void cpu_resource_relation_survives_joins_and_restores(void) {
  static const struct {
    const char *source;
    unsigned relation;
  } cases[] = {
      {"worker", SHELL_FLOW_RESOURCE_RELATION_EITHER},
      {"if probe; then ulimit -t 7; else ulimit -t 10; fi && worker",
       SHELL_FLOW_RESOURCE_AT_HARD},
      {"if probe; then ulimit -t 7 && ulimit -St6; else "
       "ulimit -t 10 && ulimit -St9; fi && worker",
       SHELL_FLOW_RESOURCE_BELOW_HARD},
      {"ulimit -St7 && ulimit -S -t hard && worker",
       SHELL_FLOW_RESOURCE_AT_HARD},
      {"ulimit -St7 && ulimit -H -t soft && worker",
       SHELL_FLOW_RESOURCE_AT_HARD},
      {"ulimit -t 9 && (ulimit -St7 && worker)",
       SHELL_FLOW_RESOURCE_BELOW_HARD},
      {"ulimit -t 9 && { (ulimit -St7); worker; }",
       SHELL_FLOW_RESOURCE_AT_HARD},
      {"ulimit -t 9 && { ulimit -St7 -c >status || worker; }",
       SHELL_FLOW_RESOURCE_RELATION_EITHER},
      {"ulimit -t 7 && ulimit -St8 && worker", 0},
  };
  static shell_dep_graph_t dep;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_schedule_t schedule;
    uint8_t relation[SHELL_DEP_MAX_NODES];
    shell_flow_soft_limit_index_t ordinary, with_relation;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    uint32_t seeds = shell_flow_soft_limit_seed_mask(&dep, &graph, &commands);
    shell_flow_resource_limit_index_build_relational(
        &dep, &graph, &commands, &schedule, seeds, SHELL_FLOW_SOFT_LIMIT_CPU,
        with_relation.launch, NULL, NULL, relation);
    shell_flow_soft_limit_index_build(&dep, &graph, &commands, &schedule, seeds,
                                      SHELL_FLOW_SOFT_LIMIT_CPU, &ordinary);
    CHECK(!memcmp(ordinary.launch, with_relation.launch,
                  dep.node_count * sizeof ordinary.launch[0]));
    unsigned found = 0;
    for (uint16_t j = 0; j < commands.invocation_count; ++j) {
      uint8_t owner = graph.points[commands.invocation[j]].owner;
      const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
      if (cmd->token_lens[0] != 6 || memcmp(cmd->tokens[0], "worker", 6))
        continue;
      if (relation[owner] != cases[i].relation)
        fprintf(stderr, "%s: relationship=%u expected=%u\n", source,
                relation[owner], cases[i].relation);
      CHECK(relation[owner] == cases[i].relation);
      ++found;
    }
    CHECK(found == 1);
  }
}

static void resource_headroom_keeps_pathwise_gaps(void) {
  static const struct {
    const char *source;
    uint32_t lower, upper;
  } cases[] = {
      {"worker >out", 1u, UINT32_MAX},
      {"if probe; then ulimit -t16 && ulimit -St8; else "
       "ulimit -t32 && ulimit -St24; fi && worker >out",
       9u, 9u},
      {"if probe; then ulimit -t16 && ulimit -St8; else "
       "ulimit -t32 && ulimit -St28; fi && worker >out",
       5u, 9u},
      {"ulimit -t16 && (ulimit -St8 && worker >out)", 9u, 9u},
      {"ulimit -t16 && { (ulimit -St8); worker >out; }", 1u, 1u},
      {"ulimit -t8 && ulimit -St16 && worker >out", 0u, 0u},
  };
  static shell_dep_graph_t dep;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_output_opens = true;
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const char *source = cases[i].source;
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_schedule_t schedule;
    shell_flow_soft_limit_index_t ordinary, with_headroom, launch, setup;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          &limits, &dep) == SHELL_DEP_OK);
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    uint32_t seeds = shell_flow_soft_limit_seed_mask(&dep, &graph, &commands);
    const shell_flow_resource_limit_outputs_t outputs = {
        .soft_launch = with_headroom.launch,
        .headroom_launch = launch.launch,
        .headroom_setup = setup.launch};
    shell_flow_resource_limit_index_build_outputs(
        &dep, &graph, &commands, &schedule, seeds, SHELL_FLOW_SOFT_LIMIT_CPU,
        &outputs);
    shell_flow_soft_limit_index_build(&dep, &graph, &commands, &schedule, seeds,
                                      SHELL_FLOW_SOFT_LIMIT_CPU, &ordinary);
    CHECK(!memcmp(ordinary.launch, with_headroom.launch,
                  dep.node_count * sizeof ordinary.launch[0]));
    unsigned found = 0;
    for (uint16_t j = 0; j < commands.invocation_count; ++j) {
      uint8_t owner = graph.points[commands.invocation[j]].owner;
      const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
      if (cmd->token_lens[0] != 6 || memcmp(cmd->tokens[0], "worker", 6))
        continue;
      CHECK(launch.launch[owner].lower == cases[i].lower);
      CHECK(launch.launch[owner].upper == cases[i].upper);
      CHECK(setup.launch[owner].lower == cases[i].lower);
      CHECK(setup.launch[owner].upper == cases[i].upper);
      ++found;
    }
    CHECK(found == 1u);
  }
}

static void numeric_umask_facts(void) {
  cpu_resource_relation_survives_joins_and_restores();
  resource_headroom_keeps_pathwise_gaps();
  scoped_umask_and_limit_share_restore_ports();
  scoped_limit_uses_shared_scope_ports();
  limit_queries_preserve_launch_state();
  hard_copy_preserves_soft_limit_minimum();
  soft_infinity_preserves_inherited_minimum();
  hard_bounds_follow_soft_copy_and_child_restore();
  hard_resource_updates_belong_to_their_child();
  explicit_soft_to_hard_copy_replaces_stale_cap();
  finite_soft_write_raises_proved_hard_minimum();
  pipeline_cohorts_share_parent_resource_limits();
  parent_launches_inherit_limits_and_mask_without_child_phases();
  hard_resource_limits_share_soft_flow();
  hard_cap_narrows_soft_limit_interval();
  expect_scoped_limit("ulimit -S -t 19 && { ( ulimit -S -t 7 ); worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 20, 20);
  expect_scoped_limit(
      "ulimit -S -t 7 && { ( ulimit -S -t 19 && exit 7 ) || worker; }",
      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("( ulimit -S -t 7 && { ( ulimit -S -t 19 ); worker; } )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("( ulimit -S -t 7 && { ulimit -S -t 19 && worker; } )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 20, 20);
  expect_scoped_limit(
      "( if probe; then ulimit -S -t 4; else ulimit -S -t 7; fi && worker )",
      SHELL_FLOW_SOFT_LIMIT_CPU, 5, 8);
  expect_scoped_limit("( ulimit -S -t 7 ); worker", SHELL_FLOW_SOFT_LIMIT_CPU,
                      1, UINT32_MAX);
  expect_scoped_limit("( ulimit -S -t 7; worker )", SHELL_FLOW_SOFT_LIMIT_CPU,
                      1, UINT32_MAX);
  expect_scoped_limit("ulimit -S -t 11 && ( ulimit -S -t 7; worker )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 12);
  expect_scoped_limit("( ulimit -S -c 0 && worker )",
                      SHELL_FLOW_SOFT_LIMIT_CORE, 1, 1);
  expect_scoped_limit("( ulimit -S -f 1 && worker )",
                      SHELL_FLOW_SOFT_LIMIT_FSIZE, 2, 2);
  expect_scoped_limit("ulimit -S -t 7 && ( ulimit -S -n 64 && worker )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit(
      "ulimit -S -t 7 && { ( ulimit -S -t 19 && true ) <fixture || worker; }",
      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("( builtin ulimit -S -t 7 && worker )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("( command -- ulimit -S -t 7 && worker )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("( command -p ulimit -S -n 64 && worker )",
                      SHELL_FLOW_SOFT_LIMIT_NOFILE, 65, 65);
  expect_scoped_limit("( builtin command -- ulimit -S -c 0 && worker )",
                      SHELL_FLOW_SOFT_LIMIT_CORE, 1, 1);
  expect_scoped_limit(
      "ulimit -S -t 11 && ( command -p ulimit -S -t 7 <config || worker )",
      SHELL_FLOW_SOFT_LIMIT_CPU, 12, 12);
  expect_scoped_limit(
      "ulimit -S -t 11 && ( builtin ulimit -S -t 7 <config && worker )",
      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("ulimit -S -t 7 && { ( ! command -- ulimit -S -t 19 && "
                      "exit 7 ) || worker; }",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("( ! builtin ulimit -S -t 7 || worker )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit(
      "ulimit -S -t 11 && ( ! command -- ulimit -S -t 7 <config && worker )",
      SHELL_FLOW_SOFT_LIMIT_CPU, 12, 12);
  expect_scoped_limit(
      "ulimit -S -t 7 && { ( command -- ulimit -S -t 19 >receipt ); worker; }",
      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("( if [[ -e ready ]]; then command -- ulimit -S -t 4; "
                      "else builtin ulimit -S -t 7; fi && worker )",
                      SHELL_FLOW_SOFT_LIMIT_CPU, 5, 8);
  expect_scoped_limit(
      "ulimit -S -t 7 && ( builtin ulimit -S -c 0 <config && worker )",
      SHELL_FLOW_SOFT_LIMIT_CPU, 8, 8);
  expect_scoped_limit("( ulimit -S -t 7 && worker )", SHELL_FLOW_SOFT_LIMIT_CPU,
                      8, 8);

  scoped_umask_places_restore_ports_only_for_mutations();
  static const struct {
    const char *source;
    uint16_t expected;
  } cases[] = {
      {"( umask 077; create )", 0077},
      {"umask 022; ( umask 077 ); create", 0022},
      {"umask 077; ( umask 000 ); create", 0077},
      {"umask 022; ( umask 077; exit 0 ); create", 0022},
      {"umask 077; ( umask 000; exit 7 ) || create", 0077},
      {"umask 077; ! ( umask 000; exit 7 ) && create", 0077},
      {"( umask 022; ( umask 077 ); create )", 0022},
      {"( umask 022; { umask 077; }; create )", 0077},
      {"( case x in x) umask 077;; esac; create )", 0077},
      {"( if [[ -e ready ]]; then umask 077; else umask 077; fi; create )",
       0077},
      {"( umask -- '0077' && create )", 0077},
      {"umask 077; ( umask 000; create ) <fixture", 0000},
      {"umask 077; ( umask 000; true ) <fixture || create", 0077},
      {"umask 027; ( ( umask 077; exit 7 ); true ); create", 0027},
      {"( umask 022; umask go=; create )", 0077},
      {"umask 007; ( umask g=o; create )", 0077},
      {"umask 077; ( umask go=r; create )", 0033},
      {"umask 777; ( umask u=rwx; create )", 0077},
      {"( umask 007; builtin umask g=o; create )", 0077},
      {"( command -p umask -- 077; create )", 0077},
      {"( umask 022; command -- umask go= && create )", 0077},
      {"umask 077; ( umask 000 <fixture || create )", 0077},
      {"umask 022; ( builtin umask 077 <fixture && create )", 0077},
      {"umask 077; ( umask 022 >vault ); create", 0077},
      {"( umask 022; umask -- go=; create )", 0077},
      {"umask 077; create", 0077},
      {"umask 000; create", 0000},
      {"umask -- '0077' && create", 0077},
      {"umask 0177; umask 0022; create", 0022},
      {"umask 077; umask -Sp; create", 0077},
      {"umask 077; umask 008; create", 0077},
      {"builtin umask 077; create", 0077},
      {"command -p umask 027; create", 0027},
      {"! umask 077 || create", 0077},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_umask_bits_t got = last_umask(cases[t].source);
    CHECK(got.set == cases[t].expected);
    CHECK(got.clear == (SHELL_DEP_UMASK_BITS ^ cases[t].expected));
  }
}

static void joined_umask_facts(void) {
  static const struct {
    const char *source;
    uint16_t set, clear;
  } cases[] = {
      {"create", 0, 0},
      {"umask go-rwx; create", 0077, 0000},
      {"umask ug+x; create", 0000, 0110},
      {"umask a-rx; create", 0555, 0000},
      {"umask +x; create", 0000, 0111},
      {"umask -- -x; create", 0111, 0000},
      {"umask 077; umask og+rx; create", 0022, 0755},
      {"if probe; then umask 077; else umask 177; fi; create", 077, 0600},
      {"if probe; then umask 022; else umask 077; fi; create", 022, 0700},
      {"probe && umask 077; create", 0, 0},
      {"umask 077; probe && umask 047; create", 047, 0700},
      {"umask 077; false && umask 000; create", 077, 0700},
      {"umask 077; umask u=rwx; create", 0077, 0700},
      {"umask o=; create", 0007, 0000},
      {"umask =rw; create", 0111, 0666},
      {"umask go-rwx+r; create", 0033, 0044},
      {"umask u=+r-w; create", 0300, 0400},
      {"umask u=rwx,go=; create", 0077, 0700},
      {"umask a=,u+rwx,g+r,o+w; create", 0035, 0742},
      {"umask go=,g=r; create", 0037, 0040},
      {"umask 215; umask u+,o-; create", 0215, 0562},
      {"umask go-rwx+; create", 0077, 0000},
      {"umask u+ && create", 0000, 0000},
      {"umask 077; umask g=u; create", 0007, 0770},
      {"umask g=u; create", 0000, 0000},
      {"umask g=u,o=; create", 0007, 0000},
      {"umask g=u,=rwx; create", 0000, 0777},
      {"umask 072; umask u=,g=u; create", 0702, 0075},
      {"umask 222; umask go=u,o+x; create", 0222, 0555},
      {"umask 077; umask u=,u=u; create", 0077, 0700},
      {"umask 077; umask -S 027; create", 0027, 0750},
      {"umask 077; umask -p 027; create", 0027, 0750},
      {"umask -pp 'go-rwx'; create", 0077, 0000},
      {"umask 077; umask -pS u=; create", 0777, 0},
      {"umask 077; umask g+u; create", 0, 0},
      {"umask 077; umask g=,g+u; create", 0007, 0770},
      {"umask 000; umask g-g; create", 0070, 0707},
      {"umask 022; umask u+u; create", 0022, 0755},
      {"umask 077; umask g=u,g-u; create", 0077, 0700},
      {"umask 777; umask g=,g+ur; create", 0737, 0040},
      {"umask 022; umask g-u; create", 0, 0},
      {"umask 077; umask go+rX; create", 0022, 0755},
      {"umask 777; umask go+rX; create", 0733, 0044},
      {"umask 000; umask go-X; create", 0011, 0766},
      {"umask 777; umask a+x,g=X; create", 0676, 0101},
      {"umask go-X; create", 0011, 0000},
      {"umask go+X; create", 0000, 0000},
      {"if probe; then umask 077; else umask 177; fi; umask go+X; create", 0066,
       0600},
      {"umask 077; umask g=ur; create", 0007, 0770},
      {"umask 777; umask g=ur; create", 0737, 0040},
      {"umask 777; umask g=ru; create", 0777, 0000},
      {"umask 777; umask g=urw; create", 0717, 0060},
      {"umask 777; umask g=uro; create", 0777, 0000},
      {"umask 777; umask a=guw; create", 0555, 0222},
      {"umask 777; umask o=ow; create", 0775, 0002},
      {"umask 077; umask u=rwx,go=,; create", 0077, 0700},
      {"umask 077; umask u=rwx,go=$mode; create", 0, 0},
      {"umask 077; ./umask 'go='; create", 0077, 0700},
      {"umask 077; umask 027 extra; create", 0027, 0750},
      {"umask 077; umask -- 027 -S; create", 0027, 0750},
      {"umask 022; command -- umask 'u=rwx,go=' -p; create", 0077, 0700},
      {"umask 077; umask -p 027 --help; create", 0027, 0750},
      {"umask 077; umask 027 \"$extra\"; create", 0, 0},
      {"umask 077; umask \"$mode\"; create", 0, 0},
      {"umask \"$mode\"; umask 027; create", 027, 0750},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_umask_bits_t got = last_umask(cases[t].source);
    CHECK(got.set == cases[t].set && got.clear == cases[t].clear);
  }
}

static void umask_setup_outcomes(void) {
  static const struct {
    const char *source;
    uint16_t set, clear;
  } cases[] = {
      {"umask 000; umask 077 <config && create", 077, 0700},
      {"umask 000; umask 077 <config || create", 000, 0777},
      {"umask 000; umask 077 -S <config && create", 077, 0700},
      {"umask 000; umask 077 extra <config || create", 000, 0777},
      {"umask 000; umask 077 <config; create", 000, 0700},
      {"umask 000; ! umask 077 <config || create", 077, 0700},
      {"umask 000; ! umask 077 <config && create", 000, 0777},
      {"umask 000; umask go= >first >second && create", 077, 0700},
      {"umask 000; umask go= >first >second || create", 000, 0777},
      {"umask 000; umask go= >first >second; create", 000, 0700},
      {"umask 000; ! umask go= >first >second || create", 077, 0700},
      {"umask 007; ! umask g=o >first >second && create", 007, 0770},
  };
  for (size_t t = 0; t < sizeof cases / sizeof *cases; ++t) {
    shell_flow_umask_bits_t got = last_umask(cases[t].source);
    CHECK(got.set == cases[t].set && got.clear == cases[t].clear);
  }
}

static void umask_branch_oracle(void) {
  /* All nine bits are exercised in default and alternative masks. Compute
   * the two concrete end values independently of the CFG and test both
   * their intersection and the complement of their union. */
  static const unsigned masks[] = {0000, 0007, 0070, 0700, 0215, 0752, 0777};
  for (size_t a = 0; a < sizeof masks / sizeof *masks; ++a)
    for (size_t b = 0; b < sizeof masks / sizeof *masks; ++b) {
      char source[112];
      int len =
          snprintf(source, sizeof source,
                   "if probe; then umask %03o; else umask %03o; fi; create",
                   masks[a], masks[b]);
      CHECK(len > 0 && (size_t)len < sizeof source);
      shell_flow_umask_bits_t got = last_umask(source);
      CHECK(got.set == (masks[a] & masks[b]));
      CHECK(got.clear == (SHELL_DEP_UMASK_BITS ^ (masks[a] | masks[b])));
    }
}

static unsigned mask_after_fixture(unsigned incoming, unsigned variant) {
  /* Compute these fixtures directly on concrete masks, independently of
   * the transfer compiler and the abstract state representation. */
  switch (variant) {
  case 0:
    return (incoming | 0077) & ~0400u;
  case 1:
    return (incoming & 0700u) | ((incoming >> 3) & 0070u) | 0007u;
  case 2:
    return (incoming & 0007u) * 0111u;
  default:
    return (incoming & 0707u) | ((incoming & 7u) << 3);
  }
}

static void symbolic_umask_branch_oracle(void) {
  static const char *const modes[] = {"go=,u+r", "g=u,o=", "a=o",
                                      "a=o,u=u,g=o"};
  static const unsigned masks[] = {0000, 0007, 0070, 0700, 0215, 0752, 0777};
  for (size_t op = 0; op < sizeof modes / sizeof *modes; ++op)
    for (size_t a = 0; a < sizeof masks / sizeof *masks; ++a)
      for (size_t b = 0; b < sizeof masks / sizeof *masks; ++b) {
        char source[128];
        int len = snprintf(source, sizeof source,
                           "if probe; then umask %03o; else umask %03o; "
                           "fi; umask %s; create",
                           masks[a], masks[b], modes[op]);
        CHECK(len > 0 && (size_t)len < sizeof source);
        unsigned x = mask_after_fixture(masks[a], (unsigned)op);
        unsigned y = mask_after_fixture(masks[b], (unsigned)op);
        shell_flow_umask_bits_t got = last_umask(source);
        CHECK(got.set == (x & y));
        CHECK(got.clear == (SHELL_DEP_UMASK_BITS ^ (x | y)));
      }
}

static void umask_preserves_scope(void) {
  shell_flow_umask_bits_t got = last_umask("umask 077; ./umask 000; create");
  CHECK(got.set == 077 && got.clear == 0700);
  got = last_umask("(umask 077); create");
  CHECK(!got.set && !got.clear);
  got = last_umask("( umask -p -- 077; create )");
  CHECK(got.set == 077 && got.clear == 0700);
  got = last_umask("umask 077; umask 000 | [[ x == x ]]; create");
  CHECK(got.set == 077 && got.clear == 0700);
  const char *const scripts[] = {
      "( umask \"$mode\"; create )",
      "( umask 077 | create )",
      "( builtin ulimit -S -t 7 <\"$config\"; create )",
      "( command -- ulimit -S -t 7 | create )",
      "( ulimit -H -f 64; create )",
      "( ulimit -f 64; create )",
      "( ulimit -S -t \"$value\"; create )",
      "umask 077 | create",
      "umask 077 & create",
      "time umask go-rwx; create",
      "print \"$(umask 077)\"; create",
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(!shell_flow_graph_build(&graph, &flow) && !flow.point_count);
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        CHECK(graph.nodes[j].cmd.status_umask == SHELL_DEP_UMASK_NONE);
  }
}

static void umask_certificate_boundary(void) {
  static const char source[] = "command -p umask 077; create";
  static shell_dep_graph_t graph;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  unsigned checked = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD)
      continue;
    uint32_t old = node->cmd.status_umask;
    node->cmd.status_umask = SHELL_DEP_UMASK_TRANSFER |
                             (0755u << SHELL_DEP_UMASK_CLEAR_SHIFT) | 022u;
    CHECK(!shell_dep_graph_validate(&graph).valid);
    node->cmd.status_umask = UINT32_MAX;
    CHECK(!shell_dep_graph_validate(&graph).valid);
    node->cmd.status_umask = old;
    ++checked;
  }
  CHECK(checked == 2 && shell_dep_graph_validate(&graph).valid);
}

static void pre_open_umask_projection(void) {
  static const char source[] = "umask 022; umask 077 >vault; create >other";
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  shell_flow_umask_index_t launches;
  shell_flow_umask_setup_index_t setup;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.invocation_count == 3 && phases.setup_count == 2);
  shell_flow_umask_index_build(&graph, &flow, &phases, NULL, &launches, &setup);
  const uint8_t setter = flow.points[phases.setup[0]].owner,
                creator = flow.points[phases.setup[1]].owner;
  CHECK(phases.setup_status[setter] == SHELL_FLOW_SETUP_REACHED);
  CHECK(phases.setup_status[creator] == SHELL_FLOW_SETUP_REACHED);
  CHECK(setup.setup[setter].set == 022 && setup.setup[setter].clear == 0755);
  CHECK(launches.launch[setter].set == 022);
  /* A failed open before the second setter can reach the creator with
   * the old mask. Only the common bits survive the join. */
  CHECK(setup.setup[creator].set == 022 && setup.setup[creator].clear == 0700);
  CHECK(launches.launch[creator].set == setup.setup[creator].set);
}

static void setup_coverage_classification(void) {
  static const char source[] = "true || emit hidden >out; emit live";
  static shell_dep_graph_t graph;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  CHECK(shell_flow_graph_build(&graph, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  CHECK(phases.setup_count == 0);
  unsigned skipped = 0;
  for (uint16_t p = 0; p < flow.point_count; ++p) {
    const shell_flow_point_t *point = &flow.points[p];
    if (point->kind == SHELL_FLOW_FILE_SETUP) {
      CHECK(phases.setup_status[point->owner] == SHELL_FLOW_SETUP_UNREACHED);
      CHECK(!shell_flow_point_contains(&reached, p));
      ++skipped;
    } else if (point->kind == SHELL_FLOW_INVOKE &&
               shell_flow_point_contains(&reached, p)) {
      CHECK(phases.setup_status[point->owner] == SHELL_FLOW_SETUP_UNMODELED);
    }
  }
  CHECK(skipped == 1);
}

static void redirect_only_setup(void) {
  const char *const scripts[] = {">vault", "! >vault", ">vault <config",
                                 "3>vault"};
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(flow.point_count == 5 && phases.setup_count == 1);
    CHECK(phases.invocation_count == 0 && phases.success_count == 0);
    const shell_flow_point_t *at = &flow.points[phases.setup[0]];
    CHECK(at->kind == SHELL_FLOW_FILE_SETUP && at->successor_count == 2);
    const shell_flow_point_t *completed = &flow.points[at->successor[0]];
    CHECK(completed->kind == SHELL_FLOW_SETUP_COMPLETE &&
          completed->owner == at->owner && completed->successor_count == 1u);
    CHECK(completed->successor[0] ==
          (t == 1 ? SHELL_FLOW_EXIT_FAILURE_ID : SHELL_FLOW_EXIT_SUCCESS_ID));
    CHECK(at->successor[1] ==
          (t == 1 ? SHELL_FLOW_EXIT_SUCCESS_ID : SHELL_FLOW_EXIT_FAILURE_ID));
  }
}

static void compound_setup_completes_before_dispatch(void) {
  const char *const scripts[] = {
      "{ true; } >a >b",
      "( true ) >a >b",
      "if true; then false; fi >a >b",
      "case build in release) false;; esac >a >b",
      "case \"$mode\" in a) true;; *) false;; esac >a >b",
      "case a in a) true;& *) false;; esac >a >b",
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached, failed;
    shell_flow_command_index_t phases;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(shell_flow_graph_build(&graph, &flow));
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    CHECK(phases.setup_count == 1u);
    uint16_t at = phases.setup[0];
    const shell_flow_point_t *setup = &flow.points[at];
    CHECK(graph.nodes[setup->owner].type == SHELL_NODE_GROUP);
    uint16_t complete = shell_flow_setup_completion_point(&flow, at);
    CHECK(complete != SHELL_FLOW_NO_POINT);
    CHECK(flow.points[complete].kind == SHELL_FLOW_SETUP_COMPLETE);
    shell_flow_forward_index(&flow, setup->successor[1], &failed);
    CHECK(!shell_flow_point_contains(&failed, complete));
    CHECK(shell_flow_point_contains(&failed, SHELL_FLOW_EXIT_FAILURE_ID));
    for (uint16_t j = 0; j < phases.invocation_count; ++j)
      CHECK(!shell_flow_point_contains(&failed, phases.invocation[j]));
  }
}

static void opaque_redirect_only_boundaries(void) {
  const char *const scripts[] = {"MODE=changed >vault", ">\"$name\"",
                                 "10>vault", "time >vault"};
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    shell_flow_graph_t flow;
    const char *src = scripts[t];
    CHECK(shellsplit_test_dep_graph_parse(src, strlen(src), "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    CHECK(!shell_flow_graph_build(&graph, &flow) && !flow.point_count);
    for (uint32_t j = 0; j < graph.node_count; ++j)
      if (graph.nodes[j].type == SHELL_NODE_CMD)
        CHECK(!graph.nodes[j].cmd.status_redirect_only);
  }
}

static void pre_open_branch_oracle(void) {
  static const unsigned masks[] = {0000, 0007, 0070, 0700, 0215, 0752, 0777};
  static shell_dep_graph_t graph;
  for (size_t a = 0; a < sizeof masks / sizeof *masks; ++a)
    for (size_t b = 0; b < sizeof masks / sizeof *masks; ++b) {
      char src[112];
      int len = snprintf(src, sizeof src,
                         "if probe; then umask %03o; "
                         "else umask %03o; fi; >vault",
                         masks[a], masks[b]);
      CHECK(len > 0 && (size_t)len < sizeof src);
      shell_flow_graph_t flow;
      shell_flow_point_set_t reached;
      shell_flow_command_index_t phases;
      shell_flow_umask_index_t launches;
      shell_flow_umask_setup_index_t setup;
      CHECK(shellsplit_test_dep_graph_parse(src, (size_t)len, "/project", NULL,
                                            &graph) == SHELL_DEP_OK);
      CHECK(shell_flow_graph_build(&graph, &flow));
      shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
      shell_flow_command_index_build(&flow, &reached, &phases);
      CHECK(phases.setup_count == 1 && phases.invocation_count == 3);
      shell_flow_umask_index_build(&graph, &flow, &phases, NULL, &launches,
                                   &setup);
      uint8_t owner = flow.points[phases.setup[0]].owner;
      CHECK(setup.setup[owner].set == (masks[a] & masks[b]));
      CHECK(setup.setup[owner].clear ==
            (SHELL_DEP_UMASK_BITS ^ (masks[a] | masks[b])));
    }
}

/* Compare both existing schedules on the same invocation set. */
static shell_flow_env_presence_t last_export(const char *source,
                                             const char *name) {
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  shell_flow_order_t order;
  shell_flow_env_index_t worklist, ordered;
  bool built = shell_flow_graph_build(&graph, &flow);
  if (!built)
    fprintf(stderr, "cannot build environment flow: %s\n", source);
  CHECK(built);
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  shell_flow_order_build(&flow, &reached, &order);
  CHECK(order.acyclic && phases.invocation_count);
  shell_flow_env_index_build(&graph, &flow, &phases, NULL, name, strlen(name),
                             &worklist);
  shell_flow_env_index_build(&graph, &flow, &phases, &order, name, strlen(name),
                             &ordered);
  CHECK(!memcmp(&worklist, &ordered, sizeof worklist));
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&flow, &reached, &schedule);
  shell_flow_env_index_t scheduled;
  shell_flow_env_index_build_scheduled(&graph, &flow, &phases, &schedule, name,
                                       strlen(name), &scheduled);
  CHECK(!memcmp(&worklist, &scheduled, sizeof worklist));
  shell_flow_env_index_build_scheduled(&graph, &flow, &phases, NULL, name,
                                       strlen(name), &scheduled);
  CHECK(!memcmp(&worklist, &scheduled, sizeof worklist));

  uint16_t at = phases.invocation[phases.invocation_count - 1u];
  const shell_dep_cmd_t *owner = &graph.nodes[flow.points[at].owner].cmd;
  CHECK(owner->effective_command_known);
  unsigned head = owner->effective_command_token;
  CHECK(owner->token_lens[head] == 5 &&
        !memcmp(owner->tokens[head], "build", 5));
  CHECK(owner->status_env == SHELL_DEP_ENV_EXTERNAL ||
        owner->effective_exec_environment != SHELL_DEP_EXEC_ENV_UNPROVED);
  shell_flow_env_value_index_t exact;
  shell_flow_env_value_index_build(&graph, &flow, &phases, &schedule, name,
                                   strlen(name), &exact);
  CHECK(shell_flow_env_value_presence(&exact, flow.points[at].owner) ==
        worklist.launch[flow.points[at].owner]);
  return (shell_flow_env_presence_t)worklist.launch[flow.points[at].owner];
}

/* Only the back edge is synthetic. Reuse actual parsed command metadata
 * and setup/return phases. This tests the flow tier, not loop admission. */
static void launch_back_edge(const shell_dep_graph_t *dep,
                             shell_flow_graph_t *flow, const char *reenter) {
  uint16_t at = SHELL_FLOW_NO_POINT;
  size_t len = strlen(reenter);
  for (uint16_t p = 0; p < flow->point_count; ++p) {
    const shell_flow_point_t *point = &flow->points[p];
    if (point->kind != SHELL_FLOW_INVOKE &&
        point->kind != SHELL_FLOW_FILE_SETUP)
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
    if (cmd->token_count && cmd->token_lens[0] == len &&
        !memcmp(cmd->tokens[0], reenter, len)) {
      at = p;
      break;
    }
  }
  CHECK(at != SHELL_FLOW_NO_POINT && flow->point_count < SHELL_FLOW_MAX_POINTS);
  uint16_t branch = flow->point_count++;
  bool patched = false;
  for (uint16_t p = 0; p < branch; ++p)
    for (uint8_t e = 0; e < flow->points[p].successor_count; ++e)
      if (flow->points[p].successor[e] == SHELL_FLOW_EXIT_SUCCESS_ID) {
        flow->points[p].successor[e] = branch;
        patched = true;
      }
  CHECK(patched);
  flow->points[branch] =
      (shell_flow_point_t){.kind = SHELL_FLOW_ROUTE,
                           .owner = SHELL_FLOW_NO_OWNER,
                           .successor_count = 2,
                           .successor = {SHELL_FLOW_EXIT_SUCCESS_ID, at}};
}

static uint8_t launch_named(const shell_dep_graph_t *dep,
                            const shell_flow_graph_t *flow,
                            const shell_flow_command_index_t *phases,
                            const char *name) {
  size_t n = strlen(name);
  for (uint16_t j = 0; j < phases->invocation_count; ++j) {
    uint8_t owner = flow->points[phases->invocation[j]].owner;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    if (cmd->token_lens[0] == n && !memcmp(cmd->tokens[0], name, n))
      return owner;
  }
  CHECK(false);
  return SHELL_FLOW_NO_OWNER;
}

static shell_flow_env_presence_t cyclic_export(const char *source,
                                               const char *reenter) {
  static shell_dep_graph_t dep;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        &limits, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  shell_flow_schedule_t schedule;
  CHECK(shell_flow_graph_build(&dep, &flow));
  launch_back_edge(&dep, &flow, reenter);
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  shell_flow_schedule_build(&flow, &reached, &schedule);
  CHECK(!schedule.acyclic);
  shell_flow_env_index_t plain, scheduled;
  shell_flow_env_index_build(&dep, &flow, &phases, NULL, "TRACK", 5, &plain);
  shell_flow_env_index_build_scheduled(&dep, &flow, &phases, &schedule, "TRACK",
                                       5, &scheduled);
  CHECK(!memcmp(&plain, &scheduled, sizeof plain));
  return plain.launch[launch_named(&dep, &flow, &phases, "build")];
}

static void env_cycle_join(void) {
  CHECK(cyclic_export("unset -v TRACK && { build; export TRACK=demo; }",
                      "build") == SHELL_FLOW_ENV_UNKNOWN);
}

static void env_cycle_reset(void) {

  CHECK(cyclic_export("unset -v TRACK && { build; export TRACK=demo; }",
                      "unset") == SHELL_FLOW_ENV_ABSENT);
}

static void env_cycle_other_name(void) {

  CHECK(cyclic_export("unset -v TRACK && { build; export OTHER=demo; }",
                      "build") == SHELL_FLOW_ENV_ABSENT);
}

static void env_cycle_opaque(void) {
  /* An over-limit list is still opaque even though a bounded list is not. */
  CHECK(cyclic_export("unset -v TRACK && { build; export -n TRACK A B C D; }",
                      "build") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(cyclic_export("unset -v TRACK && { build; export -n TRACK A B C D; }",
                      "unset") == SHELL_FLOW_ENV_ABSENT);
  CHECK(cyclic_export("unset -v TRACK && { build; export -n TRACK OTHER; }",
                      "build") == SHELL_FLOW_ENV_ABSENT);
  CHECK(cyclic_export(
            "unset -v TRACK && { build; export -n TRACK OTHER || true; }",
            "build") == SHELL_FLOW_ENV_UNKNOWN);
}

static void env_cycle_pipeline(void) {

  CHECK(cyclic_export("unset -v TRACK && { build; probe | [[ -n ok ]]; }",
                      "build") == SHELL_FLOW_ENV_ABSENT);
}

static void env_cycle_setup(void) {

  CHECK(cyclic_export(
            "unset -v TRACK && { build; export TRACK=demo >log || true; }",
            "build") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(cyclic_export(
            "unset -v TRACK && { build; export TRACK=demo >log || true; }",
            "unset") == SHELL_FLOW_ENV_ABSENT);
}

static void cyclic_mask(const char *source, const char *reenter,
                        shell_flow_umask_bits_t launch_expected,
                        const shell_flow_umask_bits_t *setup_expected) {
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&dep).valid);
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  shell_flow_schedule_t schedule;
  CHECK(shell_flow_graph_build(&dep, &flow));
  launch_back_edge(&dep, &flow, reenter);
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &phases);
  shell_flow_schedule_build(&flow, &reached, &schedule);
  CHECK(!schedule.acyclic);
  shell_flow_umask_index_t plain, scheduled;
  shell_flow_umask_setup_index_t plain_setup, scheduled_setup;
  shell_flow_umask_index_build(&dep, &flow, &phases, NULL, &plain,
                               &plain_setup);
  shell_flow_umask_index_build_scheduled(&dep, &flow, &phases, &schedule,
                                         &scheduled, &scheduled_setup);
  for (uint16_t j = 0; j < phases.invocation_count; ++j) {
    uint8_t owner = flow.points[phases.invocation[j]].owner;
    CHECK(plain.launch[owner].set == scheduled.launch[owner].set);
    CHECK(plain.launch[owner].clear == scheduled.launch[owner].clear);
  }
  for (uint16_t j = 0; j < phases.setup_count; ++j) {
    uint8_t owner = flow.points[phases.setup[j]].owner;
    CHECK(plain_setup.setup[owner].set == scheduled_setup.setup[owner].set);
    CHECK(plain_setup.setup[owner].clear == scheduled_setup.setup[owner].clear);
  }
  uint8_t target = launch_named(&dep, &flow, &phases, "create");
  CHECK(plain.launch[target].set == launch_expected.set);
  CHECK(plain.launch[target].clear == launch_expected.clear);
  if (setup_expected) {
    CHECK(phases.setup_status[target] == SHELL_FLOW_SETUP_REACHED);
    CHECK(plain_setup.setup[target].set == setup_expected->set);
    CHECK(plain_setup.setup[target].clear == setup_expected->clear);
  }
}

static void mask_cycle_join(void) {
  cyclic_mask("umask 077 && { create; umask 022; }", "create",
              (shell_flow_umask_bits_t){022, 0700}, NULL);
}

static void mask_cycle_reset(void) {

  cyclic_mask("umask 077 && { create; umask 022; }", "umask",
              (shell_flow_umask_bits_t){077, 0700}, NULL);
}

static void mask_cycle_copy(void) {

  cyclic_mask("umask 007 && { create; umask g=o; }", "create",
              (shell_flow_umask_bits_t){007, 0700}, NULL);
}

static void mask_cycle_open(void) {

  const shell_flow_umask_bits_t expected = {022, 0700};
  cyclic_mask("umask 077 && { create >receipt; umask 022; }", "create",
              expected, &expected);
}

static void mask_cycle_reporting(void) {
  cyclic_mask("umask 077 && { create; umask -S 022; }", "create",
              (shell_flow_umask_bits_t){022, 0700}, NULL);
}

static void budget_from_inner_component(void) {

  shell_flow_graph_t graph = {
      .point_count = 6,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {2}, .successor_count = 1},
                 {.successor = {2, 3}, .successor_count = 2},
                 {.successor = {4}, .successor_count = 1},
                 {.successor = {5}, .successor_count = 1}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  uint8_t labels[] = {1, 2, 0, 3, 0, 4};
  CHECK(shell_flow_label_third_distinct_components(
            &graph, &schedule.components, 2, labels) == SHELL_FLOW_NO_POINT);
  labels[4] = 5;
  CHECK(shell_flow_label_third_distinct_components(&graph, &schedule.components,
                                                   2, labels) == 5);
}

static void env_cycle_unreached_setter(void) {

  CHECK(cyclic_export(
            "unset -v TRACK && { build; false && export TRACK=demo; true; }",
            "build") == SHELL_FLOW_ENV_ABSENT);
}

static void mask_cycle_copy_class(void) {

  cyclic_mask("umask 022 && { create; umask u=g; }", "create",
              (shell_flow_umask_bits_t){022, 0555}, NULL);
}

static void wrapped_export_command(void) {

  CHECK(last_export("command -- export TRACK=demo && build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("command -- export OTHER=demo && build", "TRACK") ==
        SHELL_FLOW_ENV_UNKNOWN);
}

static void wrapped_export_builtin(void) {

  CHECK(last_export("builtin export TRACK='demo text' && build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
}

static void wrapped_export_nested(void) {

  CHECK(last_export("builtin command -p command -- export TRACK=demo && build",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
}

static void wrapped_unset_default_path(void) {

  CHECK(last_export("export TRACK=demo && command -p unset -v TRACK && build",
                    "TRACK") == SHELL_FLOW_ENV_ABSENT);
  CHECK(
      last_export("export TRACK=demo && command -p unset -v TRACKING && build",
                  "TRACK") == SHELL_FLOW_ENV_PRESENT);
}

static void wrapped_unexport_builtin(void) {

  CHECK(last_export("export TRACK=demo && builtin export -n TRACK && build",
                    "TRACK") == SHELL_FLOW_ENV_ABSENT);
}

static void wrapped_export_setup(void) {

  CHECK(last_export("unset -v TRACK && command export TRACK=demo >log || build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("command export TRACK=demo >log && build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
}

static void wrapped_transfer_negation(void) {

  CHECK(last_export("! command export TRACK=demo >log || build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("! builtin unset -v TRACK || build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
}

static void wrapped_export_branch_join(void) {

  CHECK(last_export("if probe; then command export TRACK=first; else "
                    "builtin command export TRACK=second; fi && build",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("if probe; then command export TRACK=demo; else "
                    "builtin unset -v TRACK; fi && build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
}

static uint16_t wrapper_env_fact(const char *source, bool capture) {
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = capture;
  shell_dep_error_t parsed = shellsplit_test_dep_graph_parse(
      source, strlen(source), "/project", &limits, &graph);
  if (parsed != SHELL_DEP_OK)
    fprintf(stderr, "cannot parse environment fixture: %s (%d)\n", source,
            parsed);
  CHECK(parsed == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  for (uint32_t j = 0; j < graph.node_count; ++j)
    if (graph.nodes[j].type == SHELL_NODE_CMD)
      return shell_dep_env_operation(graph.nodes[j].cmd.status_env);
  CHECK(false);
  return 0;
}

static void wrapped_env_query_no_transfer(void) {

  CHECK(wrapper_env_fact("command -v export", true) == 0);
  CHECK(wrapper_env_fact("command -V unset", true) == 0);
}

static void wrapped_env_dynamic_boundary(void) {

  CHECK(wrapper_env_fact("command export TRACK=$value", true) == 0);
  CHECK(wrapper_env_fact("builtin unset -v \"$name\"", true) == 0);
  CHECK(wrapper_env_fact("command \"$builtin\" TRACK=demo", true) == 0);
  CHECK(wrapper_env_fact("export TRACK=demo OTHER=$value", true) == 0);
  CHECK(wrapper_env_fact("export TRACK=demo OTHER+=x", true) == 0);
  CHECK(wrapper_env_fact("export TRACK=demo PATH=$candidate", true) == 0);
  CHECK(wrapper_env_fact("export TRACK=demo IFS=:", true) == 0);
  CHECK(wrapper_env_fact("export -n TRACK -p", true) == 0);
  CHECK(wrapper_env_fact("unset -v TRACK \"$name\"", true) == 0);
}

static void wrapped_env_external_boundary(void) {

  CHECK(wrapper_env_fact("command ./export TRACK=demo", true) == 0);
  CHECK(wrapper_env_fact("exec export TRACK=demo", true) == 0);
}

static void wrapped_env_bounded_forms(void) {

  CHECK(wrapper_env_fact("builtin export -p -n -- TRACK OTHER", true) ==
        SHELL_DEP_ENV_REMOVE_EXPORT);
  CHECK(wrapper_env_fact("command export -p -p -- TRACK=demo", true) ==
        SHELL_DEP_ENV_EXPORT);
  CHECK(wrapper_env_fact("export -p -p -- TRACK=demo", false) == 0);
  CHECK(wrapper_env_fact("export -p -n -- -- TRACK", true) == 0);
  CHECK(wrapper_env_fact("export -p -n -- A B C D E", true) == 0);
  CHECK(wrapper_env_fact("builtin declare -gx -- TRACK=demo", true) ==
        SHELL_DEP_ENV_EXPORT);
  CHECK(wrapper_env_fact("command typeset +x -g TRACK", true) ==
        SHELL_DEP_ENV_REMOVE_EXPORT);
  CHECK(wrapper_env_fact("declare -g -x +x TRACK=demo", true) == 0);
  CHECK(wrapper_env_fact("declare -g TRACK=demo", true) == 0);
  CHECK(wrapper_env_fact("builtin export -n TRACK OTHER", true) ==
        SHELL_DEP_ENV_REMOVE_EXPORT);
  CHECK(wrapper_env_fact("command export TRACK=demo OTHER=value", true) ==
        SHELL_DEP_ENV_EXPORT);
  CHECK(wrapper_env_fact("export TRACK=demo OTHER", true) ==
        SHELL_DEP_ENV_EXPORT);
  CHECK(wrapper_env_fact("builtin unset -v TRACK OTHER", true) ==
        SHELL_DEP_ENV_UNSET);
  CHECK(wrapper_env_fact("command unset -- TRACK", true) ==
        SHELL_DEP_ENV_UNSET);
  CHECK(wrapper_env_fact("command unset -- -v TRACK", true) == 0);
  CHECK(wrapper_env_fact("command export PATH=bin", true) ==
        SHELL_DEP_ENV_EXPORT);
  CHECK(wrapper_env_fact("export TRACK=demo PATH=bin", true) ==
        SHELL_DEP_ENV_EXPORT);
  CHECK(wrapper_env_fact("builtin unset -v PATH", true) == SHELL_DEP_ENV_UNSET);
  CHECK(wrapper_env_fact("export A=x B=x C=x D=x", true) ==
        SHELL_DEP_ENV_EXPORT);
  CHECK(wrapper_env_fact("export A=x B=x C=x D=x E=x", true) == 0);
  CHECK(wrapper_env_fact("export -n A B C D", true) ==
        SHELL_DEP_ENV_REMOVE_EXPORT);
  CHECK(wrapper_env_fact("export -n A B C D E", true) == 0);
  CHECK(wrapper_env_fact("unset -v A B C D", true) == SHELL_DEP_ENV_UNSET);
  CHECK(wrapper_env_fact("unset -v A B C D E", true) == 0);
}

static void wrapped_env_scope_boundary(void) {

  /* A synchronous child establishes its own transfer. The restore port,
   * not absence of a local certificate, prevents escape to the parent. */
  CHECK(wrapper_env_fact("(command export TRACK=demo)", true) ==
        SHELL_DEP_ENV_EXPORT);
  CHECK(wrapper_env_fact("(command export TRACK=demo)", false) == 0);
  CHECK(wrapper_env_fact("(command export TRACK=$value)", true) == 0);
  CHECK(wrapper_env_fact("command export TRACK=demo | true", true) == 0);
  CHECK(wrapper_env_fact("command export TRACK=demo &", true) == 0);
  /* A temporary prefix can be restored after the builtin returns. A
   * retained prefix document is not the builtin's assignment operand. */
  static const char source[] = "TRACK=local command export -n TRACK && build";
  static shell_dep_graph_t graph;
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  shell_flow_graph_t flow;
  CHECK(!shell_flow_graph_build(&graph, &flow));
}

static void wrapped_env_capture_boundary(void) {

  CHECK(wrapper_env_fact("command export TRACK=demo", false) == 0);
  CHECK(wrapper_env_fact("command export TRACK=demo", true) ==
        SHELL_DEP_ENV_EXPORT);
}

static void wrapped_mask_opaque_then_reset(void) {

  shell_flow_umask_bits_t got =
      last_umask("umask 077; command -p umask -S 022; create");
  CHECK(got.set == 022 && got.clear == 0755);
  got = last_umask("umask 077; builtin umask -S 027 || create");
  CHECK(got.set == 027 && got.clear == 0750);
  got = last_umask("umask 077; builtin umask -S 027 && create");
  CHECK(got.set == 027 && got.clear == 0750);
  got = last_umask("command -p umask -S 022; builtin umask 077; create");
  CHECK(got.set == 077 && got.clear == 0700);
}

static void wrapped_mask_redirect_failure(void) {

  shell_flow_umask_bits_t got =
      last_umask("umask 077; command -p umask -S 022 >log; create");
  CHECK(got.set == 022 && got.clear == 0700);
  got = last_umask("umask 077; command -p umask -S 022 >log || create");
  CHECK(got.set == 022 && got.clear == 0700);
  got = last_umask("umask 077; builtin umask 022 >log || create");
  CHECK(got.set == 077 && got.clear == 0700);
}

static void exec_entry_and_child_environments_are_independent(void) {
  static shell_dep_graph_t dep;
  static const char *const scripts[] = {
      "export TRACK=/approved/bin && TRACK=/local/bin command exec -c build",
      "unset -v TRACK && exec -c /approved/bin/build",
  };
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  for (size_t j = 0; j < sizeof scripts / sizeof *scripts; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[j], strlen(scripts[j]),
                                          "/project", &limits,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t flow;
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    shell_flow_schedule_t schedule;
    bool built = shell_flow_graph_build(&dep, &flow);
    if (!built)
      fprintf(stderr, "cannot build exec entry flow: %s\n", scripts[j]);
    CHECK(built);
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&flow, &reached, &phases);
    shell_flow_schedule_build(&flow, &reached, &schedule);
    CHECK(phases.invocation_count == 2);
    uint8_t owner = flow.points[phases.invocation[1]].owner;
    shell_flow_env_value_index_t entry, launch;
    for (unsigned mode = 0; mode < 2; ++mode) {
      const shell_flow_schedule_t *ordered = mode ? &schedule : NULL;
      shell_flow_env_exec_entry_value_index_build(&dep, &flow, &phases, ordered,
                                                  "TRACK", 5, &entry);
      shell_flow_env_value_index_build(&dep, &flow, &phases, ordered, "TRACK",
                                       5, &launch);
      CHECK(shell_flow_env_value_presence(&launch, owner) ==
            SHELL_FLOW_ENV_ABSENT);
      CHECK(shell_flow_env_value_presence(
                &entry, flow.points[phases.invocation[0]].owner) ==
            SHELL_FLOW_ENV_UNKNOWN);
      if (j == 0) {
        const char *value;
        size_t length;
        CHECK(shell_flow_env_known_value(&entry, owner, &value, &length));
        CHECK(length == sizeof("/approved/bin") - 1u &&
              !memcmp(value, "/approved/bin", length));
      } else {
        CHECK(shell_flow_env_value_presence(&entry, owner) ==
              SHELL_FLOW_ENV_ABSENT);
      }
    }
  }
}

static void searched_launch_environment(void) {
  CHECK(last_export("TRACK=demo command exec -c -- build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && TRACK=local exec -c build",
                    "TRACK") == SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("exec -c build", "TRACK") == SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && exec -c build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && command -- exec build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("unset -v TRACK && builtin exec -a -c build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && command -p exec -c build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && exec build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("unset -v TRACK && exec -a -c build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("if probe; then export TRACK=demo; else unset -v TRACK; "
                    "fi && exec -- build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("export TRACK=demo && command -- build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("unset -v TRACK && builtin command -- build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("unset -v TRACK && command -- inspect >receipt; build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("unset -v TRACK && command -- inspect >receipt && build",
                    "TRACK") == SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && command -- inspect; command build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export(
            "export TRACK=demo && { command -- inspect >receipt; } && build",
            "TRACK") == SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("export TRACK=demo; command -p build", "TRACK") ==
        SHELL_FLOW_ENV_UNKNOWN);
}

static void env_join_and_key_isolation(void) {
  CHECK(last_export("if probe; then export TRACK=first; else "
                    "export TRACK=second; fi && build",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("if probe; then export TRACK=demo; else "
                    "unset -v TRACK; fi && build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("if probe; then export -n TRACK; else "
                    "unset -v TRACK; fi && build",
                    "TRACK") == SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && unset -v OTHER && ! false && build",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("unset -v TRACK && export TRACK_MORE=demo && build",
                    "TRACK") == SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && build", "OTHER") ==
        SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("unset -v TRACK && builtin true && build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && export TRACK_MORE=x OTHER=y && build",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("export TRACK=demo && unset -v TRACK_MORE OTHER && build",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export(
            "export TRACK=demo && { export -n TRACK_MORE OTHER || build; }",
            "TRACK") == SHELL_FLOW_ENV_PRESENT);
}

static void env_redirection_and_inversion(void) {
  CHECK(last_export("unset -v TRACK && export TRACK=demo >log || build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("export TRACK=demo >log && build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("! export TRACK=demo >log || build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("export TRACK=demo && : >log; build", "TRACK") ==
        SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("export OTHER=demo TRACK=demo <fixture && build",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("export OTHER=demo TRACK=demo <fixture || build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("! export OTHER=demo TRACK=demo <fixture || build",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
}

static void env_opaque_state_boundaries(void) {
  CHECK(last_export("export TRACK=demo && command unset -f -- TRACK && build",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("export TRACK=demo && { export -p -f TRACK; build; }",
                    "TRACK") == SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("unset TRACK && { readonly -f TRACK; build; }", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && unset -fv TRACK; build", "TRACK") ==
        SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("export TRACK=demo && export -f TRACK=other; build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("export TRACK=demo && export -n TRACK OTHER; build",
                    "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("unset -v TRACK && printf '%n' TRACK && build", "TRACK") ==
        SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("unset -v TRACK && printf '%s' note && build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo && ./export TRACK && build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("export TRACK=demo && build TRACK=ignored", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
}

static void env_certificate_boundary(void) {
  static shell_dep_graph_t graph;
  static const char source[] = "export TRACK=literal && build";
  shell_dep_limits_t limits = SHELL_DEP_LIMITS_DEFAULT;
  limits.capture_launch_env = true;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        &limits, &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  unsigned checked = 0;
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD || !node->cmd.status_env)
      continue;
    uint16_t old = node->cmd.status_env;
    node->cmd.status_env = SHELL_DEP_ENV_UNSET | 1u;
    CHECK(!shell_dep_graph_validate(&graph).valid);
    node->cmd.status_env = old;
    ++checked;
  }
  CHECK(checked == 2 && shell_dep_graph_validate(&graph).valid);
  static const char indexed[] = "export -p -p -- TRACK=literal && build";
  CHECK(shellsplit_test_dep_graph_parse(indexed, sizeof indexed - 1u,
                                        "/project", &limits,
                                        &graph) == SHELL_DEP_OK);
  CHECK(shell_dep_graph_validate(&graph).valid);
  for (uint32_t i = 0; i < graph.node_count; ++i) {
    shell_dep_node_t *node = &graph.nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        !shell_dep_env_is_indexed(node->cmd.status_env))
      continue;
    uint16_t old = node->cmd.status_env;
    CHECK(shell_dep_env_operand_index(&node->cmd, old) == 4u);
    node->cmd.status_env ^= 1u;
    CHECK(!shell_dep_graph_validate(&graph).valid);
    node->cmd.status_env = old;
    ++checked;
  }
  CHECK(checked == 3 && shell_dep_graph_validate(&graph).valid);
}

static void env_setter_routes(void) {
  CHECK(last_export("build", "TRACK") == SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("export TRACK=demo && build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("export TRACK='' && build", "TRACK") ==
        SHELL_FLOW_ENV_PRESENT);
  CHECK(last_export("export -n TRACK && build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("unset -v TRACK && build", "TRACK") ==
        SHELL_FLOW_ENV_ABSENT);
  CHECK(last_export("export TRACK=demo; build", "TRACK") ==
        SHELL_FLOW_ENV_UNKNOWN);
  CHECK(last_export("unset -v TRACK; build", "TRACK") ==
        SHELL_FLOW_ENV_UNKNOWN);
}

/* A copy refers to the old resource, not to the slot that held it.
 * Check both owner kinds and both orders of the resource replacement. */
static void rebound_input_alias_keeps_bytes(void) {
  static const char *const scripts[] = {
      "worker 8<<<old 0<&8 8<input",
      "worker 8<input 0<&8 8<<<old",
      "{ worker; } 8<<<old 0<&8 8<input",
      "{ worker; } 8<input 0<&8 8<<<old",
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[t], strlen(scripts[t]),
                                          "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    unsigned matched = 0;
    for (uint32_t j = 0; j < graph.edge_count; ++j) {
      const shell_dep_edge_t *edge = &graph.edges[j];
      const shell_dep_node_t *from = &graph.nodes[edge->from];
      if (edge->type != SHELL_EDGE_READ || from->type != SHELL_NODE_DOC ||
          (edge->target_fd != 0 && edge->target_fd != 8))
        continue;
      const bool from_document = (t % 2 == 0) == (edge->target_fd == 0);
      if (from_document) {
        CHECK(from->doc.kind == SHELL_DOC_HERESTRING);
        CHECK(from->doc.value_len == 3 && !memcmp(from->doc.value, "old", 3));
      } else {
        CHECK(from->doc.kind == SHELL_DOC_FILE);
        CHECK(from->doc.path_len == 5 && !memcmp(from->doc.path, "input", 5));
      }
      CHECK(graph.nodes[edge->to].type ==
            (t < 2 ? SHELL_NODE_CMD : SHELL_NODE_GROUP));
      ++matched;
    }
    CHECK(matched == 2);
  }
}

/* An overwritten input no longer supplies bytes, but its earlier open
 * can fail and must remain visible to callers of the effect graph. */
static void rebound_input_preserves_open_attempt(void) {
  static const char *const scripts[] = {
      "worker <input <<<last",
      "{ worker; } <input <<<last",
      "worker <<<last <input",
      "{ worker; } <<<last <input",
  };
  static shell_dep_graph_t graph;
  for (size_t t = 0; t < sizeof scripts / sizeof *scripts; ++t) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[t], strlen(scripts[t]),
                                          "/project", NULL,
                                          &graph) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&graph).valid);
    unsigned kept = 0, replaced = 0;
    for (uint32_t j = 0; j < graph.edge_count; ++j) {
      const shell_dep_edge_t *edge = &graph.edges[j];
      const shell_dep_node_t *from = &graph.nodes[edge->from];
      if (edge->target_fd != 0 || from->type != SHELL_NODE_DOC)
        continue;
      CHECK(from->doc.kind == SHELL_DOC_FILE ||
            from->doc.kind == SHELL_DOC_HERESTRING);
      const bool is_latest =
          (t < 2) == (from->doc.kind == SHELL_DOC_HERESTRING);
      if (is_latest) {
        CHECK(edge->type == SHELL_EDGE_READ);
        CHECK(!(from->doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT));
        ++kept;
      } else {
        CHECK(edge->type == SHELL_EDGE_FD_OPEN);
        CHECK(from->doc.flags & SHELL_DEP_DOC_FLAG_TRANSIENT);
        ++replaced;
      }
    }
    CHECK(kept == 1 && replaced == 1);
  }
}

static void conflict_inner_start(void) {
  shell_flow_graph_t graph = {
      .point_count = 3,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1, 2}, .successor_count = 2},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  const uint8_t labels[] = {1, 0, 2};
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 1,
                                             labels) == SHELL_FLOW_NO_POINT);
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 0,
                                             labels) == 2);
}

static void conflict_same_label_loop(void) {
  shell_flow_graph_t graph = {
      .point_count = 3,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1, 2}, .successor_count = 2},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  const uint8_t labels[] = {253, 253, 253};
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 0,
                                             labels) == SHELL_FLOW_NO_POINT);
}

static void conflict_alternative_cycle(void) {
  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {3, 4}, .successor_count = 2},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  const uint8_t labels[] = {0, 1, 2, 0, 0};
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 0,
                                             labels) == SHELL_FLOW_NO_POINT);
}

static void conflict_target_after_join(void) {
  shell_flow_graph_t graph = {
      .point_count = 6,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {4}, .successor_count = 1},
                 {.successor = {3, 5}, .successor_count = 2},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  const uint8_t labels[] = {0, 1, 2, 0, 0, 1};
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 0,
                                             labels) == 5);
}

static void conflict_zero_inside_component(void) {
  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {2}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {1, 4}, .successor_count = 2},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  const uint8_t labels[] = {2, 0, 0, 1, 0};
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 0,
                                             labels) == 3);
}

static void conflict_skips_sibling_component(void) {
  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {1, 3}, .successor_count = 2},
                 {.successor = {2, 4}, .successor_count = 2},
                 {.successor_count = 0},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  const uint8_t labels[] = {0, 3, 1, 0, 2};
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 1,
                                             labels) == SHELL_FLOW_NO_POINT);
}

static void sparse_component_activation_crosses_summary_words(void) {
  shell_flow_graph_t graph = {.point_count = 162};
  graph.points[0] =
      (shell_flow_point_t){.successor = {1, 160}, .successor_count = 2};
  for (uint16_t id = 1; id < 159; ++id)
    graph.points[id] =
        (shell_flow_point_t){.successor = {id + 1u}, .successor_count = 1};
  graph.points[159] =
      (shell_flow_point_t){.successor = {161}, .successor_count = 1};
  graph.points[160] =
      (shell_flow_point_t){.successor = {160, 161}, .successor_count = 2};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_components_t index;
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(index.component[160] - index.component[161] > 64);
  uint8_t labels[162] = {[160] = 1, [161] = 2};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  CHECK(shell_flow_label_conflict_components(&graph, &index, 160, labels) ==
        161);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_ACTIVATE) == 2);
#endif

  /* The reverse walk starts in the first sink. An unrelated long
   * sibling lies between that sink and its sole predecessor. */
  graph.points[0].successor[1] = 2;
  graph.points[1].successor_count = 0;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(index.component[0] - index.component[1] > 64);
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build(&graph, &reverse);
  shell_flow_point_set_t exits = {0};
  shell_flow_point_insert(&exits, 1);
  uint8_t observe[162] = {[0] = 1}, stop[162] = {0};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  CHECK(shell_flow_label_exit_bypass_components(&graph, &reverse, &index,
                                                &exits, observe, stop, 1) == 0);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_ACTIVATE) == 2);
#endif
}

static void blocked_labels_do_not_activate_components(void) {
  shell_flow_graph_t graph = {
      .point_count = 6,
      .points = {{.successor = {1, 3}, .successor_count = 2},
                 {.successor = {2}, .successor_count = 1},
                 {.successor = {1}, .successor_count = 1},
                 {.successor = {4, 5}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_components_t index;
  shell_flow_components_build(&graph, &reached, &index);
  uint64_t seeds[6] = {UINT64_C(1)};
  uint8_t observe[6] = {[2] = 1, [5] = 1}, barrier[6] = {[1] = 1};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  CHECK(shell_flow_label_barrier_components(&graph, &index, seeds, observe,
                                            barrier, 1) == 5);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_ACTIVATE) == 3);
#endif
  CHECK(shell_flow_label_barrier(&graph, &reached, seeds, observe, barrier,
                                 1) == 5);
  /* Static seeds at a barrier are screened as well as arriving labels. */
  seeds[1] = UINT64_C(1);
  observe[5] = 0;
  CHECK(shell_flow_label_barrier_components(&graph, &index, seeds, observe,
                                            barrier, 1) == SHELL_FLOW_NO_POINT);
}

static void conflict_max_label(void) {
  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {2}, .successor_count = 1},
                 {.successor = {1, 3}, .successor_count = 2},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  const uint8_t labels[] = {253, 0, 0, 252};
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 0,
                                             labels) == 3);
}

static void conflict_duplicate_component_exit(void) {
  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {2, 3}, .successor_count = 2},
                 {.successor = {1, 3}, .successor_count = 2},
                 {.successor_count = 0}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  const uint8_t labels[] = {1, 0, 0, 1};
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 0,
                                             labels) == SHELL_FLOW_NO_POINT);
}

static void late_ordered_budget_labels(void) {
  shell_flow_graph_t graph = {.point_count = SHELL_FLOW_MAX_POINTS};
  for (uint16_t i = 0; i + 1u < graph.point_count; ++i) {
    graph.points[i].successor_count = 1;
    graph.points[i].successor[0] = i + 1u;
  }
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic);
  uint8_t labels[SHELL_FLOW_MAX_POINTS] = {0};
  uint16_t end = graph.point_count - 1u;
  labels[end - 2u] = 253;
  CHECK(shell_flow_label_conflict_ordered(&graph, &schedule.order, labels) ==
        SHELL_FLOW_NO_POINT);
  labels[end - 1u] = 252;
  CHECK(shell_flow_label_conflict_ordered(&graph, &schedule.order, labels) ==
        end - 1u);
  CHECK(shell_flow_label_third_distinct_ordered(&graph, &schedule.order,
                                                labels) == SHELL_FLOW_NO_POINT);
  labels[end] = UINT8_MAX;
  CHECK(shell_flow_label_third_distinct_ordered(&graph, &schedule.order,
                                                labels) == end);
}

static void cut_successor_projection(void) {
  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1}}};
  shell_flow_point_set_t roots = {0};
  shell_flow_point_insert(&roots, 4);
  shell_flow_insert_successors(&graph, 0, &roots);
  shell_flow_insert_successors(&graph, 4, &roots);
  CHECK(!shell_flow_point_contains(&roots, 0));
  CHECK(shell_flow_point_contains(&roots, 1));
  CHECK(shell_flow_point_contains(&roots, 2));
  CHECK(!shell_flow_point_contains(&roots, 3));
  CHECK(shell_flow_point_contains(&roots, 4));
}

static void cut_successor_backedge(void) {
  shell_flow_graph_t graph = {
      .point_count = 3,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1, 2}, .successor_count = 2}}};
  shell_flow_point_set_t roots = {0}, cuts = {0}, reached;
  shell_flow_insert_successors(&graph, 1, &roots);
  CHECK(shell_flow_point_contains(&roots, 1));
  shell_flow_forward_cut_index(&graph, &roots, &cuts, &reached);
  CHECK(shell_flow_point_contains(&reached, 1));
  shell_flow_point_insert(&cuts, 1);
  shell_flow_forward_cut_index(&graph, &roots, &cuts, &reached);
  CHECK(!shell_flow_point_contains(&reached, 1));
  CHECK(shell_flow_point_contains(&reached, 2));
}

static void reverse_projection_skips_detached_ancestors_and_roots(void) {
  shell_flow_graph_t graph = {
      .point_count = 132,
      .points = {{.successor = {1, 130}, .successor_count = 2u}}};
  for (uint16_t at = 2; at < 128u; ++at)
    graph.points[at] =
        (shell_flow_point_t){.successor = {at + 1u}, .successor_count = 1u};
  graph.points[128] =
      (shell_flow_point_t){.successor = {1}, .successor_count = 1u};
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build(&graph, &reverse);
  shell_flow_point_set_t entry, projected, uncut;
  shell_flow_forward_index(&graph, 0, &entry);
  const uint16_t roots[] = {1, 131, 130};
  shell_flow_edge_cuts_t cuts = {0};
  shell_flow_point_insert(&cuts.edge[0], 0);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_source_scan_reset();
#endif
  shell_flow_reverse_project(&graph, &reverse, roots, 2u, &entry, &cuts, false,
                             &projected);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_REVERSE_CLOSE_VISIT) == 1u);
#endif
  CHECK(!shell_flow_point_contains(&projected, 0));
  CHECK(shell_flow_point_contains(&projected, 1));
  CHECK(!shell_flow_point_contains(&projected, 131));
  shell_flow_reverse_project(&graph, &reverse, roots + 2, 1u, &entry, &cuts,
                             true, &projected);
  shell_flow_reverse_edge_cut_index(&graph, &reverse, roots, 3u, &cuts, &uncut);
  for (uint16_t at = 0; at < graph.point_count; ++at)
    CHECK(shell_flow_point_contains(&projected, at) ==
          (shell_flow_point_contains(&entry, at) &&
           shell_flow_point_contains(&uncut, at)));
}

static void reverse_index_within_matches_induced_edges_in_source_order(void) {
  shell_flow_graph_t graph = {.point_count = 132};
  graph.points[0] =
      (shell_flow_point_t){.successor = {131, 2}, .successor_count = 2u};
  graph.points[2] =
      (shell_flow_point_t){.successor = {131}, .successor_count = 1u};
  graph.points[65] =
      (shell_flow_point_t){.successor = {131, 131}, .successor_count = 2u};
  graph.points[131] =
      (shell_flow_point_t){.successor = {65}, .successor_count = 1u};
  shell_flow_point_set_t scope = {0};
  shell_flow_point_insert(&scope, 0);
  shell_flow_point_insert(&scope, 65);
  shell_flow_point_insert(&scope, 131);
  scope.bits[16] |= 0xf0u; /* Padding is not a vertex. */
  shell_flow_reverse_t full, filtered;
  shell_flow_reverse_build(&graph, &full);
  shell_flow_reverse_build_within(&graph, &scope, &filtered);
  for (uint16_t at = 0; at < graph.point_count; ++at) {
    uint16_t q = filtered.offsets[at];
    for (uint16_t e = full.offsets[at]; e < full.offsets[at + 1u]; ++e) {
      uint16_t from = full.predecessors[e];
      if (shell_flow_point_contains(&scope, at) &&
          shell_flow_point_contains(&scope, from)) {
        CHECK(q < filtered.offsets[at + 1u]);
        CHECK(filtered.predecessors[q++] == from);
      }
    }
    CHECK(q == filtered.offsets[at + 1u]);
  }
  CHECK(filtered.offsets[graph.point_count] == 4u);
}

static void sparse_cut_roots_span_complete_words(void) {
  shell_flow_graph_t graph = {.point_count = 515};
  graph.points[0] =
      (shell_flow_point_t){.successor = {63}, .successor_count = 1};
  graph.points[128] =
      (shell_flow_point_t){.successor = {255}, .successor_count = 1};
  graph.points[511] =
      (shell_flow_point_t){.successor = {513}, .successor_count = 1};
  shell_flow_point_set_t roots = {0}, cuts = {0}, reached;
  const uint16_t offered[] = {0, 64, 128, 511, 512, 514};
  for (unsigned j = 0; j < sizeof offered / sizeof *offered; ++j)
    shell_flow_point_insert(&roots, offered[j]);
  shell_flow_point_insert(&cuts, 64);
  shell_flow_point_insert(&cuts, 255);
  shell_flow_point_insert(&cuts, 512);
  roots.bits[64] |= 0xf8; /* Bits beyond point_count are not roots. */
  memset(&reached, 0xff, sizeof reached);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t before =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_FLOW_SEED_WORD);
#endif
  shell_flow_forward_cut_index(&graph, &roots, &cuts, &reached);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_FLOW_SEED_WORD) -
            before ==
        3);
#endif
  const uint16_t expected[] = {0, 63, 128, 511, 513, 514};
  for (uint16_t at = 0; at < graph.point_count; ++at) {
    bool want = false;
    for (unsigned j = 0; j < sizeof expected / sizeof *expected; ++j)
      want |= at == expected[j];
    CHECK(shell_flow_point_contains(&reached, at) == want);
  }
  CHECK(!(reached.bits[64] & 0xf8));
}

static void cut_root_witness_preserves_lowest_id_and_masks_padding(void) {
  shell_flow_graph_t graph = {.point_count = 132};
  graph.points[129] =
      (shell_flow_point_t){.successor = {3}, .successor_count = 1u};
  shell_flow_point_set_t roots = {0}, cuts = {0}, targets = {0}, reached;
  shell_flow_point_insert(&roots, 129);
  shell_flow_point_insert(&targets, 3);
  shell_flow_point_insert(&targets, 129);
  targets.bits[16] |= 0xf0;
  uint16_t witness = UINT16_MAX - 2u;
  CHECK(
      !shell_flow_cut_root_witness(&graph, &roots, &cuts, &targets, &witness));
  CHECK(witness == UINT16_MAX - 2u);
  shell_flow_forward_cut_index(&graph, &roots, &cuts, &reached);
  CHECK(shell_flow_first_intersection(&graph, &reached, &targets) == 3u);
  shell_flow_point_insert(&cuts, 3);
  CHECK(shell_flow_cut_root_witness(&graph, &roots, &cuts, &targets, &witness));
  CHECK(witness == 129u);
  shell_flow_point_insert(&cuts, 129);
  CHECK(shell_flow_cut_root_witness(&graph, &roots, &cuts, &targets, &witness));
  CHECK(witness == SHELL_FLOW_NO_POINT);
}

static void cut_matches_one_key_planes(void) {
  uint32_t random = 0xc07b58e1u;
  for (unsigned trial = 0; trial < 2400; ++trial) {
    shell_flow_graph_t graph = {.point_count = 17};
    for (uint16_t at = 0; at + 1u < graph.point_count; ++at) {
      graph.points[at].successor_count = 1;
      graph.points[at].successor[0] = at + 1u;
      uint32_t bits = next_random(&random);
      if ((trial & 1u) && (bits & 7u) < 3u) {
        graph.points[at].successor_count = 2;
        graph.points[at].successor[1] = (uint16_t)(bits % (at + 1u));
      }
    }
    shell_flow_point_set_t roots = {0}, cuts = {0}, targets = {0}, reached;
    shell_flow_point_set_t whole;
    shell_flow_forward_index(&graph, 0, &whole);
    shell_flow_schedule_t schedule;
    shell_flow_schedule_build(&graph, &whole, &schedule);
    uint8_t label = (trial & 2u) ? 128 : 64;
    uint8_t base = (trial & 2u) ? 65 : 1;
    uint64_t seeds[17] = {0};
    uint8_t observe[17] = {0}, barrier[17] = {0};
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      uint32_t bits = next_random(&random);
      if ((bits & 7u) == 1) {
        shell_flow_point_insert(&roots, at);
        seeds[at] = shell_flow_label_bit(label, base);
      }
      if ((bits & 0x18u) == 8u) {
        shell_flow_point_insert(&cuts, at);
        barrier[at] = label;
      }
      if ((bits & 0x60u) == 0x20u) {
        shell_flow_point_insert(&targets, at);
        observe[at] = label;
      }
    }
    shell_flow_forward_cut_index(&graph, &roots, &cuts, &reached);
    uint16_t bit = shell_flow_first_intersection(&graph, &targets, &reached);
    uint16_t plane =
        schedule.acyclic
            ? shell_flow_label_barrier_ordered(&graph, &schedule.order, seeds,
                                               observe, barrier, base)
            : shell_flow_label_barrier_components(
                  &graph, &schedule.components, seeds, observe, barrier, base);
    CHECK((bit == SHELL_FLOW_NO_POINT) == (plane == SHELL_FLOW_NO_POINT));
    if (plane != SHELL_FLOW_NO_POINT) {
      CHECK(shell_flow_point_contains(&targets, plane));
      CHECK(shell_flow_point_contains(&reached, plane));
    }
  }
}

static void edge_cut_planes_match_individual_byte_bitmap_walks(void) {
  uint32_t random = 0xff6a00c3u;
  for (unsigned trial = 0; trial < 2400; ++trial) {
    shell_flow_graph_t graph = {.point_count = 17};
    for (uint16_t at = 0; at + 1u < graph.point_count; ++at) {
      graph.points[at].successor_count =
          (trial & 1u) || at + 2u < graph.point_count ? 2 : 1;
      graph.points[at].successor[0] = at + 1u;
      uint32_t bits = next_random(&random);
      graph.points[at].successor[1] =
          trial & 1u || at + 2u == graph.point_count
              ? (uint16_t)(bits % (at + 1u))
              : (uint16_t)(at + 2u + bits % (graph.point_count - at - 2u));
    }
    shell_flow_point_set_t whole;
    shell_flow_forward_index(&graph, 0, &whole);
    shell_flow_schedule_t schedule;
    shell_flow_schedule_build(&graph, &whole, &schedule);
    CHECK(schedule.acyclic == !(trial & 1u));
    uint8_t base = trial & 2u ? 192 : 1;
    uint64_t seeds[17] = {0};
    shell_flow_edge_mask_t cuts[17] = {0};
    uint16_t offsets[18];
    uint8_t observe[34];
    unsigned used = 0;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      uint32_t bits = next_random(&random);
      if ((bits & 7u) < 3u)
        seeds[at] = bits & 8u ? 1u : UINT64_C(1) << 63u;
      for (uint8_t e = 0; e < graph.points[at].successor_count; ++e)
        cuts[at].successor[e] =
            ((bits >> (e * 2u + 4u)) & 1u) |
            ((uint64_t)((bits >> (e * 2u + 5u)) & 1u) << 63u);
      offsets[at] = (uint16_t)used;
      for (unsigned k = 0; k < (bits >> 8u) % 3u; ++k)
        observe[used++] = (uint8_t)(base + (((bits >> (k + 10u)) & 1u) * 63u));
    }
    offsets[graph.point_count] = (uint16_t)used;
    bool expected[34] = {0};
    bool any = false;
    for (unsigned k = 0; k < 2; ++k) {
      uint8_t label = (uint8_t)(base + 63u * k);
      uint64_t bit = shell_flow_label_bit(label, base);
      shell_flow_point_set_t roots = {0}, reached;
      shell_flow_edge_cuts_t blocked = {0};
      for (uint16_t id = 0; id < graph.point_count; ++id) {
        if (seeds[id] & bit)
          shell_flow_point_insert(&roots, id);
        for (uint8_t e = 0; e < graph.points[id].successor_count; ++e)
          if (cuts[id].successor[e] & bit)
            shell_flow_point_insert(&blocked.edge[e], id);
      }
      shell_flow_forward_edge_cut_index(&graph, &roots, &blocked, &reached);
      for (uint16_t id = 0; id < graph.point_count; ++id)
        if (shell_flow_point_contains(&reached, id))
          for (uint16_t j = offsets[id]; j < offsets[id + 1u]; ++j)
            if (observe[j] == label)
              any = expected[j] = true;
    }
    uint16_t actual = shell_flow_mask_edge_barrier(
        &graph, &schedule, seeds, offsets, observe, cuts, base);
    CHECK(any == (actual != SHELL_FLOW_NO_POINT));
    if (any)
      CHECK(actual < used && expected[actual]);
    uint16_t target = (uint16_t)(trial % graph.point_count);
    uint16_t begin = offsets[target], end = offsets[target + 1u];
    bool target_witness = false;
    for (uint16_t j = begin; j < end; ++j)
      target_witness |= expected[j];
    actual = shell_flow_mask_edge_barrier_at(
        &graph, &schedule, seeds, target, observe + begin,
        (uint16_t)(end - begin), cuts, base);
    CHECK(target_witness == (actual != SHELL_FLOW_NO_POINT));
    if (target_witness)
      CHECK(actual < end - begin && expected[begin + actual]);
  }
}

static void find_target_at_root(void) {
  shell_flow_graph_t graph = {.point_count = 1};
  shell_flow_point_set_t targets = {0};
  CHECK(shell_flow_find_reached(&graph, 0, &targets) == SHELL_FLOW_NO_POINT);
  shell_flow_point_insert(&targets, 0);
  CHECK(shell_flow_find_reached(&graph, 0, &targets) == 0);
  CHECK(!shell_flow_reaches_after_edge(&graph, 0, 0));
}

static void positive_length_reachability_respects_edge_lanes(void) {
  uint32_t random = 0x4127e1au;
  for (unsigned trial = 0; trial < 64; ++trial) {
    shell_flow_graph_t graph = {.point_count = 11};
    shell_flow_edge_cuts_t cuts = {0};
    bool path[11][11] = {{0}};
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      shell_flow_point_t *point = &graph.points[at];
      point->successor_count = (uint8_t)(next_random(&random) % 3u);
      for (uint8_t e = 0; e < point->successor_count; ++e) {
        uint16_t to = (uint16_t)(next_random(&random) % graph.point_count);
        point->successor[e] = to;
        if (next_random(&random) & 1u)
          shell_flow_point_insert(&cuts.edge[e], at);
        else
          path[at][to] = true;
      }
    }
    for (unsigned k = 0; k < graph.point_count; ++k)
      for (unsigned i = 0; i < graph.point_count; ++i)
        if (path[i][k])
          for (unsigned j = 0; j < graph.point_count; ++j)
            path[i][j] |= path[k][j];
    for (uint16_t i = 0; i < graph.point_count; ++i)
      for (uint16_t j = 0; j < graph.point_count; ++j)
        CHECK(shell_flow_reaches_after_edge_cut(&graph, i, j, &cuts) ==
              path[i][j]);
  }
}

static void find_disconnected_target(void) {
  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {1}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1}}};
  shell_flow_point_set_t targets = {0};
  shell_flow_point_insert(&targets, 3);
  CHECK(shell_flow_find_reached(&graph, 0, &targets) == SHELL_FLOW_NO_POINT);
  CHECK(shell_flow_find_reached(&graph, 2, &targets) == 3);
}

static void find_target_across_diamond(void) {
  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1}}};
  shell_flow_point_set_t targets = {0};
  shell_flow_point_insert(&targets, 1);
  shell_flow_point_insert(&targets, 2);
  uint16_t at = shell_flow_find_reached(&graph, 0, &targets);
  CHECK(at == 1 || at == 2);
  CHECK(shell_flow_find_reached(&graph, 3, &targets) == SHELL_FLOW_NO_POINT);
}

static void find_target_ignores_padding(void) {
  shell_flow_graph_t graph = {
      .point_count = 3, .points = {{.successor = {2}, .successor_count = 1}}};
  shell_flow_point_set_t targets = {.bits = {0xf8}};
  CHECK(shell_flow_find_reached(&graph, 0, &targets) == SHELL_FLOW_NO_POINT);
  shell_flow_point_insert(&targets, 2);
  CHECK(shell_flow_find_reached(&graph, 0, &targets) == 2);
}

static void find_target_beyond_loop(void) {
  shell_flow_graph_t graph = {
      .point_count = 5,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {1}, .successor_count = 1},
                 {.successor = {3, 4}, .successor_count = 2},
                 {.successor = {2}, .successor_count = 1}}};
  shell_flow_point_set_t targets = {0};
  shell_flow_point_insert(&targets, 4);
  CHECK(shell_flow_find_reached(&graph, 0, &targets) == 4);
  CHECK(shell_flow_find_reached(&graph, 1, &targets) == SHELL_FLOW_NO_POINT);
  CHECK(shell_flow_find_reached(&graph, 3, &targets) == 4);
}

static void find_target_capacity(void) {
  shell_flow_graph_t graph = {.point_count = SHELL_FLOW_MAX_POINTS};
  for (uint16_t at = 0; at + 1u < graph.point_count; ++at) {
    graph.points[at].successor_count = 1;
    graph.points[at].successor[0] = at + 1u;
  }
  shell_flow_point_set_t targets = {0};
  uint16_t last = graph.point_count - 1u;
  shell_flow_point_insert(&targets, last);
  CHECK(shell_flow_find_reached(&graph, 0, &targets) == last);
  CHECK(shell_flow_find_reached(&graph, last, &targets) == last);
}

static void find_target_small_oracle(void) {
  static const uint8_t masks[] = {0, 1, 2, 4, 8, 3, 5, 9, 6, 10, 12};
  shell_flow_graph_t graph = {.point_count = 4};
  for (unsigned sample = 0; sample < 14641; ++sample) {
    unsigned code = sample;
    for (uint16_t at = 0; at < 4; ++at) {
      unsigned mask = masks[code % 11u];
      code /= 11u;
      graph.points[at].successor_count = 0;
      for (uint16_t to = 0; to < 4; ++to)
        if (mask & (1u << to))
          graph.points[at].successor[graph.points[at].successor_count++] = to;
    }
    bool path[4][4] = {0};
    four_point_paths(&graph, path);
    for (uint16_t start = 0; start < 4; ++start) {
      unsigned reachable = 1u << start;
      for (uint16_t i = 0; i < 4; ++i)
        if (path[start][i])
          reachable |= 1u << i;
      for (unsigned mask = 0; mask < 16; ++mask) {
        shell_flow_point_set_t targets = {.bits = {(uint8_t)mask}};
        uint16_t got = shell_flow_find_reached(&graph, start, &targets);
        unsigned hits = reachable & mask;
        CHECK(got == SHELL_FLOW_NO_POINT ? !hits
                                         : got < 4 && (hits & (1u << got)));
      }
    }
  }
}

/* Graph fixtures deliberately reuse one component index across starts
 * and queries, like a warmed consumer. Check the returned point itself
 * against the independent product-graph witnesses. */
static void check_component_budgets(const shell_flow_graph_t *graph,
                                    const shell_flow_components_t *index,
                                    uint16_t start, const uint8_t *labels) {
  for (unsigned limit = 1; limit <= 2; ++limit) {
    uint8_t expected = distinct_budget_oracle(graph, start, labels, limit);
    uint16_t got =
        limit == 1
            ? shell_flow_label_conflict_components(graph, index, start, labels)
            : shell_flow_label_third_distinct_components(graph, index, start,
                                                         labels);
    CHECK(got == SHELL_FLOW_NO_POINT
              ? !expected
              : got < graph->point_count && (expected & (1u << got)));
  }
}

static void check_sparse_budgets(const shell_flow_graph_t *graph, uint16_t root,
                                 uint16_t start, const uint8_t *labels) {
  shell_flow_point_set_t reached;
  shell_flow_forward_index(graph, root, &reached);
  shell_flow_components_t index;
  shell_flow_components_build(graph, &reached, &index);
  check_component_budgets(graph, &index, start, labels);
}

static shell_flow_graph_t sparse_budget_graph(void) {
  return (shell_flow_graph_t){
      .point_count = 8,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {5}, .successor_count = 1},
                 {.successor = {4, 7}, .successor_count = 2},
                 {.successor = {5}, .successor_count = 1},
                 {.successor = {6, 7}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1}}};
}

static void budget_sparse_empty_bridge(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  const uint8_t labels[] = {0, 1, 2, 0, 0, 0, 0, 0};
  check_sparse_budgets(&graph, 0, 0, labels);
}

static void budget_sparse_exit_consumer(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  uint8_t labels[] = {0, 1, 2, 0, 0, 0, 0, 1};
  check_sparse_budgets(&graph, 0, 0, labels);
  labels[7] = 3;
  check_sparse_budgets(&graph, 0, 0, labels);
  /* A second exit in the same SCC must not be required for either proof. */
  graph.points[5].successor_count = 1;
  check_sparse_budgets(&graph, 0, 0, labels);
}

static void budget_sparse_interior_observation(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  uint8_t labels[] = {0, 1, 1, 0, 0, 0, 2, 3};
  check_sparse_budgets(&graph, 0, 0, labels);
  /* The direct bypass exits before the observation, but another route
   * can visit it and still traverse that same exit. */
  graph.points[5].successor_count = 1;
  check_sparse_budgets(&graph, 0, 0, labels);
  /* Repeating the sole observed identity does not spend the budget. */
  labels[6] = 1;
  check_sparse_budgets(&graph, 0, 0, labels);
}

static void budget_sparse_common_pair(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  uint8_t labels[] = {0, 1, 2, 0, 3, 0, 0, 3};
  check_sparse_budgets(&graph, 0, 0, labels);
  labels[7] = 1;
  check_sparse_budgets(&graph, 0, 0, labels);
  /* A common ingress label turns the sole observation into the third
   * distinct target on either branch. */
  labels[0] = 4;
  check_sparse_budgets(&graph, 0, 0, labels);
}

static void budget_sparse_dense_fallback(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  uint8_t labels[] = {0, 1, 0, 0, 2, 0, 3, 4};
  check_sparse_budgets(&graph, 0, 0, labels);
  /* A repeated identity on a violating route needs an exact witness.
   * The same repeated identity need not spend extra budget. */
  labels[6] = 2;
  check_sparse_budgets(&graph, 0, 0, labels);
  labels[1] = 2;
  labels[7] = 2;
  check_sparse_budgets(&graph, 0, 0, labels);
}

static void budget_sparse_internal_roots(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  uint8_t labels[] = {4, 1, 2, 0, 0, 3, 0, 4};
  for (uint16_t start = 1; start < graph.point_count; ++start)
    check_sparse_budgets(&graph, 0, start, labels);
  /* A start after the entire component has a valid but narrower closure. */
  check_sparse_budgets(&graph, 7, 7, labels);
}

static void budget_sparse_label_oracle(void) {
  const shell_flow_graph_t graph = sparse_budget_graph();
  uint32_t random = 0x71b76e41u;
  for (unsigned sample = 0; sample < 2048; ++sample) {
    uint8_t labels[8];
    for (unsigned j = 0; j < sizeof labels; ++j)
      labels[j] = (uint8_t)(next_random(&random) % 5u);
    for (unsigned mode = 0; mode < 3; ++mode) {
      if (mode == 1) {
        memset(labels + 3, 0, 4);
        labels[3u + next_random(&random) % 4u] =
            (uint8_t)(1u + next_random(&random) % 4u);
      } else if (mode == 2) {
        memset(labels + 3, 0, 4);
      }
      check_sparse_budgets(&graph, 0, (uint16_t)(sample % 8u), labels);
    }
  }
}

static void budget_sparse_capacity(void) {
  shell_flow_graph_t graph = {.point_count = SHELL_FLOW_MAX_POINTS};
  const uint16_t last = graph.point_count - 1u;
  graph.points[0] =
      (shell_flow_point_t){.successor_count = 1, .successor = {1}};
  graph.points[1] =
      (shell_flow_point_t){.successor_count = 1, .successor = {2}};
  for (uint16_t j = 2; j < last; ++j)
    graph.points[j] =
        (shell_flow_point_t){.successor_count = 2, .successor = {j + 1u, 2}};
  graph.points[last] =
      (shell_flow_point_t){.successor_count = 2, .successor = {2, last}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  CHECK(schedule.components.component[last] == 0);
  uint8_t labels[SHELL_FLOW_MAX_POINTS] = {0};
  labels[0] = 252;
  labels[1] = 253;
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 0,
                                             labels) == 1);
  CHECK(shell_flow_label_third_distinct_components(
            &graph, &schedule.components, 0, labels) == SHELL_FLOW_NO_POINT);
  labels[last] = UINT8_MAX;
  CHECK(shell_flow_label_third_distinct_components(&graph, &schedule.components,
                                                   0, labels) == last);
  CHECK(shell_flow_label_third_distinct_components(
            &graph, &schedule.components, last, labels) == SHELL_FLOW_NO_POINT);
  labels[last] = 252;
  CHECK(shell_flow_label_conflict_components(&graph, &schedule.components, 1,
                                             labels) == last);
}

static void budget_pair_local_only(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  uint8_t labels[] = {0, 0, 0, 1, 0, 0, 2, 0};
  check_sparse_budgets(&graph, 0, 0, labels);
  /* A source at either label must not count the other branch's ingress. */
  check_sparse_budgets(&graph, 0, 3, labels);
  check_sparse_budgets(&graph, 0, 6, labels);
}

static void budget_pair_two_ingress_names(void) {
  const shell_flow_graph_t graph = sparse_budget_graph();
  uint8_t labels[] = {0, 1, 2, 1, 0, 0, 2, 0};
  check_sparse_budgets(&graph, 0, 0, labels);
  labels[7] = 3;
  check_sparse_budgets(&graph, 0, 0, labels);
  /* Both incoming identities belong to the same SCC pair; the only
   * third distinct target is at the common exit. */
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_components_t index;
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(shell_flow_label_third_distinct_components(&graph, &index, 0, labels) ==
        7);
}

static void budget_pair_two_ingress_pairs(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  const uint8_t labels[] = {1, 2, 2, 1, 2, 0, 2, 3};
  check_sparse_budgets(&graph, 0, 0, labels);
  /* A paired start appended to its existing identities does not create
   * a new third identity until a different label is actually reached. */
  check_sparse_budgets(&graph, 0, 1, labels);
}

static void budget_pair_foreign_ingress(void) {
  const shell_flow_graph_t graph = sparse_budget_graph();
  const uint8_t labels[] = {0, 3, 2, 1, 0, 2, 0, 0};
  check_sparse_budgets(&graph, 0, 0, labels);
  /* Cutting off the branch that supplies the foreign label changes
   * the proof without changing the reused SCC index. */
  check_sparse_budgets(&graph, 0, 2, labels);
}

static void budget_pair_foreign_pair(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  uint8_t labels[] = {3, 1, 0, 1, 0, 0, 2, 0};
  check_sparse_budgets(&graph, 0, 0, labels);
  labels[1] = 2;
  check_sparse_budgets(&graph, 0, 0, labels);
  labels[2] = 4;
  check_sparse_budgets(&graph, 0, 0, labels);
}

static void budget_pair_no_representative_witness(void) {
  const shell_flow_graph_t graph = {
      .point_count = 7,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {2}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {4}, .successor_count = 1},
                 {.successor = {5}, .successor_count = 1},
                 {.successor = {2, 6}, .successor_count = 2}}};
  const uint8_t labels[] = {3, 0, 1, 2, 1, 2, 0};
  const uint8_t witnesses = distinct_budget_oracle(&graph, 0, labels, 2);
  CHECK(witnesses == 1u << 3);
  check_sparse_budgets(&graph, 0, 0, labels);
}

static void budget_pair_exceeded_in_component(void) {
  const shell_flow_graph_t graph = sparse_budget_graph();
  uint8_t labels[] = {0, 0, 0, 1, 2, 3, 4, 0};
  check_sparse_budgets(&graph, 0, 0, labels);
  check_sparse_budgets(&graph, 0, 4, labels);
  labels[6] = 1;
  check_sparse_budgets(&graph, 0, 0, labels);
}

static void budget_pair_warmed_oracle(void) {
  const shell_flow_graph_t graph = sparse_budget_graph();
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  for (unsigned local = 0; local < 16; ++local) {
    for (unsigned ingress = 0; ingress < 64; ++ingress) {
      uint8_t labels[8] = {ingress & 3u,
                           (ingress >> 2u) & 3u,
                           ingress >> 4u,
                           0,
                           0,
                           0,
                           0,
                           (local + ingress) % 5u};
      for (unsigned j = 0; j < 4; ++j)
        labels[3u + j] = (local & (1u << j)) ? 1 : 2;
      for (uint16_t start = 0; start < graph.point_count; ++start)
        check_component_budgets(&graph, &schedule.components, start, labels);
    }
  }
}

static void budget_pair_full_width(void) {
  shell_flow_graph_t graph = sparse_budget_graph();
  const uint8_t labels[] = {0, 254, 255, 254, 255, 254, 255, 253};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_components_t index;
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(shell_flow_label_third_distinct_components(&graph, &index, 0, labels) ==
        7);
  CHECK(shell_flow_label_third_distinct_components(&graph, &index, 7, labels) ==
        SHELL_FLOW_NO_POINT);
}

static void budget_pair_cascade(void) {
  const shell_flow_graph_t graph = {
      .point_count = 10,
      .points = {{.successor = {1}, .successor_count = 1},
                 {.successor = {2}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {4, 5}, .successor_count = 2},
                 {.successor = {1}, .successor_count = 1},
                 {.successor = {6, 9}, .successor_count = 2},
                 {.successor = {7}, .successor_count = 1},
                 {.successor = {8}, .successor_count = 1},
                 {.successor = {5}, .successor_count = 1}}};
  uint8_t labels[] = {0, 1, 0, 0, 2, 0, 1, 0, 2, 0};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_components_t index;
  shell_flow_components_build(&graph, &reached, &index);
  CHECK(shell_flow_label_third_distinct_components(&graph, &index, 0, labels) ==
        SHELL_FLOW_NO_POINT);
  labels[8] = 3;
  CHECK(shell_flow_label_third_distinct_components(&graph, &index, 0, labels) ==
        8);
  CHECK(shell_flow_label_third_distinct_components(&graph, &index, 5, labels) ==
        SHELL_FLOW_NO_POINT);
  labels[8] = 2;
  labels[9] = 3;
  CHECK(shell_flow_label_third_distinct_components(&graph, &index, 0, labels) ==
        9);
}

static void budget_pair_large_sink(void) {
  shell_flow_graph_t graph = {.point_count = SHELL_FLOW_MAX_POINTS};
  const uint16_t last = graph.point_count - 1u;
  graph.points[0] =
      (shell_flow_point_t){.successor_count = 1, .successor = {1}};
  for (uint16_t p = 1; p < last; ++p)
    graph.points[p] =
        (shell_flow_point_t){.successor_count = 1, .successor = {p + 1u}};
  graph.points[last] =
      (shell_flow_point_t){.successor_count = 1, .successor = {1}};
  uint8_t labels[SHELL_FLOW_MAX_POINTS] = {0};
  labels[1] = 1;
  labels[last - 1u] = 2;
  labels[last] = 1;
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic && schedule.components.component[last] == 0);
  CHECK(shell_flow_label_third_distinct_components(
            &graph, &schedule.components, 0, labels) == SHELL_FLOW_NO_POINT);
  labels[last] = 3;
  CHECK(shell_flow_label_third_distinct_components(&graph, &schedule.components,
                                                   0, labels) == last);
  labels[last] = 1;
  labels[0] = 3;
  CHECK(shell_flow_label_third_distinct_components(&graph, &schedule.components,
                                                   0, labels) == last - 1u);
}

static void status_outcome_shared_continuation(void) {
  const char *const scripts[] = {"[[ -e resource ]]; proceed",
                                 "[[ a == a ]] | [[ -e resource ]]; proceed",
                                 "! [[ a == a ]] | [[ -e resource ]]; proceed"};
  const uint8_t kinds[] = {SHELL_FLOW_PREDICATE, SHELL_FLOW_PIPELINE_STATUS,
                           SHELL_FLOW_PIPELINE_STATUS};
  static shell_dep_graph_t dep;
  for (size_t j = 0; j < sizeof scripts / sizeof scripts[0]; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[j], strlen(scripts[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    shell_flow_graph_t flow;
    CHECK(shell_flow_graph_build(&dep, &flow));
    const shell_flow_point_t *status =
        &flow.points[flow.points[SHELL_FLOW_ENTRY_ID].successor[0]];
    CHECK(status->kind == kinds[j]);
    CHECK(status->returning_status == SHELL_STATUS_EITHER);
    CHECK(status->successor_count == 1);
    const shell_flow_point_t *next = &flow.points[status->successor[0]];
    CHECK(next->kind == SHELL_FLOW_INVOKE && !next->returning_status);
  }
}

static void status_outcome_divided_continuations(void) {
  const char *const scripts[] = {"[[ -e resource ]] && proceed",
                                 "[[ a == a ]] | [[ -e resource ]] || proceed"};
  static shell_dep_graph_t dep;
  for (size_t j = 0; j < sizeof scripts / sizeof scripts[0]; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(scripts[j], strlen(scripts[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    shell_flow_graph_t flow;
    CHECK(shell_flow_graph_build(&dep, &flow));
    const shell_flow_point_t *status =
        &flow.points[flow.points[SHELL_FLOW_ENTRY_ID].successor[0]];
    CHECK(status->returning_status == SHELL_STATUS_EITHER);
    CHECK(status->successor_count == 2);
    CHECK(status->successor[0] != status->successor[1]);
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_t commands;
    shell_flow_command_index_build(&flow, &reached, &commands);
    CHECK(commands.invocation_count == 1);
  }
}

static void status_outcome_point_kinds(void) {
  static const char source[] =
      "if [[ -e candidate ]] | worker <fixture; then (( 1 )); else (( 0 )); fi";
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  shell_flow_graph_t flow;
  memset(&flow, 0xff, sizeof flow);
  CHECK(shell_flow_graph_build(&dep, &flow));
  unsigned yes = 0, no = 0, predicates = 0;
  for (uint16_t at = 0; at < flow.point_count; ++at) {
    const shell_flow_point_t *point = &flow.points[at];
    if (point->kind == SHELL_FLOW_PIPELINE_STATUS) {
      CHECK(point->returning_status == SHELL_STATUS_SUCCESS ||
            point->returning_status == SHELL_STATUS_FAILURE);
      yes += point->returning_status == SHELL_STATUS_SUCCESS;
      no += point->returning_status == SHELL_STATUS_FAILURE;
    } else if (point->kind == SHELL_FLOW_PREDICATE) {
      CHECK(point->returning_status == SHELL_STATUS_SUCCESS ||
            point->returning_status == SHELL_STATUS_FAILURE);
      ++predicates;
    } else {
      CHECK(!point->returning_status);
    }
  }
  CHECK(yes == 1 && no == 2 && predicates == 2);
}

static void pipeline_raw_failure_phase_index(void) {
  static const char source[] = "if false; then worker; else other; fi";
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t index;
  CHECK(shell_flow_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &index);
  CHECK(index.failure_count == 2 && index.invocation_count == 2 &&
        index.success_count == 1);
  CHECK(index.failure[0] < index.failure[1]);
  for (uint16_t j = 0; j < index.failure_count; ++j) {
    uint16_t at = index.failure[j];
    CHECK(flow.points[at].kind == SHELL_FLOW_RETURN_FAILURE);
    CHECK(shell_flow_point_contains(&reached, at));
  }
}

static void pipeline_failure_owner_iterator(void) {
  shell_flow_owner_set_t owners = {0};
  CHECK(shell_flow_owner_next(&owners, 0) == SHELL_FLOW_NO_OWNER);
  CHECK(shell_flow_owner_next(&owners, SHELL_DEP_MAX_NODES) ==
        SHELL_FLOW_NO_OWNER);
  const uint8_t values[] = {0, 7, 8, 63, 64, SHELL_DEP_MAX_NODES - 1u};
  for (size_t j = 0; j < sizeof values; ++j)
    shell_flow_owner_insert(&owners, values[j]);
  unsigned expected = 0;
  for (uint8_t start = 0; start <= SHELL_DEP_MAX_NODES; ++start) {
    while (expected < sizeof values && values[expected] < start)
      ++expected;
    CHECK(shell_flow_owner_next(&owners, start) ==
          (expected < sizeof values ? values[expected] : SHELL_FLOW_NO_OWNER));
  }
}

static void
expect_projected_pipeline_owner(const shell_dep_graph_t *dep,
                                const shell_flow_owner_set_t *owners,
                                const char *selected) {
  uint8_t v = shell_flow_owner_next(owners, 0);
  if (!selected) {
    CHECK(v == SHELL_FLOW_NO_OWNER);
    return;
  }
  CHECK(v != SHELL_FLOW_NO_OWNER && v < dep->node_count);
  CHECK(!strncmp(dep->nodes[v].cmd.tokens[0], selected, strlen(selected)));
  CHECK(shell_flow_owner_next(owners, (uint8_t)(v + 1u)) ==
        SHELL_FLOW_NO_OWNER);
}

static void expect_pipeline_failure_projections(const char *source,
                                                const char *raw,
                                                const char *setup) {
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  shell_flow_graph_t flow;
  CHECK(shell_flow_graph_build(&dep, &flow));
  shell_flow_point_set_t reached;
  shell_flow_command_index_t index;
  shell_flow_owner_set_t owners;
  memset(&owners, 0xff, sizeof owners);
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &index);
  shell_flow_pipeline_masked_failures(&dep, &flow, &index, &owners);
  expect_projected_pipeline_owner(&dep, &owners, raw);
  memset(&owners, 0xff, sizeof owners);
  shell_flow_pipeline_masked_setup_failures(&dep, &flow, &index, &owners);
  expect_projected_pipeline_owner(&dep, &owners, setup);
}
static void pipeline_failure_projected_cases(void) {
  expect_pipeline_failure_projections("false | [[ a == a ]]", "false", NULL);
  expect_pipeline_failure_projections("false | [[ a != a ]]", NULL, NULL);
  expect_pipeline_failure_projections("! false | [[ a != a ]]", "false", NULL);
  expect_pipeline_failure_projections("false | [[ -e fixture ]]", "false",
                                      NULL);
  expect_pipeline_failure_projections("worker | [[ a == a ]]", "worker", NULL);
  expect_pipeline_failure_projections("[[ a == a ]] | worker", NULL, NULL);
  expect_pipeline_failure_projections("! [[ a == a ]] | worker", "worker",
                                      NULL);
}

static void pipeline_failure_joins_and_setup(void) {
  expect_pipeline_failure_projections("false; [[ a == a ]] | [[ a == a ]]",
                                      NULL, NULL);
  expect_pipeline_failure_projections("[[ a == a ]] | true <fixture", NULL,
                                      NULL);
  expect_pipeline_failure_projections("true <fixture | [[ a == a ]]", NULL,
                                      "true");
  expect_pipeline_failure_projections("false <fixture | [[ a == a ]]", "false",
                                      "false");
  expect_pipeline_failure_projections(
      "if false | [[ a != a ]]; then worker; else "
      "proceed; fi",
      NULL, NULL);
}

static void pipeline_setup_masked_fixed_tail(void) {
  expect_pipeline_failure_projections("[[ a == a ]] | true <fixture", NULL,
                                      NULL);
  expect_pipeline_failure_projections("! [[ a == a ]] | true <fixture", NULL,
                                      "true");
  expect_pipeline_failure_projections("[[ a == a ]] | false <fixture", NULL,
                                      NULL);
  expect_pipeline_failure_projections("! [[ a == a ]] | false <fixture",
                                      "false", "false");
}

static void pipeline_setup_masked_variable_tail(void) {
  expect_pipeline_failure_projections("[[ a == a ]] | worker <fixture", NULL,
                                      NULL);
  expect_pipeline_failure_projections("! [[ a == a ]] | worker <fixture",
                                      "worker", "worker");
  expect_pipeline_failure_projections(
      "[[ a == a ]] | command -- worker <fixture", NULL, NULL);
}

static void pipeline_setup_masked_upstream(void) {
  expect_pipeline_failure_projections("true <fixture | [[ a == a ]]", NULL,
                                      "true");
  expect_pipeline_failure_projections("worker <fixture | [[ a == a ]]",
                                      "worker", "worker");
  expect_pipeline_failure_projections("worker <fixture | [[ a != a ]]", NULL,
                                      NULL);
  expect_pipeline_failure_projections("! true <fixture | [[ a == a ]]", NULL,
                                      NULL);
  expect_pipeline_failure_projections("true <fixture | [[ -e probe ]]", NULL,
                                      "true");
}

static void pipeline_setup_skips_noninvocations(void) {
  expect_pipeline_failure_projections(">receipt | [[ a == a ]]", NULL, NULL);
  expect_pipeline_failure_projections("[[ a == a ]] <fixture | [[ b == b ]]",
                                      NULL, NULL);
  expect_pipeline_failure_projections("{ true; } >receipt; "
                                      "true | [[ a == a ]]",
                                      NULL, NULL);
  expect_pipeline_failure_projections("false <fixture; [[ a == a ]] | "
                                      "[[ b == b ]]",
                                      NULL, NULL);
}

static void pipeline_setup_conditional_owner(void) {
  expect_pipeline_failure_projections(
      "if [[ -e flag ]]; then true <fixture | [[ a == a ]]; "
      "else [[ a == a ]] | true <fixture; fi",
      NULL, "true");
  expect_pipeline_failure_projections(
      "if true <fixture | [[ a != a ]]; then worker; else proceed; fi", NULL,
      NULL);
  expect_pipeline_failure_projections(
      "if true <fixture | [[ a == a ]]; then worker; else proceed; fi", NULL,
      "true");
}

static void expect_pipeline_grade(const char *source,
                                  shell_flow_pipeline_failure_phase_t phase,
                                  const char *possible, const char *proved) {
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t index;
  CHECK(shell_flow_graph_build(&dep, &flow));
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&flow, &reached, &index);
  shell_flow_pipeline_masking_t grade;
  shell_flow_owner_set_t legacy;
  memset(&grade, 0xff, sizeof grade);
  shell_flow_pipeline_masking_build(&dep, &flow, &index, phase, &grade);
  expect_projected_pipeline_owner(&dep, &grade.possible, possible);
  expect_projected_pipeline_owner(&dep, &grade.proved, proved);
  if (phase == SHELL_FLOW_PIPELINE_SETUP_FAILURE)
    shell_flow_pipeline_masked_setup_failures(&dep, &flow, &index, &legacy);
  else
    shell_flow_pipeline_masked_failures(&dep, &flow, &index, &legacy);
  CHECK(!memcmp(legacy.bits, grade.possible.bits, sizeof legacy.bits));
  for (size_t j = 0; j < sizeof grade.proved.bits; ++j)
    CHECK(!(grade.proved.bits[j] & ~grade.possible.bits[j]));
}

static void pipeline_passive_setup_masking(void) {
  const struct {
    const char *source;
    bool possible, proved;
  } cases[] = {
      {"(( 1 )) <input | [[ a == a ]]", true, true},
      {"(( 1 )) <input | [[ -e probe ]]", true, false},
      {"! (( 1 )) <input | [[ a == a ]]", false, false},
      {"! [[ a == a ]] | [[ -e probe ]] <input", true, true},
      {"[[ a == a ]] | [[ -e probe ]] <input || [[ a == a ]]", false, false},
      {"! [[ a == a ]] | >receipt", true, true},
      {"[[ a == a ]] | >receipt", false, false},
      {"! [[ a == a ]] | true <input", false, false},
      {"if (( 1 )) <input | [[ a == a ]]; then [[ a == a ]]; fi", true, true},
  };
  static shell_dep_graph_t dep;
  for (size_t j = 0; j < sizeof cases / sizeof cases[0]; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(cases[j].source,
                                          strlen(cases[j].source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    if (!shell_flow_graph_build(&dep, &graph)) {
      fprintf(stderr, "missing passive setup masking graph: %s\n",
              cases[j].source);
      CHECK(false);
    }
    shell_flow_point_set_t reached;
    shell_flow_command_index_t phases;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &phases);
    shell_flow_pipeline_masking_t grade;
    memset(&grade, 0xff, sizeof grade);
    shell_flow_pipeline_passive_setup_masking_build(&dep, &graph, &phases,
                                                    &grade);
    uint8_t owner = phases.setup_count ? graph.points[phases.setup[0]].owner
                                       : SHELL_FLOW_NO_OWNER;
    CHECK(shell_flow_owner_next(&grade.possible, 0) ==
          (cases[j].possible ? owner : SHELL_FLOW_NO_OWNER));
    CHECK(shell_flow_owner_next(&grade.proved, 0) ==
          (cases[j].proved ? owner : SHELL_FLOW_NO_OWNER));
    if (cases[j].possible)
      CHECK(owner != SHELL_FLOW_NO_OWNER &&
            shell_flow_command_invocation_status(&phases, owner) ==
                SHELL_FLOW_INVOCATION_UNMODELED);
  }
}

static void pipeline_passive_body_masking(void) {
  const struct {
    const char *source, *possible, *proved;
  } cases[] = {
      {"(( 0 )) | [[ a == a ]]", "(( 0 ))", "(( 0 ))"},
      {"(( 0 )) | [[ -e probe ]]", "(( 0 ))", NULL},
      {"(( 0 )) | [[ a != a ]] || [[ a == a ]]", NULL, NULL},
      {"! (( 1 )) | [[ -e probe ]] <input", "[[ -e probe ]]", "[[ -e probe ]]"},
      {"! (( 1 )) | [[ a == a ]] <input", NULL, NULL},
      {"(( 0 )) | true <input", "(( 0 ))", NULL},
      {"false | [[ a == a ]]", NULL, NULL},
      {"! (( 1 )) | >receipt", NULL, NULL},
      {"if (( 0 )) | [[ a == a ]]; then [[ a == a ]]; fi", "(( 0 ))",
       "(( 0 ))"},
  };
  static shell_dep_graph_t dep;
  for (size_t j = 0; j < sizeof cases / sizeof cases[0]; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(cases[j].source,
                                          strlen(cases[j].source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    if (!shell_flow_graph_build(&dep, &graph)) {
      fprintf(stderr, "missing passive body masking graph: %s\n",
              cases[j].source);
      CHECK(false);
    }
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_pipeline_masking_t grade;
    memset(&grade, 0xff, sizeof grade);
    shell_flow_pipeline_passive_body_masking_build(&dep, &graph, &reached,
                                                   &grade);
    const shell_flow_owner_set_t *sets[] = {&grade.possible, &grade.proved};
    const char *expected[] = {cases[j].possible, cases[j].proved};
    for (unsigned k = 0; k < 2; ++k) {
      uint8_t owner = shell_flow_owner_next(sets[k], 0);
      if (!expected[k]) {
        CHECK(owner == SHELL_FLOW_NO_OWNER);
        continue;
      }
      CHECK(owner != SHELL_FLOW_NO_OWNER && owner < dep.node_count);
      const shell_dep_cmd_t *cmd = &dep.nodes[owner].cmd;
      if (expected[k][0] == '(') {
        CHECK(cmd->kind == SHELL_COMMAND_ARITHMETIC &&
              cmd->arithmetic_truth != SHELL_ARITHMETIC_NONZERO);
      } else {
        CHECK(cmd->kind == SHELL_COMMAND_CONDITIONAL &&
              cmd->conditional_truth == SHELL_CONDITIONAL_UNKNOWN);
      }
      CHECK(shell_flow_owner_next(sets[k], owner + 1u) == SHELL_FLOW_NO_OWNER);
    }
  }
}

static void pipeline_phase_completions(void) {
  const struct {
    const char *source;
    uint8_t mask[4];
  } cases[] = {
      {"[[ a == a ]] | true <input",
       {SHELL_STATUS_SUCCESS, 0, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE}},
      {"! [[ a == a ]] | false <input",
       {0, SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS}},
      {"! [[ a == a ]] | worker <input",
       {SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS, SHELL_STATUS_EITHER,
        SHELL_STATUS_SUCCESS}},
      {"(( 1 )) <input | [[ -e probe ]]",
       {0, 0, SHELL_STATUS_EITHER, SHELL_STATUS_EITHER}},
      {"! [[ a == a ]] | [[ a == a ]] <input",
       {0, 0, SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS}},
      {"! [[ a == a ]] | >receipt",
       {0, 0, SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS}},
      {"false | [[ a != a ]] || true", {0, SHELL_STATUS_FAILURE, 0, 0}},
      {"true <input; false", {0, 0, 0, 0}},
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof cases / sizeof cases[0]; ++j) {
    const char *source = cases[j].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    if (!shell_flow_graph_build(&dep, &graph)) {
      fprintf(stderr, "missing pipeline phase completion graph: %s\n", source);
      CHECK(false);
    }
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    for (unsigned k = 0; k <= SHELL_FLOW_PIPELINE_PHASE_RAW_RETURN; ++k) {
      shell_flow_pipeline_phase_status_t status;
      memset(&status, 0xff, sizeof status);
      shell_flow_pipeline_phase_status_build(&dep, &graph, &commands, k,
                                             &status);
      uint8_t expected = k == SHELL_FLOW_PIPELINE_PHASE_RAW_RETURN
                             ? cases[j].mask[0] | cases[j].mask[1]
                             : cases[j].mask[k];
      unsigned used = 0;
      for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
        uint8_t mask = status.normal_return[owner];
        if (!mask)
          continue;
        CHECK(dep.nodes[owner].type == SHELL_NODE_CMD &&
              dep.nodes[owner].cmd.status_pipeline >=
                  SHELL_DEP_PIPE_STATUS_HEAD);
        CHECK(mask == expected);
        ++used;
      }
      CHECK(used == !!expected);
    }
  }
}

static void pipeline_member_terminal_status(void) {
  const struct {
    const char *source;
    shell_flow_pipeline_member_status_t phase[2];
  } cases[] = {
      {"(( 0 )) | true <input",
       {{0, SHELL_STATUS_EITHER, 0, 0},
        {SHELL_STATUS_SUCCESS, 0, SHELL_STATUS_FAILURE, 0}}},
      {"! (( 0 )) | [[ a == a ]] <input",
       {{0, SHELL_STATUS_EITHER, 0, 0},
        {SHELL_STATUS_FAILURE, 0, SHELL_STATUS_SUCCESS, 0}}},
      {"false | [[ -e probe ]]",
       {{0, SHELL_STATUS_EITHER, 0, 0},
        {SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE, 0, 0}}},
      {"! [[ a == a ]] | >receipt",
       {{SHELL_STATUS_EITHER, 0, 0, 0},
        {0, 0, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE}}},
      {"false && (( 0 )) | (( 1 )); true", {{0}, {0}}},
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof cases / sizeof *cases; ++j) {
    const char *source = cases[j].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached;
    shell_flow_command_index_t commands;
    shell_flow_pipeline_status_index_t status;
    shell_flow_pipeline_member_index_t phases;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_pipeline_status_index_build(&dep, &graph, &reached, &status);
    memset(&phases, 0xff, sizeof phases);
    shell_flow_pipeline_member_index_build(&dep, &graph, &commands, &status,
                                           &phases);
    unsigned seen = 0;
    for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
      shell_flow_pipeline_member_status_t got = phases.member[owner];
      if (status.head[owner] == SHELL_FLOW_NO_OWNER) {
        CHECK(!got.raw_success && !got.raw_failure && !got.setup_failure &&
              !got.redirect_success);
        continue;
      }
      CHECK(seen < 2);
      shell_flow_pipeline_member_status_t expected = cases[j].phase[seen++];
      CHECK(got.raw_success == expected.raw_success);
      CHECK(got.raw_failure == expected.raw_failure);
      CHECK(got.setup_failure == expected.setup_failure);
      CHECK(got.redirect_success == expected.redirect_success);
    }
    CHECK(seen == 2);
  }
}

static void pipeline_status_continuation_roots(void) {
  const char *const source[] = {
      "if (( 1 )) | worker <input; then only_yes; else only_no; fi; later",
      "if ! (( 1 )) | [[ -e probe ]]; then only_yes; else only_no; fi; later",
      "(( 1 )) | worker <input; later",
      "false && (( 0 )) | (( 1 )); later",
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof source / sizeof source[0]; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(source[j], strlen(source[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    if (!shell_flow_graph_build(&dep, &graph)) {
      fprintf(stderr, "missing pipeline continuation test graph: %s\n",
              source[j]);
      CHECK(false);
    }
    shell_flow_point_set_t reached, selected[2] = {0};
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_pipeline_status_index_t status;
    shell_flow_pipeline_status_index_build(&dep, &graph, &reached, &status);
    shell_flow_owner_set_t heads = {0};
    for (uint8_t owner = 0; owner < dep.node_count; ++owner)
      if (status.head[owner] == owner)
        shell_flow_owner_insert(&heads, owner);
    CHECK(shell_flow_owner_next(&heads, 0) != SHELL_FLOW_NO_OWNER);
    for (unsigned k = 0; k < 2; ++k) {
      CHECK(shell_flow_pipeline_continuation_roots(
                &graph, &reached, &status, &heads,
                k ? SHELL_STATUS_FAILURE : SHELL_STATUS_SUCCESS,
                &selected[k]) == (j != 3));
      const shell_flow_point_set_t cuts = {0};
      shell_flow_point_set_t closure;
      shell_flow_forward_cut_index(&graph, &selected[k], &cuts, &closure);
      shell_flow_command_index_t phases;
      shell_flow_command_index_build(&graph, &closure, &phases);
      for (uint16_t v = 0; v < phases.invocation_count; ++v) {
        const shell_dep_cmd_t *cmd =
            &dep.nodes[graph.points[phases.invocation[v]].owner].cmd;
        CHECK(strncmp(cmd->tokens[0], k ? "only_yes" : "only_no",
                      k ? sizeof("only_yes") - 1u : sizeof("only_no") - 1u));
        CHECK(strncmp(cmd->tokens[0], "worker", sizeof("worker") - 1u));
      }
      CHECK(phases.invocation_count == (j < 2 ? 2 : j == 2));
    }
    CHECK((!memcmp(selected[0].bits, selected[1].bits,
                   sizeof selected[0].bits)) == (j >= 2));
  }
}

static void pipeline_passive_body_phase_status(void) {
  const struct {
    const char *source;
    uint8_t yes[2], no[2];
  } cases[] = {
      {"(( 0 )) | [[ -e probe ]]",
       {0, SHELL_STATUS_SUCCESS},
       {SHELL_STATUS_EITHER, SHELL_STATUS_FAILURE}},
      {"! (( 1 )) | [[ a == a ]] <input",
       {SHELL_STATUS_EITHER, SHELL_STATUS_FAILURE},
       {0, 0}},
      {"! (( 1 )) | >output", {SHELL_STATUS_EITHER, 0}, {0, 0}},
      {"worker | [[ a != a ]]", {0, 0}, {0, SHELL_STATUS_FAILURE}},
      {"false && (( 0 )) | (( 1 ))", {0, 0}, {0, 0}},
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof cases / sizeof cases[0]; ++j) {
    const char *source = cases[j].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_pipeline_status_index_t index;
    shell_flow_pipeline_status_index_build(&dep, &graph, &reached, &index);
    const uint8_t *masks[] = {cases[j].yes, cases[j].no};
    for (unsigned k = 0; k < 2; ++k) {
      shell_flow_pipeline_phase_status_t status;
      memset(&status, 0xff, sizeof status);
      shell_flow_pipeline_passive_body_status_build(
          &dep, &index, k ? SHELL_STATUS_FAILURE : SHELL_STATUS_SUCCESS,
          &status);
      unsigned seen = 0;
      for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
        if (index.head[owner] == SHELL_FLOW_NO_OWNER) {
          CHECK(!status.normal_return[owner]);
          continue;
        }
        CHECK(seen < 2 && status.normal_return[owner] == masks[k][seen]);
        ++seen;
      }
      CHECK(seen == 2);
    }
  }
}

static void pipeline_passive_tail_continuations(void) {
  static const struct {
    const char *source;
    uint8_t raw;
    bool matched, uncovered, possible, conditional;
  } scripts[] = {
      {"(( 1 )) | [[ -e probe ]] && deploy", SHELL_STATUS_SUCCESS, true, false,
       true, true},
      {"! (( 1 )) | [[ -e probe ]] || deploy", SHELL_STATUS_SUCCESS, true,
       false, true, true},
      {"(( 1 )) | [[ -e probe ]] <input || deploy", SHELL_STATUS_FAILURE, true,
       true, true, true},
      {"! (( 1 )) | [[ -e probe ]] <input && deploy", SHELL_STATUS_FAILURE,
       true, true, true, true},
      {"worker <input | [[ a == a ]] && deploy", SHELL_STATUS_SUCCESS, true,
       false, true, true},
      {"[[ a == a ]] | worker && deploy", SHELL_STATUS_SUCCESS, false, true,
       false, false},
      {"[[ -e probe ]] | [[ a == a ]] && deploy", SHELL_STATUS_FAILURE, false,
       true, false, false},
      {"(( 1 )) | [[ -e probe ]]; deploy", SHELL_STATUS_SUCCESS, false, true,
       true, true},
      {"(( 1 )) | [[ a == a ]] <input || deploy", SHELL_STATUS_FAILURE, false,
       true, false, false},
      {"(( 1 )) | [[ -e probe ]] && deploy", SHELL_STATUS_FAILURE, true, true,
       true, false},
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof scripts / sizeof scripts[0]; ++j) {
    const char *source = scripts[j].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached, entry = {0}, uncovered;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_point_insert(&entry, SHELL_FLOW_ENTRY_ID);
    shell_flow_pipeline_status_index_t index;
    shell_flow_pipeline_status_index_build(&dep, &graph, &reached, &index);
    shell_flow_owner_set_t owners = {0};
    for (uint8_t owner = 0; owner < dep.node_count; ++owner)
      if (index.head[owner] != SHELL_FLOW_NO_OWNER)
        shell_flow_owner_insert(&owners, owner);
    shell_flow_edge_cuts_t cuts = {0};
    CHECK(shell_flow_pipeline_passive_tail_cuts(&dep, &graph, &reached, &index,
                                                &owners, scripts[j].raw,
                                                &cuts) == scripts[j].matched);
    shell_flow_forward_edge_cut_index(&graph, &entry, &cuts, &uncovered);
    shell_flow_point_set_t possible = {0}, conditional;
    CHECK(shell_flow_pipeline_passive_tail_roots(
              &dep, &graph, &reached, &index, &owners, scripts[j].raw,
              &possible) == scripts[j].possible);
    shell_flow_point_set_t no_cuts = {0};
    shell_flow_forward_cut_index(&graph, &possible, &no_cuts, &conditional);
    bool found = false;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if (point->kind != SHELL_FLOW_INVOKE)
        continue;
      const shell_dep_cmd_t *command = &dep.nodes[point->owner].cmd;
      if (command->token_lens[0] == 6 &&
          !memcmp(command->tokens[0], "deploy", 6)) {
        found = true;
        CHECK(shell_flow_point_contains(&uncovered, at) ==
              scripts[j].uncovered);
        CHECK(shell_flow_point_contains(&conditional, at) ==
              scripts[j].conditional);
      }
    }
    CHECK(found);
  }
}

static void pipeline_fixed_upstream_body_cuts(void) {
  static const struct {
    const char *source;
    uint8_t raw;
    bool matched, uncovered;
  } scripts[] = {
      {"(( 1 )) | [[ -e probe ]]; deploy", SHELL_STATUS_SUCCESS, true, false},
      {"(( 0 )) | [[ a == a ]] && deploy", SHELL_STATUS_FAILURE, true, false},
      {"! (( 0 )) | [[ a == a ]] || deploy", SHELL_STATUS_FAILURE, true, false},
      {"(( 1 )) <input | [[ a == a ]] && deploy", SHELL_STATUS_SUCCESS, true,
       true},
      {"[[ -e probe ]] | [[ a == a ]] && deploy", SHELL_STATUS_SUCCESS, false,
       true},
      {"[[ -e probe ]] | [[ a == a ]] && deploy", SHELL_STATUS_FAILURE, false,
       true},
      {"(( 0 )) | [[ a == a ]] && deploy", SHELL_STATUS_SUCCESS, false, true},
      {"worker | [[ a == a ]] && deploy", SHELL_STATUS_SUCCESS, false, true},
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof scripts / sizeof scripts[0]; ++j) {
    const char *source = scripts[j].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached, entry = {0}, uncovered;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_point_insert(&entry, SHELL_FLOW_ENTRY_ID);
    shell_flow_pipeline_status_index_t index;
    shell_flow_pipeline_status_index_build(&dep, &graph, &reached, &index);
    shell_flow_owner_set_t owners = {0};
    for (uint8_t owner = 0; owner < dep.node_count; ++owner)
      if (index.head[owner] == owner)
        shell_flow_owner_insert(&owners, owner);
    shell_flow_edge_cuts_t cuts = {0};
    CHECK(shell_flow_pipeline_passive_body_cuts(&dep, &graph, &reached, &index,
                                                &owners, scripts[j].raw,
                                                &cuts) == scripts[j].matched);
    shell_flow_forward_edge_cut_index(&graph, &entry, &cuts, &uncovered);
    bool found = false;
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      const shell_flow_point_t *point = &graph.points[at];
      if (point->kind != SHELL_FLOW_INVOKE)
        continue;
      const shell_dep_cmd_t *command = &dep.nodes[point->owner].cmd;
      if (command->token_lens[0] == 6 &&
          !memcmp(command->tokens[0], "deploy", 6)) {
        found = true;
        CHECK(shell_flow_point_contains(&uncovered, at) ==
              scripts[j].uncovered);
      }
    }
    CHECK(found);
  }
}

static void pipeline_status_continuation_cuts(void) {
  const struct {
    const char *source;
    bool success_cut, failure_cut;
  } cases[] = {
      {"if (( 1 )) | [[ -e probe ]]; then only_yes; else only_no; fi", true,
       true},
      {"(( 1 )) | [[ -e probe ]]; later", false, false},
      {"(( 1 )) | worker <input; later", true, true},
      {"(( 1 )) | [[ a == a ]]; later", true, false},
      {"false && (( 0 )) | (( 1 )); later", false, false},
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof cases / sizeof cases[0]; ++j) {
    const char *source = cases[j].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached, entry = {0};
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_point_insert(&entry, SHELL_FLOW_ENTRY_ID);
    shell_flow_pipeline_status_index_t status;
    shell_flow_pipeline_status_index_build(&dep, &graph, &reached, &status);
    shell_flow_owner_set_t heads = {0};
    for (uint8_t owner = 0; owner < dep.node_count; ++owner)
      if (status.head[owner] == owner)
        shell_flow_owner_insert(&heads, owner);
    CHECK(shell_flow_owner_next(&heads, 0) != SHELL_FLOW_NO_OWNER);
    shell_flow_edge_cuts_t cuts = {0};
    CHECK(shell_flow_pipeline_continuation_cuts(&graph, &reached, &status,
                                                &heads, SHELL_STATUS_SUCCESS,
                                                &cuts) == cases[j].success_cut);
    shell_flow_point_set_t uncovered;
    shell_flow_forward_edge_cut_index(&graph, &entry, &cuts, &uncovered);
    if (j == 0) {
      shell_flow_command_index_t phases;
      shell_flow_command_index_build(&graph, &uncovered, &phases);
      CHECK(phases.invocation_count == 1);
      const shell_dep_cmd_t *survives =
          &dep.nodes[graph.points[phases.invocation[0]].owner].cmd;
      CHECK(!strncmp(survives->tokens[0], "only_no", sizeof "only_no" - 1u));
    }
    CHECK(shell_flow_pipeline_continuation_cuts(&graph, &reached, &status,
                                                &heads, SHELL_STATUS_FAILURE,
                                                &cuts) == cases[j].failure_cut);
    CHECK(shell_flow_pipeline_continuation_cuts(&graph, &reached, &status,
                                                &heads, SHELL_STATUS_EITHER,
                                                &cuts) == (j != 4));
    shell_flow_forward_edge_cut_index(&graph, &entry, &cuts, &uncovered);
    CHECK(shell_flow_point_contains(&uncovered, SHELL_FLOW_EXIT_SUCCESS_ID) ==
          (j == 4));
  }
}

static void pipeline_phase_continuation_cuts(void) {
  const struct {
    const char *source;
    uint8_t outputs[4];
  } cases[] = {
      {"if ! (( 1 )) | worker <input; then only_yes; else only_no; fi",
       {SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS, SHELL_STATUS_EITHER,
        SHELL_STATUS_SUCCESS}},
      {"[[ a == a ]] | false <input; later",
       {0, SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE}},
      {"! [[ a == a ]] | false <input; later",
       {0, SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS}},
      {"false | [[ a == a ]]; later", {0, SHELL_STATUS_SUCCESS, 0, 0}},
      {"(( 1 )) | [[ a == a ]] <input; later",
       {0, 0, SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE}},
      {"(( 1 )) <input | [[ a == a ]]; later",
       {0, 0, SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS}},
      {"! (( 1 )) <input | [[ a == a ]]; later",
       {0, 0, SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE}},
      {"worker <input | [[ a == a ]]; later",
       {SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS,
        SHELL_STATUS_SUCCESS}},
      {"! worker | [[ a == a ]]; later",
       {SHELL_STATUS_FAILURE, SHELL_STATUS_FAILURE, 0, 0}},
      {"false <input | [[ a == a ]]; later",
       {0, SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS}},
      {"[[ a == a ]] | worker; later",
       {SHELL_STATUS_SUCCESS, SHELL_STATUS_FAILURE, 0, 0}},
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof cases / sizeof cases[0]; ++j) {
    const char *source = cases[j].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached, entry = {0};
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_point_insert(&entry, SHELL_FLOW_ENTRY_ID);
    shell_flow_command_index_t commands;
    shell_flow_command_index_build(&graph, &reached, &commands);
    shell_flow_reverse_t reverse;
    shell_flow_reverse_build(&graph, &reverse);
    shell_flow_owner_set_t selected = {0};
    if (commands.setup_count)
      shell_flow_owner_insert(&selected, graph.points[commands.setup[0]].owner);
    else {
      CHECK(commands.invocation_count);
      shell_flow_owner_insert(&selected,
                              graph.points[commands.invocation[0]].owner);
    }
    for (unsigned phase = 0; phase < sizeof cases[j].outputs; ++phase) {
      for (unsigned result = 0; result < 2; ++result) {
        uint8_t mask = result ? SHELL_STATUS_FAILURE : SHELL_STATUS_SUCCESS;
        shell_flow_edge_cuts_t cuts = {0};
        bool expected = (cases[j].outputs[phase] & mask) != 0;
        CHECK(shell_flow_pipeline_phase_continuation_cuts(
                  &dep, &graph, &commands, &reverse, &selected, phase, mask,
                  &cuts) == expected);
        if (j == 0) {
          shell_flow_point_set_t uncovered;
          shell_flow_forward_edge_cut_index(&graph, &entry, &cuts, &uncovered);
          shell_flow_command_index_t after;
          shell_flow_command_index_build(&graph, &uncovered, &after);
          /* Success has two distinct phase origins; cutting just one
           * leaves the same branch possible via the other. */
          CHECK(after.invocation_count == (expected && result ? 2 : 3));
        }
      }
    }
  }
}

static void pipeline_any_raw_return_cuts(void) {
  static const char *const scripts[] = {
      "worker | [[ a == a ]]; deploy",
      "worker <input | [[ a == a ]]; deploy",
      "[[ a == a ]] | worker; deploy",
      "[[ a == a ]] | worker <input; deploy",
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof scripts / sizeof scripts[0]; ++j) {
    const char *source = scripts[j];
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_point_set_t reached, entry = {0}, uncovered;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_point_insert(&entry, SHELL_FLOW_ENTRY_ID);
    shell_flow_command_index_t commands;
    shell_flow_command_index_build(&graph, &reached, &commands);
    CHECK(commands.invocation_count == 2);
    shell_flow_reverse_t reverse;
    shell_flow_reverse_build(&graph, &reverse);
    shell_flow_owner_set_t owners = {0};
    shell_flow_owner_insert(&owners,
                            graph.points[commands.invocation[0]].owner);
    shell_flow_edge_cuts_t cuts = {0};
    CHECK(shell_flow_pipeline_phase_continuation_cuts(
        &dep, &graph, &commands, &reverse, &owners,
        SHELL_FLOW_PIPELINE_PHASE_RAW_RETURN, SHELL_STATUS_EITHER, &cuts));
    shell_flow_forward_edge_cut_index(&graph, &entry, &cuts, &uncovered);
    CHECK(shell_flow_point_contains(&uncovered, commands.invocation[1]) ==
          (j % 2u != 0));
  }
}

static void pipeline_phase_continuation_roots(void) {
  static const char source[] =
      "if ! (( 1 )) | worker <input; then only_yes; else only_no; fi";
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(shell_flow_graph_build(&dep, &graph));
  shell_flow_point_set_t reached;
  shell_flow_command_index_t phases;
  shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_command_index_build(&graph, &reached, &phases);
  CHECK(phases.setup_count == 1);
  shell_flow_owner_set_t selected = {0};
  shell_flow_owner_insert(&selected, graph.points[phases.setup[0]].owner);
  const uint8_t normal[4] = {SHELL_STATUS_FAILURE, SHELL_STATUS_SUCCESS,
                             SHELL_STATUS_EITHER, SHELL_STATUS_SUCCESS};
  for (unsigned phase = 0; phase < sizeof normal; ++phase) {
    for (unsigned result = 0; result < 2; ++result) {
      shell_flow_point_set_t roots = {0}, closure, cuts = {0};
      uint8_t desired = result ? SHELL_STATUS_FAILURE : SHELL_STATUS_SUCCESS;
      bool expected = (normal[phase] & desired) != 0;
      CHECK(shell_flow_pipeline_phase_continuation_roots(
                &dep, &graph, &phases, &selected, phase, desired, &roots) ==
            expected);
      shell_flow_forward_cut_index(&graph, &roots, &cuts, &closure);
      shell_flow_command_index_t after;
      shell_flow_command_index_build(&graph, &closure, &after);
      CHECK(after.invocation_count == expected);
      if (expected) {
        const shell_dep_cmd_t *target =
            &dep.nodes[graph.points[after.invocation[0]].owner].cmd;
        CHECK(!strncmp(target->tokens[0], result ? "only_no" : "only_yes",
                       result ? sizeof("only_no") - 1u
                              : sizeof("only_yes") - 1u));
      }
    }
  }
}

static void skipped_literal_conditional_keeps_pipeline_coverage(void) {
  const char *const source[] = {
      "[[ a != a ]] && (( 0 )) | [[ a == a ]]",
      "exit 1; [[ a == a ]] | [[ a != a ]]",
      "if [[ a != a ]]; then [[ a == a ]] | [[ a == a ]]; else true; fi",
      "false && [[ a == a ]] | [[ a == a ]]; (( 0 )) | [[ a == a ]]",
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof source / sizeof source[0]; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(source[j], strlen(source[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t graph;
    if (!shell_flow_graph_build(&dep, &graph)) {
      fprintf(stderr, "missing skipped literal pipeline graph: %s\n",
              source[j]);
      CHECK(false);
    }
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_pipeline_status_index_t status;
    shell_flow_pipeline_status_index_build(&dep, &graph, &reached, &status);
    unsigned runs = 0;
    for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
      if (status.head[owner] != owner)
        continue;
      CHECK(status.normal_return[owner] == (runs ? SHELL_STATUS_SUCCESS : 0));
      ++runs;
    }
    CHECK(runs == (j == 3 ? 2 : 1));
  }
  /* Truth still cannot be inferred by evaluating the skipped operand. */
  const char dynamic[] = "false && (( 0 )) | [[ $answer == a ]]";
  CHECK(shellsplit_test_dep_graph_parse(dynamic, sizeof dynamic - 1u,
                                        "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(!shell_flow_graph_build(&dep, &graph));
}

static void skipped_compound_literal_condition_keeps_pipeline_coverage(void) {
  const char *const source[] = {
      "false && (( 0 )) | [[ a == a && -n yes ]]",
      "false && (( 0 )) | [[ ! ( a == b || -z yes ) ]]",
      "false && (( 0 )) | [[ a == a || $opaque == b ]]",
      "false && (( 0 )) | [[ a != a && $opaque == b ]]",
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof source / sizeof source[0]; ++j) {
    CHECK(shellsplit_test_dep_graph_parse(source[j], strlen(source[j]),
                                          "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t graph;
    if (!shell_flow_graph_build(&dep, &graph)) {
      fprintf(stderr, "missing skipped compound pipeline graph: %s\n",
              source[j]);
      CHECK(false);
    }
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_pipeline_status_index_t status;
    shell_flow_pipeline_status_index_build(&dep, &graph, &reached, &status);
    unsigned runs = 0;
    for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
      if (status.head[owner] != owner)
        continue;
      CHECK(!status.normal_return[owner]);
      ++runs;
    }
    CHECK(runs == 1);
  }
  /* A decisive right arm is insufficient when the left arm could fail
   * during expansion rather than return a Boolean value. */
  const char dynamic[] = "false && (( 0 )) | [[ $answer == a || a == a ]]";
  CHECK(shellsplit_test_dep_graph_parse(dynamic, sizeof dynamic - 1u,
                                        "/project", NULL,
                                        &dep) == SHELL_DEP_OK);
  shell_flow_graph_t graph;
  CHECK(!shell_flow_graph_build(&dep, &graph));
}

static void skipped_numeric_conditions_keep_pipeline_coverage(void) {
  const struct {
    const char *source;
    shell_conditional_truth_t truth;
  } cases[] = {
      {"false && (( 0 )) | [[ 010 -gt 7 ]]", SHELL_CONDITIONAL_TRUE},
      {"false && (( 0 )) | [[ 2#101 -lt 4 ]]", SHELL_CONDITIONAL_FALSE},
      {"false && (( 0 )) | [[ '2+3' -eq 5 && -n yes ]]",
       SHELL_CONDITIONAL_TRUE},
      {"false && (( 0 )) | [[ counter -eq counter ]]", 0},
      {"false && (( 0 )) | [[ 8#9 -eq 1 ]]", 0},
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof cases / sizeof cases[0]; ++j) {
    const char *source = cases[j].source;
    shell_dep_error_t parsed = shellsplit_test_dep_graph_parse(
        source, strlen(source), "/project", NULL, &dep);
    if (parsed != SHELL_DEP_OK) {
      CHECK(cases[j].truth == SHELL_CONDITIONAL_UNKNOWN);
      continue;
    }
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t graph;
    bool built = shell_flow_graph_build(&dep, &graph);
    if (built != !!cases[j].truth) {
      fprintf(stderr, "unexpected skipped numeric CFG coverage: %s\n", source);
      CHECK(false);
    }
    if (!built)
      continue;
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    unsigned results = 0, literals = 0;
    for (uint8_t owner = 0; owner < dep.node_count; ++owner) {
      const shell_dep_node_t *node = &dep.nodes[owner];
      if (node->type == SHELL_NODE_CMD &&
          node->cmd.kind == SHELL_COMMAND_CONDITIONAL) {
        CHECK(node->cmd.conditional_truth == cases[j].truth);
        ++literals;
      }
    }
    for (uint16_t at = 0; at < graph.point_count; ++at) {
      if (graph.points[at].kind != SHELL_FLOW_PIPELINE_STATUS)
        continue;
      CHECK(!shell_flow_point_contains(&reached, at));
      ++results;
    }
    CHECK(results == 1 && literals == 1);
  }
}

static void pipeline_status_index(void) {
  const struct {
    const char *source;
    uint8_t masks[3], runs;
  } cases[] = {
      {"(( 0 )) | [[ -e probe ]] | [[ a == a ]]; "
       "! [[ a == a ]] | [[ b != b ]]; [[ a == a ]]",
       {SHELL_STATUS_SUCCESS, SHELL_STATUS_SUCCESS},
       2},
      {"! [[ a == a ]] | [[ -e probe ]] <input; "
       "[[ a == a ]] | [[ b != b ]] || [[ a == a ]]",
       {SHELL_STATUS_EITHER, SHELL_STATUS_FAILURE},
       2},
      {"false && (( 0 )) | (( 1 )); "
       "if (( 0 )) | [[ a == a ]]; then [[ a == a ]]; fi",
       {0, SHELL_STATUS_SUCCESS},
       2},
  };
  static shell_dep_graph_t dep;
  for (unsigned j = 0; j < sizeof cases / sizeof cases[0]; ++j) {
    const char *source = cases[j].source;
    CHECK(shellsplit_test_dep_graph_parse(source, strlen(source), "/project",
                                          NULL, &dep) == SHELL_DEP_OK);
    shell_flow_graph_t graph;
    if (!shell_flow_graph_build(&dep, &graph)) {
      fprintf(stderr, "missing pipeline status index graph: %s\n", source);
      CHECK(false);
    }
    shell_flow_point_set_t reached;
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_pipeline_status_index_t status;
    memset(&status, 0xff, sizeof status);
    shell_flow_pipeline_status_index_build(&dep, &graph, &reached, &status);
    unsigned runs = 0;
    uint8_t head = SHELL_FLOW_NO_OWNER;
    for (uint8_t n = 0; n < dep.node_count; ++n) {
      const shell_dep_node_t *node = &dep.nodes[n];
      uint8_t mark =
          node->type == SHELL_NODE_CMD ? node->cmd.status_pipeline : 0;
      if (mark == SHELL_DEP_PIPE_STATUS_HEAD) {
        head = n;
        CHECK(runs < cases[j].runs);
        CHECK(status.normal_return[head] == cases[j].masks[runs++]);
      } else {
        CHECK(!status.normal_return[n]);
      }
      if (mark >= SHELL_DEP_PIPE_STATUS_HEAD) {
        CHECK(head != SHELL_FLOW_NO_OWNER && status.head[n] == head);
      } else {
        CHECK(status.head[n] == SHELL_FLOW_NO_OWNER);
      }
    }
    CHECK(runs == cases[j].runs);
  }
}

static void pipeline_masking_grade_raw(void) {
  expect_pipeline_grade("false | [[ -e receipt && -f artifact ]]",
                        SHELL_FLOW_PIPELINE_RAW_FAILURE, "false", NULL);
  expect_pipeline_grade("false | [[ a == a ]]", SHELL_FLOW_PIPELINE_RAW_FAILURE,
                        "false", "false");
  expect_pipeline_grade("false | [[ -e probe ]]",
                        SHELL_FLOW_PIPELINE_RAW_FAILURE, "false", NULL);
  expect_pipeline_grade("false | [[ a != a ]]", SHELL_FLOW_PIPELINE_RAW_FAILURE,
                        NULL, NULL);
}

static void pipeline_masking_grade_setup(void) {
  expect_pipeline_grade("true <fixture | [[ -e receipt && -f artifact ]]",
                        SHELL_FLOW_PIPELINE_SETUP_FAILURE, "true", NULL);
  expect_pipeline_grade("true <fixture | [[ a == a ]]",
                        SHELL_FLOW_PIPELINE_SETUP_FAILURE, "true", "true");
  expect_pipeline_grade("true <fixture | [[ -e fixture ]]",
                        SHELL_FLOW_PIPELINE_SETUP_FAILURE, "true", NULL);
  expect_pipeline_grade("[[ a == a ]] | true <fixture",
                        SHELL_FLOW_PIPELINE_SETUP_FAILURE, NULL, NULL);
}

static void pipeline_masking_grade_negation(void) {
  expect_pipeline_grade("! [[ a == a ]] | worker",
                        SHELL_FLOW_PIPELINE_RAW_FAILURE, "worker", "worker");
  expect_pipeline_grade("! [[ a == a ]] | true <fixture",
                        SHELL_FLOW_PIPELINE_SETUP_FAILURE, "true", "true");
  expect_pipeline_grade("! false | [[ -e probe ]]",
                        SHELL_FLOW_PIPELINE_RAW_FAILURE, "false", NULL);
  expect_pipeline_grade("! false | [[ a == a ]]",
                        SHELL_FLOW_PIPELINE_RAW_FAILURE, NULL, NULL);
}

static void pipeline_masking_grade_not_completion(void) {
  expect_pipeline_grade("false | [[ a != a ]] || true",
                        SHELL_FLOW_PIPELINE_RAW_FAILURE, NULL, NULL);
  expect_pipeline_grade("false; [[ a == a ]] | [[ a == a ]]",
                        SHELL_FLOW_PIPELINE_RAW_FAILURE, NULL, NULL);
  expect_pipeline_grade(">receipt | [[ a == a ]]",
                        SHELL_FLOW_PIPELINE_SETUP_FAILURE, NULL, NULL);
  expect_pipeline_grade("{ true; } >receipt; true | [[ a == a ]]",
                        SHELL_FLOW_PIPELINE_SETUP_FAILURE, NULL, NULL);
}

static void bounded_occurrence_chain(void) {

  enum { N = SHELL_FLOW_MAX_ATTEMPT_LIMIT + 2u };
  shell_flow_graph_t graph = {.point_count = N};
  uint8_t labels[N] = {0};
  for (uint16_t i = 0; i + 1u < N; ++i) {
    graph.points[i].successor_count = 1;
    graph.points[i].successor[0] = i + 1u;
    labels[i + 1u] = UINT8_MAX;
  }
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic);
  for (uint8_t limit = 1; limit <= SHELL_FLOW_MAX_ATTEMPT_LIMIT; ++limit)
    CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, limit) ==
          limit + 1u);
  labels[N - 1u] = 0;
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels,
                                       SHELL_FLOW_MAX_ATTEMPT_LIMIT) ==
        SHELL_FLOW_NO_POINT);
}

static void bounded_occurrence_alternatives(void) {

  shell_flow_graph_t graph = {.point_count = 8};
  const uint8_t labels[] = {7, 0, 7, 7, 7, 7, 7, 7};
  for (uint16_t i = 0; i < 7; ++i) {
    graph.points[i].successor_count = 1;
    graph.points[i].successor[0] = i + 1u;
  }
  graph.points[1].successor_count = 2;
  graph.points[1].successor[1] = 4;
  graph.points[3].successor[0] = 6;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 4) == 7);
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 5) ==
        SHELL_FLOW_NO_POINT);
}

static void bounded_occurrence_cycles(void) {

  shell_flow_graph_t graph = {.point_count = 7};
  const uint8_t labels[] = {0, 11, 0, 0, 11, 11, 11};
  for (uint16_t i = 0; i < 6; ++i) {
    graph.points[i].successor_count = 1;
    graph.points[i].successor[0] = i + 1u;
  }
  graph.points[3].successor_count = 2;
  graph.points[3].successor[1] = 2;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, 1, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 3) == 6);
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 4) ==
        SHELL_FLOW_NO_POINT);
  graph.points[3].successor[1] = 1;
  shell_flow_forward_index(&graph, 1, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 8) == 1);
}

static void bounded_occurrence_disconnected(void) {

  shell_flow_graph_t graph = {.point_count = 5};
  graph.points[0].successor_count = 1;
  graph.points[0].successor[0] = 1;
  graph.points[1].successor_count = 1;
  graph.points[1].successor[0] = 0;
  graph.points[2].successor_count = 2;
  graph.points[2].successor[0] = 3;
  graph.points[2].successor[1] = 4;
  graph.points[3].successor_count = 1;
  graph.points[3].successor[0] = 3;
  uint8_t labels[] = {3, 3, 0, 0, 3};
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, 2, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 3) ==
        SHELL_FLOW_NO_POINT);
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  labels[1] = 0;
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 8) == 0);
}

static void bounded_occurrence_second_bank(void) {

  enum { KEYS = 70, BRANCH = 2u * KEYS, JOIN = 6u * KEYS + 1u };
  shell_flow_graph_t graph = {.point_count = JOIN + 1u};
  uint8_t labels[JOIN + 1u] = {0};
  for (uint16_t i = 0; i < JOIN; ++i) {
    graph.points[i].successor_count = 1;
    graph.points[i].successor[0] = i + 1u;
    if (i != BRANCH)
      labels[i] = (uint8_t)(1u + (i - (i > BRANCH)) % KEYS);
  }
  graph.points[BRANCH].successor_count = 2;
  graph.points[BRANCH].successor[1] = 4u * KEYS + 1u;
  graph.points[4u * KEYS].successor[0] = JOIN;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 4) ==
        SHELL_FLOW_NO_POINT);
  for (unsigned key = 63; key <= KEYS; ++key) {
    labels[JOIN] = (uint8_t)key;
    CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 4) == JOIN);
  }
}

/* Search the product graph of one selected label and concrete attempt
 * count. Unlike the solver this neither merges alternatives nor condenses
 * cycles, and it records all points that can be the crossing observation. */
enum { ATTEMPT_ORACLE_POINTS = 36 };

static void bounded_attempt_oracle(const shell_flow_graph_t *graph,
                                   uint16_t root, const uint8_t *labels,
                                   uint8_t limit, bool *witness,
                                   const uint8_t *weights,
                                   const uint16_t *offsets, bool any_key,
                                   const shell_flow_edge_cuts_t *resets) {
  enum { COUNTS = SHELL_FLOW_MAX_ATTEMPT_LIMIT + 1u };
  for (uint8_t key = 1; key <= 3; ++key) {
    struct pair {
      uint16_t point;
      uint8_t count;
    };
    struct pair queue[ATTEMPT_ORACLE_POINTS * COUNTS] = {{root, 0}};
    bool seen[ATTEMPT_ORACLE_POINTS][COUNTS] = {{false}};
    unsigned end = 1;
    seen[root][0] = true;
    for (unsigned j = 0; j < end; ++j) {
      uint16_t at = queue[j].point;
      unsigned count = queue[j].count;
      unsigned first = offsets ? offsets[at] : at;
      unsigned end_at = offsets ? offsets[at + 1u] : at + 1u;
      for (unsigned k = first; k < end_at; ++k)
        if (labels[k] == key ||
            (any_key && labels[k] == SHELL_FLOW_ANY_ATTEMPT_KEY)) {
          count += weights ? weights[k] : 1u;
          if (count > limit)
            witness[k] = true;
        }
      if (count > limit) {
        /* A later point can also witness the bound. Count saturation keeps
         * that suffix reachable without growing the oracle's state space. */
        count = limit;
      }
      const shell_flow_point_t *point = &graph->points[at];
      for (uint8_t e = 0; e < point->successor_count; ++e) {
        uint16_t to = point->successor[e];
        unsigned outgoing =
            resets && shell_flow_point_contains(&resets->edge[e], at) ? 0u
                                                                      : count;
        if (!seen[to][outgoing]) {
          seen[to][outgoing] = true;
          queue[end++] = (struct pair){to, (uint8_t)outgoing};
        }
      }
    }
  }
}

static void selective_family_batches_share_only_topology(void) {
  shell_flow_graph_t graph = {.point_count = 4,
                              .points = {
                                  {.successor = {1}, .successor_count = 1},
                                  {.successor = {2}, .successor_count = 1},
                                  {.successor = {0, 3}, .successor_count = 2},
                              }};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  /* Families 1 and 2 have identical cuts on the back edge. Family 3
   * has only one observation owner and can re-enter; its first excess
   * must not inherit either prior cut or build a second full schedule. */
  const uint16_t key_cuts[][2] = {{0}, {0}, {0x0201u}, {0}};
  const uint16_t offsets[] = {0, 2, 4, 5, 5};
  const uint8_t keys[] = {1, 2, 1, 2, 3};
  const uint8_t families[] = {1, 2, 3, 2};
  unsigned tested;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t builds =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE);
#endif
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, key_cuts, offsets, keys, NULL, families, 4,
            2, false, NULL, &tested) == 4);
  CHECK(tested == 3);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE) -
          builds ==
      1);
  builds =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE);
#endif
  const uint8_t weights[] = {1, 3, 1, 1, 1};
  /* Equal cuts don't combine their histories: the second family crosses
   * at its own original observation, and the third isn't visited. */
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, key_cuts, offsets, keys, weights, families,
            4, 2, false, NULL, &tested) == 1);
  CHECK(tested == 2);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE) -
          builds ==
      1);
#endif
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, key_cuts, offsets, keys, NULL, families, 2,
            2, false, NULL, &tested) == SHELL_FLOW_NO_POINT);
  CHECK(tested == 2);
  /* A fully metered query agrees with the unmetered witness. Cutting
   * one unit from its required budget cannot publish absence or a hit. */
  uint32_t remaining = 1000u;
  uint16_t metered;
  CHECK(shell_flow_sparse_family_interval_limit_metered(
      &graph, &reached, NULL, key_cuts, offsets, keys, weights, families, 4, 2,
      false, NULL, &remaining, &metered));
  CHECK(metered == 1u && remaining < 1000u);
  uint32_t cost = 1000u - remaining;
  remaining = cost - 1u;
  CHECK(!shell_flow_sparse_family_interval_limit_metered(
      &graph, &reached, NULL, key_cuts, offsets, keys, weights, families, 4, 2,
      false, NULL, &remaining, &metered));
  CHECK(metered == SHELL_FLOW_NO_POINT);
  remaining = cost;
  CHECK(shell_flow_sparse_family_interval_limit_metered(
      &graph, &reached, NULL, key_cuts, offsets, keys, weights, families, 4, 2,
      false, NULL, &remaining, &metered));
  CHECK(metered == 1u && remaining == 0u);
  /* Sorted dictionary order may interleave identical topologies. Both
   * groups must reuse their own schedules without sharing histories.
   * The second group cuts the second edge, which no other group cuts. */
  graph.points[1].successor[0] = 3;
  graph.points[1].successor[1] = 2;
  graph.points[1].successor_count = 2;
  const uint16_t interleaved_cuts[][2] = {{0}, {0, 0x0402u}, {0x0301u}, {0}};
  const uint16_t interleaved_offsets[] = {0, 4, 8, 8, 8};
  const uint8_t interleaved_keys[] = {1, 2, 3, 4, 1, 2, 3, 4};
  const uint8_t interleaved_families[] = {1, 2, 3, 4};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  builds =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE);
#endif
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, interleaved_cuts, interleaved_offsets,
            interleaved_keys, NULL, interleaved_families, 4, 2, false, NULL,
            &tested) == SHELL_FLOW_NO_POINT);
  CHECK(tested == 4u);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE) -
          builds ==
      2u);
#endif
}

static void selective_family_topology_summary_is_not_a_proof(void) {
  shell_flow_graph_t graph = {.point_count = 5u};
  for (uint16_t at = 0u; at < 4u; ++at) {
    graph.points[at].successor_count = 1u;
    graph.points[at].successor[0] = (uint16_t)(at + 1u);
  }
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0u, &reached);
  /* Edges 0+6 and 2+4 have the same size and sum. Only the exact cuts
   * distinguish whether the two second-family observations can pair. */
  const uint16_t resets[][2] = {{1}, {2}, {2}, {1}, {0}};
  const uint16_t offsets[] = {0, 1, 2, 2, 3, 4};
  const uint8_t keys[] = {1, 1, 2, 2};
  const uint8_t families[] = {1, 2};
  unsigned tested;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t compares = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_FAMILY_TOPOLOGY_COMPARE);
#endif
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, resets, offsets, keys, NULL, families, 2u,
            1u, false, NULL, &tested) == 3u);
  CHECK(tested == 2u);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FAMILY_TOPOLOGY_COMPARE) -
            compares ==
        1u);
#endif
  const uint16_t empty[][2] = {{0}, {0}, {0}, {0}, {0}};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  compares = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_FAMILY_TOPOLOGY_COMPARE);
#endif
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, empty, offsets, keys, NULL, families, 2u,
            2u, false, NULL, &tested) == SHELL_FLOW_NO_POINT);
  CHECK(tested == 2u);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FAMILY_TOPOLOGY_COMPARE) == compares);
#endif
}

static void metered_interval_preserves_largest_observation_index(void) {
  const shell_flow_graph_t graph = {.point_count = 1u};
  shell_flow_point_set_t reached = {0};
  shell_flow_point_insert(&reached, 0u);
  const uint16_t reset_keys[1][2] = {{0}};
  const uint16_t offsets[] = {0, UINT16_MAX};
  static const uint8_t keys[UINT16_MAX] = {[UINT16_MAX - 2u] = 1u,
                                           [UINT16_MAX - 1u] = 1u};
  const uint8_t families[] = {1u};
  uint32_t remaining = 3u * UINT16_MAX;
  uint16_t witness;
  CHECK(shell_flow_sparse_family_interval_limit_metered(
      &graph, &reached, NULL, reset_keys, offsets, keys, NULL, families, 1, 1,
      false, NULL, &remaining, &witness));
  CHECK(witness == UINT16_MAX - 1u);
}

static void single_family_owner_uses_cut_revisit_or_local_rank(void) {
  shell_flow_graph_t graph = {.point_count = 3,
                              .points = {
                                  {.successor = {1, 2}, .successor_count = 2},
                                  {.successor = {0}, .successor_count = 1},
                              }};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  const uint16_t offsets[] = {0, 3, 3, 3};
  const uint8_t keys[] = {1, 2, 1};
  const uint8_t weights[] = {0, 4, 3};
  const uint16_t key_cuts[][2] = {{0}, {1}, {0}};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t builds =
      shellsplit_test_metadata_work(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE);
#endif
  CHECK(shell_flow_sparse_weighted_family_interval_limit(
            &graph, &reached, NULL, key_cuts, offsets, keys, weights, 1u, 2u,
            false, NULL) == 2u);
  CHECK(shell_flow_sparse_weighted_family_interval_limit(
            &graph, &reached, NULL, key_cuts, offsets, keys, weights, 1u, 3u,
            false, NULL) == SHELL_FLOW_NO_POINT);
  CHECK(shell_flow_sparse_weighted_family_interval_limit(
            &graph, &reached, NULL, key_cuts, offsets, keys, weights, 2u, 4u,
            false, NULL) == 1u);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE) == builds);
#endif
}

static void metered_single_owner_visits_only_its_short_return(void) {
  enum { POINTS = 257, OBS = POINTS - 2, LAST = POINTS - 1 };
  shell_flow_graph_t graph = {.point_count = POINTS};
  uint16_t offsets[POINTS + 1u] = {0};
  for (uint16_t at = 0; at < LAST; ++at) {
    graph.points[at].successor_count = 1u;
    graph.points[at].successor[0] = (uint16_t)(at + 1u);
  }
  graph.points[LAST].successor_count = 1u;
  graph.points[LAST].successor[0] = OBS;
  offsets[LAST] = offsets[POINTS] = 1u;
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  const uint8_t keys[] = {1u};
  const uint16_t reset_keys[POINTS][2] = {{0}};
  const uint16_t split_keys[POINTS][2] = {[LAST] = {1}};
  uint32_t remaining = POINTS + 7u;
  uint16_t witness;
  CHECK(shell_flow_sparse_family_interval_limit_metered(
      &graph, &reached, NULL, reset_keys, offsets, keys, NULL, keys, 1, 1,
      false, NULL, &remaining, &witness));
  CHECK(witness == 0u && remaining == 0u);
  remaining = POINTS + 5u;
  CHECK(!shell_flow_sparse_family_interval_limit_metered(
      &graph, &reached, NULL, split_keys, offsets, keys, NULL, keys, 1, 1,
      false, NULL, &remaining, &witness));
  CHECK(witness == SHELL_FLOW_NO_POINT);
  remaining = POINTS + 6u;
  CHECK(shell_flow_sparse_family_interval_limit_metered(
      &graph, &reached, NULL, split_keys, offsets, keys, NULL, keys, 1, 1,
      false, NULL, &remaining, &witness));
  CHECK(witness == SHELL_FLOW_NO_POINT && remaining == 0u);
}

static void selective_family_projection_skips_empty_and_dead_owners(void) {
  /* Branch to an unselected exit and put hundreds of empty points between
   * the two observation owners. The selective reset has no observation. */
  enum { POINTS = 400, RESET = 200, LAST = 397, LIVE = 398, DEAD = 399 };
  shell_flow_graph_t graph = {.point_count = POINTS};
  uint16_t offsets[POINTS + 1u];
  for (unsigned i = 0; i < POINTS; ++i) {
    if (i < LIVE) {
      graph.points[i].successor[0] = (uint16_t)(i + 1u);
      graph.points[i].successor_count = 1u;
    }
    offsets[i] = i == 0 ? 0u : (i <= LAST ? 1u : 2u);
  }
  graph.points[0].successor[1] = DEAD;
  graph.points[0].successor_count = 2u;
  offsets[POINTS] = 3u;
  shell_flow_point_set_t reached, live;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_reverse_t reverse;
  const uint16_t end = LIVE;
  shell_flow_reverse_build(&graph, &reverse);
  shell_flow_reverse_index(&graph, &reverse, &end, 1, &live);
  uint16_t key_cuts[POINTS][2] = {[RESET] = {0x0201u}};
  /* Most reset-only owners belong to a different family. Even the
   * same key encoded in both lanes of one edge is a single incidence. */
  for (uint16_t at = 1u; at < RESET; ++at)
    key_cuts[at][0] = 0x0909u;
  key_cuts[RESET - 1u][0] = 0x0202u;
  const uint16_t (*resets)[2] = (const uint16_t (*)[2])key_cuts;
  const uint8_t keys[] = {SHELL_FLOW_ANY_ATTEMPT_KEY,
                          SHELL_FLOW_ANY_ATTEMPT_KEY, 1u};
  const uint8_t families[] = {1u, 2u, 3u};
  unsigned tested;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t incidences = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_FAMILY_RESET_INCIDENCE);
  size_t owners = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_FAMILY_PROJECT_OWNER);
#endif
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, resets, offsets, keys, NULL, families, 3, 1,
            true, &live, &tested) == 1u);
  CHECK(tested == 3u);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FAMILY_PROJECT_OWNER) -
            owners ==
        6u);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FAMILY_RESET_INCIDENCE) -
            incidences ==
        3u);
#endif
  CHECK(shell_flow_sparse_key_family_interval_limit(&graph, &reached, NULL,
                                                    resets, offsets, keys, 1u,
                                                    1u, true, NULL) == 2u);
}

static void selective_family_observation_incidence_merges_original_order(void) {
  enum { POINTS = 18, FAMILIES = 8, WILDCARD = 16 };
  shell_flow_graph_t graph = {.point_count = POINTS};
  const uint16_t reset_keys[POINTS][2] = {{0}};
  const uint8_t families[FAMILIES] = {1, 2, 3, 4, 5, 6, 7, 8};
  uint16_t offsets[POINTS + 1u] = {0};
  uint8_t keys[WILDCARD + 1u];
  uint8_t weights[WILDCARD + 1u];
  for (uint16_t at = 0; at + 1u < POINTS; ++at) {
    graph.points[at].successor_count = 1u;
    graph.points[at].successor[0] = (uint16_t)(at + 1u);
    offsets[at] = at;
    keys[at] =
        at < WILDCARD ? (uint8_t)(1u + at / 2u) : SHELL_FLOW_ANY_ATTEMPT_KEY;
    weights[at] = 1u;
  }
  offsets[WILDCARD + 1u] = offsets[POINTS] = WILDCARD + 1u;
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  unsigned tested;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t owners = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_FAMILY_PROJECT_OWNER);
  size_t scans = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_FAMILY_OBSERVATION_SCAN);
#endif
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, reset_keys, offsets, keys, weights,
            families, FAMILIES, 3u, true, NULL,
            &tested) == SHELL_FLOW_NO_POINT);
  CHECK(tested == FAMILIES);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FAMILY_PROJECT_OWNER) -
            owners ==
        3u * FAMILIES);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FAMILY_OBSERVATION_SCAN) -
            scans ==
        WILDCARD + 1u);
#endif
  weights[WILDCARD - 1u] = 2u;
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, reset_keys, offsets, keys, weights,
            families, FAMILIES, 3u, true, NULL, &tested) == WILDCARD);
  CHECK(tested == FAMILIES);
  CHECK(shell_flow_sparse_weighted_family_interval_limit(
            &graph, &reached, NULL, reset_keys, offsets, keys, weights, 8u, 3u,
            true, NULL) == WILDCARD);
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, reset_keys, offsets, keys, weights,
            families, FAMILIES, 3u, false, NULL,
            &tested) == SHELL_FLOW_NO_POINT);
  weights[WILDCARD - 1u] = 255u;
  weights[WILDCARD] = 0u;
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, reset_keys, offsets, keys, weights,
            families, FAMILIES, 3u, true, NULL, &tested) == WILDCARD - 1u);
}

static void selective_family_schedule_excludes_other_exit_components(void) {
  enum { POINTS = 599, LIVE = 3, OTHER = 4 };
  shell_flow_graph_t graph = {
      .point_count = POINTS,
      .points = {
          {.successor = {1, OTHER}, .successor_count = 2},
          {.successor = {2}, .successor_count = 1},
          {.successor = {1, LIVE}, .successor_count = 2},
      }};
  for (uint16_t at = OTHER; at < POINTS; ++at) {
    graph.points[at].successor_count = 1u;
    graph.points[at].successor[0] = at + 1u < POINTS ? at + 1u : OTHER;
  }
  shell_flow_point_set_t reached, live;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_reverse_t reverse;
  const uint16_t end = LIVE;
  shell_flow_reverse_build(&graph, &reverse);
  shell_flow_reverse_index(&graph, &reverse, &end, 1, &live);
  /* The backing bitmap has padding beyond POINTS. Mark the first bit
   * outside the graph: it must never become a projected owner. */
  shell_flow_point_insert(&reached, POINTS);
  shell_flow_point_insert(&live, POINTS);
  uint16_t offsets[POINTS + 1u] = {0, 0, 2};
  for (unsigned at = LIVE; at <= POINTS; ++at)
    offsets[at] = at <= OTHER ? 4u : 5u;
  const uint16_t key_cuts[POINTS][2] = {[2] = {1u}};
  const uint8_t keys[] = {1, 2, 1, 2, 1};
  const uint8_t families[] = {1, 2};
  unsigned tested;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t live_owners = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_FAMILY_LIVE_OWNER);
  size_t activations = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_ACTIVATE);
#endif
  CHECK(shell_flow_sparse_family_interval_limit_batch(
            &graph, &reached, NULL, key_cuts, offsets, keys, NULL, families, 2,
            2u, false, &live, &tested) < 4u);
  CHECK(tested == 2u);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_FAMILY_LIVE_OWNER) -
            live_owners ==
        LIVE + 1u);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_ACTIVATE) -
            activations <=
        LIVE + 1u);
#endif
  CHECK(shell_flow_sparse_key_family_interval_limit(&graph, &reached, NULL,
                                                    key_cuts, offsets, keys, 1u,
                                                    2u, false, NULL) == 4u);
}

static void reverse_closure_widens_without_rescanning_its_members(void) {
  shell_flow_graph_t graph = {.point_count = 8,
                              .points = {
                                  {.successor = {1}, .successor_count = 1},
                                  {.successor = {2, 4}, .successor_count = 2},
                                  {.successor = {1, 3}, .successor_count = 2},
                                  {.successor_count = 0},
                                  {.successor = {5}, .successor_count = 1},
                                  {.successor = {6}, .successor_count = 1},
                                  {.successor_count = 0},
                                  {.successor = {7}, .successor_count = 1},
                              }};
  shell_flow_reverse_t index;
  shell_flow_reverse_build(&graph, &index);
  const uint16_t roots[] = {3, 6, 6};
  shell_flow_point_set_t incremental, fresh;
  shell_flow_reverse_index(&graph, &index, roots, 1, &incremental);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t visits = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_REVERSE_CLOSE_VISIT);
#endif
  shell_flow_reverse_extend(&graph, &index, roots, 3, &incremental);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_REVERSE_CLOSE_VISIT) -
            visits ==
        3u);
  visits = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_REVERSE_CLOSE_VISIT);
#endif
  shell_flow_reverse_extend(&graph, &index, roots, 3, &incremental);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_REVERSE_CLOSE_VISIT) == visits);
#endif
  shell_flow_reverse_index(&graph, &index, roots, 3, &fresh);
  CHECK(shell_flow_point_sets_equal(&graph, &incremental, &fresh));
  CHECK(!shell_flow_point_contains(&incremental, 7));

  /* The first original lane at 1 jumps into the shared success prefix.
   * Keep the second lane when adding a failure root, then ensure the
   * same edge-cut closure is obtained from scratch. */
  shell_flow_edge_cuts_t cuts = {0};
  shell_flow_point_insert(&cuts.edge[0], 1);
  shell_flow_point_insert(&cuts.edge[0], 4);
  shell_flow_reverse_edge_cut_index(&graph, &index, roots, 1, &cuts,
                                    &incremental);
  CHECK(!shell_flow_point_contains(&incremental, 0));
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  visits = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_REVERSE_CLOSE_VISIT);
#endif
  shell_flow_reverse_edge_cut_extend(&graph, &index, roots, 3, &cuts,
                                     &incremental);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_REVERSE_CLOSE_VISIT) -
            visits ==
        2u);
#endif
  shell_flow_reverse_edge_cut_index(&graph, &index, roots, 3, &cuts, &fresh);
  CHECK(shell_flow_point_sets_equal(&graph, &incremental, &fresh));
  CHECK(!shell_flow_point_contains(&incremental, 4));
  CHECK(shell_flow_point_contains(&incremental, 5));
  CHECK(shell_flow_point_contains(&incremental, 6));
}

static void selective_partition_skips_bounded_uncut_families(void) {
  shell_flow_graph_t graph = {.point_count = 4,
                              .points = {
                                  {.successor = {0, 1}, .successor_count = 2},
                                  {.successor = {2}, .successor_count = 1},
                                  {.successor = {3}, .successor_count = 1},
                              }};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_edge_cuts_t resets = {0};
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build_between_resets(&graph, &reached, &resets,
                                           &schedule);
  CHECK(!schedule.acyclic);
  const uint16_t key_cuts[][2] = {{3}, {0}, {0}, {0}};
  const uint16_t offsets[] = {0, 1, 2, 3, 3};
  const uint8_t keys[] = {3, 1, SHELL_FLOW_ANY_ATTEMPT_KEY};
  uint8_t packed[3];
  shell_flow_key_partition_t partition;
  /* Only the cut family has a cyclic observation. The wildcard and named
   * acyclic observation may combine, but cannot exceed a cap of two. */
  shell_flow_partition_selective_keys_for_limit(&graph, &schedule.components,
                                                key_cuts, offsets, keys, NULL,
                                                2u, packed, &partition);
  CHECK(!partition.any_packed && partition.wildcard);
  CHECK(partition.selective_count == 1 && partition.selective[0] == 3);
  CHECK(packed[0] == 0 && packed[1] == 1 &&
        packed[2] == SHELL_FLOW_ANY_ATTEMPT_KEY);
  shell_flow_partition_selective_keys_for_limit(&graph, &schedule.components,
                                                key_cuts, offsets, keys, NULL,
                                                1u, packed, &partition);
  CHECK(partition.any_packed);
  CHECK(shell_flow_sparse_key_attempt_limit_with_reset_schedule(
            &graph, &schedule, &resets, offsets, packed, 1u) == 2u);
  /* A weighted anonymous lane can cross by itself, even with no named
   * observation in that packed lane. */
  const uint8_t anonymous[] = {3, 0, SHELL_FLOW_ANY_ATTEMPT_KEY};
  const uint8_t weights[] = {1, 1, 3};
  shell_flow_partition_selective_keys_for_limit(
      &graph, &schedule.components, key_cuts, offsets, anonymous, weights, 2u,
      packed, &partition);
  CHECK(partition.any_packed && partition.wildcard);
  CHECK(shell_flow_sparse_weighted_key_attempt_limit_on_schedule(
            &graph, &schedule, &resets, offsets, packed, weights, 2u) == 2u);
}

static void bounded_occurrence_product_oracle(void) {

  uint32_t random_state = UINT32_C(0xb35202e1);
  uint32_t weight_state = UINT32_C(0xb6785a91);
  unsigned acyclic = 0, cyclic = 0, pruned = 0;
  for (unsigned sample = 0; sample < 2400; ++sample) {
    shell_flow_graph_t graph = {.point_count = 1u + next_random(&random_state) %
                                                        ATTEMPT_ORACLE_POINTS};
    uint16_t n = graph.point_count;
    uint8_t labels[ATTEMPT_ORACLE_POINTS], weights[ATTEMPT_ORACLE_POINTS];
    uint16_t offsets[ATTEMPT_ORACLE_POINTS + 1u] = {0};
    uint8_t sparse[3u * ATTEMPT_ORACLE_POINTS];
    for (uint16_t at = 0; at < n; ++at) {
      uint16_t last = offsets[at];
      unsigned observations = next_random(&weight_state) % 4u;
      for (unsigned k = 0; k < observations; ++k)
        sparse[last++] = (uint8_t)(next_random(&weight_state) % 4u);
      offsets[at + 1u] = last;
      labels[at] = (uint8_t)(next_random(&random_state) % 4u);
      weights[at] = (uint8_t)(next_random(&weight_state) % 13u);
      unsigned count = next_random(&random_state) % 3u;
      unsigned lo = sample % 2u ? 0u : (unsigned)at + 1u;
      if (lo == n)
        count = 0;
      for (unsigned e = 0; e < count; ++e) {
        uint16_t to = lo + next_random(&random_state) % (n - lo);
        if (!e || to != graph.points[at].successor[0])
          graph.points[at].successor[graph.points[at].successor_count++] = to;
      }
    }
    uint16_t root = next_random(&random_state) % n;
    shell_flow_point_set_t reached;
    shell_flow_schedule_t schedule;
    shell_flow_forward_index(&graph, root, &reached);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    acyclic += schedule.acyclic;
    cyclic += !schedule.acyclic;
    uint8_t aggregate[3u * ATTEMPT_ORACLE_POINTS];
    memset(aggregate, 1, offsets[n]);
    uint8_t completing[3u * ATTEMPT_ORACLE_POINTS] = {0};
    uint16_t finish = next_random(&weight_state) % n;
    shell_flow_reverse_t reverse;
    shell_flow_point_set_t completion_live;
    shell_flow_reverse_build(&graph, &reverse);
    shell_flow_reverse_index(&graph, &reverse, &finish, 1, &completion_live);
    /* Independent forward walks decide which observations can precede
     * completion in the product-state oracle. */
    shell_flow_point_set_t target = {0};
    shell_flow_point_insert(&target, finish);
    for (uint16_t at = 0; at < n; ++at)
      if (shell_flow_find_reached(&graph, at, &target) != SHELL_FLOW_NO_POINT)
        memset(completing + offsets[at], 1, offsets[at + 1u] - offsets[at]);
    shell_flow_edge_cuts_t resets = {0};
    for (uint16_t at = 0; at < n; ++at)
      for (uint8_t e = 0; e < graph.points[at].successor_count; ++e)
        if ((sample + 3u * at + e) % 4u == 0)
          shell_flow_point_insert(&resets.edge[e], at);
    uint16_t keyed_reset[ATTEMPT_ORACLE_POINTS][2] = {{0}};
    for (uint16_t at = 0; at < n; ++at)
      for (uint8_t e = 0; e < graph.points[at].successor_count; ++e)
        keyed_reset[at][e] = (uint16_t)(((sample + at + e * 3u) % 4u) |
                                        ((sample >> (at % 5u)) % 4u << 8));
    shell_flow_schedule_t retained;
    shell_flow_schedule_build_between_resets(&graph, &reached, &resets,
                                             &retained);
    uint16_t frontier[UINT8_MAX + 1u], retained_frontier[UINT8_MAX + 1u];
    shell_flow_sparse_total_attempt_frontier(&graph, &schedule, NULL, offsets,
                                             NULL, frontier);
    shell_flow_sparse_total_attempt_frontier(&graph, &retained, &resets,
                                             offsets, NULL, retained_frontier);
    for (unsigned cap = 0; cap <= UINT8_MAX; ++cap) {
      CHECK(frontier[cap] == shell_flow_sparse_total_attempt_limit(
                                 &graph, &schedule, offsets, (uint8_t)cap));
      CHECK(retained_frontier[cap] ==
            shell_flow_sparse_total_attempt_limit_with_reset_schedule(
                &graph, &retained, &resets, offsets, (uint8_t)cap));
    }
    uint16_t completing_frontier[UINT8_MAX + 1u];
    shell_flow_sparse_total_attempt_frontier(&graph, &retained, &resets,
                                             offsets, &completion_live,
                                             completing_frontier);
    uint8_t sparse_weights[3u * ATTEMPT_ORACLE_POINTS];
    for (uint16_t j = 0; j < offsets[n]; ++j)
      sparse_weights[j] = (uint8_t)((sample + 7u * j) % 16u);
    for (uint8_t limit = 1; limit <= SHELL_FLOW_MAX_ATTEMPT_LIMIT; ++limit) {
      bool witness[ATTEMPT_ORACLE_POINTS] = {false};
      bounded_attempt_oracle(&graph, root, labels, limit, witness, NULL, NULL,
                             false, NULL);
      uint16_t got =
          shell_flow_label_attempt_limit(&graph, &schedule, labels, limit);
      bool expected = false;
      for (uint16_t at = 0; at < n; ++at)
        expected |= witness[at];
      CHECK(got == SHELL_FLOW_NO_POINT ? !expected : got < n && witness[got]);
      memset(witness, 0, sizeof witness);
      bounded_attempt_oracle(&graph, root, labels, limit, witness, weights,
                             NULL, false, NULL);
      got = shell_flow_weighted_label_attempt_limit(&graph, &schedule, labels,
                                                    weights, limit);
      expected = false;
      for (uint16_t at = 0; at < n; ++at)
        expected |= witness[at];
      CHECK(got == SHELL_FLOW_NO_POINT ? !expected : got < n && witness[got]);
      bool sparse_witness[3u * ATTEMPT_ORACLE_POINTS] = {false};
      bounded_attempt_oracle(&graph, root, sparse, limit, sparse_witness, NULL,
                             offsets, false, NULL);
      got = shell_flow_sparse_label_attempt_limit(&graph, &schedule, offsets,
                                                  sparse, limit);
      expected = false;
      for (uint16_t j = 0; j < offsets[n]; ++j)
        expected |= sparse_witness[j];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, sparse, limit, sparse_witness,
                             sparse_weights, offsets, false, NULL);
      got = shell_flow_sparse_weighted_label_attempt_limit(
          &graph, &schedule, offsets, sparse, sparse_weights, limit);
      expected = false;
      for (uint16_t j = 0; j < offsets[n]; ++j)
        expected |= sparse_witness[j];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, sparse, limit, sparse_witness,
                             sparse_weights, offsets, false, &resets);
      got = shell_flow_sparse_weighted_label_attempt_limit_on_schedule(
          &graph, &retained, &resets, offsets, sparse, sparse_weights, limit);
      expected = false;
      for (uint16_t j = 0; j < offsets[n]; ++j)
        expected |= sparse_witness[j];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      uint8_t uncertain[3u * ATTEMPT_ORACLE_POINTS];
      memcpy(uncertain, sparse, offsets[n]);
      for (uint16_t j = 0; j < offsets[n]; ++j)
        if ((j + sample) % 4u == 0)
          uncertain[j] = SHELL_FLOW_ANY_ATTEMPT_KEY;
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, uncertain, limit, sparse_witness,
                             NULL, offsets, true, NULL);
      got = shell_flow_sparse_key_attempt_limit(&graph, &schedule, offsets,
                                                uncertain, limit);
      expected = false;
      for (uint16_t j = 0; j < offsets[n]; ++j)
        expected |= sparse_witness[j];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, uncertain, limit, sparse_witness,
                             NULL, offsets, true, &resets);
      got = shell_flow_sparse_key_attempt_limit_with_reset_schedule(
          &graph, &retained, &resets, offsets, uncertain, limit);
      expected = false;
      for (uint16_t j = 0; j < offsets[n]; ++j)
        expected |= sparse_witness[j];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, uncertain, limit, sparse_witness,
                             sparse_weights, offsets, true, &resets);
      got = shell_flow_sparse_weighted_key_attempt_limit_on_schedule(
          &graph, &retained, &resets, offsets, uncertain, sparse_weights,
          limit);
      expected = false;
      for (uint16_t j = 0; j < offsets[n]; ++j)
        expected |= sparse_witness[j];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      if (retained.acyclic) {
        bool possible[3u * ATTEMPT_ORACLE_POINTS] = {false};
        for (uint8_t key = 1u; key <= 4u; ++key) {
          shell_flow_edge_cuts_t cuts = resets;
          for (uint16_t at = 0; at < n; ++at)
            for (uint8_t e = 0; e < graph.points[at].successor_count; ++e)
              if ((uint8_t)keyed_reset[at][e] == key ||
                  (keyed_reset[at][e] >> 8) == key)
                shell_flow_point_insert(&cuts.edge[e], at);
          uint8_t one_family[3u * ATTEMPT_ORACLE_POINTS];
          for (uint16_t j = 0; j < offsets[n]; ++j)
            one_family[j] = uncertain[j] == key ||
                            uncertain[j] == SHELL_FLOW_ANY_ATTEMPT_KEY;
          bounded_attempt_oracle(&graph, root, one_family, limit, possible,
                                 sparse_weights, offsets, false, &cuts);
        }
        got = shell_flow_sparse_weighted_key_selective_limit_ordered(
            &graph, &retained.order, &resets,
            (const uint16_t (*)[2])keyed_reset, offsets, uncertain,
            sparse_weights, limit);
        expected = false;
        for (uint16_t j = 0; j < offsets[n]; ++j)
          expected |= possible[j];
        CHECK(got == SHELL_FLOW_NO_POINT ? !expected
                                         : got < offsets[n] && possible[got]);
        /* Even neighboring raw ports of one command can select different
         * outgoing lanes. Compare the owner view against exact dense cuts. */
        shell_flow_edge_cuts_t selected = {0};
        uint16_t owner_cut[SHELL_DEP_MAX_NODES] = {0};
        uint16_t dense[ATTEMPT_ORACLE_POINTS][2] = {{0}};
        for (uint16_t at = 0; at < n; ++at) {
          graph.points[at].owner = (uint8_t)(at / 2u);
          owner_cut[at / 2u] |= (uint16_t)(1u + (at / 2u) % 4u);
        }
        for (uint16_t at = 0; at < n; ++at)
          for (unsigned e = 0; e < graph.points[at].successor_count; ++e)
            if ((at + e + sample) % 3u) {
              shell_flow_point_insert(&selected.edge[e], at);
              dense[at][e] = owner_cut[at / 2u];
            }
        got = shell_flow_sparse_weighted_key_selective_limit_ordered(
            &graph, &retained.order, &resets, (const uint16_t (*)[2])dense,
            offsets, uncertain, sparse_weights, limit);
        CHECK(got ==
              shell_flow_sparse_weighted_owner_key_selective_limit_ordered(
                  &graph, &retained.order, &resets, &selected, owner_cut,
                  offsets, uncertain, sparse_weights, limit));
      }
      uint8_t family = (uint8_t)(1u + sample % 3u);
      bool include_unresolved = (sample & 1u) != 0;
      bool completing_only = (sample & 2u) != 0;
      shell_flow_edge_cuts_t oracle_cuts = resets;
      for (uint16_t at = 0; at < n; ++at)
        for (uint8_t e = 0; e < graph.points[at].successor_count; ++e)
          if ((uint8_t)keyed_reset[at][e] == family ||
              (keyed_reset[at][e] >> 8) == family)
            shell_flow_point_insert(&oracle_cuts.edge[e], at);
      uint8_t family_labels[3u * ATTEMPT_ORACLE_POINTS] = {0};
      for (uint16_t k = 0; k < offsets[n]; ++k)
        if (!completing_only || completing[k])
          family_labels[k] = uncertain[k] == family ||
                             (include_unresolved &&
                              uncertain[k] == SHELL_FLOW_ANY_ATTEMPT_KEY);
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, family_labels, limit, sparse_witness,
                             NULL, offsets, false, &oracle_cuts);
      got = shell_flow_sparse_key_family_interval_limit(
          &graph, &reached, &resets, (const uint16_t (*)[2])keyed_reset,
          offsets, uncertain, family, limit, include_unresolved,
          completing_only ? &completion_live : NULL);
      expected = false;
      for (uint16_t j = 0; j < offsets[n]; ++j)
        expected |= sparse_witness[j];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, family_labels, limit, sparse_witness,
                             sparse_weights, offsets, false, &oracle_cuts);
      got = shell_flow_sparse_weighted_family_interval_limit(
          &graph, &reached, &resets, (const uint16_t (*)[2])keyed_reset,
          offsets, uncertain, sparse_weights, family, limit, include_unresolved,
          completing_only ? &completion_live : NULL);
      expected = false;
      for (uint16_t j = 0; j < offsets[n]; ++j)
        expected |= sparse_witness[j];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      if (retained.acyclic) {
        bool named_witness[3u * ATTEMPT_ORACLE_POINTS] = {false};
        for (uint8_t key = 1u; key <= 3u; ++key) {
          shell_flow_edge_cuts_t cuts = resets;
          for (uint16_t at = 0; at < n; ++at)
            for (uint8_t e = 0; e < graph.points[at].successor_count; ++e)
              if ((uint8_t)keyed_reset[at][e] == key ||
                  (keyed_reset[at][e] >> 8) == key)
                shell_flow_point_insert(&cuts.edge[e], at);
          for (uint16_t k = 0; k < offsets[n]; ++k)
            family_labels[k] = sparse[k] == key;
          bounded_attempt_oracle(&graph, root, family_labels, limit,
                                 named_witness, sparse_weights, offsets, false,
                                 &cuts);
        }
        got = shell_flow_sparse_weighted_selective_limit_ordered(
            &graph, &retained.order, &resets,
            (const uint16_t (*)[2])keyed_reset, offsets, sparse, sparse_weights,
            limit);
        expected = false;
        for (uint16_t j = 0; j < offsets[n]; ++j)
          expected |= named_witness[j];
        CHECK(got == SHELL_FLOW_NO_POINT
                  ? !expected
                  : got < offsets[n] && named_witness[got]);
      }
      {
        bool any_family = false;
        /* Three named families and a fresh one containing only wildcards. */
        for (uint8_t k = 1u; k <= 4u; ++k)
          any_family |=
              shell_flow_sparse_key_family_interval_limit(
                  &graph, &reached, &resets, (const uint16_t (*)[2])keyed_reset,
                  offsets, uncertain, k, limit, true,
                  NULL) != SHELL_FLOW_NO_POINT;
        uint16_t packed;
        if (retained.acyclic) {
          packed = shell_flow_sparse_key_selective_limit_ordered(
              &graph, &retained.order, &resets,
              (const uint16_t (*)[2])keyed_reset, offsets, uncertain, limit);
        } else {
          uint8_t fixed[3u * ATTEMPT_ORACLE_POINTS];
          shell_flow_key_partition_t partition;
          shell_flow_partition_selective_keys_for_limit(
              &graph, &retained.components, (const uint16_t (*)[2])keyed_reset,
              offsets, uncertain, NULL, limit, fixed, &partition);
          CHECK(partition.selective_count <= 3u);
          uint8_t all_fixed[3u * ATTEMPT_ORACLE_POINTS];
          shell_flow_key_partition_t all;
          shell_flow_partition_selective_keys(
              &graph, (const uint16_t (*)[2])keyed_reset, offsets, uncertain,
              all_fixed, &all);
          pruned += partition.selective_count < all.selective_count;
          packed =
              partition.any_packed
                  ? shell_flow_sparse_key_attempt_limit_with_reset_schedule(
                        &graph, &retained, &resets, offsets, fixed, limit)
                  : SHELL_FLOW_NO_POINT;
          for (unsigned k = 0;
               packed == SHELL_FLOW_NO_POINT && k < partition.selective_count;
               ++k)
            packed = shell_flow_sparse_key_family_interval_limit(
                &graph, &reached, &resets, (const uint16_t (*)[2])keyed_reset,
                offsets, uncertain, partition.selective[k], limit,
                partition.wildcard, NULL);
        }
        CHECK((packed != SHELL_FLOW_NO_POINT) == any_family);
        if (any_family)
          CHECK(packed < offsets[n] && uncertain[packed]);
      }
      if (!retained.acyclic) {
        uint8_t fixed[3u * ATTEMPT_ORACLE_POINTS];
        shell_flow_key_partition_t partition;
        shell_flow_partition_selective_keys_for_limit(
            &graph, &retained.components, (const uint16_t (*)[2])keyed_reset,
            offsets, uncertain, sparse_weights, limit, fixed, &partition);
        uint16_t packed =
            partition.any_packed
                ? shell_flow_sparse_weighted_key_attempt_limit_on_schedule(
                      &graph, &retained, &resets, offsets, fixed,
                      sparse_weights, limit)
                : SHELL_FLOW_NO_POINT;
        for (unsigned k = 0;
             packed == SHELL_FLOW_NO_POINT && k < partition.selective_count;
             ++k)
          packed = shell_flow_sparse_weighted_family_interval_limit(
              &graph, &reached, &resets, (const uint16_t (*)[2])keyed_reset,
              offsets, uncertain, sparse_weights, partition.selective[k], limit,
              partition.wildcard, NULL);
        bool any_weighted = false;
        for (uint8_t k = 1u; k <= 4u; ++k)
          any_weighted |=
              shell_flow_sparse_weighted_family_interval_limit(
                  &graph, &reached, &resets, (const uint16_t (*)[2])keyed_reset,
                  offsets, uncertain, sparse_weights, k, limit, true,
                  NULL) != SHELL_FLOW_NO_POINT;
        CHECK((packed != SHELL_FLOW_NO_POINT) == any_weighted);
        if (any_weighted)
          CHECK(packed < offsets[n] && uncertain[packed] &&
                sparse_weights[packed]);
      }
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, aggregate, limit, sparse_witness,
                             NULL, offsets, false, NULL);
      got = shell_flow_sparse_total_attempt_limit(&graph, &schedule, offsets,
                                                  limit);
      expected = false;
      for (uint16_t j = 0; j < offsets[n]; ++j)
        expected |= sparse_witness[j];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, aggregate, limit, sparse_witness,
                             NULL, offsets, false, &resets);
      got = shell_flow_sparse_total_attempt_limit_between_resets(
          &graph, &reached, &resets, offsets, limit);
      expected = false;
      for (uint16_t k = 0; k < offsets[n]; ++k)
        expected |= sparse_witness[k];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && sparse_witness[got]);
      /* The product-state walk still crosses resets to reach the original
       * completion. Check completion on the violating prefix's endpoint. */
      expected = false;
      for (uint16_t k = 0; k < offsets[n]; ++k)
        expected |= completing[k] && sparse_witness[k];
      got = shell_flow_sparse_total_attempt_limit_on_schedule(
          &graph, &retained, &resets, offsets, limit, &completion_live);
      CHECK(got == completing_frontier[limit]);
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && completing[got] && sparse_witness[got]);
      memset(sparse_witness, 0, sizeof sparse_witness);
      bounded_attempt_oracle(&graph, root, completing, limit, sparse_witness,
                             NULL, offsets, false, NULL);
      got = shell_flow_sparse_total_attempt_limit_to_completion(
          &graph, &schedule, offsets, limit, &completion_live);
      expected = false;
      for (uint16_t k = 0; k < offsets[n]; ++k)
        expected |= completing[k] && sparse_witness[k];
      CHECK(got == SHELL_FLOW_NO_POINT
                ? !expected
                : got < offsets[n] && completing[got] && sparse_witness[got]);
    }
  }
  CHECK(acyclic >= 1200 && cyclic >= 100 && pruned > 0u);
}

static void sparse_occurrence_second_bank(void) {
  /* Labels 1..64 occur in each alternate, so only 65 may repeat
   * on one route. It enters the second packed bank. */
  shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1},
                 {.successor_count = 0}}};
  uint8_t labels[130];
  const uint16_t offsets[] = {0, 0, 65, 129, 130};
  for (uint8_t key = 1; key <= 65; ++key)
    labels[key - 1u] = key;
  for (uint8_t key = 1; key <= 64; ++key)
    labels[64u + key] = key;
  labels[129] = 65;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(shell_flow_sparse_label_attempt_limit(&graph, &schedule, offsets,
                                              labels, 1) == 129);
  CHECK(shell_flow_sparse_label_attempt_limit(
            &graph, &schedule, offsets, labels, 2) == SHELL_FLOW_NO_POINT);
  uint16_t keyed[4][2] = {{0}};
  keyed[1][0] = 6u | (65u << 8);
  CHECK(shell_flow_sparse_key_selective_limit_ordered(
            &graph, &schedule.order, NULL, (const uint16_t (*)[2])keyed,
            offsets, labels, 1) == SHELL_FLOW_NO_POINT);
  keyed[1][0] = 64u;
  CHECK(shell_flow_sparse_key_selective_limit_ordered(
            &graph, &schedule.order, NULL, (const uint16_t (*)[2])keyed,
            offsets, labels, 1) == 129u);
  labels[129] = SHELL_FLOW_ANY_ATTEMPT_KEY;
  CHECK(shell_flow_sparse_key_attempt_limit(&graph, &schedule, offsets, labels,
                                            1) == 129);
  CHECK(shell_flow_sparse_key_attempt_limit(&graph, &schedule, offsets, labels,
                                            2) == SHELL_FLOW_NO_POINT);
}

static void metered_access_screen_keeps_immediate_and_reverse_roles(void) {
  shell_flow_graph_t graph = {
      .point_count = 128,
      .points = {{.kind = SHELL_FLOW_ASYNC_LAUNCH,
                  .owner = 2,
                  .successor = {1},
                  .successor_count = 1},
                 {.kind = SHELL_FLOW_ASYNC_LAUNCH, .owner = 3}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_owner_set_t writers = {0}, readers = {0};
  uint16_t launches[SHELL_DEP_MAX_NODES] = {[2] = 0, [3] = 1};
  shell_flow_owner_insert(&writers, 3);
  shell_flow_owner_insert(&readers, 2);
  uint32_t remaining = 1u;
  CHECK(shell_flow_parent_access_screen_metered(
            &graph, &reached, &writers, &readers, launches, &remaining) ==
        SHELL_FLOW_PAIR_BUDGET_EXHAUSTED);
  remaining = 2u; /* the two indexed seeds, then an immediate target */
  CHECK(shell_flow_parent_access_screen_metered(
            &graph, &reached, &writers, &readers, launches, &remaining) ==
        SHELL_FLOW_PAIR_FOUND);
  CHECK(!remaining);
  readers = (shell_flow_owner_set_t){0};
  remaining = 1u;
  CHECK(shell_flow_parent_access_screen_metered(
            &graph, &reached, &writers, &readers, launches, &remaining) ==
        SHELL_FLOW_PAIR_ABSENT);
}

static void metered_access_screen_can_elide_all_reader_only_seeds(void) {
  shell_flow_graph_t graph = {
      .point_count = 128,
      .points = {{.kind = SHELL_FLOW_ASYNC_LAUNCH,
                  .owner = 65,
                  .successor = {1},
                  .successor_count = 1u},
                 {.kind = SHELL_FLOW_ASYNC_LAUNCH, .owner = 66},
                 {.kind = SHELL_FLOW_ASYNC_LAUNCH, .owner = 67}}};
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_owner_set_t writers = {0}, readers = {0};
  uint16_t launches[SHELL_DEP_MAX_NODES];
  memset(launches, 0xff, sizeof launches);
  launches[65] = 0;
  launches[66] = 1;
  launches[67] = 2;
  for (uint8_t owner = 0; owner < 65u; ++owner)
    shell_flow_owner_insert(&readers, owner);
  uint32_t remaining = 0;
  CHECK(shell_flow_parent_access_screen_metered(
            &graph, &reached, &writers, &readers, launches, &remaining) ==
        SHELL_FLOW_PAIR_ABSENT);
  shell_flow_owner_insert(&writers, 67);
  remaining = 1u;
  CHECK(shell_flow_parent_access_screen_metered(
            &graph, &reached, &writers, &readers, launches, &remaining) ==
        SHELL_FLOW_PAIR_ABSENT);
  CHECK(!remaining);
  writers = (shell_flow_owner_set_t){0};
  shell_flow_owner_insert(&writers, 65);
  shell_flow_owner_insert(&writers, 66);
  remaining = 2u;
  CHECK(shell_flow_parent_access_screen_metered(
            &graph, &reached, &writers, &readers, launches, &remaining) ==
        SHELL_FLOW_PAIR_FOUND);
  CHECK(!remaining);
}

static void metered_single_point_closure_consumes_only_live_points(void) {
  shell_flow_graph_t graph = {
      .point_count = 128,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1}}};
  shell_flow_edge_cuts_t cuts = {0};
  shell_flow_point_insert(&cuts.edge[0], 0);
  shell_flow_point_set_t set;
  uint32_t remaining = 2;
  CHECK(!shell_flow_point_closure_metered(&graph, NULL, 0, &cuts, &remaining,
                                          &set));
  CHECK(!remaining);
  remaining = 3;
  CHECK(shell_flow_point_closure_metered(&graph, NULL, 0, &cuts, &remaining,
                                         &set));
  CHECK(!remaining && shell_flow_point_contains(&set, 3) &&
        !shell_flow_point_contains(&set, 1));
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build(&graph, &reverse);
  remaining = 4;
  CHECK(shell_flow_point_closure_metered(&graph, &reverse, 3, &cuts, &remaining,
                                         &set));
  CHECK(!remaining && shell_flow_point_contains(&set, 0) &&
        shell_flow_point_contains(&set, 1));
  remaining = 16;
  CHECK(shell_flow_point_closure_metered(&graph, NULL, 127, NULL, &remaining,
                                         &set));
  CHECK(remaining == 15u && shell_flow_point_contains(&set, 127) &&
        !shell_flow_point_contains(&set, 0));
}

static void metered_partial_closures_keep_only_witnessed_points(void) {
  shell_flow_graph_t graph = {
      .point_count = 132,
      .points = {{.successor = {1, 2}, .successor_count = 2},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {3}, .successor_count = 1},
                 {.successor = {0, 130}, .successor_count = 2}}};
  shell_flow_edge_cuts_t cuts = {0};
  shell_flow_point_insert(&cuts.edge[0], 0);
  shell_flow_reverse_t incoming;
  shell_flow_reverse_build(&graph, &incoming);
  for (unsigned dir = 0; dir < 2; ++dir) {
    const shell_flow_reverse_t *reverse = dir ? &incoming : NULL;
    uint16_t start = dir ? 130 : 0;
    shell_flow_point_set_t full, partial;
    uint32_t remaining = graph.point_count;
    CHECK(shell_flow_point_closure_metered(&graph, reverse, start, &cuts,
                                           &remaining, &full));
    for (uint32_t limit = 0; limit < 8u; ++limit) {
      remaining = limit;
      bool complete = shell_flow_point_closure_metered(
          &graph, reverse, start, &cuts, &remaining, &partial);
      CHECK(shell_flow_point_contains(&partial, start));
      CHECK(!complete || shell_flow_point_sets_equal(&graph, &partial, &full));
      for (uint16_t at = 0; at < graph.point_count; ++at)
        CHECK(!shell_flow_point_contains(&partial, at) ||
              shell_flow_point_contains(&full, at));
      if (limit == 1u) {
        CHECK(!complete);
        CHECK(shell_flow_point_contains(&partial, dir ? 3 : 2));
        CHECK(!shell_flow_point_contains(&partial, dir ? 0 : 1));
      }
    }
  }
}

static void attempt_budget_skips_unobserved_terminal_regions(void) {
  enum { POINTS = 192 };
  shell_flow_graph_t graph = {.point_count = POINTS};
  graph.points[0].successor_count = 2u;
  graph.points[0].successor[0] = 1u;
  graph.points[0].successor[1] = 2u;
  graph.points[1].successor_count = 2u;
  graph.points[1].successor[0] = 3u;
  graph.points[1].successor[1] = POINTS - 1u;
  for (uint16_t p = 2; p < POINTS - 1u; ++p) {
    graph.points[p].successor[0] = p + 1u;
    graph.points[p].successor_count = 1u;
  }
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0u, &reached);
  uint8_t labels[POINTS] = {[1] = 9u, [2] = 9u};
  for (unsigned cyclic = 0; cyclic <= 1u; ++cyclic) {
    graph.points[POINTS - 1u].successor_count = cyclic;
    graph.points[POINTS - 1u].successor[0] = POINTS - 1u;
    shell_flow_schedule_t schedule;
    shell_flow_schedule_build(&graph, &reached, &schedule);
    CHECK(schedule.acyclic == !cyclic);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    const unsigned counter =
        cyclic ? SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_COMPONENT_VISIT
               : SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_ORDER_VISIT;
    size_t visited = shellsplit_test_metadata_work(counter);
#endif
    CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 1u) ==
          SHELL_FLOW_NO_POINT);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    CHECK(shellsplit_test_metadata_work(counter) - visited == 2u);
#endif
  }
}

static void cyclic_family_intervals_borrow_selected_owner_cuts(void) {
  const shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.owner = 1u, .successor_count = 1, .successor = {1}},
                 {.owner = 2u, .successor_count = 1, .successor = {2}},
                 {.owner = 2u, .successor_count = 2, .successor = {1, 3}},
                 {.owner = 3u}}};
  const uint16_t offsets[] = {0, 0, 1, 1, 2};
  const uint8_t labels[] = {2u, 3u}, weights[] = {1u, 1u};
  const uint16_t owner_keys[SHELL_DEP_MAX_NODES] = {[2] = 2u};
  const uint16_t dense[][2] = {{0}, {0}, {2u, 0}, {0}};
  const uint8_t families[] = {2u, 3u};
  shell_flow_edge_cuts_t selected = {0};
  shell_flow_point_insert(&selected.edge[0], 2u);
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0u, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  shell_flow_key_partition_t partition, expected;
  uint8_t packed[2], expected_packed[2];
  shell_flow_partition_owner_selective_keys_for_limit(
      &graph, &schedule.components, &selected, owner_keys, offsets, labels,
      weights, 1u, packed, &partition);
  shell_flow_partition_selective_keys_for_limit(&graph, &schedule.components,
                                                dense, offsets, labels, weights,
                                                1u, expected_packed, &expected);
  CHECK(!memcmp(packed, expected_packed, sizeof packed));
  CHECK(partition.selective_count == expected.selective_count);
  CHECK(partition.selective_count == 1u && partition.selective[0] == 2u);
  for (unsigned count = 1u; count <= 2u; ++count) {
    for (uint32_t budget = 0u; budget <= 120u; ++budget) {
      uint32_t left = budget, want = budget;
      uint16_t got_witness, expected_witness;
      bool got = shell_flow_sparse_owner_family_interval_limit_metered(
          &graph, &reached, NULL, &selected, owner_keys, offsets, labels,
          weights, families, count, 1u, false, NULL, &left, &got_witness);
      bool expect = shell_flow_sparse_family_interval_limit_metered(
          &graph, &reached, NULL, dense, offsets, labels, weights, families,
          count, 1u, false, NULL, &want, &expected_witness);
      CHECK(got == expect && left == want && got_witness == expected_witness);
      if (got)
        CHECK(got_witness == SHELL_FLOW_NO_POINT);
    }
  }
}

static void selective_cut_partition_excludes_unreached_raw_returns(void) {
  const shell_flow_graph_t graph = {
      .point_count = 4,
      .points = {{.owner = 1u, .successor_count = 1, .successor = {1}},
                 {.owner = 2u, .successor_count = 1, .successor = {1}},
                 {.owner = 3u, .successor_count = 1, .successor = {2}},
                 {.owner = 2u}}};
  const uint16_t offsets[] = {0, 0, 1, 1, 1};
  const uint8_t labels[] = {2u}, weights[] = {1u};
  const uint16_t owner_keys[SHELL_DEP_MAX_NODES] = {[2] = 2u, [3] = 2u};
  shell_flow_edge_cuts_t selected = {0};
  shell_flow_point_insert(&selected.edge[0], 2u);
  shell_flow_point_insert(&selected.edge[1], 1u); /* No such outgoing lane. */
  shell_flow_point_insert(&selected.edge[0], 3u); /* No outgoing edge. */
  shell_flow_point_set_t reached;
  shell_flow_forward_index(&graph, 0u, &reached);
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  shell_flow_key_partition_t partition;
  uint8_t packed;
  shell_flow_partition_owner_selective_keys_for_limit(
      &graph, &schedule.components, &selected, owner_keys, offsets, labels,
      weights, 1u, &packed, &partition);
  CHECK(partition.any_packed && partition.selective_count == 0u &&
        packed == 2u);
  CHECK(shell_flow_sparse_weighted_key_attempt_limit_on_schedule(
            &graph, &schedule, NULL, offsets, &packed, weights, 1u) == 0u);
  shell_flow_point_insert(&selected.edge[0], 1u);
  shell_flow_partition_owner_selective_keys_for_limit(
      &graph, &schedule.components, &selected, owner_keys, offsets, labels,
      weights, 1u, &packed, &partition);
  CHECK(!partition.any_packed && partition.selective_count == 1u && !packed);
  uint32_t remaining = 100u;
  uint16_t witness;
  CHECK(shell_flow_sparse_owner_family_interval_limit_metered(
      &graph, &reached, NULL, &selected, owner_keys, offsets, labels, weights,
      partition.selective, partition.selective_count, 1u, false, NULL,
      &remaining, &witness));
  CHECK(witness == SHELL_FLOW_NO_POINT);
}

static void ordered_attempt_budget_skips_empty_prefix(void) {
  enum { POINTS = 192 };
  shell_flow_graph_t graph = {.point_count = POINTS};
  for (uint16_t p = 1; p < POINTS; ++p) {
    graph.points[p].successor[0] = p - 1u;
    graph.points[p].successor_count = 1;
  }
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, POINTS - 1u, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(schedule.acyclic);
  uint8_t labels[POINTS] = {[0] = 9u, [2] = 9u, [3] = 9u, [161] = 7u};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t initialized = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_SUFFIX_INIT);
  size_t visited = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_ORDER_VISIT);
#endif
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 2u) == 0u);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_SUFFIX_INIT) -
            initialized ==
        4u);
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_ORDER_VISIT) -
            visited ==
        4u);
#endif
  /* The early wildcard must seed the concrete key even though that
   * key first appears at the end of the schedule. */
  uint16_t offsets[POINTS + 1u];
  for (uint16_t p = 0; p <= POINTS; ++p)
    offsets[p] = p;
  labels[2] = 0;
  labels[161] = SHELL_FLOW_ANY_ATTEMPT_KEY;
  CHECK(shell_flow_sparse_key_attempt_limit(&graph, &schedule, offsets, labels,
                                            2u) == 0u);
}

static void component_attempt_budget_skips_empty_prefix(void) {
  enum { POINTS = 192 };
  shell_flow_graph_t graph = {.point_count = POINTS};
  for (uint16_t p = 1; p < POINTS; ++p) {
    graph.points[p].successor[0] = p - 1u;
    graph.points[p].successor_count = 1;
  }
  /* Both a prefix loop that cannot seed this bank and a loop between
   * observations that must forward incoming histories to its exit. */
  graph.points[124].successor[1] = 125u;
  graph.points[124].successor_count = 2;
  graph.points[2].successor[1] = 3u;
  graph.points[2].successor_count = 2;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, POINTS - 1u, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(!schedule.acyclic);
  uint8_t labels[POINTS] = {[0] = 9u, [1] = 9u, [4] = 9u};
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  size_t visited = shellsplit_test_metadata_work(
      SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_COMPONENT_VISIT);
#endif
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 2u) == 0u);
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  CHECK(shellsplit_test_metadata_work(
            SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_COMPONENT_VISIT) -
            visited ==
        4u);
#endif
  labels[124] = 19u;
  /* A reachable repeatable observation still wins even when it could
   * not cross the static census threshold on an acyclic route. */
  CHECK(shell_flow_label_attempt_limit(&graph, &schedule, labels, 8u) == 124u);
}

/* Track each concrete set separately; do not use the budget summaries or
 * condense SCCs. Record the first crossing on every explored route. */
static void sparse_distinct_product_oracle(void) {
  enum { POINTS = 24, KEYS = 5, MASKS = 1u << KEYS, OBS = POINTS * 4 };
  uint32_t state = UINT32_C(0xb6430aa9);
  unsigned cyclic = 0, acyclic = 0;
  for (unsigned sample = 0; sample < 2000; ++sample) {
    shell_flow_graph_t graph = {.point_count =
                                    1u + next_random(&state) % POINTS};
    uint16_t n = graph.point_count;
    uint16_t offsets[POINTS + 1u] = {0};
    uint8_t labels[OBS];
    for (uint16_t at = 0; at < n; ++at) {
      uint16_t end = offsets[at];
      unsigned observations = next_random(&state) % 5u;
      for (unsigned k = 0; k < observations; ++k)
        labels[end++] = (uint8_t)(next_random(&state) % (KEYS + 1u));
      offsets[at + 1u] = end;
      unsigned lo = sample % 2u ? 0u : (unsigned)at + 1u;
      unsigned count = lo < n ? next_random(&state) % 3u : 0;
      for (unsigned k = 0; k < count; ++k) {
        uint16_t to = (uint16_t)(lo + next_random(&state) % (n - lo));
        shell_flow_point_t *point = &graph.points[at];
        if (!k || point->successor[0] != to)
          point->successor[point->successor_count++] = to;
      }
    }
    uint16_t start = (uint16_t)(next_random(&state) % n);
    shell_flow_point_set_t reached;
    shell_flow_schedule_t schedule;
    shell_flow_forward_index(&graph, start, &reached);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    cyclic += !schedule.acyclic;
    acyclic += schedule.acyclic;
    shell_flow_edge_cuts_t resets = {0};
    for (uint16_t at = 0; at < n; ++at)
      for (uint8_t e = 0; e < graph.points[at].successor_count; ++e)
        if ((sample + 3u * at + e) % 4u == 0)
          shell_flow_point_insert(&resets.edge[e], at);
    shell_flow_schedule_t retained;
    shell_flow_schedule_build_between_resets(&graph, &reached, &resets,
                                             &retained);
    for (unsigned reset = 0; reset < 2; ++reset)
      for (uint8_t cap = 1; cap <= 3; ++cap) {
        struct pair {
          uint16_t at;
          uint8_t mask;
        };
        struct pair queue[POINTS * MASKS] = {{start, 0}};
        bool seen[POINTS][MASKS] = {{false}}, witnesses[OBS] = {false};
        seen[start][0] = true;
        unsigned queued = 1;
        for (unsigned k = 0; k < queued; ++k) {
          uint16_t at = queue[k].at;
          unsigned mask = queue[k].mask;
          bool crossing = false;
          for (uint16_t j = offsets[at]; j < offsets[at + 1u]; ++j) {
            if (labels[j])
              mask |= 1u << (labels[j] - 1u);
            unsigned count = 0;
            for (unsigned bits = mask; bits; bits &= bits - 1u)
              ++count;
            if (count > cap) {
              witnesses[j] = crossing = true;
              if (!reset)
                break;
            }
          }
          if (crossing && !reset)
            continue;
          const shell_flow_point_t *point = &graph.points[at];
          for (uint8_t j = 0; j < point->successor_count; ++j) {
            uint16_t to = point->successor[j];
            unsigned next =
                reset && shell_flow_point_contains(&resets.edge[j], at) ? 0u
                                                                        : mask;
            if (!seen[to][next]) {
              seen[to][next] = true;
              queue[queued++] = (struct pair){to, (uint8_t)next};
            }
          }
        }
        bool any = false;
        for (uint16_t j = 0; j < offsets[n]; ++j)
          any |= witnesses[j];
        uint16_t got =
            reset ? shell_flow_sparse_distinct_limit_on_schedule(
                        &graph, &retained, start, &resets, offsets, labels, cap)
                  : shell_flow_sparse_distinct_limit(&graph, &schedule, start,
                                                     offsets, labels, cap);
        CHECK(got == SHELL_FLOW_NO_POINT ? !any
                                         : got < offsets[n] && witnesses[got]);
      }
  }
  CHECK(acyclic >= 1000 && cyclic >= 100);
}

/* Independent forward walk for one observation. The production query
 * solves all labels together in the reverse direction. */
static bool sparse_cleanup_reference(const shell_flow_graph_t *graph,
                                     const shell_flow_point_set_t *exits,
                                     const uint8_t *stop, uint8_t label,
                                     uint16_t at) {
  shell_flow_point_set_t seen = {0};
  uint16_t queue[SHELL_FLOW_MAX_POINTS] = {at};
  uint16_t end = 1;
  shell_flow_point_insert(&seen, at);
  for (uint16_t j = 0; j < end; ++j) {
    uint16_t p = queue[j];
    if (stop[p] == label)
      continue;
    if (shell_flow_point_contains(exits, p))
      return true;
    const shell_flow_point_t *point = &graph->points[p];
    for (uint8_t k = 0; k < point->successor_count; ++k) {
      uint16_t to = point->successor[k];
      if (!shell_flow_point_contains(&seen, to)) {
        shell_flow_point_insert(&seen, to);
        queue[end++] = to;
      }
    }
  }
  return false;
}

static void exit_observed_label_planes(void) {
  const uint8_t input[] = {0, 1, 64, 65, 65, 128, 193, 255, 0};
  shell_flow_observed_label_planes_t observed;
  shell_flow_observed_label_planes(input, sizeof input, &observed);
  uint64_t edge_bits = UINT64_C(1) | (UINT64_C(1) << 63u);
  CHECK(observed.bits[0] == edge_bits);
  CHECK(observed.bits[1] == edge_bits);
  CHECK(observed.bits[2] == 0u);
  CHECK(observed.bits[3] == (UINT64_C(1) | (UINT64_C(1) << 62u)));
  shell_flow_observed_label_planes(input, 0u, &observed);
  CHECK(!(observed.bits[0] | observed.bits[1] | observed.bits[2] |
          observed.bits[3]));
}

static void sparse_cleanup_oracle(void) {
  enum { POINTS = 24, KEYS = 75 };
  unsigned dag = 0, cyclic = 0;
  uint32_t state = UINT32_C(0x71e5af49);
  for (unsigned sample = 0; sample < 3000; ++sample) {
    shell_flow_graph_t graph = {.point_count =
                                    1u + next_random(&state) % POINTS};
    shell_flow_point_set_t exits = {0};
    uint16_t n = graph.point_count;
    uint16_t offsets[POINTS + 1u] = {0};
    uint8_t observe[3u * POINTS], stop[POINTS];
    unsigned keys = sample % 3u ? KEYS : 4u;
    for (uint16_t p = 0; p < n; ++p) {
      unsigned limit = next_random(&state) % 4u;
      uint16_t end = offsets[p];
      for (unsigned j = 0; j < limit; ++j)
        observe[end++] = (uint8_t)(next_random(&state) % (keys + 1u));
      offsets[p + 1u] = end;
      stop[p] = (uint8_t)(next_random(&state) % (keys + 1u));
      if (!(next_random(&state) % 5u))
        shell_flow_point_insert(&exits, p);
      unsigned lo = sample % 2u ? 0u : (unsigned)p + 1u;
      if (lo == n)
        continue;
      unsigned edges = next_random(&state) % 3u;
      for (unsigned e = 0; e < edges; ++e) {
        uint16_t next = (uint16_t)(lo + next_random(&state) % (n - lo));
        shell_flow_point_t *point = &graph.points[p];
        if (!e || point->successor[0] != next)
          point->successor[point->successor_count++] = next;
      }
    }
    shell_flow_point_set_t reached;
    shell_flow_schedule_t schedule;
    shell_flow_reverse_t reverse;
    uint16_t start = (uint16_t)(next_random(&state) % n);
    shell_flow_forward_index(&graph, start, &reached);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    dag += schedule.acyclic;
    cyclic += !schedule.acyclic;
    const shell_flow_reverse_t *reverse_input = NULL;
    if (!schedule.acyclic) {
      shell_flow_reverse_build(&graph, &reverse);
      reverse_input = &reverse;
    }
    bool any = false, witness[3u * POINTS] = {false};
    for (uint16_t p = 0; p < n; ++p)
      if (shell_flow_point_contains(&reached, p))
        for (uint16_t j = offsets[p]; j < offsets[p + 1u]; ++j)
          if (observe[j] &&
              sparse_cleanup_reference(&graph, &exits, stop, observe[j], p))
            any = witness[j] = true;
    uint16_t found = shell_flow_sparse_label_exit_bypass(
        &graph, &schedule, reverse_input, &exits, offsets, observe, stop,
        (uint8_t)keys);
    CHECK(found == SHELL_FLOW_NO_POINT ? !any
                                       : found < offsets[n] && witness[found]);
    /* Each multi-key mask is checked against an independent single-key
     * path walk, including both sides of the 64-key boundary. */
    shell_flow_observed_label_planes_t observed;
    shell_flow_observed_label_planes(observe, offsets[n], &observed);
    for (unsigned base = 1; base <= keys; base += 64u) {
      uint64_t masks[POINTS];
      unsigned width = keys + 1u - base;
      if (width > 64u)
        width = 64u;
      for (uint16_t p = 0; p < n; ++p) {
        masks[p] = 0;
        for (unsigned k = 0; k < 4; ++k)
          masks[p] |= UINT64_C(1) << (next_random(&state) % width);
      }
      any = false;
      memset(witness, 0, sizeof witness);
      for (unsigned label = base; label < base + width; ++label) {
        uint64_t bit = UINT64_C(1) << (label - base);
        for (uint16_t p = 0; p < n; ++p)
          stop[p] = masks[p] & bit ? (uint8_t)label : 0;
        for (uint16_t p = 0; p < n; ++p)
          if (shell_flow_point_contains(&reached, p))
            for (uint16_t j = offsets[p]; j < offsets[p + 1u]; ++j)
              if (observe[j] == label &&
                  sparse_cleanup_reference(&graph, &exits, stop, (uint8_t)label,
                                           p))
                any = witness[j] = true;
      }
      found = shell_flow_sparse_mask_exit_bypass(
          &graph, &schedule, reverse_input, &exits, offsets, observe, masks,
          (uint8_t)base, (uint8_t)keys);
      CHECK(shell_flow_mask_exit_observed(
                &graph, &schedule, reverse_input, &exits, offsets, observe,
                masks, (uint8_t)base, observed.bits[(base - 1u) / 64u],
                false) == found);
      CHECK(shell_flow_mask_exit_observed(
                &graph, &schedule, reverse_input, &exits, offsets, observe,
                masks, (uint8_t)base, 0u, false) == SHELL_FLOW_NO_POINT);
      /* Different phases of one command deliberately share an owner. The
       * graph projection must never apply a selected barrier to its peer. */
      shell_flow_point_set_t selected = {0};
      uint64_t per_owner[SHELL_DEP_MAX_NODES] = {0}, concrete[POINTS] = {0};
      for (uint16_t at = 0; at < n; ++at) {
        graph.points[at].owner = (uint8_t)(at / 2u);
        per_owner[at / 2u] |= masks[at];
        if ((at + sample) % 3u)
          shell_flow_point_insert(&selected, at);
      }
      for (uint16_t at = 0; at < n; ++at)
        if (shell_flow_point_contains(&selected, at))
          concrete[at] = per_owner[at / 2u];
      for (unsigned after = 0; after <= 1u; ++after) {
        uint64_t active = observed.bits[(base - 1u) / 64u];
        CHECK(shell_flow_mask_exit_observed(&graph, &schedule, reverse_input,
                                            &exits, offsets, observe, concrete,
                                            (uint8_t)base, active, after) ==
              shell_flow_owner_mask_exit_observed(
                  &graph, &schedule, reverse_input, &exits, offsets, observe,
                  &selected, per_owner, (uint8_t)base, active, after));
      }
      CHECK(found == SHELL_FLOW_NO_POINT
                ? !any
                : found < offsets[n] && witness[found]);

      uint8_t dense[POINTS];
      bool after_any = false, after_witness[POINTS] = {false};
      for (uint16_t p = 0; p < n; ++p) {
        uint8_t label = (uint8_t)(base + next_random(&state) % width);
        dense[p] = label;
        if (!shell_flow_point_contains(&reached, p))
          continue;
        for (uint16_t j = 0; j < n; ++j)
          stop[j] = masks[j] & (UINT64_C(1) << (label - base)) ? label : 0;
        bool bypass = shell_flow_point_contains(&exits, p);
        const shell_flow_point_t *point = &graph.points[p];
        for (uint8_t e = 0; !bypass && e < point->successor_count; ++e)
          bypass = sparse_cleanup_reference(&graph, &exits, stop, label,
                                            point->successor[e]);
        after_any |= bypass;
        after_witness[p] = bypass;
      }
      found = shell_flow_mask_exit_after_stop(&graph, &schedule, reverse_input,
                                              &exits, NULL, dense, masks,
                                              (uint8_t)base, (uint8_t)keys);
      CHECK(found == SHELL_FLOW_NO_POINT ? !after_any
                                         : found < n && after_witness[found]);
    }
  }
  CHECK(dag >= 1500 && cyclic >= 100);
}

/* Independent one-label walk with concrete live seeds, restricted to the
 * intended forward closure. It never uses the production bit-plane join. */
static void sparse_prior_oracle(void) {
  enum { POINTS = 24, KEYS = 7 };
  unsigned dag = 0, cyclic = 0;
  uint32_t state = UINT32_C(0xb72d810e);
  for (unsigned sample = 0; sample < 3000; ++sample) {
    shell_flow_graph_t graph = {.point_count =
                                    1u + next_random(&state) % POINTS};
    uint16_t n = graph.point_count;
    uint16_t offsets[POINTS + 1u] = {0};
    uint8_t observe[3u * POINTS], stop[POINTS];
    uint64_t seeds[POINTS];
    uint8_t base = sample & 2u ? 65 : 1;
    for (uint16_t p = 0; p < n; ++p) {
      unsigned limit = next_random(&state) % 4u;
      uint16_t end = offsets[p];
      for (unsigned j = 0; j < limit; ++j) {
        unsigned key = next_random(&state) % (KEYS + 1u);
        observe[end++] = key ? (uint8_t)(base + key - 1u) : 0;
      }
      offsets[p + 1u] = end;
      unsigned key = next_random(&state) % (KEYS + 1u);
      stop[p] = key ? (uint8_t)(base + key - 1u) : 0;
      seeds[p] = (next_random(&state) % 5u)
                     ? 0
                     : next_random(&state) & ((1u << KEYS) - 1u);
      unsigned lo = sample % 2u ? 0u : (unsigned)p + 1u;
      if (lo == n)
        continue;
      unsigned edges = next_random(&state) % 3u;
      for (unsigned e = 0; e < edges; ++e) {
        uint16_t next = (uint16_t)(lo + next_random(&state) % (n - lo));
        shell_flow_point_t *point = &graph.points[p];
        if (!e || point->successor[0] != next)
          point->successor[point->successor_count++] = next;
      }
    }
    shell_flow_point_set_t reached;
    shell_flow_schedule_t schedule;
    uint16_t start = (uint16_t)(next_random(&state) % n);
    shell_flow_forward_index(&graph, start, &reached);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    dag += schedule.acyclic;
    cyclic += !schedule.acyclic;
    uint64_t cuts[POINTS];
    for (uint16_t p = 0; p < n; ++p)
      cuts[p] = seeds[(p + 1u) % n] ^ (UINT64_C(1) << (p % KEYS));
    for (unsigned multi = 0; multi < 2; ++multi) {
      bool any = false, witness[3u * POINTS] = {false};
      for (unsigned key = 0; key < KEYS; ++key) {
        uint16_t work[POINTS], count = 0;
        shell_flow_point_set_t seen = {0};
        uint8_t label = (uint8_t)(base + key);
        for (uint16_t p = 0; p < n; ++p)
          if ((seeds[p] & (UINT64_C(1) << key)) &&
              shell_flow_point_contains(&reached, p)) {
            work[count++] = p;
            shell_flow_point_insert(&seen, p);
          }
        for (uint16_t j = 0; j < count; ++j) {
          uint16_t p = work[j];
          if (multi ? (cuts[p] & (UINT64_C(1) << key)) != 0 : stop[p] == label)
            continue;
          for (uint16_t k = offsets[p]; k < offsets[p + 1u]; ++k)
            if (observe[k] == label)
              any = witness[k] = true;
          const shell_flow_point_t *point = &graph.points[p];
          for (uint8_t k = 0; k < point->successor_count; ++k) {
            uint16_t next = point->successor[k];
            if (!shell_flow_point_contains(&seen, next)) {
              shell_flow_point_insert(&seen, next);
              work[count++] = next;
            }
          }
        }
      }
      uint16_t found =
          multi ? shell_flow_sparse_mask_barrier(&graph, &schedule, seeds,
                                                 offsets, observe, cuts, base)
                : shell_flow_sparse_label_barrier(&graph, &schedule, seeds,
                                                  offsets, observe, stop, base);
      CHECK(found == SHELL_FLOW_NO_POINT
                ? !any
                : found < offsets[n] && witness[found]);
    }
    shell_flow_point_set_t selected = {0};
    uint64_t by_owner[SHELL_DEP_MAX_NODES] = {0}, concrete[POINTS] = {0};
    for (uint16_t at = 0; at < n; ++at) {
      graph.points[at].owner = (uint8_t)(at / 3u);
      by_owner[at / 3u] |= cuts[at];
      if ((at + sample) % 4u)
        shell_flow_point_insert(&selected, at);
    }
    for (uint16_t at = 0; at < n; ++at)
      if (shell_flow_point_contains(&selected, at))
        concrete[at] = by_owner[at / 3u];
    CHECK(shell_flow_sparse_mask_barrier(&graph, &schedule, seeds, offsets,
                                         observe, concrete, base) ==
          shell_flow_sparse_owner_mask_barrier(&graph, &schedule, seeds,
                                               offsets, observe, &selected,
                                               by_owner, base));
  }
  CHECK(dag >= 1500 && cyclic >= 100);
}

static void metered_certified_argv_seek_resumes_without_recount(void) {
  const char source[] = "collect_fixture alpha beta gamma";
  static shell_dep_graph_t dep;
  CHECK(shellsplit_test_dep_graph_parse(source, sizeof source - 1u, "/project",
                                        NULL, &dep) == SHELL_DEP_OK);
  const shell_dep_node_t *command = NULL;
  for (uint32_t j = 0; j < dep.node_count; ++j)
    if (dep.nodes[j].type == SHELL_NODE_CMD)
      command = &dep.nodes[j];
  CHECK(command && command->cmd.token_count == 4u);
  shell_command_field_cursor_t cursor = shell_command_field_cursor();
  uint32_t remaining = 1u;
  CHECK(shell_command_seek_certified_field_metered(
            command, NULL, 1u, &cursor, &remaining) == SHELL_FIELD_FOUND);
  CHECK(!remaining && cursor.token == 1u && cursor.first == 1u &&
        cursor.end == 2u);
  CHECK(shell_command_seek_certified_field_metered(
            command, NULL, 1u, &cursor, &remaining) == SHELL_FIELD_FOUND);
  CHECK(shell_command_seek_certified_field_metered(
            command, NULL, 3u, &cursor, &remaining) == SHELL_FIELD_BUDGET);
  CHECK(cursor.token == 1u);
  remaining = 2u;
  CHECK(shell_command_seek_certified_field_metered(
            command, NULL, 3u, &cursor, &remaining) == SHELL_FIELD_FOUND);
  CHECK(!remaining && cursor.token == 3u && cursor.first == 3u &&
        cursor.end == 4u);
  CHECK(shell_command_seek_certified_field_metered(
            command, NULL, 4u, &cursor, &remaining) == SHELL_FIELD_EXHAUSTED);
  CHECK(cursor.token == 3u);
}

/* Enumerate the tiny acyclic graph's paths independently of the
 * analysis. Compare labels as bytes, not length or unordered counts. */
static void trace_oracle_walk(const shell_flow_graph_t *g, uint16_t at,
                              const uint8_t *labels, uint16_t exits,
                              uint8_t *bytes, uint8_t used, uint8_t *first,
                              uint8_t *length, bool *agrees) {
  if (labels[at])
    bytes[used++] = labels[at];
  if (exits & (1u << at)) {
    if (*length == 255u) {
      *length = used;
      memcpy(first, bytes, used);
    } else if (*length != used || memcmp(first, bytes, used))
      *agrees = false;
  }
  for (uint8_t e = 0; e < g->points[at].successor_count; ++e)
    trace_oracle_walk(g, g->points[at].successor[e], labels, exits, bytes, used,
                      first, length, agrees);
}

static void parent_clock_can_join_only_the_latest_launch(void) {
  shell_flow_graph_t graph = {.point_count = 6};
  graph.points[0] =
      (shell_flow_point_t){.successor = {1, 2}, .successor_count = 2};
  graph.points[1] =
      (shell_flow_point_t){.successor = {3}, .successor_count = 1};
  graph.points[2] = graph.points[1];
  graph.points[3] =
      (shell_flow_point_t){.successor = {4}, .successor_count = 1};
  graph.points[4] =
      (shell_flow_point_t){.successor = {5}, .successor_count = 1};
  shell_flow_time_event_t events[] = {
      {20, SHELL_FLOW_TIME_LAUNCH},     {7, SHELL_FLOW_TIME_FOREGROUND},
      {0, SHELL_FLOW_TIME_NONE},        {2, SHELL_FLOW_TIME_LAUNCH},
      {0, SHELL_FLOW_TIME_JOIN_LATEST}, {0, SHELL_FLOW_TIME_NONE},
  };
  shell_flow_point_set_t reached, observe = {0};
  shell_flow_point_insert(&observe, 5);
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  shell_flow_time_bound_t parent =
      shell_flow_time_bound_parent(&graph, &schedule, events, &observe);
  CHECK(parent.units == 9u && parent.point == 5u);
  CHECK(shell_flow_time_bound(&graph, &schedule, events, &observe).units ==
        20u);
  events[3].units = 0;
  CHECK(
      shell_flow_time_bound_parent(&graph, &schedule, events, &observe).units ==
      7u);
  /* A cyclic schedule cannot use one static source as a particular
   * launch instance. It falls back to joining all modeled workers. */
  graph.points[2] =
      (shell_flow_point_t){.successor = {2, 3}, .successor_count = 2};
  shell_flow_forward_index(&graph, 0, &reached);
  shell_flow_schedule_build(&graph, &reached, &schedule);
  CHECK(
      shell_flow_time_bound_parent(&graph, &schedule, events, &observe).units ==
      20u);
}

static void bare_case_selector_retains_exclusive_arm_routes(void) {
  static shell_dep_graph_t dep;
  static const char *selectors[] = {"$state", "${state}", "\"$state\""};
  for (size_t t = 0; t < sizeof selectors / sizeof *selectors; ++t) {
    char source[128];
    int length =
        snprintf(source, sizeof source,
                 "case %s in urgent) page_team ;; normal) enqueue ;; esac",
                 selectors[t]);
    CHECK(length > 0 && (size_t)length < sizeof source);
    CHECK(shellsplit_test_dep_graph_parse(source, length, "/project", NULL,
                                          &dep) == SHELL_DEP_OK);
    CHECK(shell_dep_graph_validate(&dep).valid);
    shell_flow_graph_t graph;
    shell_flow_point_set_t reached, selected = {0}, exits = {0};
    shell_flow_schedule_t schedule;
    shell_flow_command_index_t commands;
    CHECK(shell_flow_graph_build(&dep, &graph));
    shell_flow_forward_index(&graph, SHELL_FLOW_ENTRY_ID, &reached);
    shell_flow_schedule_build(&graph, &reached, &schedule);
    shell_flow_command_index_build(&graph, &reached, &commands);
    CHECK(commands.invocation_count == 2);
    for (unsigned i = 0; i < commands.invocation_count; ++i)
      shell_flow_point_insert(&selected, commands.invocation[i]);
    shell_flow_point_insert(&exits, SHELL_FLOW_EXIT_SUCCESS_ID);
    shell_flow_point_insert(&exits, SHELL_FLOW_EXIT_FAILURE_ID);
    shell_flow_visit_count_range_t count;
    shell_flow_visit_count_range(&graph, SHELL_FLOW_ENTRY_ID, &schedule,
                                 &selected, &selected, &exits, &count);
    CHECK(count.reached && count.minimum == 0 && count.maximum == 1);
  }
}

static void ordered_observations_compare_complete_walks(void) {
  shell_flow_graph_t g = {.point_count = 6};
  g.points[0] = (shell_flow_point_t){.successor = {1, 2}, .successor_count = 2};
  g.points[1] = (shell_flow_point_t){.successor = {3}, .successor_count = 1};
  g.points[2] = (shell_flow_point_t){.successor = {4}, .successor_count = 1};
  g.points[3] = (shell_flow_point_t){.successor = {5}, .successor_count = 1};
  g.points[4] = g.points[3];
  shell_flow_point_set_t exits = {0}, reached, live;
  shell_flow_schedule_t schedule;
  shell_flow_reverse_t reverse;
  const uint16_t target = 5;
  shell_flow_point_insert(&exits, target);
  shell_flow_forward_index(&g, 0, &reached);
  shell_flow_schedule_build(&g, &reached, &schedule);
  shell_flow_reverse_build(&g, &reverse);
  shell_flow_reverse_index(&g, &reverse, &target, 1, &live);
  for (unsigned values = 0; values < 729u; ++values) {
    unsigned code = values;
    uint8_t labels[6], bytes[6], first[6], length = 255u;
    bool agrees = true;
    for (unsigned i = 0; i < 6u; ++i, code /= 3u)
      labels[i] = (uint8_t)(code % 3u);
    trace_oracle_walk(&g, 0, labels, 1u << target, bytes, 0, first, &length,
                      &agrees);
    CHECK(shell_flow_observation_trace_agrees(&g, 0, &schedule, labels, &exits,
                                              &live) == agrees);
  }
  /* A repeatable silent wait lane keeps the same visible word. Moving
   * one observation into that cycle makes exit words differ in length. */
  g.points[1] = (shell_flow_point_t){.successor = {1, 5}, .successor_count = 2};
  g.points[2] = (shell_flow_point_t){.successor = {5}, .successor_count = 1};
  shell_flow_forward_index(&g, 0, &reached);
  shell_flow_schedule_build(&g, &reached, &schedule);
  shell_flow_reverse_build(&g, &reverse);
  shell_flow_reverse_index(&g, &reverse, &target, 1, &live);
  uint8_t labels[6] = {0, 0, 0, 7, 9, 8};
  CHECK(shell_flow_observation_trace_agrees(&g, 0, &schedule, labels, &exits,
                                            &live));
  labels[1] = 4;
  CHECK(!shell_flow_observation_trace_agrees(&g, 0, &schedule, labels, &exits,
                                             &live));
}

int main(void) {
  ordered_observations_compare_complete_walks();
  bare_case_selector_retains_exclusive_arm_routes();
  parent_clock_can_join_only_the_latest_launch();
  metered_certified_argv_seek_resumes_without_recount();
  selective_family_batches_share_only_topology();
  selective_family_topology_summary_is_not_a_proof();
  metered_interval_preserves_largest_observation_index();
  single_family_owner_uses_cut_revisit_or_local_rank();
  metered_single_owner_visits_only_its_short_return();
  selective_family_projection_skips_empty_and_dead_owners();
  selective_family_observation_incidence_merges_original_order();
  selective_family_schedule_excludes_other_exit_components();
  selective_partition_skips_bounded_uncut_families();
  reverse_closure_widens_without_rescanning_its_members();
  bounded_occurrence_product_oracle();
  sparse_occurrence_second_bank();
  metered_access_screen_keeps_immediate_and_reverse_roles();
  metered_access_screen_can_elide_all_reader_only_seeds();
  metered_single_point_closure_consumes_only_live_points();
  metered_partial_closures_keep_only_witnessed_points();
  ordered_attempt_budget_skips_empty_prefix();
  cyclic_family_intervals_borrow_selected_owner_cuts();
  selective_cut_partition_excludes_unreached_raw_returns();
  attempt_budget_skips_unobserved_terminal_regions();
  component_attempt_budget_skips_empty_prefix();
  sparse_distinct_product_oracle();
  sparse_cleanup_oracle();
  exit_observed_label_planes();
  sparse_prior_oracle();
  bounded_occurrence_second_bank();
  bounded_occurrence_disconnected();
  bounded_occurrence_cycles();
  bounded_occurrence_alternatives();
  bounded_occurrence_chain();
  pipeline_masking_grade_not_completion();
  pipeline_masking_grade_negation();
  pipeline_masking_grade_setup();
  pipeline_masking_grade_raw();
  pipeline_passive_setup_masking();
  pipeline_passive_body_masking();
  pipeline_status_index();
  skipped_literal_conditional_keeps_pipeline_coverage();
  skipped_compound_literal_condition_keeps_pipeline_coverage();
  skipped_numeric_conditions_keep_pipeline_coverage();
  pipeline_status_continuation_roots();
  pipeline_status_continuation_cuts();
  pipeline_passive_tail_continuations();
  pipeline_fixed_upstream_body_cuts();
  pipeline_passive_body_phase_status();
  pipeline_phase_continuation_roots();
  pipeline_phase_continuation_cuts();
  pipeline_any_raw_return_cuts();
  pipeline_phase_completions();
  pipeline_member_terminal_status();
  pipeline_setup_conditional_owner();
  pipeline_setup_skips_noninvocations();
  pipeline_setup_masked_upstream();
  pipeline_setup_masked_variable_tail();
  pipeline_setup_masked_fixed_tail();
  pipeline_failure_joins_and_setup();
  pipeline_failure_projected_cases();
  pipeline_failure_owner_iterator();
  pipeline_raw_failure_phase_index();
  status_outcome_point_kinds();
  status_outcome_divided_continuations();
  status_outcome_shared_continuation();
  budget_pair_large_sink();
  budget_pair_cascade();
  budget_pair_full_width();
  budget_pair_warmed_oracle();
  budget_pair_exceeded_in_component();
  budget_pair_no_representative_witness();
  budget_pair_foreign_pair();
  budget_pair_foreign_ingress();
  budget_pair_two_ingress_pairs();
  budget_pair_two_ingress_names();
  budget_pair_local_only();
  budget_sparse_capacity();
  budget_sparse_label_oracle();
  budget_sparse_internal_roots();
  budget_sparse_dense_fallback();
  budget_sparse_common_pair();
  budget_sparse_interior_observation();
  budget_sparse_exit_consumer();
  budget_sparse_empty_bridge();
  find_target_small_oracle();
  find_target_capacity();
  find_target_beyond_loop();
  find_target_ignores_padding();
  find_target_across_diamond();
  find_disconnected_target();
  find_target_at_root();
  positive_length_reachability_respects_edge_lanes();
  sparse_cut_roots_span_complete_words();
  reverse_projection_skips_detached_ancestors_and_roots();
  reverse_index_within_matches_induced_edges_in_source_order();
  cut_matches_one_key_planes();
  cut_root_witness_preserves_lowest_id_and_masks_padding();
  edge_cut_planes_match_individual_byte_bitmap_walks();
  cut_successor_backedge();
  cut_successor_projection();
  late_ordered_budget_labels();
  conflict_duplicate_component_exit();
  conflict_max_label();
  conflict_skips_sibling_component();
  sparse_component_activation_crosses_summary_words();
  blocked_labels_do_not_activate_components();
  conflict_zero_inside_component();
  conflict_target_after_join();
  conflict_alternative_cycle();
  conflict_same_label_loop();
  conflict_inner_start();
  rebound_input_preserves_open_attempt();
  rebound_input_alias_keeps_bytes();
  env_setter_routes();
  env_cycle_join();
  env_cycle_reset();
  env_cycle_other_name();
  env_cycle_opaque();
  env_cycle_pipeline();
  env_cycle_setup();
  mask_cycle_join();
  mask_cycle_reset();
  mask_cycle_copy();
  mask_cycle_open();
  mask_cycle_reporting();
  budget_from_inner_component();
  env_cycle_unreached_setter();
  mask_cycle_copy_class();
  wrapped_export_command();
  wrapped_export_builtin();
  wrapped_export_nested();
  wrapped_unset_default_path();
  wrapped_unexport_builtin();
  wrapped_export_setup();
  wrapped_transfer_negation();
  wrapped_export_branch_join();
  wrapped_env_query_no_transfer();
  wrapped_env_dynamic_boundary();
  wrapped_env_external_boundary();
  wrapped_env_bounded_forms();
  wrapped_env_scope_boundary();
  wrapped_env_capture_boundary();
  wrapped_mask_opaque_then_reset();
  wrapped_mask_redirect_failure();
  exec_entry_and_child_environments_are_independent();
  searched_launch_environment();
  env_join_and_key_isolation();
  env_redirection_and_inversion();
  env_opaque_state_boundaries();
  env_certificate_boundary();
  all_three_point_budgets();
  two_target_alternatives();
  larger_budget_oracle();
  all_four_point_graphs();
  component_capacity();
  occurrence_planes();
  fixed_builtin_points();
  getopts_usage_routes();
  temporary_getopts_setup_is_not_a_persistent_cursor_store();
  saved_capture_source_survives_later_register_replacement();
  single_persistent_aux_copy_has_fallible_setup_before_raw_return();
  single_persistent_aux_move_retains_its_paired_source_close();
  persistent_aux_edit_certifies_only_a_sole_parent_operation();
  persistent_edits_require_their_original_descriptor_edges();
  parent_aliases_distinguish_successful_copy_move_and_close();
  temporary_and_isolated_setup_do_not_poison_parent_aliases();
  parent_aliases_join_same_shell_arms_without_child_mutations();
  successful_parent_rebind_releases_only_the_overwritten_alias();
  parent_writer_seeds_only_successful_selected_pathname_opens();
  parent_self_move_preserves_open_and_closed_descriptor_tables();
  saved_decimal_capture_is_a_successful_store_not_a_command();
  optind_restart_has_its_own_successful_store_point();
  numeric_shift_routes();
  printed_option_routes();
  quiet_option_routes();
  retained_history_editor_writes();
  editor_write_phases_are_separate_from_setup();
  editor_option_flow_joins_and_restores();
  exact_umask_pipeline_return();
  read_only_umask_routes();
  preserving_wait_routes();
  read_only_job_and_history_routes();
  read_only_directory_terminator_routes();
  read_only_named_declaration_routes();
  read_only_registry_routes();
  invalid_limit_amount_has_no_transfer();
  read_only_limit_routes();
  umask_queries_preserve_child_state();
  literal_return_preserves_file_observation();
  paired_test_tail_returns();
  literal_metadata_unmodeled();
  quiet_option_admission();
  numeric_umask_facts();
  joined_umask_facts();
  umask_setup_outcomes();
  pre_open_umask_projection();
  setup_coverage_classification();
  redirect_only_setup();
  compound_setup_completes_before_dispatch();
  pre_open_branch_oracle();
  opaque_redirect_only_boundaries();
  umask_branch_oracle();
  symbolic_umask_branch_oracle();
  umask_preserves_scope();
  umask_certificate_boundary();
  fixed_builtin_skips();
  fixed_return_omissions();
  parent_queued_origins_share_successor_scan();
  parent_overlap_stops_before_unrelated_tail();
  parent_indexed_access_accepts_only_reached_pairs();
  parent_access_witness_excludes_zero_edge_sources();
  parent_async_launch_inherits_export_snapshot();
  pipeline_launch_shape_does_not_require_export_capture();
  concurrent_pipeline_launch_inherits_one_export_snapshot();
  parent_async_launch_continuation();
  parent_distinct_owner_routes();
  parent_disjoint_cohorts_prune_origin_work();
  fixed_return_boundary();
  fixed_return_preserves_setup();
  many_standalone_descriptor_setups();
  unreachable_standalone_descriptor_setup();
  fixed_builtin_compound_routes();
  fixed_return_chain_size();
  standalone_search_routes();
  search_return_publication_boundary();
  searched_launch_capture_boundary();
  searched_launch_does_not_certify_aggregate();
  searched_pipeline_launch_cap();
  searched_pipeline_launch_bindings();
  searched_launch_bindings();
  unknown_return_controls();
  fixed_builtin_list_oracle();
  schedule_nonzero_singleton();
  schedule_sparse_chain();
  schedule_reverse_sparse_chain();
  schedule_sparse_diamond();
  schedule_full_bitmap_bytes();
  schedule_bitmap_padding_widths();
  schedule_sparse_residual_cycle();
  schedule_sparse_root_cycle();
  schedule_sparse_parallel();
  schedule_bitmap_random_oracle();
  schedule_sparse_capacity();
  sparse_cut_padding_roots();
  schedule_sparse_label_repeat();
  schedule_capacity_tail_cycle();
  schedule_capacity_root_cycle();
  component_frames_keep_original_cut_ordinals();
  schedule_residual_join();
  schedule_unreachable_incoming();
  schedule_parallel_edges();
  schedule_storage_reuse();
  schedule_wide_acyclic_prefix();
  component_cross_edges();
  multi_plane_retries();
  component_repeat_planes();
  larger_graphs();
  wide_forward_cuts();
  pipeline_status_product();
  status_only_pipelines();
  status_pipelines_in_compounds();
  pipeline_status_keeps_effects_and_unknown_routes();
  bounded_pipeline_publication();
  uncertified_pipelines_are_not_ordinary_steps();
  fixed_return_through_source_resume();
  mixed_builtin_pipelines();
  fixed_pipeline_file_setup();
  passive_tail_setup_status_routes();
  passive_pipeline_file_setup();
  redirect_only_pipeline_opens();
  pipeline_copy_file_identity();
  pipeline_input_copy_file_identity();
  many_passive_pipeline_opens();
  many_commandless_pipeline_opens();
  external_predicate_pipelines();
  external_pipeline_file_setup();
  external_pipeline_branch_dominance();
  many_external_tail_pipelines();
  many_mixed_pipelines();
  many_status_pipelines();
  wait_last_pid_preserves_options();
  wait_result_request_borrows_ordered_source_roles();
  parent_last_job_wait_owner();
  parent_last_job_capture_stage();
  parent_saved_job_wait_owner();
  parent_wait_result_only_disturbs_its_own_saved_handle();
  next_job_candidates_use_pre_invocation_capture_owners();
  next_job_result_is_fresh_only_after_its_own_success();
  next_job_dispatch_excludes_its_own_unequal_candidate();
  printf_string_cycle_counts_supplied_fields();
  temporary_empty_ifs_read_keeps_literal_inline_setup();
  read_literal_process_separates_setup_and_private_writer();
  literal_printf_extent_keeps_the_final_newline_run();
  literal_stdout_extent_recognizes_exact_echo_fields();
  literal_printf_assignment_has_no_stdout_extent();
  printf_assignment_request_is_independent_of_quoted_string_data();
  literal_printf_first_line_uses_the_same_escaped_bytes();
  capture_replay_counts_loss_and_literal_replacement();
  literal_brace_products_keep_each_tuple();
  exit_visit_count_range_handles_branching_and_cycles();
  prefix_visit_count_excludes_only_the_final_encounter();
  declared_time_uses_max_for_forks_and_sum_for_sequences();
  declared_time_only_charges_cycles_with_a_serial_dependency();
  decimal_capture_origin_tracks_overwrite_clear_and_merge();
  decimal_capture_agreement_keeps_recipe_not_occurrence();
  tested_context_follows_normalized_lists();
  tested_context_keeps_pipeline_members_separate();
  barrier_origins_split_only_definite_wait_epochs();
  finite_protocol_checks_each_reached_commit();
  plain_scalar_comparison_keeps_both_boolean_routes();
  wait_termination_index_separates_success_from_failed_setup();
  pending_launch_limit_credits_each_eligible_wait_once();
  path_words_keep_process_capability_origin();
  launch_literal_heredoc();
  launch_stdin_original_file();
  incoming_stdin_copy_is_setup();
  launch_stdin_basic();
  launch_stdin_pipes();
  launch_stdin_alternatives();
  launch_mixed_file_subsets();
  mixed_retained_bindings_are_not_control_points();
  persistent_exec_certifies_setup_local_transfers();
  builtin_exec_restores_setup_after_success();
  persistent_exec_is_scoped_to_its_subshell();
  script_flows();
  cleanup_normal_exit_paths();
  explicit_exit_routes();
  replacement_routes();
  compact_routes();
  command_phase_index();
  cwd_command_route();
  lowered_scalar_history();
  lowered_scalar_history_entry();
  lowered_for_list_snapshot_origin();
  nested_for_list_snapshot_origin();
  lowered_scalar_argument_origin();
  lowered_default_entry_origins();
  lowered_required_entry_only_origin();
  scalar_origin_view_order();
  scalar_origin_view_scan_budget();
  category_origin_certificates();
  origin_view_stops_before_later_arguments();
  origin_view_collision();
  origin_view_owner_reset();
  origin_view_no_history_for_direct_name();
  owner_phase_projection();
  exit_bitmap_boundary();
  sparse_exit_no_seed();
  sparse_exit_last_byte();
  sparse_exit_many_planes();
  sparse_exit_no_observations();
  sparse_exit_same_point();
  sparse_exit_nested_bound();
  sparse_exit_high_predecessor_census();
  sparse_exit_disjoint_root_lanes();
  sparse_exit_flat_seed_order();
  forward_dormant_seed();
  forward_sibling_seeds();
  forward_stretched_bound();
  forward_disconnected_seed();
  forward_component_revisit();
  cold_cleanup_unreachable_predecessor();
  completion_index_singleton_labels();
  all_small_exit_obligations();
  wide_exit_obligations();
  all_small_forward_planes();
  wide_forward_planes();
  first_point_overlap();
  literal_local_predicate();
  ordered_document_predicate_routes();
  single_literal_builtin_file_polarity();
  compound_unary_metadata_polarity();
  signed_positional_predicate_routes();
  predicate_edge_result_masks();
  indexed_file_predicate_paths_and_polarity();
  predicate_success_edge_cuts();
  indexed_file_comparison_order_and_polarity();
  combined_metadata_index_census();
  demanded_metadata_body_results();
  passive_tail_metadata_census();
  predicate_file_setup_points();
  negated_predicate_file_setup();
  compound_predicate_outcomes();
  compound_runtime_outcomes();
  isolated_predicate_routes();
  compound_runtime_coverage_limits();
  aggregate_passive_observations();
  aggregate_pipeline_boundary();
  redirected_metadata_predicates();
  predicate_setup_dominance();
  nested_predicate_setup();
  unsupported_predicate_setup();
  nested_local_predicate();
  unknown_local_predicates();
  resumed_ordered_group_setup();
  ordered_path_setup();
  resumed_literal_group_setup();
  resumed_compound_setup();
  negated_file_setup();
  compact_document_setup_footprint();
  compact_document_transfer_footprint();
  ordered_elif_setup_dominance();
  nested_ordered_group_setup();
  compact_group_descriptor_setups();
  case_incoming_status_dispatch();
  exact_incoming_status_edge();
  direct_status_case_producer();
  entry_positional_suffix();
  excluded_case_commands();
  wide_case_routes();
  uncertified_compounds();
  puts("58,564 exhaustive rooted graphs, 234,256 reverse cut sets, 2,000 "
       "larger graphs, a capacity graph, and parser-derived checks passed");
  return EXIT_SUCCESS;
}
